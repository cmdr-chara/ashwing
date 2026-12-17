//! Shared cloud sync core for Ashwing: mirrors the configuration folder
//! into a single secret GitHub Gist owned by the user, so settings, themes and
//! plugin storage follow them across machines without any paid service.

use std::path::{Path, PathBuf};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};

pub const GIST_DESCRIPTION: &str = "Phoenix Patcher settings sync";
pub const GIST_ID_FILE: &str = "cloud-gist-id";
pub const SYNC_FILE: &str = "phoenix-sync.enc.json";
pub const KEY_FILE: &str = "cloud-key.hex";
const SYNC_BASELINE_FILE: &str = "cloud-sync-baseline.json";

#[derive(Debug, thiserror::Error)]
pub enum CloudError {
    #[error("curl failed: {0}")]
    Curl(String),
    #[error("github api error: {0}")]
    Api(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("a GitHub token with gist scope is required (github_token in config.json)")]
    NoToken,
    #[error("cloud encryption error: {0}")]
    Crypto(String),
    #[error("cloud payload error: {0}")]
    Payload(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CloudState {
    #[serde(default)]
    pub phase: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub gist_id: String,
    #[serde(default)]
    pub updated_at: String,
}

pub fn state_path(config_root: &Path) -> PathBuf {
    config_root.join("cloud-state.json")
}

pub fn load_state(config_root: &Path) -> CloudState {
    std::fs::read_to_string(state_path(config_root))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn store_state(config_root: &Path, state: &CloudState) {
    if let Ok(raw) = serde_json::to_string_pretty(state) {
        let path = state_path(config_root);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, raw).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncPayload {
    format_version: u32,
    files: Vec<SyncPayloadFile>,
}

struct CloudLock {
    path: PathBuf,
}

impl Drop for CloudLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn acquire_cloud_lock(config_root: &Path) -> Result<CloudLock, CloudError> {
    let path = config_root.join("cloud-operation.lock");
    if path.is_file()
        && let Ok(meta) = std::fs::metadata(&path)
        && let Ok(modified) = meta.modified()
        && modified.elapsed().unwrap_or_default() > Duration::from_secs(600)
    {
        let _ = std::fs::remove_file(&path);
    }
    std::fs::create_dir_all(config_root)?;
    match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(mut file) => {
            use std::io::Write;
            let _ = writeln!(file, "pid={}", std::process::id());
            Ok(CloudLock { path })
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Err(CloudError::Api(
            "another cloud operation is already running".into(),
        )),
        Err(err) => Err(err.into()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncPayloadFile {
    name: String,
    content: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedPayload {
    format_version: u32,
    cipher: String,
    nonce: String,
    content: String,
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(input: &str) -> Result<Vec<u8>, CloudError> {
    if input.len() % 2 != 0 {
        return Err(CloudError::Payload("invalid hex length".into()));
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    for pair in input.as_bytes().chunks(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| CloudError::Payload("invalid hex".into()))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| CloudError::Payload("invalid hex".into()))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn key_path(config_root: &Path) -> PathBuf {
    config_root.join(KEY_FILE)
}

fn dpapi_protect(bytes: &[u8]) -> Option<Vec<u8>> {
    phoenix_plugin_runtime::config::protect_bytes(bytes)
}

fn dpapi_unprotect(bytes: &[u8]) -> Option<Vec<u8>> {
    phoenix_plugin_runtime::config::unprotect_bytes(bytes)
}

#[cfg(target_os = "macos")]
fn keychain_account(key_path: &Path) -> String {
    format!("cloud-sync-key:{}", key_path.display())
}

#[cfg(target_os = "macos")]
fn keychain_store_key(key_path: &Path, bytes: &[u8]) -> bool {
    security_framework::passwords::set_generic_password(
        "Phoenix Patcher Cloud Sync",
        &keychain_account(key_path),
        bytes,
    )
    .is_ok()
}

#[cfg(target_os = "macos")]
fn keychain_load_account(account: &str) -> Option<Vec<u8>> {
    security_framework::passwords::get_generic_password("Phoenix Patcher Cloud Sync", account).ok()
}

#[cfg(not(target_os = "macos"))]
fn keychain_account(key_path: &Path) -> String {
    format!("cloud-sync-key:{}", key_path.display())
}

#[cfg(not(target_os = "macos"))]
fn keychain_store_key(_key_path: &Path, _bytes: &[u8]) -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
fn keychain_load_account(_account: &str) -> Option<Vec<u8>> {
    None
}

fn key_file_is_protected(raw: &str) -> bool {
    raw.starts_with("dpapi:") || raw.starts_with("keychain:")
}

fn encode_key_file(key_path: &Path, bytes: &[u8; 32]) -> Result<String, CloudError> {
    if keychain_store_key(key_path, bytes) {
        return Ok(format!("keychain:{}", hex_encode(keychain_account(key_path).as_bytes())));
    }
    if let Some(protected) = dpapi_protect(bytes) {
        return Ok(format!("dpapi:{}", hex_encode(&protected)));
    }
    #[cfg(any(windows, target_os = "macos"))]
    {
        return Err(CloudError::Crypto(
            "OS cloud-key protection failed; refusing plaintext fallback".into(),
        ));
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        Ok(hex_encode(bytes))
    }
}

fn decode_key_file(raw: &str) -> Result<Vec<u8>, CloudError> {
    let raw = raw.trim();
    if let Some(account_hex) = raw.strip_prefix("keychain:") {
        let account_bytes = hex_decode(account_hex)?;
        let account = String::from_utf8(account_bytes)
            .map_err(|_| CloudError::Payload("invalid keychain account".into()))?;
        return keychain_load_account(&account)
            .ok_or_else(|| CloudError::Crypto("Keychain cloud-key unwrap failed".into()));
    }
    if let Some(protected_hex) = raw.strip_prefix("dpapi:") {
        let protected = hex_decode(protected_hex)?;
        return dpapi_unprotect(&protected)
            .ok_or_else(|| CloudError::Crypto("DPAPI cloud-key unwrap failed".into()));
    }
    hex_decode(raw)
}

fn write_key_file(path: &Path, bytes: &[u8; 32]) -> Result<(), CloudError> {
    phoenix_plugin_runtime::config::atomic_write_private(path, &encode_key_file(path, bytes)?)
        .map_err(|e| CloudError::Payload(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn load_existing_key(config_root: &Path) -> Result<Option<[u8; 32]>, CloudError> {
    let path = key_path(config_root);
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let bytes = decode_key_file(&raw)?;
    if bytes.len() != 32 {
        return Err(CloudError::Payload("cloud key has invalid length".into()));
    }
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| CloudError::Payload("bad key length".into()))?;
    if !key_file_is_protected(raw.trim()) {
        let _ = write_key_file(&path, &key);
    }
    Ok(Some(key))
}

fn load_or_create_key(config_root: &Path) -> Result<[u8; 32], CloudError> {
    if let Some(key) = load_existing_key(config_root)? {
        return Ok(key);
    }
    let path = key_path(config_root);
    let mut key = [0u8; 32];
    rand::rng().fill_bytes(&mut key);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_key_file(&path, &key)?;
    Ok(key)
}

pub fn key_storage_state(config_root: &Path) -> &'static str {
    match std::fs::read_to_string(config_root.join("cloud-key.hex")) {
        Ok(raw) if raw.trim().starts_with("keychain:") => "macos-keychain",
        Ok(raw) if raw.trim().starts_with("dpapi:") => "windows-dpapi",
        Ok(_) => "plaintext-file",
        Err(_) => "missing",
    }
}

/// Copies the machine-generated cloud key to a user-selected path. The key must be
/// transported over a secure channel; possessing it decrypts every synced payload.
pub fn export_key(config_root: &Path, destination: &Path) -> Result<(), CloudError> {
    if destination == key_path(config_root) {
        return Err(CloudError::Payload(
            "refusing to export the cloud key over its protected storage file".into(),
        ));
    }
    let key = load_or_create_key(config_root)?;
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)?;
    }
    phoenix_plugin_runtime::config::atomic_write_private(destination, &hex_encode(&key))
        .map_err(|e| CloudError::Payload(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(destination, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Installs a cloud key exported on another machine. A backup of the current key is
/// kept next to it so a mistaken import does not make older local copies unreadable.
pub fn import_key(config_root: &Path, source: &Path) -> Result<(), CloudError> {
    let raw = std::fs::read_to_string(source)?;
    let bytes = hex_decode(raw.trim())?;
    if bytes.len() != 32 {
        return Err(CloudError::Payload(
            "imported cloud key must be 32 bytes hex-encoded".into(),
        ));
    }
    let path = key_path(config_root);
    if path.exists() {
        let backup = config_root.join("cloud-key.backup.hex");
        if let Ok(existing) = std::fs::read_to_string(&path) {
            let _ = phoenix_plugin_runtime::config::atomic_write_private(&backup, &existing);
        }
    }
    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| CloudError::Payload("bad key length".into()))?;
    write_key_file(&path, &key)?;
    Ok(())
}

fn encrypt_text(config_root: &Path, plaintext: &str) -> Result<String, CloudError> {
    let key = load_or_create_key(config_root)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| CloudError::Crypto(e.to_string()))?;
    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce);
    let encrypted = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_bytes())
        .map_err(|e| CloudError::Crypto(e.to_string()))?;
    let payload = EncryptedPayload {
        format_version: 1,
        cipher: "aes-256-gcm".into(),
        nonce: hex_encode(&nonce),
        content: hex_encode(&encrypted),
    };
    serde_json::to_string_pretty(&payload).map_err(|e| CloudError::Payload(e.to_string()))
}

fn decrypt_text(config_root: &Path, raw: &str) -> Result<String, CloudError> {
    let payload: EncryptedPayload =
        serde_json::from_str(raw).map_err(|e| CloudError::Payload(e.to_string()))?;
    if payload.format_version != 1 || payload.cipher != "aes-256-gcm" {
        return Err(CloudError::Payload(
            "unsupported encrypted sync format".into(),
        ));
    }
    let key = load_existing_key(config_root)?.ok_or_else(|| {
        CloudError::Crypto(
            "cloud key missing; import the key exported from the machine that created this sync".into(),
        )
    })?;
    let nonce = hex_decode(&payload.nonce)?;
    if nonce.len() != 12 {
        return Err(CloudError::Payload("invalid nonce length".into()));
    }
    let encrypted = hex_decode(&payload.content)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| CloudError::Crypto(e.to_string()))?;
    let plain = cipher
        .decrypt(Nonce::from_slice(&nonce), encrypted.as_slice())
        .map_err(|e| CloudError::Crypto(e.to_string()))?;
    String::from_utf8(plain).map_err(|e| CloudError::Payload(e.to_string()))
}

fn sensitive_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.contains("token") || key.contains("secret") || key.contains("password")
}

fn redact_sensitive(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(obj) => {
            let sensitive: Vec<String> = obj
                .keys()
                .filter(|key| sensitive_key(key))
                .cloned()
                .collect();
            for key in sensitive {
                obj.remove(&key);
            }
            for value in obj.values_mut() {
                redact_sensitive(value);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_sensitive(item);
            }
        }
        _ => {}
    }
}

/// Removes credentials and secret-shaped fields before the config is even encrypted.
/// Malformed config is reduced to an empty object instead of being uploaded raw.
fn sanitize_config_for_sync(content: &str) -> String {
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(content) else {
        return "{}".to_string();
    };
    if let Some(obj) = value.as_object_mut() {
        obj.remove("github_token");
        obj.remove("cloud_gist_id");
    }
    redact_sensitive(&mut value);
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string())
}

fn dynamic_settings_content_for_push(content: &str, schema_content: Option<&str>) -> String {
    let Ok(values) = serde_json::from_str::<serde_json::Value>(content) else {
        return "{}".to_string();
    };
    let Some(schema_content) = schema_content else {
        return "{}".to_string();
    };
    let Ok(schema) = serde_json::from_str::<serde_json::Value>(schema_content) else {
        return "{}".to_string();
    };
    let mut out = serde_json::Map::new();
    if let (Some(values), Some(schema)) = (values.as_object(), schema.as_object()) {
        for (key, value) in values {
            let syncable = schema
                .get(key)
                .and_then(|kind| kind.as_str())
                .is_some_and(|kind| matches!(kind, "switch" | "select" | "multiselect" | "text" | "number"));
            if syncable {
                out.insert(key.clone(), value.clone());
            }
        }
    }
    serde_json::to_string_pretty(&serde_json::Value::Object(out)).unwrap_or_else(|_| "{}".to_string())
}

fn dynamic_settings_content_for_pull(content: &str, existing: Option<&str>) -> String {
    let Ok(incoming) = serde_json::from_str::<serde_json::Value>(content) else {
        return content.to_string();
    };
    let mut merged = existing
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
        .and_then(|json| json.as_object().cloned())
        .unwrap_or_default();
    if let Some(object) = incoming.as_object() {
        for (key, value) in object {
            merged.insert(key.clone(), value.clone());
        }
    }
    serde_json::to_string_pretty(&serde_json::Value::Object(merged)).unwrap_or_else(|_| content.to_string())
}

fn build_sync_payload(config_root: &Path) -> Result<SyncPayload, CloudError> {
    let mut files = Vec::new();
    for (gist_name, local) in sync_files(config_root) {
        let Ok(mut content) = std::fs::read_to_string(&local) else {
            continue;
        };
        if gist_name == "config.json" {
            content = sanitize_config_for_sync(&content);
        } else if gist_name.starts_with("plugin-settings__") {
            let schema = local.with_extension("schema.json");
            content = dynamic_settings_content_for_push(&content, std::fs::read_to_string(schema).ok().as_deref());
        }
        files.push(SyncPayloadFile {
            name: gist_name,
            content,
        });
    }
    Ok(SyncPayload {
        format_version: 1,
        files,
    })
}

fn validate_sync_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 160
        && !name.contains("..")
        && !name.starts_with('/')
        && !name.starts_with('\\')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/'))
}

fn joined_sync_path(base: PathBuf, rest: &str) -> Option<PathBuf> {
    if rest.is_empty()
        || rest
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return None;
    }
    let path = base.join(rest);
    path.starts_with(&base).then_some(path)
}

fn local_for_sync_name(config_root: &Path, name: &str) -> Option<PathBuf> {
    if !validate_sync_name(name) {
        return None;
    }
    if name == "config.json" {
        Some(config_root.join("config.json"))
    } else if name == "quickcss.css" {
        Some(config_root.join("quickcss.css"))
    } else if let Some(rest) = name.strip_prefix("themes__online__") {
        joined_sync_path(config_root.join("themes").join("online"), rest)
    } else if let Some(rest) = name.strip_prefix("themes__") {
        joined_sync_path(config_root.join("themes"), rest)
    } else if let Some(rest) = name.strip_prefix("profiles__") {
        joined_sync_path(config_root.join("profiles"), rest)
    } else if let Some(rest) = name.strip_prefix("plugin-settings__") {
        if rest.ends_with(".schema.json") {
            None
        } else {
            joined_sync_path(config_root.join("plugin-settings"), rest)
        }
    } else {
        name.strip_prefix("storage__")
            .and_then(|rest| joined_sync_path(config_root.join("storage"), rest))
    }
}

fn write_sync_file(config_root: &Path, name: &str, content: &str) -> Result<bool, CloudError> {
    let Some(local) = local_for_sync_name(config_root, name) else {
        return Ok(false);
    };
    if let Some(parent) = local.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let content = if name == "config.json" {
        let mut incoming = serde_json::from_str::<serde_json::Value>(content)
            .map_err(|e| CloudError::Payload(format!("synced config is malformed: {e}")))?;
        let existing = std::fs::read_to_string(config_root.join("config.json"))
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
        if let Some(incoming_obj) = incoming.as_object_mut() {
            // Credentials and machine-local gist pins must never be imported from a
            // remote payload, including an explicit legacy migration payload.
            incoming_obj.remove("github_token");
            incoming_obj.remove("cloud_gist_id");
            if let Some(existing) = existing {
                for key in ["github_token", "cloud_gist_id"] {
                    if let Some(value) = existing
                        .get(key)
                        .filter(|v| !v.as_str().is_some_and(str::is_empty))
                    {
                        let value = if key == "github_token" {
                            match value.as_str() {
                                Some(token)
                                    if token.starts_with("dpapi:") || token.starts_with("keychain:") =>
                                {
                                    serde_json::Value::String(token.to_string())
                                }
                                Some(token) => serde_json::Value::String(
                                    phoenix_plugin_runtime::config::protect_secret_for_disk_in_root_result(
                                        config_root,
                                        token,
                                    )
                                    .map_err(|e| CloudError::Payload(e.to_string()))?,
                                ),
                                None => value.clone(),
                            }
                        } else {
                            value.clone()
                        };
                        incoming_obj.insert(key.to_string(), value);
                    }
                }
            }
        }
        let candidate: phoenix_plugin_runtime::config::RuntimeConfig =
            serde_json::from_value(incoming.clone())
                .map_err(|e| CloudError::Payload(format!("synced config is invalid: {e}")))?;
        candidate
            .validate()
            .map_err(|e| CloudError::Payload(format!("synced config is invalid: {e}")))?;
        serde_json::to_string_pretty(&incoming).map_err(|e| CloudError::Payload(e.to_string()))?
    } else if name.starts_with("plugin-settings__") {
        let existing = std::fs::read_to_string(&local).ok();
        dynamic_settings_content_for_pull(content, existing.as_deref())
    } else {
        content.to_string()
    };
    if name == "config.json" {
        if let Ok(existing) = std::fs::read_to_string(config_root.join("config.json")) {
            let _ = phoenix_plugin_runtime::config::atomic_write_private(
                &config_root.join("config.backup.json"),
                &existing,
            );
        }
    }
    if name == "config.json" {
        phoenix_plugin_runtime::config::atomic_write_private(&local, &content)
            .map_err(|e| CloudError::Payload(e.to_string()))?;
    } else {
        phoenix_plugin_runtime::config::atomic_write(&local, &content)
            .map_err(|e| CloudError::Payload(e.to_string()))?;
    }
    if name == "config.json" {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o600));
        }
    }
    Ok(true)
}

fn curl_api(
    method: &str,
    url: &str,
    token: &str,
    body: Option<&Path>,
    max_secs: u32,
) -> Result<String, CloudError> {
    let mut owned = vec![
        "-X".to_string(),
        method.to_string(),
        "-H".to_string(),
        "Accept: application/vnd.github+json".to_string(),
        "-H".to_string(),
        "User-Agent: phoenix-patcher-cloud".to_string(),
    ];
    if let Some(body) = body {
        owned.push("-H".into());
        owned.push("Content-Type: application/json".into());
        owned.push("-d".into());
        owned.push(format!("@{}", body.display()));
    }
    owned.push(url.to_string());
    let args: Vec<&str> = owned.iter().map(String::as_str).collect();
    let out = phoenix_plugin_runtime::system_curl::curl_bytes(&args, max_secs, Some(token))
        .map_err(CloudError::Curl)?;
    String::from_utf8(out).map_err(|e| CloudError::Api(e.to_string()))
}

fn require_token(token: Option<&str>) -> Result<&str, CloudError> {
    token.filter(|t| !t.is_empty()).ok_or(CloudError::NoToken)
}

/// Files mirrored into the gist, as `(gist file name, local relative path)`.
pub fn sync_files(config_root: &Path) -> Vec<(String, PathBuf)> {
    let mut files = vec![
        ("config.json".to_string(), config_root.join("config.json")),
        ("quickcss.css".to_string(), config_root.join("quickcss.css")),
    ];
    for (dir, prefix, ext) in [
        (config_root.join("themes"), "themes__", ".css"),
        (
            config_root.join("themes").join("online"),
            "themes__online__",
            ".css",
        ),
        (config_root.join("storage"), "storage__", ".json"),
        (config_root.join("profiles"), "profiles__", ".json"),
        (config_root.join("plugin-settings"), "plugin-settings__", ".json"),
    ] {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(ext) && !(prefix == "plugin-settings__" && name.ends_with(".schema.json")) {
                    files.push((format!("{prefix}{name}"), entry.path()));
                }
            }
        }
    }
    files
}

fn managed_sync_file(name: &str) -> bool {
    name == "config.json"
        || name == "quickcss.css"
        || name.starts_with("themes__")
        || name.starts_with("storage__")
        || name.starts_with("profiles__")
        || (name.starts_with("plugin-settings__") && !name.ends_with(".schema.json"))
}

fn snapshot_sync_files(config_root: &Path) {
    let backup = config_root.join("cloud-pre-pull-backup");
    let _ = std::fs::remove_dir_all(&backup);
    for (gist_name, local) in sync_files(config_root) {
        let Ok(mut content) = std::fs::read_to_string(&local) else {
            continue;
        };
        if gist_name == "config.json" {
            content = sanitize_config_for_sync(&content);
        }
        let target = backup.join(&gist_name);
        if let Some(parent) = target.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = phoenix_plugin_runtime::config::atomic_write(&target, &content);
    }
}

fn prune_stale_local_files(config_root: &Path, remote_names: &[String]) {
    for (name, local) in sync_files(config_root) {
        if name == "config.json" || name == "quickcss.css" {
            continue;
        }
        if managed_sync_file(&name) && !remote_names.iter().any(|remote| remote == &name) {
            let _ = std::fs::remove_file(local);
        }
    }
}

#[derive(Deserialize)]
struct GistMeta {
    id: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    updated_at: String,
}

/// Locates the sync gist: the pinned id first, then the user's gist list scanned
/// for the marker description. Only `push` is allowed to create a fresh gist;
/// pull/merge/status must never turn a missing remote into an empty local restore.
fn find_gist(config_root: &Path, token: Option<&str>, create: bool) -> Result<String, CloudError> {
    let token = require_token(token)?;
    let pinned = std::fs::read_to_string(config_root.join(GIST_ID_FILE)).unwrap_or_default();
    let pinned = pinned.trim();
    if !pinned.is_empty() {
        return if curl_api(
            "GET",
            &format!("https://api.github.com/gists/{pinned}"),
            token,
            None,
            30,
        )
        .is_ok()
        {
            Ok(pinned.to_string())
        } else {
            Err(CloudError::Api(
                "pinned cloud gist is unavailable; remove cloud-gist-id only after verifying it is obsolete".into(),
            ))
        };
    }
    let list = curl_api(
        "GET",
        "https://api.github.com/gists?per_page=100",
        token,
        None,
        30,
    )?;
    if let Ok(gists) = serde_json::from_str::<Vec<GistMeta>>(&list)
        && let Some(gist) = gists.iter().find(|g| g.description == GIST_DESCRIPTION)
    {
        let _ = std::fs::write(config_root.join(GIST_ID_FILE), &gist.id);
        return Ok(gist.id.clone());
    }
    if !create {
        return Err(CloudError::Api(
            "cloud sync gist not found; run cloud push first".into(),
        ));
    }
    let payload = serde_json::json!({
        "description": GIST_DESCRIPTION,
        "public": false,
        "files": { "config.json": { "content": "{}" } },
    });
    let body = config_root.join(format!(
        "cloud-payload-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::write(&body, payload.to_string())?;
    let created = curl_api(
        "POST",
        "https://api.github.com/gists",
        token,
        Some(&body),
        30,
    );
    let _ = std::fs::remove_file(&body);
    let created = created?;
    let meta: GistMeta =
        serde_json::from_str(&created).map_err(|e| CloudError::Api(e.to_string()))?;
    let _ = std::fs::write(config_root.join(GIST_ID_FILE), &meta.id);
    Ok(meta.id)
}

/// Locates the sync gist, creating it when absent. Intended for uploads only.
pub fn find_or_create_gist(config_root: &Path, token: Option<&str>) -> Result<String, CloudError> {
    find_gist(config_root, token, true)
}

fn upload_sync_payload(
    config_root: &Path,
    token: &str,
    gist: &str,
    sync: &SyncPayload,
    verb: &str,
) -> Result<CloudState, CloudError> {
    let count = sync.files.len();
    let plaintext =
        serde_json::to_string_pretty(sync).map_err(|e| CloudError::Payload(e.to_string()))?;
    let encrypted = encrypt_text(config_root, &plaintext)?;
    let mut files = serde_json::Map::new();
    files.insert(
        SYNC_FILE.to_string(),
        serde_json::json!({ "content": encrypted }),
    );
    if let Ok(existing) = curl_api(
        "GET",
        &format!("https://api.github.com/gists/{gist}"),
        token,
        None,
        30,
    ) && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&existing)
        && let Some(existing_files) = parsed.get("files").and_then(|f| f.as_object())
    {
        for name in existing_files.keys() {
            if name != SYNC_FILE {
                files.insert(name.clone(), serde_json::Value::Null);
            }
        }
    }
    let payload = serde_json::json!({ "files": files });
    let body = config_root.join(format!(
        "cloud-payload-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::write(&body, payload.to_string())?;
    let response = curl_api(
        "PATCH",
        &format!("https://api.github.com/gists/{gist}"),
        token,
        Some(&body),
        60,
    );
    let _ = std::fs::remove_file(&body);
    let response = response?;
    let meta: GistMeta =
        serde_json::from_str(&response).map_err(|e| CloudError::Api(e.to_string()))?;
    Ok(CloudState {
        phase: verb.into(),
        detail: format!("{count} files uploaded as one AES-256-GCM encrypted payload"),
        gist_id: gist.to_string(),
        updated_at: meta.updated_at,
    })
}

/// Uploads the local configuration files into the gist.
pub fn push(config_root: &Path, token: Option<&str>) -> Result<CloudState, CloudError> {
    let _lock = acquire_cloud_lock(config_root)?;
    let token = require_token(token)?;
    let gist = find_or_create_gist(config_root, Some(token))?;
    let sync = build_sync_payload(config_root)?;
    let state = upload_sync_payload(config_root, token, &gist, &sync, "push")?;
    store_sync_baseline(config_root, &sync);
    Ok(state)
}

fn fetch_sync_payload(
    config_root: &Path,
    token: &str,
    gist: &str,
    allow_legacy: bool,
) -> Result<(SyncPayload, String, &'static str), CloudError> {
    let response = curl_api(
        "GET",
        &format!("https://api.github.com/gists/{gist}"),
        token,
        None,
        60,
    )?;
    let parsed: serde_json::Value =
        serde_json::from_str(&response).map_err(|e| CloudError::Api(e.to_string()))?;
    let updated_at = parsed
        .get("updated_at")
        .and_then(|u| u.as_str())
        .unwrap_or_default()
        .to_string();
    let mut payload = SyncPayload {
        format_version: 1,
        files: Vec::new(),
    };
    let mut mode = "legacy plaintext";
    if let Some(files) = parsed.get("files").and_then(|f| f.as_object()) {
        if let Some(content) = files
            .get(SYNC_FILE)
            .and_then(|meta| meta.get("content"))
            .and_then(|c| c.as_str())
        {
            mode = "AES-256-GCM encrypted";
            let decrypted = decrypt_text(config_root, content)?;
            payload = serde_json::from_str(&decrypted)
                .map_err(|e| CloudError::Payload(format!("sync payload malformed: {e}")))?;
            if payload.format_version != 1 {
                return Err(CloudError::Payload(
                    "unsupported sync payload version".into(),
                ));
            }
        } else {
            if !allow_legacy {
                return Err(CloudError::Payload(
                    "legacy plaintext cloud sync is disabled; use the explicit cloud pull-legacy migration command once, then push".into(),
                ));
            }
            // Explicit migration path for pre-encryption gists. The next push deletes
            // these files and replaces them with phoenix-sync.enc.json.
            for (name, meta) in files {
                let Some(content) = meta.get("content").and_then(|c| c.as_str()) else {
                    continue;
                };
                if validate_sync_name(name) {
                    payload.files.push(SyncPayloadFile {
                        name: name.clone(),
                        content: content.to_string(),
                    });
                }
            }
        }
    }
    Ok((payload, updated_at, mode))
}

fn pull_impl(
    config_root: &Path,
    token: Option<&str>,
    allow_legacy: bool,
) -> Result<CloudState, CloudError> {
    let token = require_token(token)?;
    let gist = find_gist(config_root, Some(token), false)?;
    let (payload, updated_at, mode) = fetch_sync_payload(config_root, token, &gist, allow_legacy)?;
    snapshot_sync_files(config_root);
    let remote_payload = payload.clone();
    let remote_names = payload.files.iter().map(|file| file.name.clone()).collect::<Vec<_>>();
    let mut count = 0;
    for file in payload.files {
        if write_sync_file(config_root, &file.name, &file.content)? {
            count += 1;
        }
    }
    prune_stale_local_files(config_root, &remote_names);
    store_sync_baseline(config_root, &remote_payload);
    Ok(CloudState {
        phase: "pulled".into(),
        detail: format!("{count} files downloaded from {mode} sync"),
        gist_id: gist,
        updated_at,
    })
}

/// Downloads the encrypted gist payload over the local configuration folder.
pub fn pull(config_root: &Path, token: Option<&str>) -> Result<CloudState, CloudError> {
    let _lock = acquire_cloud_lock(config_root)?;
    pull_impl(config_root, token, false)
}

/// One-time explicit migration for pre-encryption plaintext gists. This is not
/// used by the settings UI because plaintext legacy content is not authenticated.
pub fn pull_legacy(config_root: &Path, token: Option<&str>) -> Result<CloudState, CloudError> {
    let _lock = acquire_cloud_lock(config_root)?;
    pull_impl(config_root, token, true)
}

fn merge_json_value_with_base(
    local: &serde_json::Value,
    remote: &serde_json::Value,
    base: Option<&serde_json::Value>,
) -> serde_json::Value {
    if local == remote {
        return local.clone();
    }
    if base.is_some_and(|base_value| base_value == local) {
        return remote.clone();
    }
    if base.is_some_and(|base_value| base_value == remote) {
        return local.clone();
    }
    match (local, remote) {
        (serde_json::Value::Object(local_obj), serde_json::Value::Object(remote_obj)) => {
            let base_obj = base.and_then(|value| value.as_object());
            let mut keys = std::collections::BTreeSet::new();
            keys.extend(local_obj.keys());
            keys.extend(remote_obj.keys());
            if let Some(base_obj) = base_obj {
                keys.extend(base_obj.keys());
            }
            let mut merged = serde_json::Map::new();
            for key in keys {
                let base_value = base_obj.and_then(|obj| obj.get(key));
                let local_value = local_obj.get(key);
                let remote_value = remote_obj.get(key);
                match (base_value, local_value, remote_value) {
                    (Some(base_value), None, Some(remote_value)) => {
                        if remote_value != base_value {
                            merged.insert(key.clone(), remote_value.clone());
                        }
                    }
                    (Some(base_value), Some(local_value), None) => {
                        if local_value != base_value {
                            merged.insert(key.clone(), local_value.clone());
                        }
                    }
                    (Some(_), None, None) => {}
                    (_, Some(local_value), Some(remote_value)) => {
                        merged.insert(
                            key.clone(),
                            merge_json_value_with_base(local_value, remote_value, base_value),
                        );
                    }
                    (None, None, Some(remote_value)) => {
                        merged.insert(key.clone(), remote_value.clone());
                    }
                    (None, Some(local_value), None) => {
                        merged.insert(key.clone(), local_value.clone());
                    }
                    (None, None, None) => {}
                }
            }
            serde_json::Value::Object(merged)
        }
        (serde_json::Value::Array(local_items), serde_json::Value::Array(remote_items)) => {
            let mut merged = local_items.clone();
            for item in remote_items {
                if !merged.contains(item) {
                    merged.push(item.clone());
                }
            }
            serde_json::Value::Array(merged)
        }
        // There are no per-key timestamps in format v1. When both sides changed a
        // scalar the local value wins deterministically; unchanged sides already
        // resolved to the other side above.
        (local_value, _) => local_value.clone(),
    }
}

fn merge_file_content_with_base(name: &str, local: &str, remote: &str, base: Option<&str>) -> String {
    if local == remote {
        return local.to_string();
    }
    if base.is_some_and(|base| local == base) {
        return remote.to_string();
    }
    if base.is_some_and(|base| remote == base) {
        return local.to_string();
    }
    if !name.ends_with(".json") {
        return local.to_string();
    }
    let Ok(local_json) = serde_json::from_str::<serde_json::Value>(local) else {
        return local.to_string();
    };
    let Ok(remote_json) = serde_json::from_str::<serde_json::Value>(remote) else {
        return local.to_string();
    };
    let base_json = base.and_then(|content| serde_json::from_str::<serde_json::Value>(content).ok());
    serde_json::to_string_pretty(&merge_json_value_with_base(
        &local_json,
        &remote_json,
        base_json.as_ref(),
    ))
    .unwrap_or_else(|_| local.to_string())
}

fn merge_file_content(name: &str, local: &str, remote: &str) -> String {
    merge_file_content_with_base(name, local, remote, None)
}

fn baseline_path(config_root: &Path) -> PathBuf {
    config_root.join(SYNC_BASELINE_FILE)
}

fn load_sync_baseline(config_root: &Path) -> Option<SyncPayload> {
    let raw = std::fs::read_to_string(baseline_path(config_root)).ok()?;
    let payload: SyncPayload = serde_json::from_str(&raw).ok()?;
    if payload.format_version != 1 {
        return None;
    }
    Some(payload)
}

fn store_sync_baseline(config_root: &Path, payload: &SyncPayload) {
    if let Ok(raw) = serde_json::to_string_pretty(payload) {
        let _ = phoenix_plugin_runtime::config::atomic_write(&baseline_path(config_root), &raw);
    }
}

fn payload_contents(payload: SyncPayload) -> std::collections::BTreeMap<String, String> {
    payload
        .files
        .into_iter()
        .map(|file| (file.name, file.content))
        .collect()
}

fn core_sync_file(name: &str) -> bool {
    name == "config.json" || name == "quickcss.css"
}

fn three_way_merge_payloads(
    local: SyncPayload,
    remote: SyncPayload,
    baseline: SyncPayload,
) -> SyncPayload {
    let local = payload_contents(local);
    let remote = payload_contents(remote);
    let baseline = payload_contents(baseline);
    let mut names = std::collections::BTreeSet::new();
    names.extend(local.keys().cloned());
    names.extend(remote.keys().cloned());
    names.extend(baseline.keys().cloned());
    let mut files = Vec::new();
    for name in names {
        let base = baseline.get(&name);
        let local_value = local.get(&name);
        let remote_value = remote.get(&name);
        let content = match (base, local_value, remote_value) {
            (Some(base), Some(local), Some(remote)) => {
                if local == remote {
                    Some(local.clone())
                } else if local == base {
                    Some(remote.clone())
                } else if remote == base {
                    Some(local.clone())
                } else {
                    Some(merge_file_content_with_base(&name, local, remote, Some(base)))
                }
            }
            (Some(base), Some(local), None) => {
                if core_sync_file(&name) || local != base {
                    Some(local.clone())
                } else {
                    None
                }
            }
            (Some(base), None, Some(remote)) => {
                if core_sync_file(&name) || remote != base {
                    Some(remote.clone())
                } else {
                    None
                }
            }
            (Some(_), None, None) => None,
            (None, Some(local), Some(remote)) => Some(if local == remote {
                local.clone()
            } else {
                merge_file_content(&name, local, remote)
            }),
            (None, Some(local), None) => Some(local.clone()),
            (None, None, Some(remote)) => Some(remote.clone()),
            (None, None, None) => None,
        };
        if let Some(content) = content {
            files.push(SyncPayloadFile { name, content });
        }
    }
    SyncPayload {
        format_version: 1,
        files,
    }
}

fn remove_unmerged_local_files(config_root: &Path, merged: &SyncPayload) {
    for (name, local) in sync_files(config_root) {
        if core_sync_file(&name) {
            continue;
        }
        if managed_sync_file(&name) && !merged.files.iter().any(|file| file.name == name) {
            let _ = std::fs::remove_file(local);
        }
    }
}

fn merge_payloads(local: SyncPayload, remote: SyncPayload) -> SyncPayload {
    let mut files = local.files;
    for remote_file in remote.files {
        if let Some(existing) = files.iter_mut().find(|f| f.name == remote_file.name) {
            existing.content =
                merge_file_content(&existing.name, &existing.content, &remote_file.content);
        } else {
            files.push(remote_file);
        }
    }
    files.sort_by(|a, b| a.name.cmp(&b.name));
    SyncPayload {
        format_version: 1,
        files,
    }
}

/// Conservative two-way sync: remote-only files and object keys are copied in,
/// arrays are unioned, JSON object keys are merged recursively, and conflicting
/// scalars/non-JSON files deterministically keep the local value. Once a
/// baseline exists, keys changed on only one side win recursively, unchanged
/// files deleted on either side are removed, and deletion-versus-edit conflicts
/// keep the edited copy. Without a baseline the merge is additive.
pub fn merge(config_root: &Path, token: Option<&str>) -> Result<CloudState, CloudError> {
    let _lock = acquire_cloud_lock(config_root)?;
    let token = require_token(token)?;
    let gist = find_gist(config_root, Some(token), false)?;
    let (remote, _, _) = fetch_sync_payload(config_root, token, &gist, false)?;
    let local = build_sync_payload(config_root)?;
    let merged = if let Some(baseline) = load_sync_baseline(config_root) {
        three_way_merge_payloads(local, remote, baseline)
    } else {
        merge_payloads(local, remote)
    };
    snapshot_sync_files(config_root);
    for file in &merged.files {
        let _ = write_sync_file(config_root, &file.name, &file.content)?;
    }
    remove_unmerged_local_files(config_root, &merged);
    let mut state = upload_sync_payload(config_root, token, &gist, &merged, "merge")?;
    store_sync_baseline(config_root, &merged);
    state.phase = "merged".into();
    state.detail = format!(
        "{} files merged conservatively; local values win conflicts",
        merged.files.len()
    );
    Ok(state)
}

/// Reads gist metadata without touching local files.
pub fn status(config_root: &Path, token: Option<&str>) -> Result<CloudState, CloudError> {
    let token = require_token(token)?;
    let gist = find_gist(config_root, Some(token), false)?;
    let response = curl_api(
        "GET",
        &format!("https://api.github.com/gists/{gist}"),
        token,
        None,
        30,
    )?;
    let parsed: serde_json::Value =
        serde_json::from_str(&response).map_err(|e| CloudError::Api(e.to_string()))?;
    let files = parsed
        .get("files")
        .and_then(|f| f.as_object())
        .map(|f| f.len())
        .unwrap_or(0);
    let encrypted = parsed
        .get("files")
        .and_then(|f| f.as_object())
        .is_some_and(|f| f.contains_key(SYNC_FILE));
    Ok(CloudState {
        phase: "ready".into(),
        detail: if encrypted {
            format!("{files} files in gist; sync payload is AES-256-GCM encrypted")
        } else {
            format!("{files} files in gist; legacy plaintext migration pending")
        },
        gist_id: gist,
        updated_at: parsed
            .get("updated_at")
            .and_then(|u| u.as_str())
            .unwrap_or_default()
            .to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_paths_reject_absolute_rests() {
        let root = std::env::temp_dir().join("phoenix-cloud-path-test");
        assert!(local_for_sync_name(&root, "storage__/home/user/.bashrc").is_none());
        assert!(local_for_sync_name(&root, "themes__online__/etc/passwd").is_none());
        assert!(local_for_sync_name(&root, "storage__nested/file.json").is_some());
    }

    #[test]
    fn sync_file_names_cover_config() {
        let root = std::env::temp_dir().join("phoenix-cloud-test-none");
        let files = sync_files(&root);
        assert!(files.iter().any(|(name, _)| name == "config.json"));
        assert!(files.iter().any(|(name, _)| name == "quickcss.css"));
    }

    #[test]
    fn encrypted_payload_roundtrips() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-cloud-test-roundtrip-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let encrypted = encrypt_text(&root, "{\"secret\":true}").unwrap();
        assert!(!encrypted.contains("secret"));
        assert_eq!(
            decrypt_text(&root, &encrypted).unwrap(),
            "{\"secret\":true}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_config_removes_credentials() {
        let clean = sanitize_config_for_sync(
            r#"{"github_token":"secret","cloud_gist_id":"id","plugin_settings":{"x":{"token":"kept-encrypted"}}}"#,
        );
        assert!(!clean.contains("github_token"));
        assert!(!clean.contains("cloud_gist_id"));
        assert!(!clean.contains("kept-encrypted"));
        assert!(clean.contains("plugin_settings"));
    }

    #[test]
    fn cloud_key_file_roundtrips() {
        let root =
            std::env::temp_dir().join(format!("phoenix-cloud-key-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let key = load_or_create_key(&root).unwrap();
        let raw = std::fs::read_to_string(key_path(&root)).unwrap();
        assert_eq!(decode_key_file(&raw).unwrap(), key);
        let reloaded = load_or_create_key(&root).unwrap();
        assert_eq!(reloaded, key);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cloud_state_can_be_stored_twice_atomically() {
        let root =
            std::env::temp_dir().join(format!("phoenix-cloud-state-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let state = CloudState {
            phase: "ready".into(),
            detail: "test".into(),
            gist_id: "gist".into(),
            updated_at: "now".into(),
        };
        store_state(&root, &state);
        store_state(&root, &state);
        let loaded = load_state(&root);
        assert_eq!(loaded.phase, "ready");
        assert_eq!(loaded.gist_id, "gist");
        assert!(!state_path(&root).with_extension("json.tmp").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn synced_config_preserves_and_protects_local_token() {
        let root =
            std::env::temp_dir().join(format!("phoenix-cloud-token-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("config.json"),
            r#"{"schema_version":2,"github_token":"fake-cloud-test-token","ipc_addr":"127.0.0.1:1","proxy_addr":"127.0.0.1:2","active_profile":"default","language":"en","update_channel":"stable"}"#,
        )
        .unwrap();
        assert!(write_sync_file(&root, "config.json", "{}").unwrap());
        let raw = std::fs::read_to_string(root.join("config.json")).unwrap();
        #[cfg(windows)]
        {
            assert!(raw.contains("dpapi:"));
            assert!(!raw.contains("fake-cloud-test-token"));
        }
        #[cfg(target_os = "macos")]
        {
            assert!(raw.contains("keychain:"));
            assert!(!raw.contains("fake-cloud-test-token"));
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        assert!(raw.contains("fake-cloud-test-token"));
        let loaded = phoenix_plugin_runtime::config::load_config(&root).unwrap();
        assert_eq!(loaded.github_token, "fake-cloud-test-token");
        #[cfg(target_os = "macos")]
        {
            let _ = security_framework::passwords::delete_generic_password(
                "Phoenix Patcher Config",
                &format!("github-token:{}", root.display()),
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cloud_operation_lock_is_exclusive_and_released() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-cloud-lock-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let first = acquire_cloud_lock(&root).unwrap();
        assert!(acquire_cloud_lock(&root).is_err());
        drop(first);
        assert!(acquire_cloud_lock(&root).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn synced_config_drops_remote_credentials() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-cloud-remote-secret-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        assert!(
            write_sync_file(
                &root,
                "config.json",
                r#"{"github_token":"remote-secret","cloud_gist_id":"remote-gist","language":"it"}"#,
            )
            .unwrap()
        );
        let raw = std::fs::read_to_string(root.join("config.json")).unwrap();
        assert!(!raw.contains("remote-secret"));
        assert!(!raw.contains("remote-gist"));
        assert!(raw.contains("it"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn decrypt_missing_key_does_not_create_wrong_key() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-cloud-missing-key-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let payload = r#"{"format_version":1,"cipher":"aes-256-gcm","nonce":"000000000000000000000000","content":"00"}"#;
        assert!(decrypt_text(&root, payload).is_err());
        assert!(!key_path(&root).exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn conservative_merge_unions_config_and_files() {
        let local = SyncPayload {
            format_version: 1,
            files: vec![
                SyncPayloadFile {
                    name: "config.json".into(),
                    content: r#"{"scalar":"local","arr":["a"],"obj":{"local":true}}"#.into(),
                },
                SyncPayloadFile {
                    name: "themes__local.css".into(),
                    content: "local css".into(),
                },
            ],
        };
        let remote = SyncPayload {
            format_version: 1,
            files: vec![
                SyncPayloadFile {
                    name: "config.json".into(),
                    content: r#"{"scalar":"remote","arr":["a","b"],"obj":{"remote":true},"remoteOnly":1}"#.into(),
                },
                SyncPayloadFile {
                    name: "themes__remote.css".into(),
                    content: "remote css".into(),
                },
            ],
        };
        let merged = merge_payloads(local, remote);
        assert!(merged.files.iter().any(|f| f.name == "themes__local.css"));
        assert!(merged.files.iter().any(|f| f.name == "themes__remote.css"));
        let config = merged
            .files
            .iter()
            .find(|f| f.name == "config.json")
            .map(|f| serde_json::from_str::<serde_json::Value>(&f.content).unwrap())
            .unwrap();
        assert_eq!(config["scalar"], "local");
        assert_eq!(config["arr"], serde_json::json!(["a", "b"]));
        assert_eq!(config["obj"]["local"], true);
        assert_eq!(config["obj"]["remote"], true);
        assert_eq!(config["remoteOnly"], 1);
    }
    #[test]
    fn dynamic_plugin_settings_exclude_secrets_and_merge_on_pull() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-cloud-test-settings-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let settings = root.join("plugin-settings");
        std::fs::create_dir_all(&settings).unwrap();
        std::fs::write(settings.join("demo.schema.json"), r#"{"enabled":"switch","token":"secret","mode":"select"}"#).unwrap();
        std::fs::write(settings.join("demo.json"), r#"{"enabled":true,"token":"hidden","mode":"fast"}"#).unwrap();
        let payload = build_sync_payload(&root).unwrap();
        assert!(!payload.files.iter().any(|f| f.name.ends_with(".schema.json")));
        let synced = payload
            .files
            .iter()
            .find(|f| f.name == "plugin-settings__demo.json")
            .unwrap();
        assert!(synced.content.contains("enabled"));
        assert!(synced.content.contains("mode"));
        assert!(!synced.content.contains("hidden"));
        let merged = dynamic_settings_content_for_pull(&synced.content, Some(r#"{"token":"local-hidden","localOnly":1}"#));
        assert!(merged.contains("enabled"));
        assert!(merged.contains("local-hidden"));
        assert!(merged.contains("localOnly"));
        let _ = std::fs::remove_dir_all(&root);
    }

    fn sync_payload(entries: &[(&str, &str)]) -> SyncPayload {
        SyncPayload {
            format_version: 1,
            files: entries
                .iter()
                .map(|(name, content)| SyncPayloadFile {
                    name: (*name).into(),
                    content: (*content).into(),
                })
                .collect(),
        }
    }

    #[test]
    fn json_storage_and_plugin_settings_merge_keys() {
        let local = r#"{"alpha":1,"nested":{"local":true},"items":["a"]}"#;
        let remote = r#"{"beta":2,"nested":{"remote":true},"items":["a","b"]}"#;
        let merged = merge_file_content("storage__demo.json", local, remote);
        let value: serde_json::Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(value["alpha"], 1);
        assert_eq!(value["beta"], 2);
        assert_eq!(value["nested"]["local"], true);
        assert_eq!(value["nested"]["remote"], true);
        assert_eq!(value["items"], serde_json::json!(["a", "b"]));
        let css = merge_file_content("themes__demo.css", "local", "remote");
        assert_eq!(css, "local");
    }

    #[test]
    fn three_way_json_merge_uses_the_unchanged_side_per_key() {
        let baseline = sync_payload(&[(
            "storage__demo.json",
            r#"{"localChange":"old","remoteChange":"old","both":"base","nested":{"local":"old","remote":"old"},"arr":["base"],"deleteLocal":"x","deleteRemote":"x","localEdit":"base","remoteEdit":"base"}"#,
        )]);
        let local = sync_payload(&[(
            "storage__demo.json",
            r#"{"localChange":"new-local","remoteChange":"old","both":"local","nested":{"local":"new-local","remote":"old"},"arr":["base","local"],"deleteRemote":"x","localEdit":"local"}"#,
        )]);
        let remote = sync_payload(&[(
            "storage__demo.json",
            r#"{"localChange":"old","remoteChange":"new-remote","both":"remote","nested":{"local":"old","remote":"new-remote"},"arr":["base","remote"],"deleteLocal":"x","remoteEdit":"remote"}"#,
        )]);
        let merged = three_way_merge_payloads(local, remote, baseline);
        let value: serde_json::Value = serde_json::from_str(
            &merged.files.iter().find(|f| f.name == "storage__demo.json").unwrap().content,
        )
        .unwrap();
        assert_eq!(value["localChange"], "new-local");
        assert_eq!(value["remoteChange"], "new-remote");
        assert_eq!(value["both"], "local");
        assert_eq!(value["nested"]["local"], "new-local");
        assert_eq!(value["nested"]["remote"], "new-remote");
        assert_eq!(value["arr"], serde_json::json!(["base", "local", "remote"]));
        assert!(value.get("deleteLocal").is_none());
        assert!(value.get("deleteRemote").is_none());
        assert_eq!(value["localEdit"], "local");
        assert_eq!(value["remoteEdit"], "remote");
    }

    #[test]
    fn three_way_merge_propagates_deletions_and_preserves_edits() {
        let baseline = sync_payload(&[
            ("config.json", "{}"),
            ("themes__gone-remote.css", "same"),
            ("themes__gone-local.css", "same"),
            ("themes__edited-local.css", "base"),
        ]);
        let local = sync_payload(&[
            ("config.json", "{}"),
            ("themes__gone-remote.css", "same"),
            ("themes__edited-local.css", "edited"),
        ]);
        let remote = sync_payload(&[
            ("config.json", "{}"),
            ("themes__gone-local.css", "same"),
        ]);
        let merged = three_way_merge_payloads(local, remote, baseline);
        assert!(!merged.files.iter().any(|f| f.name == "themes__gone-remote.css"));
        assert!(!merged.files.iter().any(|f| f.name == "themes__gone-local.css"));
        let edited = merged
            .files
            .iter()
            .find(|f| f.name == "themes__edited-local.css")
            .unwrap();
        assert_eq!(edited.content, "edited");
    }

    #[test]
    fn three_way_merge_accepts_remote_changes_and_keeps_core_files() {
        let baseline = sync_payload(&[
            ("config.json", "{}"),
            ("quickcss.css", "base"),
            ("themes__remote-edit.css", "base"),
        ]);
        let local = sync_payload(&[
            ("config.json", "{}"),
            ("quickcss.css", "base"),
            ("themes__remote-edit.css", "base"),
        ]);
        let remote = sync_payload(&[("themes__remote-edit.css", "edited")]);
        let merged = three_way_merge_payloads(local, remote, baseline);
        assert!(merged.files.iter().any(|f| f.name == "config.json"));
        assert!(merged.files.iter().any(|f| f.name == "quickcss.css"));
        let edited = merged
            .files
            .iter()
            .find(|f| f.name == "themes__remote-edit.css")
            .unwrap();
        assert_eq!(edited.content, "edited");
    }

    #[test]
    fn sync_baseline_roundtrips() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-cloud-test-baseline-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let payload = sync_payload(&[("themes__a.css", "css")]);
        store_sync_baseline(&root, &payload);
        let loaded = load_sync_baseline(&root).unwrap();
        assert_eq!(loaded.files.len(), 1);
        assert_eq!(loaded.files[0].name, "themes__a.css");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn snapshot_and_prune_cover_managed_files() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-cloud-test-prune-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("themes")).unwrap();
        std::fs::write(root.join("themes/local.css"), "body{}").unwrap();
        std::fs::write(root.join("quickcss.css"), "quick").unwrap();
        snapshot_sync_files(&root);
        assert_eq!(
            std::fs::read_to_string(root.join("cloud-pre-pull-backup/themes__local.css")).unwrap(),
            "body{}"
        );
        prune_stale_local_files(&root, &[]);
        assert!(!root.join("themes/local.css").exists());
        assert!(root.join("quickcss.css").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn key_storage_state_reflects_key_file_marker() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-cloud-test-key-state-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        assert_eq!(key_storage_state(&root), "missing");
        std::fs::write(root.join("cloud-key.hex"), "abcd").unwrap();
        assert_eq!(key_storage_state(&root), "plaintext-file");
        std::fs::write(root.join("cloud-key.hex"), "keychain:abcd").unwrap();
        assert_eq!(key_storage_state(&root), "macos-keychain");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_keychain_roundtrip_uses_config_root_account() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-cloud-keychain-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let key = [7u8; 32];
        let key_path = root.join("cloud-key.hex");
        assert!(keychain_store_key(&key_path, &key));
        let encoded = encode_key_file(&key_path, &key).unwrap();
        assert!(encoded.starts_with("keychain:"));
        assert_eq!(decode_key_file(&encoded).unwrap(), key.to_vec());
        let _ = security_framework::passwords::delete_generic_password(
            "Phoenix Patcher Cloud Sync",
            &keychain_account(&key_path),
        );
        let _ = std::fs::remove_dir_all(&root);
    }

}
