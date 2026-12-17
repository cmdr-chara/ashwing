use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const CONFIG_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("config I/O error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("config JSON error at {path}: {source}")]
    Json {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("config validation error: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub disabled_plugins: Vec<String>,
    /// Plugins explicitly switched on. This is separate from `disabled_plugins`
    /// because a manifest can declare `"enabled": false` as its default.
    #[serde(default)]
    pub enabled_plugins: Vec<String>,
    #[serde(default)]
    pub plugin_settings: BTreeMap<String, serde_json::Value>,
    #[serde(default = "default_ipc_addr")]
    pub ipc_addr: String,
    #[serde(default = "default_proxy_addr")]
    pub proxy_addr: String,
    /// Optional GitHub token used for private release assets and Gist cloud sync.
/// Kept plaintext only in memory; Windows writes use DPAPI where available.
    #[serde(default)]
    pub github_token: String,
    /// Gist id backing the cloud sync once one has been created.
    #[serde(default)]
    pub cloud_gist_id: String,
    /// Active local profile. `default` is always available and cannot be deleted.
    #[serde(default = "default_profile")]
    pub active_profile: String,
    #[serde(default)]
    pub favorite_plugins: Vec<String>,
    #[serde(default)]
    pub favorite_themes: Vec<String>,
    /// Patcher-wide settings owned by the settings engine rather than by one plugin.
    /// Values are keyed by stable ids (`quickcss`, `notifications.enabled`, ...).
    #[serde(default)]
    pub patcher_settings: BTreeMap<String, serde_json::Value>,
    /// UI language (`en` or `it`). On Windows, an unset choice follows the UI locale.
    #[serde(default = "default_language")]
    pub language: String,
    /// Update channel preference. Only channels returned by the release source are used.
    #[serde(default = "default_update_channel")]
    pub update_channel: String,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            disabled_plugins: Vec::new(),
            enabled_plugins: Vec::new(),
            plugin_settings: BTreeMap::new(),
            ipc_addr: default_ipc_addr(),
            proxy_addr: default_proxy_addr(),
            github_token: String::new(),
            cloud_gist_id: String::new(),
            active_profile: default_profile(),
            favorite_plugins: Vec::new(),
            favorite_themes: Vec::new(),
            patcher_settings: BTreeMap::new(),
            language: default_language(),
            update_channel: default_update_channel(),
        }
    }
}

fn default_schema_version() -> u32 {
    CONFIG_SCHEMA_VERSION
}

fn default_profile() -> String {
    "default".to_string()
}

#[cfg(any(windows, test))]
fn language_for_locale(locale: &str) -> &'static str {
    let primary = locale.split('-').next().unwrap_or_default();
    crate::localization::Language::parse(primary).code()
}

#[cfg(windows)]
fn default_language() -> String {
    // Settings may be read on every frame. Resolve the Windows UI locale once.
    static LANGUAGE: std::sync::LazyLock<&'static str> = std::sync::LazyLock::new(|| {
        language_for_locale(&sys_locale::get_locale().unwrap_or_default())
    });
    (*LANGUAGE).to_owned()
}

#[cfg(not(windows))]
fn default_language() -> String {
    crate::localization::DEFAULT_LANGUAGE.to_owned()
}

fn default_update_channel() -> String {
    "stable".to_string()
}

fn default_ipc_addr() -> String {
    "127.0.0.1:43910".to_string()
}

fn default_proxy_addr() -> String {
    "127.0.0.1:43911".to_string()
}

impl RuntimeConfig {
    pub fn is_enabled(&self, plugin_id: &str) -> bool {
        self.is_enabled_with_default(plugin_id, true)
    }

    pub fn is_enabled_with_default(&self, plugin_id: &str, default_enabled: bool) -> bool {
        if self.enabled_plugins.iter().any(|id| id == plugin_id) {
            return true;
        }
        if self.disabled_plugins.iter().any(|id| id == plugin_id) {
            return false;
        }
        default_enabled
    }

    pub fn set_enabled(&mut self, plugin_id: &str, enabled: bool) {
        self.disabled_plugins.retain(|id| id != plugin_id);
        self.enabled_plugins.retain(|id| id != plugin_id);
        if enabled {
            self.enabled_plugins.push(plugin_id.to_string());
            self.enabled_plugins.sort();
        } else {
            self.disabled_plugins.push(plugin_id.to_string());
            self.disabled_plugins.sort();
        }
    }

    pub fn settings_for(&self, plugin_id: &str) -> serde_json::Value {
        self.plugin_settings
            .get(plugin_id)
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}))
    }

    pub fn patcher_bool(&self, key: &str, default: bool) -> bool {
        self.patcher_settings
            .get(key)
            .and_then(|v| v.as_bool())
            .unwrap_or(default)
    }

    pub fn set_patcher_value(&mut self, key: &str, value: serde_json::Value) {
        self.patcher_settings.insert(key.to_string(), value);
    }

    /// Redacts values that must never appear in backups, exports, profiles or diagnostics.
    pub fn sanitized_clone(&self) -> Self {
        let mut out = self.clone();
        out.github_token.clear();
        out.cloud_gist_id.clear();
        for value in out.plugin_settings.values_mut() {
            redact_secret_values(value);
        }
        for value in out.patcher_settings.values_mut() {
            redact_secret_values(value);
        }
        out
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version == 0 || self.schema_version > CONFIG_SCHEMA_VERSION {
            return Err(ConfigError::Validation(format!(
                "unsupported schema version {}",
                self.schema_version
            )));
        }
        if self.ipc_addr.trim().is_empty() || self.ipc_addr.chars().any(char::is_control) {
            return Err(ConfigError::Validation("invalid ipc_addr".into()));
        }
        if self.proxy_addr.trim().is_empty() || self.proxy_addr.chars().any(char::is_control) {
            return Err(ConfigError::Validation("invalid proxy_addr".into()));
        }
        if self.active_profile.trim().is_empty()
            || !self
                .active_profile
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        {
            return Err(ConfigError::Validation("invalid active_profile".into()));
        }
        for id in self.disabled_plugins.iter().chain(self.enabled_plugins.iter()) {
            crate::manifest::validate_plugin_id(id)
                .map_err(|e| ConfigError::Validation(e.to_string()))?;
        }
        for (field, ids) in [
            ("disabled", &self.disabled_plugins),
            ("enabled", &self.enabled_plugins),
        ] {
            let mut unique = ids.clone();
            unique.sort();
            unique.dedup();
            if unique.len() != ids.len() {
                return Err(ConfigError::Validation(format!(
                    "duplicate {field} plugin ids"
                )));
            }
        }
        for id in self.plugin_settings.keys() {
            crate::manifest::validate_plugin_id(id)
                .map_err(|e| ConfigError::Validation(e.to_string()))?;
        }
        Ok(())
    }

    pub fn normalized(mut self) -> Self {
        if self.schema_version == 0 {
            self.schema_version = CONFIG_SCHEMA_VERSION;
        }
        self.disabled_plugins.sort();
        self.disabled_plugins.dedup();
        self.enabled_plugins.sort();
        self.enabled_plugins.dedup();
        self.favorite_plugins.sort();
        self.favorite_plugins.dedup();
        self.favorite_themes.sort();
        self.favorite_themes.dedup();
        if self.active_profile.is_empty() {
            self.active_profile = default_profile();
        }
        if self.language.is_empty() {
            self.language = default_language();
        }
        if self.update_channel.is_empty() {
            self.update_channel = default_update_channel();
        }
        self
    }
}

fn redact_secret_values(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                let lower = key.to_ascii_lowercase();
                if lower.contains("token") || lower.contains("secret") || lower.contains("password")
                {
                    *val = serde_json::Value::String("[redacted]".into());
                } else {
                    redact_secret_values(val);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_secret_values(item);
            }
        }
        _ => {}
    }
}

#[cfg(windows)]
pub fn protect_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptProtectData};

    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return None;
    }
    let protected =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe {
        let _ = LocalFree(output.pbData as _);
    }
    Some(protected)
}

#[cfg(windows)]
pub fn unprotect_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptUnprotectData};

    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return None;
    }
    let plain =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe {
        let _ = LocalFree(output.pbData as _);
    }
    Some(plain)
}

#[cfg(not(windows))]
pub fn protect_bytes(_bytes: &[u8]) -> Option<Vec<u8>> {
    None
}

#[cfg(not(windows))]
pub fn unprotect_bytes(_bytes: &[u8]) -> Option<Vec<u8>> {
    None
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>, ConfigError> {
    if input.len() % 2 != 0 {
        return Err(ConfigError::Validation("invalid hex length".into()));
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    for pair in input.as_bytes().chunks(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| ConfigError::Validation("invalid hex".into()))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| ConfigError::Validation("invalid hex".into()))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

#[cfg(target_os = "macos")]
fn keychain_secret_account(config_root: &Path) -> String {
    format!("github-token:{}", config_root.display())
}

#[cfg(target_os = "macos")]
pub(crate) fn keychain_secret_delete(config_root: &Path) {
    let _ = security_framework::passwords::delete_generic_password(
        "Phoenix Patcher Config",
        &keychain_secret_account(config_root),
    );
}

#[cfg(target_os = "macos")]
fn keychain_secret_store(config_root: &Path, secret: &str) -> bool {
    security_framework::passwords::set_generic_password(
        "Phoenix Patcher Config",
        &keychain_secret_account(config_root),
        secret.as_bytes(),
    )
    .is_ok()
}

#[cfg(target_os = "macos")]
fn keychain_secret_load(account: &str) -> Option<Vec<u8>> {
    security_framework::passwords::get_generic_password("Phoenix Patcher Config", account).ok()
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn keychain_secret_delete(_config_root: &Path) {}

#[cfg(not(target_os = "macos"))]
fn keychain_secret_store(_config_root: &Path, _secret: &str) -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
fn keychain_secret_load(_account: &str) -> Option<Vec<u8>> {
    None
}

/// Encodes a secret for local disk storage using the platform secret store
/// where one exists. Windows and macOS refuse plaintext fallback; Linux keeps
/// the input unchanged until secret-service integration exists.
pub fn protect_secret_for_disk_in_root_result(
    config_root: &Path,
    secret: &str,
) -> Result<String, ConfigError> {
    if secret.is_empty() {
        keychain_secret_delete(config_root);
        return Ok(String::new());
    }
    if keychain_secret_store(config_root, secret) {
        #[cfg(target_os = "macos")]
        {
            return Ok(format!(
                "keychain:{}",
                hex_encode(keychain_secret_account(config_root).as_bytes())
            ));
        }
    }
    if let Some(protected) = protect_bytes(secret.as_bytes()) {
        return Ok(format!("dpapi:{}", hex_encode(&protected)));
    }
    #[cfg(any(windows, target_os = "macos"))]
    {
        Err(ConfigError::Validation(
            "OS secret protection failed; refusing plaintext fallback".into(),
        ))
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        Ok(secret.to_string())
    }
}

pub fn protect_secret_for_disk_result(secret: &str) -> Result<String, ConfigError> {
    protect_secret_for_disk_in_root_result(&default_config_root(), secret)
}

fn decode_secret_from_disk(secret: &str) -> Result<String, ConfigError> {
    if let Some(encoded) = secret.strip_prefix("keychain:") {
        let account_bytes = hex_decode(encoded)?;
        let account = String::from_utf8(account_bytes)
            .map_err(|_| ConfigError::Validation("invalid keychain account".into()))?;
        let plain = keychain_secret_load(&account)
            .ok_or_else(|| ConfigError::Validation("Keychain secret unwrap failed".into()))?;
        return String::from_utf8(plain)
            .map_err(|_| ConfigError::Validation("Keychain secret is not UTF-8".into()));
    }
    if let Some(encoded) = secret.strip_prefix("dpapi:") {
        let protected = hex_decode(encoded)?;
        let plain = unprotect_bytes(&protected)
            .ok_or_else(|| ConfigError::Validation("DPAPI secret unwrap failed".into()))?;
        return String::from_utf8(plain)
            .map_err(|_| ConfigError::Validation("DPAPI secret is not UTF-8".into()));
    }
    Ok(secret.to_string())
}

pub fn default_config_root() -> PathBuf {
    if let Ok(dir) = std::env::var("PHOENIX_MOD_HOME")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("phoenix-patcher");
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        return PathBuf::from(home).join("Library/Application Support/phoenix-patcher");
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA")
            && !appdata.is_empty()
        {
            return PathBuf::from(appdata).join("phoenix-patcher");
        }
        let home = std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\Public".to_string());
        return PathBuf::from(home).join(r"AppData\Roaming\phoenix-patcher");
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        PathBuf::from(home).join(".config").join("phoenix-patcher")
    }
}

fn read_config_file(path: &Path) -> Result<RuntimeConfig, ConfigError> {
    let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let mut cfg: RuntimeConfig =
        serde_json::from_str(&raw).map_err(|source| ConfigError::Json {
            path: path.display().to_string(),
            source,
        })?;
    cfg.github_token = decode_secret_from_disk(&cfg.github_token).unwrap_or_default();
    let cfg = cfg.normalized();
    cfg.validate()?;
    Ok(cfg)
}

/// Loads `config.json`, migrating missing schema fields. If the primary file is
/// corrupted, falls back to the automatic pre-write backup. The corrupt file is
/// left in place for inspection; recovery never deletes user data.
pub fn load_config(config_root: &Path) -> Result<RuntimeConfig, ConfigError> {
    let path = config_root.join("config.json");
    if !path.exists() {
        return Ok(RuntimeConfig::default());
    }
    match read_config_file(&path) {
        Ok(cfg) => Ok(cfg),
        Err(primary_err) => {
            let backup = config_root.join("config.backup.json");
            if backup.is_file()
                && let Ok(cfg) = read_config_file(&backup)
            {
                return Ok(cfg);
            }
            Err(primary_err)
        }
    }
}

fn atomic_write_mode(path: &Path, contents: &str, private: bool) -> Result<(), ConfigError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "config".into());
    let tmp = path.with_file_name(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        unique
    ));
    let write_result = (|| {
        #[cfg(not(unix))]
        let _ = private;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).map_err(|source| ConfigError::Io {
            path: tmp.display().to_string(),
            source,
        })?;
        file.write_all(contents.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|source| ConfigError::Io {
                path: tmp.display().to_string(),
                source,
            })?;
        drop(file);
        fs::rename(&tmp, path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if let Some(parent) = path.parent()
            && let Ok(dir) = fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

/// Atomically writes a small text file through a sibling temporary file.
/// Callers that replace important user data should create their own backup first.
pub fn atomic_write(path: &Path, contents: &str) -> Result<(), ConfigError> {
    atomic_write_mode(path, contents, false)
}

/// Atomically writes a file that may contain credentials. On Unix the temporary
/// file is created owner-only before any bytes reach disk.
pub fn atomic_write_private(path: &Path, contents: &str) -> Result<(), ConfigError> {
    atomic_write_mode(path, contents, true)
}

fn config_for_disk(config_root: &Path, config: &RuntimeConfig) -> Result<RuntimeConfig, ConfigError> {
    let mut out = config.clone();
    out.github_token = protect_secret_for_disk_in_root_result(config_root, &out.github_token)?;
    Ok(out)
}

pub fn save_config(config_root: &Path, config: &RuntimeConfig) -> Result<(), ConfigError> {
    let config = config.clone().normalized();
    config.validate()?;
    fs::create_dir_all(config_root).map_err(|source| ConfigError::Io {
        path: config_root.display().to_string(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(config_root, fs::Permissions::from_mode(0o700));
    }
    let path = config_root.join("config.json");
    if path.is_file()
        && let Ok(existing) = read_config_file(&path)
        && let Ok(disk_existing) = config_for_disk(config_root, &existing)
        && let Ok(raw) = serde_json::to_string_pretty(&disk_existing)
    {
        let _ = atomic_write_private(&config_root.join("config.backup.json"), &raw);
    }
    let disk_config = config_for_disk(config_root, &config)?;
    let raw = serde_json::to_string_pretty(&disk_config).map_err(|source| {
        ConfigError::Json {
            path: path.display().to_string(),
            source,
        }
    })?;
    let result = atomic_write_private(&path, &raw);
    if result.is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_config_uses_initial_language_but_respects_saved_choice() {
        assert_eq!(language_for_locale("it-IT"), "it");
        assert_eq!(language_for_locale("it-CH"), "it");
        assert_eq!(language_for_locale("de-DE"), "en");
        assert_eq!(language_for_locale(""), "en");
        let legacy: RuntimeConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.language, RuntimeConfig::default().language);
        for language in ["en", "it"] {
            let config: RuntimeConfig =
                serde_json::from_value(serde_json::json!({"language": language})).unwrap();
            assert_eq!(config.normalized().language, language);
        }
    }

    #[test]
    fn corrupt_config_falls_back_to_backup() {
        let root = std::env::temp_dir().join(format!("phoenix-config-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("config.json"), "{broken").unwrap();
        fs::write(
            root.join("config.backup.json"),
            r#"{"schema_version":2,"disabled_plugins":["x"],"ipc_addr":"127.0.0.1:1","proxy_addr":"127.0.0.1:2","active_profile":"default","language":"en","update_channel":"stable"}"#,
        )
        .unwrap();
        let cfg = load_config(&root).unwrap();
        assert_eq!(cfg.disabled_plugins, vec!["x"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn github_token_is_protected_at_rest_where_os_secret_storage_exists() {
        let root =
            std::env::temp_dir().join(format!("phoenix-config-secret-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut cfg = RuntimeConfig::default();
        cfg.github_token = "fake-test-token".into();
        save_config(&root, &cfg).unwrap();
        let raw = fs::read_to_string(root.join("config.json")).unwrap();
        let loaded = load_config(&root).unwrap();
        assert_eq!(loaded.github_token, "fake-test-token");
        #[cfg(windows)]
        {
            assert!(raw.contains("dpapi:"));
            assert!(!raw.contains("fake-test-token"));
        }
        #[cfg(target_os = "macos")]
        {
            assert!(raw.contains("keychain:"));
            assert!(!raw.contains("fake-test-token"));
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        assert!(raw.contains("fake-test-token"));
        cfg.github_token.clear();
        save_config(&root, &cfg).unwrap();
        assert!(load_config(&root).unwrap().github_token.is_empty());
        keychain_secret_delete(&root);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn undecodable_protected_token_does_not_invalidate_config() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-config-bad-secret-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("config.json"),
            r#"{"schema_version":2,"github_token":"dpapi:not-hex","ipc_addr":"127.0.0.1:1","proxy_addr":"127.0.0.1:2","active_profile":"default","language":"en","update_channel":"stable"}"#,
        )
        .unwrap();
        let cfg = load_config(&root).unwrap();
        assert_eq!(cfg.github_token, "");
        assert_eq!(cfg.ipc_addr, "127.0.0.1:1");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn save_normalizes_and_writes_backup() {
        let root =
            std::env::temp_dir().join(format!("phoenix-config-save-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut cfg = RuntimeConfig::default();
        cfg.disabled_plugins = vec!["b".into(), "a".into(), "a".into()];
        save_config(&root, &cfg).unwrap();
        cfg.disabled_plugins = vec!["c".into()];
        save_config(&root, &cfg).unwrap();
        assert!(root.join("config.backup.json").is_file());
        let loaded = load_config(&root).unwrap();
        assert_eq!(loaded.disabled_plugins, vec!["c"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sanitized_config_redacts_secret_shapes() {
        let mut cfg = RuntimeConfig::default();
        cfg.github_token = "token".into();
        cfg.plugin_settings.insert(
            "x".into(),
            serde_json::json!({"token":"abc","nested":{"password":"pw"},"ok":1}),
        );
        let clean = cfg.sanitized_clone();
        assert!(clean.github_token.is_empty());
        assert_eq!(clean.plugin_settings["x"]["token"], "[redacted]");
        assert_eq!(
            clean.plugin_settings["x"]["nested"]["password"],
            "[redacted]"
        );
        assert_eq!(clean.plugin_settings["x"]["ok"], 1);
    }
}
