use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::config::{ConfigError, atomic_write, load_config};

pub const BACKUP_FORMAT_VERSION: u32 = 1;
pub const BACKUP_DIR: &str = "backup";
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum BackupError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported backup format version {0}")]
    UnsupportedVersion(u32),
    #[error("backup checksum mismatch for {0}")]
    Checksum(String),
    #[error("unsafe backup path {0}")]
    UnsafePath(String),
    #[error("backup file not found: {0}")]
    NotFound(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct BackupOptions {
    pub config: bool,
    pub plugin_settings: bool,
    pub themes: bool,
    pub quickcss: bool,
    pub storage: bool,
    pub profiles: bool,
}

impl Default for BackupOptions {
    fn default() -> Self {
        Self {
            config: true,
            plugin_settings: true,
            themes: true,
            quickcss: true,
            storage: true,
            profiles: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupFile {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub encoding: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupArchive {
    pub format_version: u32,
    pub created_at: u64,
    pub patcher_version: String,
    pub options: BackupOptions,
    pub files: Vec<BackupFile>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupPreview {
    pub format_version: u32,
    pub created_at: u64,
    pub patcher_version: String,
    pub files: usize,
    pub bytes: u64,
    pub paths: Vec<String>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(input: &str) -> Result<Vec<u8>, BackupError> {
    if input.len() % 2 != 0 {
        return Err(BackupError::Checksum("odd hex length".into()));
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    let bytes = input.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| BackupError::Checksum("invalid hex".into()))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| BackupError::Checksum("invalid hex".into()))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn safe_relative(path: &str) -> Result<PathBuf, BackupError> {
    let rel = Path::new(path);
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(BackupError::UnsafePath(path.into()));
    }
    Ok(rel.to_path_buf())
}

fn push_file(
    files: &mut Vec<BackupFile>,
    root: &Path,
    absolute: &Path,
    relative: &str,
) -> Result<(), BackupError> {
    safe_relative(relative)?;
    let Ok(meta) = std::fs::metadata(absolute) else {
        return Ok(());
    };
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return Ok(());
    }
    let bytes = std::fs::read(absolute)?;
    let (encoding, content) = match String::from_utf8(bytes.clone()) {
        Ok(text) => ("utf8".to_string(), text),
        Err(_) => ("hex".to_string(), hex_encode(&bytes)),
    };
    files.push(BackupFile {
        path: relative.into(),
        sha256: sha256_hex(&bytes),
        size: bytes.len() as u64,
        encoding,
        content,
    });
    let _ = root;
    Ok(())
}

fn collect_dir(
    files: &mut Vec<BackupFile>,
    root: &Path,
    dir: &Path,
    prefix: &str,
    extensions: &[&str],
) -> Result<(), BackupError> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            collect_dir(files, root, &path, &format!("{prefix}{name}/"), extensions)?;
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !extensions.iter().any(|ext| name.ends_with(ext)) {
            continue;
        }
        push_file(files, root, &path, &format!("{prefix}{name}"))?;
    }
    Ok(())
}

fn config_backup_file(
    root: &Path,
    options: BackupOptions,
) -> Result<Option<BackupFile>, BackupError> {
    if !options.config {
        return Ok(None);
    }
    let cfg = load_config(root)?.sanitized_clone();
    let mut value = serde_json::to_value(cfg)?;
    if !options.plugin_settings
        && let Some(obj) = value.as_object_mut()
    {
        obj.remove("plugin_settings");
        obj.remove("disabled_plugins");
        obj.remove("favorite_plugins");
    }
    let text = serde_json::to_string_pretty(&value)?;
    let bytes = text.as_bytes();
    Ok(Some(BackupFile {
        path: "config.json".into(),
        sha256: sha256_hex(bytes),
        size: bytes.len() as u64,
        encoding: "utf8".into(),
        content: text,
    }))
}

pub fn build_archive(
    config_root: &Path,
    options: BackupOptions,
) -> Result<BackupArchive, BackupError> {
    let mut files = Vec::new();
    if let Some(file) = config_backup_file(config_root, options)? {
        files.push(file);
    }
    if options.quickcss {
        push_file(
            &mut files,
            config_root,
            &config_root.join("quickcss.css"),
            "quickcss.css",
        )?;
    }
    if options.themes {
        collect_dir(
            &mut files,
            config_root,
            &config_root.join("themes"),
            "themes/",
            &[".css"],
        )?;
    }
    if options.plugin_settings {
        collect_dir(
            &mut files,
            config_root,
            &config_root.join("plugin-settings"),
            "plugin-settings/",
            &[".json"],
        )?;
    }
    if options.storage {
        collect_dir(
            &mut files,
            config_root,
            &config_root.join("storage"),
            "storage/",
            &[".json"],
        )?;
        push_file(
            &mut files,
            config_root,
            &config_root.join("scheduler.json"),
            "scheduler.json",
        )?;
    }
    if options.profiles {
        collect_dir(
            &mut files,
            config_root,
            &config_root.join("profiles"),
            "profiles/",
            &[".json"],
        )?;
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(BackupArchive {
        format_version: BACKUP_FORMAT_VERSION,
        created_at: now_secs(),
        patcher_version: env!("CARGO_PKG_VERSION").into(),
        options,
        files,
    })
}

pub fn export_backup(config_root: &Path, options: BackupOptions) -> Result<PathBuf, BackupError> {
    let archive = build_archive(config_root, options)?;
    let dir = config_root.join(BACKUP_DIR);
    std::fs::create_dir_all(&dir)?;
    let mut path = dir.join(format!("phoenix-backup-{}.json", archive.created_at));
    for suffix in 1..100 {
        if !path.exists() {
            break;
        }
        path = dir.join(format!("phoenix-backup-{}-{suffix:02}.json", archive.created_at));
    }
    let raw = serde_json::to_string_pretty(&archive)?;
    atomic_write(&path, &raw)?;
    Ok(path)
}

pub fn read_archive(path: &Path) -> Result<BackupArchive, BackupError> {
    if !path.is_file() {
        return Err(BackupError::NotFound(path.display().to_string()));
    }
    let raw = std::fs::read_to_string(path)?;
    let archive: BackupArchive = serde_json::from_str(&raw)?;
    if archive.format_version != BACKUP_FORMAT_VERSION {
        return Err(BackupError::UnsupportedVersion(archive.format_version));
    }
    validate_archive(&archive)?;
    Ok(archive)
}

pub fn validate_archive(archive: &BackupArchive) -> Result<(), BackupError> {
    for file in &archive.files {
        safe_relative(&file.path)?;
        let bytes = if file.encoding == "utf8" {
            file.content.clone().into_bytes()
        } else if file.encoding == "hex" {
            hex_decode(&file.content)?
        } else {
            return Err(BackupError::Checksum(format!(
                "unknown encoding for {}",
                file.path
            )));
        };
        if bytes.len() as u64 != file.size || sha256_hex(&bytes) != file.sha256 {
            return Err(BackupError::Checksum(file.path.clone()));
        }
    }
    Ok(())
}

pub fn preview_archive(path: &Path) -> Result<BackupPreview, BackupError> {
    let archive = read_archive(path)?;
    Ok(BackupPreview {
        format_version: archive.format_version,
        created_at: archive.created_at,
        patcher_version: archive.patcher_version,
        bytes: archive.files.iter().map(|f| f.size).sum(),
        files: archive.files.len(),
        paths: archive.files.iter().map(|f| f.path.clone()).collect(),
    })
}

fn file_bytes(file: &BackupFile) -> Result<Vec<u8>, BackupError> {
    if file.encoding == "utf8" {
        Ok(file.content.clone().into_bytes())
    } else {
        hex_decode(&file.content)
    }
}

fn remove_managed_paths(config_root: &Path) {
    for rel in ["quickcss.css", "scheduler.json", "themes", "plugin-settings", "storage", "profiles"] {
        let path = config_root.join(rel);
        if path.is_dir() {
            let _ = std::fs::remove_dir_all(path);
        } else if path.is_file() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Restores a validated archive. `replace=true` removes managed theme/settings/storage/profile
/// content and the local scheduler queue first; `false` merges and leaves unrelated
/// existing files untouched. A full
/// pre-restore backup is always written into `backup/` before the first mutation.
pub fn restore_backup(
    config_root: &Path,
    archive_path: &Path,
    replace: bool,
) -> Result<BackupPreview, BackupError> {
    let archive = read_archive(archive_path)?;
    let _safety = export_backup(config_root, BackupOptions::default())?;
    if replace {
        remove_managed_paths(config_root);
    }
    for file in &archive.files {
        let rel = safe_relative(&file.path)?;
        let target = config_root.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = file_bytes(file)?;
        let tmp = target.with_extension("restore.tmp");
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, &target)?;
    }
    preview_archive(archive_path)
}

pub fn list_backups(config_root: &Path) -> Vec<PathBuf> {
    let mut backups: Vec<PathBuf> = std::fs::read_dir(config_root.join(BACKUP_DIR))
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("phoenix-backup-") && n.ends_with(".json"))
                })
                .collect()
        })
        .unwrap_or_default();
    backups.sort();
    backups
}

pub fn prune_backups(config_root: &Path, keep: usize) -> usize {
    let backups = list_backups(config_root);
    let remove_count = backups.len().saturating_sub(keep);
    let mut removed = 0;
    for path in backups.into_iter().take(remove_count) {
        if std::fs::remove_file(path).is_ok() {
            removed += 1;
        }
    }
    removed
}

pub fn latest_backup(config_root: &Path) -> Option<PathBuf> {
    list_backups(config_root).pop()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RuntimeConfig, save_config};

    #[test]
    fn backup_roundtrip_restores_files() {
        let root = std::env::temp_dir().join(format!("phoenix-backup-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        save_config(&root, &RuntimeConfig::default()).unwrap();
        std::fs::create_dir_all(root.join("themes")).unwrap();
        std::fs::write(root.join("themes/test.css"), ":root{}").unwrap();
        std::fs::create_dir_all(root.join("storage")).unwrap();
        std::fs::write(root.join("storage/a.json"), "{\"x\":1}").unwrap();
        std::fs::create_dir_all(root.join("plugin-settings")).unwrap();
        std::fs::write(root.join("plugin-settings/demo.json"), "{\"enabled\":true}").unwrap();
        std::fs::write(root.join("scheduler.json"), "[]").unwrap();
        let backup = export_backup(&root, BackupOptions::default()).unwrap();
        std::fs::write(root.join("themes/test.css"), "changed").unwrap();
        std::fs::write(root.join("scheduler.json"), "changed").unwrap();
        restore_backup(&root, &backup, true).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("themes/test.css")).unwrap(),
            ":root{}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("storage/a.json")).unwrap(),
            "{\"x\":1}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("plugin-settings/demo.json")).unwrap(),
            "{\"enabled\":true}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("scheduler.json")).unwrap(),
            "[]"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn simultaneous_exports_do_not_overwrite_each_other() {
        let root = std::env::temp_dir().join(format!("phoenix-backup-collision-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        save_config(&root, &RuntimeConfig::default()).unwrap();
        let first = export_backup(&root, BackupOptions::default()).unwrap();
        let second = export_backup(&root, BackupOptions::default()).unwrap();
        assert_ne!(first, second);
        assert!(first.is_file() && second.is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn prune_backups_keeps_newest_archives() {
        let root = std::env::temp_dir().join(format!("phoenix-backup-prune-test-{}", std::process::id()));
        let dir = root.join(BACKUP_DIR);
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&dir).unwrap();
        for stamp in 1..=4 {
            std::fs::write(dir.join(format!("phoenix-backup-{stamp}.json")), "{}").unwrap();
        }
        std::fs::write(dir.join("other.json"), "{}").unwrap();
        assert_eq!(prune_backups(&root, 2), 2);
        let remaining: Vec<_> = list_backups(&root)
            .iter()
            .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string))
            .collect();
        assert_eq!(remaining, vec!["phoenix-backup-3.json", "phoenix-backup-4.json"]);
        assert!(dir.join("other.json").is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn selective_backup_omits_disabled_sections() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-backup-selective-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        save_config(&root, &RuntimeConfig::default()).unwrap();
        std::fs::create_dir_all(root.join("themes")).unwrap();
        std::fs::write(root.join("themes/test.css"), ":root{}").unwrap();
        std::fs::write(root.join("quickcss.css"), ":root{}").unwrap();
        let archive = build_archive(
            &root,
            BackupOptions {
                config: true,
                plugin_settings: false,
                themes: false,
                quickcss: true,
                storage: false,
                profiles: false,
            },
        )
        .unwrap();
        let paths: Vec<&str> = archive.files.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.contains(&"config.json"));
        assert!(paths.contains(&"quickcss.css"));
        assert!(!paths.iter().any(|p| p.starts_with("themes/")));
        let config_file = archive
            .files
            .iter()
            .find(|f| f.path == "config.json")
            .unwrap();
        let config: serde_json::Value = serde_json::from_str(&config_file.content).unwrap();
        assert!(config.get("plugin_settings").is_none());
        assert!(config.get("disabled_plugins").is_none());
        assert!(config.get("favorite_plugins").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn checksum_is_enforced() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-backup-corrupt-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        save_config(&root, &RuntimeConfig::default()).unwrap();
        let backup = export_backup(&root, BackupOptions::default()).unwrap();
        let mut archive = read_archive(&backup).unwrap();
        archive.files[0].content.push_str("corrupt");
        let raw = serde_json::to_string_pretty(&archive).unwrap();
        std::fs::write(&backup, raw).unwrap();
        assert!(read_archive(&backup).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
