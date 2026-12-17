use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{ConfigError, RuntimeConfig, atomic_write, load_config, save_config};

pub const PROFILES_DIR: &str = "profiles";
pub const DEFAULT_PROFILE: &str = "default";

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("invalid profile name '{0}'")]
    InvalidName(String),
    #[error("profile '{0}' not found")]
    NotFound(String),
    #[error("the default profile cannot be deleted")]
    DeleteDefault,
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub schema_version: u32,
    pub name: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub config: RuntimeConfig,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileSummary {
    pub name: String,
    pub active: bool,
    pub updated_at: u64,
    pub plugin_count: usize,
    pub theme_count: usize,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn validate_profile_name(name: &str) -> Result<(), ProfileError> {
    let valid = !name.is_empty()
        && name.len() <= 48
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    if valid {
        Ok(())
    } else {
        Err(ProfileError::InvalidName(name.into()))
    }
}

pub fn profiles_dir(config_root: &Path) -> PathBuf {
    config_root.join(PROFILES_DIR)
}

pub fn profile_path(config_root: &Path, name: &str) -> Result<PathBuf, ProfileError> {
    validate_profile_name(name)?;
    Ok(profiles_dir(config_root).join(format!("{name}.json")))
}

fn profile_config(config: &RuntimeConfig) -> RuntimeConfig {
    let mut cfg = config.sanitized_clone();
    cfg.active_profile.clear();
    cfg
}

pub fn capture_profile(config_root: &Path, name: &str) -> Result<Profile, ProfileError> {
    validate_profile_name(name)?;
    let cfg = load_config(config_root)?;
    let now = now_secs();
    let path = profile_path(config_root, name)?;
    let created = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Profile>(&raw).ok())
        .map(|p| p.created_at)
        .unwrap_or(now);
    let profile = Profile {
        schema_version: crate::config::CONFIG_SCHEMA_VERSION,
        name: name.into(),
        created_at: created,
        updated_at: now,
        config: profile_config(&cfg),
    };
    write_profile(config_root, &profile)?;
    Ok(profile)
}

pub fn write_profile(config_root: &Path, profile: &Profile) -> Result<(), ProfileError> {
    validate_profile_name(&profile.name)?;
    let raw = serde_json::to_string_pretty(profile)?;
    atomic_write(&profile_path(config_root, &profile.name)?, &raw)?;
    Ok(())
}

pub fn read_profile(config_root: &Path, name: &str) -> Result<Profile, ProfileError> {
    let path = profile_path(config_root, name)?;
    if !path.is_file() {
        if name == DEFAULT_PROFILE {
            return capture_profile(config_root, DEFAULT_PROFILE);
        }
        return Err(ProfileError::NotFound(name.into()));
    }
    let raw = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&raw)?)
}

pub fn list_profiles(config_root: &Path) -> Vec<ProfileSummary> {
    let active = load_config(config_root)
        .map(|c| c.active_profile)
        .unwrap_or_else(|_| DEFAULT_PROFILE.into());
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(profiles_dir(config_root)) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(profile) = serde_json::from_str::<Profile>(&raw) else {
                continue;
            };
            out.push(ProfileSummary {
                active: profile.name == active,
                plugin_count: profile.config.plugin_settings.len(),
                theme_count: profile.config.favorite_themes.len(),
                name: profile.name,
                updated_at: profile.updated_at,
            });
        }
    }
    if !out.iter().any(|p| p.name == DEFAULT_PROFILE) {
        out.push(ProfileSummary {
            name: DEFAULT_PROFILE.into(),
            active: active == DEFAULT_PROFILE,
            updated_at: 0,
            plugin_count: 0,
            theme_count: 0,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn activate_profile(config_root: &Path, name: &str) -> Result<(), ProfileError> {
    let profile = read_profile(config_root, name)?;
    let current = load_config(config_root)?;
    let mut next = profile.config.normalized();
    // Credentials and machine-specific service ids never travel inside profiles.
    next.github_token = current.github_token;
    next.cloud_gist_id = current.cloud_gist_id;
    next.active_profile = profile.name;
    save_config(config_root, &next)?;
    Ok(())
}

pub fn duplicate_profile(
    config_root: &Path,
    source: &str,
    target: &str,
) -> Result<Profile, ProfileError> {
    validate_profile_name(target)?;
    let mut profile = read_profile(config_root, source)?;
    profile.name = target.into();
    profile.created_at = now_secs();
    profile.updated_at = profile.created_at;
    write_profile(config_root, &profile)?;
    Ok(profile)
}

pub fn rename_profile(config_root: &Path, source: &str, target: &str) -> Result<(), ProfileError> {
    if source == DEFAULT_PROFILE {
        return Err(ProfileError::DeleteDefault);
    }
    let profile = read_profile(config_root, source)?;
    duplicate_profile(config_root, source, target)?;
    std::fs::remove_file(profile_path(config_root, source)?)?;
    if load_config(config_root)?.active_profile == source {
        let mut cfg = load_config(config_root)?;
        cfg.active_profile = target.into();
        save_config(config_root, &cfg)?;
    }
    drop(profile);
    Ok(())
}

pub fn delete_profile(config_root: &Path, name: &str) -> Result<(), ProfileError> {
    if name == DEFAULT_PROFILE {
        return Err(ProfileError::DeleteDefault);
    }
    let path = profile_path(config_root, name)?;
    if !path.is_file() {
        return Err(ProfileError::NotFound(name.into()));
    }
    std::fs::remove_file(path)?;
    if load_config(config_root)?.active_profile == name {
        let mut cfg = load_config(config_root)?;
        cfg.active_profile = DEFAULT_PROFILE.into();
        save_config(config_root, &cfg)?;
    }
    Ok(())
}

pub fn export_profile(
    config_root: &Path,
    name: &str,
    destination: &Path,
) -> Result<(), ProfileError> {
    let profile = read_profile(config_root, name)?;
    let raw = serde_json::to_string_pretty(&profile)?;
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(destination, raw)?;
    Ok(())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileImportSummary {
    pub imported: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
}

pub fn import_profile_directory(config_root: &Path, source_dir: &Path) -> Result<ProfileImportSummary, ProfileError> {
    let mut summary = ProfileImportSummary::default();
    for entry in std::fs::read_dir(source_dir)?.flatten() {
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("profile.json")
            .to_string();
        let parsed = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Profile>(&raw).ok());
        let Some(profile) = parsed else {
            summary.errors.push(format!("{name}: invalid profile json"));
            continue;
        };
        if profile.name == DEFAULT_PROFILE || profile_path(config_root, &profile.name).map(|p| p.exists()).unwrap_or(true) {
            summary.skipped += 1;
            continue;
        }
        match import_profile(config_root, &path, None) {
            Ok(_) => summary.imported += 1,
            Err(err) => summary.errors.push(format!("{name}: {err}")),
        }
    }
    Ok(summary)
}

pub fn import_profile(
    config_root: &Path,
    source: &Path,
    name: Option<&str>,
) -> Result<Profile, ProfileError> {
    let raw = std::fs::read_to_string(source)?;
    let mut profile: Profile = serde_json::from_str(&raw)?;
    if let Some(name) = name {
        profile.name = name.into();
    }
    validate_profile_name(&profile.name)?;
    profile.updated_at = now_secs();
    write_profile(config_root, &profile)?;
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::save_config;

    #[test]
    fn directory_import_skips_existing_default_and_bad_profiles() {
        let root = std::env::temp_dir().join(format!("phoenix-profile-import-dir-{}", std::process::id()));
        let staging = root.join("staging");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&staging).unwrap();
        capture_profile(&root, "existing").unwrap();
        let exported = root.join("exported.json");
        export_profile(&root, "existing", &exported).unwrap();
        std::fs::copy(&exported, staging.join("existing.json")).unwrap();
        let mut fresh: Profile = serde_json::from_str(&std::fs::read_to_string(&exported).unwrap()).unwrap();
        fresh.name = "fresh".into();
        std::fs::write(staging.join("fresh.json"), serde_json::to_string(&fresh).unwrap()).unwrap();
        fresh.name = DEFAULT_PROFILE.into();
        std::fs::write(staging.join("default.json"), serde_json::to_string(&fresh).unwrap()).unwrap();
        std::fs::write(staging.join("bad.json"), "{}").unwrap();
        let summary = import_profile_directory(&root, &staging).unwrap();
        assert_eq!(summary.imported, 1);
        assert_eq!(summary.skipped, 2);
        assert_eq!(summary.errors.len(), 1);
        assert!(profile_path(&root, "fresh").unwrap().is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rename_moves_profile_and_updates_active_profile() {
        let root =
            std::env::temp_dir().join(format!("phoenix-profiles-rename-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        capture_profile(&root, "work").unwrap();
        activate_profile(&root, "work").unwrap();
        rename_profile(&root, "work", "renamed").unwrap();
        assert!(list_profiles(&root).iter().any(|p| p.name == "renamed"));
        assert!(!list_profiles(&root).iter().any(|p| p.name == "work"));
        assert_eq!(load_config(&root).unwrap().active_profile, "renamed");
        assert!(rename_profile(&root, "renamed", "../bad").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn capture_activate_and_delete_profile() {
        let root =
            std::env::temp_dir().join(format!("phoenix-profiles-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut cfg = RuntimeConfig::default();
        cfg.github_token = "secret".into();
        cfg.set_enabled("alpha", false);
        save_config(&root, &cfg).unwrap();
        capture_profile(&root, "work").unwrap();
        cfg.set_enabled("alpha", true);
        save_config(&root, &cfg).unwrap();
        activate_profile(&root, "work").unwrap();
        let active = load_config(&root).unwrap();
        assert_eq!(active.active_profile, "work");
        assert!(!active.is_enabled("alpha"));
        assert_eq!(active.github_token, "secret");
        assert!(list_profiles(&root).iter().any(|p| p.name == "work"));
        delete_profile(&root, "work").unwrap();
        crate::config::keychain_secret_delete(&root);
        let _ = std::fs::remove_dir_all(&root);
    }
}
