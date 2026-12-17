//! Shared updater core for Ashwing: checks GitHub Releases for a newer
//! version, downloads release assets and stages them for installation. Uses the
//! system `curl` so it stays dependency-light and behaves the same on Linux,
//! Windows and macOS.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const RELEASE_REPO: &str = "cmdr-chara/ashwing";

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("curl failed: {0}")]
    Curl(String),
    #[error("invalid release metadata: {0}")]
    Metadata(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("checksum mismatch for {0}")]
    Checksum(String),
    #[error("asset not found: {0}")]
    MissingAsset(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Release {
    pub tag_name: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    #[serde(default)]
    pub browser_download_url: String,
    /// API asset endpoint; unlike the browser URL it accepts token auth, which
    /// private repositories require.
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub size: u64,
}

/// Result of comparing the running build against the latest release.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateStatus {
    pub current: String,
    pub latest: String,
    pub update_available: bool,
    pub published_at: String,
    pub notes: String,
    pub checked_at: String,
}

fn curl(args: &[&str], max_secs: u32, token: Option<&str>) -> Result<Vec<u8>, UpdateError> {
    phoenix_plugin_runtime::system_curl::curl_bytes(args, max_secs, token)
        .map_err(UpdateError::Curl)
}

pub fn curl_text(url: &str, max_secs: u32, token: Option<&str>) -> Result<String, UpdateError> {
    let bytes = curl(
        &[
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: phoenix-patcher-updater",
            url,
        ],
        max_secs,
        token,
    )?;
    String::from_utf8(bytes).map_err(|e| UpdateError::Metadata(e.to_string()))
}

pub fn fetch_latest_release(repo: &str, token: Option<&str>) -> Result<Release, UpdateError> {
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let text = curl_text(&url, 30, token)?;
    serde_json::from_str(&text).map_err(|e| UpdateError::Metadata(e.to_string()))
}

/// Parses `1.2.3` or `v1.2.3` (suffixes after `-` ignored) into a comparable tuple.
pub fn parse_version(version: &str) -> Option<(u64, u64, u64)> {
    let v = version.trim().trim_start_matches('v');
    let v = v.split('-').next()?;
    let mut parts = v.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

/// Recent releases for the Changelog page, newest first.
pub fn fetch_releases(
    repo: &str,
    token: Option<&str>,
    count: usize,
) -> Result<Vec<Release>, UpdateError> {
    let url = format!("https://api.github.com/repos/{repo}/releases?per_page={count}");
    let text = curl_text(&url, 30, token)?;
    serde_json::from_str(&text).map_err(|e| UpdateError::Metadata(e.to_string()))
}

fn write_text_atomic(path: &Path, content: &str) {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    if std::fs::write(&tmp, content).is_ok() {
        if std::fs::rename(&tmp, path).is_err() {
            if std::fs::copy(&tmp, path).is_ok() {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }
}

/// Cache of rendered changelog entries shared with the settings page.
pub fn changelog_cache_path(config_root: &Path) -> PathBuf {
    config_root.join("changelog-cache.json")
}

pub fn load_changelog_cache(config_root: &Path) -> Vec<Release> {
    std::fs::read_to_string(changelog_cache_path(config_root))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn store_changelog_cache(config_root: &Path, releases: &[Release]) {
    if let Ok(raw) = serde_json::to_string_pretty(releases) {
        write_text_atomic(&changelog_cache_path(config_root), &raw);
    }
}

pub fn check(current: &str, repo: &str, token: Option<&str>) -> Result<UpdateStatus, UpdateError> {
    let release = fetch_latest_release(repo, token)?;
    Ok(UpdateStatus {
        current: current.to_string(),
        latest: release.tag_name.trim_start_matches('v').to_string(),
        update_available: is_newer(&release.tag_name, current),
        published_at: release.published_at,
        notes: release.body.lines().take(6).collect::<Vec<_>>().join("\n"),
        checked_at: unix_now().to_string(),
    })
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `linux-x86_64`, `windows-x86_64` or `macos-aarch64` style target triplets used
/// in release asset names.
pub fn platform_target() -> String {
    let os = if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };
    let arch = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    };
    format!("{os}-{arch}")
}

fn release_file_name(binary: &str, target: &str) -> String {
    let ext = if target.starts_with("windows") {
        if binary == "phoenix-patcher" {
            ".exe"
        } else {
            ".dll"
        }
    } else if binary == "libphoenix_mod_loader" {
        if target.starts_with("macos") { ".dylib" } else { ".so" }
    } else {
        ""
    };
    format!("{binary}-{target}{ext}")
}

pub fn asset_names() -> [String; 2] {
    let target = platform_target();
    [
        release_file_name("phoenix-patcher", &target),
        release_file_name("libphoenix_mod_loader", &target),
    ]
}

fn validate_download_url(url: &str) -> Result<(), UpdateError> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(UpdateError::Metadata("download URL must use https".into()));
    };
    let host = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .split('@')
        .last()
        .unwrap_or_default()
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let allowed = host == "github.com"
        || host == "api.github.com"
        || host.ends_with(".githubusercontent.com");
    if allowed {
        Ok(())
    } else {
        Err(UpdateError::Metadata(format!(
            "download URL host is not an approved GitHub host: {host}"
        )))
    }
}

/// Downloads a release asset through the API endpoint with an octet-stream accept
/// header, falling back to the browser URL when the API one is missing.
pub fn download_asset(
    asset: &ReleaseAsset,
    dest: &Path,
    max_secs: u32,
    token: Option<&str>,
) -> Result<(), UpdateError> {
    let tmp = dest.with_extension("part");
    let url = if asset.url.is_empty() {
        asset.browser_download_url.clone()
    } else {
        asset.url.clone()
    };
    validate_download_url(&url)?;
    let bytes = curl(
        &["-H", "Accept: application/octet-stream", &url],
        max_secs,
        token,
    )?;
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, dest)?;
    Ok(())
}

pub fn download(
    url: &str,
    dest: &Path,
    max_secs: u32,
    token: Option<&str>,
) -> Result<(), UpdateError> {
    let tmp = dest.with_extension("part");
    validate_download_url(url)?;
    let bytes = curl(&[url], max_secs, token)?;
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, dest)?;
    Ok(())
}

pub fn sha256_file(path: &Path) -> Result<String, UpdateError> {
    use sha2::Digest;
    let bytes = std::fs::read(path)?;
    Ok(hex_encode(&sha2::Sha256::digest(&bytes)))
}

fn parse_sha256_sidecar(raw: &str, asset_name: &str) -> Result<String, UpdateError> {
    let expect = raw
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string();
    if expect.len() != 64 || !expect.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(UpdateError::Metadata(format!(
            "malformed sha256 sidecar for {asset_name}"
        )));
    }
    Ok(expect)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Where update downloads are staged before being applied.
pub fn staging_dir(config_root: &Path) -> PathBuf {
    config_root.join("update")
}

/// Downloads the two release binaries plus their `.sha256` sidecars into the
/// staging directory. Returns the local file names of the staged binaries.
pub fn download_release(
    release: &Release,
    config_root: &Path,
    token: Option<&str>,
) -> Result<Vec<PathBuf>, UpdateError> {
    let dir = staging_dir(config_root);
    std::fs::create_dir_all(&dir)?;
    let mut staged = Vec::new();
    for wanted in asset_names() {
        let asset = release
            .assets
            .iter()
            .find(|a| a.name == wanted)
            .ok_or_else(|| UpdateError::MissingAsset(wanted.clone()))?;
        let dest = dir.join(&asset.name);
        let unverified = dir.join(format!("{}.unverified", asset.name));
        let _ = std::fs::remove_file(&unverified);
        download_asset(asset, &unverified, 300, token)?;
        let sum_asset = release
            .assets
            .iter()
            .find(|a| a.name == format!("{}.sha256", asset.name))
            .ok_or_else(|| UpdateError::MissingAsset(format!("{}.sha256", asset.name)))?;
        let sum_path = dir.join(&sum_asset.name);
        let sum_unverified = dir.join(format!("{}.unverified", sum_asset.name));
        let _ = std::fs::remove_file(&sum_unverified);
        if let Err(err) = download_asset(sum_asset, &sum_unverified, 60, token) {
            let _ = std::fs::remove_file(&unverified);
            return Err(err);
        }
        let expect = parse_sha256_sidecar(&std::fs::read_to_string(&sum_unverified)?, &asset.name)?;
        if sha256_file(&unverified)? != expect {
            let _ = std::fs::remove_file(&unverified);
            let _ = std::fs::remove_file(&sum_unverified);
            return Err(UpdateError::Checksum(asset.name.clone()));
        }
        let _ = std::fs::remove_file(&dest);
        let _ = std::fs::remove_file(&sum_path);
        std::fs::rename(&unverified, &dest)?;
        std::fs::rename(&sum_unverified, &sum_path)?;
        staged.push(dest);
    }
    Ok(staged)
}

/// The binaries the updater replaces live next to the running executable.
/// The CLI always installs under its canonical name: when the updater runs
/// inside the injected loader dll, `current_exe` is the HOST process (e.g.
/// DiscordCore.exe), and using its file name would overwrite the host binary
/// with the CLI — this happened live on 2026-12-17 and bricked the install
/// until DiscordCore.old was restored.
pub fn install_targets() -> Result<Vec<(String, PathBuf)>, UpdateError> {
    let exe = std::env::current_exe()?;
    let Some(dir) = exe.parent() else {
        return Err(UpdateError::Metadata("current exe has no parent".into()));
    };
    #[cfg(windows)]
    let cli_name = "phoenix-patcher.exe";
    #[cfg(not(windows))]
    let cli_name = "phoenix-patcher";
    #[cfg(windows)]
    let loader_name = "phoenix_mod_loader.dll";
    #[cfg(target_os = "macos")]
    let loader_name = "libphoenix_mod_loader.dylib";
    #[cfg(all(unix, not(target_os = "macos")))]
    let loader_name = "libphoenix_mod_loader.so";
    Ok(vec![
        ("phoenix-patcher".into(), dir.join(cli_name)),
        ("libphoenix_mod_loader".into(), dir.join(loader_name)),
    ])
}

/// Copies staged binaries over the installed ones (same filesystem rename swap).
/// The loader is injected into already-running processes, so the update only takes
/// effect on the next Phoenix launch; the CLI itself should be re-invoked.
fn apply_one(staged: &Path, target: &Path) -> Result<(), UpdateError> {
    let backup = target.with_extension("old");
    if cfg!(windows) {
        // Windows forbids deleting a running exe/loaded dll but allows renaming
        // it inside the same volume, so move the old binary aside first.
        let _ = std::fs::remove_file(&backup);
        // The CLI may never have been installed next to the host (first update
        // from inside the injected dll): renaming a missing target fails with
        // os error 2 and must not abort the apply.
        if target.is_file() {
            std::fs::rename(target, &backup)?;
        }
        std::fs::copy(staged, target)?;
    } else {
        let _ = std::fs::copy(target, &backup);
        // Replacing a running binary with O_TRUNC fails with ETXTBSY on Linux, so
        // unlink the path first; the running process keeps its original inode.
        let _ = std::fs::remove_file(target);
        std::fs::copy(staged, target)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o755));
    }
    Ok(())
}

pub fn apply_staged(config_root: &Path) -> Result<Vec<PathBuf>, UpdateError> {
    let dir = staging_dir(config_root);
    let targets = install_targets()?;
    let target_tag = platform_target();
    let mut applied: Vec<PathBuf> = Vec::new();
    for (binary, target) in targets {
        let staged = dir.join(release_file_name(&binary, &target_tag));
        if !staged.is_file() {
            for installed in &applied {
                let _ = restore_backup(installed);
            }
            return Err(UpdateError::MissingAsset(staged.display().to_string()));
        }
        let staged_name = staged
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| binary.clone());
        let sidecar = dir.join(format!("{staged_name}.sha256"));
        let expect = parse_sha256_sidecar(&std::fs::read_to_string(&sidecar)?, &staged_name)?;
        if sha256_file(&staged)? != expect {
            for installed in &applied {
                let _ = restore_backup(installed);
            }
            return Err(UpdateError::Checksum(staged_name));
        }
        if let Err(err) = apply_one(&staged, &target) {
            for installed in &applied {
                let _ = restore_backup(installed);
            }
            return Err(err);
        }
        applied.push(target);
    }
    Ok(applied)
}


fn restore_backup(target: &Path) -> Result<bool, UpdateError> {
    let backup = target.with_extension("old");
    if !backup.is_file() {
        return Ok(false);
    }
    let staged = target.with_extension("rollback-tmp");
    let _ = std::fs::remove_file(&staged);
    std::fs::copy(&backup, &staged)?;
    if cfg!(windows) {
        let aside = target.with_extension("rollback-replaced");
        let _ = std::fs::remove_file(&aside);
        if target.exists() {
            std::fs::rename(target, &aside)?;
        }
        std::fs::rename(&staged, target)?;
    } else {
        let _ = std::fs::remove_file(target);
        std::fs::rename(&staged, target)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o755));
    }
    Ok(true)
}

/// Restores every `*.old` backup written by the last successful apply. Keeps the
/// backups in place so rollback can be repeated if the first restart is interrupted.
pub fn rollback_install() -> Result<Vec<PathBuf>, UpdateError> {
    let mut restored = Vec::new();
    for (_, target) in install_targets()? {
        if restore_backup(&target)? {
            restored.push(target);
        }
    }
    if restored.is_empty() {
        return Err(UpdateError::MissingAsset("no updater backups (*.old)".into()));
    }
    Ok(restored)
}

/// On-disk state shared between the CLI and the settings-page rendering inside the
/// loader, so the Updater page reflects real progress.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateState {
    #[serde(default)]
    pub phase: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub status: Option<UpdateStatus>,
}

pub fn state_path(config_root: &Path) -> PathBuf {
    config_root.join("update-state.json")
}

pub fn load_state(config_root: &Path) -> UpdateState {
    std::fs::read_to_string(state_path(config_root))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn store_state(config_root: &Path, state: &UpdateState) {
    if let Ok(raw) = serde_json::to_string_pretty(state) {
        let path = state_path(config_root);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        write_text_atomic(&path, &raw);
    }
}

/// Resolves the GitHub token: `PHOENIX_GITHUB_TOKEN` wins, otherwise the
/// `github_token` field of the runtime config file.
pub fn resolve_token(config_root: &Path) -> Option<String> {
    if let Ok(token) = std::env::var("PHOENIX_GITHUB_TOKEN")
        && !token.is_empty()
    {
        return Some(token);
    }
    phoenix_plugin_runtime::config::load_config(config_root)
        .ok()
        .map(|cfg| cfg.github_token)
        .filter(|t| !t.is_empty())
}

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parsing() {
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("0.10.0-beta"), Some((0, 10, 0)));
        assert_eq!(parse_version("2"), Some((2, 0, 0)));
        assert_eq!(parse_version("abc"), None);
    }

    #[test]
    fn version_compare() {
        assert!(is_newer("v0.2.0", "0.1.0"));
        assert!(!is_newer("v0.1.0", "0.1.0"));
        assert!(is_newer("1.0.0", "0.99.99"));
    }

    #[test]
    fn release_file_names_are_platform_correct() {
        assert_eq!(
            release_file_name("phoenix-patcher", "linux-x86_64"),
            "phoenix-patcher-linux-x86_64"
        );
        assert_eq!(
            release_file_name("libphoenix_mod_loader", "linux-x86_64"),
            "libphoenix_mod_loader-linux-x86_64.so"
        );
        assert_eq!(
            release_file_name("phoenix-patcher", "macos-aarch64"),
            "phoenix-patcher-macos-aarch64"
        );
        assert_eq!(
            release_file_name("libphoenix_mod_loader", "macos-aarch64"),
            "libphoenix_mod_loader-macos-aarch64.dylib"
        );
        assert_eq!(
            release_file_name("phoenix-patcher", "windows-x86_64"),
            "phoenix-patcher-windows-x86_64.exe"
        );
        assert_eq!(
            release_file_name("libphoenix_mod_loader", "windows-x86_64"),
            "libphoenix_mod_loader-windows-x86_64.dll"
        );
    }

    #[test]
    fn sha256_sidecar_validation() {
        let valid = format!("{}  binary.exe\n", "a".repeat(64));
        assert_eq!(
            parse_sha256_sidecar(&valid, "binary.exe").unwrap(),
            "a".repeat(64)
        );
        assert!(parse_sha256_sidecar("not-a-hash", "binary.exe").is_err());
        assert!(parse_sha256_sidecar("", "binary.exe").is_err());
        assert!(parse_sha256_sidecar(&"g".repeat(64), "binary.exe").is_err());
    }

    #[test]
    fn download_url_allowlist_blocks_non_github_hosts() {
        assert!(validate_download_url("https://api.github.com/repos/a/b/releases/assets/1").is_ok());
        assert!(validate_download_url("https://github.com/a/b/releases/download/x/y").is_ok());
        assert!(validate_download_url("https://objects.githubusercontent.com/asset").is_ok());
        assert!(validate_download_url("https://evil.example/asset").is_err());
        assert!(validate_download_url("http://github.com/a").is_err());
    }



    #[test]
    fn apply_one_writes_backup_before_replacing() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-updater-apply-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let staged = dir.join("staged");
        let target = dir.join("target");
        std::fs::write(&staged, b"new").unwrap();
        std::fs::write(&target, b"old").unwrap();
        apply_one(&staged, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert_eq!(std::fs::read(target.with_extension("old")).unwrap(), b"old");
        assert!(restore_backup(&target).unwrap());
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_restores_backup_and_keeps_it() {
        let dir = std::env::temp_dir().join(format!("phoenix-updater-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("phoenix-patcher");
        std::fs::write(&target, b"bad").unwrap();
        std::fs::write(target.with_extension("old"), b"good").unwrap();
        assert!(restore_backup(&target).unwrap());
        assert_eq!(std::fs::read(&target).unwrap(), b"good");
        assert_eq!(std::fs::read(target.with_extension("old")).unwrap(), b"good");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn asset_names_match_this_platform() {
        let [cli, loader] = asset_names();
        let target = platform_target();
        assert!(cli.contains(&target));
        assert!(loader.contains(&target));
        if cfg!(windows) {
            assert!(cli.ends_with(".exe"));
            assert!(loader.ends_with(".dll"));
        } else if cfg!(target_os = "macos") {
            assert!(!cli.ends_with(".exe"));
            assert!(loader.ends_with(".dylib"));
        } else {
            assert!(!cli.ends_with(".exe"));
            assert!(loader.ends_with(".so"));
        }
    }
}
