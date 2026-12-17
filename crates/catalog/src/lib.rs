//! Online plugin catalog: a JSON index in a GitHub repo, fetched over HTTPS
//! with curl like the updater, cached in the config root.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DEFAULT_REPO: &str = "cmdr-chara/phoenix-patcher";
pub const DEFAULT_BRANCH: &str = "determination";
pub const INDEX_PATH: &str = "catalog/index.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogPlugin {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    /// Directory inside the repo holding the plugin's files.
    pub path: String,
    /// Files to download from `path`, e.g. `plugin.json` and `index.js`.
    pub files: Vec<String>,
    /// Permissions the catalog entry declares for trust display and install
    /// verification. Missing means a legacy unverified entry.
    #[serde(default)]
    pub permissions: Option<Vec<String>>,
    /// Expected lowercase hex SHA-256 for each downloaded file. Legacy entries
    /// may omit it; new catalog entries should pin every file.
    #[serde(default)]
    pub sha256: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
    pub plugins: Vec<CatalogPlugin>,
}

fn raw_url(repo: &str, branch: &str, path: &str) -> String {
    format!("https://raw.githubusercontent.com/{repo}/{branch}/{path}")
}

pub fn fetch_catalog(repo: &str, branch: &str, token: Option<&str>) -> Result<Catalog, String> {
    let url = raw_url(repo, branch, INDEX_PATH);
    let text = phoenix_updater::curl_text(&url, 30, token).map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| format!("catalog index malformed: {e}"))
}

pub fn cache_path(config_root: &Path) -> PathBuf {
    config_root.join("catalog-cache.json")
}

pub fn load_cache(config_root: &Path) -> Option<Catalog> {
    let raw = std::fs::read_to_string(cache_path(config_root)).ok()?;
    serde_json::from_str(&raw).ok()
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

pub fn store_cache(config_root: &Path, catalog: &Catalog) {
    if let Ok(json) = serde_json::to_string_pretty(catalog) {
        write_text_atomic(&cache_path(config_root), &json);
    }
}

pub fn refresh(config_root: &Path, repo: &str, branch: &str, token: Option<&str>) -> Result<Catalog, String> {
    let catalog = fetch_catalog(repo, branch, token)?;
    store_cache(config_root, &catalog);
    Ok(catalog)
}

/// Loose semver compare: numeric dot-separated segments, missing parts are 0.
/// Returns true when `candidate` is strictly newer than `installed`.
pub fn is_newer(candidate: &str, installed: &str) -> bool {
    fn parts(v: &str) -> Vec<u64> {
        v.trim_start_matches('v')
            .split('.')
            .map(|s| s.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap_or(0))
            .collect()
    }
    let a = parts(candidate);
    let b = parts(installed);
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
}


fn valid_catalog_plugin_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

const MAX_ARCHIVE_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ARCHIVE_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
static INSTALL_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn install_unique() -> u64 {
    INSTALL_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn is_zip_package(plugin: &CatalogPlugin) -> bool {
    plugin.files.len() == 1 && plugin.files[0].ends_with(".zip")
}

fn copy_limited(reader: &mut impl std::io::Read, writer: &mut impl std::io::Write, limit: u64) -> Result<u64, String> {
    let mut total = 0u64;
    let mut buf = [0u8; 32 * 1024];
    loop {
        let read = reader
            .read(&mut buf)
            .map_err(|e| format!("archive read failed: {e}"))?;
        if read == 0 {
            return Ok(total);
        }
        total = total.saturating_add(read as u64);
        if total > limit {
            return Err("zip archive exceeds the plugin size limit".into());
        }
        writer
            .write_all(&buf[..read])
            .map_err(|e| format!("archive write failed: {e}"))?;
    }
}

fn extract_zip_package(archive_path: &Path, staging: &Path) -> Result<PathBuf, String> {
    let extracted = staging.join("extracted");
    std::fs::create_dir_all(&extracted)
        .map_err(|e| format!("cannot create {}: {e}", extracted.display()))?;
    let file = std::fs::File::open(archive_path)
        .map_err(|e| format!("cannot open zip package: {e}"))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| format!("zip package malformed: {e}"))?;
    let mut total = 0u64;
    for index in 0..archive.len() {
        let mut file = archive
            .by_index(index)
            .map_err(|e| format!("zip entry unreadable: {e}"))?;
        let Some(path) = file.enclosed_name() else {
            return Err(format!("unsafe zip entry '{}'", file.name()));
        };
        if path.components().any(|component| !matches!(component, std::path::Component::Normal(_))) {
            return Err(format!("unsafe zip entry '{}'", file.name()));
        }
        let target = extracted.join(&path);
        if file.is_dir() {
            std::fs::create_dir_all(&target)
                .map_err(|e| format!("cannot create zip directory {}: {e}", target.display()))?;
            continue;
        }
        if !file.is_file() {
            return Err(format!("unsupported zip entry '{}'", file.name()));
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        let mut out = std::fs::File::create(&target)
            .map_err(|e| format!("cannot extract {}: {e}", target.display()))?;
        let written = copy_limited(&mut file, &mut out, MAX_ARCHIVE_FILE_BYTES)?;
        total = total.saturating_add(written);
        if total > MAX_ARCHIVE_TOTAL_BYTES {
            return Err("zip package exceeds the total plugin size limit".into());
        }
    }
    if extracted.join("plugin.json").is_file() {
        return Ok(extracted);
    }
    let mut roots = Vec::new();
    for entry in std::fs::read_dir(&extracted).map_err(|e| format!("cannot scan zip package: {e}"))? {
        let entry = entry.map_err(|e| format!("cannot scan zip package: {e}"))?;
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
            && entry.path().join("plugin.json").is_file()
        {
            roots.push(entry.path());
        }
    }
    match roots.len() {
        1 => Ok(roots.remove(0)),
        0 => Err("zip package has no plugin.json at its root or one top-level directory".into()),
        _ => Err("zip package has multiple plugin roots".into()),
    }
}

fn copy_package_tree(source: &Path, dest: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dest).map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
    for entry in std::fs::read_dir(source).map_err(|e| format!("cannot scan {}: {e}", source.display()))? {
        let entry = entry.map_err(|e| format!("cannot scan {}: {e}", source.display()))?;
        let file_type = entry.file_type().map_err(|e| format!("cannot inspect {}: {e}", entry.path().display()))?;
        let target = dest.join(entry.file_name());
        if file_type.is_symlink() {
            return Err(format!("zip package contains unsupported symlink {}", entry.path().display()));
        }
        if file_type.is_dir() {
            copy_package_tree(&entry.path(), &target)?;
        } else if file_type.is_file() {
            std::fs::copy(entry.path(), &target)
                .map_err(|e| format!("cannot install {}: {e}", target.display()))?;
        }
    }
    Ok(())
}

fn replace_package_tree(source: &Path, plugins_dir: &Path, plugin_id: &str) -> Result<PathBuf, String> {
    let dest = plugins_dir.join(plugin_id);
    let unique = format!("{}-{}-{}", plugin_id, std::process::id(), install_unique());
    let ready = plugins_dir.join(format!(".ready-{unique}"));
    let backup = plugins_dir.join(format!(".backup-{unique}"));
    let _ = std::fs::remove_dir_all(&ready);
    let _ = std::fs::remove_dir_all(&backup);
    copy_package_tree(source, &ready)?;
    let had_dest = dest.exists();
    if had_dest {
        std::fs::rename(&dest, &backup).map_err(|e| {
            let _ = std::fs::remove_dir_all(&ready);
            format!("cannot move aside existing plugin {}: {e}", dest.display())
        })?;
    }
    if let Err(err) = std::fs::rename(&ready, &dest) {
        if had_dest {
            let _ = std::fs::rename(&backup, &dest);
        }
        let _ = std::fs::remove_dir_all(&ready);
        return Err(format!("cannot activate plugin {}: {err}", dest.display()));
    }
    let _ = std::fs::remove_dir_all(&backup);
    Ok(dest)
}

/// Downloads a catalog plugin into `<plugins_dir>/<id>/`. Entries may either
/// list individual files or a single `.zip` package containing the plugin at
/// the archive root or inside one top-level directory.
fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    if !src.is_dir() {
        return Err(format!("backup source {} is not a directory", src.display()));
    }
    std::fs::create_dir_all(dst).map_err(|e| format!("cannot create {}: {e}", dst.display()))?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())?.flatten() {
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_recursive(&path, &target)?;
        } else if path.is_file() {
            std::fs::copy(&path, &target)
                .map_err(|e| format!("cannot copy {}: {e}", path.display()))?;
        }
    }
    Ok(())
}

fn backup_dir(plugins_dir: &Path, id: &str) -> PathBuf {
    plugins_dir.join(".backups").join(id)
}

/// Downloads every file of a catalog plugin into `<plugins_dir>/<id>/`.
/// An existing installation is copied to `plugins/.backups/<id>` first; failed
/// downloads restore that copy and successful updates leave it available for rollback.
pub fn install(
    plugins_dir: &Path,
    repo: &str,
    branch: &str,
    plugin: &CatalogPlugin,
    token: Option<&str>,
) -> Result<PathBuf, String> {
    if !valid_catalog_plugin_id(&plugin.id) {
        return Err(format!("unsafe catalog plugin id '{}'", plugin.id));
    }
    if plugin.files.is_empty() {
        return Err(format!("catalog plugin '{}' lists no files", plugin.id));
    }
    let staging = plugins_dir.join(format!(".install-{}-{}-{}", plugin.id, std::process::id(), install_unique()));
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging)
        .map_err(|e| format!("cannot create {}: {e}", staging.display()))?;
    for file in &plugin.files {
        if file.contains("..") || file.starts_with('/') || file.contains('\\') {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(format!("unsafe file name '{file}' in catalog"));
        }
        let target = staging.join(file);
        if let Some(parent) = target.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let url = raw_url(repo, branch, &format!("{}/{file}", plugin.path));
        if let Err(err) = phoenix_updater::download(&url, &target, 60, token)
            .map_err(|e| format!("download of {file} failed: {e}"))
        {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(err);
        }
    }
    if let Err(err) = validate_checksums(&staging, plugin) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(err);
    }
    let result = if is_zip_package(plugin) {
        extract_zip_package(&staging.join(&plugin.files[0]), &staging)
    } else {
        Ok(staging.clone())
    };
    let result = result.and_then(|package_root| {
        validate_package(&package_root, plugin)?;
        let dest = plugins_dir.join(&plugin.id);
        if dest.is_dir() {
            let backup = backup_dir(plugins_dir, &plugin.id);
            let _ = std::fs::remove_dir_all(&backup);
            copy_dir_recursive(&dest, &backup)?;
        }
        replace_package_tree(&package_root, plugins_dir, &plugin.id)
    });
    let _ = std::fs::remove_dir_all(&staging);
    result
}

fn validate_checksums(dest: &Path, plugin: &CatalogPlugin) -> Result<(), String> {
    let Some(expected) = &plugin.sha256 else {
        return Err(format!("catalog plugin '{}' has no pinned SHA-256 hashes", plugin.id));
    };
    for file in &plugin.files {
        let Some(want) = expected.get(file) else {
            return Err(format!("catalog checksum missing for '{file}'"));
        };
        let got = phoenix_updater::sha256_file(&dest.join(file))
            .map_err(|e| format!("cannot checksum '{file}': {e}"))?;
        if !got.eq_ignore_ascii_case(want) {
            return Err(format!("checksum mismatch for '{file}'"));
        }
    }
    Ok(())
}

fn validate_package(dest: &Path, plugin: &CatalogPlugin) -> Result<(), String> {
    let raw = std::fs::read_to_string(dest.join("plugin.json"))
        .map_err(|e| format!("installed manifest unreadable: {e}"))?;
    let json: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("installed manifest malformed: {e}"))?;
    if json.get("id").and_then(|v| v.as_str()) != Some(plugin.id.as_str()) {
        return Err(format!(
            "id mismatch: catalog '{}', manifest '{}'",
            plugin.id,
            json.get("id").and_then(|v| v.as_str()).unwrap_or("<missing>")
        ));
    }
    let entry = json.get("entry").and_then(|v| v.as_str()).unwrap_or("index.js");
    if entry.contains("..") || entry.starts_with('/') || entry.contains('\\') || !dest.join(entry).is_file() {
        return Err(format!("manifest entry '{entry}' missing or unsafe"));
    }
    if let Some(expected) = &plugin.permissions {
        validate_permissions_json(&json, expected)?;
    }
    let discovered = phoenix_plugin_runtime::manifest::load_manifest(dest)
        .map_err(|e| format!("installed manifest rejected by runtime: {e}"))?;
    let issues = phoenix_plugin_runtime::manifest::validate_plugin_package(&discovered);
    if !issues.is_empty() {
        return Err(format!("installed package invalid: {}", issues.join("; ")));
    }
    for minimum in [
        discovered.manifest.min_patcher_version.trim(),
        discovered.manifest.min_phoenix.trim(),
    ] {
        if !minimum.is_empty()
            && !phoenix_plugin_runtime::manifest::version_at_least(env!("CARGO_PKG_VERSION"), minimum)
        {
            return Err(format!(
                "plugin requires Ashwing {minimum} or newer (current {})",
                env!("CARGO_PKG_VERSION")
            ));
        }
    }
    Ok(())
}

fn validate_permissions_json(json: &serde_json::Value, expected: &[String]) -> Result<(), String> {
    let mut actual: Vec<String> = json
        .get("permissions")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut expected = expected.to_vec();
    actual.sort();
    expected.sort();
    if actual != expected {
        return Err(format!(
            "permission mismatch: catalog declared [{}], manifest requests [{}]",
            expected.join(", "),
            actual.join(", ")
        ));
    }
    Ok(())
}

/// Restores the last pre-update copy of a catalog plugin. Returns false when no
/// backup exists.
pub fn rollback(plugins_dir: &Path, id: &str) -> Result<bool, String> {
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(format!("unsafe plugin id '{id}'"));
    }
    let backup = backup_dir(plugins_dir, id);
    if !backup.is_dir() {
        return Ok(false);
    }
    let dest = plugins_dir.join(id);
    let safety = plugins_dir.join(".backups").join(format!("{id}.pre-rollback"));
    let _ = std::fs::remove_dir_all(&safety);
    if dest.is_dir() {
        copy_dir_recursive(&dest, &safety)?;
        std::fs::remove_dir_all(&dest).map_err(|e| format!("cannot remove current plugin: {e}"))?;
    }
    copy_dir_recursive(&backup, &dest)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_index() {
        let json = r#"{"plugins":[{"id":"demo-mod","name":"Demo Mod","version":"1.0.0","description":"Demo","path":"catalog/plugins/demo-mod","files":["plugin.json","index.js"]}]}"#;
        let catalog: Catalog = serde_json::from_str(json).unwrap();
        assert_eq!(catalog.plugins.len(), 1);
        assert_eq!(catalog.plugins[0].id, "demo-mod");
    }

    #[test]
    fn version_compare() {
        assert!(is_newer("1.0.1", "1.0.0"));
        assert!(is_newer("2.0", "1.9.9"));
        assert!(is_newer("v1.2", "1.1.9"));
        assert!(!is_newer("1.0.0", "1.0.0"));
        assert!(!is_newer("1.0", "1.0.1"));
        assert!(!is_newer("0.9", "1.0"));
    }

    fn write_test_zip(path: &Path, entries: &[(&str, &str)]) {
        let file = std::fs::File::create(path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default();
        for (name, body) in entries {
            zip.start_file(*name, options).unwrap();
            use std::io::Write;
            zip.write_all(body.as_bytes()).unwrap();
        }
        zip.finish().unwrap();
    }

    #[test]
    fn zip_package_extracts_rooted_and_nested_plugins_safely() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-catalog-zip-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let archive = dir.join("plugin.zip");
        write_test_zip(
            &archive,
            &[
                ("nested/plugin.json", r#"{"id":"x","name":"x","version":"1","entry":"index.js"}"#),
                ("nested/index.js", "phoenix.log.info('x');"),
                ("nested/data/extra.txt", "extra"),
            ],
        );
        let staging = dir.join("staging");
        let root = extract_zip_package(&archive, &staging).unwrap();
        assert!(root.ends_with("nested"));
        assert!(root.join("data/extra.txt").is_file());
        let dest = dir.join("dest");
        copy_package_tree(&root, &dest).unwrap();
        assert!(dest.join("plugin.json").is_file());
        assert!(dest.join("data/extra.txt").is_file());

        let rooted = dir.join("rooted.zip");
        write_test_zip(
            &rooted,
            &[
                ("plugin.json", r#"{"id":"x","name":"x","version":"1","entry":"index.js"}"#),
                ("index.js", ""),
            ],
        );
        let root = extract_zip_package(&rooted, &dir.join("staging-root")).unwrap();
        assert!(root.join("plugin.json").is_file());

        let evil = dir.join("evil.zip");
        write_test_zip(&evil, &[("../evil.txt", "no")]);
        assert!(extract_zip_package(&evil, &dir.join("staging-evil")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shipped_index_entries_are_signed_complete_and_consistent() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let raw = std::fs::read_to_string(repo_root.join("catalog/index.json")).unwrap();
        let catalog: Catalog = serde_json::from_str(&raw).unwrap();
        assert!(catalog.plugins.len() >= 18);
        let mut ids = std::collections::HashSet::new();
        for plugin in &catalog.plugins {
            assert!(ids.insert(plugin.id.as_str()), "duplicate catalog id {}", plugin.id);
            assert!(valid_catalog_plugin_id(&plugin.id), "bad catalog id {}", plugin.id);
            let dir = repo_root.join(&plugin.path);
            assert!(dir.is_dir(), "{}: missing package directory", plugin.id);
            assert!(!plugin.files.is_empty(), "{}: no files", plugin.id);
            let hashes = plugin
                .sha256
                .as_ref()
                .unwrap_or_else(|| panic!("{}: missing SHA-256 pins", plugin.id));
            assert_eq!(hashes.len(), plugin.files.len(), "{}: incomplete SHA-256 pins", plugin.id);
            for file in &plugin.files {
                let path = dir.join(file);
                assert!(path.is_file(), "{}: missing {file}", plugin.id);
                let expected = hashes
                    .get(file)
                    .unwrap_or_else(|| panic!("{}: missing SHA-256 pin for {file}", plugin.id));
                assert_eq!(
                    &phoenix_updater::sha256_file(&path).unwrap(),
                    expected,
                    "{}: stale SHA-256 pin for {file}",
                    plugin.id
                );
            }
            let manifest: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(dir.join("plugin.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(manifest["id"].as_str().unwrap(), plugin.id);
            let declared = plugin
                .permissions
                .clone()
                .unwrap_or_else(|| panic!("{}: missing declared permissions", plugin.id));
            validate_permissions_json(&manifest, &declared).unwrap();
        }
    }

    #[test]
    fn validates_declared_permissions() {
        let dir = std::env::temp_dir().join(format!("phoenix-catalog-perm-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("plugin.json"),
            r#"{"id":"x","permissions":["gateway","storage"]}"#,
        )
        .unwrap();
        let json: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("plugin.json")).unwrap(),
        )
        .unwrap();
        validate_permissions_json(&json, &["storage".into(), "gateway".into()]).unwrap();
        assert!(validate_permissions_json(&json, &["gateway".into()]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn validates_checksums_and_package_identity() {
        let dir = std::env::temp_dir().join(format!("phoenix-catalog-sum-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("plugin.json"),
            r#"{"id":"x","name":"x","version":"1","entry":"index.js","permissions":["storage"]}"#,
        )
        .unwrap();
        std::fs::write(dir.join("index.js"), "phoenix.log.info('x');
").unwrap();
        let mut sha256 = BTreeMap::new();
        for file in ["plugin.json", "index.js"] {
            sha256.insert(
                file.to_string(),
                phoenix_updater::sha256_file(&dir.join(file)).unwrap(),
            );
        }
        let plugin = CatalogPlugin {
            id: "x".into(),
            name: "x".into(),
            version: "1".into(),
            description: String::new(),
            path: "p".into(),
            files: vec!["plugin.json".into(), "index.js".into()],
            permissions: Some(vec!["storage".into()]),
            sha256: Some(sha256),
        };
        validate_checksums(&dir, &plugin).unwrap();
        validate_package(&dir, &plugin).unwrap();
        let mut unsigned = plugin.clone();
        unsigned.sha256 = None;
        assert!(validate_checksums(&dir, &unsigned).is_err());
        std::fs::write(dir.join("index.js"), "changed
").unwrap();
        assert!(validate_checksums(&dir, &plugin).is_err());
        std::fs::write(
            dir.join("plugin.json"),
            r#"{"id":"x","name":"x","version":"1","entry":"index.js","permissions":["storage"],"min_patcher_version":"9999.0"}"#,
        )
        .unwrap();
        assert!(validate_package(&dir, &plugin).unwrap_err().contains("9999.0"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_restores_pre_update_copy_and_keeps_safety() {
        let dir = std::env::temp_dir().join(format!("phoenix-catalog-rollback-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let plugins = dir.join("plugins");
        std::fs::create_dir_all(plugins.join("demo")).unwrap();
        std::fs::create_dir_all(plugins.join(".backups/demo")).unwrap();
        std::fs::write(plugins.join("demo/index.js"), "new").unwrap();
        std::fs::write(plugins.join(".backups/demo/index.js"), "old").unwrap();
        assert!(rollback(&plugins, "demo").unwrap());
        assert_eq!(std::fs::read_to_string(plugins.join("demo/index.js")).unwrap(), "old");
        assert_eq!(
            std::fs::read_to_string(plugins.join(".backups/demo.pre-rollback/index.js")).unwrap(),
            "new"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_path_traversal() {
        let plugin = CatalogPlugin {
            id: "x".into(),
            name: "x".into(),
            version: "1".into(),
            description: String::new(),
            path: "p".into(),
            files: vec!["../evil".into()],
            permissions: None,
            sha256: None,
        };
        let dir = std::env::temp_dir().join("phoenix-catalog-test");
        assert!(install(&dir, "a/b", "main", &plugin, None).is_err());

        let mut evil_id = plugin.clone();
        evil_id.id = "../evil".into();
        evil_id.files = vec!["plugin.json".into()];
        assert!(install(&dir, "a/b", "main", &evil_id, None).is_err());
    }

    #[test]
    fn replace_package_tree_removes_stale_files_atomically() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-catalog-replace-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugins = root.join("plugins");
        let source = root.join("source");
        let dest = plugins.join("demo");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(source.join("plugin.json"), "{}").unwrap();
        std::fs::write(dest.join("stale.js"), "stale").unwrap();
        let installed = replace_package_tree(&source, &plugins, "demo").unwrap();
        assert_eq!(installed, dest);
        assert!(dest.join("plugin.json").is_file());
        assert!(!dest.join("stale.js").exists());
        assert!(std::fs::read_dir(&plugins).unwrap().all(|entry| {
            !entry.unwrap().file_name().to_string_lossy().starts_with(".backup-")
        }));
        let _ = std::fs::remove_dir_all(&root);
    }

}
