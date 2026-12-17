use std::path::PathBuf;

use serde::{Serialize, de::DeserializeOwned};

const CACHE_VERSION: u32 = 43;

use phoenix_plugin_runtime::config::default_config_root;

#[derive(serde::Deserialize)]
struct CacheEnvelope<T> {
    version: u32,
    exe_len: u64,
    exe_modified_secs: u64,
    exe_modified_nanos: u32,
    data: T,
}

#[derive(serde::Serialize)]
struct CacheEnvelopeRef<'a, T: Serialize> {
    version: u32,
    exe_len: u64,
    exe_modified_secs: u64,
    exe_modified_nanos: u32,
    data: &'a T,
}

fn exe_stamp() -> Option<(u64, u64, u32)> {
    let exe = std::env::current_exe().ok()?;
    let meta = std::fs::metadata(exe).ok()?;
    let modified = meta.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some((meta.len(), modified.as_secs(), modified.subsec_nanos()))
}

fn cache_path(name: &str) -> PathBuf {
    default_config_root().join("native-seams").join(name)
}

pub(crate) fn load<T: DeserializeOwned>(name: &str) -> Option<T> {
    let (exe_len, exe_modified_secs, exe_modified_nanos) = exe_stamp()?;
    let bytes = std::fs::read(cache_path(name)).ok()?;
    let cache: CacheEnvelope<T> = serde_json::from_slice(&bytes).ok()?;
    (cache.version == CACHE_VERSION
        && cache.exe_len == exe_len
        && cache.exe_modified_secs == exe_modified_secs
        && cache.exe_modified_nanos == exe_modified_nanos)
        .then_some(cache.data)
}

pub(crate) fn store<T: Serialize>(name: &str, data: &T) {
    let Some((exe_len, exe_modified_secs, exe_modified_nanos)) = exe_stamp() else {
        return;
    };
    let cache = CacheEnvelopeRef {
        version: CACHE_VERSION,
        exe_len,
        exe_modified_secs,
        exe_modified_nanos,
        data,
    };
    let path = cache_path(name);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_vec(&cache) {
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(tmp, path);
        }
    }
}
