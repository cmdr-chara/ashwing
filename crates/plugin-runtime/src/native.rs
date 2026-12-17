use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use libloading::Library;
use sha2::{Digest, Sha256};

const MAX_CALL_OUTPUT: usize = 64 * 1024;

type InitExport = unsafe extern "C" fn() -> i32;
type UnloadExport = unsafe extern "C" fn();
type CallExport = unsafe extern "C" fn(*const u8, usize, *mut u8, usize) -> usize;

struct SendLibrary(Library);
unsafe impl Send for SendLibrary {}

struct NativeEntry {
    owner: String,
    library: SendLibrary,
}

#[derive(Default)]
struct NativeRegistry {
    next_id: u64,
    entries: HashMap<u64, NativeEntry>,
}

static REGISTRY: OnceLock<Mutex<NativeRegistry>> = OnceLock::new();

fn registry() -> &'static Mutex<NativeRegistry> {
    REGISTRY.get_or_init(|| Mutex::new(NativeRegistry {
        next_id: 1,
        entries: HashMap::new(),
    }))
}

fn safe_relative_path(root: &Path, relative: &str) -> Result<PathBuf, String> {
    let rel = Path::new(relative);
    if relative.is_empty()
        || rel.is_absolute()
        || rel.components().any(|part| matches!(part, Component::ParentDir))
        || relative.contains('\\')
    {
        return Err("native library path must be relative to the plugin directory".into());
    }
    let path = root.join(rel);
    if !path.is_file() {
        return Err(format!("native library '{}' not found", relative));
    }
    Ok(path)
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read native library: {e}"))?;
    Ok(hex_encode(&Sha256::digest(&bytes)))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 15) as usize] as char);
    }
    out
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Loads a plugin-bundled native library after verifying its SHA-256.
/// The library may export `int phoenix_native_init(void)`; a nonzero return
/// rejects the load. Libraries stay mapped for the process lifetime, but their
/// handles are removed when the owning plugin unloads.
pub fn load_library(owner: &str, root: &Path, relative: &str, sha256: &str) -> Result<u64, String> {
    if !valid_sha256(sha256) {
        return Err("native library SHA-256 must be 64 hexadecimal characters".into());
    }
    let path = safe_relative_path(root, relative)?;
    let actual = sha256_file(&path)?;
    if !actual.eq_ignore_ascii_case(sha256) {
        return Err("native library SHA-256 mismatch".into());
    }
    let library = unsafe { Library::new(&path) }.map_err(|e| format!("native load failed: {e}"))?;
    unsafe {
        if let Ok(init) = library.get::<InitExport>(b"phoenix_native_init") {
            let status = init();
            if status != 0 {
                return Err(format!("phoenix_native_init failed with status {status}"));
            }
        }
    }
    let mut registry = registry().lock().map_err(|_| "native registry poisoned".to_string())?;
    let id = registry.next_id;
    registry.next_id = registry.next_id.saturating_add(1);
    registry.entries.insert(
        id,
        NativeEntry {
            owner: owner.to_string(),
            library: SendLibrary(library),
        },
    );
    Ok(id)
}

/// Calls an exported native function with the ABI
/// `usize name(const u8 *arg, usize len, u8 *out, usize out_cap)`.
pub fn call_export(owner: &str, id: u64, name: &str, argument: &str) -> Result<Option<String>, String> {
    let registry = registry().lock().map_err(|_| "native registry poisoned".to_string())?;
    let Some(entry) = registry.entries.get(&id) else {
        return Err("native library handle not found".into());
    };
    if entry.owner != owner {
        return Err("native library belongs to another plugin".into());
    }
    if name.is_empty() || name.len() > 128 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err("invalid native export name".into());
    }
    let mut output = vec![0u8; MAX_CALL_OUTPUT];
    let written = unsafe {
        let export = entry
            .library
            .0
            .get::<CallExport>(name.as_bytes())
            .map_err(|e| format!("native export '{name}' not found: {e}"))?;
        export(argument.as_ptr(), argument.len(), output.as_mut_ptr(), output.len())
    };
    if written == usize::MAX {
        return Ok(None);
    }
    if written > output.len() {
        return Err(format!("native export '{name}' needs {written} output bytes (cap {MAX_CALL_OUTPUT})"));
    }
    output.truncate(written);
    Ok(Some(String::from_utf8_lossy(&output).into_owned()))
}

/// Handles the JSON native-module bridge request shared by the JavaScript and
/// WebAssembly host APIs. Permission checks stay in the owning engine.
pub fn request(owner: &str, root: &Path, raw: &str) -> String {
    let request: serde_json::Value = serde_json::from_str(raw).unwrap_or_else(|_| serde_json::json!({}));
    match request.get("op").and_then(|v| v.as_str()).unwrap_or_default() {
        "load" => {
            let path = request.get("path").and_then(|v| v.as_str()).unwrap_or_default();
            let sha256 = request.get("sha256").and_then(|v| v.as_str()).unwrap_or_default();
            match load_library(owner, root, path, sha256) {
                Ok(id) => serde_json::json!({ "id": id }).to_string(),
                Err(error) => serde_json::json!({ "error": error }).to_string(),
            }
        }
        "call" => {
            let id = request.get("id").and_then(|v| v.as_u64()).unwrap_or_default();
            let name = request.get("name").and_then(|v| v.as_str()).unwrap_or_default();
            let argument = request.get("argument").and_then(|v| v.as_str()).unwrap_or_default();
            match call_export(owner, id, name, argument) {
                Ok(value) => serde_json::json!({ "value": value }).to_string(),
                Err(error) => serde_json::json!({ "error": error }).to_string(),
            }
        }
        _ => serde_json::json!({ "error": "unknown native operation" }).to_string(),
    }
}

pub fn unload_owner(owner: &str) {
    let Ok(mut registry) = registry().lock() else {
        return;
    };
    let ids: Vec<u64> = registry
        .entries
        .iter()
        .filter_map(|(id, entry)| (entry.owner == owner).then_some(*id))
        .collect();
    for id in ids {
        let Some(entry) = registry.entries.remove(&id) else {
            continue;
        };
        unsafe {
            if let Ok(unload) = entry.library.0.get::<UnloadExport>(b"phoenix_native_unload") {
                unload();
            }
        }
        // Unloading a library that registered callbacks can crash the host. As
        // with other desktop plugin runtimes, keep the image mapped and only
        // invalidate Phoenix's handle.
        std::mem::forget(entry.library.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_paths_and_bad_checksums() {
        let root = std::env::temp_dir().join(format!("phoenix-native-test-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        assert!(load_library("x", &root, "../evil.dylib", &"0".repeat(64)).is_err());
        assert!(load_library("x", &root, "missing.dylib", &"0".repeat(64)).is_err());
        assert!(load_library("x", &root, "missing.dylib", "bad").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn loads_and_calls_a_real_native_library_when_cc_is_available() {
        let unique = format!(
            "phoenix-native-real-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&root).unwrap();
        let source = root.join("echo.c");
        std::fs::write(
            &source,
            r#"
#include <string.h>
int phoenix_native_init(void) { return 0; }
unsigned long echo(const unsigned char *arg, unsigned long len, unsigned char *out, unsigned long cap) {
    if (len >= cap) return cap + 1;
    memcpy(out, arg, len);
    return len;
}
"#,
        )
        .unwrap();
        #[cfg(target_os = "windows")]
        let library_name = "echo.dll";
        #[cfg(target_os = "macos")]
        let library_name = "echo.dylib";
        #[cfg(all(unix, not(target_os = "macos")))]
        let library_name = "echo.so";
        let library_path = root.join(library_name);
        let output = std::process::Command::new("cc")
            .arg(&source)
            .arg("-shared")
            .arg("-o")
            .arg(&library_path)
            .output();
        let Ok(output) = output else {
            let _ = std::fs::remove_dir_all(&root);
            return;
        };
        if !output.status.success() {
            eprintln!("cc unavailable for native ABI test: {}", String::from_utf8_lossy(&output.stderr));
            let _ = std::fs::remove_dir_all(&root);
            return;
        }
        let hash = sha256_file(&library_path).unwrap();
        let owner = format!("native-test-{}", std::process::id());
        let id = load_library(&owner, &root, library_name, &hash).unwrap();
        assert_eq!(
            call_export(&owner, id, "echo", "hello").unwrap(),
            Some("hello".to_string())
        );
        assert!(call_export("other-plugin", id, "echo", "hello").is_err());
        unload_owner(&owner);
        assert!(call_export(&owner, id, "echo", "hello").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

}
