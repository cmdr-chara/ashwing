//! Crash-loop recovery: the launcher counts boot attempts and the loader
//! resets the count once the runtime finishes initializing. Two consecutive
//! boots that never complete flip the next launch into safe mode, where the
//! loader stays inert and the stock client comes up.

use std::path::Path;

use serde::{Deserialize, Serialize};

pub const SAFE_MODE_THRESHOLD: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BootState {
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub last_boot_unix: u64,
    /// Sticky safe-mode flag set once the crash threshold trips. Stays on
    /// until `phoenix-patcher recovery clear` so the user always gets a
    /// bootable client instead of a crash loop.
    #[serde(default)]
    pub latched: bool,
}

fn state_path(root: &Path) -> std::path::PathBuf {
    root.join("boot-state.json")
}

pub fn load_state(root: &Path) -> BootState {
    std::fs::read_to_string(state_path(root))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn store_state(root: &Path, state: &BootState) {
    if let Ok(json) = serde_json::to_string(state) {
        let path = state_path(root);
        let tmp = root.join(format!("boot-state.json.tmp-{}", std::process::id()));
        if std::fs::write(&tmp, json).is_ok()
            && std::fs::rename(&tmp, &path).is_err()
        {
            if std::fs::copy(&tmp, &path).is_ok() {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }
}

/// Stamps a new boot attempt and returns the count of consecutive attempts
/// that have not yet been marked complete.
pub fn record_boot_attempt(root: &Path) -> u32 {
    let mut state = load_state(root);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // A boot older than ten minutes that was never marked complete still
    // counts, but anything older is more likely an unclean shutdown of a
    // client that had been running fine.
    if now.saturating_sub(state.last_boot_unix) > 600 {
        state.attempts = 0;
    }
    state.attempts += 1;
    state.last_boot_unix = now;
    store_state(root, &state);
    state.attempts
}

/// The launcher's watchdog calls this once the client has stayed up past the
/// crash window; the boot counts as successful and the crash counter resets.
/// The recovery latch is only cleared manually, so a bootable client keeps
/// coming up in safe mode until the user asks for normal mode again.
pub fn mark_boot_ok(root: &Path) {
    let mut state = load_state(root);
    state.attempts = 0;
    store_state(root, &state);
}

/// Trips the sticky safe-mode latch.
pub fn latch_safe_mode(root: &Path) {
    let mut state = load_state(root);
    state.latched = true;
    store_state(root, &state);
}

/// `phoenix-patcher recovery clear`: back to normal mode with a fresh count.
pub fn clear(root: &Path) {
    store_state(root, &BootState::default());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_then_resets() {
        let dir = std::env::temp_dir().join(format!("phoenix-recovery-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(record_boot_attempt(&dir), 1);
        assert_eq!(record_boot_attempt(&dir), 2);
        mark_boot_ok(&dir);
        assert_eq!(load_state(&dir).attempts, 0);
        assert_eq!(record_boot_attempt(&dir), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn latch_survives_boot_ok() {
        let dir = std::env::temp_dir().join(format!("phoenix-recovery-latch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        latch_safe_mode(&dir);
        mark_boot_ok(&dir);
        assert!(load_state(&dir).latched);
        clear(&dir);
        assert!(!load_state(&dir).latched);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
