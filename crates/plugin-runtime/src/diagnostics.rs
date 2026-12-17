use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::config::{ConfigError, RuntimeConfig, atomic_write, load_config};
use crate::manifest::discover_plugins;
use crate::notifications::{load_center, unread_count};
use crate::{HostStatus, PluginStatus};

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticsReport {
    pub patcher_version: String,
    pub discord_version: String,
    pub os: String,
    pub arch: String,
    pub config_root: String,
    pub config_schema_version: u32,
    pub config_valid: bool,
    pub config_issues: Vec<String>,
    pub active_profile: String,
    pub plugin_count: usize,
    pub enabled_plugins: usize,
    pub loaded_plugins: usize,
    pub failed_plugins: Vec<String>,
    pub theme_count: usize,
    pub notification_count: usize,
    pub unread_notifications: usize,
    pub runtime: Option<RuntimeDiagnostics>,
    pub memory_rss_bytes: Option<u64>,
    pub recent_errors: Vec<String>,
    pub capabilities: Vec<CapabilityStatus>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeDiagnostics {
    pub pid: u32,
    pub uptime_secs: u64,
    pub ipc_addr: String,
    pub active_panel: Option<String>,
    pub event_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CapabilityStatus {
    pub feature: String,
    pub supported: bool,
    pub detail: String,
}

fn sanitize_text(input: &str) -> String {
    let mut out = input.replace('\\', "/");
    if let Ok(home) = std::env::var("USERPROFILE") {
        out = out.replace(&home.replace('\\', "/"), "<home>");
    }
    if let Ok(home) = std::env::var("HOME") {
        out = out.replace(&home, "<home>");
    }
    let sensitive = [
        "authorization",
        "cookie",
        "token",
        "secret",
        "password",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "client_secret",
    ];
    if sensitive
        .iter()
        .any(|marker| out.to_ascii_lowercase().contains(marker))
    {
        out = out
            .lines()
            .map(|line| {
                let lower = line.to_ascii_lowercase();
                if sensitive.iter().any(|marker| lower.contains(marker)) {
                    "[redacted]"
                } else {
                    line
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
    }
    out.chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(1000)
        .collect()
}

#[cfg(windows)]
fn process_memory_rss_bytes() -> Option<u64> {
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let ok = unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    (ok != 0).then_some(counters.WorkingSetSize as u64)
}

#[cfg(target_os = "linux")]
fn process_memory_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmRSS:"))?;
    let kb = line.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    Some(kb * 1024)
}

#[cfg(target_os = "macos")]
fn process_memory_rss_bytes() -> Option<u64> {
    let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V4,
            &mut info as *mut libc::rusage_info_v4 as *mut libc::c_void as *mut libc::rusage_info_t,
        )
    };
    (ok == 0).then_some(info.ri_resident_size)
}

#[cfg(all(not(windows), not(target_os = "linux"), not(target_os = "macos")))]
fn process_memory_rss_bytes() -> Option<u64> {
    None
}

fn count_css_files(dir: &Path) -> usize {
    let mut count = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".css"))
            {
                count += 1;
            }
        }
    }
    count
}

pub fn collect_diagnostics(
    config_root: &Path,
    runtime: Option<&HostStatus>,
    plugins: &[PluginStatus],
    recent_logs: &[String],
) -> DiagnosticsReport {
    let (cfg, config_valid, issues) = match load_config(config_root) {
        Ok(cfg) => {
            let validation = cfg
                .validate()
                .err()
                .map(|e| vec![e.to_string()])
                .unwrap_or_default();
            (cfg, validation.is_empty(), validation)
        }
        Err(err) => (RuntimeConfig::default(), false, vec![err.to_string()]),
    };
    let discovered = discover_plugins(&config_root.join("plugins"));
    let failed_plugins: Vec<String> = plugins
        .iter()
        .filter(|p| p.error.is_some())
        .map(|p| format!("{}: {}", p.id, p.error.clone().unwrap_or_default()))
        .chain(
            discovered
                .iter()
                .filter_map(|item| item.as_ref().err().map(|e| e.to_string())),
        )
        .map(|s| sanitize_text(&s))
        .collect();
    let center = load_center(config_root);
    let mut recent_error_lines: Vec<&String> = recent_logs
        .iter()
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("error") || lower.contains("failed") || lower.contains("denied")
        })
        .collect();
    let recent_errors = if recent_error_lines.len() > 20 {
        recent_error_lines.split_off(recent_error_lines.len() - 20)
    } else {
        recent_error_lines
    }
    .into_iter()
    .map(|line| sanitize_text(line))
    .collect::<Vec<_>>();
    DiagnosticsReport {
        patcher_version: env!("CARGO_PKG_VERSION").into(),
        discord_version: std::env::var("PHOENIX_CLIENT_VERSION")
            .unwrap_or_else(|_| "unknown".into()),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        config_root: "<config>".into(),
        config_schema_version: cfg.schema_version,
        config_valid,
        config_issues: issues.iter().map(|issue| sanitize_text(issue)).collect(),
        active_profile: cfg.active_profile,
        plugin_count: discovered.len(),
        enabled_plugins: plugins.iter().filter(|p| p.enabled).count(),
        loaded_plugins: runtime
            .map(|r| r.loaded_plugins)
            .unwrap_or_else(|| plugins.iter().filter(|p| p.loaded).count()),
        failed_plugins,
        theme_count: count_css_files(&config_root.join("themes")),
        notification_count: center.notifications.len(),
        unread_notifications: unread_count(&center),
        runtime: runtime.map(|r| RuntimeDiagnostics {
            pid: r.pid,
            uptime_secs: r.uptime_secs,
            ipc_addr: r.ipc_addr.clone(),
            active_panel: r.active_panel.clone(),
            event_count: r.event_counts.len(),
        }),
        memory_rss_bytes: process_memory_rss_bytes(),
        recent_errors,
        capabilities: vec![
            CapabilityStatus {
                feature: "settings_pages".into(),
                supported: true,
                detail: "native settings seam; exact renderer depends on client build".into(),
            },
            CapabilityStatus {
                feature: "quickcss".into(),
                supported: true,
                detail: "colour-token mapping, full CSS selectors unsupported".into(),
            },
            CapabilityStatus {
                feature: "profiles".into(),
                supported: true,
                detail: "local profile capture/activation".into(),
            },
            CapabilityStatus {
                feature: "notifications".into(),
                supported: true,
                detail: "persistent notification center; native toasts unavailable".into(),
            },
        ],
    }
}

pub fn export_diagnostics(
    config_root: &Path,
    report: &DiagnosticsReport,
) -> Result<PathBuf, ConfigError> {
    let path = config_root.join("logs").join(format!(
        "diagnostics-{}.json",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    ));
    let raw = serde_json::to_string_pretty(report).map_err(|source| ConfigError::Json {
        path: path.display().to_string(),
        source,
    })?;
    atomic_write(&path, &raw)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::save_config;

    #[test]
    fn diagnostics_are_sanitized_and_exportable() {
        let root =
            std::env::temp_dir().join(format!("phoenix-diagnostics-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        save_config(&root, &RuntimeConfig::default()).unwrap();
        let report = collect_diagnostics(
            &root,
            None,
            &[],
            &["Authorization: Bearer super-secret-value".into()],
        );
        assert!(report.config_valid);
        assert!(
            report
                .recent_errors
                .iter()
                .all(|line| !line.contains("super-secret-value"))
        );
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        assert!(report.memory_rss_bytes.unwrap_or(0) > 0);
        let raw = serde_json::to_string(&report).unwrap();
        assert!(!raw.contains("authorization token"));
        let path = export_diagnostics(&root, &report).unwrap();
        assert!(path.is_file());
        let _ = std::fs::remove_dir_all(&root);
    }
}
