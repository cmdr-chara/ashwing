mod css_theme;
mod element_rules;
mod gateway;
mod gateway_out;
#[cfg(unix)]
mod keys;
#[cfg(target_os = "macos")]
mod macos_keys;
#[cfg(target_os = "macos")]
mod macos_http1;
#[cfg(target_os = "macos")]
mod macos_mem;
#[cfg(target_os = "macos")]
mod macos_rest_incoming;
#[cfg(target_os = "macos")]
mod macos_ui;
mod mem;
mod native_ui;
mod ops;
mod ops_macos;
mod ws_probe;
mod send_hook;
mod composer_tap;
#[cfg(windows)]
mod toast;
mod elid_probe;
mod page_hook;
mod scan_cache;
mod settings_inject;

use std::panic::catch_unwind;
use std::sync::Once;
use std::thread;

use phoenix_plugin_runtime::RuntimeHandle;
use phoenix_plugin_runtime::config::default_config_root;
use phoenix_plugin_runtime::intercept::spawn_proxy_server;
use phoenix_plugin_runtime::ipc::spawn_ipc_server;
use phoenix_plugin_runtime::tap::{default_phoenix_log_path, spawn_log_tap};

static INIT: Once = Once::new();

#[cfg_attr(target_os = "linux", unsafe(link_section = ".init_array"))]
#[cfg_attr(target_os = "macos", unsafe(link_section = "__DATA,__mod_init_func"))]
#[used]
static CTOR: extern "C" fn() = on_library_load;

#[cfg(windows)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
    _module: *mut std::ffi::c_void,
    reason: u32,
    _reserved: *mut std::ffi::c_void,
) -> i32 {
    const DLL_PROCESS_ATTACH: u32 = 1;
    if reason == DLL_PROCESS_ATTACH {
        on_library_load();
    }
    1
}

extern "C" fn on_library_load() {
    let _ = catch_unwind(|| {
        INIT.call_once(|| {
            if std::env::var("PHOENIX_MOD_SAFE_MODE").ok().as_deref() == Some("1") {
                return;
            }
            if !should_attach_to_current_process() {
                return;
            }

            let disabled = |name: &str| {
                std::env::var(format!("PHOENIX_DISABLE_{name}")).ok().as_deref() == Some("1")
            };
            let settings_log = if disabled("SETTINGS") {
                "[settings] disabled by env".to_string()
            } else {
                catch_unwind(settings_inject::inject_user_settings_early)
                    .unwrap_or_else(|_| "[settings] panic caught during early injection".to_string())
            };
            let pages_log = if disabled("PAGES") {
                "[pages] disabled by env".to_string()
            } else {
                catch_unwind(|| match settings_inject::find_main_exe_base() {
                    Some(base) => page_hook::install(base),
                    None => "[pages] main executable base not found".to_string(),
                })
                .unwrap_or_else(|_| "[pages] panic caught while hooking page renderer".to_string())
            };
            let gateway_log = if disabled("GATEWAY") {
                "[gateway] disabled by env".to_string()
            } else {
                catch_unwind(gateway::install_logged)
                    .unwrap_or_else(|_| "[gateway] panic caught while hooking gateway".to_string())
            };
            // ws_probe must install before ops: it validates the jump table
            // in its pristine state, and ops rewrites the table entries.
            let probe_log = if disabled("WSPROBE") {
                "[ws-probe] disabled by env".to_string()
            } else {
                catch_unwind(ws_probe::install_logged)
                    .unwrap_or_else(|_| "[ws-probe] panic".to_string())
            };
            let ops_log = if disabled("OPS") {
                "[ops] disabled by env".to_string()
            } else {
                catch_unwind(ops::install_logged)
                    .unwrap_or_else(|_| "[ops] panic caught while hooking submit dispatcher".to_string())
            };
            let send_log = catch_unwind(send_hook::install_logged)
                .unwrap_or_else(|_| "[send-hook] panic".to_string());
            let tap_log = catch_unwind(composer_tap::install_logged)
                .unwrap_or_else(|_| "[composer-tap] panic".to_string());
            let gw_send_log = catch_unwind(gateway_out::install_logged)
                .unwrap_or_else(|_| "[gw-send] panic caught while hooking serializer".to_string());
            let elid_log = catch_unwind(elid_probe::install_logged)
                .unwrap_or_else(|_| "[elid] panic".to_string());
            let cfg = phoenix_plugin_runtime::config::load_config(&default_config_root())
                .unwrap_or_default();
            element_rules::set_enabled(native_ui::element_rules_enabled(&cfg));
            let enabled = native_ui::enabled_css();
            let rules_log = if disabled("RULES") {
                "[element-rules] disabled by env".to_string()
            } else {
                catch_unwind(|| match settings_inject::find_main_exe_base() {
                    Some(base) => element_rules::install(base, &enabled),
                    None => "[element-rules] main executable base not found".to_string(),
                })
                .unwrap_or_else(|_| "[element-rules] panic caught while installing element rules".to_string())
            };
            let themes_log = if disabled("THEMES") {
                "[themes] disabled by env".to_string()
            } else {
                catch_unwind(|| match settings_inject::find_main_exe_base() {
                    Some(base) => css_theme::install(base, &enabled),
                    None => "[themes] main executable base not found".to_string(),
                })
                .unwrap_or_else(|_| "[themes] panic caught while applying css colours".to_string())
            };
            let settings_log = format!("{settings_log}\n{pages_log}\n{themes_log}\n{rules_log}\n{gateway_log}\n{ops_log}\n{gw_send_log}\n{probe_log}\n{send_log}\n{tap_log}\n{elid_log}");

            if disabled("RUNTIME") {
                return;
            }
            let _ = thread::Builder::new()
                .name("phoenix-mod-boot".to_string())
                .spawn(move || boot_runtime(settings_log));
        });
    });
}

fn should_attach_to_current_process() -> bool {
    if std::env::var("PHOENIX_MOD_FORCE_ATTACH").ok().as_deref() == Some("1") {
        return true;
    }
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Some(name) = exe.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    matches!(
        name,
        "discord-phoenix" | "DiscordDevelopment" | "DiscordDevelopment.exe" | "Discord Development" | "Discord" | "DiscordCore" | "DiscordCore.exe"
    )
}

fn boot_runtime(settings_log: String) {
    let _ =
        catch_unwind(|| {
            let config_root = default_config_root();
            let exe = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "<unknown>".into());
            let banner = format!("[loader] attached to pid={} exe={exe}", std::process::id());

            let _ = phoenix_plugin_runtime::ipc::ELEMENT_RULES_STATUS
                .set(|| crate::element_rules::status_json());
            let _ = phoenix_plugin_runtime::ipc::ELEMENT_RULES_RELOAD.set(|extra| {
                let css = crate::native_ui::enabled_css();
                let _ = crate::element_rules::reload_with_override(&css, extra);
                crate::element_rules::status_json()
            });
            phoenix_plugin_runtime::themes::set_theme_apply_hook(std::sync::Arc::new(|| {
                let css = crate::native_ui::enabled_css();
                let rules_n = crate::element_rules::reload(&css);
                crate::css_theme::reapply_live(&css) || rules_n > 0
            }));
            phoenix_plugin_runtime::messages::set_message_injection_hook(std::sync::Arc::new(|event, payload| {
                gateway::queue_message_injection(event, payload)
            }));
            #[cfg(windows)]
            phoenix_plugin_runtime::messages::set_toast_hook(std::sync::Arc::new(|text| {
                crate::toast::show(text);
            }));
            let Ok(handle) = RuntimeHandle::spawn(config_root, Some(banner)) else {
                return;
            };

            handle.push_log(settings_log);
            native_ui::attach_runtime(handle.clone());
            #[cfg(target_os = "macos")]
            macos_keys::install(handle.clone());
            gateway::attach_runtime(handle.clone());
            gateway::attach_injector();
            ops::attach_runtime(handle.clone());
            #[cfg(target_os = "macos")]
            ops_macos::attach_runtime(handle.clone());
            gateway_out::attach_runtime(handle.clone());

            let log_path = default_phoenix_log_path();
            if let Err(err) = spawn_log_tap(log_path.clone(), handle.clone()) {
                handle.push_log(format!(
                    "[loader] log tap failed ({}): {err}",
                    log_path.display()
                ));
            } else {
                handle.push_log(format!(
                    "[loader] live event tap attached to {}",
                    log_path.display()
                ));
            }

            if std::env::var("PHOENIX_MOD_PROXY").ok().as_deref() == Some("1") {
                let proxy_addr = handle.proxy_addr().to_string();
                match spawn_proxy_server(&proxy_addr, handle.clone()) {
                    Ok(bound) => handle
                        .push_log(format!("[loader] net intercept proxy listening on {bound}")),
                    Err(err) => handle
                        .push_log(format!("[loader] proxy bind failed on {proxy_addr}: {err}")),
                }
            }

            if std::env::var("PHOENIX_MOD_IPC").ok().as_deref() == Some("1") {
                let ipc_addr = handle.ipc_addr().to_string();
                match spawn_ipc_server(ipc_addr.clone(), handle.clone()) {
                    Ok(()) => handle.push_log(format!("[loader] IPC listening on {ipc_addr}")),
                    Err(err) => {
                        handle.push_log(format!("[loader] IPC bind failed on {ipc_addr}: {err}"))
                    }
                }
            }

            // Keep the sender alive so the dedicated runtime thread stays running.
            std::mem::forget(handle);
        });
}
