use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::process::ExitCode;

use phoenix_elf_scanner::{
    default_phoenix_anchors, inspect_binary_bytes, locate_macos_gateway_dispatch_bytes, locate_macos_page_hooks_bytes,
    locate_mana_theme_bytes, macho::MachOImage,
};
use phoenix_plugin_runtime::config::{default_config_root, load_config, save_config};

#[cfg(windows)]
mod shortcuts;
#[cfg(windows)]
mod tray;
use phoenix_plugin_runtime::manifest::{discover_plugins, validate_plugin_package};

fn usage() {
    eprintln!(
        "\
Usage:
  phoenix-patcher check [BINARY] [--json]
  phoenix-patcher plugins list
  phoenix-patcher plugins enable <id>
  phoenix-patcher plugins disable <id>
  phoenix-patcher plugins health
  phoenix-patcher plugins rollback <id>
  phoenix-patcher plugins uninstall <id>
  phoenix-patcher plugins restore <id>
  phoenix-patcher plugins install <dir>
  phoenix-patcher plugins validate <dir>
  phoenix-patcher plugins storage <id>
  phoenix-patcher plugins catalog [refresh|auto|auto-update] [on|off]
  phoenix-patcher plugins update [id]
  phoenix-patcher plugins fetch <id>
  phoenix-patcher ipc <status|plugins|commands|reload|logs>
  phoenix-patcher update <check|download|apply|rollback|run|auto> [on|off]
  phoenix-patcher cloud <status|push|pull|pull-legacy|merge|auto|key-export|key-import|key-storage> [file|on|off]
  phoenix-patcher themes <list|validate|palette|import|export|delete|restore> [file|name] [dir] [--replace]
  phoenix-patcher backup <export|validate|restore|latest> [file] [--replace] [--no-config] [--no-plugin-settings] [--no-themes] [--no-quickcss] [--no-storage] [--no-profiles]
  phoenix-patcher profiles <list|capture|activate|duplicate|rename|delete|export|import> ...
  phoenix-patcher notifications <list|mark-read|mark-all-read|clear|dnd> [id|on|off]
  phoenix-patcher scheduler <list|cancel> [plugin_id] [task_id]
  phoenix-patcher diagnostics <print|export>
  phoenix-patcher ipc emit <topic> [json_payload]
  phoenix-patcher recovery <status|clear>
  phoenix-patcher launch [--safe-mode] [--ipc] [--proxy] [--binary PATH] [--loader PATH]
  phoenix-patcher shortcuts [remove]   (install/remove Start Menu and Desktop launchers, incl. safe mode)"
    );
}

fn default_discord_binary() -> PathBuf {
    if let Ok(custom) = env::var("PHOENIX_DISCORD_BINARY")
        && !custom.is_empty()
    {
        return PathBuf::from(custom);
    }
    #[cfg(windows)]
    {
        let home =
            env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Administrator".to_string());
        let dir = PathBuf::from(home).join("discord-phoenix-win");
        // installed layout: shim holds the original name, real binary is DiscordCore.exe
        let core = dir.join("DiscordCore.exe");
        if core.is_file() {
            return core;
        }
        return dir.join("DiscordDevelopment.exe");
    }
    #[cfg(target_os = "macos")]
    {
        let home = env::var("HOME").unwrap_or_else(|_| "/Users/devin".to_string());
        return PathBuf::from(home)
            .join("discord-phoenix/Discord Development.app/Contents/MacOS/Discord Development");
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let home = env::var("HOME").unwrap_or_else(|_| "/home/ubuntu".to_string());
        PathBuf::from(home).join("discord-phoenix/bin/discord-phoenix")
    }
}

fn default_loader_so() -> PathBuf {
    #[cfg(windows)]
    let name = "phoenix_mod_loader.dll";
    #[cfg(target_os = "macos")]
    let name = "libphoenix_mod_loader.dylib";
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let name = "libphoenix_mod_loader.so";
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("target/debug").join(name)
}

/// Match the prerequisites of SplitColumn::switch_row. A page that can
/// display text alone cannot provide the settings controls.
fn split_switches_ready(seam: &phoenix_elf_scanner::SplitGpuiSeam) -> bool {
    seam.shared_string_got.is_some()
        && seam.switch_new_vaddr.is_some()
        && seam.switch_on_change_vaddr.is_some()
        && matches!(seam.switch_on_change_capture_size, Some(24 | 32))
        && (seam.div_child_switch_got.is_some()
            || (seam.switch_into_element_vaddr.is_some()
                && seam.div_child_element_append_vaddr.is_some()))
}

fn cmd_check(args: &[String]) -> ExitCode {
    let mut path = default_discord_binary();
    let mut json_out = false;
    for arg in args {
        if arg == "--json" {
            json_out = true;
        } else {
            path = PathBuf::from(arg);
        }
    }
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("error: failed to read binary {}: {err}", path.display());
            return ExitCode::FAILURE;
        }
    };
    match inspect_binary_bytes(
        &path.display().to_string(),
        &bytes,
        &default_phoenix_anchors(),
    ) {
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
        Ok(report) => {
            let mana_theme = locate_mana_theme_bytes(&bytes).ok().flatten();
            let macos_page_hooks = if MachOImage::is_macho64(&bytes) {
                locate_macos_page_hooks_bytes(&bytes).ok().flatten()
            } else {
                None
            };
            let macos_gateway = if MachOImage::is_macho64(&bytes) {
                locate_macos_gateway_dispatch_bytes(&bytes).ok().flatten()
            } else {
                None
            };
            if json_out {
                let mut value = serde_json::to_value(&report).unwrap_or_default();
                if let Some(seam) = &mana_theme {
                    value["mana_theme"] = serde_json::to_value(seam).unwrap_or_default();
                }
                if let Some(seam) = &macos_page_hooks {
                    value["macos_page_hooks"] = serde_json::to_value(seam).unwrap_or_default();
                }
                if let Some(seam) = &macos_gateway {
                    value["macos_gateway"] = serde_json::to_value(seam).unwrap_or_default();
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&value).unwrap_or_default()
                );
            } else {
                println!(
                    "Binary: {} (arch={}, pie={})",
                    report.path, report.arch, report.is_pie
                );
                for sec in &report.sections {
                    println!(
                        "  section {:<10} vaddr={:#012x} offset={:#012x} size={} bytes",
                        sec.name, sec.address, sec.offset, sec.size
                    );
                }
                for anchor in &report.anchors {
                    let status = if anchor.found { "OK" } else { "MISS" };
                    println!(
                        "  [{status:<4}] {:<22} hits={:<2} relocs={:<2} needle={:?}",
                        anchor.id,
                        anchor.hits.len(),
                        anchor.relocations.len(),
                        anchor.needle
                    );
                }
                match &mana_theme {
                    Some(seam) => println!(
                        "  [OK  ] mana_theme             vaddr={:#x} len={} colours={}",
                        seam.vaddr,
                        seam.len,
                        seam.slots.len()
                    ),
                    None => println!("  [MISS] mana_theme (css colours disabled)"),
                }
                if MachOImage::is_macho64(&bytes) {
                    match &macos_page_hooks {
                        Some(seam) => println!(
                            "  [OK  ] macos_settings        registered={:#x} calls={} caves={} buttons={} switches={}",
                            seam.registered_games_render_fn_vaddr.unwrap_or(0),
                            seam.registered_games_call_vaddrs.len(),
                            seam.code_cave_vaddrs.len(),
                            usize::from(
                                seam.button_new_vaddr.is_some()
                                    && seam.button_on_click_vaddr.is_some()
                                    && seam.div_child_button_vaddr.is_some()
                            ),
                            usize::from(
                                seam.switch_new_vaddr.is_some()
                                    && seam.switch_on_change_vaddr.is_some()
                                    && seam.switch_into_element_vaddr.is_some()
                                    && seam.element_append_vaddr.is_some()
                            )
                        ),
                        None => println!("  [MISS] macos_settings (native pages disabled)"),
                    }
                    match &macos_gateway {
                        Some(seam) => println!(
                            "  [OK  ] macos_gateway         helper={} callback={}",
                            seam.helper_vaddr.map(|v| format!("{v:#x}")).unwrap_or_else(|| "-".into()),
                            seam.callback_vaddr.map(|v| format!("{v:#x}")).unwrap_or_else(|| "-".into())
                        ),
                        None => println!("  [MISS] macos_gateway (gateway hooks disabled)"),
                    }
                }
                // The seams below are what the native Settings pages actually
                // need at runtime; anchors passing alone says nothing about
                // them, so a binary can pass the anchor scan and still come up
                // with pages disabled. Scan them here so `check` means ready.
                let bytes = fs::read(&path).unwrap_or_default();
                let is_macho = phoenix_elf_scanner::macho::MachOImage::is_macho64(&bytes);
                let mut macos_pages_ready = false;
                let user_settings = if is_macho {
                    println!("  [n/a ] user_settings seam (macOS uses the macos_settings seam)");
                    None
                } else {
                    let seam = phoenix_elf_scanner::locate_user_settings_bytes(&bytes)
                        .ok()
                        .flatten();
                    println!(
                        "  [{}] user_settings seam",
                        if seam.is_some() { "OK  " } else { "MISS" }
                    );
                    seam
                };
                let renderers = if is_macho {
                    println!("  [n/a ] split panel renderers (macOS reuses the registered-games renderer)");
                    None
                } else {
                    let seam = phoenix_elf_scanner::locate_settings_panel_renderers_bytes(&bytes)
                        .ok()
                        .flatten();
                    println!(
                        "  [{}] split panel renderers (experiments/build-overrides/developer)",
                        if seam.is_some() { "OK  " } else { "MISS" }
                    );
                    seam
                };
                let split_gpui = renderers.as_ref().and_then(|r| {
                    phoenix_elf_scanner::locate_split_gpui_builders_bytes(&bytes, &r.build_overrides)
                        .ok()
                        .flatten()
                });
                if is_macho {
                    let ready = macos_page_hooks.as_ref().is_some_and(|seam| {
                        seam.button_new_vaddr.is_some()
                            && seam.button_on_click_vaddr.is_some()
                            && seam.switch_new_vaddr.is_some()
                            && seam.switch_on_change_vaddr.is_some()
                    });
                    macos_pages_ready = ready;
                    println!(
                        "  [{}] split gpui builders (covered by macos_settings buttons/switches)",
                        if ready { "OK  " } else { "MISS" }
                    );
                } else {
                    match &split_gpui {
                        Some(seam) => {
                            println!("  [OK  ] split gpui builders");
                            println!(
                                "  [{}] split page switches",
                                if split_switches_ready(seam) { "OK  " } else { "MISS" }
                            );
                        }
                        None => println!("  [MISS] split gpui builders (native pages disabled)"),
                    }
                    if bytes.starts_with(b"MZ") {
                        println!("  [OFF ] split chrome (experimental styled tiles)");
                        if split_gpui.is_some() {
                            println!("  [n/a ] inline artwork (First Light and action SVGs need a live Windows UI Automation check)");
                        } else {
                            println!("  [OFF ] inline artwork (split builders missing)");
                        }
                    }
                }
                if phoenix_elf_scanner::macho::MachOImage::is_macho64(&bytes) {
                    let mac_ops = phoenix_elf_scanner::macho::MachOImage::parse(&bytes)
                        .ok()
                        .and_then(|image| {
                            phoenix_elf_scanner::locate_ops_submit_macos(&image)
                        });
                    match mac_ops {
                        Some(seam) => println!(
                            "  [OK  ] ops submit glue (glue {:#x}, future {:#x} bytes)",
                            seam.glue_vaddr, seam.future_size
                        ),
                        None => println!(
                            "  [MISS] ops submit glue (messages.onSend disabled)"
                        ),
                    }
                    let tls = phoenix_elf_scanner::macho::MachOImage::parse(&bytes)
                        .ok()
                        .and_then(|image| {
                            let outgoing = phoenix_elf_scanner::locate_rustls_plaintext_outgoing_macos(&image);
                            let incoming = phoenix_elf_scanner::locate_rustls_plaintext_incoming_macos(&image);
                            Some((outgoing, incoming))
                        });
                    match tls {
                        Some((Some(outgoing), Some(incoming))) => println!(
                            "  [OK  ] rustls plaintext seams (write {:#x}, vectored {:#x}, reader {:#x})",
                            outgoing.write_vaddr, outgoing.vectored_vaddr, incoming
                        ),
                        Some((outgoing, incoming)) => println!(
                            "  [MISS] rustls plaintext seams (outgoing {}, incoming {})",
                            if outgoing.is_some() { "ok" } else { "MISSING" },
                            if incoming.is_some() { "ok" } else { "MISSING" }
                        ),
                        None => println!("  [MISS] rustls plaintext seams (scan failed)"),
                    }
                } else {
                    match phoenix_elf_scanner::locate_ops_submit_bytes(&bytes)
                        .ok()
                        .flatten()
                    {
                        Some(seam) => println!(
                            "  [OK  ] ops submit dispatcher ({} arms, {} send, {} command kinds)",
                            seam.table_entries,
                            seam.send_kinds.len(),
                            seam.command_kinds.len()
                        ),
                        None => println!(
                            "  [MISS] ops submit dispatcher (messages.onSend disabled)"
                        ),
                    }
                }
                let pages_ready = if is_macho {
                    macos_pages_ready
                } else {
                    user_settings.is_some()
                        && renderers.is_some()
                        && split_gpui.as_ref().is_some_and(split_switches_ready)
                };
                println!(
                    "  native pages: {}",
                    if pages_ready { "READY" } else { "NOT READY" }
                );
                println!("Result: {}", if report.passed { "PASS" } else { "FAIL" });
            }
            if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn copy_dir_all(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn replace_dir_all(src: &Path, dst: &Path) -> std::io::Result<()> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let unique = format!(
        "{}-{}-{}",
        dst.file_name().and_then(|name| name.to_str()).unwrap_or("plugin"),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|time| time.as_nanos())
            .unwrap_or_default()
    );
    let stage = parent.join(format!(".{unique}.stage"));
    let aside = parent.join(format!(".{unique}.aside"));
    let result = (|| {
        copy_dir_all(src, &stage)?;
        let had_dest = dst.exists();
        if had_dest {
            fs::rename(dst, &aside)?;
        }
        if let Err(err) = fs::rename(&stage, dst) {
            if had_dest {
                let _ = fs::rename(&aside, dst);
            }
            return Err(err);
        }
        if had_dest {
            let _ = fs::remove_dir_all(&aside);
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&stage);
    }
    result
}

fn installed_version(plugins_dir: &Path, id: &str) -> Option<String> {
    let dir = plugins_dir.join(id);
    phoenix_plugin_runtime::manifest::load_manifest(&dir)
        .ok()
        .map(|p| p.manifest.version)
}

fn cmd_plugins(args: &[String]) -> ExitCode {
    let root = default_config_root();
    let plugins_dir = root.join("plugins");
    let sub = args.first().map(String::as_str).unwrap_or("list");

    match sub {
        "list" => {
            let cfg = load_config(&root).unwrap_or_default();
            let discovered = discover_plugins(&plugins_dir);
            if discovered.is_empty() {
                println!("No plugins installed in {}", plugins_dir.display());
                return ExitCode::SUCCESS;
            }
            for item in discovered {
                match item {
                    Ok(p) => {
                        let enabled = cfg.is_enabled_with_default(&p.manifest.id, p.manifest.default_enabled());
                        println!(
                            "{} v{} [{}] - {}",
                            p.manifest.id,
                            p.manifest.version,
                            if enabled { "enabled" } else { "disabled" },
                            p.manifest.description
                        );
                    }
                    Err(err) => eprintln!("invalid plugin: {err}"),
                }
            }
            ExitCode::SUCCESS
        }
        "enable" | "disable" => {
            let Some(id) = args.get(1) else {
                eprintln!("missing plugin id");
                return ExitCode::FAILURE;
            };
            let mut cfg = load_config(&root).unwrap_or_default();
            let discovered = discover_plugins(&plugins_dir);
            let health = phoenix_plugin_runtime::plugin_manager::analyze_plugins(
                &discovered,
                &cfg,
                env!("CARGO_PKG_VERSION"),
            );
            if sub == "enable"
                && let Some(plugin) = health.iter().find(|p| p.id == *id)
                && !phoenix_plugin_runtime::plugin_manager::can_enable(plugin)
            {
                eprintln!("cannot enable '{id}': {}", plugin.issues.join("; "));
                return ExitCode::FAILURE;
            }
            if sub == "disable"
                && health.iter().any(|p| p.id == *id && p.required)
            {
                eprintln!("cannot disable required plugin '{id}'");
                return ExitCode::FAILURE;
            }
            cfg.set_enabled(id, sub == "enable");
            if let Err(err) = save_config(&root, &cfg) {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            println!("Plugin '{id}' {}d.", sub);
            ExitCode::SUCCESS
        }
        "validate" => {
            let Some(src) = args.get(1) else {
                eprintln!("missing plugin directory");
                return ExitCode::FAILURE;
            };
            let src_path = Path::new(src);
            match phoenix_plugin_runtime::manifest::load_manifest(src_path) {
                Err(err) => {
                    eprintln!("invalid plugin at {}: {err}", src_path.display());
                    ExitCode::FAILURE
                }
                Ok(plugin) => {
                    let errors = validate_plugin_package(&plugin);
                    if errors.is_empty() {
                        println!(
                            "valid plugin {} v{} ({})",
                            plugin.manifest.id,
                            plugin.manifest.version,
                            plugin.entry_path.display()
                        );
                        ExitCode::SUCCESS
                    } else {
                        for error in errors {
                            eprintln!("error: {error}");
                        }
                        ExitCode::FAILURE
                    }
                }
            }
        }
        "health" => {
            let cfg = load_config(&root).unwrap_or_default();
            let discovered = discover_plugins(&plugins_dir);
            let health = phoenix_plugin_runtime::plugin_manager::analyze_plugins(
                &discovered,
                &cfg,
                env!("CARGO_PKG_VERSION"),
            );
            for plugin in health {
                println!(
                    "{} v{} [{:?}] {}",
                    plugin.id,
                    plugin.version,
                    plugin.state,
                    plugin.issues.join("; ")
                );
            }
            ExitCode::SUCCESS
        }
        "rollback" => {
            let Some(id) = args.get(1) else {
                eprintln!("missing plugin id");
                return ExitCode::FAILURE;
            };
            match phoenix_catalog::rollback(&plugins_dir, id) {
                Ok(true) => {
                    println!("rolled back plugin '{id}' to the pre-update copy");
                    ExitCode::SUCCESS
                }
                Ok(false) => {
                    eprintln!("no rollback backup exists for plugin '{id}'");
                    ExitCode::FAILURE
                }
                Err(err) => {
                    eprintln!("rollback failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "uninstall" => {
            let Some(id) = args.get(1) else {
                eprintln!("missing plugin id");
                return ExitCode::FAILURE;
            };
            let mut cfg = load_config(&root).unwrap_or_default();
            match phoenix_plugin_runtime::plugin_manager::uninstall_plugin(&plugins_dir, &mut cfg, id) {
                Ok(trashed) => {
                    if let Err(err) = save_config(&root, &cfg) {
                        eprintln!("config update failed after uninstall: {err}");
                        return ExitCode::FAILURE;
                    }
                    println!("uninstalled plugin '{id}' -> {}", trashed.display());
                    println!("plugin settings and storage were preserved");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("uninstall failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "restore" => {
            let Some(id) = args.get(1) else {
                eprintln!("missing plugin id");
                return ExitCode::FAILURE;
            };
            match phoenix_plugin_runtime::plugin_manager::restore_uninstalled_plugin(&plugins_dir, id) {
                Ok(path) => {
                    println!("restored plugin '{id}' -> {}", path.display());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("restore failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "install" => {
            let Some(src) = args.get(1) else {
                eprintln!("missing plugin directory");
                return ExitCode::FAILURE;
            };
            let src_path = Path::new(src);
            match phoenix_plugin_runtime::manifest::load_manifest(src_path) {
                Err(err) => {
                    eprintln!("invalid plugin at {}: {err}", src_path.display());
                    ExitCode::FAILURE
                }
                Ok(plugin) => {
                    let errors = validate_plugin_package(&plugin);
                    if !errors.is_empty() {
                        for error in errors {
                            eprintln!("error: {error}");
                        }
                        return ExitCode::FAILURE;
                    }
                    let dst = plugins_dir.join(&plugin.manifest.id);
                    if let Err(err) = replace_dir_all(src_path, &dst) {
                        eprintln!("install failed: {err}");
                        return ExitCode::FAILURE;
                    }
                    println!(
                        "Installed {} v{} -> {}",
                        plugin.manifest.id,
                        plugin.manifest.version,
                        dst.display()
                    );
                    ExitCode::SUCCESS
                }
            }
        }
        "storage" => {
            let Some(id) = args.get(1) else {
                eprintln!("missing plugin id");
                return ExitCode::FAILURE;
            };
            let path = root.join("storage").join(format!("{id}.json"));
            match fs::read_to_string(&path) {
                Ok(raw) => {
                    println!("{raw}");
                    ExitCode::SUCCESS
                }
                Err(_) => {
                    println!("{{}}");
                    ExitCode::SUCCESS
                }
            }
        }

        "catalog" => {
            if matches!(args.get(1).map(String::as_str), Some("auto" | "auto-update")) {
                let auto_update = args.get(1).map(String::as_str) == Some("auto-update");
                let key = if auto_update { "catalog.auto_update" } else { "catalog.auto_refresh" };
                let label = if auto_update { "automatic plugin updates" } else { "automatic catalog refresh" };
                let usage = if auto_update {
                    "usage: phoenix-patcher plugins catalog auto-update [on|off]"
                } else {
                    "usage: phoenix-patcher plugins catalog auto [on|off]"
                };
                let mut cfg = load_config(&root).unwrap_or_default();
                let current = cfg.patcher_bool(key, !auto_update);
                let next = match args.get(2).map(String::as_str) {
                    None => current,
                    Some("on") => true,
                    Some("off") => false,
                    _ => {
                        eprintln!("{usage}");
                        return ExitCode::FAILURE;
                    }
                };
                if args.get(2).is_some() {
                    cfg.set_patcher_value(key, serde_json::Value::Bool(next));
                    if let Err(err) = save_config(&root, &cfg) {
                        eprintln!("catalog setting failed: {err}");
                        return ExitCode::FAILURE;
                    }
                }
                println!("{label}: {}", if next { "on" } else { "off" });
                return ExitCode::SUCCESS;
            }
            let token = phoenix_updater::resolve_token(&root);
            let refresh = args.get(1).map(String::as_str) == Some("refresh");
            let catalog = if refresh {
                match phoenix_catalog::refresh(
                    &root,
                    phoenix_catalog::DEFAULT_REPO,
                    phoenix_catalog::DEFAULT_BRANCH,
                    token.as_deref(),
                ) {
                    Ok(c) => Some(c),
                    Err(err) => {
                        eprintln!("catalog refresh failed: {err}");
                        None
                    }
                }
            } else {
                phoenix_catalog::load_cache(&root).or_else(|| {
                    phoenix_catalog::refresh(
                        &root,
                        phoenix_catalog::DEFAULT_REPO,
                        phoenix_catalog::DEFAULT_BRANCH,
                        token.as_deref(),
                    )
                    .ok()
                })
            };
            let Some(catalog) = catalog else {
                eprintln!("no catalog available; try `phoenix-patcher plugins catalog refresh`");
                return ExitCode::FAILURE;
            };
            if catalog.plugins.is_empty() {
                println!("catalog is empty");
                return ExitCode::SUCCESS;
            }
            for p in &catalog.plugins {
                let installed_version = installed_version(&plugins_dir, &p.id);
                let state = match &installed_version {
                    None => "available".to_string(),
                    Some(v) if phoenix_catalog::is_newer(&p.version, v) => {
                        format!("update available from v{v}")
                    }
                    Some(_) => "installed".to_string(),
                };
                let permissions = p
                    .permissions
                    .as_ref()
                    .filter(|items| !items.is_empty())
                    .map(|items| format!(" · permissions: {}", items.join(", ")))
                    .unwrap_or_default();
                println!(
                    "{} v{} [{}] - {}{}",
                    p.id, p.version, state, p.description, permissions
                );
            }
            ExitCode::SUCCESS
        }
        "update" => {
            let token = phoenix_updater::resolve_token(&root);
            let catalog = phoenix_catalog::load_cache(&root).or_else(|| {
                phoenix_catalog::refresh(
                    &root,
                    phoenix_catalog::DEFAULT_REPO,
                    phoenix_catalog::DEFAULT_BRANCH,
                    token.as_deref(),
                )
                .ok()
            });
            let Some(catalog) = catalog else {
                eprintln!("no catalog available; run `phoenix-patcher plugins catalog refresh`");
                return ExitCode::FAILURE;
            };
            let filter = args.get(1);
            let mut updated = 0;
            let mut failed = 0;
            for p in &catalog.plugins {
                if let Some(id) = filter {
                    if p.id != *id {
                        continue;
                    }
                }
                let Some(v) = installed_version(&plugins_dir, &p.id) else {
                    continue;
                };
                if !phoenix_catalog::is_newer(&p.version, &v) {
                    continue;
                }
                match phoenix_catalog::install(
                    &plugins_dir,
                    phoenix_catalog::DEFAULT_REPO,
                    phoenix_catalog::DEFAULT_BRANCH,
                    p,
                    token.as_deref(),
                ) {
                    Ok(_) => {
                        println!("updated {} v{} -> v{}", p.id, v, p.version);
                        updated += 1;
                    }
                    Err(err) => {
                        eprintln!("update of {} failed: {err}", p.id);
                        failed += 1;
                    }
                }
            }
            if updated == 0 && failed == 0 {
                println!("everything up to date");
            }
            if failed > 0 {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        "fetch" => {
            let Some(id) = args.get(1) else {
                eprintln!("missing plugin id");
                return ExitCode::FAILURE;
            };
            let token = phoenix_updater::resolve_token(&root);
            let catalog = phoenix_catalog::load_cache(&root).or_else(|| {
                phoenix_catalog::refresh(
                    &root,
                    phoenix_catalog::DEFAULT_REPO,
                    phoenix_catalog::DEFAULT_BRANCH,
                    token.as_deref(),
                )
                .ok()
            });
            let Some(catalog) = catalog else {
                eprintln!("no catalog available; run `phoenix-patcher plugins catalog refresh`");
                return ExitCode::FAILURE;
            };
            let Some(plugin) = catalog.plugins.iter().find(|p| p.id == *id) else {
                eprintln!("plugin '{id}' not in catalog");
                return ExitCode::FAILURE;
            };
            match phoenix_catalog::install(
                &plugins_dir,
                phoenix_catalog::DEFAULT_REPO,
                phoenix_catalog::DEFAULT_BRANCH,
                plugin,
                token.as_deref(),
            ) {
                Ok(path) => {
                    println!(
                        "Installed {} v{} -> {}",
                        plugin.id,
                        plugin.version,
                        path.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("install failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            usage();
            ExitCode::FAILURE
        }
    }
}

fn cmd_ipc(args: &[String]) -> ExitCode {
    let root = default_config_root();
    let cfg = load_config(&root).unwrap_or_default();
    let Some(cmd) = args.first().map(String::as_str) else {
        usage();
        return ExitCode::FAILURE;
    };

    let req = match cmd {
        "status" | "plugins" | "commands" | "reload" | "logs" => serde_json::json!({ "cmd": cmd }),
        "rules" | "element-rules" | "element_rules" => serde_json::json!({ "cmd": "element_rules" }),
        "rules-reload" | "element-rules-reload" | "element_rules_reload" => {
            let css = if args.get(1).map(String::as_str) == Some("--css") {
                args.get(2).cloned()
            } else {
                args.get(1).cloned()
            };
            serde_json::json!({ "cmd": "element_rules_reload", "css": css })
        }
        "emit" => {
            let Some(topic) = args.get(1) else {
                eprintln!("usage: phoenix-patcher ipc emit <topic> [json_payload]");
                return ExitCode::FAILURE;
            };
            let payload = match args.get(2) {
                Some(raw) => match serde_json::from_str::<serde_json::Value>(raw) {
                    Ok(v) => v,
                    Err(err) => {
                        eprintln!("invalid JSON payload: {err}");
                        return ExitCode::FAILURE;
                    }
                },
                None => serde_json::json!({}),
            };
            serde_json::json!({ "cmd": "emit", "topic": topic, "payload": payload })
        }
        _ => {
            usage();
            return ExitCode::FAILURE;
        }
    };

    let mut stream = match TcpStream::connect(&cfg.ipc_addr) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("cannot connect to loader IPC at {}: {err}", cfg.ipc_addr);
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = writeln!(stream, "{req}") {
        eprintln!("write failed: {err}");
        return ExitCode::FAILURE;
    }
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if let Err(err) = reader.read_line(&mut line) {
        eprintln!("read failed: {err}");
        return ExitCode::FAILURE;
    }
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(line.trim()) {
        println!("{}", serde_json::to_string_pretty(&parsed).unwrap_or(line));
    } else {
        println!("{}", line.trim());
    }
    ExitCode::SUCCESS
}

#[cfg(target_os = "macos")]
fn prepare_macos_bundle_for_injection(binary: &Path) -> Result<(), String> {
    let mut bundle = None;
    for ancestor in binary.ancestors() {
        if ancestor.extension().and_then(|s| s.to_str()) == Some("app") {
            bundle = Some(ancestor.to_path_buf());
            break;
        }
    }
    let Some(bundle) = bundle else {
        return Ok(());
    };
    let info = Command::new("codesign")
        .arg("-dv")
        .arg(&bundle)
        .output()
        .map_err(|err| format!("codesign inspection failed: {err}"))?;
    let text = String::from_utf8_lossy(&info.stderr);
    if text.contains("(adhoc") || text.contains("flags=0x2") {
        return Ok(());
    }
    let status = Command::new("codesign")
        .arg("--sign")
        .arg("-")
        .arg("--force")
        .arg("--deep")
        .arg(&bundle)
        .status()
        .map_err(|err| format!("codesign failed to start: {err}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "codesign ad-hoc failed for {} (required before DYLD_INSERT_LIBRARIES)",
            bundle.display()
        ))
    }
}

#[cfg(windows)]
fn launch_windows(
    binary: &Path,
    loader: &Path,
    safe_mode: bool,
    ipc: bool,
    proxy: bool,
) -> ExitCode {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_SUSPENDED, CreateProcessW, CreateRemoteThread, GetExitCodeProcess, INFINITE,
        PROCESS_INFORMATION, ResumeThread, STARTUPINFOW, WaitForSingleObject,
    };

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }
    fn wide_str(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }
    unsafe fn set_inherited_environment(safe_mode: bool, ipc: bool, proxy: bool) {
        unsafe {
            if let Ok(exe) = env::current_exe() {
                env::set_var("PHOENIX_PATCHER_EXE", &exe);
            }
            if safe_mode {
                env::set_var("PHOENIX_MOD_SAFE_MODE", "1");
            } else {
                env::remove_var("PHOENIX_MOD_SAFE_MODE");
            }
            if ipc {
                env::set_var("PHOENIX_MOD_IPC", "1");
            } else {
                env::remove_var("PHOENIX_MOD_IPC");
            }
            if proxy {
                let cfg = load_config(&default_config_root()).unwrap_or_default();
                let proxy_url = format!("http://{}", cfg.proxy_addr);
                env::set_var("PHOENIX_MOD_PROXY", "1");
                env::set_var("HTTPS_PROXY", &proxy_url);
                env::set_var("HTTP_PROXY", &proxy_url);
                env::set_var("https_proxy", &proxy_url);
                env::set_var("http_proxy", &proxy_url);
                env::set_var("NO_PROXY", "127.0.0.1,localhost");
                env::set_var("no_proxy", "127.0.0.1,localhost");
            } else {
                env::remove_var("PHOENIX_MOD_PROXY");
            }
        }
    }

    unsafe {
        set_inherited_environment(safe_mode, ipc, proxy);
        let app = wide(binary);
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut info: PROCESS_INFORMATION = std::mem::zeroed();
        if CreateProcessW(
            app.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_SUSPENDED,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut info,
        ) == 0
        {
            eprintln!("CreateProcessW failed for {}", binary.display());
            return ExitCode::FAILURE;
        }

        let kernel = wide_str("kernel32.dll");
        let module = GetModuleHandleW(kernel.as_ptr());
        let load_library = GetProcAddress(module, b"LoadLibraryW\0".as_ptr());
        let Some(load_library) = load_library else {
            eprintln!("cannot resolve LoadLibraryW");
            let _ = CloseHandle(info.hThread);
            let _ = CloseHandle(info.hProcess);
            return ExitCode::FAILURE;
        };
        let loader_wide = wide(loader);
        let loader_bytes = loader_wide.len() * 2;
        let remote = VirtualAllocEx(
            info.hProcess,
            std::ptr::null(),
            loader_bytes,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if remote.is_null() {
            eprintln!("VirtualAllocEx failed in target process");
            let _ = ResumeThread(info.hThread);
            let _ = CloseHandle(info.hThread);
            let _ = CloseHandle(info.hProcess);
            return ExitCode::FAILURE;
        }
        let mut written = 0usize;
        if WriteProcessMemory(
            info.hProcess,
            remote,
            loader_wide.as_ptr().cast(),
            loader_bytes,
            &mut written,
        ) == 0
            || written != loader_bytes
        {
            eprintln!("WriteProcessMemory failed in target process");
            let _ = VirtualFreeEx(info.hProcess, remote, 0, MEM_RELEASE);
            let _ = ResumeThread(info.hThread);
            let _ = CloseHandle(info.hThread);
            let _ = CloseHandle(info.hProcess);
            return ExitCode::FAILURE;
        }
        let start = std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
        >(load_library);
        let thread = CreateRemoteThread(
            info.hProcess,
            std::ptr::null(),
            0,
            Some(start),
            remote,
            0,
            std::ptr::null_mut(),
        );
        if thread.is_null() {
            eprintln!("CreateRemoteThread failed in target process");
            let _ = VirtualFreeEx(info.hProcess, remote, 0, MEM_RELEASE);
            let _ = ResumeThread(info.hThread);
            let _ = CloseHandle(info.hThread);
            let _ = CloseHandle(info.hProcess);
            return ExitCode::FAILURE;
        }
        let _ = WaitForSingleObject(thread, INFINITE);
        let _ = CloseHandle(thread);
        let _ = VirtualFreeEx(info.hProcess, remote, 0, MEM_RELEASE);
        let _ = ResumeThread(info.hThread);
        let _ = CloseHandle(info.hThread);

        // Crash-loop watchdog: same contract as the unix launcher. The raw
        // process handle is a kernel object and safe to poll from another
        // thread; if the process already died the wait returns at once and
        // the boot keeps counting against the crash threshold.
        let process_handle = info.hProcess as usize;
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(15));
            const WAIT_TIMEOUT: u32 = 0x102;
            let rc = WaitForSingleObject(process_handle as _, 0);
            if rc == WAIT_TIMEOUT {
                phoenix_plugin_runtime::recovery::mark_boot_ok(&default_config_root());
            }
        });

        if std::env::var("PHOENIX_COMPOSER_TAP").ok().as_deref() == Some("1") && !safe_mode {
            std::thread::spawn(|| {
                std::thread::sleep(std::time::Duration::from_secs(2));
                run_kbdhook();
            });
        }

        if std::env::var("PHOENIX_TRAY").ok().as_deref() != Some("0") {
            let root = default_config_root();
            let italian = load_config(&root)
                .map(|c| c.language == "it")
                .unwrap_or(false);
            tray::spawn(root.join("plugins"), root.join("backup"), italian);
        }

        let _ = WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 0u32;
        let _ = GetExitCodeProcess(info.hProcess, &mut code);
        let _ = CloseHandle(info.hProcess);
        ExitCode::from(code as u8)
    }
}

#[cfg(unix)]
fn launch_unix(binary: &Path, loader: &Path, safe_mode: bool, ipc: bool, proxy: bool) -> ExitCode {
    #[cfg(target_os = "macos")]
    if let Err(err) = prepare_macos_bundle_for_injection(binary) {
        eprintln!("{err}");
        return ExitCode::FAILURE;
    }

    let preload_var = if cfg!(target_os = "macos") {
        "DYLD_INSERT_LIBRARIES"
    } else {
        "LD_PRELOAD"
    };
    let preload = match env::var(preload_var) {
        Ok(existing) if !existing.is_empty() => format!("{}:{existing}", loader.display()),
        _ => loader.display().to_string(),
    };

    let mut cmd = Command::new(binary);
    if let Ok(exe) = env::current_exe() {
        cmd.env("PHOENIX_PATCHER_EXE", exe);
    }
    cmd.env(preload_var, preload);
    if safe_mode {
        cmd.env("PHOENIX_MOD_SAFE_MODE", "1");
    }
    if ipc {
        cmd.env("PHOENIX_MOD_IPC", "1");
    }
    if proxy {
        let cfg = load_config(&default_config_root()).unwrap_or_default();
        let proxy_url = format!("http://{}", cfg.proxy_addr);
        cmd.env("PHOENIX_MOD_PROXY", "1");
        cmd.env("HTTPS_PROXY", &proxy_url);
        cmd.env("HTTP_PROXY", &proxy_url);
        cmd.env("https_proxy", &proxy_url);
        cmd.env("http_proxy", &proxy_url);
        cmd.env("NO_PROXY", "127.0.0.1,localhost");
        cmd.env("no_proxy", "127.0.0.1,localhost");
    }
    match cmd.spawn() {
        Err(err) => {
            eprintln!("launch failed: {err}");
            ExitCode::FAILURE
        }
        Ok(mut child) => {
            // Crash-loop watchdog: if the client is still alive once the boot
            // window passes, the boot counts as successful. A crash during
            // those first seconds leaves the attempt counted, and enough of
            // them in a row trips the safe-mode latch.
            let child_id = child.id() as i32;
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(15));
                // Signal 0 probes liveness without delivering anything; the
                // child is long reaped by the blocking wait() if it died, so
                // a live answer here means the boot survived the crash window.
                // Works on every unix, unlike /proc.
                if unsafe { libc::kill(child_id, 0) } == 0 {
                    phoenix_plugin_runtime::recovery::mark_boot_ok(&default_config_root());
                }
            });
            match child.wait() {
                Ok(status) if status.success() => ExitCode::SUCCESS,
                Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
                Err(err) => {
                    eprintln!("launch wait failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn cmd_recovery(args: &[String]) -> ExitCode {
    use phoenix_plugin_runtime::recovery as rec;
    let root = default_config_root();
    match args.first().map(String::as_str) {
        Some("clear") => {
            rec::clear(&root);
            println!("recovery latch cleared; next launch uses normal mode");
        }
        _ => {
            let state = rec::load_state(&root);
            println!("boot attempts: {}", state.attempts);
            println!(
                "recovery latch: {}",
                if state.latched {
                    "active (safe mode forced)"
                } else {
                    "off"
                }
            );
            println!("run `phoenix-patcher recovery clear` to return to normal mode");
        }
    }
    ExitCode::SUCCESS
}

/// File-level install: the real client becomes `DiscordCore.exe` and this
/// patcher takes over the `DiscordDevelopment.exe` name as a launch shim, so
/// double-clicking the client icon starts the client with the mod loader
/// injected — no external launcher needed afterwards.
#[cfg(windows)]
fn cmd_install() -> ExitCode {
    let dir = match default_discord_binary().parent().map(|p| p.to_path_buf()) {
        Some(d) => d,
        None => {
            eprintln!("cannot locate discord install directory");
            return ExitCode::FAILURE;
        }
    };
    let real = dir.join("DiscordDevelopment.exe");
    let core = dir.join("DiscordCore.exe");
    if core.is_file() {
        eprintln!("already installed (DiscordCore.exe exists)");
        return ExitCode::FAILURE;
    }
    if !real.is_file() {
        eprintln!("DiscordDevelopment.exe not found in {}", dir.display());
        return ExitCode::FAILURE;
    }
    let Ok(me) = env::current_exe() else {
        eprintln!("cannot resolve current exe");
        return ExitCode::FAILURE;
    };
    let loader = default_loader_so();
    if !loader.is_file() {
        eprintln!("Loader library not found: {}", loader.display());
        return ExitCode::FAILURE;
    }
    if let Err(e) = fs::rename(&real, &core) {
        eprintln!("rename DiscordDevelopment.exe -> DiscordCore.exe failed: {e}");
        return ExitCode::FAILURE;
    }
    if let Err(e) = fs::copy(&me, &real) {
        eprintln!("shim copy failed: {e} — restoring");
        let _ = fs::rename(&core, &real);
        return ExitCode::FAILURE;
    }
    if let Err(e) = fs::copy(&loader, dir.join("phoenix_mod_loader.dll")) {
        eprintln!("loader copy failed: {e}");
    }
    println!(
        "installed: {} is now the Phoenix shim; the client is {}. Launch it normally to get the mod loader.",
        real.display(),
        core.display()
    );
    ExitCode::SUCCESS
}

#[cfg(windows)]
fn cmd_uninstall() -> ExitCode {
    let dir = match default_discord_binary().parent().map(|p| p.to_path_buf()) {
        Some(d) => d,
        None => {
            eprintln!("cannot locate discord install directory");
            return ExitCode::FAILURE;
        }
    };
    let real = dir.join("DiscordDevelopment.exe");
    let core = dir.join("DiscordCore.exe");
    if !core.is_file() {
        eprintln!("not installed (no DiscordCore.exe)");
        return ExitCode::FAILURE;
    }
    if real.is_file() && let Err(e) = fs::remove_file(&real) {
        eprintln!("cannot remove shim {}: {e}", real.display());
        return ExitCode::FAILURE;
    }
    if let Err(e) = fs::rename(&core, &real) {
        eprintln!("restore failed: {e}");
        return ExitCode::FAILURE;
    }
    let _ = fs::remove_file(dir.join("phoenix_mod_loader.dll"));
    println!("uninstalled: {} restored", real.display());
    ExitCode::SUCCESS
}

/// Returns true when this binary is running as the installed launch shim:
/// it carries the original client name while the real client sits beside it
/// as `DiscordCore.exe`.
#[cfg(windows)]
fn running_as_shim() -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    if !exe
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case("DiscordDevelopment.exe"))
    {
        return None;
    }
    let core = exe.parent()?.join("DiscordCore.exe");
    if core.is_file() {
        Some(core)
    } else {
        None
    }
}

fn cmd_launch(args: &[String]) -> ExitCode {
    let mut binary = default_discord_binary();
    let mut loader = default_loader_so();
    let mut safe_mode = false;
    let mut ipc = false;
    let mut proxy = false;
    let mut delay_ms = 0u64;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--safe-mode" => safe_mode = true,
            "--ipc" => ipc = true,
            "--proxy" => proxy = true,
            "--delay-ms" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    delay_ms = val.parse().unwrap_or(0);
                }
            }
            "--binary" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    binary = PathBuf::from(val);
                }
            }
            "--loader" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    loader = PathBuf::from(val);
                }
            }
            other => {
                eprintln!("unknown flag: {other}");
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }

    // Used by the in-client relaunch: the spawning process exits right after us,
    // and Discord's single-instance behaviour makes a concurrent spawn a no-op,
    // so the launch must wait for the old client to die first.
    if delay_ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
    }

    if !binary.is_file() {
        eprintln!("Discord Phoenix binary not found: {}", binary.display());
        return ExitCode::FAILURE;
    }
    if !loader.is_file() {
        eprintln!("Loader library not found: {}", loader.display());
        return ExitCode::FAILURE;
    }

    let root = default_config_root();
    let attempts = phoenix_plugin_runtime::recovery::record_boot_attempt(&root);
    if !safe_mode {
        use phoenix_plugin_runtime::recovery as rec;
        if rec::load_state(&root).latched {
            eprintln!(
                "phoenix-patcher: recovery latch active; launching in safe mode. Run `phoenix-patcher recovery clear` to try normal mode again"
            );
            safe_mode = true;
        } else if attempts.saturating_sub(1) >= rec::SAFE_MODE_THRESHOLD {
            rec::latch_safe_mode(&root);
            eprintln!(
                "phoenix-patcher: {attempts} consecutive boots did not finish; launching in safe mode (stock client, no mod loader)"
            );
            safe_mode = true;
        }
    }

    #[cfg(windows)]
    return launch_windows(&binary, &loader, safe_mode, ipc, proxy);
    #[cfg(unix)]
    return launch_unix(&binary, &loader, safe_mode, ipc, proxy);
}

fn cmd_cloud(args: &[String]) -> ExitCode {
    let root = phoenix_plugin_runtime::config::default_config_root();
    let token = phoenix_updater::resolve_token(&root);
    let sub = args.first().map(String::as_str).unwrap_or("status");
    if sub == "key-storage" {
        println!("cloud key storage: {}", phoenix_cloud::key_storage_state(&root));
        return ExitCode::SUCCESS;
    }
    if sub == "auto" {
        let mut cfg = load_config(&root).unwrap_or_default();
        let current = cfg.patcher_bool("cloud.auto_sync", false);
        let next = match args.get(1).map(String::as_str) {
            None => current,
            Some("on") => true,
            Some("off") => false,
            _ => {
                eprintln!("usage: phoenix-patcher cloud auto [on|off]");
                return ExitCode::FAILURE;
            }
        };
        if args.get(1).is_some() {
            cfg.set_patcher_value("cloud.auto_sync", serde_json::Value::Bool(next));
            if let Err(err) = save_config(&root, &cfg) {
                eprintln!("cloud auto setting failed: {err}");
                return ExitCode::FAILURE;
            }
        }
        println!("automatic cloud sync: {}", if next { "on" } else { "off" });
        return ExitCode::SUCCESS;
    }
    if matches!(sub, "key-export" | "key-import") {
        let Some(file) = args.get(1).map(PathBuf::from) else {
            eprintln!("usage: phoenix-patcher cloud {sub} <file>");
            return ExitCode::FAILURE;
        };
        let result = if sub == "key-export" {
            phoenix_cloud::export_key(&root, &file)
        } else {
            phoenix_cloud::import_key(&root, &file)
        };
        return match result {
            Ok(()) => {
                println!("cloud key {sub} completed: {}", file.display());
                if sub == "key-export" {
                    eprintln!(
                        "warning: the exported key is plaintext; transport it over a secure channel and delete it after import"
                    );
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("cloud key operation failed: {err}");
                ExitCode::FAILURE
            }
        };
    }
    let result = match sub {
        "status" => phoenix_cloud::status(&root, token.as_deref()),
        "push" => phoenix_cloud::push(&root, token.as_deref()),
        "pull" => phoenix_cloud::pull(&root, token.as_deref()),
        "pull-legacy" => phoenix_cloud::pull_legacy(&root, token.as_deref()),
        "merge" => phoenix_cloud::merge(&root, token.as_deref()),
        _ => {
            eprintln!("usage: phoenix-patcher cloud <status|push|pull|pull-legacy|merge|auto|key-export|key-import|key-storage> [file|on|off]");
            return ExitCode::FAILURE;
        }
    };
    match result {
        Ok(state) => {
            phoenix_cloud::store_state(&root, &state);
            println!(
                "{}: {} (gist {}, updated {})",
                state.phase, state.detail, state.gist_id, state.updated_at
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("cloud failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn print_theme_validation(path: &Path, validation: &phoenix_plugin_runtime::themes::ThemeValidation) {
    let state = if validation.valid() { "valid" } else { "invalid" };
    println!(
        "{}: {} ({} bytes, {} colour tokens, {} imports)",
        path.display(),
        state,
        validation.bytes,
        validation.color_tokens,
        validation.imports
    );
    if let Some(name) = &validation.metadata.name {
        println!("  name: {name}");
    }
    if let Some(author) = &validation.metadata.author {
        println!("  author: {author}");
    }
    for (name, value) in validation.palette.iter().take(12) {
        println!("  palette: {name}: {value}");
    }
    if validation.palette.len() > 12 {
        println!("  palette: and {} more tokens", validation.palette.len() - 12);
    }
    for issue in &validation.issues {
        println!("  issue: {issue}");
    }
}

fn cmd_themes(args: &[String]) -> ExitCode {
    use phoenix_plugin_runtime::themes as themes;
    let root = default_config_root();
    let themes_dir = root.join("themes");
    let sub = args.first().map(String::as_str).unwrap_or("list");
    match sub {
        "list" => {
            let cfg = load_config(&root).unwrap_or_default();
            let enabled: Vec<String> = cfg
                .plugin_settings
                .get("phoenix-themes")
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            let files = themes::installed_theme_files(&root);
            if files.is_empty() {
                println!("No themes installed in {}", themes_dir.display());
                return ExitCode::SUCCESS;
            }
            let mut invalid = 0;
            for rel in files {
                let file = themes_dir.join(&rel);
                match themes::validate_file(&file) {
                    Ok(validation) => {
                        if !validation.valid() {
                            invalid += 1;
                        }
                        print!(
                            "{} [{}]{}: ",
                            rel,
                            if enabled.contains(&rel) { "enabled" } else { "disabled" },
                            if validation.valid() { "" } else { " INVALID" }
                        );
                        if let Some(name) = validation.metadata.name {
                            print!("{name}");
                        } else {
                            print!("{}", file.file_stem().and_then(|s| s.to_str()).unwrap_or("theme"));
                        }
                        println!(" — {} bytes, {} colour tokens", validation.bytes, validation.color_tokens);
                        for issue in validation.issues {
                            println!("  issue: {issue}");
                        }
                    }
                    Err(err) => {
                        invalid += 1;
                        println!("{rel} [INVALID]: {err}");
                    }
                }
            }
            if invalid > 0 { ExitCode::FAILURE } else { ExitCode::SUCCESS }
        }
        "delete" | "restore" => {
            let Some(name) = args.get(1) else {
                eprintln!("usage: phoenix-patcher themes {sub} <theme-file>");
                return ExitCode::FAILURE;
            };
            let result = if sub == "delete" {
                themes::uninstall_theme(&root, name)
            } else {
                themes::restore_theme(&root, name)
            };
            match result {
                Ok(path) => {
                    println!("theme {sub} completed: {}", path.display());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("theme {sub} failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "validate" => {
            let Some(file) = args.get(1).map(PathBuf::from) else {
                eprintln!("usage: phoenix-patcher themes validate <file>");
                return ExitCode::FAILURE;
            };
            match themes::validate_file(&file) {
                Ok(validation) => {
                    print_theme_validation(&file, &validation);
                    if validation.valid() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
                }
                Err(err) => {
                    eprintln!("theme validation failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "palette" => {
            let Some(file) = args.get(1).map(PathBuf::from) else {
                eprintln!("usage: phoenix-patcher themes palette <file>");
                return ExitCode::FAILURE;
            };
            match themes::validate_file(&file) {
                Ok(validation) => {
                    print_theme_validation(&file, &validation);
                    if validation.valid() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
                }
                Err(err) => {
                    eprintln!("theme palette failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "import" => {
            let Some(file) = args.get(1).map(PathBuf::from) else {
                eprintln!("usage: phoenix-patcher themes import <file> [--replace]");
                return ExitCode::FAILURE;
            };
            let replace = args.iter().any(|a| a == "--replace");
            match themes::import_theme(&themes_dir, &file, replace) {
                Ok(path) => {
                    println!("theme imported to {}", path.display());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("theme import failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "export" => {
            let (Some(name), Some(dir)) = (args.get(1), args.get(2).map(PathBuf::from)) else {
                eprintln!("usage: phoenix-patcher themes export <name.css> <directory>");
                return ExitCode::FAILURE;
            };
            match themes::export_theme(&themes_dir, name, &dir) {
                Ok(path) => {
                    println!("theme exported to {}", path.display());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("theme export failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!("usage: phoenix-patcher themes <list|validate|palette|import|export> [file|name] [dir] [--replace]");
            ExitCode::FAILURE
        }
    }
}

fn cmd_backup(args: &[String]) -> ExitCode {
    use phoenix_plugin_runtime::backup as backup;
    let root = default_config_root();
    let sub = args.first().map(String::as_str).unwrap_or("export");
    let result = match sub {
        "export" => {
            let mut options = backup::BackupOptions::default();
            options.config = !args.iter().any(|a| a == "--no-config");
            options.plugin_settings = !args.iter().any(|a| a == "--no-plugin-settings");
            options.themes = !args.iter().any(|a| a == "--no-themes");
            options.quickcss = !args.iter().any(|a| a == "--no-quickcss");
            options.storage = !args.iter().any(|a| a == "--no-storage");
            options.profiles = !args.iter().any(|a| a == "--no-profiles");
            backup::export_backup(&root, options).map(|path| {
                println!("backup written to {}", path.display());
            })
        }
        "latest" => backup::latest_backup(&root)
            .ok_or_else(|| backup::BackupError::NotFound(root.join("backup").display().to_string()))
            .map(|path| println!("{}", path.display())),
        "validate" | "restore" => {
            let Some(file) = args.get(1).map(PathBuf::from) else {
                eprintln!("usage: phoenix-patcher backup {sub} <file> [--replace]");
                return ExitCode::FAILURE;
            };
            if sub == "validate" {
                backup::preview_archive(&file).map(|preview| {
                    println!(
                        "backup ok: {} files, {} bytes; paths: {}",
                        preview.files, preview.bytes, preview.paths.join(", ")
                    );
                })
            } else {
                let replace = args.iter().any(|a| a == "--replace");
                backup::restore_backup(&root, &file, replace).map(|preview| {
                    println!(
                        "restored {} files ({} bytes); mode {}",
                        preview.files,
                        preview.bytes,
                        if replace { "replace" } else { "merge" }
                    );
                })
            }
        }
        _ => {
            eprintln!("usage: phoenix-patcher backup <export|validate|restore|latest> [file] [--replace]");
            return ExitCode::FAILURE;
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("backup failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_profiles(args: &[String]) -> ExitCode {
    use phoenix_plugin_runtime::profiles as profiles;
    let root = default_config_root();
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let result: Result<(), String> = (|| {
        match sub {
            "list" => {
                for profile in profiles::list_profiles(&root) {
                    println!(
                        "{} {} (updated {}, plugins {}, themes {})",
                        if profile.active { "*" } else { " " },
                        profile.name,
                        profile.updated_at,
                        profile.plugin_count,
                        profile.theme_count
                    );
                }
            }
            "capture" => {
                let name = args.get(1).ok_or("missing profile name")?;
                profiles::capture_profile(&root, name).map_err(|e| e.to_string())?;
                println!("captured profile {name}");
            }
            "activate" => {
                let name = args.get(1).ok_or("missing profile name")?;
                profiles::activate_profile(&root, name).map_err(|e| e.to_string())?;
                println!("activated profile {name}");
            }
            "duplicate" => {
                let (from, to) = (args.get(1).ok_or("missing source")?, args.get(2).ok_or("missing destination")?);
                profiles::duplicate_profile(&root, from, to).map_err(|e| e.to_string())?;
                println!("duplicated {from} to {to}");
            }
            "rename" => {
                let (from, to) = (args.get(1).ok_or("missing source")?, args.get(2).ok_or("missing destination")?);
                profiles::rename_profile(&root, from, to).map_err(|e| e.to_string())?;
                println!("renamed {from} to {to}");
            }
            "delete" => {
                let name = args.get(1).ok_or("missing profile name")?;
                profiles::delete_profile(&root, name).map_err(|e| e.to_string())?;
                println!("deleted profile {name}");
            }
            "export" => {
                let (name, path) = (args.get(1).ok_or("missing profile name")?, args.get(2).ok_or("missing output file")?);
                let target = PathBuf::from(path);
                profiles::export_profile(&root, name, &target).map_err(|e| e.to_string())?;
                println!("exported profile {name} to {}", target.display());
            }
            "import" => {
                let (path, name) = (args.get(1).ok_or("missing input file")?, args.get(2).ok_or("missing profile name")?);
                profiles::import_profile(&root, &PathBuf::from(path), Some(name)).map_err(|e| e.to_string())?;
                println!("imported profile {name}");
            }
            _ => return Err("usage: phoenix-patcher profiles <list|capture|activate|duplicate|rename|delete|export|import> ...".into()),
        }
        Ok(())
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("profiles failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_notifications(args: &[String]) -> ExitCode {
    use phoenix_plugin_runtime::notifications as notifications;
    let root = default_config_root();
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let result: Result<(), String> = match sub {
        "list" => {
            let center = notifications::load_center(&root);
            println!("do-not-disturb: {}", if center.do_not_disturb { "on" } else { "off" });
            for n in &center.notifications {
                let progress = n
                    .progress
                    .map(|value| format!(" [{value:.0}%]"))
                    .unwrap_or_default();
                println!(
                    "[{}] {:?} {} {}{}: {}",
                    if n.read { "read" } else { "unread" },
                    n.severity,
                    n.id,
                    n.title,
                    progress,
                    n.body
                );
                if !n.actions.is_empty() {
                    println!(
                        "  actions: {}",
                        n.actions
                            .iter()
                            .map(|action| format!("{} ({})", action.label, action.id))
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
            }
            Ok(())
        }
        "mark-read" => args
            .get(1)
            .ok_or_else(|| "missing notification id".to_string())
            .and_then(|id| notifications::mark_read(&root, id).map_err(|e| e.to_string()))
            .map(|_| ()),
        "mark-all-read" => notifications::mark_all_read(&root).map_err(|e| e.to_string()).map(|_| ()),
        "clear" => notifications::clear(&root).map_err(|e| e.to_string()),
        "dnd" => match args.get(1).map(String::as_str) {
            Some("on") => notifications::set_do_not_disturb(&root, true).map_err(|e| e.to_string()),
            Some("off") => notifications::set_do_not_disturb(&root, false).map_err(|e| e.to_string()),
            _ => Err("usage: phoenix-patcher notifications dnd <on|off>".into()),
        },
        _ => Err("usage: phoenix-patcher notifications <list|mark-read|mark-all-read|clear|dnd> [id|on|off]".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("notifications failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn ipc_query(addr: &str, cmd: &str) -> Option<serde_json::Value> {
    let mut stream = TcpStream::connect(addr).ok()?;
    writeln!(stream, "{}", serde_json::json!({ "cmd": cmd })).ok()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    serde_json::from_str::<serde_json::Value>(line.trim())
        .ok()?
        .get("data")
        .cloned()
}

fn cmd_scheduler(args: &[String]) -> ExitCode {
    use phoenix_plugin_runtime::scheduler;
    let root = default_config_root();
    let sub = args.first().map(String::as_str).unwrap_or("list");
    match sub {
        "list" => {
            let filter = args.get(1).map(String::as_str);
            let tasks = match scheduler::load_tasks(&root) {
                Ok(tasks) => tasks,
                Err(err) => {
                    eprintln!("scheduler load failed: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let tasks: Vec<_> = tasks
                .into_iter()
                .filter(|task| filter.is_none_or(|plugin| plugin == task.plugin_id))
                .collect();
            if tasks.is_empty() {
                println!("No scheduled automation tasks.");
                return ExitCode::SUCCESS;
            }
            println!("{} scheduled automation task(s):", tasks.len());
            for task in tasks {
                let repeat = task
                    .repeat_ms
                    .map(|ms| format!(" repeat={ms}ms"))
                    .unwrap_or_default();
                println!(
                    "  {}:{} topic={} run_at_ms={}{}",
                    task.plugin_id, task.id, task.topic, task.run_at_ms, repeat
                );
            }
            println!("Payloads are intentionally not printed.");
            ExitCode::SUCCESS
        }
        "cancel" => {
            let (Some(plugin), Some(id)) = (args.get(1), args.get(2)) else {
                eprintln!("usage: phoenix-patcher scheduler cancel <plugin_id> <task_id>");
                return ExitCode::FAILURE;
            };
            match scheduler::cancel_task(&root, plugin, id) {
                Ok(true) => {
                    println!("Cancelled scheduled task {plugin}:{id}.");
                    ExitCode::SUCCESS
                }
                Ok(false) => {
                    eprintln!("scheduled task not found: {plugin}:{id}");
                    ExitCode::FAILURE
                }
                Err(err) => {
                    eprintln!("scheduler cancel failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            usage();
            ExitCode::FAILURE
        }
    }
}

fn cmd_diagnostics(args: &[String]) -> ExitCode {
    let root = default_config_root();
    let sub = args.first().map(String::as_str).unwrap_or("print");
    let cfg = load_config(&root).unwrap_or_default();
    let runtime = ipc_query(&cfg.ipc_addr, "status")
        .and_then(|v| serde_json::from_value::<phoenix_plugin_runtime::HostStatus>(v).ok());
    let plugins = ipc_query(&cfg.ipc_addr, "plugins")
        .and_then(|v| serde_json::from_value::<Vec<phoenix_plugin_runtime::PluginStatus>>(v).ok())
        .unwrap_or_default();
    let logs = ipc_query(&cfg.ipc_addr, "logs")
        .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
        .unwrap_or_default();
    let report = phoenix_plugin_runtime::diagnostics::collect_diagnostics(
        &root,
        runtime.as_ref(),
        &plugins,
        &logs,
    );
    match sub {
        "print" => match serde_json::to_string_pretty(&report) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("diagnostics serialization failed: {err}");
                ExitCode::FAILURE
            }
        },
        "export" => match phoenix_plugin_runtime::diagnostics::export_diagnostics(&root, &report) {
            Ok(path) => {
                println!("diagnostics written to {}", path.display());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("diagnostics failed: {err}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("usage: phoenix-patcher diagnostics <print|export>");
            ExitCode::FAILURE
        }
    }
}

fn cmd_update(args: &[String]) -> ExitCode {
    use phoenix_updater as upd;
    let root = phoenix_plugin_runtime::config::default_config_root();
    let sub = args.first().map(String::as_str).unwrap_or("check");
    let token = upd::resolve_token(&root);
    let token = token.as_deref();
    if sub == "auto" {
        let mut cfg = load_config(&root).unwrap_or_default();
        let current = cfg.patcher_bool("updater.auto_check", true);
        let next = match args.get(1).map(String::as_str) {
            None => current,
            Some("on") => true,
            Some("off") => false,
            _ => {
                eprintln!("usage: phoenix-patcher update auto [on|off]");
                return ExitCode::FAILURE;
            }
        };
        if args.get(1).is_some() {
            cfg.set_patcher_value("updater.auto_check", serde_json::Value::Bool(next));
            if let Err(err) = save_config(&root, &cfg) {
                eprintln!("update auto setting failed: {err}");
                return ExitCode::FAILURE;
            }
        }
        println!("automatic update check: {}", if next { "on" } else { "off" });
        return ExitCode::SUCCESS;
    }
    let result = match sub {
        "check" => upd::check(upd::current_version(), upd::RELEASE_REPO, token).map(|status| {
            upd::store_state(
                &root,
                &upd::UpdateState {
                    phase: "checked".into(),
                    detail: String::new(),
                    status: Some(status.clone()),
                },
            );
            println!(
                "current {} | latest {} | update available: {}",
                status.current, status.latest, status.update_available
            );
        }),
        "download" => upd::fetch_latest_release(upd::RELEASE_REPO, token).and_then(|release| {
            let staged = upd::download_release(&release, &root, token)?;
            upd::store_state(
                &root,
                &upd::UpdateState {
                    phase: "downloaded".into(),
                    detail: format!("{} files staged", staged.len()),
                    status: upd::load_state(&root).status,
                },
            );
            for path in &staged {
                println!("staged {}", path.display());
            }
            Ok(())
        }),
        "rollback" => upd::rollback_install().map(|restored| {
            upd::store_state(
                &root,
                &upd::UpdateState {
                    phase: "rolled back".into(),
                    detail: "restart Phoenix to load the restored binaries".into(),
                    status: upd::load_state(&root).status,
                },
            );
            for path in &restored {
                println!("restored {}", path.display());
            }
            println!("restart Phoenix to load the restored binaries");
        }),
        "apply" => upd::apply_staged(&root).map(|applied| {
            upd::store_state(
                &root,
                &upd::UpdateState {
                    phase: "applied".into(),
                    detail: "restart Phoenix to load the update".into(),
                    status: upd::load_state(&root).status,
                },
            );
            for path in &applied {
                println!("updated {}", path.display());
            }
            println!("restart Phoenix to load the update");
        }),
        "run" => upd::check(upd::current_version(), upd::RELEASE_REPO, token).and_then(|status| {
            if !status.update_available {
                println!("already up to date ({})", status.current);
                upd::store_state(
                    &root,
                    &upd::UpdateState {
                        phase: "checked".into(),
                        detail: "up to date".into(),
                        status: Some(status),
                    },
                );
                return Ok(());
            }
            let release = upd::fetch_latest_release(upd::RELEASE_REPO, token)?;
            let staged = upd::download_release(&release, &root, token)?;
            println!("staged {} files", staged.len());
            let applied = upd::apply_staged(&root)?;
            upd::store_state(
                &root,
                &upd::UpdateState {
                    phase: "applied".into(),
                    detail: "restart Phoenix to load the update".into(),
                    status: Some(status),
                },
            );
            for path in &applied {
                println!("updated {}", path.display());
            }
            println!("restart Phoenix to load the update");
            Ok(())
        }),
        _ => {
            eprintln!("usage: phoenix-patcher update <check|download|apply|rollback|run|auto> [on|off]");
            return ExitCode::FAILURE;
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("update failed: {err}");
            ExitCode::FAILURE
        }
    }
}


/// Resident low-level keyboard hook companion (Windows): eats Enter keydowns
/// while the client composer holds a draft, asks the loader IPC for the
/// plugin verdict, and replays the key unless dropped. This is the only
/// point where the submit can be suppressed: the client consumes Enter on a
/// non-queued input path invisible to every in-process mechanism.
#[cfg(windows)]
fn cmd_kbdhook(_args: &[String]) -> ExitCode {
    run_kbdhook();
    ExitCode::SUCCESS
}

#[cfg(windows)]
fn run_kbdhook() {
    use std::sync::mpsc;
    use std::sync::Mutex;
    use std::thread;
    use windows_sys::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, GetForegroundWindow, GetMessageW, GetWindowThreadProcessId,
        SetWindowsHookExW, KBDLLHOOKSTRUCT, MSG, WH_KEYBOARD_LL, WM_KEYDOWN, WM_SYSKEYDOWN,
    };

    const MAGIC: usize = 0x5048_5845; // "PHXE"
    struct State {
        pid: u32,
        draft_len: usize,
    }
    static STATE: Mutex<Option<State>> = Mutex::new(None);

    let cfg = load_config(&default_config_root()).unwrap_or_default();
    let addr = cfg.ipc_addr.clone();

    // state poller: keeps the draft-length cache fresh without blocking the hook
    {
        let addr = addr.clone();
        thread::spawn(move || loop {
            if let Some(v) = ipc_query(&addr, "composer_tap_state") {
                let pid = v.get("pid").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                let len = v.get("draft_len").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                if pid != 0 {
                    if let Ok(mut st) = STATE.lock() {
                        *st = Some(State { pid, draft_len: len });
                    }
                }
            }
            thread::sleep(std::time::Duration::from_millis(250));
        });
    }

    let (tx, rx) = mpsc::channel::<()>();

    // worker: round-trips the verdict and replays Enter on pass
    {
        let addr = addr.clone();
        thread::spawn(move || {
            while rx.recv().is_ok() {
                let verdict = ipc_query(&addr, "composer_tap_enter");
                let action = verdict
                    .as_ref()
                    .and_then(|v| v.get("action"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("pass");
                eprintln!("kbdhook verdict: {action}");
                if action == "drop" {
                    continue; // key already eaten — nothing to replay
                }
                // replay Enter (keydown+keyup) tagged so the hook passes it
                unsafe {
                    let mut inputs = [
                        INPUT {
                            r#type: INPUT_KEYBOARD,
                            Anonymous: INPUT_0 {
                                ki: KEYBDINPUT {
                                    wVk: 0x0d,
                                    wScan: 0x1c,
                                    dwFlags: 0,
                                    time: 0,
                                    dwExtraInfo: MAGIC,
                                },
                            },
                        },
                        INPUT {
                            r#type: INPUT_KEYBOARD,
                            Anonymous: INPUT_0 {
                                ki: KEYBDINPUT {
                                    wVk: 0x0d,
                                    wScan: 0x1c,
                                    dwFlags: KEYEVENTF_KEYUP,
                                    time: 0,
                                    dwExtraInfo: MAGIC,
                                },
                            },
                        },
                    ];
                    SendInput(2, inputs.as_mut_ptr(), std::mem::size_of::<INPUT>() as i32);
                }
            }
        });
    }

    static PENDING_KEYUPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    unsafe extern "system" fn hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if code >= 0 {
            let kb = unsafe { &*(lparam as *const KBDLLHOOKSTRUCT) };
            if kb.vkCode == 0x0d && kb.dwExtraInfo != MAGIC {
                let down = wparam as u32 == WM_KEYDOWN || wparam as u32 == WM_SYSKEYDOWN;
                let up = wparam as u32 == 0x101 || wparam as u32 == 0x105;
                if up && PENDING_KEYUPS.load(std::sync::atomic::Ordering::Relaxed) > 0 {
                    PENDING_KEYUPS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    return 1; // keyup belonging to an eaten keydown
                }
                if down {
                    let (eat, dbg_len, dbg_pid, dbg_fgpid) = {
                        let st = STATE.lock().ok();
                        match st.as_ref().and_then(|o| o.as_ref()) {
                            Some(st) if st.draft_len > 0 => {
                                let fg = unsafe { GetForegroundWindow() };
                                let mut pid: u32 = 0;
                                unsafe { GetWindowThreadProcessId(fg, &mut pid) };
                                (pid == st.pid, st.draft_len, st.pid, pid)
                            }
                            _ => (false, 0, 0, 0),
                        }
                    };
                    {
                        static LOGGED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
                        if LOGGED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 12 {
                            eprintln!("kbdhook enter: eat={eat} draft_len={dbg_len} client_pid={dbg_pid} fg_pid={dbg_fgpid}");
                        }
                    }
                    if eat {
                        PENDING_KEYUPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if let Ok(g) = TX_STATIC.lock() {
                            if let Some(w) = g.as_ref() {
                                let _ = w.0.send(());
                            }
                        }
                        return 1;
                    }
                }
            }
        }
        unsafe { CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam) }
    }

    // channel sender shared with the hook via thread-local-copy static
    struct SendWrap(mpsc::Sender<()>);
    unsafe impl Send for SendWrap {}
    unsafe impl Sync for SendWrap {}
    static TX_STATIC: Mutex<Option<SendWrap>> = Mutex::new(None);
    if let Ok(mut g) = TX_STATIC.lock() {
        *g = Some(SendWrap(tx));
    }
    const MAGIC_USIZE: usize = MAGIC;
    let _ = MAGIC_USIZE;
    unsafe {
        let hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook_proc), std::ptr::null_mut(), 0);
        if hook.is_null() {
            eprintln!("kbdhook: SetWindowsHookEx failed");
            return;
        }
        eprintln!("kbdhook: resident hook active");
        let mut msg: MSG = std::mem::zeroed();
        loop {
            let r = GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0);
            if r <= 0 {
                break;
            }
        }
    }
}

#[cfg(windows)]
fn cmd_shortcuts(args: &[String]) -> ExitCode {
    let remove = args.first().map(String::as_str) == Some("remove");
    let launcher = match env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cannot resolve current exe: {e}");
            return ExitCode::FAILURE;
        }
    };
    match shortcuts::sync(&launcher, remove) {
        Ok(()) => {
            println!("{}", if remove { "shortcuts removed" } else { "shortcuts installed" });
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("shortcuts: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    #[cfg(windows)]
    if let Some(core) = running_as_shim() {
        // Invoked under the client name: act as a launch shim for the real
        // binary. Forward only known launch flags, drop the rest silently.
        let mut launch_args: Vec<String> = Vec::new();
        for a in &args {
            if a == "--safe-mode" || a == "--ipc" || a == "--proxy" {
                launch_args.push(a.clone());
            }
        }
        // preserve env toggles the launcher would otherwise strip
        if env::var_os("PHOENIX_MOD_IPC").is_some() {
            launch_args.push("--ipc".to_string());
        }
        if env::var_os("PHOENIX_MOD_PROXY").is_some() {
            launch_args.push("--proxy".to_string());
        }
        launch_args.push("--binary".to_string());
        launch_args.push(core.display().to_string());
        return cmd_launch(&launch_args);
    }
    let Some(cmd) = args.first().map(String::as_str) else {
        usage();
        return ExitCode::FAILURE;
    };
    match cmd {
        "check" => cmd_check(&args[1..]),
        "plugins" => cmd_plugins(&args[1..]),
        "ipc" => cmd_ipc(&args[1..]),
        "update" => cmd_update(&args[1..]),
        "cloud" => cmd_cloud(&args[1..]),
        "themes" => cmd_themes(&args[1..]),
        "backup" => cmd_backup(&args[1..]),
        "profiles" => cmd_profiles(&args[1..]),
        "notifications" => cmd_notifications(&args[1..]),
        "scheduler" => cmd_scheduler(&args[1..]),
        "diagnostics" => cmd_diagnostics(&args[1..]),
        "launch" => cmd_launch(&args[1..]),
        #[cfg(windows)]
        "install" => cmd_install(),
        #[cfg(windows)]
        "uninstall" => cmd_uninstall(),
        #[cfg(windows)]
        "kbdhook" => cmd_kbdhook(&args[1..]),
        #[cfg(windows)]
        "shortcuts" => cmd_shortcuts(&args[1..]),
        "recovery" => cmd_recovery(&args[1..]),
        "-h" | "--help" | "help" => {
            usage();
            ExitCode::SUCCESS
        }
        _ => {
            usage();
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::replace_dir_all;

    #[test]
    fn replace_dir_all_removes_stale_files() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-cli-install-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let src = root.join("src");
        let dst = root.join("dst");
        std::fs::create_dir_all(src.join("nested")).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(src.join("nested/new.txt"), "new").unwrap();
        std::fs::write(dst.join("stale.txt"), "stale").unwrap();
        replace_dir_all(&src, &dst).unwrap();
        assert_eq!(std::fs::read_to_string(dst.join("nested/new.txt")).unwrap(), "new");
        assert!(!dst.join("stale.txt").exists());
        let _ = std::fs::remove_dir_all(root);
    }
}
