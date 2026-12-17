use std::ffi::c_void;
#[cfg(target_os = "linux")]
use std::ffi::CStr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};


#[cfg(windows)]
use crate::mem as libc;

use phoenix_elf_scanner::{
    SETTINGS_NODE_SIZE, locate_macos_settings_hooks_bytes, locate_user_settings_bytes,
};

use phoenix_plugin_runtime::config::{default_config_root, load_config};
use phoenix_plugin_runtime::manifest::discover_plugins;
use phoenix_plugin_runtime::ui_icons as sidebar;

use crate::native_ui::sidebar_title;

type NodePredicateFn = unsafe extern "C" fn(*const c_void, *const u8, usize) -> bool;
type PanelTitleFn = unsafe extern "C" fn(*mut c_void, u8, u64, u64) -> *mut c_void;
type SharedStringFromStaticFn = unsafe extern "C" fn(*mut c_void, *const u8, usize);
type PanelSectionFilterFn = unsafe extern "C" fn(*const c_void, usize) -> usize;

static ORIG_NODE_PREDICATE: AtomicUsize = AtomicUsize::new(0);
static ORIG_PANEL_VISIBLE: AtomicUsize = AtomicUsize::new(0);
static ORIG_PANEL_TITLE: AtomicUsize = AtomicUsize::new(0);
static SHARED_STRING_FROM_STATIC: AtomicUsize = AtomicUsize::new(0);
static SPLIT_BACKUP_PANEL_ENABLED: AtomicBool = AtomicBool::new(false);
static EXTRA_SPLIT_PANELS_ENABLED: AtomicBool = AtomicBool::new(false);
static ORIG_PANEL_SECTION_FILTER: AtomicUsize = AtomicUsize::new(0);
static PATCHER_PANEL_ID: AtomicU8 = AtomicU8::new(0x15);
static PLUGINS_PANEL_ID: AtomicU8 = AtomicU8::new(0x16);
static THEMES_PANEL_ID: AtomicU8 = AtomicU8::new(0x17);
static CLOUD_PANEL_ID: AtomicU8 = AtomicU8::new(0x1b);

fn configure_staff_panel_ids(seam: &phoenix_elf_scanner::UserSettingsSeam) {
    let mut ids = if cfg!(windows) {
        [0x16, 0x17, 0x15]
    } else {
        seam.staff_panel_ids
            .unwrap_or(if seam.panel_node_mapper.is_some() {
                [0x16, 0x17, 0x18]
            } else {
                [0x15, 0x16, 0x17]
            })
    };
    if !cfg!(windows)
        && seam.panel_node_mapper.is_some()
        && let Some(developer_panel) = seam.developer_panel_id
    {
        ids[2] = developer_panel;
    }
    PATCHER_PANEL_ID.store(ids[0], Ordering::Release);
    PLUGINS_PANEL_ID.store(ids[1], Ordering::Release);
    THEMES_PANEL_ID.store(ids[2], Ordering::Release);
    CLOUD_PANEL_ID.store(
        if seam.panel_node_mapper.is_some() {
            0x1b
        } else {
            0x1a
        },
        Ordering::Release,
    );
}

pub(crate) fn extra_panel_ids() -> [u8; 3] {
    // Subscriptions, Registered Games and Billing have dedicated split renderers.
    // They are moved into the Phoenix section below and their render output is replaced.
    [0x1c, 0x14, 0x1e]
}

pub(crate) fn staff_panel_ids() -> [u8; 3] {
    [
        PATCHER_PANEL_ID.load(Ordering::Acquire),
        PLUGINS_PANEL_ID.load(Ordering::Acquire),
        THEMES_PANEL_ID.load(Ordering::Acquire),
    ]
}

unsafe extern "C" fn hooked_panel_section_filter(ctx: *const c_void, panel: usize) -> usize {
    if matches!(panel as u8, 0x15 | 0x16 | 0x17 | 0x18)
        || (panel as u8 == 0x0d && SPLIT_BACKUP_PANEL_ENABLED.load(Ordering::Acquire))
    {
        return panel;
    }
    let orig = ORIG_PANEL_SECTION_FILTER.load(Ordering::Acquire);
    if orig == 0 {
        return 0xff;
    }
    let f: PanelSectionFilterFn = unsafe { std::mem::transmute(orig) };
    unsafe { f(ctx, panel) }
}

unsafe extern "C" fn hooked_panel_title(
    sret: *mut c_void,
    panel: u8,
    arg2: u64,
    arg3: u64,
) -> *mut c_void {
    phoenix_plugin_runtime::record_panel_title_call(panel);
    let [patcher, plugins, themes] = staff_panel_ids();
    let custom: Option<&'static str> = if panel == patcher {
        Some(sidebar_title(sidebar::OVERVIEW))
    } else if panel == plugins {
        Some(sidebar_title(sidebar::PLUGINS))
    } else if panel == themes {
        Some(sidebar_title(sidebar::THEMES))
    } else if panel == 0x0d && SPLIT_BACKUP_PANEL_ENABLED.load(Ordering::Acquire) {
        Some(sidebar_title(sidebar::BACKUP))
    } else {
        let [updater, changelog, cloud] = extra_panel_ids();
        if EXTRA_SPLIT_PANELS_ENABLED.load(Ordering::Acquire) && panel == updater {
            Some(sidebar_title(sidebar::UPDATER))
        } else if EXTRA_SPLIT_PANELS_ENABLED.load(Ordering::Acquire) && panel == changelog {
            Some(sidebar_title(sidebar::CHANGELOG))
        } else if EXTRA_SPLIT_PANELS_ENABLED.load(Ordering::Acquire) && panel == cloud {
            Some(sidebar_title(sidebar::CLOUD))
        } else {
            None
        }
    };
    if let Some(label) = custom {
        let ss_addr = SHARED_STRING_FROM_STATIC.load(Ordering::Acquire);
        if ss_addr != 0 {
            let make_ss: SharedStringFromStaticFn = unsafe { std::mem::transmute(ss_addr) };
            unsafe { make_ss(sret, label.as_ptr(), label.len()) };
            return sret;
        }
    }
    let orig = ORIG_PANEL_TITLE.load(Ordering::Acquire);
    let f: PanelTitleFn = unsafe { std::mem::transmute(orig) };
    unsafe { f(sret, panel, arg2, arg3) }
}

#[cfg(target_os = "macos")]
type MacSharedString = [u64; 3];
#[cfg(target_os = "macos")]
type MacPanelTitleFn = unsafe extern "C" fn(u8) -> MacSharedString;
#[cfg(target_os = "macos")]
type MacSharedStringFromStaticFn = unsafe extern "C" fn(*const u8, usize) -> MacSharedString;

#[cfg(target_os = "macos")]
#[allow(improper_ctypes_definitions)]
unsafe extern "C" fn hooked_panel_title_macos(panel: u8) -> MacSharedString {
    phoenix_plugin_runtime::record_panel_title_call(panel);
    let custom: Option<&'static str> = match panel {
        0x14 => Some(phoenix_plugin_runtime::localization::APP_NAME),
        _ => None,
    };
    if let Some(label) = custom {
        let ss_addr = SHARED_STRING_FROM_STATIC.load(Ordering::Acquire);
        if ss_addr != 0 {
            let make_ss: MacSharedStringFromStaticFn = unsafe { std::mem::transmute(ss_addr) };
            return unsafe { make_ss(label.as_ptr(), label.len()) };
        }
    }
    let orig = ORIG_PANEL_TITLE.load(Ordering::Acquire);
    if orig == 0 {
        return [0; 3];
    }
    let f: MacPanelTitleFn = unsafe { std::mem::transmute(orig) };
    unsafe { f(panel) }
}

unsafe extern "C" fn hooked_panel_visible(panel: u8, flags: u64) -> bool {
    // Expose Desktop Staff/Dev panels inside our Ashwing section in User Settings.
    if staff_panel_ids().contains(&panel)
        || (EXTRA_SPLIT_PANELS_ENABLED.load(Ordering::Acquire)
            && extra_panel_ids().contains(&panel))
        || (panel == 0x0d && SPLIT_BACKUP_PANEL_ENABLED.load(Ordering::Acquire))
    {
        return true;
    }
    if panel == 0 {
        return false;
    }
    if cfg!(target_os = "macos") && panel == 0x14 {
        return true;
    }
    // Clean-room reimplementation of the PE panel visibility bit-test. Discord packs
    // account/build entitlements into `flags`; most panels are visible by default and
    // only the staff/dev/feature-gated panels have bit rules.
    const STAFF: u64 = 1 << 56;
    match panel {
        0x09 => flags & (STAFF | (1 << 8)) != 0,
        0x0d => flags & (STAFF | (1 << 16)) != 0,
        0x10 => flags & (1 << 40) != 0,
        0x11 => flags & (STAFF | (1 << 48)) != 1 << 48,
        0x14 => flags & (STAFF | (1 << 24)) != 1 << 24,
        0x16 | 0x17 | 0x18 => flags & STAFF != 0,
        0x19 if flags & 1 == 0 => flags & (1 << 32) != 0,
        _ => true,
    }
}

unsafe extern "C" fn hooked_node_predicate(
    ctx: *const c_void,
    id_ptr: *const u8,
    id_len: usize,
) -> bool {
    if !id_ptr.is_null() && id_len < 128 {
        let slice = unsafe { std::slice::from_raw_parts(id_ptr, id_len) };
        const REPURPOSED_NODES: &[&[u8]] = &[
            b"clips_panel",
            b"phoenix_panel",
            b"premium_guild_subscriptions_panel",
            b"clips_general_category",
            b"developer_category",
            b"premium_guild_subscriptions_category",
            b"discord_stats_popout",
            b"capture_performance_trace",
            b"change_log_clear",
            b"rn_safety_privacy_policy",
            b"rn_safety_terms_of_service",
            b"rn_clear_web_browser_data",
            b"account_info_username_setting",
            b"account_info_email_setting",
            b"account_info_phone_setting",
        ];
        if slice.starts_with(b"phoenix_patcher")
            || slice.starts_with(b"phoenix_mod_")
            || REPURPOSED_NODES.contains(&slice)
        {
            return true;
        }
    }
    let orig = ORIG_NODE_PREDICATE.load(Ordering::Acquire);
    if orig == 0 {
        return false;
    }
    let f: NodePredicateFn = unsafe { std::mem::transmute(orig) };
    unsafe { f(ctx, id_ptr, id_len) }
}

const NODE_KIND_SECTION: u64 = 1;
const NODE_KIND_SIDEBAR_ITEM: u64 = 2;
const NODE_KIND_PANEL: u64 = 3;
const NODE_KIND_CATEGORY: u64 = 6;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct RawSettingsNode {
    bytes: [u8; SETTINGS_NODE_SIZE],
}

impl RawSettingsNode {
    fn zeroed() -> Self {
        let mut bytes = [0u8; SETTINGS_NODE_SIZE];
        bytes[0x00] = 0xff;
        bytes[0x38] = 0xff;
        let mut node = Self { bytes };
        node.write_u64(0x50, 8);
        node
    }

    fn write_u64(&mut self, offset: usize, val: u64) {
        self.bytes[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
    }

    fn write_str(&mut self, offset: usize, s: &'static str) {
        self.write_u64(offset, s.as_ptr() as u64);
        self.write_u64(offset + 8, s.len() as u64);
    }

    fn set_literal_title(&mut self, title: &'static str) {
        self.write_u64(0x70, 1);
        self.write_u64(0x78, 0);
        self.write_str(0x80, title);
    }

    fn set_children(&mut self, slice: &'static [RawSettingsNode]) {
        self.write_u64(0x60, slice.as_ptr() as u64);
        self.write_u64(0x68, slice.len() as u64);
    }

    fn make(
        id: &'static str,
        title: &'static str,
        kind: u64,
        children: &'static [RawSettingsNode],
    ) -> Self {
        let mut node = Self::zeroed();
        node.write_str(0x40, id);
        node.set_literal_title(title);
        if !children.is_empty() {
            node.set_children(children);
        }
        node.write_u64(0xc0, kind);
        node
    }
}

fn leak_str(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

fn leak_nodes(nodes: Vec<RawSettingsNode>) -> &'static [RawSettingsNode] {
    Box::leak(nodes.into_boxed_slice())
}

#[cfg(windows)]
pub(crate) fn find_main_exe_base() -> Option<usize> {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize;
    (base != 0).then_some(base)
}

#[cfg(target_os = "linux")]

pub(crate) fn find_main_exe_base() -> Option<usize> {
    let mut base: usize = 0;
    unsafe extern "C" fn cb(
        info: *mut libc::dl_phdr_info,
        _size: libc::size_t,
        data: *mut libc::c_void,
    ) -> libc::c_int {
        unsafe {
            if info.is_null() {
                return 0;
            }
            let name_ptr = (*info).dlpi_name;
            let is_main = name_ptr.is_null() || CStr::from_ptr(name_ptr).to_bytes().is_empty();
            if is_main {
                *(data as *mut usize) = (*info).dlpi_addr as usize;
                return 1;
            }
            0
        }
    }

    let found = unsafe {
        libc::dl_iterate_phdr(Some(cb), (&mut base as *mut usize).cast::<libc::c_void>())
    };
    if found != 0 { Some(base) } else { None }
}

#[cfg(target_os = "macos")]
#[allow(deprecated)]
pub(crate) fn find_main_exe_base() -> Option<usize> {
    // Inserted libraries are image 0 under DYLD_INSERT_LIBRARIES, so the main
    // executable is not necessarily at index zero.
    unsafe {
        let mut path_buf = [0 as libc::c_char; 4096];
        let mut len = path_buf.len() as u32;
        let own_path = if libc::_NSGetExecutablePath(path_buf.as_mut_ptr(), &mut len) == 0 {
            Some(
                std::ffi::CStr::from_ptr(path_buf.as_ptr())
                    .to_bytes()
                    .to_vec(),
            )
        } else {
            None
        };
        let count = libc::_dyld_image_count();
        let mut fallback = None;
        for index in 0..count {
            let name = libc::_dyld_get_image_name(index);
            if name.is_null() {
                continue;
            }
            let name_bytes = std::ffi::CStr::from_ptr(name).to_bytes();
            let slide = libc::_dyld_get_image_vmaddr_slide(index);
            if own_path.as_deref() == Some(name_bytes) {
                return (slide >= 0).then_some(slide as usize);
            }
            if fallback.is_none()
                && !name_bytes.ends_with(b".dylib")
                && !name_bytes.starts_with(b"/usr/lib/")
            {
                fallback = (slide >= 0).then_some(slide as usize);
            }
        }
        fallback
    }

}

fn build_phoenix_section(split_backup_panel: bool) -> RawSettingsNode {
    let config_root = default_config_root();
    let cfg = load_config(&config_root).unwrap_or_default();
    let language = phoenix_plugin_runtime::localization::Language::parse(&cfg.language);
    let discovered: Vec<_> = discover_plugins(&config_root.join("plugins"))
        .into_iter()
        .flatten()
        .collect();

    let overview_cats = leak_nodes(vec![
        RawSettingsNode::make(
            "phoenix_mod_runtime_cat",
            "Clean-Room Mod Loader Active (IPC 127.0.0.1:43910 · Proxy 127.0.0.1:43911)",
            NODE_KIND_CATEGORY,
            &[],
        ),
        RawSettingsNode::make(
            "phoenix_mod_quick_cat",
            "Manage plugins via ~/.config/phoenix-patcher/plugins or phoenix-patcher CLI",
            NODE_KIND_CATEGORY,
            &[],
        ),
    ]);
    let overview_panel = leak_nodes(vec![RawSettingsNode::make(
        "phoenix_mod_overview_panel",
        sidebar::OVERVIEW.title(language),
        NODE_KIND_PANEL,
        overview_cats,
    )]);

    let mut plugin_cats = Vec::new();
    if discovered.is_empty() {
        plugin_cats.push(RawSettingsNode::make(
            "phoenix_mod_no_plugins",
            "No plugins installed in ~/.config/phoenix-patcher/plugins",
            NODE_KIND_CATEGORY,
            &[],
        ));
    } else {
        for p in &discovered {
            let m = &p.manifest;
            let id = leak_str(format!("phoenix_mod_plugin_{}", m.id));
            let status = if cfg.is_enabled_with_default(&m.id, m.default_enabled()) {
                "enabled"
            } else {
                "disabled"
            };
            let title = leak_str(format!("{} v{} ({status})", m.name, m.version));
            plugin_cats.push(RawSettingsNode::make(id, title, NODE_KIND_CATEGORY, &[]));
        }
    }
    let plugins_panel = leak_nodes(vec![RawSettingsNode::make(
        "phoenix_mod_plugins_panel",
        sidebar::PLUGINS.title(language),
        NODE_KIND_PANEL,
        leak_nodes(plugin_cats),
    )]);

    let themes_cats = leak_nodes(vec![RawSettingsNode::make(
        "phoenix_mod_themes_cat",
        "Themes Folder: ~/.config/phoenix-patcher/themes",
        NODE_KIND_CATEGORY,
        &[],
    )]);
    let themes_panel = leak_nodes(vec![RawSettingsNode::make(
        "phoenix_mod_themes_panel",
        sidebar::THEMES.title(language),
        NODE_KIND_PANEL,
        themes_cats,
    )]);

    let net_cats = leak_nodes(vec![RawSettingsNode::make(
        "phoenix_mod_net_cat",
        "HTTP/CONNECT Interception Proxy (127.0.0.1:43911 · sensitive headers redacted)",
        NODE_KIND_CATEGORY,
        &[],
    )]);
    let net_panel = leak_nodes(vec![RawSettingsNode::make(
        "phoenix_mod_net_panel",
        "Network Intercept",
        NODE_KIND_PANEL,
        net_cats,
    )]);

    let backup_cats = leak_nodes(vec![RawSettingsNode::make(
        "phoenix_mod_backup_cat",
        "Config & Plugin Backup: ~/.config/phoenix-patcher/config.json",
        NODE_KIND_CATEGORY,
        &[],
    )]);
    let backup_panel_id = if split_backup_panel {
        // SettingsPanel 0x0d is remapped to the valid but hidden Phoenix node id.
        "phoenix_panel"
    } else {
        "phoenix_mod_backup_panel"
    };
    let backup_panel = leak_nodes(vec![RawSettingsNode::make(
        backup_panel_id,
        sidebar::BACKUP.title(language),
        NODE_KIND_PANEL,
        backup_cats,
    )]);

    let sidebar_items = leak_nodes(vec![
        RawSettingsNode::make(
            "phoenix_mod_overview_item",
            sidebar::OVERVIEW.title(language),
            NODE_KIND_SIDEBAR_ITEM,
            overview_panel,
        ),
        RawSettingsNode::make(
            "phoenix_mod_plugins_item",
            sidebar::PLUGINS.title(language),
            NODE_KIND_SIDEBAR_ITEM,
            plugins_panel,
        ),
        RawSettingsNode::make(
            "phoenix_mod_themes_item",
            sidebar::THEMES.title(language),
            NODE_KIND_SIDEBAR_ITEM,
            themes_panel,
        ),
        RawSettingsNode::make(
            "phoenix_mod_network_item",
            "Network Intercept",
            NODE_KIND_SIDEBAR_ITEM,
            net_panel,
        ),
        RawSettingsNode::make(
            "phoenix_mod_backup_item",
            sidebar::BACKUP.title(language),
            NODE_KIND_SIDEBAR_ITEM,
            backup_panel,
        ),
    ]);

    RawSettingsNode::make(
        "phoenix_patcher_section",
        phoenix_plugin_runtime::localization::APP_NAME,
        NODE_KIND_SECTION,
        sidebar_items,
    )
}

#[cfg(target_os = "macos")]
fn inject_macos_settings(bytes: &[u8]) -> String {
    use phoenix_elf_scanner::macho::MachOImage;

    if !MachOImage::is_macho64(bytes) {
        return "[settings] not a Mach-O executable".into();
    }
    let seam = match locate_macos_settings_hooks_bytes(bytes) {
        Ok(Some(seam)) => seam,
        Ok(None) => return "[settings] macOS User Settings seams not found".into(),
        Err(err) => return format!("[settings] Mach-O scan error: {err}"),
    };
    let Some(base) = find_main_exe_base() else {
        return "[settings] failed to resolve main executable ASLR base".into();
    };
    let mut parts = Vec::new();

    if let Ok(image) = MachOImage::parse(bytes) {
        let italian = b"Giochi registrati";
        let replacement = b"Ashwing          ";
        let mut patched = 0usize;
        for file_offset in memchr::memmem::find_iter(bytes, italian) {
            if let Some(va) = image.file_offset_to_vaddr(file_offset as u64)
                && unsafe {
                    crate::macos_mem::write_data(base.wrapping_add(va as usize), replacement)
                }
            {
                patched += 1;
            }
        }
        if patched != 0 {
            parts.push(format!("sidebar label patched at {patched} strings"));
        }
    }
    let mut used_caves = Vec::new();

    if let (Some(title_fn), Some(make_shared_string)) = (
        seam.panel_title_fn_vaddr,
        seam.shared_string_from_static_vaddr,
    ) {
        let original = base.wrapping_add(title_fn as usize);
        ORIG_PANEL_TITLE.store(original, Ordering::Release);
        SHARED_STRING_FROM_STATIC.store(
            base.wrapping_add(make_shared_string as usize),
            Ordering::Release,
        );
        let mut hooked = 0usize;
        let mut last_error = None;
        for call_va in &seam.panel_title_call_vaddrs {
            let call = base.wrapping_add(*call_va as usize);
            let Some(cave_va) = seam
                .code_cave_vaddrs
                .iter()
                .copied()
                .filter(|cave| !used_caves.contains(cave))
                .filter(|cave| cave.abs_diff(*call_va) < 0x7c00_0000)
                .next()
            else {
                last_error = Some("no ARM64 code cave in BL range");
                break;
            };
            match unsafe {
                crate::macos_mem::patch_arm64_call(
                    call,
                    original,
                    hooked_panel_title_macos as *const () as usize,
                    base.wrapping_add(cave_va as usize),
                )
            } {
                Ok(()) => {
                    used_caves.push(cave_va);
                    hooked += 1;
                }
                Err(err) => last_error = Some(err),
            }
        }
        if hooked != 0 {
            parts.push(format!("panel title hooked at {hooked} calls"));
        } else if let Some(err) = last_error {
            parts.push(format!("panel title hook failed: {err}"));
        }
    }

    if let Some(visible_fn) = seam.panel_visible_fn_vaddr {
        let original = base.wrapping_add(visible_fn as usize);
        let mut hooked = 0usize;
        let mut last_error = None;
        for call_va in &seam.panel_visible_call_vaddrs {
            let call = base.wrapping_add(*call_va as usize);
            let Some(cave_va) = seam
                .code_cave_vaddrs
                .iter()
                .copied()
                .filter(|cave| !used_caves.contains(cave))
                .filter(|cave| cave.abs_diff(*call_va) < 0x7c00_0000)
                .next()
            else {
                last_error = Some("no ARM64 code cave in BL range");
                break;
            };
            match unsafe {
                crate::macos_mem::patch_arm64_call(
                    call,
                    original,
                    hooked_panel_visible as *const () as usize,
                    base.wrapping_add(cave_va as usize),
                )
            } {
                Ok(()) => {
                    used_caves.push(cave_va);
                    hooked += 1;
                }
                Err(err) => last_error = Some(err),
            }
        }
        if hooked != 0 {
            parts.push(format!("panel visibility hooked at {hooked} calls"));
        } else if let Some(err) = last_error {
            parts.push(format!("panel visibility hook failed: {err}"));
        }
    }

    if parts.is_empty() {
        "[settings] macOS User Settings hooks not installed".into()
    } else {
        format!(
            "[settings] macOS User Settings hooks installed ({})",
            parts.join(", ")
        )
    }
}

pub fn inject_user_settings_early() -> String {
    if let Some(seam) = crate::scan_cache::load("user-settings.json") {
        return inject_user_settings_seam(seam);
    }
    let Ok(bytes) = crate::mem::current_exe_bytes() else {
        return "[settings] cannot read executable".into();
    };
    #[cfg(target_os = "macos")]
    {
        return inject_macos_settings(&bytes);
    }
    #[allow(unreachable_code)]
    let seam = match locate_user_settings_bytes(&bytes) {
        Ok(Some(s)) => s,
        Ok(None) => {
            return "[settings] User Settings $Root seam not found; skipping injection".into();
        }
        Err(err) => {
            return format!("[settings] ELF scan error: {err}");
        }
    };
    crate::scan_cache::store("user-settings.json", &seam);
    inject_user_settings_seam(seam)
}

fn inject_user_settings_seam(seam: phoenix_elf_scanner::UserSettingsSeam) -> String {
    let Some(base) = find_main_exe_base() else {
        return "[settings] failed to resolve main executable ASLR base".into();
    };

    if seam.node_size == 0x40 {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
        let desktop_status = unsafe { patch_desktop_sidebar_section(base, page_size, &seam) };
        return format!("[settings] compact Windows Desktop sections patched ({desktop_status})");
    }

    let root_addr = crate::mem::runtime_addr(base, seam.root_vaddr);
    let sections_addr = crate::mem::runtime_addr(base, seam.sections_vaddr);
    let old_len = seam.sections_len as usize;

    configure_staff_panel_ids(&seam);

    unsafe {
        // Verify `$Root` slice pointer matches expected relocated address before touching memory
        let current_ptr = *((root_addr + 0x60) as *const usize);
        let current_len = *((root_addr + 0x68) as *const usize);
        if current_ptr != sections_addr || current_len != old_len {
            return format!(
                "[settings] $Root slice mismatch (got ptr=0x{current_ptr:x} len={current_len}, expected ptr=0x{sections_addr:x} len={old_len}); skipping"
            );
        }

        let split_backup_panel = desktop_staff_has_split_panels(base, &seam);
        let existing = std::slice::from_raw_parts(sections_addr as *const RawSettingsNode, old_len);
        let sections = existing.to_vec();
        let pe_compact_sidebar =
            seam.panel_visible_fn_vaddr.is_some() && seam.desktop_staff_section_vaddr.is_some();
        let mut updated = Vec::with_capacity(old_len + usize::from(!pe_compact_sidebar));
        if !pe_compact_sidebar {
            let insert_at = 2.min(sections.len());
            updated.extend_from_slice(&sections[..insert_at]);
            updated.push(build_phoenix_section(split_backup_panel));
            updated.extend_from_slice(&sections[insert_at..]);
        } else {
            updated.extend_from_slice(&sections);
        }
        let leaked = leak_nodes(updated);

        let page_size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let page_start = (root_addr + 0x60) & !(page_size - 1);
        let page_end = ((root_addr + 0x70) + page_size - 1) & !(page_size - 1);
        let protect_len = page_end - page_start;

        if libc::mprotect(
            page_start as *mut libc::c_void,
            protect_len,
            libc::PROT_READ | libc::PROT_WRITE,
        ) != 0
        {
            return "[settings] mprotect(RW) on $Root page failed".into();
        }

        *((root_addr + 0x60) as *mut usize) = leaked.as_ptr() as usize;
        *((root_addr + 0x68) as *mut usize) = leaked.len();

        let _ = libc::mprotect(
            page_start as *mut libc::c_void,
            protect_len,
            libc::PROT_READ,
        );

        let pred_status = if let Some(pred_got_va) = seam.predicate_got_vaddr {
            let slot_addr = crate::mem::runtime_addr(base, pred_got_va);
            let orig_fn = *(slot_addr as *const usize);
            ORIG_NODE_PREDICATE.store(orig_fn, Ordering::Release);
            let p_start = slot_addr & !(page_size - 1);
            let p_end = (slot_addr + 8 + page_size - 1) & !(page_size - 1);
            if libc::mprotect(
                p_start as *mut libc::c_void,
                p_end - p_start,
                libc::PROT_READ | libc::PROT_WRITE,
            ) == 0
            {
                *(slot_addr as *mut usize) = hooked_node_predicate as *const () as usize;
                let _ = libc::mprotect(
                    p_start as *mut libc::c_void,
                    p_end - p_start,
                    libc::PROT_READ,
                );
                format!("predicate GOT hooked @ 0x{pred_got_va:x}")
            } else {
                "predicate GOT mprotect failed".to_string()
            }
        } else {
            "predicate GOT not resolved".to_string()
        };

        let desktop_status = patch_desktop_sidebar_section(base, page_size, &seam);

        format!(
            "[settings] injected `Ashwing` into Discord Phoenix User Settings ($Root {} -> {}, {pred_status}, {desktop_status})",
            old_len,
            leaked.len()
        )
    }
}

unsafe fn desktop_staff_has_split_panels(
    base: usize,
    seam: &phoenix_elf_scanner::UserSettingsSeam,
) -> bool {
    let Some(sec_va) = seam.desktop_staff_section_vaddr else {
        return false;
    };
    let sec_addr = crate::mem::runtime_addr(base, sec_va);
    let native_staff = seam.staff_panel_ids.unwrap_or([0x16, 0x17, 0x18]);
    unsafe {
        let ptr = *((sec_addr + 0x30) as *const usize) as *const u8;
        let len = *((sec_addr + 0x38) as *const usize);
        seam.panel_node_mapper.is_some()
            && !ptr.is_null()
            && len == 3
            && std::slice::from_raw_parts(ptr, len) == native_staff

    }
}

unsafe fn patch_backup_panel_node_mapping(
    base: usize,
    page_size: usize,
    seam: &phoenix_elf_scanner::UserSettingsSeam,
) -> bool {
    let Some(mapper) = &seam.panel_node_mapper else {
        return false;
    };
    let table = crate::mem::runtime_addr(base, mapper.jump_table_vaddr);
    #[cfg(windows)]
    let reference_entry = table + 0x17 * 4;
    #[cfg(not(windows))]
    let reference_entry = table + 0x10 * 4;
    let backup_entry = table + 0x0d * 4;
    unsafe {
        if std::slice::from_raw_parts(reference_entry as *const u8, 4)
            == std::slice::from_raw_parts(backup_entry as *const u8, 4)
        {
            return true;
        }
        let start = backup_entry & !(page_size - 1);
        let end = (backup_entry + 4 + page_size - 1) & !(page_size - 1);
        if libc::mprotect(
            start as *mut libc::c_void,
            end - start,
            libc::PROT_READ | libc::PROT_WRITE,
        ) != 0
        {
            return false;
        }
        std::ptr::copy_nonoverlapping(reference_entry as *const u8, backup_entry as *mut u8, 4);
        let patched = std::slice::from_raw_parts(reference_entry as *const u8, 4)
            == std::slice::from_raw_parts(backup_entry as *const u8, 4);
        let _ = libc::mprotect(start as *mut libc::c_void, end - start, libc::PROT_READ);
        patched
    }
}

#[cfg(windows)]
unsafe fn hide_overlay_panel_children(
    base: usize,
    page_size: usize,
    seam: &phoenix_elf_scanner::UserSettingsSeam,
) -> bool {
    let Some(nav_va) = seam.overlay_nav_len_vaddr else {
        return false;
    };
    let nav = crate::mem::runtime_addr(base, nav_va);
    const BLOCK_LEN: usize = 21;
    const EXPECTED_PREFIX: [u8; 16] = [
        0xb9, 0x11, 0x00, 0x00, 0x00, 0xbe, 0x04, 0x00, 0x00, 0x00, 0x41, 0xbc, 0x04,
        0x00, 0x00, 0x00,
    ];
    let site = unsafe { std::slice::from_raw_parts(nav as *const u8, BLOCK_LEN) };
    if site[..16] != EXPECTED_PREFIX || site[16] != 0xe9 {
        return false;
    }
    let old_rel = i32::from_le_bytes(site[17..21].try_into().expect("jmp rel32")) as i64;
    let tail = (nav as i64 + 21 + old_rel) as usize;
    let new_rel = tail.wrapping_sub(nav + 17) as i32;

    let mut patch = [0x90u8; BLOCK_LEN];
    patch[..5].copy_from_slice(&EXPECTED_PREFIX[..5]);
    patch[5..7].copy_from_slice(&[0x31, 0xf6]); // xor esi,esi
    patch[7..9].copy_from_slice(&[0x31, 0xff]); // xor edi,edi
    patch[9..12].copy_from_slice(&[0x45, 0x31, 0xe4]); // xor r12d,r12d
    patch[12] = 0xe9;
    patch[13..17].copy_from_slice(&new_rel.to_le_bytes());

    let nav_start = nav & !(page_size - 1);
    let nav_end = (nav + BLOCK_LEN + page_size - 1) & !(page_size - 1);
    if unsafe {
        libc::mprotect(
            nav_start as *mut libc::c_void,
            nav_end - nav_start,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
        )
    } != 0
    {
        return false;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(patch.as_ptr(), nav as *mut u8, BLOCK_LEN);
        let _ = libc::mprotect(
            nav_start as *mut libc::c_void,
            nav_end - nav_start,
            libc::PROT_READ | libc::PROT_EXEC,
        );
        crate::mem::flush_instruction_cache(nav, BLOCK_LEN);
        std::slice::from_raw_parts(nav as *const u8, BLOCK_LEN) == patch
    }
}

unsafe fn patch_desktop_sidebar_section(
    base: usize,
    page_size: usize,
    seam: &phoenix_elf_scanner::UserSettingsSeam,
) -> String {
    let mut parts = Vec::new();
    let split_layout = unsafe { desktop_staff_has_split_panels(base, seam) };
    EXTRA_SPLIT_PANELS_ENABLED.store(split_layout, Ordering::Release);
    #[cfg(windows)]
    if unsafe { hide_overlay_panel_children(base, page_size, seam) } {
        parts.push("overlay subitems hidden".to_string());
    }
    if split_layout
        && unsafe { patch_backup_panel_node_mapping(base, page_size, seam) }
    {
        SPLIT_BACKUP_PANEL_ENABLED.store(true, Ordering::Release);
        parts.push("backup panel enum mapped".to_string());
    }
    if let Some(sec_va) = seam.desktop_staff_section_vaddr {
        let sec_addr = crate::mem::runtime_addr(base, sec_va);
        let p_start = sec_addr & !(page_size - 1);
        let p_end = (sec_addr + 0x80 + page_size - 1) & !(page_size - 1);
        if unsafe {
            libc::mprotect(
                p_start as *mut libc::c_void,
                p_end - p_start,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        } == 0
        {
            let title: &'static str = phoenix_plugin_runtime::localization::APP_NAME;
            let key: &'static str = "PHOENIX_PATCHER_SECTION";
            unsafe {
                // +0x08..+0x18: intl key (untranslated so fallback title is rendered)
                *((sec_addr + 0x08) as *mut usize) = key.as_ptr() as usize;
                *((sec_addr + 0x10) as *mut usize) = key.len();
                // +0x18..+0x28: literal fallback title shown in the Desktop sidebar
                *((sec_addr + 0x18) as *mut usize) = title.as_ptr() as usize;
                *((sec_addr + 0x20) as *mut usize) = title.len();
                // +0x28: zero intl hash so i18n lookup misses and displays `title`
                *((sec_addr + 0x28) as *mut u64) = 0;
                let children_ptr = *((sec_addr + 0x30) as *const usize) as *const u8;
                let children_len = *((sec_addr + 0x38) as *const usize);
                let native_staff = seam.staff_panel_ids.unwrap_or([0x16, 0x17, 0x18]);
                if !children_ptr.is_null()
                    && children_len == 3
                    && std::slice::from_raw_parts(children_ptr, children_len) == native_staff
                {
                    let [patcher, plugins, themes] = staff_panel_ids();
                    let children: &'static [u8] = if split_layout {
                        let [updater, changelog, cloud] = extra_panel_ids();
                        Box::leak(Box::new([
                            patcher, plugins, themes, updater, changelog, cloud, 0x0d,
                        ]))
                    } else {
                        Box::leak(Box::new([patcher, plugins, themes, 0x0d]))
                    };
                    *((sec_addr + 0x30) as *mut usize) = children.as_ptr() as usize;
                    *((sec_addr + 0x38) as *mut usize) = children.len();
                    parts.push("backup panel listed".to_string());
                }

                // Developer normally lives in the utility section. Move that panel id
                // into the Phoenix section so the hookable Developer renderer becomes
                // our Themes page without leaving a duplicate native sidebar row.
                let utility = sec_addr + 0x40;
                let utility_key_ptr = *((utility + 0x08) as *const usize) as *const u8;
                let utility_key_len = *((utility + 0x10) as *const usize);
                let utility_children_ptr = *((utility + 0x30) as *const usize) as *const u8;
                let utility_children_len = *((utility + 0x38) as *const usize);
                let themes_panel = staff_panel_ids()[2];
                if !utility_key_ptr.is_null()
                    && utility_key_len == b"USER_SETTINGS_UTILITY_SECTION".len()
                    && std::slice::from_raw_parts(utility_key_ptr, utility_key_len)
                        == b"USER_SETTINGS_UTILITY_SECTION"
                    && !utility_children_ptr.is_null()
                    && utility_children_len == 2
                    && std::slice::from_raw_parts(utility_children_ptr, utility_children_len)[0]
                        == themes_panel
                {
                    let second = *utility_children_ptr.add(1);
                    let children = Box::leak(Box::new([second]));
                    *((utility + 0x30) as *mut usize) = children.as_ptr() as usize;
                    *((utility + 0x38) as *mut usize) = children.len();
                    parts.push("developer moved out of utility".to_string());
                }

                if split_layout {
                    // Games & Apps originally contains Registered Games, Activity Privacy,
                    // hidden Clips, Overlay and Connected Apps. Move Registered Games into
                    // Phoenix as Changelog and leave the other native rows in place.
                    let games = sec_addr - 0x40;
                    let games_key_ptr = *((games + 0x08) as *const usize) as *const u8;
                    let games_key_len = *((games + 0x10) as *const usize);
                    let games_children_ptr = *((games + 0x30) as *const usize) as *const u8;
                    let games_children_len = *((games + 0x38) as *const usize);
                    if !games_key_ptr.is_null()
                        && games_key_len == b"USER_SETTINGS_GAMES_AND_APPS_SECTION".len()
                        && std::slice::from_raw_parts(games_key_ptr, games_key_len)
                            == b"USER_SETTINGS_GAMES_AND_APPS_SECTION"
                        && !games_children_ptr.is_null()
                        && games_children_len == 5
                        && std::slice::from_raw_parts(games_children_ptr, games_children_len)
                            == [0x14, 0x12, 0x09, 0x15, 0x13]
                    {
                        let children = Box::leak(Box::new([0x12u8, 0x09, 0x15, 0x13]));
                        *((games + 0x30) as *mut usize) = children.as_ptr() as usize;
                        *((games + 0x38) as *mut usize) = children.len();
                        parts.push("registered games moved into phoenix".to_string());
                    }

                    // Billing originally contains Nitro, Server Boosts, Subscriptions,
                    // Gift Inventory and Billing. Move Subscriptions and Billing into
                    // Phoenix as Updater and Cloud.
                    let billing = sec_addr - 3 * 0x40;
                    let billing_key_ptr = *((billing + 0x08) as *const usize) as *const u8;
                    let billing_key_len = *((billing + 0x10) as *const usize);
                    let billing_children_ptr = *((billing + 0x30) as *const usize) as *const u8;
                    let billing_children_len = *((billing + 0x38) as *const usize);
                    if !billing_key_ptr.is_null()
                        && billing_key_len == b"BILLING".len()
                        && std::slice::from_raw_parts(billing_key_ptr, billing_key_len) == b"BILLING"
                        && !billing_children_ptr.is_null()
                        && billing_children_len == 5
                        && std::slice::from_raw_parts(billing_children_ptr, billing_children_len)
                            == [0x1a, 0x1b, 0x1c, 0x1d, 0x1e]
                    {
                        let children = Box::leak(Box::new([0x1au8, 0x1b, 0x1d]));
                        *((billing + 0x30) as *mut usize) = children.as_ptr() as usize;
                        *((billing + 0x38) as *mut usize) = children.len();
                        parts.push("billing panels moved into phoenix".to_string());
                    }
                }

                // Party Mode is normally an Easter egg inside Experience. Move that
                // panel id out of Experience so Backup & Restore only appears in the
                // Phoenix section after the panel enum is remapped.
                let experience = sec_addr - 2 * 0x40;
                let exp_key_ptr = *((experience + 0x08) as *const usize) as *const u8;
                let exp_key_len = *((experience + 0x10) as *const usize);
                let exp_children_ptr = *((experience + 0x30) as *const usize) as *const u8;
                let exp_children_len = *((experience + 0x38) as *const usize);
                if !exp_key_ptr.is_null()
                    && exp_key_len == b"USER_SETTINGS_EXPERIENCE_SECTION".len()
                    && std::slice::from_raw_parts(exp_key_ptr, exp_key_len)
                        == b"USER_SETTINGS_EXPERIENCE_SECTION"
                    && !exp_children_ptr.is_null()
                    && exp_children_len == 7
                    && std::slice::from_raw_parts(exp_children_ptr, exp_children_len)
                        == [0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10]
                {
                    let children = Box::leak(Box::new([0x0au8, 0x0b, 0x0c, 0x0e, 0x0f, 0x10]));
                    *((experience + 0x30) as *mut usize) = children.as_ptr() as usize;
                    *((experience + 0x38) as *mut usize) = children.len();
                    parts.push("party panel moved out of experience".to_string());
                }

                #[cfg(windows)]
                {
                    let games = sec_addr - 0x40;
                    let games_children_ptr = *((games + 0x30) as *const usize) as *const u8;
                    let games_children_len = *((games + 0x38) as *const usize);
                    if !games_children_ptr.is_null() && games_children_len <= 8 {
                        let existing =
                            std::slice::from_raw_parts(games_children_ptr, games_children_len);
                        if existing.contains(&0x15) {
                            let filtered: Vec<u8> = existing
                                .iter()
                                .copied()
                                .filter(|panel| *panel != 0x15)
                                .collect();
                            let children = Box::leak(filtered.into_boxed_slice());
                            *((games + 0x30) as *mut usize) = children.as_ptr() as usize;
                            *((games + 0x38) as *mut usize) = children.len();
                            parts.push(
                                "overlay panel hidden while themes are hosted elsewhere".to_string(),
                            );
                        }
                    }
                }
                let _ = libc::mprotect(
                    p_start as *mut libc::c_void,
                    p_end - p_start,
                    libc::PROT_READ,
                );
            }
            parts.push(format!("desktop section @ 0x{sec_va:x}"));
        }
    }

    if let Some(vis_got_va) = seam.panel_visible_got_vaddr {
        let slot_addr = crate::mem::runtime_addr(base, vis_got_va);
        let orig_fn = unsafe { *(slot_addr as *const usize) };
        ORIG_PANEL_VISIBLE.store(orig_fn, Ordering::Release);
        let p_start = slot_addr & !(page_size - 1);
        let p_end = (slot_addr + 8 + page_size - 1) & !(page_size - 1);
        if unsafe {
            libc::mprotect(
                p_start as *mut libc::c_void,
                p_end - p_start,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        } == 0
        {
            unsafe {
                *(slot_addr as *mut usize) = hooked_panel_visible as *const () as usize;
                let _ = libc::mprotect(
                    p_start as *mut libc::c_void,
                    p_end - p_start,
                    libc::PROT_READ,
                );
            }
            parts.push(format!("panel_visible GOT @ 0x{vis_got_va:x}"));
        }
    }

    if seam.panel_visible_got_vaddr.is_none()
        && let Some(visible_fn_va) = seam.panel_visible_fn_vaddr
    {
        let target_addr = crate::mem::runtime_addr(base, visible_fn_va);
        ORIG_PANEL_VISIBLE.store(target_addr, Ordering::Release);
        let mut patched = 0usize;
        let mut errors = Vec::new();
        for &call_va in &seam.panel_visible_call_vaddrs {
            let call_addr = crate::mem::runtime_addr(base, call_va);
            let valid = unsafe {
                let op = *(call_addr as *const u8);
                (op == 0xe8 || op == 0xe9) && {
                    let disp = std::ptr::read_unaligned((call_addr + 1) as *const i32) as isize;
                    (call_addr + 5).wrapping_add_signed(disp) == target_addr
                }
            };
            if !valid {
                errors.push(format!("0x{call_va:x}: target mismatch"));
                continue;
            }
            match unsafe {
                crate::page_hook::patch_pe_site(
                    base,
                    call_va,
                    hooked_panel_visible as *const () as usize,
                )
            } {
                Ok(()) => patched += 1,
                Err(err) => errors.push(format!("0x{call_va:x}: {err}")),
            }
        }
        if patched != 0 {
            parts.push(format!("panel_visible hooked ({patched} sites)"));
        } else if !errors.is_empty() {
            parts.push(format!("panel_visible hook failed: {}", errors.join(", ")));
        }
    }

    if let (Some(title_got_va), Some(ss_got_va)) =
        (seam.panel_title_got_vaddr, seam.shared_string_got_vaddr)
    {
        let title_slot = crate::mem::runtime_addr(base, title_got_va);
        let ss_slot = crate::mem::runtime_addr(base, ss_got_va);
        let orig_title = unsafe { *(title_slot as *const usize) };
        let ss_fn = unsafe { *(ss_slot as *const usize) };
        ORIG_PANEL_TITLE.store(orig_title, Ordering::Release);
        SHARED_STRING_FROM_STATIC.store(ss_fn, Ordering::Release);
        let p_start = title_slot & !(page_size - 1);
        let p_end = (title_slot + 8 + page_size - 1) & !(page_size - 1);
        if unsafe {
            libc::mprotect(
                p_start as *mut libc::c_void,
                p_end - p_start,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        } == 0
        {
            unsafe {
                *(title_slot as *mut usize) = hooked_panel_title as *const () as usize;
                let _ = libc::mprotect(
                    p_start as *mut libc::c_void,
                    p_end - p_start,
                    libc::PROT_READ,
                );
            }
            parts.push(format!("panel_title GOT @ 0x{title_got_va:x}"));
        }
    }

    // Populate `developer_options_panel` (`Themes & Ashwing`) with our native Ashwing categories
    if let Some(dev_panel_va) = seam.dev_options_panel_vaddr {
        let panel_addr = crate::mem::runtime_addr(base, dev_panel_va);
        let config_root = default_config_root();
        let cfg = load_config(&config_root).unwrap_or_default();
        let discovered: Vec<_> = discover_plugins(&config_root.join("plugins"))
            .into_iter()
            .flatten()
            .collect();

        let mut cats = Vec::new();
        for p in &discovered {
            let m = &p.manifest;
            let state = if cfg.is_enabled_with_default(&m.id, m.default_enabled()) {
                "ENABLED"
            } else {
                "DISABLED"
            };
            let id = leak_str(format!("phoenix_mod_dev_plugin_{}", m.id));
            let title = leak_str(format!("Plugin: {} v{} [{}]", m.name, m.version, state));
            cats.push(RawSettingsNode::make(id, title, NODE_KIND_CATEGORY, &[]));
        }
        cats.push(RawSettingsNode::make(
            "phoenix_mod_dev_themes",
            "Themes — ~/.config/phoenix-patcher/themes",
            NODE_KIND_CATEGORY,
            &[],
        ));
        cats.push(RawSettingsNode::make(
            "phoenix_mod_dev_net",
            "Network Intercept — Proxy 127.0.0.1:43911 (tokens redacted)",
            NODE_KIND_CATEGORY,
            &[],
        ));
        cats.push(RawSettingsNode::make(
            "phoenix_mod_dev_backup",
            "Backup & Restore — ~/.config/phoenix-patcher/config.json (IPC 127.0.0.1:43910)",
            NODE_KIND_CATEGORY,
            &[],
        ));
        let leaked_cats = leak_nodes(cats);

        let p_start = (panel_addr + 0x60) & !(page_size - 1);
        let p_end = ((panel_addr + 0x90) + page_size - 1) & !(page_size - 1);
        if unsafe {
            libc::mprotect(
                p_start as *mut libc::c_void,
                p_end - p_start,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        } == 0
        {
            let title: &'static str = "Themes & Ashwing";
            unsafe {
                *((panel_addr + 0x60) as *mut usize) = leaked_cats.as_ptr() as usize;
                *((panel_addr + 0x68) as *mut usize) = leaked_cats.len();
                *((panel_addr + 0x70) as *mut usize) = 1;
                *((panel_addr + 0x78) as *mut usize) = 0;
                *((panel_addr + 0x80) as *mut usize) = title.as_ptr() as usize;
                *((panel_addr + 0x88) as *mut usize) = title.len();
                let _ = libc::mprotect(
                    p_start as *mut libc::c_void,
                    p_end - p_start,
                    libc::PROT_READ,
                );
            }
            parts.push(format!("panel patched @ 0x{dev_panel_va:x}"));
        }
    }

    if let (Some(call_va), Some(target_va)) = (
        seam.panel_section_filter_call_vaddr,
        seam.panel_section_filter_fn_vaddr,
    ) {
        let call_addr = crate::mem::runtime_addr(base, call_va);
        let target_addr = crate::mem::runtime_addr(base, target_va);
        unsafe {
            if *(call_addr as *const u8) == 0xe8 {
                let disp = std::ptr::read_unaligned((call_addr + 1) as *const i32) as isize;
                let actual = (call_addr + 5).wrapping_add_signed(disp);
                if actual == target_addr {
                    ORIG_PANEL_SECTION_FILTER.store(target_addr, Ordering::Release);
                    match crate::page_hook::patch_pe_site(
                        base,
                        call_va,
                        hooked_panel_section_filter as *const () as usize,
                    ) {
                        Ok(()) => parts.push(format!("panel filter hooked @ 0x{call_va:x}")),
                        Err(err) => parts.push(format!("panel filter hook failed: {err}")),
                    }
                }
            }
        }
    }

    if parts.is_empty() {
        "desktop sidebar untouched".into()
    } else {
        parts.join(", ")
    }
}

pub(crate) fn shared_string_from_static() -> usize {
    SHARED_STRING_FROM_STATIC.load(Ordering::Acquire)
}
