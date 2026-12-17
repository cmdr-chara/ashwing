//! Native GPUI pages for the `Ashwing` User Settings tabs, built with Discord
//! Phoenix's own compiled GPUI / Mana builders so they live in Discord's render tree.

use std::collections::HashMap;
use std::ffi::c_void;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use phoenix_elf_scanner::{GpuiSeam, SettingsPanelRendererSeam, SplitGpuiSeam};
use phoenix_plugin_runtime::config::{default_config_root, load_config, save_config};
use phoenix_plugin_runtime::localization::Language;
use phoenix_plugin_runtime::manifest::discover_plugins;
use phoenix_plugin_runtime::ui_icons as sidebar;

use crate::page_hook::{
    BACKUP_PAGE, CHANGELOG_PAGE, CLOUD_PAGE, PATCHER_PAGE, PLUGINS_PAGE, THEMES_PAGE, UPDATER_PAGE,
};

mod overview;
mod preferences;
mod search;
#[cfg(windows)]
mod windows_edit;

pub struct PageCtx {
    pub sret: *mut c_void,
    pub cx: usize,
    pub page: u8,
}

type Ptr = *mut u8;

struct Builders {
    loc: usize,
    handler_offset: usize,
    div_new: unsafe extern "C" fn(Ptr, usize) -> Ptr,
    div_flex: unsafe extern "C" fn(Ptr, Ptr) -> Ptr,
    div_flex_col: unsafe extern "C" fn(Ptr, Ptr) -> Ptr,
    switch_new: unsafe extern "C" fn(Ptr, *const u8, usize, bool) -> Ptr,
    switch_label: unsafe extern "C" fn(Ptr, Ptr, Ptr) -> Ptr,
    switch_description: unsafe extern "C" fn(Ptr, Ptr, Ptr) -> Ptr,
    intl_format: unsafe extern "C" fn(Ptr, *const u8, usize, u64, *const [usize; 4], usize, usize),
    text_button_new: unsafe extern "C" fn(Ptr, *const u8, usize, *const u8, usize) -> Ptr,
    div_child_text_button: unsafe extern "C" fn(Ptr, Ptr, Ptr) -> Ptr,
    alloc: unsafe extern "C" fn(usize, usize) -> *mut usize,
    spacing: unsafe extern "C" fn(u8) -> f32,
    div_items_center: unsafe extern "C" fn(Ptr, Ptr) -> Ptr,
    div_gap: unsafe extern "C" fn(Ptr, Ptr, f32) -> Ptr,
    text_new: unsafe extern "C" fn(Ptr, u16, *const [usize; 3], usize) -> Ptr,
    text_into_any: unsafe extern "C" fn(Ptr, Ptr, usize) -> Ptr,
    button_handler_offset: usize,
    switch_on_change: unsafe extern "C" fn(Ptr, Ptr, usize, usize) -> Ptr,
    switch_into_element: unsafe extern "C" fn(Ptr, Ptr) -> Ptr,
    section: unsafe extern "C" fn(Ptr, *const u8, usize, Ptr, usize) -> Ptr,
    div_child_section: unsafe extern "C" fn(Ptr, Ptr, Ptr) -> Ptr,
    div_into_any: unsafe extern "C" fn(*mut c_void, Ptr) -> *mut c_void,
    shared_from_static: unsafe extern "C" fn(Ptr, *const u8, usize),
    style: Option<Style>,
    fill: Option<FillButton>,
}

/// Mana's filled `Button`; without it buttons are styled `TextButton` chips.
struct FillButton {
    new: unsafe extern "C" fn(Ptr, *const u8, usize, Ptr) -> Ptr,
    div_child: unsafe extern "C" fn(Ptr, Ptr, Ptr) -> Ptr,
    handler_offset: usize,
    variant_offset: Option<usize>,
    full_width_offset: Option<usize>,
    icon_offset: Option<usize>,
    icon_only_offset: Option<usize>,
    icons: HashMap<String, u16>,
}

/// Use the host's icon catalogue. Only the plugin card's cog/info are icon-only.
fn icon(btn: &Button, available: &HashMap<String, u16>) -> Option<(&'static str, bool)> {
    let a = btn.action;
    if a.starts_with("details:") {
        let name = if btn.label == COG {
            "Settings"
        } else {
            "CircleInformation"
        };
        return Some((name, true));
    }
    let name = match a {
        "quickcss" if available.contains_key("BracketsCurly") => "BracketsCurly",
        "quickcss" => "PaintbrushThin",
        "relaunch" if available.contains_key("Power") => "Power",
        "relaunch" if available.contains_key("Restart") => "Restart",
        "relaunch" => return None,
        "view-source" if available.contains_key("Code") => "Code",
        "view-source" => "LinkExternalSmall",
        "reload" | "load-themes" => "Refresh",
        "open-config" | "open-plugins" | "open-themes" | "open-backups" => "Folder",
        "starter-theme" if available.contains_key("Palette") => "Palette",
        "starter-theme" => "PlusLarge",
        "import-all" => "Upload",
        "export-all" => "Download",
        a if a.starts_with("open-plugin:") => "Folder",
        a if a.starts_with("edit-plugin-code:") => "Code",
        "plugin-install-url" | "plugin-install-file" => "Download",
        a if a.starts_with("clear-storage:") || a.starts_with("plugin-uninstall:") || a.starts_with("theme-delete:") => "Trash",
        _ => return None,
    };
    Some((name, false))
}

const COG: &str = "\u{2699}";
const INFO: &str = "\u{24d8}";

const VARIANT_SECONDARY: u8 = 1;
const VARIANT_CRITICAL: u8 = 2;

/// Vencord's colours: blurple for backup, red for destructive actions, grey otherwise.
fn variant(action: &str) -> Option<u8> {
    match action {
        "export-all" | "import-all" => None,
        "disable-all" => Some(VARIANT_CRITICAL),
        a if a.starts_with("clear-storage:") || a.starts_with("plugin-uninstall:") || a.starts_with("theme-delete:") || a.starts_with("profile-delete:") => Some(VARIANT_CRITICAL),
        _ => Some(VARIANT_SECONDARY),
    }
}

type Hsla = [f32; 4];
type F32Setter = unsafe extern "C" fn(Ptr, Ptr, f32) -> Ptr;
type UnitSetter = unsafe extern "C" fn(Ptr, Ptr) -> Ptr;

/// `Div` style setters; without them the pages fall back to the plain layout.
struct Style {
    bg: unsafe extern "C" fn(Ptr, Ptr, *const Hsla) -> Ptr,
    rounded: F32Setter,
    padding: F32Setter,
    flex_1: UnitSetter,
    w_full: UnitSetter,
    w_px: F32Setter,
}

struct Resolved {
    base: usize,
    seam: GpuiSeam,
}

static RESOLVED: OnceLock<Resolved> = OnceLock::new();
static BUILDERS: OnceLock<Option<Builders>> = OnceLock::new();

pub fn init(base: usize, seam: &GpuiSeam) -> bool {
    refresh_ui_language();
    RESOLVED
        .set(Resolved {
            base,
            seam: seam.clone(),
        })
        .is_ok()
}

/// GOT slots hold relocated addresses only once the dynamic linker has run, so the
/// builders are read on first use rather than from the preload constructor.
fn builders() -> Option<&'static Builders> {
    BUILDERS
        .get_or_init(|| unsafe {
            let r = RESOLVED.get()?;
            let got = |va: u64| -> Option<usize> {
                // PE scans store direct preferred-base function VAs in fields that are
                // GOT slots on ELF. A high VA is already a target; a low VA remains a slot.
                if va >= crate::mem::PE64_PREFERRED_IMAGE_BASE {
                    let v = crate::mem::runtime_addr(r.base, va);
                    return (v != 0).then_some(v);
                }
                let v = *((r.base + va as usize) as *const usize);
                (v != 0).then_some(v)
            };
            let ss = crate::settings_inject::shared_string_from_static();
            if ss == 0 {
                return None;
            }
            macro_rules! f {
                ($addr:expr) => {
                    std::mem::transmute::<usize, _>($addr)
                };
            }
            Some(Builders {
                loc: crate::mem::runtime_addr(r.base, r.seam.caller_loc_vaddr),
                handler_offset: r.seam.switch_handler_offset as usize,
                div_new: f!(got(r.seam.div_new_got)?),
                div_flex: f!(got(r.seam.div_flex_got)?),
                div_flex_col: f!(got(r.seam.div_flex_col_got)?),
                switch_new: f!(got(r.seam.switch_new_got)?),
                switch_label: f!(r.base + r.seam.switch_label_vaddr as usize),
                switch_description: f!(r.base + r.seam.switch_description_vaddr as usize),
                intl_format: f!(got(r.seam.intl_format_got)?),
                text_button_new: f!(r.base + r.seam.text_button_new_vaddr as usize),
                div_child_text_button: f!(r.base + r.seam.div_child_text_button_vaddr as usize),
                alloc: f!(r.base + r.seam.alloc_or_oom_vaddr as usize),
                spacing: f!(got(r.seam.spacing_got)?),
                div_items_center: f!(got(r.seam.div_items_center_got)?),
                div_gap: f!(got(r.seam.div_gap_got)?),
                text_new: f!(got(r.seam.text_new_got)?),
                text_into_any: f!(got(r.seam.text_into_any_got)?),
                button_handler_offset: r.seam.text_button_handler_offset as usize,
                switch_on_change: f!(got(r.seam.switch_on_change_got)?),
                switch_into_element: f!(got(r.seam.switch_into_element_got)?),
                section: f!(got(r.seam.section_got)?),
                div_child_section: f!(got(r.seam.div_child_section_got)?),
                div_into_any: f!(got(r.seam.div_into_any_got)?),
                shared_from_static: f!(ss),
                fill: r.seam.button.as_ref().and_then(|bt| {
                    (bt.size as usize <= std::mem::size_of::<Slot>()
                        && bt.handler_offset as usize + 16 <= bt.size as usize)
                        .then_some(())?;
                    Some(FillButton {
                        new: f!(got(bt.new_got)?),
                        div_child: f!(got(bt.div_child_got)?),
                        handler_offset: bt.handler_offset as usize,
                        variant_offset: bt.variant_offset.map(|o| o as usize),
                        full_width_offset: bt
                            .full_width_offset
                            .filter(|&o| o >= bt.handler_offset + 16 && o < bt.size)
                            .map(|o| o as usize),
                        icon_offset: bt
                            .icon_offset
                            .filter(|&o| o >= bt.handler_offset + 16 && o + 2 <= bt.size)
                            .map(|o| o as usize),
                        icon_only_offset: bt
                            .icon_only_offset
                            .filter(|&o| o >= bt.handler_offset + 16 && o < bt.size)
                            .map(|o| o as usize),
                        icons: r.seam.icons.iter().map(|(k, &v)| (k.clone(), v)).collect(),
                    })
                }),
                style: r.seam.style.as_ref().and_then(|st| {
                    Some(Style {
                        bg: f!(got(st.bg_got)?),
                        rounded: f!(got(st.rounded_got)?),
                        padding: f!(got(st.padding_got)?),
                        flex_1: f!(got(st.flex_1_got)?),
                        w_full: f!(got(st.w_full_got)?),
                        w_px: f!(got(st.w_px_got)?),
                    })
                }),
            })
        })
        .as_ref()
}

struct ViewBuilders {
    div_new: unsafe extern "C" fn() -> usize,
    div_id: unsafe extern "C" fn(usize, *const u8, usize) -> usize,
    div_flex: unsafe extern "C" fn(usize) -> usize,
    div_flex_col: unsafe extern "C" fn(usize) -> usize,
    div_child_element: unsafe extern "C" fn(usize, usize) -> usize,
    div_child_shared_string: Option<unsafe extern "C" fn(usize, *const u8) -> usize>,
    text_element: Option<unsafe extern "C" fn(u32, u32, usize, *const u8, usize) -> usize>,
    state: Option<unsafe extern "C" fn(usize) -> usize>,
    size_full: Option<unsafe extern "C" fn(usize) -> usize>,
    gap_px: Option<unsafe extern "C" fn(usize, f32) -> usize>,
    padding_px: Option<unsafe extern "C" fn(usize, f32) -> usize>,
}

struct SplitBuilders {
    loc: usize,
    div_new: unsafe extern "C" fn(Ptr, usize) -> Ptr,
    div_flex: unsafe extern "C" fn(Ptr, Ptr) -> Ptr,
    div_flex_col: unsafe extern "C" fn(Ptr, Ptr) -> Ptr,
    spacing: unsafe extern "C" fn(u8) -> f32,
    div_gap: unsafe extern "C" fn(Ptr, Ptr, f32) -> Ptr,
    div_items_center: unsafe extern "C" fn(Ptr, Ptr) -> Ptr,
    text_new: unsafe extern "C" fn(Ptr, u16, *const u8, usize, usize) -> Ptr,
    div_child_text: unsafe extern "C" fn(Ptr, Ptr, Ptr) -> Ptr,
    div_child_div: unsafe extern "C" fn(Ptr, Ptr, Ptr) -> Ptr,
    section: unsafe extern "C" fn(Ptr, *const u8, usize, Ptr, usize) -> Ptr,
    shared_string: Option<unsafe extern "C" fn(Ptr, *const u8, usize) -> Ptr>,
    switch_new: Option<unsafe extern "C" fn(Ptr, Ptr, bool) -> Ptr>,
    /// PE-only raw `Switch::new` variant: `(out, ptr, len, checked)`.
    switch_new_raw: Option<unsafe extern "C" fn(Ptr, *const u8, usize, bool) -> Ptr>,
    switch_on_change: Option<unsafe extern "C" fn(Ptr, Ptr, *const usize) -> Ptr>,
    switch_control: Option<unsafe extern "C" fn(Ptr) -> usize>,
    switch_on_change_capture_size: usize,
    div_child_switch: Option<unsafe extern "C" fn(Ptr, Ptr, Ptr) -> Ptr>,
    /// PE-only `Switch -> AnyElement` conversion.
    switch_into_element: Option<unsafe extern "C" fn(Ptr, Ptr) -> Ptr>,
    /// PE-only append of one 0x20-byte element handle to a `Div` child vector.
    div_child_element_append: Option<unsafe extern "C" fn(Ptr, Ptr) -> Ptr>,
    switch_row_width: Option<unsafe extern "C" fn(Ptr, Ptr) -> Ptr>,
    switch_row_justify: Option<unsafe extern "C" fn(Ptr, Ptr) -> Ptr>,
    view: Option<ViewBuilders>,
}

struct SplitResolved {
    base: usize,
    seam: SplitGpuiSeam,
    view: SettingsPanelRendererSeam,
}

static SPLIT_RESOLVED: OnceLock<SplitResolved> = OnceLock::new();
static SPLIT_BUILDERS: OnceLock<Option<SplitBuilders>> = OnceLock::new();
static PARTY_OUTPUT_CONVERSION: AtomicUsize = AtomicUsize::new(0);

pub fn init_party_output_conversion(addr: usize) {
    PARTY_OUTPUT_CONVERSION.store(addr, Ordering::Release);
}

fn party_output_conversion() -> Option<unsafe extern "C" fn(Ptr, Ptr)> {
    let addr = PARTY_OUTPUT_CONVERSION.load(Ordering::Acquire);
    (addr != 0).then(|| unsafe { std::mem::transmute::<usize, _>(addr) })
}

pub fn init_split(base: usize, seam: &SplitGpuiSeam, view: &SettingsPanelRendererSeam) -> bool {
    refresh_ui_language();
    SPLIT_RESOLVED
        .set(SplitResolved {
            base,
            seam: seam.clone(),
            view: view.clone(),
        })
        .is_ok()
}

fn split_builders() -> Option<&'static SplitBuilders> {
    SPLIT_BUILDERS
        .get_or_init(|| unsafe {
            let r = SPLIT_RESOLVED.get()?;
            let got = |va: u64| -> Option<usize> {
                // PE scans store direct preferred-base function VAs in fields that are
                // GOT slots on ELF. A high VA is already a target; a low VA remains a slot.
                if va >= crate::mem::PE64_PREFERRED_IMAGE_BASE {
                    let v = crate::mem::runtime_addr(r.base, va);
                    return (v != 0).then_some(v);
                }
                let v = *((r.base + va as usize) as *const usize);
                (v != 0).then_some(v)
            };
            macro_rules! f {
                ($addr:expr) => {
                    std::mem::transmute::<usize, _>($addr)
                };
            }
            Some(SplitBuilders {
                loc: crate::mem::runtime_addr(r.base, r.seam.caller_loc_vaddr),
                div_new: f!(got(r.seam.div_new_got)?),
                div_flex: f!(got(r.seam.div_flex_got)?),
                div_flex_col: f!(got(r.seam.div_flex_col_got)?),
                spacing: f!(got(r.seam.spacing_got)?),
                div_gap: f!(got(r.seam.div_gap_got)?),
                div_items_center: f!(got(r.seam.div_items_center_got)?),
                text_new: f!(got(r.seam.text_new_got)?),
                div_child_text: f!(got(r.seam.div_child_text_got)?),
                div_child_div: f!(got(r.seam.div_child_div_got)?),
                section: f!(got(r.seam.section_got)?),
                shared_string: r
                    .seam
                    .shared_string_got
                    .and_then(&got)
                    .map(|a| std::mem::transmute::<usize, _>(a)),
                switch_new: r.seam.switch_new_vaddr.map(|va| {
                    std::mem::transmute::<usize, _>(crate::mem::runtime_addr(r.base, va))
                }),
                switch_new_raw: if cfg!(windows) {
                    r.seam.switch_new_vaddr.map(|va| {
                        std::mem::transmute::<usize, _>(crate::mem::runtime_addr(r.base, va))
                    })
                } else {
                    None
                },
                switch_on_change: r.seam.switch_on_change_vaddr.map(|va| {
                    std::mem::transmute::<usize, _>(crate::mem::runtime_addr(r.base, va))
                }),
                switch_control: r.seam.switch_control_vaddr.map(|va| {
                    std::mem::transmute::<usize, _>(crate::mem::runtime_addr(r.base, va))
                }),
                switch_on_change_capture_size: r.seam.switch_on_change_capture_size.unwrap_or(0)
                    as usize,
                div_child_switch: r
                    .seam
                    .div_child_switch_got
                    .and_then(&got)
                    .map(|a| std::mem::transmute::<usize, _>(a)),
                switch_into_element: r.seam.switch_into_element_vaddr.map(|va| {
                    std::mem::transmute::<usize, _>(crate::mem::runtime_addr(r.base, va))
                }),
                div_child_element_append: r.seam.div_child_element_append_vaddr.map(|va| {
                    std::mem::transmute::<usize, _>(crate::mem::runtime_addr(r.base, va))
                }),
                switch_row_width: r
                    .seam
                    .switch_row_width_got
                    .and_then(&got)
                    .map(|a| std::mem::transmute::<usize, _>(a)),
                switch_row_justify: r
                    .seam
                    .switch_row_justify_got
                    .and_then(&got)
                    .map(|a| std::mem::transmute::<usize, _>(a)),
                view: (|| {
                    Some(ViewBuilders {
                        div_new: f!(got(r.view.view_div_new_got?)?),
                        div_id: f!(got(r.view.view_div_id_got?)?),
                        div_flex: f!(got(r.view.view_div_flex_got?)?),
                        div_flex_col: f!(got(r.view.view_div_flex_col_got?)?),
                        div_child_element: f!(got(r.view.view_div_child_element_got?)?),
                        div_child_shared_string: r.view.view_div_child_shared_string_vaddr.map(
                            |va| {
                                std::mem::transmute::<usize, _>(crate::mem::runtime_addr(
                                    r.base, va,
                                ))
                            },
                        ),
                        text_element: r.view.view_text_element_vaddr.map(|va| {
                            std::mem::transmute::<usize, _>(crate::mem::runtime_addr(r.base, va))
                        }),
                        state: r
                            .view
                            .view_state_got
                            .and_then(&got)
                            .map(|a| std::mem::transmute::<usize, _>(a)),
                        size_full: r.view.view_size_full_vaddr.map(|va| {
                            std::mem::transmute::<usize, _>(crate::mem::runtime_addr(r.base, va))
                        }),
                        gap_px: r.view.view_gap_px_vaddr.map(|va| {
                            std::mem::transmute::<usize, _>(crate::mem::runtime_addr(r.base, va))
                        }),
                        padding_px: r.view.view_padding_px_vaddr.map(|va| {
                            std::mem::transmute::<usize, _>(crate::mem::runtime_addr(r.base, va))
                        }),
                    })
                })(),
            })
        })
        .as_ref()
}

pub(crate) fn write_split_shared_string(out: *mut c_void, text: &str) -> bool {
    let Some(builders) = split_builders() else {
        return false;
    };
    let Some(shared_string) = builders.shared_string else {
        return false;
    };
    unsafe {
        shared_string(out.cast::<u8>(), text.as_ptr(), text.len());
    }
    true
}

pub(crate) fn capture_active_theme_from_cx(cx: usize) {
    if let Some(view) = split_builders().and_then(|builders| builders.view.as_ref()) {
        let _ = active_theme_from_cx(view, cx);
    }
}

fn active_theme_from_cx(view: &ViewBuilders, cx: usize) -> Option<usize> {
    let state_fn = view.state?;
    unsafe {
        if cx < 0x10000 {
            return None;
        }
        let entity = *(cx as *const usize);
        if !(0x10000..0x8000_0000_0000).contains(&entity) {
            return None;
        }
        let state = state_fn(entity);
        if !(0x10000..0x8000_0000_0000).contains(&state) {
            return None;
        }
        let discriminant = *((state + 0x10) as *const usize);
        let raw_theme = *((state + 0x18) as *const usize);
        if !(0x10000..0x8000_0000_0000).contains(&raw_theme) {
            return None;
        }
        let theme = match discriminant {
            0 => raw_theme,
            2 => raw_theme.wrapping_add(0x10),
            _ => raw_theme.wrapping_add(0x70),
        };
        crate::css_theme::set_active_theme(theme);
        Some(theme)
    }
}

/// Builds the declarative pointer-view switch row used by modern Discord settings.
/// The constructor consumes a 0x90-byte descriptor and directly returns an element
/// handle, so unlike concrete-GPUI `Switch` objects it can be inserted with
/// `div_child_element` without a child enum wrapper.
fn view_switch_control(builders: &SplitBuilders, row: &Row, cx: usize) -> Option<usize> {
    let control = builders.switch_control?;
    let shared_string = builders.shared_string?;
    unsafe {
        let mut desc = Slot::new();
        let mut label = Slot::new();
        shared_string(label.p(), row.label.as_ptr(), row.label.len());
        std::ptr::copy_nonoverlapping(label.p(), desc.p(), 24);
        // The optional key object at +0x30 is left empty; the row id is passed
        // separately at +0x60.
        *desc.p().add(0x18) = 0xff;
        static STYLE_NONE: u16 = 0xffff;
        static DISABLED: u8 = 0;
        let checked = row.checked as u8;
        *(desc.p().add(0x48) as *mut usize) = &STYLE_NONE as *const u16 as usize;
        *(desc.p().add(0x50) as *mut usize) = &DISABLED as *const u8 as usize;
        *(desc.p().add(0x58) as *mut usize) = &checked as *const u8 as usize;
        *(desc.p().add(0x60) as *mut usize) = row.id.as_ptr() as usize;
        *(desc.p().add(0x68) as *mut usize) = row.id.len();
        *(desc.p().add(0x70) as *mut usize) = &DISABLED as *const u8 as usize;
        if let Some(theme) = builders
            .view
            .as_ref()
            .and_then(|view| active_theme_from_cx(view, cx))
        {
            *(desc.p().add(0x78) as *mut usize) = theme;
            // +0x88 belongs to an optional key/object pair; leave it empty.
            *(desc.p().add(0x88) as *mut usize) = 0;
        }
        set_switch_action_target(row.target as *const ToggleTarget as usize);
        let element = control(desc.p());
        clear_switch_action_target();
        (element != 0).then_some(element)
    }
}

/// Queues GPUI's `Effect::RefreshWindows` in the split client's pending-effects ring.
/// The ring layout is Rust's `VecDeque<Effect>` layout (`cap, ptr, head, len`) at the
/// App offset used by the 2.0.101497 build. The conservative shape checks avoid
/// touching memory if a future Phoenix build lays `App` out differently.
fn queue_window_refresh(cx: usize) -> bool {
    const PENDING_EFFECTS_OFFSET: usize = 0x120;
    const EFFECT_REFRESH_WINDOWS: usize = 2;
    unsafe {
        if cx == 0 {
            return false;
        }
        let indirect = *(cx as *const usize);
        for app in [indirect, cx] {
            if !(0x1_0000_0000..0x8000_0000_0000).contains(&app) {
                continue;
            }
            let queue = app.wrapping_add(PENDING_EFFECTS_OFFSET);
            let cap = *(queue as *const usize);
            let ptr = *((queue + 8) as *const usize);
            let head = *((queue + 0x10) as *const usize);
            let len = *((queue + 0x18) as *const usize);
            if !(16..=0x10000).contains(&cap)
                || cap & (cap - 1) != 0
                || !(0x1_0000_0000..0x8000_0000_0000).contains(&ptr)
                || head >= cap
                || len >= cap
            {
                continue;
            }
            let index = (head + len) & (cap - 1);
            let effect = ptr.wrapping_add(index * 64) as *mut usize;
            for i in 0..8 {
                *effect.add(i) = 0;
            }
            *effect = EFFECT_REFRESH_WINDOWS;
            *((queue + 0x18) as *mut usize) = len + 1;
            return true;
        }
        false
    }
}

/// Appends a text child to a view div, returning the new div or 0 on failure.
unsafe fn view_div_text(builders: &SplitBuilders, div: usize, text: &str, style: u16) -> usize {
    if div == 0 {
        return 0;
    }
    let text = match legacy_text_key(text) {
        "" => text,
        key => localized_current(key),
    };
    let Some(view) = builders.view.as_ref() else {
        return 0;
    };
    let Some(shared_string) = builders.shared_string else {
        return 0;
    };
    unsafe {
        let mut string = [0u8; 24];
        shared_string(string.as_mut_ptr(), text.as_ptr(), text.len());
        if let Some(child_shared_string) = view.div_child_shared_string {
            child_shared_string(div, string.as_ptr())
        } else {
            let Some(text_element) = view.text_element else {
                return 0;
            };
            let row = text_element(style as u32, 9, 0, string.as_ptr(), 0);
            if row == 0 {
                return 0;
            }
            (view.div_child_element)(div, row)
        }
    }
}

/// Appends a switch row plus its description to a view div, returning the new div or 0.
unsafe fn view_div_row(builders: &SplitBuilders, div: usize, row: &Row, cx: usize) -> usize {
    unsafe {
        let Some(view) = builders.view.as_ref() else {
            return 0;
        };
        if div == 0 {
            return 0;
        }
        let Some(control) = view_switch_control(builders, row, cx) else {
            // No action, so omit its description as well.
            return div;
        };
        let mut div = (view.div_child_element)(div, control);
        if div == 0 {
            return 0;
        }
        if !row.description.is_empty() {
            div = view_div_text(
                builders,
                div,
                &unescape_markdown(row.description),
                SPLIT_STYLE_SMALL,
            );
        }
        div
    }
}

/// Renders the Themes page with the modern pointer-based GPUI representation used by
/// `ViewCxToElement` renderers.
pub(crate) fn render_view_themes(_view_entity: usize, cx: usize) -> Option<*mut c_void> {
    refresh_ui_language();
    let builders = split_builders()?;
    let view = builders.view.as_ref()?;
    use std::num::NonZeroUsize;

    // Builder operations consume the previous view. Stop at the first failure
    // instead of passing a failed result to the next layout operation.
    unsafe {
        let mut div = NonZeroUsize::new((view.div_new)())?;
        let id = b"phoenix-themes";
        div = NonZeroUsize::new((view.div_id)(div.get(), id.as_ptr(), id.len()))?;
        div = NonZeroUsize::new((view.div_flex)(div.get()))?;
        div = NonZeroUsize::new((view.div_flex_col)(div.get()))?;
        if let Some(size_full) = view.size_full {
            div = NonZeroUsize::new(size_full(div.get()))?;
        }
        if let Some(gap_px) = view.gap_px {
            div = NonZeroUsize::new(gap_px(div.get(), 12.0))?;
        }
        if let Some(padding_px) = view.padding_px {
            div = NonZeroUsize::new(padding_px(div.get(), 16.0))?;
        }
        let mut div = div.get();
        for (text, style) in split_lines(THEMES_PAGE) {
            div = NonZeroUsize::new(view_div_text(builders, div, &text, style))?.get();
        }
        if focused() == Some(Field::ThemeUrl) {
            div = view_div_text(
                builders,
                div,
                localized_current("themes.links.editing"),
                SPLIT_STYLE_SMALL,
            );
        }
        let theme_q = search_query();
        if let Some(status) = search_status(&theme_q, search_focused()) {
            div = view_div_text(builders, div, &status, SPLIT_STYLE_SMALL);
        }
        if div == 0 {
            return None;
        }
        for row in [
            action_row(
                "phoenix-act-tsearch",
                "Search Themes",
                "Focus the search field, type to filter, Enter or Esc when done.",
                "search-focus",
            ),
            action_row(
                "phoenix-act-theme-urls",
                "Edit Online Theme URLs",
                "Type or paste theme links, one per line; Esc saves.",
                "theme-url-focus",
            ),
            action_row(
                "phoenix-act-quickcss-file",
                "Open QuickCSS File",
                "Create or reveal the quickcss.css file applied on top of themes.",
                "quickcss",
            ),
            action_row(
                "phoenix-act-element-rules-file",
                "Open Element Rules File",
                "Create or reveal element-rules.css for per-element #id style rules.",
                "element-rules-file",
            ),
            action_row(
                "phoenix-act-element-rules-reload",
                "Reload Element Rules",
                "Re-parse enabled themes, QuickCSS, and element-rules.css live.",
                "element-rules-reload",
            ),
            action_row(
                "phoenix-act-open-themes",
                "Open Themes Folder",
                "Reveal the directory .css themes are loaded from.",
                "open-themes",
            ),
            action_row(
                "phoenix-act-theme-import-open",
                "Open Theme Import Folder",
                "Reveal the staging folder for validated theme imports.",
                "theme-import-open",
            ),
            action_row(
                "phoenix-act-theme-import-scan",
                "Import Theme Folder",
                "Validate and copy every .css or .json theme in the import folder.",
                "theme-import-scan",
            ),
            action_row(
                "phoenix-act-starter-theme",
                "Create Starter Theme",
                "Write a starter.css theme you can edit.",
                "starter-theme",
            ),
        ]
        .into_iter()
        .filter(row_supported)
        {
            let next = view_div_row(builders, div, &row, cx);
            if next == 0 {
                return None;
            }
            div = next;
        }
        let data = rows(THEMES_PAGE);
        let (filters, themes) = preferences::themes(&data, &theme_q, 12);
        for row in &filters {
            div = view_div_row(builders, div, row, cx);
            if div == 0 {
                return None;
            }
        }
        if themes.is_empty() && !data.is_empty() {
            div = view_div_text(builders, div, localized_current("themes.no_matches"), SPLIT_STYLE_SMALL);
        }
        for row in themes {
            let Some(control) = view_switch_control(builders, row, cx) else {
                continue;
            };
            div = (view.div_child_element)(div, control);
            if div == 0 {
                return None;
            }
            let detail = match row.author {
                Some(author) if !row.description.is_empty() => {
                    format!("{} — {}", author, unescape_markdown(row.description))
                }
                Some(author) => author.to_string(),
                None => unescape_markdown(row.description),
            };
            if !detail.is_empty() {
                div = view_div_text(builders, div, &detail, SPLIT_STYLE_SMALL);
                if div == 0 {
                    return None;
                }
            }
        }
        (div != 0).then_some(div as *mut c_void)
    }
}

/// Scratch space for one by-value GPUI builder value; the largest one seen (`Switch`)
/// is 0x258 bytes.
#[repr(C, align(16))]
struct Slot([u8; 0x800]);

impl Slot {
    fn new() -> Box<Self> {
        Box::new(Slot([0; 0x800]))
    }
    fn p(&mut self) -> Ptr {
        self.0.as_mut_ptr()
    }
}

/// A raw `Div` column for the split settings renderers. Unlike the monolithic page
/// renderer, these functions return their concrete root element in `sret`.
struct SplitColumn<'a> {
    b: &'a SplitBuilders,
    cur: Box<Slot>,
    next: Box<Slot>,
}

impl<'a> SplitColumn<'a> {
    unsafe fn new(b: &'a SplitBuilders) -> Self {
        unsafe { Self::layout(b, false, 12) }
    }

    unsafe fn layout(b: &'a SplitBuilders, horizontal: bool, gap: u8) -> Self {
        let (mut d0, mut d1) = (Slot::new(), Slot::new());
        unsafe {
            (b.div_new)(d0.p(), b.loc);
            (b.div_flex)(d1.p(), d0.p());
            if horizontal {
                std::mem::swap(&mut d0, &mut d1);
            } else {
                (b.div_flex_col)(d0.p(), d1.p());
            }
            (b.div_gap)(d1.p(), d0.p(), (b.spacing)(gap));
        }
        Self {
            b,
            cur: d1,
            next: d0,
        }
    }

    unsafe fn group(&mut self, mut child: Self) {
        unsafe { (self.b.div_child_div)(self.next.p(), self.cur.p(), child.cur.p()) };
        std::mem::swap(&mut self.cur, &mut self.next);
    }

    unsafe fn text(&mut self, text: &str, style: u16) {
        let mut el = Slot::new();
        unsafe {
            let key = legacy_text_key(text);
            let localized = if key.is_empty() {
                text
            } else {
                localized_current(key)
            };
            (self.b.text_new)(el.p(), style, localized.as_ptr(), localized.len(), self.b.loc);
            (self.b.div_child_text)(self.next.p(), self.cur.p(), el.p());
        }
        std::mem::swap(&mut self.cur, &mut self.next);
    }

    /// A simple native row with a text label followed by an interactive `Switch`.
    /// The switch handler uses the same patched `Rc<dyn Fn>` layout as the monolithic renderer.
    unsafe fn switch_row(&mut self, row: &Row) -> bool {
        let (Some(shared_string), Some(switch_new), Some(on_change)) = (
            self.b.shared_string,
            self.b.switch_new,
            self.b.switch_on_change,
        ) else {
            return false;
        };
        let pe_switch = if let (Some(raw), Some(into_element), Some(append)) = (
            self.b.switch_new_raw,
            self.b.switch_into_element,
            self.b.div_child_element_append,
        ) {
            Some((raw, into_element, append))
        } else {
            None
        };
        if pe_switch.is_none() && self.b.div_child_switch.is_none() {
            return false;
        }
        if !matches!(self.b.switch_on_change_capture_size, 0x18 | 0x20) {
            return false;
        }
        unsafe {
            let mut r0 = Slot::new();
            let mut r1 = Slot::new();
            (self.b.div_new)(r0.p(), self.b.loc);
            let quick_action = cfg!(windows)
                && overview::QUICK_ACTIONS
                    .iter()
                    .any(|button| button.id == row.id);
            let (mut cur, mut next) = if let (Some(width), Some(justify)) =
                (self.b.switch_row_width, self.b.switch_row_justify)
            {
                width(r1.p(), r0.p());
                (self.b.div_flex)(r0.p(), r1.p());
                if quick_action {
                    // Stack the control below its caption. A side-by-side
                    // switch forces the last cell beyond the narrow viewport.
                    (self.b.div_flex_col)(r1.p(), r0.p());
                    (self.b.div_items_center)(r0.p(), r1.p());
                } else {
                    (self.b.div_items_center)(r1.p(), r0.p());
                    justify(r0.p(), r1.p());
                }
                (self.b.div_gap)(r1.p(), r0.p(), (self.b.spacing)(8));
                (r1, r0)
            } else {
                (self.b.div_flex)(r1.p(), r0.p());
                (self.b.div_items_center)(r0.p(), r1.p());
                (self.b.div_gap)(r1.p(), r0.p(), (self.b.spacing)(8));
                (r1, r0)
            };

            if quick_action {
                // Reserve the same leading gap as the overview header.
                let mut label = Self::layout(self.b, true, overview::SECTION_GAP);
                label.group(Self::new(self.b));
                label.text(row.label, SPLIT_STYLE_SMALL);
                (self.b.div_child_div)(next.p(), cur.p(), label.cur.p());
            } else {
                let mut label = Slot::new();
                let label_text = localize_legacy_text(row.label);
                (self.b.text_new)(
                    label.p(),
                    SPLIT_STYLE_BODY,
                    label_text.as_ptr(),
                    label_text.len(),
                    self.b.loc,
                );
                (self.b.div_child_text)(next.p(), cur.p(), label.p());
            }
            std::mem::swap(&mut cur, &mut next);

            let controlless_plugin_row = row.target.kind == ToggleKind::Action
                && (row.target.id == "noop" || row.target.id.starts_with("pui:"));
            if !controlless_plugin_row {
                let mut sw0 = Slot::new();
                let mut sw1 = Slot::new();
                if let Some((raw_new, _, _)) = pe_switch {
                raw_new(sw0.p(), row.id.as_ptr(), row.id.len(), row.checked);
            } else {
                let mut id = Slot::new();
                shared_string(id.p(), row.id.as_ptr(), row.id.len());
                switch_new(sw0.p(), id.p(), row.checked);
            }
            let target = row.target as *const ToggleTarget as usize;
            let capture = [HANDLER_MAGIC, target, 0, 0];
            on_change(sw1.p(), sw0.p(), capture.as_ptr());

            let rc = *(sw1.p().add(0x240) as *const *mut usize);
            if rc.is_null()
                || *rc != 1
                || *rc.add(1) != 1
                || *rc.add(2) != HANDLER_MAGIC
                || *rc.add(3) != target
            {
                return false;
            }
            let vtable = if self.b.switch_on_change_capture_size == 0x20 {
                &SPLIT_HANDLER_VTABLE_20
            } else {
                &SPLIT_HANDLER_VTABLE_18
            };
            *(sw1.p().add(0x248) as *mut usize) = vtable as *const HandlerVTable as usize;

            if let Some((_, into_element, append)) = pe_switch {
                let mut element = Slot::new();
                into_element(element.p(), sw1.p());
                append(cur.p().add(0x40), element.p());
            } else {
                let Some(child_switch) = self.b.div_child_switch else {
                    return false;
                };
                child_switch(next.p(), cur.p(), sw1.p());
                std::mem::swap(&mut cur, &mut next);
            }
            }
            (self.b.div_child_div)(self.next.p(), self.cur.p(), cur.p());
            std::mem::swap(&mut self.cur, &mut self.next);
            true
        }
    }

    /// Attach the explanation only when its corresponding control exists.
    unsafe fn action_with_hint(&mut self, row: &Row) {
        if unsafe { self.switch_row(row) } && !row.description.is_empty() {
            unsafe { self.text(row.description, SPLIT_STYLE_SMALL) };
        }
    }

    unsafe fn plugin_row(&mut self, row: &Row) {
        if preferences::read_only(row) || !unsafe { self.switch_row(row) } {
            unsafe { self.text(row.label, SPLIT_STYLE_BODY) };
        }
        if !row.description.is_empty() {
            unsafe { self.text(&unescape_markdown(row.description), SPLIT_STYLE_SMALL) };
        }
        unsafe { self.link_rows(row) };
    }

    /// Footer links (Website, Edit Code, Export…) render as plain action rows:
    /// the split panel has no text-button builder, and switches are how every
    /// action in this UI is triggered anyway.
    unsafe fn link_rows(&mut self, row: &Row) {
        for link in row.links.iter() {
            let link_row = Row {
                id: link.id,
                label: link.label,
                description: "",
                checked: false,
                target: target(ToggleKind::Action, link.action),
                tags: Vec::new(),
                has_settings: false,
                author: None,
                links: Vec::new(),
            };
            unsafe { self.switch_row(&link_row) };
        }
    }

    unsafe fn finish_div(mut self, out: *mut c_void) -> *mut c_void {
        unsafe {
            std::ptr::copy_nonoverlapping(self.cur.p(), out as *mut u8, 0x88);
        }
        out
    }

    unsafe fn finish_section(
        mut self,
        out: *mut c_void,
        id: &'static str,
        state: usize,
    ) -> *mut c_void {
        unsafe {
            (self.b.section)(out as Ptr, id.as_ptr(), id.len(), self.cur.p(), state) as *mut c_void
        }
    }
}

const SPLIT_STYLE_TITLE: u16 = 5;
const SPLIT_STYLE_BODY: u16 = 15;
const SPLIT_STYLE_SMALL: u16 = 12;

fn split_lines(page: u8) -> Vec<(String, u16)> {
    let root = default_config_root();
    match page {
        PLUGINS_PAGE => {
            let mut lines = vec![(sidebar_title(sidebar::PLUGINS).to_string(), SPLIT_STYLE_TITLE)];
            let commands = command_snapshot();
            if !commands.is_empty() {
                lines.push((localized_format("plugins.commands", &[("count", &commands.len().to_string())]), SPLIT_STYLE_BODY));
            }
            for command in commands.iter().take(6) {
                let usage = command_usage(command);
                let invocation = if usage.is_empty() {
                    format!("/{}", command.name)
                } else {
                    format!("/{} {}", command.name, usage)
                };
                let detail = if command.description.is_empty() {
                    format!("{} — {}", invocation, command.plugin)
                } else {
                    format!("{} — {} — {}", invocation, command.plugin, command.description)
                };
                lines.push((detail, SPLIT_STYLE_SMALL));
            }
            if commands.len() > 6 {
                lines.push((localized_format("plugins.more_commands", &[("count", &(commands.len()-6).to_string())]), SPLIT_STYLE_SMALL));
            }
            lines
        }
        BACKUP_PAGE => {
            let config_backup = root.join("config.backup.json");
            let full_backup = root.join("backup");
            let config_status = std::fs::metadata(&config_backup)
                .map(|m| {
                    localized_format(
                        if m.len() == 1 {
                            "count.backup_bytes.one"
                        } else {
                            "count.backup_bytes.other"
                        },
                        &[("count", &m.len().to_string())],
                    )
                })
                .unwrap_or_else(|_| localized_current("backup.config_missing").to_string());
            let full_status = if full_backup.is_dir() {
                localized_current("backup.full_present").to_string()
            } else {
                localized_current("backup.full_missing").to_string()
            };
            vec![
                (sidebar_title(sidebar::BACKUP).to_string(), SPLIT_STYLE_TITLE),
                (
                    localized_format(
                        "backup.config_path",
                        &[("path", &root.join("config.json").display().to_string())],
                    ),
                    SPLIT_STYLE_BODY,
                ),
                (config_status, SPLIT_STYLE_SMALL),
                (full_status, SPLIT_STYLE_SMALL),
            ]
        }
        UPDATER_PAGE => {
            let state = phoenix_updater::load_state(&root);
            let mut lines = vec![
                (sidebar_title(sidebar::UPDATER).to_string(), SPLIT_STYLE_TITLE),
                (
                    localized_format(
                        "updater.current_version",
                        &[("version", &phoenix_updater::current_version())],
                    ),
                    SPLIT_STYLE_BODY,
                ),
            ];
            match &state.status {
                Some(status) => {
                    lines.push((
                        localized_format(
                            "updater.latest_release",
                            &[("version", &status.latest), ("date", &status.published_at)],
                        ),
                        SPLIT_STYLE_BODY,
                    ));
                    lines.push((
                        if status.update_available {
                            "An update is available.".to_string()
                        } else {
                            localized_current("updater.up_to_date").to_string()
                        },
                        SPLIT_STYLE_SMALL,
                    ));
                }
                None => lines.push((
                    "No update check yet. Use Check for Updates below.".to_string(),
                    SPLIT_STYLE_SMALL,
                )),
            }
            if !state.phase.is_empty() {
                let detail = if state.detail.is_empty() {
                    state.phase.clone()
                } else {
                    format!("{}: {}", state.phase, state.detail)
                };
                lines.push((
                    localized_format("updater.status", &[("detail", &detail)]),
                    SPLIT_STYLE_SMALL,
                ));
            }
            lines.push((token_status_line(), SPLIT_STYLE_SMALL));
            lines.push((
                localized_current("updater.source").to_string(),
                SPLIT_STYLE_SMALL,
            ));
            lines
        }
        CHANGELOG_PAGE => {
            let releases = phoenix_updater::load_changelog_cache(&root);
            let mut lines = vec![(sidebar_title(sidebar::CHANGELOG).to_string(), SPLIT_STYLE_TITLE)];
            if releases.is_empty() {
                lines.push((
                    "No release notes cached yet. Use Refresh Changelog below.".to_string(),
                    SPLIT_STYLE_BODY,
                ));
            } else {
                for release in releases.iter().take(4) {
                    lines.push((
                        format!(
                            "{} — {}",
                            release.tag_name,
                            release.published_at.chars().take(10).collect::<String>()
                        ),
                        SPLIT_STYLE_BODY,
                    ));
                    for note in release
                        .body
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .take(3)
                    {
                        lines.push((
                            format!("  {}", note.chars().take(96).collect::<String>()),
                            SPLIT_STYLE_SMALL,
                        ));
                    }
                }
            }
            lines.push((
                localized_current("changelog.source").to_string(),
                SPLIT_STYLE_SMALL,
            ));
            lines
        }
        CLOUD_PAGE => {
            let state = phoenix_cloud::load_state(&root);
            let mut lines = vec![
                (sidebar_title(sidebar::CLOUD).to_string(), SPLIT_STYLE_TITLE),
                ("Syncs settings, themes and plugin storage as an AES-256-GCM encrypted payload in a secret GitHub Gist.".to_string(), SPLIT_STYLE_BODY),
            ];
            lines.push((token_status_line(), SPLIT_STYLE_SMALL));
            if !state.phase.is_empty() {
                let detail = if state.detail.is_empty() {
                    state.phase.clone()
                } else {
                    format!("{} — {}", state.phase, state.detail)
                };
                lines.push((
                    localized_format("cloud.last_sync", &[("detail", &detail)]),
                    SPLIT_STYLE_SMALL,
                ));
            }
            if !state.updated_at.is_empty() {
                lines.push((
                    localized_format("cloud.gist_updated", &[("date", &state.updated_at)]),
                    SPLIT_STYLE_SMALL,
                ));
            }
            lines.push(("The gist never receives plaintext settings or the GitHub token. Copy cloud-key.hex between machines with cloud key-export/key-import.".to_string(), SPLIT_STYLE_SMALL));
            lines
        }
        THEMES_PAGE => {
            let data = rows(THEMES_PAGE);
            let online = data.iter().filter(|row| row.target.id.starts_with("online/")).count();
            let mut lines = vec![
                (sidebar_title(sidebar::THEMES).to_string(), SPLIT_STYLE_TITLE),
                (localized_format("themes.summary", &[
                    ("local", &(data.len() - online).to_string()),
                    ("online", &online.to_string()),
                    ("enabled", &data.iter().filter(|r| r.checked).count().to_string()),
                ]), SPLIT_STYLE_BODY),
                (theme_support_status().to_string(), SPLIT_STYLE_SMALL),
                (element_rules_status_line(), SPLIT_STYLE_SMALL),
            ];
            let summaries = crate::element_rules::rule_summaries();
            for summary in summaries.iter().take(6) {
                lines.push((
                    format!(
                        "{} -> {} ({} hits)",
                        summary.selector,
                        summary.properties.join(", "),
                        summary.hits
                    ),
                    SPLIT_STYLE_SMALL,
                ));
            }
            if summaries.len() > 6 {
                lines.push((
                    format!("and {} more element rules.", summaries.len() - 6),
                    SPLIT_STYLE_SMALL,
                ));
            }
            if data.is_empty() {
                lines.push((localized_current("themes.empty").to_string(), SPLIT_STYLE_SMALL));
            }
            lines
        }
        _ => Vec::new(),
    }
}

fn action_row(
    id: &'static str,
    label: &'static str,
    description: &'static str,
    action: &'static str,
) -> Row {
    Row {
        id,
        label,
        description,
        checked: false,
        target: target(ToggleKind::Action, action),
        tags: Vec::new(),
        has_settings: false,
        author: None,
        links: Vec::new(),
    }
}

pub(crate) fn maybe_auto_update_check() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::AcqRel) {
        return;
    }
    let root = default_config_root();
    let cfg = load_config(&root).unwrap_or_default();
    let fresh = phoenix_updater::load_state(&root)
        .status
        .and_then(|status| status.checked_at.parse::<u64>().ok())
        .is_some_and(|checked_at| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|now| now.as_secs().saturating_sub(checked_at) < 24 * 60 * 60)
                .unwrap_or(false)
        });
    if !updater_auto_check_enabled(&cfg) || fresh {
        return;
    }
    std::thread::spawn(|| {
        let root = default_config_root();
        let token = phoenix_updater::resolve_token(&root);
        if let Ok(status) = phoenix_updater::check(
            phoenix_updater::current_version(),
            phoenix_updater::RELEASE_REPO,
            token.as_deref(),
        ) {
            let update_available = status.update_available;
            let latest = status.latest.clone();
            phoenix_updater::store_state(
                &root,
                &phoenix_updater::UpdateState {
                    phase: "checked".into(),
                    detail: String::new(),
                    status: Some(status),
                },
            );
            if update_available {
                notify_with_actions(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::ActionRequired,
                    "updater",
                    localized_current("updater.available_title"),
                    &format!("Version {latest} is available."),
                    vec![phoenix_plugin_runtime::notifications::NotificationAction {
                        id: "native:update-run".into(),
                        label: "Download & Install".into(),
                    }],
                );
            }
        }
        mark_dirty();
    });
}

fn maybe_auto_catalog_fetch() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::AcqRel) {
        return;
    }
    let root = default_config_root();
    let cfg = load_config(&root).unwrap_or_default();
    if !catalog_auto_refresh_enabled(&cfg) && !catalog_auto_update_enabled(&cfg) {
        return;
    }
    std::thread::spawn(|| {
        let root = default_config_root();
        let token = phoenix_updater::resolve_token(&root);
        if let Ok(catalog) = phoenix_catalog::refresh(
            &root,
            phoenix_catalog::DEFAULT_REPO,
            phoenix_catalog::DEFAULT_BRANCH,
            token.as_deref(),
        ) {
            let installed: std::collections::HashMap<String, String> = discover_plugins(&root.join("plugins"))
                .into_iter()
                .flatten()
                .map(|p| (p.manifest.id, p.manifest.version))
                .collect();
            let updates = catalog
                .plugins
                .iter()
                .filter(|plugin| {
                    installed
                        .get(&plugin.id)
                        .is_some_and(|version| phoenix_catalog::is_newer(&plugin.version, version))
                })
                .count();
            if updates > 0 {
                let cfg = load_config(&root).unwrap_or_default();
                if catalog_auto_update_enabled(&cfg) {
                    std::thread::sleep(Duration::from_secs(20));
                    let installed: std::collections::HashMap<String, String> = discover_plugins(&root.join("plugins"))
                        .into_iter()
                        .flatten()
                        .map(|p| (p.manifest.id, p.manifest.version))
                        .collect();
                    let pending: Vec<_> = catalog
                        .plugins
                        .iter()
                        .filter(|plugin| {
                            installed
                                .get(&plugin.id)
                                .is_some_and(|version| phoenix_catalog::is_newer(&plugin.version, version))
                        })
                        .collect();
                    let mut ok = 0usize;
                    let mut failed = 0usize;
                    for plugin in pending {
                        match phoenix_catalog::install(
                            &root.join("plugins"),
                            phoenix_catalog::DEFAULT_REPO,
                            phoenix_catalog::DEFAULT_BRANCH,
                            plugin,
                            token.as_deref(),
                        ) {
                            Ok(_) => ok += 1,
                            Err(err) => {
                                failed += 1;
                                push_runtime_log(format!("[catalog] automatic update of {} failed: {err}", plugin.id));
                            }
                        }
                    }
                    if ok > 0 {
                        send_reload(load_config(&root).unwrap_or_default().ipc_addr);
                    }
                    if ok + failed > 0 {
                        notify(
                            if failed == 0 {
                                phoenix_plugin_runtime::notifications::NotificationSeverity::Success
                            } else {
                                phoenix_plugin_runtime::notifications::NotificationSeverity::Warning
                            },
                            "catalog",
                            "Automatic plugin updates finished",
                            &format!("{ok} updated, {failed} failed."),
                        );
                    }
                } else {
                    notify_with_actions(
                        phoenix_plugin_runtime::notifications::NotificationSeverity::ActionRequired,
                        "catalog",
                        "Plugin updates available",
                        &format!("{updates} installed catalog plugin{} can be updated.", if updates == 1 { "" } else { "s" }),
                        vec![phoenix_plugin_runtime::notifications::NotificationAction {
                            id: "native:catalog-update-all".into(),
                            label: "Update All".into(),
                        }],
                    );
                }
            }
        }
        mark_dirty();
    });
}

pub(crate) fn maybe_auto_changelog_fetch() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::AcqRel) {
        return;
    }
    if !phoenix_updater::load_changelog_cache(&default_config_root()).is_empty() {
        return;
    }
    std::thread::spawn(|| {
        let root = default_config_root();
        let token = phoenix_updater::resolve_token(&root);
        if let Ok(releases) =
            phoenix_updater::fetch_releases(phoenix_updater::RELEASE_REPO, token.as_deref(), 8)
        {
            phoenix_updater::store_changelog_cache(&root, &releases);
        }
        mark_dirty();
    });
}

/// Renders the settings panels with the host's split layout.
pub unsafe fn render_split_page(sret: *mut c_void, state: usize, page: u8) -> Option<*mut c_void> {
    #[cfg(windows)]
    if page != PATCHER_PAGE {
        overview::windows::detach();
    }
    if page == UPDATER_PAGE {
        maybe_auto_update_check();
    }
    if page == CHANGELOG_PAGE {
        maybe_auto_changelog_fetch();
    }
    let b = split_builders()?;
    let config = load_config(&default_config_root());
    if page == PATCHER_PAGE {
        let mut overview = unsafe { SplitColumn::layout(b, false, overview::SECTION_GAP) };
        match config {
            Ok(config) => {
                set_ui_language(&config.language);
                unsafe { overview.overview(&config) };
            }
            Err(_) => unsafe {
                #[cfg(windows)]
                overview::windows::detach();
                overview.text(localized_current("app.title"), SPLIT_STYLE_TITLE);
                overview.text(localized_current("overview.config_unavailable"), SPLIT_STYLE_BODY);
            },
        }
        return Some(unsafe { overview.finish_div(sret) });
    }
    let config = config.unwrap_or_default();
    let lang = config.language.clone();
    set_ui_language(&lang);
    let mut col = unsafe { SplitColumn::new(b) };
    for (text, style) in split_lines(page) {
        unsafe { col.text(&text, style) };
    }
    if page == PLUGINS_PAGE {
        maybe_auto_catalog_fetch();
        let data = rows(page);
        let query = search_query();
        let (filters, plugins) = preferences::plugins(&data, &query);
        let counts = localized_format("plugins.summary", &[
            ("total", &plugins.total.to_string()),
            ("enabled", &plugins.enabled.to_string()),
            ("matched", &plugins.matched.to_string()),
        ]);
        unsafe { col.text(&counts, SPLIT_STYLE_BODY) };
        unsafe { col.text(localized_current("filters.title"), SPLIT_STYLE_TITLE) };
        for filter in filters {
            unsafe { col.switch_row(&filter) };
        }
        for row in [action_row(
            "phoenix-act-search",
            "Search Plugins",
            "Focus the search field, type to filter, Enter or Esc when done.",
            "search-focus",
        )]
        .into_iter()
        .filter(row_supported)
        {
            unsafe { col.action_with_hint(&row) };
        }
        let editing_line = match focused() {
            Some(Field::Setting(_) | Field::PluginInput(_)) => editing_status(),
            field => search_status(&query, field == Some(Field::Search)),
        };
        if let Some(line) = editing_line {
            unsafe { col.text(&line, SPLIT_STYLE_SMALL) };
        }
        unsafe { col.text(localized_current("overview.quick_actions"), SPLIT_STYLE_TITLE) };
        for row in [
            action_row(
                "phoenix-act-reload",
                "Reload Plugins",
                "Reload the QuickJS plugin runtime in this process.",
                "reload",
            ),
            action_row(
                "phoenix-act-open-plugins",
                "Open Plugins Folder",
                "Reveal the directory plugins are loaded from.",
                "open-plugins",
            ),
            action_row(
                "phoenix-act-enable-all",
                "Enable All",
                "Enable every discovered plugin and reload.",
                "enable-all",
            ),
            action_row(
                "phoenix-act-disable-all",
                "Disable All",
                "Disable every discovered plugin and reload.",
                "disable-all",
            ),
        ]
        .into_iter()
        .filter(row_supported)
        {
            unsafe { col.action_with_hint(&row) };
        }
        unsafe { col.text(localized_current("plugins.installed"), SPLIT_STYLE_TITLE) };
        if plugins.installed.is_empty() {
            let key = if plugins.total == 0 { "plugins.empty" } else { "plugins.empty_search" };
            unsafe { col.text(localized_current(key), SPLIT_STYLE_SMALL) };
        }
        for group in plugins.installed {
            let Some((plugin, children)) = group.split_first() else { continue };
            unsafe { col.plugin_row(plugin) };
            if !plugin.tags.is_empty() {
                unsafe { col.text(&plugin.tags.join(" · "), SPLIT_STYLE_SMALL) };
            }
            if children.is_empty() {
                continue;
            }
            let details = preferences::details(plugin);
            // Keep matching settings visible while searching, without changing expansion state.
            if query.trim().is_empty() && unsafe { col.switch_row(&details) } && !details.checked {
                continue;
            }
            for row in children {
                unsafe { col.plugin_row(row) };
            }
        }
        if !plugins.catalog.is_empty() {
            unsafe { col.text(localized_current("plugins.catalog"), SPLIT_STYLE_TITLE) };
            let count = localized_format("plugins.catalog_matches", &[("count", &plugins.catalog_matches.to_string())]);
            unsafe { col.text(&count, SPLIT_STYLE_SMALL) };
            for row in plugins.catalog {
                unsafe { col.plugin_row(row) };
            }
        }
        unsafe { col.text(localized_current("console.title"), SPLIT_STYLE_TITLE) };
        for row in [
            action_row(
                "phoenix-act-console-eval",
                "Evaluate JavaScript",
                "Run JavaScript in the console context; globals persist across evaluations.",
                "console-eval",
            ),
            action_row(
                "phoenix-act-console-clear",
                "Clear Console",
                "Forget the console output lines shown here.",
                "console-clear",
            ),
        ]
        .into_iter()
        .filter(row_supported)
        {
            unsafe { col.action_with_hint(&row) };
        }
        if let Ok(lines) = CONSOLE_LINES.lock() {
            for line in lines.iter() {
                unsafe { col.text(line, SPLIT_STYLE_SMALL) };
            }
        }
        Some(unsafe { col.finish_section(sret, "phoenix-plugins", state) })
    } else {
        if page == THEMES_PAGE {
            if focused() == Some(Field::ThemeUrl) {
                unsafe {
                    col.text(localized_current("themes.links.editing"), SPLIT_STYLE_SMALL)
                };
            }
            let theme_q = search_query();
            if let Some(status) = search_status(&theme_q, search_focused()) {
                unsafe { col.text(&status, SPLIT_STYLE_SMALL) };
            }
            for row in [action_row(
                "phoenix-act-tsearch",
                "Search Themes",
                "Focus the search field, type to filter, Enter or Esc when done.",
                "search-focus",
            )]
            .into_iter()
            .filter(row_supported)
            {
                unsafe { col.action_with_hint(&row) };
            }
            for row in [
                action_row(
                    "phoenix-act-theme-urls",
                    "Edit Online Theme URLs",
                    "Type or paste theme links, one per line; Esc saves.",
                    "theme-url-focus",
                ),
                action_row(
                    "phoenix-act-quickcss-file",
                    "Open QuickCSS File",
                    "Create or reveal the quickcss.css file applied on top of themes.",
                    "quickcss",
                ),
                action_row(
                    "phoenix-act-element-rules-file",
                    "Open Element Rules File",
                    "Create or reveal element-rules.css for per-element #id style rules.",
                    "element-rules-file",
                ),
                action_row(
                    "phoenix-act-element-rules-reload",
                    "Reload Element Rules",
                    "Re-parse enabled themes, QuickCSS, and element-rules.css live.",
                    "element-rules-reload",
                ),
                action_row(
                    "phoenix-act-open-themes",
                    "Open Themes Folder",
                    "Reveal the directory .css themes are loaded from.",
                    "open-themes",
                ),
                action_row(
                    "phoenix-act-theme-import-open",
                    "Open Theme Import Folder",
                    "Reveal the staging folder for validated theme imports.",
                    "theme-import-open",
                ),
                action_row(
                    "phoenix-act-theme-import-scan",
                    "Import Theme Folder",
                    "Validate and copy every .css or .json theme in the import folder.",
                    "theme-import-scan",
                ),
                action_row(
                    "phoenix-act-starter-theme",
                    "Create Starter Theme",
                    "Write a starter.css theme you can edit.",
                    "starter-theme",
                ),
            ]
            .into_iter()
            .filter(row_supported)
            {
                unsafe { col.action_with_hint(&row) };
            }
            let data = rows(page);
            let (filters, themes) = preferences::themes(&data, &theme_q, 24);
            unsafe { col.text(localized_current("filters.title"), SPLIT_STYLE_TITLE) };
            for filter in filters {
                unsafe { col.switch_row(&filter) };
            }
            if themes.is_empty() && !data.is_empty() {
                unsafe { col.text(localized_current("themes.no_matches"), SPLIT_STYLE_SMALL) };
            }
            for row in themes {
                unsafe { col.switch_row(row) };
                let detail = match row.author {
                    Some(author) if !row.description.is_empty() => {
                        format!("{} — {}", author, unescape_markdown(row.description))
                    }
                    Some(author) => author.to_string(),
                    None => unescape_markdown(row.description),
                };
                if !detail.is_empty() {
                    unsafe { col.text(&detail, SPLIT_STYLE_SMALL) };
                }
                unsafe { col.link_rows(row) };
            }
        }
        if page == BACKUP_PAGE {
            for row in [
                Row {
                    id: "phoenix-backup-export",
                    label: localized(&lang, "page.backup.export.label"),
                    description: localized(&lang, "page.backup.export.description"),
                    checked: false,
                    target: target(ToggleKind::Action, "export-all"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
                Row {
                    id: "phoenix-backup-export-settings",
                    label: "Export Settings Only",
                    description: "Copy patcher configuration and dynamic plugin settings without themes or plugin storage.",
                    checked: false,
                    target: target(ToggleKind::Action, "backup-export-settings"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
                Row {
                    id: "phoenix-backup-export-themes",
                    label: "Export Themes",
                    description: "Copy local themes and QuickCSS into a versioned backup archive.",
                    checked: false,
                    target: target(ToggleKind::Action, "backup-export-themes"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
                Row {
                    id: "phoenix-backup-export-data",
                    label: "Export Plugin Data",
                    description: "Copy plugin storage and dynamic plugin settings into a versioned backup archive.",
                    checked: false,
                    target: target(ToggleKind::Action, "backup-export-data"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
                overview::Preference::Backup.row(&config),
                Row {
                    id: "phoenix-backup-validate",
                    label: "Validate Latest Backup",
                    description: "Verify the newest archive's format, file list and SHA-256 checksums before restoring it.",
                    checked: false,
                    target: target(ToggleKind::Action, "backup-validate"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
                Row {
                    id: "phoenix-backup-open",
                    label: "Open Backup Folder",
                    description: localized_current("backup.open_folder.description"),
                    checked: false,
                    target: target(ToggleKind::Action, "open-backups"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
                Row {
                    id: "phoenix-backup-import",
                    label: localized(&lang, "page.backup.import.label"),
                    description: localized(&lang, "page.backup.import.description"),
                    checked: false,
                    target: target(ToggleKind::Action, "import-all"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
                Row {
                    id: "phoenix-backup-import-replace",
                    label: "Replace From Latest Backup",
                    description: "Remove managed settings/themes/storage first, restore the latest backup, and write a pre-restore safety backup.",
                    checked: false,
                    target: target(ToggleKind::Action, "import-replace"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
            ]
            .into_iter()
            .filter(row_supported)
            {
                unsafe { col.action_with_hint(&row) };
            }
        }
        if page == UPDATER_PAGE {
            let update_ready = phoenix_updater::load_state(&default_config_root())
                .status
                .is_some_and(|status| status.update_available);
            for row in [
                Row {
                    id: "phoenix-update-check",
                    label: localized(&lang, "page.updater.check.label"),
                    description: localized(&lang, "page.updater.check.description"),
                    checked: false,
                    target: target(ToggleKind::Action, "update-check"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
                Row {
                    id: "phoenix-update-run",
                    label: if update_ready {
                        localized(&lang, "page.updater.run.ready")
                    } else {
                        localized(&lang, "page.updater.run.check_first")
                    },
                    description: localized(&lang, "page.updater.run.description"),
                    checked: false,
                    target: target(ToggleKind::Action, "update-run"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
                Row {
                    id: "phoenix-update-rollback",
                    label: "Rollback Last Update",
                    description: "Restore the *.old binaries saved by the last update and relaunch Phoenix.",
                    checked: false,
                    target: target(ToggleKind::Action, "update-rollback"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
                overview::Preference::UpdateCheck.row(&config),
                action_row(
                    "phoenix-token-edit-u",
                    localized(&lang, "action.set_github_token"),
                    localized(&lang, "page.updater.token.description"),
                    "token-edit",
                ),
            ]
            .into_iter()
            .filter(row_supported)
            {
                unsafe { col.action_with_hint(&row) };
            }
        }
        if page == CHANGELOG_PAGE {
            let row = Row {
                id: "phoenix-changelog-refresh",
                label: localized(&lang, "page.changelog.refresh.label"),
                description: localized(&lang, "page.changelog.refresh.description"),
                checked: false,
                target: target(ToggleKind::Action, "changelog-refresh"),
                tags: Vec::new(),
                has_settings: false,
                author: None,
                links: Vec::new(),
            };
            unsafe { col.action_with_hint(&row) };
        }
        if page == CLOUD_PAGE {
            for row in [
                Row {
                    id: "phoenix-cloud-push",
                    label: localized(&lang, "page.cloud.push.label"),
                    description: localized(&lang, "page.cloud.push.description"),
                    checked: false,
                    target: target(ToggleKind::Action, "cloud-push"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
                Row {
                    id: "phoenix-cloud-pull",
                    label: localized(&lang, "page.cloud.pull.label"),
                    description: localized(&lang, "page.cloud.pull.description"),
                    checked: false,
                    target: target(ToggleKind::Action, "cloud-pull"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
                Row {
                    id: "phoenix-cloud-merge",
                    label: localized(&lang, "page.cloud.merge.label"),
                    description: localized(&lang, "page.cloud.merge.description"),
                    checked: false,
                    target: target(ToggleKind::Action, "cloud-merge"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
                overview::Preference::CloudSync.row(&config),
                action_row(
                    "phoenix-token-edit-c",
                    localized(&lang, "action.set_github_token"),
                    localized(&lang, "page.cloud.token.description"),
                    "token-edit",
                ),
            ]
            .into_iter()
            .filter(row_supported)
            {
                unsafe { col.action_with_hint(&row) };
            }
        }
        if (page == BACKUP_PAGE || (cfg!(windows) && page == THEMES_PAGE))
            && let Some(convert) = party_output_conversion()
        {
            unsafe { convert(sret as Ptr, col.cur.p()) };
            return Some(sret);
        }
        Some(unsafe { col.finish_div(sret) })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToggleKind {
    Plugin,
    Theme,
    Action,
    /// A boolean plugin setting, addressed as `plugin/key`.
    Setting,
    /// A patcher-wide boolean, addressed by key.
    PatcherSetting,
    /// A plugin-contributed UI row switch, addressed as `plugin/key`; state lives in
    /// the plugin's own ui.json and clicks fire `ui:<plugin>:<key>`.
    PluginUi,
}

pub(crate) struct ToggleTarget {
    kind: ToggleKind,
    id: &'static str,
}

impl ToggleTarget {
    pub(crate) fn kind(&self) -> ToggleKind {
        self.kind
    }

    pub(crate) fn id(&self) -> &'static str {
        self.id
    }
}

#[derive(Clone)]
pub(crate) struct Row {
    pub(crate) id: &'static str,
    pub(crate) label: &'static str,
    pub(crate) description: &'static str,
    pub(crate) checked: bool,
    pub(crate) target: &'static ToggleTarget,
    pub(crate) tags: Vec<&'static str>,
    pub(crate) has_settings: bool,
    /// Shown under the name, like a theme's `@author`.
    pub(crate) author: Option<&'static str>,
    /// Footer links, like a theme's Website and Discord Server.
    pub(crate) links: Vec<&'static Button>,
}

fn row_supported(row: &Row) -> bool {
    row.target.kind != ToggleKind::Action || action_supported(row.target.id)
}

fn action_supported(action: &str) -> bool {
    let _ = action;
    true
}

pub(crate) struct Button {
    pub(crate) id: &'static str,
    pub(crate) label: &'static str,
    pub(crate) action: &'static str,
}

pub(crate) const PLUGIN_ACTIONS: &[Button] = &[
    Button {
        id: "phoenix-act-reload",
        label: "Reload Plugins",
        action: "reload",
    },
    Button {
        id: "phoenix-act-plugins-dir",
        label: "Open Plugins Folder",
        action: "open-plugins",
    },
    Button {
        id: "phoenix-act-enable-all",
        label: "Enable All",
        action: "enable-all",
    },
    Button {
        id: "phoenix-act-disable-all",
        label: "Disable All",
        action: "disable-all",
    },
];

pub(crate) const THEME_ACTIONS: &[Button] = &[
    Button {
        id: "phoenix-act-themes-dir",
        label: "Open Themes Folder",
        action: "open-themes",
    },
    Button {
        id: "phoenix-act-theme-import-open",
        label: "Open Theme Import Folder",
        action: "theme-import-open",
    },
    Button {
        id: "phoenix-act-theme-import-scan",
        label: "Import Theme Folder",
        action: "theme-import-scan",
    },
    Button {
        id: "phoenix-act-starter",
        label: "Create Starter Theme",
        action: "starter-theme",
    },
    Button {
        id: "phoenix-act-config-dir",
        label: "Open Settings Folder",
        action: "open-config",
    },
];

pub(crate) const BACKUP_ACTIONS: &[Button] = &[
    Button {
        id: "phoenix-act-backup",
        label: "Export Everything",
        action: "export-all",
    },
    Button {
        id: "phoenix-act-backup-settings",
        label: "Export Settings",
        action: "backup-export-settings",
    },
    Button {
        id: "phoenix-act-backup-themes",
        label: "Export Themes",
        action: "backup-export-themes",
    },
    Button {
        id: "phoenix-act-backup-data",
        label: "Export Plugin Data",
        action: "backup-export-data",
    },
    Button {
        id: "phoenix-act-backup-validate",
        label: "Validate Latest",
        action: "backup-validate",
    },
    Button {
        id: "phoenix-act-backup-open",
        label: "Open Backups",
        action: "open-backups",
    },
    Button {
        id: "phoenix-act-restore",
        label: "Import Latest (Merge)",
        action: "import-all",
    },
    Button {
        id: "phoenix-act-restore-replace",
        label: "Replace From Latest",
        action: "import-replace",
    },
];

pub(crate) const HANDLER_MAGIC: usize = 0x5048_4e58_5054_4348;

static UI_LANGUAGE: AtomicUsize = AtomicUsize::new(0);

fn set_ui_language(lang: &str) {
    UI_LANGUAGE.store(
        if phoenix_plugin_runtime::localization::Language::parse(lang).code() == "it" {
            1
        } else {
            0
        },
        Ordering::Release,
    );
}

fn current_language() -> Language {
    if UI_LANGUAGE.load(Ordering::Acquire) == 1 {
        Language::Italian
    } else {
        Language::English
    }
}

fn ui_language() -> &'static str {
    current_language().code()
}

pub(crate) fn sidebar_title(entry: sidebar::SidebarEntry) -> &'static str {
    entry.title(current_language())
}

fn refresh_ui_language() {
    let lang = load_config(&default_config_root())
        .map(|c| c.language)
        .unwrap_or_else(|_| "en".into());
    set_ui_language(&lang);
}

pub(crate) fn localized(lang: &str, key: &str) -> &'static str {
    intern(phoenix_plugin_runtime::localization::translate(lang, key).into_owned())
}

fn localized_current(key: &str) -> &'static str {
    localized(ui_language(), key)
}

fn localized_format(key: &str, values: &[(&str, &str)]) -> String {
    phoenix_plugin_runtime::localization::format_key(ui_language(), key, values)
}

fn localize_legacy_text(text: &'static str) -> &'static str {
    let key = legacy_text_key(text);
    if key.is_empty() {
        text
    } else {
        localized_current(key)
    }
}

fn legacy_text_key(text: &str) -> &'static str {
    match text {
        "Paste links to css files here" => "themes.online.paste_links",
        "One link per line" => "themes.online.one_per_line",
        "You can prefix lines with @light or @dark to toggle them based on your Discord theme" => "themes.online.prefix_hint",
        "Make sure to use direct links to files (raw or github.io)!" => "themes.online.direct_links",
        "This section is for advanced users. If you are having difficulties using it, use the Local Themes tab instead." => "themes.online.advanced_warning",
        "Find Themes:" => "themes.online.find_themes",
        "Export Settings Only" => "page.backup.settings",
        "Copy patcher configuration and dynamic plugin settings without themes or plugin storage." => "page.backup.settings_hint",
        "Export Themes" => "page.backup.themes",
        "Copy local themes and QuickCSS into a versioned backup archive." => "page.backup.themes_hint",
        "Export Plugin Data" => "page.backup.data",
        "Copy plugin storage and dynamic plugin settings into a versioned backup archive." => "page.backup.data_hint",
        "Validate Latest Backup" => "page.backup.validate",
        "Verify the newest archive's format, file list and SHA-256 checksums before restoring it." => "page.backup.validate_hint",
        "Open Backup Folder" => "page.backup.folder",
        "Replace From Latest Backup" => "page.backup.replace",
        "Remove managed settings/themes/storage first, restore the latest backup, and write a pre-restore safety backup." => "page.backup.replace_hint",
        "Rollback Last Update" => "page.updater.rollback",
        "Restore the *.old binaries saved by the last update and relaunch Phoenix." => "page.updater.rollback_hint",
        "Open Element Rules File" => "themes.rules_file",
        "Create or reveal element-rules.css for per-element #id style rules." => "themes.rules_file_hint",
        "Reload Element Rules" => "themes.rules_reload",
        "Re-parse enabled themes, QuickCSS, and element-rules.css live." => "themes.rules_reload_hint",
        "Open Theme Import Folder" => "themes.import_folder",
        "Reveal the staging folder for validated theme imports." => "themes.import_folder_hint",
        "Import Theme Folder" => "themes.import",
        "Validate and copy every .css or .json theme in the import folder." => "themes.import_hint",
        "Reload Plugins" => "action.reload_plugins",
        "Open Plugins Folder" => "action.open_plugins_folder",
        "Enable All" => "action.enable_all",
        "Disable All" => "action.disable_all",
        "Open Themes Folder" => "action.open_themes_folder",
        "Create Starter Theme" => "action.create_starter_theme",
        "Open Settings Folder" | "Open Config Folder" => "action.open_settings_folder",
        "Export Backup" => "action.export_backup",
        "Import Backup" => "action.import_backup",
        "Edit QuickCSS" => "action.edit_quickcss",
        "Relaunch Discord" | "Relaunch Phoenix" => "action.relaunch_discord",
        "View Source Code" | "View Source" => "action.view_source",
        "Local Themes" => "themes.local",
        "Online Themes" => "themes.online",
        "Load missing Themes" => "action.load_missing_themes",
        "Show All" => "filter.show_all",
        "Show Enabled" => "filter.show_enabled",
        "Show Disabled" => "filter.show_disabled",
        "Search Plugins" => "action.search_plugins",
        "Search Themes" => "action.search_themes",
        "Open QuickCSS File" => "action.open_quickcss_file",
        "Plugins" => "nav.plugins",
        "Themes" => "nav.themes",
        "Updater" => "nav.updater",
        "Changelog" => "nav.changelog",
        "Cloud" => "nav.cloud",
        "Backup & Restore" => "nav.backup",
        "Settings" => "overview.settings",
        "Quick Actions" => "overview.quick_actions",
        "Enable Custom CSS" => "quickcss.enable.label",
        "Apply your configured QuickCSS. Changes apply after restarting Phoenix." => {
            "quickcss.enable.description"
        }
        "Reload the QuickJS plugin runtime in this process." => "plugins.reload.description",
        "Reveal the directory plugins are loaded from." => "plugins.open_folder.description",
        "Enable every discovered plugin and reload." => "plugins.enable_all.description",
        "Disable every discovered plugin and reload." => "plugins.disable_all.description",
        "No plugins found in the Phoenix plugins directory." => "plugins.empty",
        "No themes yet. Create a starter theme to begin." => "themes.empty",
        "No themes in ~/.config/phoenix-patcher/themes yet." => "themes.empty",
        "Filters" => "filters.title",
        "Theme Support" => "themes.support.title",
        "Backup exported" => "notice.backup_exported",
        "Backup export failed" => "notice.backup_export_failed",
        "Backup restored" => "notice.backup_restored",
        "Backup restore failed" => "notice.backup_restore_failed",
        "Diagnostics exported" => "notice.diagnostics_exported",
        "Diagnostics export failed" => "notice.diagnostics_export_failed",
        "Language changed" => "notice.language_changed",
        "Search" => "action.search",
        "Done" => "action.done",
        "Clear" => "action.clear",
        "Save" => "action.save",
        "Edit" => "action.edit",
        "Remove" => "action.remove",
        "Retry" => "action.retry",
        "Back to Plugins" => "action.back_to_plugins",
        "Open Plugin Folder" => "action.open_plugin_folder",
        "Clear DataStore" => "action.clear_datastore",
        "Fetch Plugin Catalog" => "action.fetch_plugin_catalog",
        "Refresh Plugin Catalog" => "action.refresh_plugin_catalog",
        "Install Plugin from URL" => "action.install_plugin_url",
        "Install Plugin from File" => "action.install_plugin_file",
        "Edit Code" => "action.edit_code",
        "Evaluate JavaScript" => "action.evaluate_javascript",
        "Clear Console" => "action.clear_console",
        "Run JavaScript in the console context; globals persist across evaluations." => "console.eval.description",
        "Forget the console output lines shown here." => "console.clear.description",
        "Install a single-file .js or .wasm plugin from an HTTPS link." => {
            "plugins.install_url_hint"
        }
        "Pick a .js/.wasm plugin file or a plugin.json to install its package." => {
            "plugins.install_file_hint"
        }
        "Edit Online Theme URLs" => "action.edit_online_theme_urls",
        "Focus the search field, type to filter, Enter or Esc when done." if cfg!(windows) => "windows.search",
        "Type or paste theme links, one per line; Esc saves." if cfg!(windows) => "windows.theme_links",
        "Focus the search field, type to filter, Enter or Esc when done." => "search.focus.description",
        "Type or paste theme links, one per line; Esc saves." => "themes.links.edit.description",
        "Create or reveal the quickcss.css file applied on top of themes." => "quickcss.open.description",
        "Reveal the directory .css themes are loaded from." => "themes.open_folder.description",
        "Write a starter.css theme you can edit." => "themes.create_starter.description",
        "Native settings are active on Phoenix 2.0.101497." => "overview.native_settings_active",
        "Interactive controls are being adapted to the split renderer." => "overview.split_adaptation",
        "Restart Discord Phoenix so binary-level changes apply." => "action.relaunch_discord.description",
        "Open the phoenix-patcher repository in the browser." => "action.view_source.description",
        "Clean-room mod loader for Discord Phoenix." => "app.tagline",
        "A Discord Theme." => "themes.default_description",
        "Unknown Author" => "themes.unknown_author",
        "Website" => "action.website",
        "Discord Server" => "action.discord_server",
        "Plugin Management" => "plugins.management.title",
        "Press the cog wheel or info icon to get more info on a plugin" => "plugins.management.hint",
        "Plugins with a cog wheel have settings you can modify!" => "plugins.management.settings_hint",
        "No plugins meet the search criteria." => "plugins.empty_search",
        "Toggling a plugin saves it and hot-reloads the QuickJS runtime." => "plugins.toggle_hint",
        "Required Plugins" => "plugins.required.title",
        "No installed plugin declares itself required." => "plugins.required.empty",
        "Required plugins are protected from bulk disable actions." => "plugins.required.description",
        "Version" => "plugins.details.version",
        "Failed to load" => "plugins.details.failed",
        "Running" => "plugins.details.running",
        "Disabled" => "plugins.details.disabled",
        "Not loaded" => "plugins.details.not_loaded",
        "Hooks" => "plugins.details.hooks",
        "There are no settings for this plugin." => "plugins.details.no_settings",
        "Value" => "plugins.details.value",
        "This setting is declared by the plugin but has no native GPUI control seam yet." => "plugins.details.no_native_control",
        "Changing this setting requires a restart." => "plugins.details.requires_restart",
        "DataStore" => "plugins.details.datastore",
        "This plugin has not stored anything yet." => "plugins.details.datastore_empty",
        "Patcher" => "status.patcher",
        "Runtime" => "status.runtime",
        "Network" => "status.network",
        "Live Logs" => "status.live_logs",
        "No events yet." => "status.no_events",
        "No log lines yet." => "status.no_logs",
        "The plugin runtime is not attached." => "status.runtime_detached",
        "Enter Theme Links..." => "themes.enter_links",
        "Lines that aren't https:// links are ignored." => "themes.links.warning",
        "Downloaded" => "themes.downloaded",
        "Downloading..." => "themes.downloading",
        "Download failed" => "themes.download_failed",
        "Search for a plugin..." => "plugins.search_placeholder",
        "No Tags" => "tags.none",
        "Filter by Tags" => "tags.filter",
        "All Tags" => "tags.all",
        "Not set" => "settings.not_set",
        "An update is available." => "updater.update_available",
        "No update check yet. Use Check for Updates below." => "updater.no_check",
        "No release notes cached yet. Use Refresh Changelog below." => "changelog.empty",
        "Local highlights: Updater, Changelog and Cloud pages, donor subnav removal." => "changelog.local_highlights",
        "Syncs settings, themes and plugin storage as an AES-256-GCM encrypted payload in a secret GitHub Gist." => "cloud.description",
        "The gist never receives plaintext settings or the GitHub token. Copy cloud-key.hex between machines with cloud key-export/key-import." => "cloud.security_note",
        "No local .css themes found." => "themes.empty_local",
        "Rendered by Phoenix's own GPUI builders." => "ui.rendered_native",
        "Some plugins were skipped" => "notice.plugins_skipped",
        "No backup available" => "notice.no_backup",
        "Export a backup before importing settings." => "notice.export_before_import",
        "Notification update failed" => "notice.notification_update_failed",
        "Notifications marked read" => "notice.notifications_marked_read",
        "Notification preferences failed" => "notice.notification_preferences_failed",
        "Notification clear failed" => "notice.notification_clear_failed",
        "Profile captured" => "notice.profile_captured",
        "Profile capture failed" => "notice.profile_capture_failed",
        "Default profile activated" => "notice.default_profile_activated",
        "The default configuration is active again." => "notice.default_profile_active_body",
        "Profile activation failed" => "notice.profile_activation_failed",
        "Profile activated" => "notice.profile_activated",
        "Profile duplicated" => "notice.profile_duplicated",
        "Profile duplication failed" => "notice.profile_duplication_failed",
        "Cloud sync failed" => "notice.cloud_sync_failed",
        "Cloud upload completed" => "notice.cloud_upload_completed",
        "Cloud merge completed" => "notice.cloud_merge_completed",
        "Cloud download completed" => "notice.cloud_download_completed",
        "Plugin cannot be enabled" => "notice.plugin_cannot_enable",
        "Required plugin kept enabled" => "notice.required_plugin_kept",
        "This plugin declares itself required and cannot be disabled." => "notice.required_plugin_body",
        "Theme validation failed" => "notice.theme_validation_failed",
        "Theme colours were not applied at startup." => "themes.not_applied_startup",
        "No enabled theme or QuickCSS sets a Phoenix colour token." => "themes.no_color_tokens",
        _ => "",
    }
}

pub(crate) fn intern(s: String) -> &'static str {
    static POOL: OnceLock<Mutex<HashMap<String, &'static str>>> = OnceLock::new();
    let mut pool = POOL.get_or_init(Default::default).lock().unwrap();
    if let Some(v) = pool.get(&s) {
        return v;
    }
    let leaked: &'static str = Box::leak(s.clone().into_boxed_str());
    pool.insert(s, leaked);
    leaked
}

pub(crate) fn target(kind: ToggleKind, id: &'static str) -> &'static ToggleTarget {
    static POOL: OnceLock<Mutex<HashMap<(u8, &'static str), usize>>> = OnceLock::new();
    let mut pool = POOL.get_or_init(Default::default).lock().unwrap();
    let key = (kind as u8, id);
    let addr = *pool
        .entry(key)
        .or_insert_with(|| Box::leak(Box::new(ToggleTarget { kind, id })) as *const _ as usize);
    unsafe { &*(addr as *const ToggleTarget) }
}

const THEMES_KEY: &str = "phoenix-themes";

pub(crate) fn themes_dir() -> PathBuf {
    default_config_root().join("themes")
}

pub(crate) fn enabled_themes(cfg: &phoenix_plugin_runtime::config::RuntimeConfig) -> Vec<String> {
    cfg.plugin_settings
        .get(THEMES_KEY)
        .and_then(|v| v.get("enabled"))
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default()
}

pub(crate) fn quickcss_enabled(cfg: &phoenix_plugin_runtime::config::RuntimeConfig) -> bool {
    cfg.plugin_settings
        .get(THEMES_KEY)
        .and_then(|v| v.get("quickcss"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true)
}

pub(crate) fn element_rules_enabled(cfg: &phoenix_plugin_runtime::config::RuntimeConfig) -> bool {
    cfg.plugin_settings
        .get(THEMES_KEY)
        .and_then(|v| v.get("element_rules"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true)
}

fn element_rules_status_line() -> String {
    let rep = crate::element_rules::report();
    let (id_hooked, into_any_hooked, layout_hooked) = crate::element_rules::hooks_installed();
    if !crate::element_rules::is_enabled() {
        return format!(
            "Element rules: disabled ({} rules parsed, {} seen IDs).",
            rep.rules,
            crate::element_rules::seen_elements().len()
        );
    }
    let hooks = match (id_hooked, into_any_hooked, layout_hooked) {
        (_, _, true) => "live (layout)",
        (true, true, false) => "live (.id + into_any)",
        (true, false, false) => "live (.id)",
        (false, true, false) => "live (into_any)",
        (false, false, false) => "hooks inactive",
    };
    format!(
        "Element rules: {} rules active ({} hits, {} writes, {} seen IDs; {}).",
        rep.rules,
        rep.hits,
        rep.writes,
        crate::element_rules::seen_elements().len(),
        hooks
    )
}

fn patcher_setting_default(id: &str) -> bool {
    matches!(id, "updater.auto_check" | "catalog.auto_refresh")
}

pub(crate) fn cloud_auto_sync_enabled(cfg: &phoenix_plugin_runtime::config::RuntimeConfig) -> bool {
    cfg.patcher_bool("cloud.auto_sync", false)
}

pub(crate) fn updater_auto_check_enabled(cfg: &phoenix_plugin_runtime::config::RuntimeConfig) -> bool {
    cfg.patcher_bool("updater.auto_check", patcher_setting_default("updater.auto_check"))
}

pub(crate) fn catalog_auto_refresh_enabled(cfg: &phoenix_plugin_runtime::config::RuntimeConfig) -> bool {
    cfg.patcher_bool("catalog.auto_refresh", patcher_setting_default("catalog.auto_refresh"))
}

pub(crate) fn catalog_auto_update_enabled(cfg: &phoenix_plugin_runtime::config::RuntimeConfig) -> bool {
    cfg.patcher_bool("catalog.auto_update", false)
}


pub(crate) fn backup_auto_export_enabled(cfg: &phoenix_plugin_runtime::config::RuntimeConfig) -> bool {
    cfg.patcher_bool("backup.auto_export", false)
}

/// Vencord clamps card descriptions to two lines; at 12px in a 340px card that is about
/// this many characters.
const CARD_DESCRIPTION_MAX: usize = 100;

fn clamp_two_lines(text: &str) -> String {
    if text.chars().count() <= CARD_DESCRIPTION_MAX {
        return text.to_string();
    }
    let cut: String = text.chars().take(CARD_DESCRIPTION_MAX - 1).collect();
    let cut = cut
        .rsplit_once(' ')
        .map_or(cut.as_str(), |(head, _)| head)
        .trim_end();
    format!("{cut}\u{2026}")
}

/// The BetterDiscord-style `/** @name .. */` header Vencord shows on theme cards.
#[derive(Default, Debug, PartialEq)]
struct ThemeHeader {
    name: Option<String>,
    author: Option<String>,
    description: Option<String>,
    website: Option<String>,
    invite: Option<String>,
}

const THEME_HEADER_MAX: usize = 16 * 1024;

fn theme_header(path: &Path) -> ThemeHeader {
    let Ok(mut bytes) = std::fs::read(path) else {
        return ThemeHeader::default();
    };
    bytes.truncate(THEME_HEADER_MAX);
    parse_theme_header(&String::from_utf8_lossy(&bytes))
}

fn parse_theme_header(css: &str) -> ThemeHeader {
    let mut h = ThemeHeader::default();
    let Some(block) = css
        .split_once("/**")
        .and_then(|(_, b)| b.split_once("*/"))
        .map(|(b, _)| b)
    else {
        return h;
    };
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in block
        .lines()
        .map(|l| l.trim().trim_start_matches('*').trim())
    {
        if line.is_empty() {
            continue;
        }
        match line.strip_prefix('@') {
            Some(rest) if !rest.starts_with(' ') => {
                let (k, v) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
                fields.push((k.to_ascii_lowercase(), v.trim().to_string()));
            }
            _ => {
                if let Some((_, v)) = fields.last_mut() {
                    v.push(' ');
                    v.push_str(line);
                }
            }
        }
    }
    for (k, v) in fields {
        let v: String = v.chars().filter(|c| !c.is_control()).take(300).collect();
        if v.is_empty() {
            continue;
        }
        match k.as_str() {
            "name" => h.name = Some(v),
            "author" => h.author = Some(v),
            "description" => h.description = Some(v),
            "website" => h.website = Some(v),
            "invite" => h.invite = Some(v),
            _ => {}
        }
    }
    h
}

/// Vencord's `@light`/`@dark` prefix: the link only applies to that Discord theme family.
fn link_mode(line: &str) -> (Option<&'static str>, &str) {
    let l = line.trim();
    for (p, m) in [("@light", "light"), ("@dark", "dark")] {
        if let Some(rest) = l
            .strip_prefix(p)
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            return (Some(m), rest.trim());
        }
    }
    (None, l)
}

fn valid_theme_link(line: &str) -> bool {
    valid_theme_url(link_mode(line).1)
}

/// CSS of the enabled themes in toggle order, then QuickCSS, read when applying.
pub(crate) fn enabled_css() -> String {
    let root = default_config_root();
    let cfg = load_config(&root).unwrap_or_default();
    let modes: HashMap<String, &'static str> = online_themes(&cfg)
        .iter()
        .filter_map(|l| Some((online_theme_name(l), link_mode(l).0?)))
        .collect();
    let mut css = String::new();
    for name in enabled_themes(&cfg) {
        if name.split('/').any(|p| p == ".." || p.is_empty()) || !(name.ends_with(".css") || name.ends_with(".json")) {
            continue;
        }
        if let Some(text) = phoenix_plugin_runtime::themes::theme_css(&root, &name) {
            if name.ends_with(".css") && !phoenix_plugin_runtime::themes::validate_css(&text).valid() {
                continue;
            }
            match modes.get(&name) {
                Some(mode) => {
                    let mut own = String::new();
                    with_imports(&text, IMPORT_DEPTH, &mut own);
                    css.push_str(&crate::css_theme::restrict_to_mode(&own, mode));
                }
                None => with_imports(&text, IMPORT_DEPTH, &mut css),
            }
        }
    }
    for theme in phoenix_plugin_runtime::themes::plugin_theme_css(&root) {
        with_imports(&theme, IMPORT_DEPTH, &mut css);
    }
    for overlay in phoenix_plugin_runtime::themes::plugin_css_overlays(&root) {
        with_imports(&overlay, IMPORT_DEPTH, &mut css);
    }
    if quickcss_enabled(&cfg) {
        if let Ok(text) = std::fs::read_to_string(root.join(QUICKCSS)) {
            if phoenix_plugin_runtime::themes::validate_css(&text).valid() {
                with_imports(&text, IMPORT_DEPTH, &mut css);
            }
        }
    }
    if element_rules_enabled(&cfg) {
        if let Ok(text) = std::fs::read_to_string(root.join(ELEMENT_RULES_FILE)) {
            if phoenix_plugin_runtime::themes::validate_css(&text).valid() {
                with_imports(&text, IMPORT_DEPTH, &mut css);
            }
        }
    }
    css
}

fn theme_support_status() -> &'static str {
    static CACHE: Mutex<(usize, Option<&'static str>)> = Mutex::new((0, None));
    let generation = THEME_STATUS_GENERATION.load(Ordering::Acquire);
    if let Ok(cache) = CACHE.lock()
        && cache.0 == generation
        && let Some(text) = cache.1
    {
        return text;
    }
    let text = match crate::css_theme::report() {
        None => localized_current("themes.not_applied_startup").to_string(),
        Some(r) => match r.error {
            Some(e) => localized_format("themes.not_applied_error", &[("error", &e)]),
            None if r.tokens == 0 => localized_current("themes.no_color_tokens").to_string(),
            None => localized_format(
                if r.tokens == 1 {
                    "themes.applied_tokens.one"
                } else {
                    "themes.applied_tokens.other"
                },
                &[("count", &r.tokens.to_string())],
            ),
        },
    };
    let text = intern(text);
    if let Ok(mut cache) = CACHE.lock() {
        *cache = (generation, Some(text));
    }
    text
}

fn restart_action_rows(root: &Path) -> Vec<Row> {
    let plugins = restart_needed_plugins(root);
    if plugins.is_empty() {
        return Vec::new();
    }
    vec![action_row(
        intern("phoenix-restart-needed".to_string()),
        intern("Relaunch Phoenix".to_string()),
        intern(format!(
            "Changes to {} apply after restart.",
            plugins.join(", ")
        )),
        intern("relaunch".to_string()),
    )]
}

fn catalog_rows(cfg: &phoenix_plugin_runtime::config::RuntimeConfig, root: &Path) -> Vec<Row> {
    let Some(catalog) = phoenix_catalog::load_cache(root) else {
        let mut out = restart_action_rows(root);
        out.push(action_row(
            intern("phoenix-catalog-refresh".to_string()),
            intern("Fetch Plugin Catalog".to_string()),
            intern("Download the online plugin catalog index.".to_string()),
            intern("catalog-refresh".to_string()),
        ));
        plugin_install_rows(&mut out);
        return out;
    };
    let installed: std::collections::HashMap<String, String> =
        discover_plugins(&root.join("plugins"))
            .into_iter()
            .flatten()
            .map(|p| (p.manifest.id, p.manifest.version))
            .collect();
    let mut out = restart_action_rows(root);
    out.push(action_row(
        intern("phoenix-catalog-refresh".to_string()),
        intern("Refresh Plugin Catalog".to_string()),
        intern("Update the online plugin catalog index.".to_string()),
        intern("catalog-refresh".to_string()),
    ));
    plugin_install_rows(&mut out);
    out.push(overview::Preference::CatalogRefresh.row(cfg));
    out.push(overview::Preference::PluginUpdates.row(cfg));
    let update_count = catalog
        .plugins
        .iter()
        .filter(|plugin| {
            installed
                .get(&plugin.id)
                .is_some_and(|version| phoenix_catalog::is_newer(&plugin.version, version))
        })
        .count();
    if update_count > 1 {
        out.push(action_row(
            intern("phoenix-catalog-update-all".to_string()),
            intern(format!("Update All Plugins ({update_count})")),
            intern("Install every pending catalog update.".to_string()),
            intern("catalog-update-all".to_string()),
        ));
    }
    for plugin in catalog.plugins.iter() {
        let permissions = plugin
            .permissions
            .as_ref()
            .filter(|items| !items.is_empty())
            .map(|items| format!(" · permissions: {}", items.join(", ")))
            .unwrap_or_default();
        let catalog_description = format!("{} (online catalog{})", plugin.description, permissions);
        match installed.get(&plugin.id) {
            Some(v) if phoenix_catalog::is_newer(&plugin.version, v) => {
                out.push(action_row(
                    intern(format!("phoenix-catalog-upd-{}", plugin.id)),
                    intern(format!(
                        "Update {} · v{} → v{}",
                        plugin.name, v, plugin.version
                    )),
                    intern(escape_markdown(&catalog_description)),
                    intern(format!("catalog-install:{}", plugin.id)),
                ));
            }
            Some(_) => {}
            None => {
                out.push(action_row(
                    intern(format!("phoenix-catalog-{}", plugin.id)),
                    intern(format!("Install {} · v{}", plugin.name, plugin.version)),
                    intern(escape_markdown(&catalog_description)),
                    intern(format!("catalog-install:{}", plugin.id)),
                ));
            }
        }
    }
    out
}

fn load_rows(page: u8) -> Vec<Row> {
    if page == PATCHER_PAGE {
        let center = phoenix_plugin_runtime::notifications::load_center(&default_config_root());
        return vec![overview::notifications(&center, ui_language())];
    }
    let root = default_config_root();
    let cfg = load_config(&root).unwrap_or_default();
    if page == PLUGINS_PAGE {
        let discovered = discover_plugins(&root.join("plugins"));
        let lifecycle = phoenix_plugin_runtime::plugin_manager::analyze_plugins(
            &discovered,
            &cfg,
            env!("CARGO_PKG_VERSION"),
        );
        let mut plugins: Vec<_> = discovered.into_iter().flatten().collect();
        plugins.sort_by(|a, b| a.manifest.name.cmp(&b.manifest.name));
        plugins
            .into_iter()
            .flat_map(|p| {
                let m = p.manifest;
                let id = intern(m.id.clone());
                let saved = cfg.settings_for(&m.id);
                let visible = |d: &&phoenix_plugin_runtime::manifest::SettingDef| {
                    preferences::visible(d, &m.settings, &saved)
                };
                let mut description = if m.description.is_empty() {
                    format!("v{}", m.version)
                } else {
                    m.description.clone()
                };
                if !m.warning.is_empty() {
                    description = format!("Warning: {} · {description}", m.warning);
                }
                if m.restart {
                    description = format!("{description} · requires restart");
                }
                if !m.permissions.is_empty() {
                    description =
                        format!("{description} · permissions: {}", m.permissions.join(", "));
                }
                let mut links = Vec::new();
                if m.website.starts_with("https://") {
                    links.push(pooled_button(
                        format!("phx-plugin-web-{}", m.id),
                        "Website",
                        format!("open-url:{}", m.website),
                    ));
                }
                let invite = m.invite.rsplit('/').next().unwrap_or("").to_string();
                if !invite.is_empty() && invite.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                    links.push(pooled_button(
                        format!("phx-plugin-invite-{}", m.id),
                        "Discord Server",
                        format!("open-url:https://discord.gg/{invite}"),
                    ));
                }
                if root.join("plugins").join(".backups").join(&m.id).is_dir() {
                    links.push(pooled_button(
                        format!("phx-plugin-rollback-{}", m.id),
                        "Rollback",
                        format!("catalog-rollback:{}", m.id),
                    ));
                }
                if m.entry.ends_with(".js") {
                    links.push(pooled_button(
                        format!("phx-plugin-code-{}", m.id),
                        "Edit Code",
                        format!("edit-plugin-code:{}", m.id),
                    ));
                }
                if !m.author.is_empty() {
                    description = format!("{description} · author: {}", m.author);
                }
                if !m.category.is_empty() {
                    description = format!("{description} · category: {}", m.category);
                }
                if let Some(health) = lifecycle.iter().find(|h| h.id == m.id) {
                    if !health.issues.is_empty() {
                        description =
                            format!("{description} · lifecycle: {}", health.issues.join("; "));
                    } else if health.required {
                        description = format!("{description} · required");
                    }
                }
                let mut out = vec![Row {
                    id: intern(format!("phoenix-plugin-{}", m.id)),
                    label: intern(m.name.clone()),
                    description: intern(escape_markdown(&description)),
                    checked: cfg.is_enabled_with_default(&m.id, m.default_enabled()),
                    target: target(ToggleKind::Plugin, id),
                    tags: m.tags.iter().map(|t| intern(t.clone())).collect(),
                    has_settings: !m.settings.is_empty(),
                    author: (!m.author.is_empty()).then(|| intern(m.author.clone())),
                    links,
                }];
                for def in m.settings.iter().filter(visible).filter(|d| {
                    matches!(
                        d.kind,
                        phoenix_plugin_runtime::manifest::SettingKind::String
                            | phoenix_plugin_runtime::manifest::SettingKind::Number
                            | phoenix_plugin_runtime::manifest::SettingKind::Integer
                            | phoenix_plugin_runtime::manifest::SettingKind::Slider
                            | phoenix_plugin_runtime::manifest::SettingKind::Color
                            | phoenix_plugin_runtime::manifest::SettingKind::Keybind
                            | phoenix_plugin_runtime::manifest::SettingKind::File
                            | phoenix_plugin_runtime::manifest::SettingKind::Directory
                            | phoenix_plugin_runtime::manifest::SettingKind::TextArea
                            | phoenix_plugin_runtime::manifest::SettingKind::Secret
                            | phoenix_plugin_runtime::manifest::SettingKind::Custom
                    )
                }) {
                    let path = intern(format!("{}/{}", m.id, def.key));
                    let name = if def.name.is_empty() {
                        def.key.clone()
                    } else {
                        def.name.clone()
                    };
                    let current = saved
                        .get(&def.key)
                        .cloned()
                        .unwrap_or_else(|| def.default.clone());
                    let mut value = setting_text(&current);
                    if def.kind == phoenix_plugin_runtime::manifest::SettingKind::Secret
                        && !value.is_empty()
                    {
                        value = "••••••••".to_string();
                    }
                    out.push(Row {
                        id: intern(format!("phoenix-edit-{}-{}", m.id, def.key)),
                        label: intern(format!("{} · {}", m.name, name)),
                        description: intern(escape_markdown(&format!(
                            "{} {}",
                            def.description,
                            preferences::value_hint(
                                if value.is_empty() { "<empty>" } else { &value },
                                def.kind == SettingKind::Secret,
                            )
                        ))),
                        checked: false,
                        target: if cfg!(windows) && def.kind == SettingKind::Secret {
                            target(ToggleKind::Action, "noop")
                        } else {
                            target(ToggleKind::Action, intern(format!("edit:{path}")))
                        },
                        tags: Vec::new(),
                        has_settings: false,
                        author: None,
                        links: Vec::new(),
                    });
                }
                for def in m.settings.iter().filter(visible).filter(|d| {
                    matches!(
                        d.kind,
                        phoenix_plugin_runtime::manifest::SettingKind::Boolean
                    )
                }) {
                    let path = intern(format!("{}/{}", m.id, def.key));
                    let name = if def.name.is_empty() {
                        def.key.clone()
                    } else {
                        def.name.clone()
                    };
                    let checked = saved
                        .get(&def.key)
                        .and_then(|v| v.as_bool())
                        .or(def.default.as_bool())
                        .unwrap_or(false);
                    out.push(Row {
                        id: intern(format!("phoenix-setting-{}-{}", m.id, def.key)),
                        label: intern(format!("{} · {}", m.name, name)),
                        description: intern(escape_markdown(&def.description)),
                        checked,
                        target: target(ToggleKind::Setting, path),
                        tags: Vec::new(),
                        has_settings: false,
                        author: None,
                        links: Vec::new(),
                    });
                }
                for def in m.settings.iter().filter(visible).filter(|d| {
                    matches!(
                        d.kind,
                        phoenix_plugin_runtime::manifest::SettingKind::Select
                    )
                }) {
                    let path = intern(format!("{}/{}", m.id, def.key));
                    let name = if def.name.is_empty() {
                        def.key.clone()
                    } else {
                        def.name.clone()
                    };
                    let current = saved
                        .get(&def.key)
                        .and_then(|v| v.as_str().map(str::to_string))
                        .or_else(|| def.default.as_str().map(str::to_string))
                        .unwrap_or_default();
                    let label = def
                        .options
                        .iter()
                        .find(|o| o.value == current)
                        .map(|o| o.label.clone())
                        .unwrap_or(if current.is_empty() {
                            "<unset>".to_string()
                        } else {
                            current.clone()
                        });
                    out.push(Row {
                        id: intern(format!("phoenix-select-{}-{}", m.id, def.key)),
                        label: intern(format!("{} · {}", m.name, name)),
                        description: intern(escape_markdown(&format!(
                            "{} (value: {} — click to cycle)",
                            def.description, label
                        ))),
                        checked: false,
                        target: target(ToggleKind::Action, intern(format!("sel:{path}"))),
                        tags: Vec::new(),
                        has_settings: false,
                        author: None,
                        links: Vec::new(),
                    });
                }
                for def in m.settings.iter().filter(visible).filter(|d| d.kind == SettingKind::MultiSelect) {
                    out.extend(preferences::choices(&m, def, &saved));
                }
                let dynamic_values = std::fs::read_to_string(
                    root.join("plugin-settings").join(format!("{}.json", m.id)),
                )
                .ok()
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                .unwrap_or_else(|| serde_json::json!({}));
                for row in plugin_ui_rows(&root.join("plugins").join(&m.id)) {
                    let Some(key) = row.get("key").and_then(|k| k.as_str()) else {
                        continue;
                    };
                    if row.get("hidden").and_then(|value| value.as_bool()) == Some(true) {
                        continue;
                    }
                    if let Some(controller) = row.get("visibleIf").and_then(|value| value.as_str()) {
                        let visible = dynamic_values.get(controller).is_some_and(setting_truthy);
                        if !visible {
                            continue;
                        }
                    }
                    let label = row.get("label").and_then(|l| l.as_str()).unwrap_or(key);
                    let mut description = row
                        .get("description")
                        .and_then(|d| d.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let kind = row.get("type").and_then(|t| t.as_str()).unwrap_or("switch");
                    if kind == "select" {
                        let value = row.get("value").and_then(|v| v.as_str()).unwrap_or_default();
                        let label = row
                            .get("options")
                            .and_then(|v| v.as_array())
                            .and_then(|options| {
                                options.iter().find(|option| {
                                    option.get("value").and_then(|v| v.as_str()) == Some(value)
                                })
                            })
                            .and_then(|option| option.get("label").and_then(|v| v.as_str()))
                            .unwrap_or(value);
                        if !description.is_empty() {
                            description.push(' ');
                        }
                        description.push_str(&format!("(value: {label} — click to cycle)"));
                    }
                    if kind == "input" {
                        let secret = row.get("inputType").and_then(|v| v.as_str()) == Some("secret");
                        let raw = row.get("value").map(|v| match v {
                            serde_json::Value::String(text) => text.clone(),
                            serde_json::Value::Null => String::new(),
                            other => other.to_string(),
                        }).unwrap_or_default();
                        let shown = if secret && !raw.is_empty() {
                            "••••••••".to_string()
                        } else if raw.is_empty() {
                            "<empty>".to_string()
                        } else {
                            raw.replace('\n', " ↵ ")
                        };
                        if !description.is_empty() {
                            description.push(' ');
                        }
                        description.push_str(&preferences::value_hint(&shown, secret));
                    }
                    let description = description.as_str();
                    let checked = row
                        .get("checked")
                        .and_then(|c| c.as_bool())
                        .unwrap_or(false);
                    let path = intern(format!("{}/{}", m.id, key));
                    let target = match kind {
                        "button" => target(ToggleKind::Action, intern(format!("pui:{path}"))),
                        "select" => target(ToggleKind::Action, intern(format!("puisel:{path}"))),
                        "input" if cfg!(windows) && row["inputType"] == "secret" => {
                            target(ToggleKind::Action, "noop")
                        }
                        "input" => target(ToggleKind::Action, intern(format!("puitext:{path}"))),
                        "text" | "header" => target(ToggleKind::Action, "noop"),
                        _ => target(ToggleKind::PluginUi, path),
                    };
                    let label = if kind == "header" {
                        intern(label.to_string())
                    } else {
                        intern(format!("{} · {}", m.name, label))
                    };
                    out.push(Row {
                        id: intern(format!("phoenix-uirow-{}-{}", m.id, key)),
                        label,
                        description: intern(escape_markdown(description)),
                        checked,
                        target,
                        tags: Vec::new(),
                        has_settings: false,
                        author: None,
                        links: Vec::new(),
                    });
                }
                out
            })
            .chain(
                phoenix_plugin_runtime::plugin_manager::restorable_plugins(&root.join("plugins"))
                    .into_iter()
                    .map(|plugin| {
                        let m = plugin.manifest;
                        action_row(
                            intern(format!("phoenix-plugin-restore-{}", m.id)),
                            intern(format!("Restore {} · v{}", m.name, m.version)),
                            intern(escape_markdown(&format!("Restore the quarantined copy of {} deleted from the plugins folder.", m.id))),
                            intern(format!("plugin-restore:{}", m.id)),
                        )
                    })
                    .collect::<Vec<_>>(),
            )
            .chain(catalog_rows(&cfg, &root))
            .collect()
    } else {
        let enabled = enabled_themes(&cfg);
        let mut names = phoenix_plugin_runtime::themes::installed_theme_files(&root);
        names.sort();
        for url in online_themes(&cfg) {
            let missing = !themes_dir().join(online_theme_name(&url)).is_file();
            let failed = FETCH_FAILED.lock().is_ok_and(|f| f.contains(&url));
            if missing && !failed {
                fetch_theme(url);
            }
        }
        names
            .into_iter()
            .map(|n| {
                let id = intern(n.clone());
                let h = theme_header(&themes_dir().join(&n));
                let mut links = Vec::new();
                if let Some(w) = h.website.filter(|w| w.starts_with("https://")) {
                    links.push(pooled_button(
                        format!("phx-theme-web-{n}"),
                        "Website",
                        format!("open-url:{w}"),
                    ));
                }
                let invite = h
                    .invite
                    .map(|i| i.rsplit('/').next().unwrap_or("").to_string());
                if let Some(i) = invite.filter(|i| {
                    !i.is_empty() && i.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                }) {
                    links.push(pooled_button(
                        format!("phx-theme-invite-{n}"),
                        "Discord Server",
                        format!("open-url:https://discord.gg/{i}"),
                    ));
                }
                links.push(pooled_button(
                    format!("phx-theme-export-{n}"),
                    "Export",
                    format!("theme-export:{n}"),
                ));
                links.push(pooled_button(
                    format!("phx-theme-delete-{n}"),
                    "Delete",
                    format!("theme-delete:{n}"),
                ));
                let validation =
                    phoenix_plugin_runtime::themes::validate_file(&themes_dir().join(&n)).ok();
                let json_metadata = validation.as_ref().map(|v| v.metadata.clone());
                let mut description = h
                    .description
                    .or_else(|| json_metadata.as_ref().and_then(|m| m.description.clone()))
                    .unwrap_or_else(|| "A Discord Theme.".to_string());
                let mut tags = Vec::new();
                if let Some(v) = validation {
                    if v.valid() {
                        description.push_str(&format!(" ({} colour tokens)", v.color_tokens));
                        if !v.palette.is_empty() {
                            let palette = v
                                .palette
                                .iter()
                                .take(3)
                                .map(|(name, value)| format!("{name}: {value}"))
                                .collect::<Vec<_>>()
                                .join(", ");
                            description.push_str(&format!(" Palette: {palette}"));
                        }
                    } else {
                        description.push_str(&format!(" — invalid: {}", v.issues.join("; ")));
                        tags.push("invalid");
                    }
                }
                Row {
                    id: intern(format!("phoenix-theme-{n}")),
                    label: intern(h.name.or_else(|| json_metadata.as_ref().and_then(|m| m.name.clone())).unwrap_or_else(|| {
                        n.trim_start_matches("online/")
                            .trim_end_matches(".css")
                            .trim_end_matches(".theme.json")
                            .trim_end_matches(".json")
                            .to_string()
                    })),
                    description: intern(escape_markdown(&description)),
                    checked: enabled.contains(&n),
                    target: target(ToggleKind::Theme, id),
                    tags,
                    has_settings: false,
                    author: Some(intern(
                        h.author
                            .or_else(|| json_metadata.as_ref().and_then(|m| m.author.clone()))
                            .unwrap_or_else(|| "Unknown Author".to_string()),
                    )),
                    links,
                }
            })
            .collect()
    }
}

static THEME_STATUS_GENERATION: AtomicUsize = AtomicUsize::new(0);

fn destructive_action(action: &str) -> bool {
    matches!(
        action,
        "disable-all" | "import-all" | "import-replace" | "restore" | "cloud-pull" | "update-run" | "update-rollback" | "notifications-clear" | "profile-default" | "catalog-update-all"
    ) || action.starts_with("clear-storage:")
        || action.starts_with("catalog-install:")
        || action.starts_with("catalog-rollback:")
        || action.starts_with("plugin-uninstall:")
        || action.starts_with("theme-delete:")
        || action.starts_with("profile-activate:")
        || action.starts_with("profile-delete:")
}

static PENDING_CONFIRMATION: OnceLock<Mutex<(String, Instant)>> = OnceLock::new();

fn pending_confirmation(action: &str) -> bool {
    PENDING_CONFIRMATION.get().is_some_and(|pending| {
        pending.lock().is_ok_and(|p| {
            p.0 == action && p.1.elapsed() <= Duration::from_secs(15)
        })
    })
}

fn arm_or_confirm_action(action: &str) -> bool {
    let pending = PENDING_CONFIRMATION.get_or_init(|| Mutex::new((String::new(), Instant::now())));
    let Ok(mut pending) = pending.lock() else {
        return false;
    };
    if pending.0 == action && pending.1.elapsed() <= Duration::from_secs(15) {
        pending.0.clear();
        return true;
    }
    *pending = (action.to_string(), Instant::now());
    false
}

fn mark_dirty() {
    THEME_STATUS_GENERATION.fetch_add(1, Ordering::AcqRel);
}

/// Renders run every frame; the plugin and theme folders are re-read at most once a second
/// or right after a toggle.
pub(crate) fn rows(page: u8) -> Vec<Row> {
    static CACHE: OnceLock<Mutex<HashMap<u8, (usize, Instant, Vec<Row>)>>> = OnceLock::new();
    let mut cache = CACHE.get_or_init(Default::default).lock().unwrap();
    let generation = THEME_STATUS_GENERATION.load(Ordering::Acquire);
    match cache.get(&page) {
        Some((cached_generation, at, rows))
            if *cached_generation == generation && at.elapsed() < Duration::from_secs(1) =>
        {
            rows.clone()
        }
        _ => {
            let fresh = load_rows(page);
            cache.insert(page, (generation, Instant::now(), fresh.clone()));
            fresh
        }
    }
}

fn escape_markdown(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(
            c,
            '\\' | '*'
                | '_'
                | '`'
                | '['
                | ']'
                | '('
                | ')'
                | '#'
                | '~'
                | '|'
                | '<'
                | '>'
                | '{'
                | '}'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn unescape_markdown(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut esc = false;
    for c in s.chars() {
        if c == '\\' && !esc {
            esc = true;
            continue;
        }
        esc = false;
        out.push(c);
    }
    out
}

const THEME_TAB_LOCAL: u8 = 0;
const THEME_TAB_ONLINE: u8 = 1;
const THEME_TAB_RULES: u8 = 2;
static THEME_TAB: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(THEME_TAB_LOCAL);

fn open_url(url: &str) {
    if !url.starts_with("https://") {
        return;
    }
    #[cfg(windows)]
    let mut cmd = {
        let mut c = std::process::Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler").arg(url);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    let _ = cmd
        .env_remove("LD_PRELOAD")
        .env_remove("DYLD_INSERT_LIBRARIES")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

fn restart_needed_plugins(root: &std::path::Path) -> Vec<String> {
    phoenix_plugin_runtime::restart::restart_needed_plugins(root)
}

fn mark_restart_needed(root: &std::path::Path, plugin: &str) {
    let _ = phoenix_plugin_runtime::restart::mark_restart_needed(root, plugin);
}

fn clear_restart_needed(root: &std::path::Path) {
    phoenix_plugin_runtime::restart::clear_restart_needed(root);
}

fn plugin_requires_restart(root: &std::path::Path, plugin: &str) -> bool {
    find_plugin(root, plugin).is_some_and(|plugin| plugin.manifest.restart)
}

fn finish_plugin_config_change(root: &std::path::Path, cfg: &phoenix_plugin_runtime::config::RuntimeConfig, plugin: &str) {
    if plugin_requires_restart(root, plugin) {
        mark_restart_needed(root, plugin);
    } else {
        send_reload(cfg.ipc_addr.clone());
    }
}

fn send_reload(addr: String) {
    let _ = std::thread::Builder::new()
        .name("phoenix-ui-reload".into())
        .spawn(move || {
            if let Ok(mut s) = std::net::TcpStream::connect(&addr) {
                let _ = s.write_all(b"{\"cmd\":\"reload\"}\n");
            }
        });
}

fn open_path(path: PathBuf) {
    if !path.is_file() {
        let _ = std::fs::create_dir_all(&path);
    }
    #[cfg(windows)]
    let mut cmd = {
        let mut c = std::process::Command::new("explorer");
        c.arg(path);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(path);
        c
    };
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(path);
        c
    };
    let _ = cmd
        .env_remove("LD_PRELOAD")
        .env_remove("DYLD_INSERT_LIBRARIES")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

const STARTER_THEME: &str =
    "/* Ashwing starter theme */\n:root {\n  --background-primary: #1e1f22;\n}\n";
const SOURCE_URL: &str = "https://github.com/cmdr-chara/ashwing";

/// Starts a fresh Phoenix with the same binary, arguments and environment (so the loader is
/// preloaded again), then exits this one once the child is spawned.
#[cfg(windows)]
fn relaunch_debug_log(message: &str) {
    let path = default_config_root().join("relaunch-debug.log");
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        use std::io::Write;
        let _ = writeln!(file, "{} {message}", std::process::id());
    }
}

fn relaunch() {
    #[cfg(windows)]
    let spawned = {
        // Injection is external on Windows (CreateRemoteThread + LoadLibraryW), so relaunch
        // must go back through the patcher CLI or the mod would be lost.
        // When the env var is missing (client started by hand rather than through
        // the CLI), fall back to the patcher installed next to the running exe —
        // the updater installs phoenix-patcher.exe there since 0.1.3.
        let patcher = std::env::var_os("PHOENIX_PATCHER_EXE")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|exe| exe.parent().map(|d| d.join("phoenix-patcher.exe")))
                    .filter(|p| p.is_file())
            });
        let mut cmd = if let Some(patcher) = patcher {
            let mut c = std::process::Command::new(patcher);
            c.arg("launch");
            // This process exits the moment the spawn returns; without a delay the
            // patcher would launch the new client while the old one is still alive,
            // and Discord's single-instance behaviour silently absorbs it.
            c.arg("--delay-ms").arg("3000");
            if std::env::var_os("PHOENIX_MOD_IPC").is_some() {
                c.arg("--ipc");
            }
            if std::env::var_os("PHOENIX_MOD_PROXY").is_some() {
                c.arg("--proxy");
            }
            c
        } else {
            let Ok(exe) = std::env::current_exe() else {
                return;
            };
            let mut c = std::process::Command::new(exe);
            c.args(std::env::args_os().skip(1));
            c
        };
        use std::os::windows::process::CommandExt;
        let patcher_exe = cmd.get_program().to_os_string();
        let patcher_args: Vec<_> = cmd.get_args().map(|a| a.to_os_string()).collect();
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        // The client runs inside a Windows job object whose close cascades to
        // every process in it: a plainly-spawned child dies with this process
        // before it can ever launch the replacement. CREATE_BREAKAWAY_FROM_JOB
        // (0x01000000) escapes the job; CREATE_NO_WINDOW (0x08000000) avoids a
        // console flash. When the job forbids breakaway, fall back to spawning
        // the patcher through WMI (Win32_Process.Create), whose service lives
        // outside the job — the in-job powershell only has to survive a few
        // hundred milliseconds, which the post-exit delay below guarantees.
        const BREAKAWAY_FLAGS: u32 = 0x01000000 | 0x08000000;
        let spawned = match cmd.creation_flags(BREAKAWAY_FLAGS).spawn() {
            Ok(_) => {
                relaunch_debug_log("spawn: breakaway ok");
                true
            }
            Err(err) => {
                relaunch_debug_log(&format!("spawn: breakaway failed: {err}; trying wmi"));
                let mut cmdline = format!("\"{}\"", patcher_exe.to_string_lossy());
                for arg in &patcher_args {
                    cmdline.push(' ');
                    cmdline.push_str(&arg.to_string_lossy());
                }
                let ps = format!(
                    "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{{ CommandLine = '{cmdline}' }} | Out-Null"
                );
                let wmi = std::process::Command::new("powershell.exe")
                    .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .creation_flags(0x08000000)
                    .spawn();
                match wmi {
                    Ok(_) => {
                        relaunch_debug_log("spawn: wmi surrogate ok");
                        // Give powershell time to finish the WMI call before
                        // this process exits and the job cascade kills it.
                        std::thread::sleep(std::time::Duration::from_millis(1500));
                        true
                    }
                    Err(werr) => {
                        relaunch_debug_log(&format!("spawn: wmi failed: {werr}"));
                        false
                    }
                }
            }
        };
        spawned
    };
    #[cfg(target_os = "macos")]
    let spawned = {
        use std::os::unix::process::CommandExt;
        let patcher = std::env::var_os("PHOENIX_PATCHER_EXE").map(PathBuf::from);
        let Some(patcher) = patcher.filter(|p| p.is_file()) else {
            return;
        };
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("sleep 2; exec \"$0\" \"$@\"")
            .arg(patcher)
            .arg("launch");
        if std::env::var_os("PHOENIX_MOD_SAFE_MODE").is_some() {
            cmd.arg("--safe-mode");
        }
        if std::env::var_os("PHOENIX_MOD_IPC").is_some() {
            cmd.arg("--ipc");
        }
        if std::env::var_os("PHOENIX_MOD_PROXY").is_some() {
            cmd.arg("--proxy");
        }
        cmd.stdin(std::process::Stdio::null())
            .process_group(0)
            .spawn()
            .is_ok()
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let spawned = {
        use std::os::unix::process::CommandExt;
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("sleep 2; exec \"$0\" \"$@\"")
            .arg(&exe)
            .args(std::env::args_os().skip(1))
            .stdin(std::process::Stdio::null())
            .process_group(0)
            .spawn()
            .is_ok()

    };
    if spawned {
        std::process::exit(0);
    }
}

fn notify(
    severity: phoenix_plugin_runtime::notifications::NotificationSeverity,
    category: &str,
    title: &str,
    body: &str,
) {
    let _ = phoenix_plugin_runtime::notifications::add_notification(
        &default_config_root(),
        severity,
        category,
        "phoenix-patcher",
        title,
        body,
    );
}

fn notify_with_actions(
    severity: phoenix_plugin_runtime::notifications::NotificationSeverity,
    category: &str,
    title: &str,
    body: &str,
    actions: Vec<phoenix_plugin_runtime::notifications::NotificationAction>,
) {
    let root = default_config_root();
    let _ = phoenix_plugin_runtime::notifications::add_notification_details(
        &root, severity, category, "", title, body, None, actions,
    );
    mark_dirty();
}

fn export_backup_with_options(
    root: &std::path::Path,
    options: phoenix_plugin_runtime::backup::BackupOptions,
    label: &str,
) {
    match phoenix_plugin_runtime::backup::export_backup(root, options) {
        Ok(path) => notify(
            phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
            "backup",
            label,
            &format!("Backup written to {}", path.display()),
        ),
        Err(err) => notify(
            phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
            "backup",
            "Backup export failed",
            &err.to_string(),
        ),
    }
}

fn restore_latest_backup(root: &std::path::Path, replace: bool) {
    let Some(latest) = phoenix_plugin_runtime::backup::latest_backup(root) else {
        notify(
            phoenix_plugin_runtime::notifications::NotificationSeverity::Warning,
            "backup",
            "No backup available",
            "Export a backup before importing settings.",
        );
        mark_dirty();
        return;
    };
    match phoenix_plugin_runtime::backup::restore_backup(root, &latest, replace) {
        Ok(preview) => {
            notify(
                phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                "backup",
                if replace { "Backup replaced settings" } else { "Backup restored" },
                &format!("Restored {} files from the latest backup; a pre-restore backup was written first.", preview.files),
            );
            send_reload(load_config(root).unwrap_or_default().ipc_addr);
        }
        Err(err) => notify(
            phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
            "backup",
            "Backup restore failed",
            &err.to_string(),
        ),
    }
}

fn run_action(action: &str) {
    if action.starts_with("view:") && preferences::toggle(action) {
        return;
    }
    if destructive_action(action) && !arm_or_confirm_action(action) {
        notify(
            phoenix_plugin_runtime::notifications::NotificationSeverity::Warning,
            "ui",
            localized_current("notice.confirmation_required"),
            localized_current("notice.confirmation_required_body"),
        );
        mark_dirty();
        return;
    }
    if !action_supported(action) {
        notify(
            phoenix_plugin_runtime::notifications::NotificationSeverity::Warning,
            "ui",
            localized_current("notice.text_input_unavailable"),
            localized_current("notice.text_input_unavailable_body"),
        );
        return;
    }
    #[cfg(target_os = "macos")]
    if crate::macos_ui::handle_action(action) {
        mark_dirty();
        return;
    }
    match action {
        "search-focus" => return begin_edit(Field::Search),
        "search-done" | "edit-cancel" => return set_focus(None),
        "token-edit" => return start_token_edit(),
        "search-clear" => {
            if let Ok(mut q) = SEARCH.lock() {
                q.clear();
            }
            return set_focus(None);
        }
        "edit-save" => {
            if let Some(field) = focused() {
                save_field(field);
            }
            return set_focus(None);
        }
        "edit-paste" => {
            #[cfg(target_os = "macos")]
            if let Ok(output) = std::process::Command::new("pbpaste").output()
                && output.status.success()
            {
                let text = String::from_utf8_lossy(&output.stdout).to_string();
                if !text.is_empty() {
                    key_input(Key::Paste(text));
                }
            }
            return;
        }
        a if a.starts_with("puisel:") => {
            if let Some((plugin, key)) = a["puisel:".len()..].split_once('/') {
                let dir = default_config_root().join("plugins").join(plugin);
                if let Some(selected) = cycle_plugin_ui_select(&dir, key) {
                    dispatch_plugin_ui(
                        plugin,
                        key,
                        serde_json::json!({ "type": "select", "value": selected }),
                    );
                }
            }
            mark_dirty();
            return;
        }
        a if a.starts_with("pui:") => {
            if let Some((plugin, key)) = a["pui:".len()..].split_once('/') {
                dispatch_plugin_ui(plugin, key, serde_json::json!({ "type": "button" }));
            }
            mark_dirty();
            return;
        }
        a if a.starts_with("puitext:") => {
            return start_plugin_input_edit(intern(a["puitext:".len()..].to_string()));
        }
        a if a.starts_with("edit:") => return start_edit(intern(a["edit:".len()..].to_string())),
        a if a.starts_with("choice:") => {
            let Ok([plugin, key, value]) = serde_json::from_str::<[String; 3]>(&a["choice:".len()..]) else {
                return;
            };
            let root = default_config_root();
            let Some(discovered) = find_plugin(&root, &plugin) else { return };
            let Ok(mut cfg) = load_config(&root) else { return };
            let Some(restart) = preferences::change_choice(&mut cfg, &discovered.manifest, &key, &value) else {
                return;
            };
            if save_config(&root, &cfg).is_ok() {
                if restart {
                    mark_restart_needed(&root, &plugin);
                } else {
                    send_reload(cfg.ipc_addr.clone());
                }
                mark_dirty();
            }
            return;
        }
        a if a.starts_with("sel-set:") => {
            let rest = &a["sel-set:".len()..];
            if let Some((path, index)) = rest.rsplit_once(':')
                && let Ok(index) = index.parse::<usize>()
            {
                select_option(path, index);
            }
            return;
        }
        a if a.starts_with("sel:") => return cycle_select(&a["sel:".len()..]),
        "theme-url-focus" => {
            let links = online_themes(&load_config(&default_config_root()).unwrap_or_default());
            if let Ok(mut d) = DRAFT.lock() {
                *d = links.iter().map(|l| format!("{l}\n")).collect();
            }
            return begin_edit(Field::ThemeUrl);
        }
        "theme-url-add" => {
            if focused() == Some(Field::ThemeUrl) {
                save_theme_links(&draft());
            }
            set_focus(None);
            mark_dirty();
            return;
        }
        _ => set_focus(None),
    }
    let root = default_config_root();
    let mut cfg = match load_config(&root) {
        Ok(cfg) => cfg,
        Err(_) if action == "language-cycle" => return,
        Err(_) => Default::default(),
    };
    match action {
        "reload" => send_reload(cfg.ipc_addr.clone()),
        "theme-tab-local" => THEME_TAB.store(THEME_TAB_LOCAL, Ordering::Release),
        "theme-tab-online" => THEME_TAB.store(THEME_TAB_ONLINE, Ordering::Release),
        "theme-tab-rules" => THEME_TAB.store(THEME_TAB_RULES, Ordering::Release),
        "language-cycle" => {
            cfg.language = if phoenix_plugin_runtime::localization::Language::parse(&cfg.language).code() == "it" {
                "en".into()
            } else {
                "it".into()
            };
            if save_config(&root, &cfg).is_err() {
                return;
            }
            set_ui_language(&cfg.language);
            notify(
                phoenix_plugin_runtime::notifications::NotificationSeverity::Info,
                "settings",
                "Language changed",
                if cfg.language == "it" {
                    "Lingua impostata su italiano."
                } else {
                    "Language set to English."
                },
            );
            mark_dirty();
        }
        "load-themes" => {
            for url in missing_online_theme_urls(&cfg) {
                fetch_theme(url);
            }
        }
        "view-source" => open_url(SOURCE_URL),
        "relaunch" => relaunch(),
        a if a.starts_with("open-url:") => open_url(&a["open-url:".len()..]),
        "backup-auto-toggle" => {
            let enabled = !backup_auto_export_enabled(&cfg);
            cfg.set_patcher_value("backup.auto_export", serde_json::Value::Bool(enabled));
            notify(
                phoenix_plugin_runtime::notifications::NotificationSeverity::Info,
                "backup",
                "Automatic backups updated",
                if enabled {
                    "A full backup will be written at startup when the newest backup is over 24 hours old; the newest 10 are kept."
                } else {
                    "Automatic backups are disabled."
                },
            );
        }
        "theme-import-open" => {
            let dir = root.join("theme-imports");
            let _ = std::fs::create_dir_all(&dir);
            open_path(dir);
        }
        "theme-import-scan" => {
            let dir = root.join("theme-imports");
            let _ = std::fs::create_dir_all(&dir);
            match phoenix_plugin_runtime::themes::import_theme_directory(&themes_dir(), &dir) {
                Ok(summary) if summary.imported == 0 && summary.errors.is_empty() => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Warning,
                    "themes",
                    "No themes to import",
                    "Place .css or .theme.json files in the theme import folder first.",
                ),
                Ok(summary) => {
                    let mut body = format!("{} themes imported from {}.", summary.imported, dir.display());
                    if !summary.errors.is_empty() {
                        body.push_str(&format!(" {} failed: {}", summary.errors.len(), summary.errors.iter().take(2).cloned().collect::<Vec<_>>().join("; ")));
                    }
                    notify(
                        if summary.errors.is_empty() {
                            phoenix_plugin_runtime::notifications::NotificationSeverity::Success
                        } else {
                            phoenix_plugin_runtime::notifications::NotificationSeverity::Warning
                        },
                        "themes",
                        "Theme import finished",
                        &body,
                    );
                    if summary.imported > 0 {
                        send_reload(load_config(&root).unwrap_or_default().ipc_addr);
                    }
                }
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "themes",
                    "Theme import failed",
                    &err,
                ),
            }
        }
        "profile-import-open" => {
            let dir = root.join("profile-imports");
            let _ = std::fs::create_dir_all(&dir);
            open_path(dir);
        }
        "profile-import-scan" => {
            let dir = root.join("profile-imports");
            let _ = std::fs::create_dir_all(&dir);
            match phoenix_plugin_runtime::profiles::import_profile_directory(&root, &dir) {
                Ok(summary) if summary.imported == 0 && summary.skipped == 0 && summary.errors.is_empty() => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Warning,
                    "profiles",
                    "No profiles to import",
                    "Place exported profile .json files in the profile import folder first.",
                ),
                Ok(summary) => {
                    let mut body = format!("{} profiles imported, {} existing/default skipped.", summary.imported, summary.skipped);
                    if !summary.errors.is_empty() {
                        body.push_str(&format!(" {} failed: {}", summary.errors.len(), summary.errors.iter().take(2).cloned().collect::<Vec<_>>().join("; ")));
                    }
                    notify(
                        if summary.errors.is_empty() {
                            phoenix_plugin_runtime::notifications::NotificationSeverity::Success
                        } else {
                            phoenix_plugin_runtime::notifications::NotificationSeverity::Warning
                        },
                        "profiles",
                        "Profile import finished",
                        &body,
                    );
                }
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "profiles",
                    "Profile import failed",
                    &err.to_string(),
                ),
            }
        }
        "open-plugins" => open_path(root.join("plugins")),
        "open-themes" => open_path(themes_dir()),
        "open-config" => open_path(root.clone()),
        "open-backups" => {
            let dir = root.join(phoenix_plugin_runtime::backup::BACKUP_DIR);
            let _ = std::fs::create_dir_all(&dir);
            open_path(dir);
        }
        "back" => {
            if let Ok(mut s) = SELECTED.lock() {
                *s = None;
            }
        }
        a if a.starts_with("details:") => {
            let id = &a["details:".len()..];
            if let Ok(mut s) = SELECTED.lock() {
                *s = if find_plugin(&root, id).is_some() {
                    Some(intern(id.to_string()))
                } else {
                    None
                };
            }
        }
        "plugin-install-url" => return begin_edit(Field::PluginInstallUrl),
        "console-eval" => return begin_edit(Field::ConsoleEval),
        "console-clear" => {
            if let Ok(mut lines) = CONSOLE_LINES.lock() {
                lines.clear();
            }
        }
        "plugin-install-file" => pick_and_install_plugin_file(),
        a if a.starts_with("edit-plugin-code:") => {
            return begin_edit_plugin_code(&a["edit-plugin-code:".len()..]);
        }
        a if a.starts_with("open-plugin:") => {
            if let Some(p) = find_plugin(&root, &a["open-plugin:".len()..]) {
                open_path(p.root_dir);
            }
        }
        a if a.starts_with("plugin-uninstall:") => {
            let id = &a["plugin-uninstall:".len()..];
            let mut next_cfg = cfg.clone();
            match phoenix_plugin_runtime::plugin_manager::uninstall_plugin(&root.join("plugins"), &mut next_cfg, id) {
                Ok(path) => {
                    if let Err(err) = save_config(&root, &next_cfg) {
                        notify(
                            phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                            "plugins",
                            "Plugin uninstall failed",
                            &format!("{id} was moved, but config could not be saved: {err}"),
                        );
                    } else {
                        cfg = next_cfg;
                        notify(
                            phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                            "plugins",
                            "Plugin uninstalled",
                            &format!("{id} moved to {}", path.display()),
                        );
                        send_reload(cfg.ipc_addr.clone());
                    }
                }
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "plugins",
                    "Plugin uninstall failed",
                    &err,
                ),
            }
        }
        a if a.starts_with("clear-storage:") => {
            let id = &a["clear-storage:".len()..];
            if phoenix_plugin_runtime::manifest::validate_plugin_id(id).is_ok() {
                let _ = std::fs::remove_file(root.join("storage").join(format!("{id}.json")));
                send_reload(cfg.ipc_addr.clone());
            }
        }
        "catalog-refresh" => {
            std::thread::spawn(|| {
                let root = default_config_root();
                let token = phoenix_updater::resolve_token(&root);
                if let Err(err) = phoenix_catalog::refresh(
                    &root,
                    phoenix_catalog::DEFAULT_REPO,
                    phoenix_catalog::DEFAULT_BRANCH,
                    token.as_deref(),
                ) {
                    push_runtime_log(format!("[catalog] refresh failed: {err}"));
                }
                mark_dirty();
            });
        }
        a if a.starts_with("catalog-rollback:") => {
            let id = &a["catalog-rollback:".len()..];
            match phoenix_catalog::rollback(&root.join("plugins"), id) {
                Ok(true) => {
                    notify(
                        phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                        "catalog",
                        "Plugin rolled back",
                        &format!("{id} restored from its pre-update backup."),
                    );
                    send_reload(load_config(&root).unwrap_or_default().ipc_addr);
                }
                Ok(false) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Warning,
                    "catalog",
                    "No plugin rollback backup",
                    &format!("No pre-update backup exists for {id}."),
                ),
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "catalog",
                    "Plugin rollback failed",
                    &err,
                ),
            }
        }
        "catalog-update-all" => {
            std::thread::spawn(|| {
                let root = default_config_root();
                let token = phoenix_updater::resolve_token(&root);
                let Some(catalog) = phoenix_catalog::load_cache(&root) else {
                    return;
                };
                let installed: std::collections::HashMap<String, String> = discover_plugins(&root.join("plugins"))
                    .into_iter()
                    .flatten()
                    .map(|p| (p.manifest.id, p.manifest.version))
                    .collect();
                let updates: Vec<_> = catalog
                    .plugins
                    .iter()
                    .filter(|plugin| {
                        installed
                            .get(&plugin.id)
                            .is_some_and(|version| phoenix_catalog::is_newer(&plugin.version, version))
                    })
                    .collect();
                let mut ok = 0usize;
                let mut failed = 0usize;
                for plugin in updates {
                    match phoenix_catalog::install(
                        &root.join("plugins"),
                        phoenix_catalog::DEFAULT_REPO,
                        phoenix_catalog::DEFAULT_BRANCH,
                        plugin,
                        token.as_deref(),
                    ) {
                        Ok(_) => ok += 1,
                        Err(err) => {
                            failed += 1;
                            push_runtime_log(format!("[catalog] update of {} failed: {err}", plugin.id));
                        }
                    }
                }
                push_runtime_log(format!("[catalog] update all finished: {ok} updated, {failed} failed"));
                if ok > 0 {
                    send_reload(load_config(&root).unwrap_or_default().ipc_addr);
                }
                mark_dirty();
            });
        }
        a if a.starts_with("catalog-install:") => {
            let id = a["catalog-install:".len()..].to_string();
            std::thread::spawn(move || {
                let root = default_config_root();
                let token = phoenix_updater::resolve_token(&root);
                let Some(catalog) = phoenix_catalog::load_cache(&root) else {
                    return;
                };
                let Some(plugin) = catalog.plugins.iter().find(|p| p.id == id) else {
                    return;
                };
                match phoenix_catalog::install(
                    &root.join("plugins"),
                    phoenix_catalog::DEFAULT_REPO,
                    phoenix_catalog::DEFAULT_BRANCH,
                    plugin,
                    token.as_deref(),
                ) {
                    Ok(_) => {
                        push_runtime_log(format!("[catalog] installed {}", plugin.id));
                        send_reload(load_config(&root).unwrap_or_default().ipc_addr);
                    }
                    Err(err) => push_runtime_log(format!(
                        "[catalog] install of {} failed: {err}",
                        plugin.id
                    )),
                }
                mark_dirty();
            });
        }
        "enable-all" | "disable-all" => {
            let on = action == "enable-all";
            let discovered = discover_plugins(&root.join("plugins"));
            let health = phoenix_plugin_runtime::plugin_manager::analyze_plugins(
                &discovered,
                &cfg,
                env!("CARGO_PKG_VERSION"),
            );
            let skipped =
                phoenix_plugin_runtime::plugin_manager::bulk_set_enabled(&mut cfg, &health, on);
            let _ = save_config(&root, &cfg);
            if !skipped.is_empty() {
                notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Warning,
                    "plugins",
                    "Some plugins were skipped",
                    &format!("Bulk action skipped: {}", skipped.join(", ")),
                );
            }
            send_reload(cfg.ipc_addr.clone());
        }
        a if a.starts_with("theme-export:") => {
            let id = &a["theme-export:".len()..];
            let destination = root.join("theme-exports");
            match phoenix_plugin_runtime::themes::export_theme(&themes_dir(), id, &destination) {
                Ok(path) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                    "themes",
                    "Theme exported",
                    &format!("{id} written to {}", path.display()),
                ),
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "themes",
                    "Theme export failed",
                    &err,
                ),
            }
        }
        a if a.starts_with("plugin-restore:") => {
            let id = &a["plugin-restore:".len()..];
            match phoenix_plugin_runtime::plugin_manager::restore_uninstalled_plugin(&root.join("plugins"), id) {
                Ok(path) => {
                    notify(
                        phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                        "plugins",
                        "Plugin restored",
                        &format!("{id} restored to {}", path.display()),
                    );
                    send_reload(load_config(&root).unwrap_or_default().ipc_addr);
                }
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "plugins",
                    "Plugin restore failed",
                    &err,
                ),
            }
        }
        a if a.starts_with("theme-delete:") => {
            let id = &a["theme-delete:".len()..];
            match phoenix_plugin_runtime::themes::uninstall_theme(&root, id) {
                Ok(path) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                    "themes",
                    "Theme deleted",
                    &format!("{id} moved to {}", path.display()),
                ),
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "themes",
                    "Theme delete failed",
                    &err,
                ),
            }
        }
        a if a.starts_with("theme-url-remove:") => {
            remove_theme_url(&a["theme-url-remove:".len()..])
        }
        a if a.starts_with("theme-url-retry:") => {
            download_theme(&a["theme-url-retry:".len()..], ADD_FETCH_SECS);
        }
        "quickcss" => {
            let path = root.join(QUICKCSS);
            if !path.exists() {
                let _ = std::fs::write(&path, QUICKCSS_STARTER);
            }
            open_path(path);
        }
        "element-rules-file" => {
            let path = root.join(ELEMENT_RULES_FILE);
            if !path.exists() {
                let _ = std::fs::write(&path, ELEMENT_RULES_STARTER);
            }
            open_path(path);
        }
        "element-rules-starter" => {
            let path = root.join(ELEMENT_RULES_FILE);
            let _ = std::fs::write(&path, ELEMENT_RULES_STARTER);
            let css = enabled_css();
            let _ = crate::element_rules::reload(&css);
            THEME_STATUS_GENERATION.fetch_add(1, Ordering::AcqRel);
            mark_dirty();
        }
        "element-rules-reload" => {
            let css = enabled_css();
            let rules_n = crate::element_rules::reload(&css);
            let _ = crate::css_theme::reapply_live(&css);
            THEME_STATUS_GENERATION.fetch_add(1, Ordering::AcqRel);
            notify(
                phoenix_plugin_runtime::notifications::NotificationSeverity::Info,
                "themes",
                "Element rules reloaded",
                &format!("{rules_n} active element rule(s) loaded."),
            );
            mark_dirty();
        }
        "starter-theme" => {
            let dir = themes_dir();
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join("starter.css");
            if !path.exists() {
                let _ = std::fs::write(path, STARTER_THEME);
            }
        }
        "filter-all" | "filter-on" | "filter-off" => {
            let f = match action {
                "filter-on" => FILTER_ON,
                "filter-off" => FILTER_OFF,
                _ => FILTER_ALL,
            };
            FILTER.store(f, Ordering::Release);
            OPEN_SELECT.store(SELECT_NONE, Ordering::Release);
        }
        "select-status" | "select-tags" => {
            let want = if action == "select-status" {
                SELECT_STATUS
            } else {
                SELECT_TAGS
            };
            let open = OPEN_SELECT.load(Ordering::Acquire);
            OPEN_SELECT.store(
                if open == want { SELECT_NONE } else { want },
                Ordering::Release,
            );
        }
        a if a == "tag-any" || a.starts_with("tag:") => {
            if let Ok(mut t) = TAG.lock() {
                *t = a.strip_prefix("tag:").map(|t| intern(t.to_string()));
            }
            OPEN_SELECT.store(SELECT_NONE, Ordering::Release);
        }
        "export-all" | "backup" => {
            export_backup_with_options(&root, phoenix_plugin_runtime::backup::BackupOptions::default(), "Backup exported");
        }
        "backup-export-settings" => {
            export_backup_with_options(
                &root,
                phoenix_plugin_runtime::backup::BackupOptions {
                    config: true,
                    plugin_settings: true,
                    themes: false,
                    quickcss: false,
                    storage: false,
                    profiles: false,
                },
                "Settings backup exported",
            );
        }
        "backup-export-themes" => {
            export_backup_with_options(
                &root,
                phoenix_plugin_runtime::backup::BackupOptions {
                    config: false,
                    plugin_settings: false,
                    themes: true,
                    quickcss: true,
                    storage: false,
                    profiles: false,
                },
                "Theme backup exported",
            );
        }
        "backup-export-data" => {
            export_backup_with_options(
                &root,
                phoenix_plugin_runtime::backup::BackupOptions {
                    config: false,
                    plugin_settings: true,
                    themes: false,
                    quickcss: false,
                    storage: true,
                    profiles: false,
                },
                "Plugin data backup exported",
            );
        }
        "backup-validate" => {
            let Some(latest) = phoenix_plugin_runtime::backup::latest_backup(&root) else {
                notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Warning,
                    "backup",
                    "No backup available",
                    "Export a backup before validating one.",
                );
                mark_dirty();
                return;
            };
            match phoenix_plugin_runtime::backup::preview_archive(&latest) {
                Ok(preview) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                    "backup",
                    "Backup valid",
                    &format!(
                        "{} files, {} bytes, format v{}.",
                        preview.files, preview.bytes, preview.format_version
                    ),
                ),
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "backup",
                    "Backup validation failed",
                    &err.to_string(),
                ),
            }
        }
        "import-all" | "restore" => restore_latest_backup(&root, false),
        "import-replace" => restore_latest_backup(&root, true),
        a if a.starts_with("notification-action:") => {
            let rest = &a["notification-action:".len()..];
            if let Some((id, action_id)) = rest.split_once(':') {
                let center = phoenix_plugin_runtime::notifications::load_center(&root);
                if let Some(notification) = center.notifications.iter().find(|n| n.id == id) {
                    if notification.actions.iter().any(|action| action.id == action_id) {
                        if let Some(native_action) = action_id.strip_prefix("native:") {
                            let _ = phoenix_plugin_runtime::notifications::mark_read(&root, id);
                            run_action(native_action);
                            mark_dirty();
                            return;
                        }
                        dispatch_plugin_topic(
                            format!("notification-action:{}:{}", notification.plugin_id, action_id),
                            serde_json::json!({
                                "notificationId": notification.id,
                                "actionId": action_id,
                                "title": notification.title,
                                "category": notification.category,
                            }),
                        );
                    }
                }
            }
        }
        a if a.starts_with("notification-read:") => {
            let id = &a["notification-read:".len()..];
            match phoenix_plugin_runtime::notifications::mark_read(&root, id) {
                Ok(_) => push_runtime_log(format!("[notifications] marked {id} read")),
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "notifications",
                    "Notification update failed",
                    &err.to_string(),
                ),
            }
        }
        "notifications-mark-read" => {
            match phoenix_plugin_runtime::notifications::mark_all_read(&root) {
                Ok(count) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Info,
                    "notifications",
                    "Notifications marked read",
                    &format!("{count} notifications marked as read."),
                ),
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "notifications",
                    "Notification update failed",
                    &err.to_string(),
                ),
            }
        }
        "notifications-dnd" => {
            let enabled = !phoenix_plugin_runtime::notifications::load_center(&root).do_not_disturb;
            match phoenix_plugin_runtime::notifications::set_do_not_disturb(&root, enabled) {
                Ok(()) => push_runtime_log(format!(
                    "[notifications] do-not-disturb {}",
                    if enabled { "enabled" } else { "disabled" }
                )),
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "notifications",
                    "Notification preferences failed",
                    &err.to_string(),
                ),
            }
        }
        "notifications-clear" => match phoenix_plugin_runtime::notifications::clear(&root) {
            Ok(()) => push_runtime_log("[notifications] cleared".into()),
            Err(err) => notify(
                phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                "notifications",
                "Notification clear failed",
                &err.to_string(),
            ),
        },
        "profile-capture" => {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let name = format!("ui-{stamp}");
            match phoenix_plugin_runtime::profiles::capture_profile(&root, &name) {
                Ok(_) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                    "profiles",
                    "Profile captured",
                    &format!("Current configuration captured as {name}."),
                ),
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "profiles",
                    "Profile capture failed",
                    &err.to_string(),
                ),
            }
        }
        "profile-default" => {
            match phoenix_plugin_runtime::profiles::activate_profile(
                &root,
                phoenix_plugin_runtime::profiles::DEFAULT_PROFILE,
            ) {
                Ok(()) => {
                    notify(
                        phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                        "profiles",
                        "Default profile activated",
                        "The default configuration is active again.",
                    );
                    send_reload(load_config(&root).unwrap_or_default().ipc_addr);
                }
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "profiles",
                    "Profile activation failed",
                    &err.to_string(),
                ),
            }
        }
        a if a.starts_with("profile-rename:") => {
            return start_profile_rename(intern(a["profile-rename:".len()..].to_string()));
        }
        a if a.starts_with("profile-activate:") => {
            let name = &a["profile-activate:".len()..];
            match phoenix_plugin_runtime::profiles::activate_profile(&root, name) {
                Ok(()) => {
                    notify(
                        phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                        "profiles",
                        "Profile activated",
                        &format!("Profile {name} is active."),
                    );
                    send_reload(load_config(&root).unwrap_or_default().ipc_addr);
                }
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "profiles",
                    "Profile activation failed",
                    &err.to_string(),
                ),
            }
        }
        a if a.starts_with("profile-duplicate:") => {
            let name = &a["profile-duplicate:".len()..];
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let base = format!("{name}-copy");
            let target = if phoenix_plugin_runtime::profiles::profile_path(&root, &base)
                .is_ok_and(|p| !p.exists())
            {
                base
            } else {
                format!("{name}-copy-{stamp}")
            };
            match phoenix_plugin_runtime::profiles::duplicate_profile(&root, name, &target) {
                Ok(_) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                    "profiles",
                    "Profile duplicated",
                    &format!("Profile {name} duplicated as {target}."),
                ),
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "profiles",
                    "Profile duplication failed",
                    &err.to_string(),
                ),
            }
        }
        "recovery-clear" => {
            phoenix_plugin_runtime::recovery::clear(&root);
            notify(
                phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                "recovery",
                "Recovery latch cleared",
                "The next Phoenix launch uses normal mode.",
            );
        }
        a if a.starts_with("profile-delete:") => {
            let name = &a["profile-delete:".len()..];
            match phoenix_plugin_runtime::profiles::delete_profile(&root, name) {
                Ok(()) => {
                    notify(
                        phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                        "profiles",
                        "Profile deleted",
                        &format!("Profile {name} was deleted."),
                    );
                    send_reload(load_config(&root).unwrap_or_default().ipc_addr);
                }
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "profiles",
                    "Profile deletion failed",
                    &err.to_string(),
                ),
            }
        }
        a if a.starts_with("profile-export:") => {
            let name = &a["profile-export:".len()..];
            let destination = root.join("profile-exports").join(format!("{name}.json"));
            match phoenix_plugin_runtime::profiles::export_profile(&root, name, &destination) {
                Ok(()) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                    "profiles",
                    "Profile exported",
                    &format!("Profile {name} written to {}", destination.display()),
                ),
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "profiles",
                    "Profile export failed",
                    &err.to_string(),
                ),
            }
        }
        "diagnostics-export" => {
            let snap = snapshot().lock().ok();
            let runtime = snap.as_ref().and_then(|s| s.status.clone());
            let plugins = snap.as_ref().map(|s| s.plugins.clone()).unwrap_or_default();
            let logs = snap.as_ref().map(|s| s.logs.clone()).unwrap_or_default();
            drop(snap);
            let report = phoenix_plugin_runtime::diagnostics::collect_diagnostics(
                &root,
                runtime.as_ref(),
                &plugins,
                &logs,
            );
            match phoenix_plugin_runtime::diagnostics::export_diagnostics(&root, &report) {
                Ok(path) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                    "diagnostics",
                    "Diagnostics exported",
                    &format!("Sanitized diagnostics written to {}", path.display()),
                ),
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "diagnostics",
                    "Diagnostics export failed",
                    &err.to_string(),
                ),
            }
        }
        "update-check" | "update-run" => {
            let run = action == "update-run";
            std::thread::spawn(move || {
                use phoenix_updater as upd;
                upd::store_state(
                    &root,
                    &upd::UpdateState {
                        phase: "working".into(),
                        detail: if run {
                            "downloading".into()
                        } else {
                            "checking".into()
                        },
                        status: upd::load_state(&root).status,
                    },
                );
                let token = upd::resolve_token(&root);
                let token = token.as_deref();
                let outcome = upd::check(upd::current_version(), upd::RELEASE_REPO, token)
                    .and_then(|status| {
                        if !run {
                            return Ok((status, "checked".to_string(), String::new()));
                        }
                        if !status.update_available {
                            return Ok((status, "checked".to_string(), "up to date".to_string()));
                        }
                        let release = upd::fetch_latest_release(upd::RELEASE_REPO, token)?;
                        upd::download_release(&release, &root, token)?;
                        let applied = upd::apply_staged(&root)?;
                        Ok((
                            status,
                            "applied".to_string(),
                            format!("{} files updated; relaunching Phoenix", applied.len()),
                        ))
                    });
                let applied = outcome
                    .as_ref()
                    .is_ok_and(|(_, phase, _)| phase == "applied");
                let state = match outcome {
                    Ok((mut status, phase, detail)) => {
                        // The stored status was computed BEFORE the update: after a
                        // successful apply the running build is about to become `latest`,
                        // so the page must not keep showing "update available" until the
                        // next network check (which a rate limit can delay indefinitely).
                        if phase == "applied" {
                            status.current = status.latest.clone();
                            status.update_available = false;
                        }
                        upd::UpdateState {
                            phase,
                            detail,
                            status: Some(status),
                        }
                    },
                    Err(err) => upd::UpdateState {
                        phase: "error".into(),
                        detail: err.to_string(),
                        status: upd::load_state(&root).status,
                    },
                };
                upd::store_state(&root, &state);
                mark_dirty();
                if applied {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    relaunch();
                }
            });
        }
        "update-rollback" => {
            std::thread::spawn(move || {
                use phoenix_updater as upd;
                upd::store_state(
                    &root,
                    &upd::UpdateState {
                        phase: "working".into(),
                        detail: "rolling back".into(),
                        status: upd::load_state(&root).status,
                    },
                );
                let state = match upd::rollback_install() {
                    Ok(restored) => upd::UpdateState {
                        phase: "rolled back".into(),
                        detail: format!("{} files restored; relaunching Phoenix", restored.len()),
                        status: upd::load_state(&root).status,
                    },
                    Err(err) => upd::UpdateState {
                        phase: "error".into(),
                        detail: err.to_string(),
                        status: upd::load_state(&root).status,
                    },
                };
                let rollback_ok = state.phase == "rolled back";
                upd::store_state(&root, &state);
                mark_dirty();
                if rollback_ok {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    relaunch();
                }
            });
        }
        "changelog-refresh" => {
            std::thread::spawn(move || {
                let token = phoenix_updater::resolve_token(&root);
                if let Ok(releases) = phoenix_updater::fetch_releases(
                    phoenix_updater::RELEASE_REPO,
                    token.as_deref(),
                    8,
                ) {
                    phoenix_updater::store_changelog_cache(&root, &releases);
                }
                mark_dirty();
            });
        }
        "cloud-push" | "cloud-pull" | "cloud-merge" => {
            let push = action == "cloud-push";
            let merge = action == "cloud-merge";
            std::thread::spawn(move || {
                let token = phoenix_updater::resolve_token(&root);
                let outcome = if push {
                    phoenix_cloud::push(&root, token.as_deref())
                } else if merge {
                    phoenix_cloud::merge(&root, token.as_deref())
                } else {
                    phoenix_cloud::pull(&root, token.as_deref())
                };
                let state = match outcome {
                    Ok(state) => state,
                    Err(err) => phoenix_cloud::CloudState {
                        phase: "error".into(),
                        detail: err.to_string(),
                        ..phoenix_cloud::load_state(&root)
                    },
                };
                phoenix_cloud::store_state(&root, &state);
                if state.phase == "error" {
                    notify(
                        phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                        "cloud",
                        "Cloud sync failed",
                        &state.detail,
                    );
                } else {
                    notify(
                        phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                        "cloud",
                        if push {
                            "Cloud upload completed"
                        } else if merge {
                            "Cloud merge completed"
                        } else {
                            "Cloud download completed"
                        },
                        &state.detail,
                    );
                    if !push {
                        send_reload(load_config(&root).unwrap_or_default().ipc_addr);
                    }
                }
                mark_dirty();
            });
        }
        "cloud-key-export" | "cloud-key-import" => {
            let path = root.join("cloud-key-export.hex");
            let outcome = if action == "cloud-key-export" {
                phoenix_cloud::export_key(&root, &path)
            } else {
                phoenix_cloud::import_key(&root, &path)
            };
            match outcome {
                Ok(()) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                    "cloud",
                    if action == "cloud-key-export" {
                        "Cloud key exported"
                    } else {
                        "Cloud key imported"
                    },
                    &format!("Key file: {}", path.display()),
                ),
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                    "cloud",
                    "Cloud key transfer failed",
                    &err.to_string(),
                ),
            }
        }
        "token-paste" => {
            #[cfg(target_os = "macos")]
            if let Ok(output) = std::process::Command::new("pbpaste").output()
                && output.status.success()
            {
                let token = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !token.is_empty() {
                    cfg.github_token = token;
                    if let Err(err) = save_config(&root, &cfg) {
                        notify(
                            phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                            "cloud",
                            "GitHub token not saved",
                            &err.to_string(),
                        );
                    }
                }
            }
        }
        _ => {}
    }
    mark_dirty();
}

const SELECT_NONE: u8 = 0;
const SELECT_STATUS: u8 = 1;
const SELECT_TAGS: u8 = 2;
/// The plugin-list select whose options are showing.
static OPEN_SELECT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(SELECT_NONE);
/// Only plugins with this tag are listed.
static TAG: Mutex<Option<&'static str>> = Mutex::new(None);

fn tag_filter() -> Option<&'static str> {
    TAG.lock().ok().and_then(|t| *t)
}

const FILTER_ALL: u8 = 0;
const FILTER_ON: u8 = 1;
const FILTER_OFF: u8 = 2;
static FILTER: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(FILTER_ALL);

#[cfg(test)]
static BACKUP_TRANSFER_COUNTER: AtomicUsize = AtomicUsize::new(0);

#[cfg(test)]
fn copy_tree_contents(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let target = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_tree_contents(&entry.path(), &target)?;
        } else if file_type.is_file() {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// Replaces `dst` with an exact recursive copy of `src` through a sibling
/// staging directory. A missing source means the destination is absent too, so
/// restoring a backup cannot resurrect files deleted after it was taken.
#[cfg(test)]
fn replace_tree_contents(src: &std::path::Path, dst: &std::path::Path) {
    if !src.is_dir() {
        let _ = std::fs::remove_dir_all(dst);
        return;
    }
    let Some(parent) = dst.parent() else {
        return;
    };
    let unique = format!(
        ".backup-transfer-{}-{}",
        std::process::id(),
        BACKUP_TRANSFER_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let stage = parent.join(format!("{unique}-stage"));
    let aside = parent.join(format!("{unique}-aside"));
    let _ = std::fs::remove_dir_all(&stage);
    let _ = std::fs::remove_dir_all(&aside);
    if copy_tree_contents(src, &stage).is_err() {
        let _ = std::fs::remove_dir_all(&stage);
        return;
    }
    let had_dest = dst.exists();
    if had_dest && std::fs::rename(dst, &aside).is_err() {
        let _ = std::fs::remove_dir_all(&stage);
        return;
    }
    if std::fs::rename(&stage, dst).is_err() {
        if had_dest {
            let _ = std::fs::rename(&aside, dst);
        }
        let _ = std::fs::remove_dir_all(&stage);
        return;
    }
    let _ = std::fs::remove_dir_all(&aside);
}

/// Copies plugin config, themes and plugin storage between the live config root and
/// `backup/`, one kind or all of them.
#[cfg(test)]
fn transfer_backup(root: &std::path::Path, kind: &str, import: bool) {
    let backup = root.join("backup");
    let kinds: &[&str] = match kind {
        "all" => &["plugins", "plugin-settings", "themes", "quickcss", "storage"],
        "plugins" => &["plugins", "plugin-settings"],
        "themes" => &["themes", "quickcss"],
        "storage" => &["storage"],
        _ => &[],
    };
    for &k in kinds {
        let (live, saved) = match k {
            "plugins" => (root.join("config.json"), backup.join("config.json")),
            "plugin-settings" => (root.join("plugin-settings"), backup.join("plugin-settings")),
            "themes" => (themes_dir(), backup.join("themes")),
            "quickcss" => (root.join(QUICKCSS), backup.join(QUICKCSS)),
            _ => (root.join("storage"), backup.join("storage")),
        };
        let (src, dst) = if import { (saved, live) } else { (live, saved) };
        if k == "plugins" || k == "quickcss" {
            if src.is_file() {
                let _ = std::fs::create_dir_all(dst.parent().unwrap_or(root));
                let _ = std::fs::copy(&src, &dst);
            }
        } else {
            replace_tree_contents(&src, &dst);
        }
    }
}

static ACTIVE_SWITCH_ACTION_TARGET: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn set_switch_action_target(target: usize) {
    ACTIVE_SWITCH_ACTION_TARGET.store(target, Ordering::Release);
}

pub(crate) fn clear_switch_action_target() {
    ACTIVE_SWITCH_ACTION_TARGET.store(0, Ordering::Release);
}

pub(crate) fn switch_action_target() -> usize {
    ACTIVE_SWITCH_ACTION_TARGET.load(Ordering::Acquire)
}

static SWITCH_TARGETS: OnceLock<Mutex<Vec<usize>>> = OnceLock::new();

fn switch_target_index(target: usize) -> Option<usize> {
    let mut targets = SWITCH_TARGETS.get_or_init(Default::default).lock().unwrap();
    if let Some(index) = targets.iter().position(|&t| t == target) {
        return Some(index);
    }
    if targets.len() >= 0x19 {
        return None;
    }
    targets.push(target);
    Some(targets.len() - 1)
}

fn switch_target_at(index: usize) -> Option<usize> {
    SWITCH_TARGETS.get()?.lock().ok()?.get(index).copied()
}

/// Tags the payload inside Phoenix's `Rc` allocation for the declarative settings
/// action. Spare payload bytes do not survive dispatch, so the row target is encoded
/// in low dataless discriminants rather than in spare payload bytes.
pub(crate) fn tag_switch_action_allocation(allocation: usize, target: usize) {
    if allocation == 0 || target == 0 {
        return;
    }
    unsafe {
        let payload = allocation.wrapping_add(0x10) as *mut u8;
        let discriminant = *payload;
        if !matches!(discriminant, 0x1a | 0x1b) {
            return;
        }
        let Some(index) = switch_target_index(target) else {
            return;
        };
        *payload = 0x18 - index as u8;
    }
}

/// Applies a tagged declarative settings action. Returns whether it was ours.
pub(crate) fn apply_switch_action(action: usize, cx: usize) -> bool {
    unsafe {
        if action == 0 {
            return false;
        }
        let discriminant = *(action as *const u8);
        if discriminant > 0x18 {
            return false;
        }
        let Some(target) = switch_target_at(0x18 - discriminant as usize) else {
            return false;
        };
        let target = &*(target as *const ToggleTarget);
        let _ = std::panic::catch_unwind(|| apply_toggle(target, cx));
        true
    }
}

fn manifest_default_enabled(root: &std::path::Path, plugin_id: &str) -> bool {
    phoenix_plugin_runtime::manifest::load_manifest(&root.join("plugins").join(plugin_id))
        .map(|plugin| plugin.manifest.default_enabled())
        .unwrap_or(true)
}

pub(crate) fn apply_toggle(t: &ToggleTarget, cx: usize) {
    if t.kind == ToggleKind::Action {
        run_action(t.id);
        return;
    }
    let root = default_config_root();
    let Ok(mut cfg) = load_config(&root) else {
        return;
    };
    match t.kind {
        ToggleKind::Action => {}
        ToggleKind::PatcherSetting => {
            if t.id == "quickcss" {
                let enabled = !quickcss_enabled(&cfg);
                set_theme_key(&mut cfg, "quickcss", serde_json::json!(enabled));
            } else if t.id == "element_rules" {
                let enabled = !element_rules_enabled(&cfg);
                set_theme_key(&mut cfg, "element_rules", serde_json::json!(enabled));
                crate::element_rules::set_enabled(enabled);
            } else {
                let default = patcher_setting_default(t.id);
                let enabled = !cfg.patcher_bool(t.id, default);
                cfg.set_patcher_value(t.id, serde_json::Value::Bool(enabled));
            }
        }
        ToggleKind::Setting => {
            let Some((plugin, key)) = t.id.split_once('/') else {
                return;
            };
            let on = setting_enabled(&cfg, &root, plugin, key);
            let Some(discovered) = find_plugin(&root, plugin) else {
                return;
            };
            if phoenix_plugin_runtime::settings_engine::set_plugin_setting(
                &mut cfg,
                &discovered.manifest,
                key,
                serde_json::Value::Bool(!on),
            )
            .is_err()
            {
                return;
            }
        }
        ToggleKind::PluginUi => {
            let Some((plugin, key)) = t.id.split_once('/') else {
                return;
            };
            let dir = default_config_root().join("plugins").join(plugin);
            let mut rows = plugin_ui_rows(&dir);
            let mut checked = false;
            for row in rows.iter_mut() {
                if row.get("key").and_then(|k| k.as_str()) == Some(key) {
                    let on = row
                        .get("checked")
                        .and_then(|c| c.as_bool())
                        .unwrap_or(false);
                    checked = !on;
                    row["checked"] = serde_json::Value::Bool(checked);
                }
            }
            write_plugin_ui_rows(&dir, &rows);
            dispatch_plugin_ui(
                plugin,
                key,
                serde_json::json!({ "type": "switch", "checked": checked }),
            );
            mark_dirty();
            return;
        }
        ToggleKind::Plugin => {
            let default_enabled = manifest_default_enabled(&root, t.id);
            let on = cfg.is_enabled_with_default(t.id, default_enabled);
            if !on {
                let discovered = discover_plugins(&root.join("plugins"));
                let health = phoenix_plugin_runtime::plugin_manager::analyze_plugins(
                    &discovered,
                    &cfg,
                    env!("CARGO_PKG_VERSION"),
                );
                if let Some(plugin) = health.iter().find(|p| p.id == t.id) {
                    if !phoenix_plugin_runtime::plugin_manager::can_enable(plugin) {
                        notify(
                            phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                            "plugins",
                            "Plugin cannot be enabled",
                            &plugin.issues.join("; "),
                        );
                        return;
                    }
                }
            } else {
                let discovered = discover_plugins(&root.join("plugins"));
                let health = phoenix_plugin_runtime::plugin_manager::analyze_plugins(
                    &discovered,
                    &cfg,
                    env!("CARGO_PKG_VERSION"),
                );
                if health.iter().any(|p| p.id == t.id && p.required) {
                    notify(
                        phoenix_plugin_runtime::notifications::NotificationSeverity::Warning,
                        "plugins",
                        "Required plugin kept enabled",
                        "This plugin declares itself required and cannot be disabled.",
                    );
                    return;
                }
            }
            cfg.set_enabled(t.id, !on);
        }
        ToggleKind::Theme => {
            let mut enabled = enabled_themes(&cfg);
            if let Some(i) = enabled.iter().position(|n| n == t.id) {
                enabled.remove(i);
            } else {
                let file = themes_dir().join(t.id);
                if let Ok(validation) = phoenix_plugin_runtime::themes::validate_file(&file) {
                    if !validation.valid() {
                        notify(
                            phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                            "themes",
                            "Theme validation failed",
                            &validation.issues.join("; "),
                        );
                        return;
                    }
                }
                enabled.push(t.id.to_string());
                let _ = std::thread::Builder::new()
                    .name("phoenix-theme-imports".into())
                    .spawn(move || cache_imports(&file, 20));
            }
            set_theme_key(&mut cfg, "enabled", serde_json::json!(enabled));
        }
    }
    if save_config(&root, &cfg).is_err() {
        mark_dirty();
        notify(
            phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
            "settings",
            localized_current("overview.save_failed"),
            localized_current("overview.save_hint"),
        );
        return;
    }
    if t.kind == ToggleKind::Theme
        || (t.kind == ToggleKind::PatcherSetting
            && matches!(t.id, "quickcss" | "element_rules"))
    {
        let css = enabled_css();
        let rules_reloaded = crate::element_rules::reload(&css) > 0;
        let colours_reloaded = crate::css_theme::reapply_live(&css);
        THEME_STATUS_GENERATION.fetch_add(1, Ordering::AcqRel);
        if colours_reloaded || rules_reloaded || t.id == "element_rules" {
            queue_window_refresh(cx);
        }
    }
    mark_dirty();
    match t.kind {
        ToggleKind::Plugin => finish_plugin_config_change(&root, &cfg, t.id),
        ToggleKind::Setting => {
            if let Some((plugin, _)) = t.id.split_once('/') {
                finish_plugin_config_change(&root, &cfg, plugin);
            }
        }
        _ => {}
    }
}

fn find_plugin(
    root: &std::path::Path,
    id: &str,
) -> Option<phoenix_plugin_runtime::manifest::DiscoveredPlugin> {
    discover_plugins(&root.join("plugins"))
        .into_iter()
        .flatten()
        .find(|p| p.manifest.id == id)
}

fn plugin_install_rows(out: &mut Vec<Row>) {
    out.push(action_row(
        intern("phoenix-plugin-install-url".to_string()),
        intern("Install Plugin from URL".to_string()),
        intern("Install a single-file .js or .wasm plugin from an HTTPS link.".to_string()),
        intern("plugin-install-url".to_string()),
    ));
    out.push(action_row(
        intern("phoenix-plugin-install-file".to_string()),
        intern("Install Plugin from File".to_string()),
        intern("Pick a .js/.wasm plugin file or a plugin.json to install its package.".to_string()),
        intern("plugin-install-file".to_string()),
    ));
}

fn begin_edit_plugin_code(id: &str) {
    let root = default_config_root();
    let Some(plugin) = find_plugin(&root, id) else {
        return;
    };
    if !plugin.entry_path.extension().is_some_and(|e| e == "js") {
        return;
    }
    let Ok(source) = std::fs::read_to_string(&plugin.entry_path) else {
        return;
    };
    if let Ok(mut d) = DRAFT.lock() {
        *d = source;
    }
    begin_edit(Field::PluginCode(intern(id.to_string())));
}

/// Writes the edited source back; the hot-reload watcher in the runtime picks up the
/// change within a couple of seconds, so no explicit reload call is needed here.
fn save_plugin_code(id: &str) {
    let root = default_config_root();
    let Some(plugin) = find_plugin(&root, id) else {
        return;
    };
    match std::fs::write(&plugin.entry_path, draft()) {
        Ok(_) => notify(
            phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
            "plugins",
            "Plugin code saved",
            &format!("{id} reloads automatically."),
        ),
        Err(err) => notify(
            phoenix_plugin_runtime::notifications::NotificationSeverity::Warning,
            "plugins",
            "Plugin code save failed",
            &err.to_string(),
        ),
    }
    mark_dirty();
}

/// `// @key value` metadata lines in a single-file JavaScript plugin's comment header.
fn js_plugin_headers(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .take_while(|line| line.starts_with("//") || line.is_empty())
        .filter_map(|line| line.strip_prefix("//"))
        .filter_map(|line| line.trim().strip_prefix('@'))
        .filter_map(|line| line.split_once(|c: char| c.is_whitespace()))
        .map(|(key, value)| (key.trim().to_lowercase(), value.trim().to_string()))
        .collect()
}

fn js_plugin_header<'a>(headers: &'a [(String, String)], key: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

/// Installs one plugin package under `plugins/<id>`: a `.wasm` file becomes a bare
/// component package, a `.js` file gets a generated manifest from its `// @` headers.
/// Returns the installed plugin id. The hot-reload watcher loads it automatically.
fn install_plugin_source(source_name: &str, bytes: &[u8]) -> Result<String, String> {
    let stem = Path::new(source_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("plugin");
    let mut id = String::with_capacity(stem.len());
    let mut dash = false;
    for c in stem.chars() {
        if c.is_ascii_alphanumeric() {
            id.push(c.to_ascii_lowercase());
            dash = false;
        } else if !dash {
            id.push('-');
            dash = true;
        }
    }
    let id = id.trim_matches('-').to_string();
    let id = if id.is_empty() { "custom-plugin".to_string() } else { id };
    let dir = default_config_root().join("plugins").join(&id);
    if dir.exists() {
        return Err(format!("plugin '{id}' is already installed — uninstall it first"));
    }
    let (entry, manifest) = if bytes.starts_with(b"\0asm") {
        (
            "index.wasm",
            serde_json::json!({
                "id": id,
                "name": stem,
                "version": "1.0.0",
                "entry": "index.wasm",
            }),
        )
    } else {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| "file is not a valid UTF-8 JavaScript plugin".to_string())?;
        let headers = js_plugin_headers(text);
        let permissions = js_plugin_header(&headers, "permissions")
            .map(|v| {
                v.split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        (
            "index.js",
            serde_json::json!({
                "id": id,
                "name": js_plugin_header(&headers, "name").unwrap_or(stem),
                "version": js_plugin_header(&headers, "version").unwrap_or("1.0.0"),
                "entry": "index.js",
                "description": js_plugin_header(&headers, "description").unwrap_or(""),
                "author": js_plugin_header(&headers, "author").unwrap_or(""),
                "permissions": permissions,
                "enabled": js_plugin_header(&headers, "enabled").map(|v| v != "false"),
            }),
        )
    };
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    if let Err(err) = std::fs::write(dir.join(entry), bytes)
        .and_then(|_| {
            std::fs::write(
                dir.join("plugin.json"),
                serde_json::to_vec_pretty(&manifest).unwrap_or_default(),
            )
        })
    {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(err.to_string());
    }
    Ok(id)
}

fn install_plugin_from_path(path: PathBuf) -> Result<String, String> {
    // Picking a plugin.json installs the whole package directory it lives in.
    if path.file_name().is_some_and(|n| n == "plugin.json") {
        let Some(src_dir) = path.parent() else {
            return Err("invalid plugin.json path".to_string());
        };
        let manifest: serde_json::Value = serde_json::from_slice(
            &std::fs::read(&path).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let id = manifest
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| src_dir.file_name().and_then(|n| n.to_str()))
            .ok_or_else(|| "plugin.json has no id".to_string())?
            .to_string();
        let dest = default_config_root().join("plugins").join(&id);
        if dest.exists() {
            return Err(format!("plugin '{id}' is already installed — uninstall it first"));
        }
        copy_dir(src_dir, &dest)?;
        return Ok(id);
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "invalid file name".to_string())?
        .to_string();
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    install_plugin_source(&name, &bytes)
}

fn copy_dir(src: &Path, dest: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dest).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let target = dest.join(entry.file_name());
        if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn install_plugin_from_url(url: &str) {
    let url = url.trim().to_string();
    if !url.starts_with("https://") {
        notify(
            phoenix_plugin_runtime::notifications::NotificationSeverity::Warning,
            "plugins",
            "Plugin install failed",
            "only https:// links are accepted",
        );
        return;
    }
    let _ = std::thread::Builder::new()
        .name("phoenix-plugin-install".into())
        .spawn(move || {
            let scratch = default_config_root().join("plugins").join(".incoming-plugin");
            let result = curl_to(&url, &scratch, 20)
                .then(|| std::fs::read(&scratch).ok())
                .flatten()
                .ok_or_else(|| "download failed".to_string())
                .and_then(|bytes| {
                    let name = url.rsplit('/').next().unwrap_or("plugin.js");
                    install_plugin_source(name, &bytes)
                });
            let _ = std::fs::remove_file(&scratch);
            match result {
                Ok(id) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                    "plugins",
                    "Plugin installed",
                    &format!("{id} was installed and is loading."),
                ),
                Err(err) => notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Warning,
                    "plugins",
                    "Plugin install failed",
                    &err,
                ),
            }
            mark_dirty();
        });
}

#[cfg(windows)]
fn pick_and_install_plugin_file() {
    if let Some(path) = windows_edit::pick_plugin_file() {
        match install_plugin_from_path(path) {
            Ok(id) => notify(
                phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                "plugins",
                "Plugin installed",
                &format!("{id} was installed and is loading."),
            ),
            Err(err) => notify(
                phoenix_plugin_runtime::notifications::NotificationSeverity::Warning,
                "plugins",
                "Plugin install failed",
                &err,
            ),
        }
        mark_dirty();
    }
}

#[cfg(not(windows))]
fn pick_and_install_plugin_file() {}

/// The saved value of a boolean setting, or the manifest default.
fn setting_enabled(
    cfg: &phoenix_plugin_runtime::config::RuntimeConfig,
    root: &std::path::Path,
    plugin: &str,
    key: &str,
) -> bool {
    if let Some(v) = cfg.settings_for(plugin).get(key).and_then(|v| v.as_bool()) {
        return v;
    }
    find_plugin(root, plugin)
        .and_then(|p| p.manifest.settings.into_iter().find(|d| d.key == key))
        .and_then(|d| d.default.as_bool())
        .unwrap_or(false)
}

/// A key typed while a patcher text field has focus.
pub enum Key {
    Char(char),
    /// Clipboard text, from Ctrl+V.
    Paste(String),
    Backspace,
    Enter,
    Escape,
}

const FIELD_MAX: usize = 64;
const URL_MAX: usize = 8192;
/// Focus is dropped after this long without a key, so a forgotten field never keeps the
/// keyboard away from Discord.
const FOCUS_IDLE: Duration = Duration::from_secs(20);

/// The patcher field that has the keyboard.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Search,
    /// A string or number plugin setting, as `plugin/key`.
    Setting(&'static str),
    /// A plugin-contributed input row, as `plugin/key`.
    PluginInput(&'static str),
    /// The online theme links, one per line.
    ThemeUrl,
    /// The GitHub token used for updates and cloud sync.
    GithubToken,
    /// Rename a local profile; payload is the source profile name.
    ProfileRename(&'static str),
    /// HTTPS link to a single-file plugin to install.
    PluginInstallUrl,
    /// A JavaScript plugin's source code; payload is the plugin id.
    PluginCode(&'static str),
    /// JavaScript to evaluate in the console context.
    ConsoleEval,
}

static SEARCH: Mutex<String> = Mutex::new(String::new());
/// The unsaved text of the setting being edited.
static DRAFT: Mutex<String> = Mutex::new(String::new());
static FOCUS: Mutex<Option<(Field, Instant)>> = Mutex::new(None);

fn search_query() -> String {
    SEARCH.lock().map(|s| s.clone()).unwrap_or_default()
}

fn search_status(query: &str, editing: bool) -> Option<String> {
    let key = match (editing, query.is_empty()) {
        (false, true) => return None,
        (false, false) => "search.active",
        (true, true) => "search.empty",
        (true, false) => "search.editing",
    };
    Some(localized_format(key, &[("query", query)]))
}

fn draft() -> String {
    DRAFT.lock().map(|s| s.clone()).unwrap_or_default()
}

fn focused() -> Option<Field> {
    match FOCUS.lock().as_deref() {
        Ok(Some((f, t))) if t.elapsed() < FOCUS_IDLE => Some(*f),
        _ => None,
    }
}

pub(crate) fn editing_status() -> Option<String> {
    let clip = |text: String| {
        let mut out: String = text.chars().take(96).collect();
        if text.chars().count() > 96 {
            out.push('…');
        }
        out.replace('\n', " ↵ ")
    };
    match focused()? {
        Field::Search => Some(format!("Search: {}", clip(search_query()))),
        Field::Setting(path) if setting_kind(path).is_none_or(|kind| kind == SettingKind::Secret) => {
            Some(format!("Editing {path}: ••••••••"))
        }
        Field::Setting(path) => Some(format!("Editing {path}: {}", clip(draft()))),
        Field::PluginInput(path) if plugin_input_kind(path).is_none_or(|kind| kind == "secret") => {
            Some(format!("Editing {path}: {}", if draft().is_empty() { "<empty>" } else { "••••••••" }))
        }
        Field::PluginInput(path) => Some(format!("Editing {path}: {}", clip(draft()))),
        Field::ThemeUrl => Some(format!("Editing theme links: {}", clip(draft()))),
        Field::GithubToken => Some("Editing GitHub token".to_string()),
        Field::ProfileRename(name) => Some(format!("Renaming profile {name} to: {}", clip(draft()))),
        Field::PluginInstallUrl => Some("Installing plugin from link".to_string()),
        Field::PluginCode(id) => Some(format!("Editing code of {id}")),
        Field::ConsoleEval => Some(format!("Console: {}", clip(draft()))),
    }
}

fn search_focused() -> bool {
    focused() == Some(Field::Search)
}

/// Ring buffer of console output lines (input echoes and results), newest last.
static CONSOLE_LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn push_console_line(line: String) {
    if let Ok(mut lines) = CONSOLE_LINES.lock() {
        if lines.len() >= 64 {
            lines.remove(0);
        }
        lines.push(line);
    }
}

/// Evaluates the draft in the console context on a worker thread: a cold
/// eval can take seconds, and the UI thread must never block on QuickJS.
fn eval_console_draft() {
    let source = draft();
    if source.trim().is_empty() {
        return;
    }
    push_console_line(format!("> {source}"));
    let Some(h) = RUNTIME.get().cloned() else {
        push_console_line("console unavailable: runtime not attached".to_string());
        return;
    };
    let _ = std::thread::Builder::new()
        .name("phoenix-console-eval".into())
        .spawn(move || {
            let result = match h.eval_console(&source) {
                Ok(text) => text,
                Err(err) => format!("Error: {err}"),
            };
            for line in result.lines().take(8) {
                push_console_line(line.to_string());
            }
            mark_dirty();
        });
}

fn begin_edit(field: Field) {
    #[cfg(windows)]
    windows_edit::edit(field);
    #[cfg(not(windows))]
    set_focus(Some(field));
}

fn save_field(field: Field) {
    match field {
        Field::Setting(path) => save_draft(path),
        Field::PluginInput(path) => save_plugin_input_draft(path),
        Field::ThemeUrl => save_theme_links(&draft()),
        Field::GithubToken => save_token_draft(),
        Field::ProfileRename(name) => save_profile_rename_draft(name),
        Field::PluginInstallUrl => install_plugin_from_url(&draft()),
        Field::PluginCode(id) => save_plugin_code(id),
        Field::ConsoleEval => eval_console_draft(),
        Field::Search => {}
    }
}

fn set_focus(field: Option<Field>) {
    if let Ok(mut f) = FOCUS.lock() {
        *f = field.map(|f| (f, Instant::now()));
    }
}

/// Whether typed keys belong to a patcher field instead of Discord.
pub fn wants_keys() -> bool {
    if themes_wants_keys() {
        return true;
    }
    if matches!(
        phoenix_plugin_runtime::active_settings_panel(),
        Some("cloud") | Some("updater")
    ) && focused() == Some(Field::GithubToken)
    {
        return true;
    }
    let panel = phoenix_plugin_runtime::active_settings_panel();
    match focused() {
        Some(Field::Search) if matches!(panel, Some("plugins") | Some("themes")) => {
            selected().is_none()
        }
        Some(Field::Setting(_) | Field::PluginInput(_)) if panel == Some("plugins") => true,
        Some(Field::PluginInstallUrl | Field::PluginCode(_) | Field::ConsoleEval) if panel == Some("plugins") => true,
        Some(Field::ProfileRename(_)) if panel == Some("patcher") => true,
        _ => false,
    }
}

fn themes_wants_keys() -> bool {
    phoenix_plugin_runtime::active_settings_panel() == Some("themes")
        && focused() == Some(Field::ThemeUrl)
}

pub fn key_input(key: Key) {
    let Some(field) = focused() else { return };
    let number = match field {
        Field::Setting(path) => matches!(
            setting_kind(path),
            Some(SettingKind::Number | SettingKind::Integer | SettingKind::Slider)
        ),
        Field::PluginInput(path) => plugin_input_kind(path).as_deref() == Some("number"),
        Field::Search | Field::ThemeUrl | Field::GithubToken | Field::ProfileRename(_) => false,
        Field::PluginInstallUrl | Field::PluginCode(_) | Field::ConsoleEval => false,
    };
    let multiline = match field {
        Field::ThemeUrl => true,
        Field::PluginCode(_) | Field::ConsoleEval => true,
        Field::PluginInput(path) => plugin_input_multiline(path),
        _ => false,
    };
    let max = if field == Field::ThemeUrl || multiline {
        URL_MAX
    } else {
        FIELD_MAX
    };
    let buf = match field {
        Field::Search => &SEARCH,
        Field::Setting(_) | Field::PluginInput(_) | Field::ThemeUrl | Field::GithubToken | Field::ProfileRename(_) => &DRAFT,
        Field::PluginInstallUrl | Field::PluginCode(_) | Field::ConsoleEval => &DRAFT,
    };
    let Ok(mut q) = buf.lock() else { return };
    match key {
        Key::Char(c) if number && !(c.is_ascii_digit() || c == '.' || c == '-') => {}
        Key::Char(c) if q.chars().count() < max => q.push(c),
        Key::Char(_) => {}
        Key::Paste(text) => {
            for c in text.chars() {
                if q.chars().count() >= max {
                    break;
                }
                let c = if c == '\r' || (c == '\n' && !multiline) || c == '\t' {
                    if multiline { '\n' } else { ' ' }
                } else {
                    c
                };
                let keep = if number {
                    c.is_ascii_digit() || c == '.' || c == '-'
                } else {
                    c == '\n' || !c.is_control()
                };
                if keep && !(c == '\n' && q.ends_with('\n')) {
                    q.push(c);
                }
            }
        }
        Key::Backspace => {
            q.pop();
        }
        Key::Enter if field == Field::ThemeUrl => {
            if q.chars().count() < max && !q.is_empty() && !q.ends_with('\n') {
                q.push('\n');
            }
            drop(q);
            save_theme_links(&draft());
            set_focus(Some(field));
            return;
        }
        Key::Escape if field == Field::ThemeUrl => {
            drop(q);
            save_theme_links(&draft());
            set_focus(None);
            return;
        }
        Key::Enter => {
            drop(q);
            save_field(field);
            set_focus(None);
            return;
        }
        Key::Escape => {
            drop(q);
            set_focus(None);
            return;
        }
    }
    drop(q);
    set_focus(Some(field));
}

use phoenix_plugin_runtime::manifest::SettingKind;

fn setting_def(path: &str) -> Option<phoenix_plugin_runtime::manifest::SettingDef> {
    let (plugin, key) = path.split_once('/')?;
    find_plugin(&default_config_root(), plugin)?
        .manifest
        .settings
        .into_iter()
        .find(|d| d.key == key)
}

fn setting_kind(path: &str) -> Option<SettingKind> {
    setting_def(path).map(|d| d.kind)
}

fn setting_truthy(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Bool(v) => *v,
        serde_json::Value::Number(n) => n.as_f64().is_some_and(|v| v != 0.0),
        serde_json::Value::String(s) => !s.is_empty(),
        serde_json::Value::Array(a) => !a.is_empty(),
        serde_json::Value::Object(o) => !o.is_empty(),
        serde_json::Value::Null => false,
    }
}

fn setting_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => String::new(),
        v => v.to_string(),
    }
}

fn plugin_input_row(path: &str) -> Option<serde_json::Value> {
    let (plugin, key) = path.split_once('/')?;
    let dir = default_config_root().join("plugins").join(plugin);
    plugin_ui_rows(&dir).into_iter().find(|row| {
        row.get("key").and_then(|k| k.as_str()) == Some(key)
            && row.get("type").and_then(|t| t.as_str()) == Some("input")
    })
}

fn plugin_input_kind(path: &str) -> Option<String> {
    plugin_input_row(path)?
        .get("inputType")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| Some("text".to_string()))
}

fn plugin_input_multiline(path: &str) -> bool {
    plugin_input_row(path)
        .and_then(|row| row.get("multiline").and_then(|v| v.as_bool()))
        .unwrap_or(false)
}

fn start_plugin_input_edit(path: &'static str) {
    let Some(row) = plugin_input_row(path) else { return };
    let current = row.get("value").map(|v| match v {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }).unwrap_or_default();
    if let Ok(mut d) = DRAFT.lock() {
        *d = current;
    }
    begin_edit(Field::PluginInput(path));
    mark_dirty();
}

/// Saves a plugin-contributed input row and notifies the plugin. Numbers that
/// do not parse are rejected, matching manifest number settings.
fn save_plugin_input_draft(path: &str) {
    let Some((plugin, key)) = path.split_once('/') else { return };
    let dir = default_config_root().join("plugins").join(plugin);
    let mut rows = plugin_ui_rows(&dir);
    let text = draft();
    let mut saved = None;
    for row in rows.iter_mut() {
        if row.get("key").and_then(|k| k.as_str()) != Some(key)
            || row.get("type").and_then(|t| t.as_str()) != Some("input")
        {
            continue;
        }
        let kind = row.get("inputType").and_then(|v| v.as_str()).unwrap_or("text");
        let value = if kind == "number" {
            let trimmed = text.trim();
            let number = match trimmed.parse::<i64>() {
                Ok(i) => Some(serde_json::Number::from(i)),
                Err(_) => trimmed.parse::<f64>().ok().and_then(serde_json::Number::from_f64),
            };
            match number {
                Some(number) => serde_json::Value::Number(number),
                None => return,
            }
        } else {
            serde_json::Value::String(text.clone())
        };
        row["value"] = value.clone();
        saved = Some(value);
    }
    let Some(value) = saved else { return };
    write_plugin_ui_rows(&dir, &rows);
    dispatch_plugin_ui(
        plugin,
        key,
        serde_json::json!({ "type": "input", "value": value }),
    );
    mark_dirty();
}

fn start_edit(path: &'static str) {
    let Some((plugin, key)) = path.split_once('/') else {
        return;
    };
    let root = default_config_root();
    let cfg = load_config(&root).unwrap_or_default();
    let current = cfg
        .settings_for(plugin)
        .get(key)
        .cloned()
        .or_else(|| setting_def(path).map(|d| d.default))
        .unwrap_or_default();
    if let Ok(mut d) = DRAFT.lock() {
        *d = if setting_kind(path) == Some(SettingKind::Secret) {
            String::new()
        } else {
            setting_text(&current)
        };
    }
    begin_edit(Field::Setting(path));
}

fn start_profile_rename(name: &'static str) {
    if let Ok(mut d) = DRAFT.lock() {
        *d = name.to_string();
    }
    begin_edit(Field::ProfileRename(name));
    mark_dirty();
}

fn save_profile_rename_draft(name: &str) {
    let root = default_config_root();
    let target = draft().trim().to_string();
    if target.is_empty() || target == name {
        return;
    }
    match phoenix_plugin_runtime::profiles::rename_profile(&root, name, &target) {
        Ok(()) => {
            notify(
                phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                "profiles",
                "Profile renamed",
                &format!("{name} renamed to {target}."),
            );
            send_reload(load_config(&root).unwrap_or_default().ipc_addr);
        }
        Err(err) => notify(
            phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
            "profiles",
            "Profile rename failed",
            &err.to_string(),
        ),
    }
}

fn start_token_edit() {
    let root = default_config_root();
    let cfg = load_config(&root).unwrap_or_default();
    if let Ok(mut d) = DRAFT.lock() {
        *d = cfg.github_token.clone();
    }
    begin_edit(Field::GithubToken);
    mark_dirty();
}

fn save_token_draft() {
    let root = default_config_root();
    let mut cfg = load_config(&root).unwrap_or_default();
    cfg.github_token = draft().trim().to_string();
    if let Err(err) = save_config(&root, &cfg) {
        notify(
            phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
            "cloud",
            "GitHub token not saved",
            &err.to_string(),
        );
    }
    mark_dirty();
}

/// The token status line for the updater and cloud pages.
fn token_status_line() -> String {
    if focused() == Some(Field::GithubToken) {
        let len = draft().chars().count();
        return format!(
            "Editing token: {len} characters entered (hidden; Enter saves, Esc cancels)"
        );
    }
    let key = if load_config(&default_config_root()).is_ok_and(|cfg| !cfg.github_token.is_empty()) {
        "github.configured"
    } else {
        "github.missing"
    };
    localized_current(key).to_string()
}

/// Stores the draft as the setting's type; a number that does not parse is not saved.
fn save_draft(path: &str) {
    let Some(def) = setting_def(path) else { return };
    let Some((plugin, _)) = path.split_once('/') else {
        return;
    };
    let text = draft();
    if def.kind == SettingKind::Secret && text.trim().is_empty() {
        return;
    }
    let value = match def.kind {
        SettingKind::String
        | SettingKind::Color
        | SettingKind::Keybind
        | SettingKind::File
        | SettingKind::Directory
        | SettingKind::TextArea
        | SettingKind::Secret
        | SettingKind::Custom => serde_json::Value::String(text),
        SettingKind::Integer => {
            let Ok(n) = text.trim().parse::<i64>() else {
                return;
            };
            serde_json::Value::Number(serde_json::Number::from(n))
        }
        SettingKind::Number | SettingKind::Slider => {
            let text = text.trim();
            let n = match text.parse::<i64>() {
                Ok(i) => Some(serde_json::Number::from(i)),
                Err(_) => text
                    .parse::<f64>()
                    .ok()
                    .and_then(serde_json::Number::from_f64),
            };
            match n {
                Some(n) => serde_json::Value::Number(n),
                None => return,
            }
        }
        SettingKind::MultiSelect => {
            if text.trim_start().starts_with('[') {
                match serde_json::from_str::<serde_json::Value>(&text) {
                    Ok(v) if v.is_array() => v,
                    _ => return,
                }
            } else {
                serde_json::Value::Array(
                    text.split(',')
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(|v| serde_json::Value::String(v.to_string()))
                        .collect(),
                )
            }
        }
        SettingKind::Boolean | SettingKind::Select | SettingKind::Button | SettingKind::Section => {
            return;
        }
    };
    let root = default_config_root();
    let mut cfg = load_config(&root).unwrap_or_default();
    let Some(discovered) = find_plugin(&root, plugin) else {
        return;
    };
    if phoenix_plugin_runtime::settings_engine::set_plugin_setting(
        &mut cfg,
        &discovered.manifest,
        &def.key,
        value,
    )
    .is_err()
    {
        return;
    }
    let _ = save_config(&root, &cfg);
    mark_dirty();
    finish_plugin_config_change(&root, &cfg, plugin);
}

/// Advances a select setting to the next option in its manifest list.
fn cycle_select(path: &str) {
    let Some(def) = setting_def(path) else { return };
    let Some((plugin, _)) = path.split_once('/') else {
        return;
    };
    if def.options.is_empty() {
        return;
    }
    let root = default_config_root();
    let mut cfg = load_config(&root).unwrap_or_default();
    let current = cfg
        .settings_for(plugin)
        .get(&def.key)
        .and_then(|v| v.as_str().map(str::to_string))
        .or_else(|| def.default.as_str().map(str::to_string))
        .unwrap_or_default();
    let idx = def.options.iter().position(|o| o.value == current);
    let next = match idx {
        Some(i) => &def.options[(i + 1) % def.options.len()],
        None => &def.options[0],
    };
    let Some(discovered) = find_plugin(&root, plugin) else {
        return;
    };
    if phoenix_plugin_runtime::settings_engine::set_plugin_setting(
        &mut cfg,
        &discovered.manifest,
        &def.key,
        serde_json::Value::String(next.value.clone()),
    )
    .is_err()
    {
        return;
    }
    let _ = save_config(&root, &cfg);
    mark_dirty();
    finish_plugin_config_change(&root, &cfg, plugin);
}

fn select_option(path: &str, index: usize) {
    let Some(def) = setting_def(path) else { return };
    let Some((plugin, _)) = path.split_once('/') else {
        return;
    };
    let Some(option) = def.options.get(index) else {
        return;
    };
    let root = default_config_root();
    let mut cfg = load_config(&root).unwrap_or_default();
    let Some(discovered) = find_plugin(&root, plugin) else {
        return;
    };
    if phoenix_plugin_runtime::settings_engine::set_plugin_setting(
        &mut cfg,
        &discovered.manifest,
        &def.key,
        serde_json::Value::String(option.value.clone()),
    )
    .is_err()
    {
        return;
    }
    let _ = save_config(&root, &cfg);
    mark_dirty();
    send_reload(cfg.ipc_addr.clone());
}

const ONLINE_DIR: &str = "online";
const THEME_MAX_BYTES: &str = "2000000";

fn online_themes(cfg: &phoenix_plugin_runtime::config::RuntimeConfig) -> Vec<String> {
    cfg.plugin_settings
        .get(THEMES_KEY)
        .and_then(|v| v.get("online"))
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default()
}

fn set_theme_key(
    cfg: &mut phoenix_plugin_runtime::config::RuntimeConfig,
    key: &str,
    v: serde_json::Value,
) {
    let entry = cfg
        .plugin_settings
        .entry(THEMES_KEY.to_string())
        .or_insert_with(|| serde_json::json!({}));
    if !entry.is_object() {
        *entry = serde_json::json!({});
    }
    entry[key] = v;
}

/// The file an online theme is saved as, `online/<last path segment>.css`.
fn online_theme_name(url: &str) -> String {
    let url = link_mode(url).1;
    let tail = url
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('/')
        .next()
        .unwrap_or("");
    let mut name: String = tail
        .trim_end_matches(".css")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    if name.trim_matches(['-', '.']).is_empty() {
        name = format!(
            "theme-{:x}",
            url.bytes()
                .fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(b as u32))
        );
    }
    format!("{ONLINE_DIR}/{name}.css")
}

fn valid_theme_url(url: &str) -> bool {
    url.starts_with("https://")
        && url.len() > 8
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn missing_online_theme_urls(
    cfg: &phoenix_plugin_runtime::config::RuntimeConfig,
) -> Vec<String> {
    online_themes(cfg)
        .into_iter()
        .filter(|url| valid_theme_link(url))
        .filter(|url| !themes_dir().join(online_theme_name(url)).is_file())
        .collect()
}

static FETCHING: Mutex<Vec<String>> = Mutex::new(Vec::new());
static FETCH_FAILED: Mutex<Vec<String>> = Mutex::new(Vec::new());

enum ThemeFetch {
    Ready,
    Downloading,
    Failed,
}

fn theme_fetch_state(url: &str) -> ThemeFetch {
    if themes_dir().join(online_theme_name(url)).is_file() {
        ThemeFetch::Ready
    } else if FETCH_FAILED
        .lock()
        .is_ok_and(|f| f.iter().any(|u| u == url))
    {
        ThemeFetch::Failed
    } else {
        ThemeFetch::Downloading
    }
}

/// Downloads with the system `curl`: https only, size and time capped.
fn download_theme(url: &str, max_secs: u32) -> bool {
    {
        let Ok(mut busy) = FETCHING.lock() else {
            return false;
        };
        if busy.iter().any(|u| u == url) {
            return false;
        }
        busy.push(url.to_string());
    }
    if let Ok(mut f) = FETCH_FAILED.lock() {
        f.retain(|u| u != url);
    }
    let dest = themes_dir().join(online_theme_name(url));
    let _ = std::fs::create_dir_all(themes_dir().join(ONLINE_DIR));
    let ok = curl_to(link_mode(url).1, &dest, max_secs);
    if ok {
        cache_imports(&dest, max_secs);
    }
    if !ok {
        if let Ok(mut f) = FETCH_FAILED.lock() {
            f.push(url.to_string());
        }
    }
    if let Ok(mut busy) = FETCHING.lock() {
        busy.retain(|u| u != url);
    }
    mark_dirty();
    ok
}

fn curl_to(url: &str, dest: &Path, max_secs: u32) -> bool {
    let tmp = dest.with_extension("css.part");
    let ok = std::process::Command::new("curl")
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--max-time",
            &max_secs.to_string(),
        ])
        .args(["--max-filesize", THEME_MAX_BYTES, "-o"])
        .arg(&tmp)
        .arg(url)
        .env_remove("LD_PRELOAD")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
        && std::fs::rename(&tmp, dest).is_ok();
    if !ok {
        let _ = std::fs::remove_file(&tmp);
    }
    ok
}

const IMPORTS_DIR: &str = "online/imports";
const MAX_IMPORTS: usize = 8;
const IMPORT_DEPTH: u8 = 2;

/// `https` stylesheets a theme pulls in with `@import`. Most published themes are a short
/// file of variables that imports the real stylesheet. Font CSS carries no colours.
fn import_urls(css: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in css.split("@import").skip(1) {
        let part = part.trim_start();
        let part = part.strip_prefix("url(").unwrap_or(part).trim_start();
        let Some(q) = part.chars().next().filter(|c| *c == '\'' || *c == '"') else {
            continue;
        };
        let Some(end) = part[1..].find(q) else {
            continue;
        };
        let url = &part[1..1 + end];
        if url.starts_with("https://")
            && !url.contains("fonts.googleapis.com")
            && !out.iter().any(|u| u == url)
        {
            out.push(url.to_string());
        }
        if out.len() == MAX_IMPORTS {
            break;
        }
    }
    out
}

fn import_path(url: &str) -> PathBuf {
    let name = online_theme_name(url);
    themes_dir()
        .join(IMPORTS_DIR)
        .join(name.trim_start_matches("online/"))
}

/// Downloads the imports of a theme file next to it, so startup reads them from disk.
fn cache_imports(file: &Path, max_secs: u32) {
    let mut queue = vec![(file.to_path_buf(), IMPORT_DEPTH)];
    while let Some((path, depth)) = queue.pop() {
        let Ok(css) = std::fs::read_to_string(&path) else {
            continue;
        };
        for url in import_urls(&css) {
            let dest = import_path(&url);
            let _ = std::fs::create_dir_all(themes_dir().join(IMPORTS_DIR));
            if (dest.is_file() || curl_to(&url, &dest, max_secs)) && depth > 1 {
                queue.push((dest, depth - 1));
            }
        }
    }
}

/// A theme's text preceded by the cached text of its imports, as CSS orders them.
fn with_imports(css: &str, depth: u8, out: &mut String) {
    if depth > 0 {
        for url in import_urls(css) {
            if let Ok(text) = std::fs::read_to_string(import_path(&url)) {
                with_imports(&text, depth - 1, out);
            }
        }
    }
    out.push_str(css);
    out.push('\n');
}

/// Fetches a theme missing at startup without holding up the frame. Phoenix may not redraw
/// when it lands, so links the user adds are fetched in the click instead.
fn fetch_theme(url: String) {
    let _ = std::thread::Builder::new()
        .name("phoenix-theme-fetch".into())
        .spawn(move || {
            download_theme(&url, 20);
        });
}

/// A user-added link is fetched in the click handler, so the redraw that follows the click
/// shows the result; the short cap bounds how long the frame can wait.
const ADD_FETCH_SECS: u32 = 8;

fn add_theme_url(url: &str) {
    let url = url.trim();
    if !valid_theme_link(url) {
        return;
    }
    let root = default_config_root();
    let mut cfg = load_config(&root).unwrap_or_default();
    let mut online = online_themes(&cfg);
    if !online.iter().any(|u| u == url) {
        online.push(url.to_string());
        set_theme_key(&mut cfg, "online", serde_json::json!(online));
        let _ = save_config(&root, &cfg);
    }
    download_theme(url, ADD_FETCH_SECS);
}

/// Vencord's theme links box: every https line is a link, kept in order and deduplicated;
/// links no longer listed are removed with their file.
fn theme_links(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in text.lines().filter(|l| valid_theme_link(l)) {
        let l = match link_mode(l) {
            (Some(m), u) => format!("@{m} {u}"),
            (None, u) => u.to_string(),
        };
        if !out.contains(&l) {
            out.push(l);
        }
    }
    out
}

fn save_theme_links(text: &str) {
    let wanted = theme_links(text);
    let current = online_themes(&load_config(&default_config_root()).unwrap_or_default());
    for url in current.iter().filter(|u| !wanted.contains(u)) {
        remove_theme_url(url);
    }
    for url in wanted.iter().filter(|u| !current.contains(u)) {
        add_theme_url(url);
    }
    let root = default_config_root();
    let mut cfg = load_config(&root).unwrap_or_default();
    if online_themes(&cfg) != wanted {
        set_theme_key(&mut cfg, "online", serde_json::json!(wanted));
        let _ = save_config(&root, &cfg);
    }
}

fn remove_theme_url(url: &str) {
    let root = default_config_root();
    let mut cfg = load_config(&root).unwrap_or_default();
    let name = online_theme_name(url);
    let online: Vec<String> = online_themes(&cfg)
        .into_iter()
        .filter(|u| u != url)
        .collect();
    let enabled: Vec<String> = enabled_themes(&cfg)
        .into_iter()
        .filter(|n| *n != name)
        .collect();
    set_theme_key(&mut cfg, "online", serde_json::json!(online));
    set_theme_key(&mut cfg, "enabled", serde_json::json!(enabled));
    let _ = save_config(&root, &cfg);
    if !online.iter().any(|u| online_theme_name(u) == name) {
        let _ = std::fs::remove_file(themes_dir().join(&name));
    }
}

const QUICKCSS: &str = "quickcss.css";
const QUICKCSS_STARTER: &str = "/* Ashwing QuickCSS */\n";
const ELEMENT_RULES_FILE: &str = "element-rules.css";
const ELEMENT_RULES_STARTER: &str = "\
/* Ashwing Element Rules (per-instance GPUI StyleRefinement overrides)\n\
 * Supported selectors: #element-id, #prefix*, [id=\"...\"], [data-phoenix-id=\"...\"]\n\
 * Supported properties: background-color, color, border-color, border-width,\n\
 *   border-radius, padding, margin, gap, width, height, min-width, max-width,\n\
 *   opacity, display (block|flex|grid|none), visibility (visible|hidden), cursor.\n\
 *\n\
 * Signed-out examples:\n\
 * #login-card { border-radius: 20px; border-width: 1px; border-color: #5865f2; }\n\
 * #win-close { border-radius: 6px; }\n\
 *\n\
 * Logged-in examples:\n\
 * #dm-nitro-row { display: none; }\n\
 * #sidebar-nav { opacity: 0.96; }\n\
 */\n";

fn boolean_toggle_row(row: &Row) -> bool {
    matches!(
        row.target.kind,
        ToggleKind::Plugin | ToggleKind::Theme | ToggleKind::Setting | ToggleKind::PatcherSetting | ToggleKind::PluginUi
    )
}

fn plugin_list_row(row: &Row) -> bool {
    match row.target.kind {
        ToggleKind::Plugin | ToggleKind::PluginUi => true,
        ToggleKind::Action => {
            row.target.id.starts_with("catalog-install:")
                || row.target.id.starts_with("pui:")
        }
        _ => false,
    }
}

/// The plugin whose details page is open instead of the plugin list.
static SELECTED: Mutex<Option<&'static str>> = Mutex::new(None);

fn selected() -> Option<&'static str> {
    SELECTED.lock().ok().and_then(|s| *s)
}

fn pooled_button(id: String, label: &'static str, action: String) -> &'static Button {
    static POOL: OnceLock<Mutex<HashMap<&'static str, usize>>> = OnceLock::new();
    let label = if destructive_action(&action) && pending_confirmation(&action) {
        localized_current("action.confirm")
    } else {
        label
    };
    let key = intern(format!("{id}|{label}|{action}"));
    let id = intern(id);
    let mut pool = POOL.get_or_init(Default::default).lock().unwrap();
    let addr = *pool.entry(key).or_insert_with(|| {
        Box::leak(Box::new(Button {
            id,
            label,
            action: intern(action),
        })) as *const Button as usize
    });
    unsafe { &*(addr as *const Button) }
}

unsafe extern "C" fn handler_drop(_data: *mut [usize; 2]) {}

unsafe extern "C" fn handler_call(data: *const [usize; 2], _a: usize, _b: usize, cx: usize) {
    let [magic, t] = unsafe { *data };
    if magic != HANDLER_MAGIC || t == 0 {
        return;
    }
    let t = unsafe { &*(t as *const ToggleTarget) };
    let _ = std::panic::catch_unwind(|| apply_toggle(t, cx));
}

/// Rust `dyn Fn` vtable: drop, size, align, `call_once`, `call_mut`, `call`.
#[repr(C)]
struct HandlerVTable {
    drop: unsafe extern "C" fn(*mut [usize; 2]),
    size: usize,
    align: usize,
    call_once: unsafe extern "C" fn(*const [usize; 2], usize, usize, usize),
    call_mut: unsafe extern "C" fn(*const [usize; 2], usize, usize, usize),
    call: unsafe extern "C" fn(*const [usize; 2], usize, usize, usize),
}

static HANDLER_VTABLE: HandlerVTable = HandlerVTable {
    drop: handler_drop,
    size: 16,
    align: 8,
    call_once: handler_call,
    call_mut: handler_call,
    call: handler_call,
};

static SPLIT_HANDLER_VTABLE_18: HandlerVTable = HandlerVTable {
    drop: handler_drop,
    size: 0x18,
    align: 8,
    call_once: handler_call,
    call_mut: handler_call,
    call: handler_call,
};

static SPLIT_HANDLER_VTABLE_20: HandlerVTable = HandlerVTable {
    drop: handler_drop,
    size: 0x20,
    align: 8,
    call_once: handler_call,
    call_mut: handler_call,
    call: handler_call,
};

/// Builds `Switch::new(id, checked).label(..).on_change(..)` wrapped in a settings
/// `Section`, exactly like Discord's own `Developer Mode` row.
/// A native `Switch` in a settings `Section`; `labelled` adds the row's label and description.
unsafe fn switch_section(
    b: &Builders,
    app: usize,
    row: &Row,
    out_section: Ptr,
    labelled: bool,
) -> bool {
    unsafe {
        let mut s0 = Slot::new();
        let mut s1 = Slot::new();
        let mut label = Slot::new();
        (b.switch_new)(s0.p(), row.id.as_ptr(), row.id.len(), row.checked);
        if labelled {
            let label_text = localize_legacy_text(row.label);
            (b.shared_from_static)(label.p(), label_text.as_ptr(), label_text.len());
            (b.switch_label)(s1.p(), s0.p(), label.p());
            std::mem::swap(&mut s0, &mut s1);
        }
        if labelled && !row.description.is_empty() {
            let mut doc = Slot::new();
            rich_text(b, localize_legacy_text(row.description), doc.p());
            (b.switch_description)(s1.p(), s0.p(), doc.p());
            std::mem::swap(&mut s0, &mut s1);
        }
        let target = row.target as *const ToggleTarget as usize;
        (b.switch_on_change)(s1.p(), s0.p(), HANDLER_MAGIC, target);
        std::mem::swap(&mut s0, &mut s1);
        // Swap the boxed closure's vtable for ours once its contents prove it is ours.
        let rc = *(s0.p().add(b.handler_offset) as *const *mut usize);
        if rc.is_null()
            || *rc != 1
            || *rc.add(1) != 1
            || *rc.add(2) != HANDLER_MAGIC
            || *rc.add(3) != target
        {
            return false;
        }
        *(s0.p().add(b.handler_offset + 8) as *mut usize) =
            &HANDLER_VTABLE as *const HandlerVTable as usize;
        let mut el = Slot::new();
        (b.switch_into_element)(el.p(), s0.p());
        (b.section)(out_section, row.id.as_ptr(), row.id.len(), el.p(), app);
        true
    }
}

/// Markdown rendered by Discord's intl formatter. The key is ours and never in the
/// catalogue, so the formatter falls back to the source text.
unsafe fn rich_text(b: &Builders, text: &'static str, out: Ptr) {
    const KEY: &str = "PHOENIX_PATCHER_TEXT";
    let text = localize_legacy_text(text);
    let fallback = [text.as_ptr() as usize, text.len(), 1, 0];
    unsafe { (b.intl_format)(out, KEY.as_ptr(), KEY.len(), 0, &fallback, 8, 0) };
}

/// `TextButton::new(id, label)` with our click handler, as an `Rc<dyn Fn>` allocated
/// by Discord's own allocator so Discord can drop it.
unsafe fn text_button(b: &Builders, btn: &Button, out: Ptr) -> bool {
    unsafe {
        let label = localize_legacy_text(btn.label);
        (b.text_button_new)(out, btn.id.as_ptr(), btn.id.len(), label.as_ptr(), label.len());
        let slot = out.add(b.button_handler_offset) as *mut usize;
        if *slot != 0 {
            return false;
        }
        let rc = (b.alloc)(8, 0x20);
        if rc.is_null() {
            return false;
        }
        let t = target(ToggleKind::Action, btn.action) as *const ToggleTarget as usize;
        rc.write(1);
        rc.add(1).write(1);
        rc.add(2).write(HANDLER_MAGIC);
        rc.add(3).write(t);
        *slot = rc as usize;
        *slot.add(1) = &HANDLER_VTABLE as *const HandlerVTable as usize;
        true
    }
}

/// `Button::new(id, label).on_click(..)`, Mana's filled button, with the same handler.
unsafe fn filled_button(b: &Builders, f: &FillButton, btn: &Button, wide: bool, out: Ptr) -> bool {
    unsafe {
        let mut label = Slot::new();
        let label_text = localize_legacy_text(btn.label);
        (b.shared_from_static)(label.p(), label_text.as_ptr(), label_text.len());
        (f.new)(out, btn.id.as_ptr(), btn.id.len(), label.p());
        let slot = out.add(f.handler_offset) as *mut usize;
        if *slot != 0 {
            return false;
        }
        if let (Some(off), Some((name, only))) = (f.icon_offset, icon(btn, &f.icons)) {
            let p = out.add(off) as *mut u16;
            if let (0xffff, Some(&v)) = (p.read_unaligned(), f.icons.get(name)) {
                p.write_unaligned(v);
                if let (true, Some(o)) = (only, f.icon_only_offset) {
                    if *out.add(o) == 0 {
                        *out.add(o) = 1;
                    }
                }
            }
        }
        if let (true, Some(off)) = (wide, f.full_width_offset) {
            if *out.add(off) == 0 {
                *out.add(off) = 1;
            }
        }
        if let (Some(off), Some(v)) = (f.variant_offset, variant(btn.action)) {
            if *out.add(off) == 0 {
                *out.add(off) = v;
            }
        }
        let rc = (b.alloc)(8, 0x20);
        if rc.is_null() {
            return false;
        }
        let t = target(ToggleKind::Action, btn.action) as *const ToggleTarget as usize;
        rc.write(1);
        rc.add(1).write(1);
        rc.add(2).write(HANDLER_MAGIC);
        rc.add(3).write(t);
        *slot = rc as usize;
        *slot.add(1) = &HANDLER_VTABLE as *const HandlerVTable as usize;
        true
    }
}

/// A row of `TextButton`s wrapped in a settings `Section`, like Vencord's Quick Actions.
unsafe fn button_section(
    b: &Builders,
    app: usize,
    id: &'static str,
    buttons: &[Button],
    out: Ptr,
) -> bool {
    unsafe {
        let mut d0 = Slot::new();
        let mut d1 = Slot::new();
        (b.div_new)(d0.p(), b.loc);
        (b.div_flex)(d1.p(), d0.p());
        (b.div_items_center)(d0.p(), d1.p());
        (b.div_gap)(d1.p(), d0.p(), (b.spacing)(24));
        let (mut cur, mut next) = (d1, d0);
        for btn in buttons {
            let mut bt = Slot::new();
            if !text_button(b, btn, bt.p()) {
                std::mem::forget(cur);
                std::mem::forget(bt);
                return false;
            }
            (b.div_child_text_button)(next.p(), cur.p(), bt.p());
            std::mem::swap(&mut cur, &mut next);
        }
        (b.section)(out, id.as_ptr(), id.len(), cur.p(), app);
        true
    }
}

/// Text literal tag of the content enum `Text::new` takes, seen on Discord's own
/// `Text::new(style, "•")` calls.
const TEXT_LITERAL: usize = 0x18;

/// Longest text the content enum stores inline, with its length in the tag byte.
const TEXT_INLINE_MAX: usize = 23;
/// Interned dynamic strings are never freed, so cap how many a session can add.
const DYNAMIC_INTERN_CAP: usize = 2048;

fn static_content(text: &'static str) -> [usize; 3] {
    [TEXT_LITERAL, text.as_ptr() as usize, text.len()]
}

/// Content for text that changes at runtime: inline when short, otherwise interned while
/// the cap allows, otherwise cut to the inline size.
fn dynamic_content(text: &str) -> [usize; 3] {
    if text.len() > TEXT_INLINE_MAX {
        if let Some(s) = intern_bounded(text) {
            return static_content(s);
        }
    }
    let mut end = text.len().min(TEXT_INLINE_MAX);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut buf = [0u8; 24];
    buf[0] = end as u8;
    buf[1..1 + end].copy_from_slice(&text.as_bytes()[..end]);
    let mut words = [0usize; 3];
    for (i, w) in words.iter_mut().enumerate() {
        *w = usize::from_ne_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap());
    }
    words
}

pub(crate) fn intern_bounded(s: &str) -> Option<&'static str> {
    static POOL: OnceLock<Mutex<HashMap<String, &'static str>>> = OnceLock::new();
    let mut pool = POOL.get_or_init(Default::default).lock().ok()?;
    if let Some(v) = pool.get(s) {
        return Some(v);
    }
    if pool.len() >= DYNAMIC_INTERN_CAP {
        return None;
    }
    let leaked: &'static str = Box::leak(s.to_owned().into_boxed_str());
    pool.insert(s.to_owned(), leaked);
    Some(leaked)
}

/// Runtime state for the patcher sections, refreshed off the UI thread so a busy
/// QuickJS runtime never stalls a frame.
#[derive(Default)]
struct Snapshot {
    status: Option<phoenix_plugin_runtime::HostStatus>,
    proxy_addr: String,
    logs: Vec<String>,
    plugins: Vec<phoenix_plugin_runtime::PluginStatus>,
    commands: Vec<phoenix_plugin_runtime::commands::CommandInfo>,
}

fn snapshot() -> &'static Mutex<Snapshot> {
    static SNAP: OnceLock<Mutex<Snapshot>> = OnceLock::new();
    SNAP.get_or_init(Default::default)
}

pub(crate) fn host_status_snapshot() -> Option<phoenix_plugin_runtime::HostStatus> {
    snapshot().lock().ok().and_then(|s| s.status.clone())
}

pub(crate) fn plugin_status_snapshot() -> Vec<phoenix_plugin_runtime::PluginStatus> {
    snapshot().lock().map(|s| s.plugins.clone()).unwrap_or_default()
}

fn command_snapshot() -> Vec<phoenix_plugin_runtime::commands::CommandInfo> {
    snapshot().lock().map(|s| s.commands.clone()).unwrap_or_default()
}

fn command_usage(command: &phoenix_plugin_runtime::commands::CommandInfo) -> String {
    if command
        .subcommands
        .as_ref()
        .and_then(|items| items.as_array())
        .is_some_and(|items| !items.is_empty())
    {
        return "<subcommand>".to_string();
    }
    let Some(options) = command.options.as_ref().and_then(|items| items.as_array()) else {
        return String::new();
    };
    options
        .iter()
        .filter_map(|option| {
            let name = option.get("name").and_then(|value| value.as_str())?;
            if option.get("required").and_then(|value| value.as_bool()) == Some(true) {
                Some(format!("<{name}>"))
            } else {
                Some(format!("[{name}]"))
            }
        })
        .take(4)
        .collect::<Vec<_>>()
        .join(" ")
}

static RUNTIME: std::sync::OnceLock<phoenix_plugin_runtime::RuntimeHandle> =
    std::sync::OnceLock::new();

fn push_runtime_log(line: String) {
    if let Some(h) = RUNTIME.get() {
        h.push_log(line);
    }
}

fn dispatch_plugin_topic(topic: String, payload: serde_json::Value) {
    let Some(h) = RUNTIME.get() else {
        return;
    };
    let h = h.clone();
    let _ = std::thread::Builder::new()
        .name("phoenix-ui-event".into())
        .spawn(move || {
            if let Err(err) = h.dispatch(topic.clone(), payload) {
                h.push_log(format!("[runtime] event '{topic}' failed: {err}"));
            }
        });
}

fn dispatch_plugin_ui(plugin: &str, key: &str, payload: serde_json::Value) {
    dispatch_plugin_topic(format!("ui:{plugin}:{key}"), payload);
}

fn cycle_plugin_ui_select(dir: &std::path::Path, key: &str) -> Option<String> {
    let mut rows = plugin_ui_rows(dir);
    let mut selected = None;
    for row in rows.iter_mut() {
        if row.get("key").and_then(|k| k.as_str()) != Some(key) {
            continue;
        }
        let values: Vec<String> = row
            .get("options")
            .and_then(|v| v.as_array())
            .map(|options| {
                options
                    .iter()
                    .filter_map(|option| option.get("value").and_then(|v| v.as_str()).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if values.is_empty() {
            return None;
        }
        let current = row
            .get("value")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let next = values
            .iter()
            .position(|value| value == current)
            .map(|index| values[(index + 1) % values.len()].clone())
            .unwrap_or_else(|| values[0].clone());
        row["value"] = serde_json::Value::String(next.clone());
        selected = Some(next);
    }
    if selected.is_some() {
        write_plugin_ui_rows(dir, &rows);
    }
    selected
}

/// Rows a plugin contributed through `phoenix.ui`, persisted by the runtime in
/// `plugins/<id>/ui.json` as a JSON array.
fn plugin_ui_rows(dir: &std::path::Path) -> Vec<serde_json::Value> {
    let raw = std::fs::read_to_string(dir.join("ui.json")).unwrap_or_default();
    match serde_json::from_str::<serde_json::Value>(&raw) {
        Ok(serde_json::Value::Array(rows)) => rows,
        _ => Vec::new(),
    }
}

fn write_plugin_ui_rows(dir: &std::path::Path, rows: &[serde_json::Value]) {
    if let Ok(raw) = serde_json::to_string_pretty(&serde_json::Value::Array(rows.to_vec())) {
        let _ = std::fs::write(dir.join("ui.json"), raw);
    }
}

fn start_auto_cloud_sync() {
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("phoenix-cloud-autosync".into())
        .spawn(|| {
            std::thread::sleep(Duration::from_secs(20));
            loop {
                let root = default_config_root();
                let cfg = load_config(&root).unwrap_or_default();
                if cloud_auto_sync_enabled(&cfg) {
                    let token = phoenix_updater::resolve_token(&root);
                    if let Some(token) = token.as_deref() {
                        match phoenix_cloud::merge(&root, Some(token)) {
                            Ok(state) => {
                                phoenix_cloud::store_state(&root, &state);
                                mark_dirty();
                            }
                            Err(err) => {
                                let detail = err.to_string();
                                let state = phoenix_cloud::CloudState {
                                    phase: "error".into(),
                                    detail: detail.clone(),
                                    ..phoenix_cloud::load_state(&root)
                                };
                                phoenix_cloud::store_state(&root, &state);
                                notify(
                                    phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                                    "cloud",
                                    "Automatic cloud sync failed",
                                    &detail,
                                );
                                mark_dirty();
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_secs(15 * 60));
                } else {
                    std::thread::sleep(Duration::from_secs(60));
                }
            }
        });
}

fn maybe_auto_backup() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::AcqRel) {
        return;
    }
    let root = default_config_root();
    let cfg = load_config(&root).unwrap_or_default();
    if !backup_auto_export_enabled(&cfg) {
        return;
    }
    std::thread::spawn(|| {
        let root = default_config_root();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let fresh = phoenix_plugin_runtime::backup::latest_backup(&root)
            .and_then(|path| phoenix_plugin_runtime::backup::read_archive(&path).ok())
            .is_some_and(|archive| now.saturating_sub(archive.created_at) < 24 * 60 * 60);
        if fresh {
            return;
        }
        match phoenix_plugin_runtime::backup::export_backup(&root, phoenix_plugin_runtime::backup::BackupOptions::default()) {
            Ok(path) => {
                let pruned = phoenix_plugin_runtime::backup::prune_backups(&root, 10);
                notify(
                    phoenix_plugin_runtime::notifications::NotificationSeverity::Success,
                    "backup",
                    "Automatic backup written",
                    &format!("{}; {pruned} old archives pruned.", path.display()),
                );
            }
            Err(err) => notify(
                phoenix_plugin_runtime::notifications::NotificationSeverity::Error,
                "backup",
                "Automatic backup failed",
                &err.to_string(),
            ),
        }
    });
}

pub fn attach_runtime(handle: phoenix_plugin_runtime::RuntimeHandle) {
    clear_restart_needed(&default_config_root());
    start_auto_cloud_sync();
    maybe_auto_update_check();
    maybe_auto_catalog_fetch();
    maybe_auto_backup();
    let _ = RUNTIME.set(handle.clone());
    let _ = std::thread::Builder::new()
        .name("phoenix-ui-snapshot".into())
        .spawn(move || {
            loop {
                let next = Snapshot {
                    status: handle.status().ok(),
                    proxy_addr: handle.proxy_addr().to_string(),
                    logs: handle.recent_logs().unwrap_or_default(),
                    plugins: handle.plugins_summary().unwrap_or_default(),
                    commands: handle.commands().unwrap_or_default(),
                };
                if let Ok(mut s) = snapshot().lock() {
                    *s = next;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        });
}

/// `Text::new(style, text).into_any_element()`.
unsafe fn text_element(b: &Builders, text: &'static str, style: u16, out: Ptr) {
    unsafe { content_element(b, &static_content(localize_legacy_text(text)), style, out) };
}

unsafe fn content_element(b: &Builders, content: &[usize; 3], style: u16, out: Ptr) {
    let mut t = Slot::new();
    unsafe {
        (b.text_new)(t.p(), style, content, b.loc);
        (b.text_into_any)(out, t.p(), b.loc);
    }
}

// `Text` styles: display, heading-lg, body and body-strong.
const STYLE_BANNER: u16 = 29;
const STYLE_HEADING: u16 = 9;
const STYLE_BODY: u16 = 15;
const STYLE_STAT: u16 = 7;

/// Builds a page column one child at a time; each `Div::child` consumes the previous `Div`.
struct Column<'a> {
    b: &'a Builders,
    cur: Box<Slot>,
    next: Box<Slot>,
}

impl<'a> Column<'a> {
    unsafe fn new(b: &'a Builders, gap: u8) -> Self {
        let (mut d0, mut d1) = (Slot::new(), Slot::new());
        unsafe {
            (b.div_new)(d0.p(), b.loc);
            (b.div_flex)(d1.p(), d0.p());
            (b.div_flex_col)(d0.p(), d1.p());
            (b.div_gap)(d1.p(), d0.p(), (b.spacing)(gap));
        }
        Column {
            b,
            cur: d1,
            next: d0,
        }
    }

    /// A flex column or row with a gap in pixels.
    unsafe fn flex(b: &'a Builders, row: bool, gap: f32) -> Self {
        let (mut d0, mut d1) = (Slot::new(), Slot::new());
        unsafe {
            (b.div_new)(d0.p(), b.loc);
            (b.div_flex)(d1.p(), d0.p());
            if !row {
                (b.div_flex_col)(d0.p(), d1.p());
                std::mem::swap(&mut d0, &mut d1);
            }
            if gap > 0.0 {
                (b.div_gap)(d0.p(), d1.p(), gap);
                std::mem::swap(&mut d0, &mut d1);
            }
        }
        Column {
            b,
            cur: d1,
            next: d0,
        }
    }

    unsafe fn push(&mut self, el: Ptr) {
        unsafe { (self.b.div_child_section)(self.next.p(), self.cur.p(), el) };
        std::mem::swap(&mut self.cur, &mut self.next);
    }

    unsafe fn text(&mut self, text: &'static str, style: u16) {
        let mut el = Slot::new();
        unsafe {
            text_element(self.b, text, style, el.p());
            self.push(el.p());
        }
    }

    unsafe fn dyn_text(&mut self, text: &str, style: u16) {
        let mut el = Slot::new();
        unsafe {
            let key = legacy_text_key(text);
            let content = if key.is_empty() {
                dynamic_content(text)
            } else {
                dynamic_content(localized_current(key))
            };
            content_element(self.b, &content, style, el.p());
            self.push(el.p());
        }
    }

    unsafe fn buttons(&mut self, app: usize, id: &'static str, buttons: &[Button]) -> bool {
        let mut sec = Slot::new();
        unsafe {
            if !button_section(self.b, app, id, buttons, sec.p()) {
                return false;
            }
            self.push(sec.p());
        }
        true
    }

    /// Applies one by-value `Div` style setter `f(out, self)`.
    unsafe fn style(&mut self, f: impl FnOnce(Ptr, Ptr)) {
        f(self.next.p(), self.cur.p());
        std::mem::swap(&mut self.cur, &mut self.next);
    }

    unsafe fn paint(&mut self, s: &Style, color: &'static Hsla, radius: f32, pad: f32) {
        unsafe {
            self.style(|o, i| {
                (s.bg)(o, i, color);
            });
            if radius > 0.0 {
                self.style(|o, i| {
                    (s.rounded)(o, i, radius);
                });
            }
            if pad > 0.0 {
                self.style(|o, i| {
                    (s.padding)(o, i, pad);
                });
            }
        }
    }

    unsafe fn set(&mut self, f: UnitSetter) {
        unsafe {
            self.style(|o, i| {
                f(o, i);
            })
        }
    }

    unsafe fn set_px(&mut self, f: F32Setter, px: f32) {
        unsafe {
            self.style(|o, i| {
                f(o, i, px);
            })
        }
    }

    unsafe fn text_button(&mut self, btn: &Button) -> bool {
        let mut bt = Slot::new();
        unsafe {
            if !text_button(self.b, btn, bt.p()) {
                std::mem::forget(bt);
                return false;
            }
            (self.b.div_child_text_button)(self.next.p(), self.cur.p(), bt.p());
        }
        std::mem::swap(&mut self.cur, &mut self.next);
        true
    }

    unsafe fn filled_button(&mut self, f: &FillButton, btn: &Button, wide: bool) -> bool {
        let mut bt = Slot::new();
        unsafe {
            if !filled_button(self.b, f, btn, wide, bt.p()) {
                std::mem::forget(bt);
                return false;
            }
            (f.div_child)(self.next.p(), self.cur.p(), bt.p());
        }
        std::mem::swap(&mut self.cur, &mut self.next);
        true
    }

    /// One action button: Mana's filled `Button` when found, else a painted chip around a
    /// `TextButton`. `grow` shares the row width equally between the buttons.
    unsafe fn pill(b: &'a Builders, s: &Style, btn: &Button, grow: bool, pad: f32) -> Option<Self> {
        unsafe {
            let mut pill = Column::flex(b, true, 0.0);
            if grow {
                pill.set(s.flex_1);
            }
            let ok = match &b.fill {
                Some(f) => {
                    if grow {
                        pill.set(s.w_full);
                    }
                    pill.filled_button(f, btn, grow)
                }
                None => {
                    pill.paint(s, &styled::BORDER, 8.0, pad);
                    pill.text_button(btn)
                }
            };
            if !ok {
                pill.abandon();
                return None;
            }
            Some(pill)
        }
    }

    /// Wraps `inner` in a settings `Section`, which is where Discord's own buttons live.
    unsafe fn section(&mut self, app: usize, id: &'static str, inner: Column) {
        let mut sec = Slot::new();
        let mut inner = inner;
        unsafe {
            (self.b.section)(sec.p(), id.as_ptr(), id.len(), inner.cur.p(), app);
            std::mem::forget(inner);
            self.push(sec.p());
        }
    }

    /// Moves `group` into this column as one child.
    unsafe fn group(&mut self, mut group: Column) {
        let mut el = Slot::new();
        unsafe {
            (self.b.div_into_any)(el.p() as *mut c_void, group.cur.p());
            std::mem::forget(group);
            self.push(el.p());
        }
    }

    /// A half-built element cannot be dropped safely; leaking it keeps the frame valid
    /// and the fallback takes over on the next render.
    fn abandon(self) {
        std::mem::forget(self);
    }
}

const STYLE_SMALL: u16 = 12;
const STYLE_MONO: u16 = 36;
const LIVE_LOG_LINES: usize = 8;

/// Runtime, Network and Live Logs, like the status tabs of Vencord-style mods.
unsafe fn patcher_sections(b: &Builders, col: &mut Column) {
    let snap = snapshot().try_lock();
    let snap = snap.as_deref().ok();
    let status = snap.and_then(|s| s.status.as_ref());
    unsafe {
        let mut g = Column::new(b, 4);
        g.text("Runtime", STYLE_HEADING);
        match status {
            Some(st) => {
                g.dyn_text(&format!("PID {}", st.pid), STYLE_BODY);
                g.dyn_text(
                    &format!("{}/{} plugins loaded", st.loaded_plugins, st.total_plugins),
                    STYLE_BODY,
                );
                g.dyn_text(&format!("IPC {}", st.ipc_addr), STYLE_BODY);
            }
            None => g.text("The plugin runtime is not attached.", STYLE_BODY),
        }
        col.group(g);

        let mut g = Column::new(b, 4);
        g.text("Network", STYLE_HEADING);
        if let Some(s) = snap {
            g.dyn_text(&format!("Proxy {}", s.proxy_addr), STYLE_BODY);
        }
        if let Some(st) = status {
            let mut counts: Vec<_> = st.event_counts.iter().collect();
            counts.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            if counts.is_empty() {
                g.text("No events yet.", STYLE_BODY);
            }
            for (topic, n) in counts.into_iter().take(8) {
                g.dyn_text(&format!("{n} × {topic}"), STYLE_SMALL);
            }
        }
        col.group(g);

        let mut g = Column::new(b, 4);
        g.text("Live Logs", STYLE_HEADING);
        let logs = snap.map(|s| s.logs.as_slice()).unwrap_or_default();
        if logs.is_empty() {
            g.text("No log lines yet.", STYLE_BODY);
        }
        for line in logs.iter().rev().take(LIVE_LOG_LINES).rev() {
            g.dyn_text(line, STYLE_MONO);
        }
        col.group(g);
    }
}

/// # Safety
/// `ctx` must come from the hooked renderer call on Discord's UI thread.
pub unsafe fn render_page(ctx: &PageCtx) -> Option<*mut c_void> {
    refresh_ui_language();
    let b = builders()?;
    if ctx.cx < 0x10000 {
        return None;
    }
    if let Some(s) = b.style.as_ref() {
        return unsafe { styled::render(ctx, b, s) };
    }
    if ctx.page == PATCHER_PAGE {
        return None;
    }
    let plugins = ctx.page == PLUGINS_PAGE;
    let rows = rows(ctx.page);
    let on = rows.iter().filter(|r| r.checked).count();
    let (noun, actions, list_title, list_hint, empty) = if plugins {
        (
            "plugins",
            PLUGIN_ACTIONS,
            sidebar_title(sidebar::PLUGINS),
            "Toggling a plugin saves it and hot-reloads the QuickJS runtime.",
            "No plugins in ~/.config/phoenix-patcher/plugins yet.",
        )
    } else {
        (
            "themes",
            THEME_ACTIONS,
            sidebar_title(sidebar::THEMES),
            "CSS themes from ~/.config/phoenix-patcher/themes.",
            "No themes yet. Create a starter theme to begin.",
        )
    };
    let noun = if rows.len() == 1 {
        noun.trim_end_matches('s')
    } else {
        noun
    };
    let stats = intern(format!(
        "{} {noun} · {on} enabled · {} disabled",
        rows.len(),
        rows.len() - on
    ));
    unsafe {
        let app = *(ctx.cx as *const usize);
        let mut col = Column::new(b, 32);
        let mut g = Column::new(b, 4);
        g.text(localized_current("app.title"), STYLE_BANNER);
        g.text("Clean-room mod loader for Discord Phoenix.", STYLE_BODY);
        g.text(stats, STYLE_STAT);
        col.group(g);

        let mut g = Column::new(b, 12);
        g.text("Quick Actions", STYLE_HEADING);
        if !g.buttons(app, "phoenix-quick-actions", actions) {
            g.abandon();
            col.abandon();
            return None;
        }
        col.group(g);

        let mut g = Column::new(b, 8);
        g.text(list_title, STYLE_HEADING);
        g.text(list_hint, STYLE_BODY);
        if rows.is_empty() {
            g.text(empty, STYLE_BODY);
        }
        for row in &rows {
            let mut sec = Slot::new();
            if !switch_section(b, app, row, sec.p(), true) {
                g.abandon();
                col.abandon();
                return None;
            }
            g.push(sec.p());
        }
        col.group(g);

        if !plugins {
            let mut g = Column::new(b, 12);
            g.text(sidebar_title(sidebar::BACKUP), STYLE_HEADING);
            g.text(
                "Export writes a versioned verified archive; import restores the latest archive after writing a pre-restore safety backup.",
                STYLE_BODY,
            );
            if !g.buttons(app, "phoenix-backup-actions", BACKUP_ACTIONS) {
                g.abandon();
                col.abandon();
                return None;
            }
            col.group(g);
            patcher_sections(b, &mut col);
        }
        Some((b.div_into_any)(ctx.sret, col.cur.p()))
    }
}

/// The Equicord-style layout: cards, stat cards, chip buttons and a two-column grid,
/// with Phoenix's ember accent.
mod styled {
    //! The Vencord settings layout, measured from Vencord's own pages: 696px column,
    //! 8px-radius cards with a 1px border, 16px card padding, two 340px plugin columns.
    use super::*;

    static CARD: Hsla = [0.6667, 0.0649, 0.151, 1.0];
    pub(super) static BORDER: Hsla = [0.6667, 0.0476, 0.2059, 1.0];
    static FIELD: Hsla = [0.6667, 0.0667, 0.1176, 1.0];
    static FIELD_BORDER: Hsla = [0.6667, 0.0459, 0.2137, 1.0];
    static BORDER_FOCUS: Hsla = [0.6526, 0.8556, 0.6471, 1.0];
    static WARN: Hsla = [0.1, 0.1852, 0.1588, 1.0];
    static WARN_BORDER: Hsla = [0.1081, 0.6741, 0.2647, 1.0];
    static CLEAR: Hsla = [0.0, 0.0, 0.0, 0.0];

    /// 16px semibold, 16px medium, 16px regular, 14px regular, 12px regular.
    const H4: u16 = 20;
    const H5: u16 = 19;
    const BODY: u16 = 18;
    const SMALL: u16 = 15;
    const TINY: u16 = 12;
    const SEARCH_HINT: u16 = 18;

    const fn btn(id: &'static str, label: &'static str, action: &'static str) -> Button {
        Button { id, label, action }
    }

    const PLUGIN_ACTIONS: &[Button] = &[
        btn("phx-pm-reload", "Reload Plugins", "reload"),
        btn("phx-pm-folder", "Open Plugins Folder", "open-plugins"),
        btn("phx-pm-enable", "Enable All", "enable-all"),
        btn("phx-pm-disable", "Disable All", "disable-all"),
    ];
    const THEME_TABS: &[(Button, u8)] = &[
        (
            btn("phx-tab-local", "Local Themes", "theme-tab-local"),
            THEME_TAB_LOCAL,
        ),
        (
            btn("phx-tab-online", "Online Themes", "theme-tab-online"),
            THEME_TAB_ONLINE,
        ),
        (
            btn("phx-tab-rules", "Element Rules", "theme-tab-rules"),
            THEME_TAB_RULES,
        ),
    ];
    const ELEMENT_RULE_ACTIONS: &[Button] = &[
        btn("phx-er-open", "Open Element Rules File", "element-rules-file"),
        btn("phx-er-reload", "Reload Rules Live", "element-rules-reload"),
        btn("phx-er-starter", "Write Starter Rules", "element-rules-starter"),
    ];
    const FIND_THEMES: &[Button] = &[
        btn(
            "phx-find-bd",
            "BetterDiscord theme list",
            "open-url:https://betterdiscord.app/themes",
        ),
        btn(
            "phx-find-gh",
            "GitHub",
            "open-url:https://github.com/search?q=discord+theme",
        ),
    ];
    const FILTERS: &[(Button, u8)] = &[
        (btn("phx-f-all", "Show All", "filter-all"), FILTER_ALL),
        (btn("phx-f-on", "Show Enabled", "filter-on"), FILTER_ON),
        (btn("phx-f-off", "Show Disabled", "filter-off"), FILTER_OFF),
    ];
    const THEME_ACTIONS: &[Button] = &[
        btn("phx-tm-folder", "Open Themes Folder", "open-themes"),
        btn("phx-tm-import-open", "Open Import Folder", "theme-import-open"),
        btn("phx-tm-import-scan", "Import Theme Folder", "theme-import-scan"),
        btn("phx-tm-load", "Load missing Themes", "load-themes"),
        btn("phx-tm-quickcss", "Edit QuickCSS", "quickcss"),
    ];
    /// A card is two nested boxes: `Div` has no border-colour setter, so the outer box
    /// painted in the border colour shows 1px around the inner one.
    struct Card<'a> {
        outer: Column<'a>,
        inner: Column<'a>,
    }

    impl<'a> Card<'a> {
        unsafe fn new(
            b: &'a Builders,
            s: &Style,
            fill: &'static Hsla,
            border: &'static Hsla,
            pad: f32,
            gap: f32,
            row: bool,
        ) -> Self {
            unsafe {
                let mut outer = Column::flex(b, false, 0.0);
                outer.paint(s, border, 8.0, 1.0);
                let mut inner = Column::flex(b, row, gap);
                // Fill the outer box when a taller sibling stretches the card.
                inner.set(s.flex_1);
                inner.paint(s, fill, 7.0, pad);
                Card { outer, inner }
            }
        }

        unsafe fn done(mut self) -> Column<'a> {
            unsafe { self.outer.group(self.inner) };
            self.outer
        }

        fn abandon(self) {
            self.inner.abandon();
            self.outer.abandon();
        }
    }

    unsafe fn card<'a>(b: &'a Builders, s: &Style, gap: f32) -> Card<'a> {
        unsafe { Card::new(b, s, &CARD, &BORDER, 16.0, gap, false) }
    }

    /// Vencord's quick-action card: 8px padding around a grid of equal-width pills.
    unsafe fn actions(
        b: &Builders,
        s: &Style,
        app: usize,
        id: &'static str,
        into: &mut Column,
        buttons: &[Button],
    ) -> bool {
        unsafe { quick_actions(b, s, app, id, into, buttons, buttons.len().max(1)) }
    }

    unsafe fn quick_actions(
        b: &Builders,
        s: &Style,
        app: usize,
        id: &'static str,
        into: &mut Column,
        buttons: &[Button],
        cols: usize,
    ) -> bool {
        unsafe {
            let mut c = Card::new(b, s, &CARD, &BORDER, 8.0, 0.0, false);
            let mut grid = Column::flex(b, false, 8.0);
            for line in buttons.chunks(cols) {
                let mut row = Column::flex(b, true, 8.0);
                for btn in line {
                    let btn = if destructive_action(btn.action) && pending_confirmation(btn.action) {
                        pooled_button(
                            format!("{}-confirm", btn.id),
                            localized_current("action.confirm"),
                            btn.action.to_string(),
                        )
                    } else {
                        btn
                    };
                    let Some(pill) = Column::pill(b, s, btn, true, 10.0) else {
                        row.abandon();
                        grid.abandon();
                        c.abandon();
                        return false;
                    };
                    row.group(pill);
                }
                for _ in line.len()..cols {
                    let mut empty = Column::flex(b, true, 0.0);
                    empty.set(s.flex_1);
                    row.group(empty);
                }
                grid.group(row);
            }
            c.inner.section(app, id, grid);
            into.group(c.done());
            true
        }
    }

    /// Vencord's `Divider`. Padding under 1px lays out as nothing, so the rule is 2px
    /// in the darker card colour, which reads like Vencord's 1px border line.
    unsafe fn divider(b: &Builders, s: &Style, into: &mut Column) {
        unsafe {
            let mut d = Column::flex(b, false, 0.0);
            d.set(s.w_full);
            d.paint(s, &CARD, 0.0, 1.0);
            into.group(d);
        }
    }

    /// Discord's brand `TabBar`: the labels with a 2px underline under the active one,
    /// over a 1px rule.
    unsafe fn tab_bar(
        b: &Builders,
        s: &Style,
        app: usize,
        into: &mut Column,
        tabs: &[(Button, u8)],
        active: u8,
    ) -> bool {
        unsafe {
            let mut bar = Column::flex(b, false, 0.0);
            let mut row = Column::flex(b, true, 32.0);
            for (tab, id) in tabs {
                let mut item = Column::flex(b, false, 14.0);
                if !item.text_button(tab) {
                    item.abandon();
                    row.abandon();
                    bar.abandon();
                    return false;
                }
                let mut line = Column::flex(b, false, 0.0);
                line.set(s.w_full);
                line.paint(
                    s,
                    if *id == active { &BORDER_FOCUS } else { &CLEAR },
                    1.0,
                    1.0,
                );
                item.group(line);
                row.group(item);
            }
            bar.section(app, "phx-theme-tabs", row);
            divider(b, s, &mut bar);
            into.group(bar);
            true
        }
    }

    const SEARCH_FOCUS_BTN: Button = btn("phx-search-go", "Search", "search-focus");
    const SEARCH_DONE_BTN: Button = btn("phx-search-done", "Done", "search-done");
    const SEARCH_CLEAR_BTN: Button = btn("phx-search-clear", "Clear", "search-clear");

    /// Vencord's search box: the query in the native `Text`, with a link that takes focus.
    unsafe fn search(b: &Builders, s: &Style, app: usize, into: &mut Column) -> bool {
        let query = search_query();
        let focused = search_focused();
        unsafe {
            let mut c = Card::new(
                b,
                s,
                &FIELD,
                if focused {
                    &BORDER_FOCUS
                } else {
                    &FIELD_BORDER
                },
                10.0,
                8.0,
                true,
            );
            c.inner.set(b.div_items_center);
            let mut t = Column::flex(b, false, 0.0);
            t.set(s.flex_1);
            match (query.is_empty(), focused) {
                (true, false) => t.text("Search for a plugin...", SEARCH_HINT),
                (true, true) => t.text("|", BODY),
                (false, false) => t.dyn_text(&query, BODY),
                (false, true) => t.dyn_text(&format!("{query}|"), BODY),
            }
            c.inner.group(t);
            let link = match (focused, query.is_empty()) {
                (true, _) => &SEARCH_DONE_BTN,
                (false, true) => &SEARCH_FOCUS_BTN,
                (false, false) => &SEARCH_CLEAR_BTN,
            };
            let mut l = Column::flex(b, true, 0.0);
            if !l.text_button(link) {
                l.abandon();
                c.abandon();
                return false;
            }
            c.inner.section(app, "phx-plugin-search", l);
            into.group(c.done());
            true
        }
    }

    const EDIT_SAVE_BTN: Button = btn("phx-edit-save", "Save", "edit-save");
    const URL_FOCUS_BTN: Button = btn("phx-url-focus", "Edit", "theme-url-focus");
    const URL_ADD_BTN: Button = btn("phx-url-add", "Save", "theme-url-add");

    /// Vencord's "Online Themes" text area (10 rows), then one row per saved link with its
    /// download state.
    unsafe fn online_themes_section(
        b: &Builders,
        s: &Style,
        app: usize,
        into: &mut Column,
    ) -> bool {
        const ROWS: usize = 10;
        let cfg = load_config(&default_config_root()).unwrap_or_default();
        let urls = online_themes(&cfg);
        let editing = focused() == Some(Field::ThemeUrl);
        let text = if editing {
            draft()
        } else {
            urls.iter().map(|u| format!("{u}\n")).collect()
        };
        unsafe {
            let mut g = Column::flex(b, false, 8.0);
            let mut head = Column::flex(b, true, 8.0);
            head.set(b.div_items_center);
            let mut h = Column::flex(b, false, 0.0);
            h.set(s.flex_1);
            h.text("Online Themes", H5);
            head.group(h);
            {
                let mut l = Column::flex(b, true, 0.0);
                if !l.text_button(if editing {
                    &URL_ADD_BTN
                } else {
                    &URL_FOCUS_BTN
                }) {
                    l.abandon();
                    head.abandon();
                    g.abandon();
                    return false;
                }
                head.section(app, "phx-theme-url", l);
            }
            g.group(head);
            {
                let mut c = Card::new(
                    b,
                    s,
                    &FIELD,
                    if editing {
                        &BORDER_FOCUS
                    } else {
                        &FIELD_BORDER
                    },
                    10.0,
                    2.0,
                    false,
                );
                let mut lines: Vec<&str> = text.split('\n').collect();
                if lines.last() == Some(&"") && !editing {
                    lines.pop();
                }
                if text.is_empty() && !editing {
                    c.inner.text("Enter Theme Links...", SEARCH_HINT);
                } else {
                    let last = lines.len().saturating_sub(1);
                    for (i, line) in lines.iter().enumerate() {
                        if editing && i == last {
                            c.inner.dyn_text(&format!("{line}|"), BODY);
                        } else if line.is_empty() {
                            c.inner.text(" ", BODY);
                        } else {
                            c.inner.dyn_text(line, BODY);
                        }
                    }
                }
                for _ in lines.len().max(1)..ROWS {
                    c.inner.text(" ", BODY);
                }
                g.group(c.done());
                if text
                    .lines()
                    .map(str::trim)
                    .any(|l| !l.is_empty() && !valid_theme_link(l))
                {
                    g.text("Lines that aren't https:// links are ignored.", TINY);
                }
            }
            for url in &urls {
                let mut c = Card::new(b, s, &CARD, &BORDER, 12.0, 8.0, true);
                c.inner.set(b.div_items_center);
                let mut t = Column::flex(b, false, 2.0);
                t.set(s.flex_1);
                t.dyn_text(online_theme_name(url).trim_start_matches("online/"), H5);
                t.dyn_text(url, TINY);
                c.inner.group(t);
                let state = theme_fetch_state(url);
                c.inner.text(
                    match state {
                        ThemeFetch::Ready => "Downloaded",
                        ThemeFetch::Downloading => "Downloading...",
                        ThemeFetch::Failed => "Download failed",
                    },
                    SMALL,
                );
                let mut l = Column::flex(b, true, 12.0);
                let mut links = vec![pooled_button(
                    format!("phx-url-rm-{url}"),
                    "Remove",
                    format!("theme-url-remove:{url}"),
                )];
                if matches!(state, ThemeFetch::Failed) {
                    links.insert(
                        0,
                        pooled_button(
                            format!("phx-url-retry-{url}"),
                            "Retry",
                            format!("theme-url-retry:{url}"),
                        ),
                    );
                }
                for link in links {
                    if !l.text_button(link) {
                        l.abandon();
                        c.abandon();
                        g.abandon();
                        return false;
                    }
                }
                c.inner
                    .section(app, intern(format!("phx-url-row-{url}")), l);
                g.group(c.done());
            }
            into.group(g);
            true
        }
    }

    /// An editable string or number setting, in the same box as the search.
    unsafe fn setting_field(
        b: &Builders,
        s: &Style,
        app: usize,
        into: &mut Column,
        path: &'static str,
        value: &str,
        secret: bool,
    ) -> bool {
        let editing = focused() == Some(Field::Setting(path));
        unsafe {
            let mut c = Card::new(
                b,
                s,
                &FIELD,
                if editing {
                    &BORDER_FOCUS
                } else {
                    &FIELD_BORDER
                },
                10.0,
                8.0,
                true,
            );
            c.inner.set(b.div_items_center);
            let mut t = Column::flex(b, false, 0.0);
            t.set(s.flex_1);
            if editing && secret {
                t.dyn_text("••••••••|", BODY);
            } else if editing {
                t.dyn_text(&format!("{}|", draft()), BODY);
            } else if value.is_empty() {
                t.text("Not set", SEARCH_HINT);
            } else {
                t.dyn_text(value, BODY);
            }
            c.inner.group(t);
            if !cfg!(windows) || !secret {
                let link = if editing {
                    &EDIT_SAVE_BTN
                } else {
                    pooled_button(format!("phx-edit-{path}"), "Edit", format!("edit:{path}"))
                };
                let mut l = Column::flex(b, true, 0.0);
                if !l.text_button(link) {
                    l.abandon();
                    c.abandon();
                    return false;
                }
                c.inner.section(app, intern(format!("phx-field-{path}")), l);
            }
            into.group(c.done());
            true
        }
    }

    /// Field-styled boxes like Vencord's filter selects; the active one is filled.
    const STATUS_BTN: Button = btn("phx-sel-status", "\u{25be}", "select-status");
    const TAGS_BTN: Button = btn("phx-sel-tags", "\u{25be}", "select-tags");
    const ANY_TAG_BTN: Button = btn("phx-tag-any", "All Tags", "tag-any");

    /// Vencord's two filter selects: a field box with the current choice, and the options
    /// listed below the row while one is open.
    unsafe fn filters(
        b: &Builders,
        s: &Style,
        app: usize,
        into: &mut Column,
        active: u8,
        tags: &[&'static str],
    ) -> bool {
        let open = OPEN_SELECT.load(Ordering::Acquire);
        let tag = tag_filter();
        let status = FILTERS
            .iter()
            .find(|(_, f)| *f == active)
            .map_or("Show All", |(b, _)| b.label);
        let tag_label = match tag {
            Some(t) => t,
            None if tags.is_empty() => "No Tags",
            None => "Filter by Tags",
        };
        unsafe {
            let mut row = Column::flex(b, true, 10.0);
            for (label, link, on) in [
                (status, Some(&STATUS_BTN), open == SELECT_STATUS),
                (
                    tag_label,
                    (!tags.is_empty()).then_some(&TAGS_BTN),
                    open == SELECT_TAGS,
                ),
            ] {
                let border = if on { &BORDER_FOCUS } else { &FIELD_BORDER };
                let mut c = Card::new(b, s, &FIELD, border, 9.0, 8.0, true);
                c.outer.set(s.flex_1);
                c.inner.set(b.div_items_center);
                let mut t = Column::flex(b, false, 0.0);
                t.set(s.flex_1);
                t.text(
                    label,
                    if label == "Filter by Tags" || label == "No Tags" {
                        SEARCH_HINT
                    } else {
                        BODY
                    },
                );
                c.inner.group(t);
                if let Some(link) = link {
                    if !c.inner.text_button(link) {
                        c.abandon();
                        row.abandon();
                        return false;
                    }
                }
                row.group(c.done());
            }
            into.section(app, "phx-plugin-filters", row);

            let options: Vec<(&Button, bool)> = match open {
                SELECT_STATUS => FILTERS.iter().map(|(b, f)| (b, *f == active)).collect(),
                SELECT_TAGS if !tags.is_empty() => std::iter::once((&ANY_TAG_BTN, tag.is_none()))
                    .chain(tags.iter().map(|t| {
                        (
                            pooled_button(format!("phx-tag-{t}"), t, format!("tag:{t}")),
                            tag == Some(*t),
                        )
                    }))
                    .collect(),
                _ => return true,
            };
            let mut c = Card::new(b, s, &FIELD, &FIELD_BORDER, 4.0, 2.0, false);
            for (opt, on) in options {
                let mut chip = Column::flex(b, true, 0.0);
                chip.paint(s, if on { &BORDER } else { &FIELD }, 4.0, 8.0);
                if !chip.text_button(opt) {
                    chip.abandon();
                    c.abandon();
                    return false;
                }
                c.inner.group(chip);
            }
            let mut list = Column::flex(b, false, 0.0);
            list.group(c.done());
            into.section(app, "phx-plugin-filter-options", list);
            true
        }
    }

    /// Vencord's `AddonCard`, two 340px cards per row: the name, the info button and the
    /// switch on one line, the description under them.
    unsafe fn grid(
        b: &Builders,
        s: &Style,
        app: usize,
        into: &mut Column,
        rows: &[&Row],
        details: bool,
    ) -> bool {
        unsafe {
            for pair in rows.chunks(2) {
                let mut line = Column::flex(b, true, 16.0);
                for row in pair {
                    let mut c = Card::new(b, s, &CARD, &BORDER, 12.0, 8.0, false);
                    c.outer.set_px(s.w_px, 340.0);
                    let mut head = Column::flex(b, true, 8.0);
                    head.set(b.div_items_center);
                    let mut name = Column::flex(b, false, 0.0);
                    name.set(s.flex_1);
                    name.text(row.label, H4);
                    if let Some(a) = row.author {
                        name.text(a, SMALL);
                    }
                    head.group(name);
                    if details && row.target.kind == ToggleKind::Plugin {
                        let info = pooled_button(
                            format!("phx-details-{}", row.target.id),
                            if row.has_settings { COG } else { INFO },
                            format!("details:{}", row.target.id),
                        );
                        let mut link = Column::flex(b, true, 0.0);
                        let ok = match &b.fill {
                            Some(f)
                                if f.icon_only_offset.is_some()
                                    && f.icons.contains_key("Settings") =>
                            {
                                link.filled_button(f, info, false)
                            }
                            _ => link.text_button(info),
                        };
                        if !ok {
                            link.abandon();
                            head.abandon();
                            c.abandon();
                            line.abandon();
                            return false;
                        }
                        head.section(app, info.id, link);
                    }
                    if row.target.kind == ToggleKind::Action
                        && row.target.id.starts_with("pui:")
                    {
                        let run = pooled_button(
                            format!("phx-run-{}", row.id),
                            localized_current("action.run"),
                            row.target.id.to_string(),
                        );
                        let mut link = Column::flex(b, true, 0.0);
                        if !link.text_button(run) {
                            link.abandon();
                            head.abandon();
                            c.abandon();
                            line.abandon();
                            return false;
                        }
                        head.section(app, run.id, link);
                    } else if row.target.kind == ToggleKind::Action && row.target.id == "noop" {
                        // Plugin text/header rows are informational and intentionally have no control.
                    } else {
                        let mut sw = Slot::new();
                        if !switch_section(b, app, row, sw.p(), false) {
                            head.abandon();
                            c.abandon();
                            line.abandon();
                            return false;
                        }
                        head.push(sw.p());
                    }
                    c.inner.group(head);
                    if !row.description.is_empty() {
                        c.inner.text(
                            intern(clamp_two_lines(&unescape_markdown(row.description))),
                            SMALL,
                        );
                    }
                    if !row.links.is_empty() {
                        let mut f = Column::flex(b, true, 4.0);
                        f.set(b.div_items_center);
                        for (i, l) in row.links.iter().enumerate() {
                            if i > 0 {
                                f.text("\u{2022}", SMALL);
                            }
                            if !f.text_button(l) {
                                f.abandon();
                                c.abandon();
                                line.abandon();
                                return false;
                            }
                        }
                        c.inner
                            .section(app, intern(format!("phx-links-{}", row.id)), f);
                    }
                    line.group(c.done());
                }
                into.group(line);
            }
            true
        }
    }

    /// An empty box `px` tall; `Div` has no margin or height setter we can call.
    unsafe fn gap(b: &Builders, s: &Style, into: &mut Column, px: f32) {
        unsafe {
            let mut d = Column::flex(b, false, 0.0);
            d.set_px(s.padding, px / 2.0);
            into.group(d);
        }
    }

    unsafe fn note(b: &Builders, s: &Style, into: &mut Column, text: &'static str) {
        unsafe {
            let mut c = card(b, s, 0.0);
            c.inner.text(text, SMALL);
            into.group(c.done());
        }
    }

    unsafe fn status(b: &Builders, s: &Style, into: &mut Column) {
        let snap_result = snapshot().try_lock();
        let lock_busy = matches!(
            snap_result,
            Err(std::sync::TryLockError::WouldBlock)
        );
        let snap = snap_result.as_deref().ok();
        let status = snap.and_then(|s| s.status.as_ref());
        unsafe {
            let mut g = Column::flex(b, false, 8.0);
            g.text("Patcher", H4);
            let mut line = Column::flex(b, true, 16.0);
            let mut c = card(b, s, 4.0);
            c.outer.set(s.flex_1);
            c.inner.text("Runtime", H5);
            match status {
                Some(st) => {
                    c.inner.dyn_text(&format!("PID {}", st.pid), SMALL);
                    c.inner.dyn_text(
                        &format!("{}/{} plugins loaded", st.loaded_plugins, st.total_plugins),
                        SMALL,
                    );
                    c.inner.dyn_text(&format!("IPC {}", st.ipc_addr), SMALL);
                }
                None => c.inner.text(
                    if lock_busy {
                        "Runtime status is being updated; reopen this page in a moment."
                    } else {
                        "The plugin runtime is not attached."
                    },
                    SMALL,
                ),
            }
            line.group(c.done());

            let mut c = card(b, s, 4.0);
            c.outer.set(s.flex_1);
            c.inner.text("Network", H5);
            if let Some(sn) = snap {
                c.inner.dyn_text(&format!("Proxy {}", sn.proxy_addr), SMALL);
            }
            if let Some(st) = status {
                let mut counts: Vec<_> = st.event_counts.iter().collect();
                counts.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
                if counts.is_empty() {
                    c.inner.text("No events yet.", SMALL);
                }
                for (topic, n) in counts.into_iter().take(6) {
                    c.inner.dyn_text(&format!("{n} × {topic}"), TINY);
                }
            }
            line.group(c.done());
            g.group(line);

            let mut c = card(b, s, 4.0);
            c.inner.text("Live Logs", H5);
            let logs = snap.map(|s| s.logs.as_slice()).unwrap_or_default();
            if logs.is_empty() {
                c.inner.text("No log lines yet.", SMALL);
            }
            for line in logs.iter().rev().take(LIVE_LOG_LINES).rev() {
                c.inner.dyn_text(line, STYLE_MONO);
            }
            g.group(c.done());
            into.group(g);
        }
    }

    /// One line of a key and its short value; the value stays inline so changing
    /// counters never fill the intern pool.
    unsafe fn pair(b: &Builders, into: &mut Column, key: &str, value: &str) {
        unsafe {
            let mut row = Column::flex(b, true, 8.0);
            row.dyn_text(key, SMALL);
            row.dyn_text(value, SMALL);
            into.group(row);
        }
    }

    fn short(v: &serde_json::Value) -> String {
        match v {
            serde_json::Value::Object(o) => format!("{} entries", o.len()),
            serde_json::Value::Array(a) => format!("{} items", a.len()),
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        }
    }

    /// The details page of one plugin: what Vencord shows in its plugin modal.
    unsafe fn details(
        b: &Builders,
        s: &Style,
        app: usize,
        col: &mut Column,
        id: &'static str,
    ) -> Option<bool> {
        let root = default_config_root();
        let plugin = find_plugin(&root, id)?;
        let cfg = load_config(&root).unwrap_or_default();
        let m = &plugin.manifest;
        let snap = snapshot().try_lock();
        let live = snap
            .as_deref()
            .ok()
            .and_then(|s| s.plugins.iter().find(|p| p.id == id).cloned());
        drop(snap);
        unsafe {
            const BACK: &[Button] = &[btn("phx-details-back", "Back to Plugins", "back")];
            if !actions(b, s, app, "phx-details-nav", col, BACK) {
                return Some(false);
            }

            let mut c = card(b, s, 4.0);
            c.inner.dyn_text(&m.name, H4);
            if !m.description.is_empty() {
                c.inner.dyn_text(&m.description, SMALL);
            }
            pair(b, &mut c.inner, "Version", &m.version);
            let state = match &live {
                Some(p) if p.error.is_some() => "Failed to load",
                Some(p) if p.loaded => "Running",
                _ if !cfg.is_enabled_with_default(id, m.default_enabled()) => "Disabled",
                _ => "Not loaded",
            };
            pair(b, &mut c.inner, "Status", state);
            if let Some(err) = live.as_ref().and_then(|p| p.error.as_deref()) {
                c.inner.dyn_text(err, TINY);
            }
            let hooks: Vec<String> = m
                .hooks
                .iter()
                .map(|h| format!("{h:?}").to_lowercase())
                .collect();
            if !hooks.is_empty() {
                pair(b, &mut c.inner, "Hooks", &hooks.join(", "));
            }
            col.group(c.done());

            let mut g = Column::flex(b, false, 8.0);
            g.text("Settings", H4);
            if m.settings.is_empty() {
                note(b, s, &mut g, "There are no settings for this plugin.");
            }
            let saved = cfg.settings_for(id);
            for def in &m.settings {
                if !preferences::visible(def, &m.settings, &saved) {
                    continue;
                }
                let name = if def.name.is_empty() {
                    &def.key
                } else {
                    &def.name
                };
                let mut c = Card::new(b, s, &CARD, &BORDER, 12.0, 4.0, false);
                match def.kind {
                    SettingKind::Boolean => {
                        let path = intern(format!("{id}/{}", def.key));
                        let row = Row {
                            id: intern(format!("phoenix-setting-{id}-{}", def.key)),
                            label: intern(name.clone()),
                            description: intern(escape_markdown(&def.description)),
                            checked: saved
                                .get(&def.key)
                                .and_then(|v| v.as_bool())
                                .or(def.default.as_bool())
                                .unwrap_or(false),
                            target: target(ToggleKind::Setting, path),
                            tags: Vec::new(),
                            has_settings: false,
                            author: None,
                            links: Vec::new(),
                        };
                        let mut sec = Slot::new();
                        if !switch_section(b, app, &row, sec.p(), true) {
                            c.abandon();
                            g.abandon();
                            return Some(false);
                        }
                        c.inner.push(sec.p());
                    }
                    SettingKind::Select => {
                        c.inner.dyn_text(name, H5);
                        if !def.description.is_empty() {
                            c.inner.dyn_text(&def.description, SMALL);
                        }
                        let value = setting_text(saved.get(&def.key).unwrap_or(&def.default));
                        pair(b, &mut c.inner, "Value", &value);
                        let path = intern(format!("{id}/{}", def.key));
                        let action = intern(format!("sel:{path}"));
                        let cycle_label = intern(format!(
                            "Cycle: {}",
                            def.options
                                .iter()
                                .map(|o| o.label.as_str())
                                .collect::<Vec<_>>()
                                .join(" / ")
                        ));
                        let button = pooled_button(
                            format!("phx-cycle-{id}-{}", def.key),
                            cycle_label,
                            action.to_string(),
                        );
                        if let Some(pill) = Column::pill(b, s, button, true, 10.0) {
                            c.inner.section(
                                app,
                                intern(format!("phx-select-{id}-{}", def.key)),
                                pill,
                            );
                        }
                        for (index, option) in def.options.iter().enumerate().take(8) {
                            let selected = option.value == value;
                            let option_button = pooled_button(
                                format!("phx-select-option-{id}-{}-{index}", def.key),
                                intern(format!(
                                    "{} {}",
                                    if selected { "[x]" } else { "[ ]" },
                                    option.label
                                )),
                                format!("sel-set:{path}:{index}"),
                            );
                            if !c.inner.text_button(option_button) {
                                c.abandon();
                                g.abandon();
                                return Some(false);
                            }
                        }
                        if def.options.len() > 8 {
                            c.inner.dyn_text(
                                &format!("and {} more options; use Cycle", def.options.len() - 8),
                                TINY,
                            );
                        }
                    }
                    SettingKind::MultiSelect => {
                        c.inner.dyn_text(name, H5);
                        if !def.description.is_empty() {
                            c.inner.dyn_text(&def.description, SMALL);
                        }
                        for row in preferences::choices(m, def, &saved) {
                            let mut sec = Slot::new();
                            if !switch_section(b, app, &row, sec.p(), true) {
                                c.abandon();
                                g.abandon();
                                return Some(false);
                            }
                            c.inner.push(sec.p());
                        }
                    }
                    SettingKind::Button | SettingKind::Section => {
                        c.inner.dyn_text(name, H5);
                        if !def.description.is_empty() {
                            c.inner.dyn_text(&def.description, SMALL);
                        }
                        c.inner.text(
                            "This setting is declared by the plugin but has no native GPUI control seam yet.",
                            TINY,
                        );
                    }
                    _ => {
                        c.inner.dyn_text(name, H5);
                        if !def.description.is_empty() {
                            c.inner.dyn_text(&def.description, SMALL);
                        }
                        if !def.placeholder.is_empty() {
                            c.inner
                                .dyn_text(&format!("Placeholder: {}", def.placeholder), TINY);
                        }
                        let path = intern(format!("{id}/{}", def.key));
                        let mut value = setting_text(saved.get(&def.key).unwrap_or(&def.default));
                        if def.kind == SettingKind::Secret && !value.is_empty() {
                            value = "••••••••".to_string();
                        }
                        if !setting_field(b, s, app, &mut c.inner, path, &value, def.kind == SettingKind::Secret) {
                            c.abandon();
                            g.abandon();
                            return Some(false);
                        }
                    }
                }
                if def.requires_restart {
                    c.inner
                        .text("Changing this setting requires a restart.", TINY);
                }
                g.group(c.done());
            }
            col.group(g);

            let mut g = Column::flex(b, false, 8.0);
            g.text("DataStore", H4);
            let stored: serde_json::Value =
                std::fs::read_to_string(root.join("storage").join(format!("{id}.json")))
                    .ok()
                    .and_then(|t| serde_json::from_str(&t).ok())
                    .unwrap_or_default();
            let mut c = card(b, s, 4.0);
            match stored.as_object().filter(|o| !o.is_empty()) {
                Some(o) => {
                    for (k, v) in o.iter().take(STORE_LINES) {
                        pair(b, &mut c.inner, k, &short(v));
                    }
                    if o.len() > STORE_LINES {
                        c.inner
                            .dyn_text(&format!("and {} more", o.len() - STORE_LINES), TINY);
                    }
                }
                None => c
                    .inner
                    .text("This plugin has not stored anything yet.", SMALL),
            }
            g.group(c.done());
            let mut tools = vec![
                pooled_button(
                    format!("phx-open-{id}"),
                    "Open Plugin Folder",
                    format!("open-plugin:{id}"),
                ),
                pooled_button(
                    format!("phx-clear-{id}"),
                    "Clear DataStore",
                    format!("clear-storage:{id}"),
                ),
            ];
            if !m.required {
                tools.push(pooled_button(
                    format!("phx-uninstall-{id}"),
                    "Uninstall",
                    format!("plugin-uninstall:{id}"),
                ));
            }
            let mut c = Card::new(b, s, &CARD, &BORDER, 8.0, 0.0, false);
            let mut row = Column::flex(b, true, 8.0);
            for t in tools {
                let Some(pill) = Column::pill(b, s, t, true, 10.0) else {
                    row.abandon();
                    c.abandon();
                    g.abandon();
                    return Some(false);
                };
                row.group(pill);
            }
            c.inner.section(app, "phx-details-tools", row);
            g.group(c.done());
            col.group(g);
            Some(true)
        }
    }

    const STORE_LINES: usize = 12;

    pub unsafe fn render(ctx: &PageCtx, b: &Builders, s: &Style) -> Option<*mut c_void> {
        let plugins = ctx.page == PLUGINS_PAGE;
        let all = if ctx.page == PATCHER_PAGE { Vec::new() } else { rows(ctx.page) };
        let filter = FILTER.load(Ordering::Acquire);
        let query = if plugins {
            search_query()
        } else {
            String::new()
        };
        let matcher = super::search::Search::new(&query);
        let candidates = all
            .iter()
            .filter(|r| !plugins || plugin_list_row(r))
            .filter(|r| !plugins || tag_filter().is_none_or(|t| r.tags.contains(&t)))
            .filter(|r| match filter {
                FILTER_ON => boolean_toggle_row(r) && r.checked,
                FILTER_OFF => boolean_toggle_row(r) && !r.checked,
                _ => true,
            });
        let shown = matcher.ranked(candidates, |r| std::slice::from_ref(*r));
        unsafe {
            let app = *(ctx.cx as *const usize);
            let mut page = Column::flex(b, false, 0.0);
            page.set(s.w_full);
            // Discord's page starts 9px above Vencord's first card.
            gap(b, s, &mut page, 9.0);
            let mut col = Column::flex(b, false, if plugins { 20.0 } else { 16.0 });
            macro_rules! bail {
                ($($c:expr),*) => {{
                    $($c.abandon();)*
                    col.abandon();
                    page.abandon();
                    return None;
                }};
            }
            let open = if plugins { selected() } else { None };
            let shown_details = match open {
                Some(id) => match details(b, s, app, &mut col, id) {
                    Some(true) => true,
                    Some(false) => bail!(),
                    // The plugin is gone: fall back to the list.
                    None => false,
                },
                None => false,
            };
            if shown_details {
            } else if ctx.page == PATCHER_PAGE {
                let root = default_config_root();
                let Ok(config) = load_config(&root) else {
                    col.text(localized_current("app.title"), H4);
                    col.text(localized_current("overview.config_unavailable"), BODY);
                    page.group(col);
                    return Some((b.div_into_any)(ctx.sret, page.cur.p()));
                };
                let lang = config.language.clone();
                let summary = overview::Summary::current(&config);
                let mut banner = card(b, s, 4.0);
                banner.inner.text(localized(&lang, "app.title"), STYLE_BANNER);
                banner.inner.dyn_text(&overview::profile_line(&config), BODY);
                banner.inner.dyn_text(&summary.activity(&lang), SMALL);
                col.group(banner.done());

                let mut g = Column::flex(b, false, 8.0);
                g.text(localized(&lang, "overview.quick_actions"), H4);
                if !quick_actions(
                    b,
                    s,
                    app,
                    "phx-patcher-actions",
                    &mut g,
                    overview::QUICK_ACTIONS,
                    overview::ACTION_COLUMNS,
                ) {
                    bail!(g);
                }
                col.group(g);

                divider(b, s, &mut col);
                let mut g = Column::flex(b, false, 8.0);
                g.text(localized(&lang, "overview.general"), H4);
                if let Some(message) = summary.error_notice(&lang) {
                    let mut notice = Card::new(b, s, &WARN, &WARN_BORDER, 12.0, 0.0, false);
                    notice.inner.dyn_text(&message, SMALL);
                    g.group(notice.done());
                }
                for setting in overview::GENERAL {
                    let mut sec = Slot::new();
                    if !switch_section(b, app, &setting.row(&config), sec.p(), true) {
                        bail!(g);
                    }
                    g.push(sec.p());
                }
                col.group(g);

                for &(heading, settings) in overview::SECTIONS {
                    divider(b, s, &mut col);
                    let mut group = Column::flex(b, false, 8.0);
                    group.text(localized(&lang, heading), H4);
                    for setting in settings {
                        let mut sec = Slot::new();
                        if !switch_section(b, app, &setting.row(&config), sec.p(), true) {
                            bail!(group);
                        }
                        group.push(sec.p());
                    }
                    col.group(group);
                }

                divider(b, s, &mut col);
                let mut g = Column::flex(b, false, 8.0);
                g.text(localized(&lang, "nav.backup"), H4);
                let mut c = Card::new(b, s, &WARN, &WARN_BORDER, 16.0, 0.0, false);
                c.inner
                    .text(localized(&lang, "overview.backup.warning"), H4);
                c.inner
                    .text(localized(&lang, "overview.backup.overwrite"), SMALL);
                g.group(c.done());
                g.text(localized(&lang, "overview.backup.explanation"), BODY);
                g.text(localized(&lang, "overview.backup.contains"), H4);
                let mut list = Column::flex(b, false, 0.0);
                list.text(localized(&lang, "overview.backup.item.quickcss"), BODY);
                list.text(localized(&lang, "overview.backup.item.themes"), BODY);
                list.text(
                    localized(&lang, "overview.backup.item.plugin_settings"),
                    BODY,
                );
                list.text(localized(&lang, "overview.backup.item.datastore"), BODY);
                g.group(list);
                let mut row = Column::flex(b, true, 8.0);
                let backup_buttons = [
                    pooled_button(
                        "phx-overview-backup-export".into(),
                        localized(&lang, "action.export_backup"),
                        "backup".into(),
                    ),
                    pooled_button(
                        "phx-overview-backup-import".into(),
                        localized(&lang, "action.import_backup"),
                        "restore".into(),
                    ),
                ];
                for btn in backup_buttons {
                    let Some(pill) = Column::pill(b, s, btn, false, 9.0) else {
                        bail!(row, g);
                    };
                    row.group(pill);
                }
                g.section(app, "phx-backup-actions", row);
                col.group(g);

                divider(b, s, &mut col);
                let mut g = Column::flex(b, false, 8.0);
                g.text(localized(&lang, "nav.notifications"), H5);
                let center = phoenix_plugin_runtime::notifications::load_center(&root);
                let mut sec = Slot::new();
                if !switch_section(b, app, &overview::notifications(&center, &lang), sec.p(), true) {
                    bail!(g);
                }
                g.push(sec.p());
                if !center.notifications.is_empty() && !center.do_not_disturb {
                    for n in center.notifications.iter().take(3) {
                        let state = localized(
                            &lang,
                            if n.read {
                                "overview.read"
                            } else {
                                "overview.unread"
                            },
                        );
                        let progress = n
                            .progress
                            .map(|value| format!(" · {:.0}%", value))
                            .unwrap_or_default();
                        g.dyn_text(&format!("[{state}] {} — {}{}", n.title, n.body, progress), SMALL);
                        let mut row = Column::flex(b, true, 8.0);
                        if !n.read {
                            let button = pooled_button(
                                format!("phx-notification-read-{}", n.id),
                                localized(&lang, "action.mark_read"),
                                format!("notification-read:{}", n.id),
                            );
                            if let Some(pill) = Column::pill(b, s, button, false, 8.0) {
                                row.group(pill);
                            }
                        }
                        for action in n.actions.iter().take(3) {
                            let button = pooled_button(
                                format!("phx-notification-action-{}-{}", n.id, action.id),
                                intern(action.label.clone()),
                                format!("notification-action:{}:{}", n.id, action.id),
                            );
                            if let Some(pill) = Column::pill(b, s, button, false, 8.0) {
                                row.group(pill);
                            }
                        }
                        if !n.read || !n.actions.is_empty() {
                            g.section(app, intern(format!("phx-notification-row-{}", n.id)), row);
                        }
                        if !n.actions.is_empty() {
                            let mut row = Column::flex(b, true, 8.0);
                            for act in &n.actions {
                                let button = pooled_button(
                                    format!("phx-notification-action-{}-{}", n.id, act.id),
                                    intern(act.label.clone()),
                                    format!("notification-action:{}:{}", n.id, act.id),
                                );
                                if let Some(pill) = Column::pill(b, s, button, false, 8.0) {
                                    row.group(pill);
                                }
                            }
                            g.section(app, intern(format!("phx-notification-actions-{}", n.id)), row);
                        }
                    }
                    let mut row = Column::flex(b, true, 8.0);
                    for (id, label, action) in [
                        ("phx-notifications-read", "action.mark_all_read", "notifications-mark-read"),
                        ("phx-notifications-clear", "action.clear", "notifications-clear"),
                    ] {
                        if action == "notifications-mark-read" && !center.notifications.iter().any(|n| !n.read) {
                            continue;
                        }
                        let btn = pooled_button(id.into(), localized(&lang, label), action.into());
                        let Some(pill) = Column::pill(b, s, btn, false, 9.0) else {
                            bail!(row, g);
                        };
                        row.group(pill);
                    }
                    g.section(app, "phx-notification-actions", row);
                }
                col.group(g);

                let mut g = Column::flex(b, false, 8.0);
                g.text(localized(&lang, "nav.profiles"), H5);
                let profiles = phoenix_plugin_runtime::profiles::list_profiles(&root);
                if profiles.is_empty() {
                    g.text(localized(&lang, "overview.profiles.empty"), SMALL);
                } else {
                    for profile in profiles.iter().take(4) {
                        g.dyn_text(
                            &format!(
                                "{} {} · {} {} · {} {}",
                                if profile.active { "●" } else { "○" },
                                profile.name,
                                profile.plugin_count,
                                localized(&lang, "overview.plugins.word"),
                                profile.theme_count,
                                localized(&lang, "overview.themes.word")
                            ),
                            SMALL,
                        );
                        let activate = pooled_button(
                            format!("phx-profile-activate-{}", profile.name),
                            localized(&lang, "action.activate"),
                            format!("profile-activate:{}", profile.name),
                        );
                        let duplicate = pooled_button(
                            format!("phx-profile-duplicate-{}", profile.name),
                            localized(&lang, "action.duplicate"),
                            format!("profile-duplicate:{}", profile.name),
                        );
                        let mut row = Column::flex(b, true, 8.0);
                        if let Some(pill) = Column::pill(b, s, activate, false, 8.0) {
                            row.group(pill);
                        }
                        if let Some(pill) = Column::pill(b, s, duplicate, false, 8.0) {
                            row.group(pill);
                        }
                        if profile.name != phoenix_plugin_runtime::profiles::DEFAULT_PROFILE {
                            let rename = pooled_button(
                                format!("phx-profile-rename-{}", profile.name),
                                "Rename",
                                format!("profile-rename:{}", profile.name),
                            );
                            if let Some(pill) = Column::pill(b, s, rename, false, 8.0) {
                                row.group(pill);
                            }
                        }
                        let export = pooled_button(
                            format!("phx-profile-export-{}", profile.name),
                            localized(&lang, "action.export"),
                            format!("profile-export:{}", profile.name),
                        );
                        if let Some(pill) = Column::pill(b, s, export, false, 8.0) {
                            row.group(pill);
                        }
                        if profile.name != phoenix_plugin_runtime::profiles::DEFAULT_PROFILE {
                            let delete = pooled_button(
                                format!("phx-profile-delete-{}", profile.name),
                                "Delete",
                                format!("profile-delete:{}", profile.name),
                            );
                            if let Some(pill) = Column::pill(b, s, delete, false, 8.0) {
                                row.group(pill);
                            }
                        }
                        g.section(
                            app,
                            intern(format!("phx-profile-row-{}", profile.name)),
                            row,
                        );
                    }
                    if profiles.len() > 4 {
                        g.dyn_text(
                            &format!(
                                "+{} {}",
                                profiles.len() - 4,
                                localized(&lang, "overview.more_profiles")
                            ),
                            TINY,
                        );
                    }
                }
                g.text(localized(&lang, "overview.profiles.cli_hint"), TINY);
                let profile_buttons = [
                    pooled_button(
                        "phx-profile-capture".into(),
                        localized(&lang, "action.capture_current"),
                        "profile-capture".into(),
                    ),
                    pooled_button(
                        "phx-profile-default".into(),
                        localized(&lang, "action.activate_default"),
                        "profile-default".into(),
                    ),
                    pooled_button(
                        "phx-profile-import-open".into(),
                        "Open Import Folder",
                        "profile-import-open".into(),
                    ),
                    pooled_button(
                        "phx-profile-import-scan".into(),
                        "Import Profiles",
                        "profile-import-scan".into(),
                    ),
                ];
                let mut row = Column::flex(b, true, 8.0);
                for btn in profile_buttons {
                    let Some(pill) = Column::pill(b, s, btn, false, 9.0) else {
                        bail!(row, g);
                    };
                    row.group(pill);
                }
                g.section(app, "phx-profile-actions", row);
                col.group(g);

                let mut g = Column::flex(b, false, 8.0);
                g.text(localized(&lang, "nav.diagnostics"), H5);
                g.text(localized(&lang, "overview.diagnostics.description"), SMALL);
                let diag_buttons = [
                    pooled_button(
                        "phx-diagnostics-export".into(),
                        localized(&lang, "action.export_diagnostics"),
                        "diagnostics-export".into(),
                    ),
                    pooled_button(
                        "phx-diagnostics-folder".into(),
                        localized(&lang, "action.open_folder"),
                        "open-config".into(),
                    ),
                ];
                let mut row = Column::flex(b, true, 8.0);
                for btn in diag_buttons {
                    let Some(pill) = Column::pill(b, s, btn, false, 9.0) else {
                        bail!(row, g);
                    };
                    row.group(pill);
                }
                g.section(app, "phx-diagnostics-actions", row);
                col.group(g);

                let mut g = Column::flex(b, false, 8.0);
                g.text(localized(&lang, "nav.advanced"), H5);
                let boot = phoenix_plugin_runtime::recovery::load_state(&root);
                g.dyn_text(
                    &format!(
                        "Mode: {} · recovery latch: {} · incomplete boots: {}",
                        if std::env::var_os("PHOENIX_MOD_SAFE_MODE").is_some() { "safe" } else { "normal" },
                        if boot.latched { "active" } else { "clear" },
                        boot.attempts,
                    ),
                    SMALL,
                );
                g.text("Safe mode starts the stock client after repeated boot failures. Clearing the latch makes the next launch use normal mode again.", SMALL);
                let recovery_buttons = [
                    pooled_button("phx-recovery-clear".into(), "Clear Recovery Latch", "recovery-clear".into()),
                    pooled_button("phx-advanced-folder".into(), localized(&lang, "action.open_folder"), "open-config".into()),
                ];
                let mut row = Column::flex(b, true, 8.0);
                for btn in recovery_buttons {
                    let Some(pill) = Column::pill(b, s, btn, false, 9.0) else {
                        bail!(row, g);
                    };
                    row.group(pill);
                }
                g.section(app, "phx-advanced-actions", row);
                col.group(g);

                status(b, s, &mut col);
                col.dyn_text(&overview::version_line(), TINY);
            } else if plugins {
                let mut c = card(b, s, 4.0);
                c.inner.text("Plugin Management", H4);
                c.inner.text(
                    "Press the cog wheel or info icon to get more info on a plugin",
                    SMALL,
                );
                c.inner.text(
                    "Plugins with a cog wheel have settings you can modify!",
                    SMALL,
                );
                gap(b, s, &mut c.inner, 26.0);
                let mut g = Column::flex(b, false, 8.0);
                g.group(c.done());
                if !quick_actions(b, s, app, "phx-plugin-actions", &mut g, PLUGIN_ACTIONS, 2) {
                    bail!(g);
                }
                col.group(g);

                let mut g = Column::flex(b, false, 8.0);
                g.text("Filters", H4);
                if !search(b, s, app, &mut g) {
                    bail!(g);
                }
                let mut tags: Vec<&'static str> =
                    all.iter().flat_map(|r| r.tags.iter().copied()).collect();
                tags.sort_unstable();
                tags.dedup();
                if !filters(b, s, app, &mut g, filter, &tags) {
                    bail!(g);
                }
                col.group(g);

                let mut g = Column::flex(b, false, 16.0);
                g.text(sidebar_title(sidebar::PLUGINS), H4);
                if shown.is_empty() {
                    g.text(
                        if all.is_empty() {
                            "No plugins in ~/.config/phoenix-patcher/plugins yet."
                        } else {
                            "No plugins meet the search criteria."
                        },
                        SMALL,
                    );
                } else if !grid(b, s, app, &mut g, &shown, true) {
                    bail!(g);
                }
                col.group(g);

                divider(b, s, &mut col);
                let mut g = Column::flex(b, false, 8.0);
                g.text("Required Plugins", H4);
                let required: Vec<String> =
                    discover_plugins(&default_config_root().join("plugins"))
                        .into_iter()
                        .flatten()
                        .filter(|p| p.manifest.required)
                        .map(|p| format!("{} v{}", p.manifest.name, p.manifest.version))
                        .collect();
                if required.is_empty() {
                    g.text("No installed plugin declares itself required.", SMALL);
                } else {
                    for plugin in required {
                        g.dyn_text(&plugin, SMALL);
                    }
                    g.text(
                        "Required plugins are protected from bulk disable actions.",
                        TINY,
                    );
                }
                col.group(g);
            } else if matches!(
                ctx.page,
                BACKUP_PAGE | UPDATER_PAGE | CHANGELOG_PAGE | CLOUD_PAGE
            ) {
                let root = default_config_root();
                let lang = load_config(&root)
                    .map(|c| c.language)
                    .unwrap_or_else(|_| "en".into());
                let mut summary = card(b, s, 4.0);
                for (line, style) in split_lines(ctx.page) {
                    match style {
                        SPLIT_STYLE_TITLE => col.dyn_text(&line, H4),
                        SPLIT_STYLE_BODY => summary.inner.dyn_text(&line, BODY),
                        _ => summary.inner.dyn_text(&line, SMALL),
                    }
                }
                col.group(summary.done());
                divider(b, s, &mut col);
                let mut g = Column::flex(b, false, 8.0);
                g.text(localized(&lang, "overview.quick_actions"), H4);
                let actions: Vec<(&str, &str, &str)> = match ctx.page {
                    BACKUP_PAGE => vec![
                        ("phx-backup-export", "action.export_backup", "backup"),
                        ("phx-backup-import", "action.import_backup", "restore"),
                    ],
                    UPDATER_PAGE => vec![
                        (
                            "phx-updater-check",
                            "page.updater.check.label",
                            "update-check",
                        ),
                        (
                            "phx-updater-run",
                            "page.updater.run.check_first",
                            "update-run",
                        ),
                        (
                            "phx-updater-token",
                            "action.set_github_token",
                            "token-edit",
                        ),
                    ],
                    CHANGELOG_PAGE => vec![(
                        "phx-changelog-refresh",
                        "page.changelog.refresh.label",
                        "changelog-refresh",
                    )],
                    CLOUD_PAGE => vec![
                        ("phx-cloud-push", "page.cloud.push.label", "cloud-push"),
                        ("phx-cloud-pull", "page.cloud.pull.label", "cloud-pull"),
                        ("phx-cloud-merge", "page.cloud.merge.label", "cloud-merge"),
                        ("phx-cloud-token", "action.set_github_token", "token-edit"),
                    ],
                    _ => Vec::new(),
                };
                if !actions.is_empty() {
                    let mut row = Column::flex(b, true, 8.0);
                    for (id, label_key, action) in actions {
                        if !action_supported(action) {
                            continue;
                        }
                        let button = pooled_button(
                            id.to_string(),
                            localized(&lang, label_key),
                            action.to_string(),
                        );
                        let Some(pill) = Column::pill(b, s, button, false, 9.0) else {
                            bail!(row, g);
                        };
                        row.group(pill);
                    }
                    g.section(app, intern(format!("phx-page-actions-{}", ctx.page)), row);
                }
                col.group(g);
            } else {
                let tab = THEME_TAB.load(Ordering::Acquire);
                if !tab_bar(b, s, app, &mut col, THEME_TABS, tab) {
                    bail!();
                }
                let mut c = Card::new(b, s, &WARN, &WARN_BORDER, 16.0, 8.0, false);
                c.inner.text("Theme & Element Rules Support", H4);
                c.inner.text(
                    "Colour variables (--background-base-low, --brand-500, etc.) replace Phoenix's built-in colours, and #element-id / #prefix* rules write directly into per-instance GPUI StyleRefinement objects live. Fonts and animations are not supported.",
                    SMALL,
                );
                c.inner.text(theme_support_status(), SMALL);
                c.inner.dyn_text(&element_rules_status_line(), SMALL);
                col.group(c.done());

                if tab == THEME_TAB_RULES {
                    let rules_cfg = load_config(&default_config_root()).unwrap_or_default();
                    let enable_row = Row {
                        id: "phoenix-toggle-element-rules",
                        label: "Enable Element Rules",
                        description: "Apply #element-id and #prefix* CSS rules from enabled themes, QuickCSS, and element-rules.css live.",
                        checked: element_rules_enabled(&rules_cfg),
                        target: target(ToggleKind::PatcherSetting, "element_rules"),
                        tags: Vec::new(),
                        has_settings: false,
                        author: None,
                        links: Vec::new(),
                    };
                    let mut sw = Slot::new();
                    if !switch_section(b, app, &enable_row, sw.p(), true) {
                        bail!();
                    }
                    col.push(sw.p());

                    let mut act = Column::flex(b, false, 8.0);
                    act.text("Manage Element Rules", H5);
                    if !quick_actions(
                        b,
                        s,
                        app,
                        "phx-er-actions",
                        &mut act,
                        ELEMENT_RULE_ACTIONS,
                        3,
                    ) {
                        bail!(act);
                    }
                    col.group(act);

                    let summaries = crate::element_rules::rule_summaries();
                    let mut rc = card(b, s, 6.0);
                    rc.inner.dyn_text(&format!("Active Rules ({})", summaries.len()), H4);
                    if summaries.is_empty() {
                        rc.inner.text(
                            "No element rules loaded yet. Open element-rules.css or add #element-id blocks to QuickCSS or an enabled theme.",
                            SMALL,
                        );
                    } else {
                        for rule in summaries.iter().take(24) {
                            rc.inner.dyn_text(
                                &format!(
                                    "{} — {} ({} live hits)",
                                    rule.selector,
                                    rule.properties.join(", "),
                                    rule.hits
                                ),
                                SMALL,
                            );
                        }
                        if summaries.len() > 24 {
                            rc.inner.dyn_text(
                                &format!("and {} more rules...", summaries.len() - 24),
                                TINY,
                            );
                        }
                    }
                    col.group(rc.done());

                    let seen = crate::element_rules::seen_elements();
                    let mut sc = card(b, s, 6.0);
                    sc.inner.dyn_text(&format!("Observed Element IDs ({})", seen.len()), H4);
                    if seen.is_empty() {
                        sc.inner.text(
                            "No element IDs recorded yet in this session.",
                            SMALL,
                        );
                    } else {
                        let preview = seen
                            .iter()
                            .take(36)
                            .map(|id| format!("#{id}"))
                            .collect::<Vec<_>>()
                            .join(", ");
                        sc.inner.dyn_text(&preview, TINY);
                        if seen.len() > 36 {
                            sc.inner.dyn_text(
                                &format!("and {} more IDs (use `phoenix-patcher ipc rules` for full list).", seen.len() - 36),
                                TINY,
                            );
                        }
                    }
                    col.group(sc.done());
                } else if tab == THEME_TAB_ONLINE {
                    let mut c = Card::new(b, s, &WARN, &WARN_BORDER, 16.0, 0.0, false);
                    c.inner.text(
                        "This section is for advanced users. If you are having difficulties using it, use the Local Themes tab instead.",
                        SMALL,
                    );
                    col.group(c.done());

                    let mut c = card(b, s, 0.0);
                    c.inner.text("Paste links to css files here", H4);
                    gap(b, s, &mut c.inner, 8.0);
                    c.inner.text("One link per line", SMALL);
                    c.inner.text("You can prefix lines with @light or @dark to toggle them based on your Discord theme", SMALL);
                    c.inner.text(
                        "Make sure to use direct links to files (raw or github.io)!",
                        SMALL,
                    );
                    col.group(c.done());

                    if !online_themes_section(b, s, app, &mut col) {
                        bail!();
                    }
                } else {
                    let mut c = card(b, s, 0.0);
                    c.inner.text("Find Themes:", H4);
                    gap(b, s, &mut c.inner, 8.0);
                    let mut links = Column::flex(b, false, 6.0);
                    for link in FIND_THEMES {
                        let mut l = Column::flex(b, true, 4.0);
                        l.text("\u{2013}", SMALL);
                        if !l.text_button(link) {
                            bail!(l, links, c);
                        }
                        links.group(l);
                    }
                    c.inner.section(app, "phx-find-themes", links);
                    gap(b, s, &mut c.inner, 8.0);
                    c.inner.text(
                        "If using the BD site, click on \"Download\" and place the downloaded .theme.css file into your themes folder.",
                        SMALL,
                    );
                    col.group(c.done());

                    let mut g = Column::flex(b, false, 8.0);
                    g.text("Local Themes", H5);
                    if !quick_actions(b, s, app, "phx-theme-actions", &mut g, THEME_ACTIONS, 3) {
                        bail!(g);
                    }
                    gap(b, s, &mut g, 8.0);
                    if all.is_empty() {
                        g.text("No themes in ~/.config/phoenix-patcher/themes yet.", SMALL);
                    } else if !grid(b, s, app, &mut g, &all.iter().collect::<Vec<_>>(), false) {
                        bail!(g);
                    }
                    col.group(g);
                }
            }
            page.group(col);
            Some((b.div_into_any)(ctx.sret, page.cur.p()))
        }
    }
}

#[cfg(test)]
mod theme_header_tests {
    use super::*;

    #[test]
    fn reads_bd_header() {
        let h = parse_theme_header(
            "/**\n * @name Midnight\n * @author refact0r\n * @description A dark,\n * rounded theme.\n * @website https://x.dev\n * @invite abc\n*/\n:root{}",
        );
        assert_eq!(h.name.as_deref(), Some("Midnight"));
        assert_eq!(h.author.as_deref(), Some("refact0r"));
        assert_eq!(h.description.as_deref(), Some("A dark, rounded theme."));
        assert_eq!(h.website.as_deref(), Some("https://x.dev"));
        assert_eq!(h.invite.as_deref(), Some("abc"));
        assert_eq!(parse_theme_header(":root{}"), ThemeHeader::default());
    }

    #[test]
    fn catalog_auto_update_defaults_off() {
        let mut cfg = phoenix_plugin_runtime::config::RuntimeConfig::default();
        assert!(!catalog_auto_update_enabled(&cfg));
        cfg.set_patcher_value("catalog.auto_update", serde_json::Value::Bool(true));
        assert!(catalog_auto_update_enabled(&cfg));
    }

    #[test]
    fn catalog_auto_refresh_defaults_on() {
        let mut cfg = phoenix_plugin_runtime::config::RuntimeConfig::default();
        assert!(catalog_auto_refresh_enabled(&cfg));
        cfg.set_patcher_value("catalog.auto_refresh", serde_json::Value::Bool(false));
        assert!(!catalog_auto_refresh_enabled(&cfg));
    }

    #[test]
    fn updater_auto_check_defaults_on() {
        let mut cfg = phoenix_plugin_runtime::config::RuntimeConfig::default();
        assert!(updater_auto_check_enabled(&cfg));
        cfg.set_patcher_value("updater.auto_check", serde_json::Value::Bool(false));
        assert!(!updater_auto_check_enabled(&cfg));
    }

    #[test]
    fn cloud_auto_sync_defaults_off() {
        let mut cfg = phoenix_plugin_runtime::config::RuntimeConfig::default();
        assert!(!cloud_auto_sync_enabled(&cfg));
        cfg.set_patcher_value("cloud.auto_sync", serde_json::Value::Bool(true));
        assert!(cloud_auto_sync_enabled(&cfg));
    }

    #[test]
    fn patcher_setting_defaults_are_opt_out_only_where_intended() {
        assert!(patcher_setting_default("updater.auto_check"));
        assert!(patcher_setting_default("catalog.auto_refresh"));
        assert!(!patcher_setting_default("catalog.auto_update"));
        assert!(!patcher_setting_default("cloud.auto_sync"));
    }

    #[test]
    fn quickcss_is_enabled_by_default_and_can_be_disabled() {
        let mut cfg = phoenix_plugin_runtime::config::RuntimeConfig::default();
        assert!(quickcss_enabled(&cfg));

        set_theme_key(&mut cfg, "quickcss", serde_json::json!(false));

        assert!(!quickcss_enabled(&cfg));
    }

    #[test]
    fn element_rules_is_enabled_by_default_and_can_be_disabled() {
        let mut cfg = phoenix_plugin_runtime::config::RuntimeConfig::default();
        assert!(element_rules_enabled(&cfg));

        set_theme_key(&mut cfg, "element_rules", serde_json::json!(false));

        assert!(!element_rules_enabled(&cfg));
    }

    #[test]
    fn destructive_actions_require_a_second_activation() {
        let action = format!("clear-storage:test-{}", std::process::id());
        assert!(destructive_action(&action));
        assert!(!arm_or_confirm_action(&action));
        assert!(pending_confirmation(&action));
        assert!(arm_or_confirm_action(&action));
        assert!(!pending_confirmation(&action));
        assert!(destructive_action("import-replace"));
        assert!(destructive_action("theme-delete:demo.css"));
        assert!(destructive_action("profile-delete:demo"));
        assert!(destructive_action("catalog-rollback:demo"));
        assert!(!destructive_action("theme-export:demo.css"));
        assert!(!destructive_action("open-config"));
    }

    #[test]
    fn plugin_list_excludes_detail_setting_rows() {
        fn test_row(kind: ToggleKind, id: &'static str) -> Row {
            Row {
                id: "test-row",
                label: "test",
                description: "",
                checked: false,
                target: target(kind, id),
                tags: Vec::new(),
                has_settings: false,
                author: None,
                links: Vec::new(),
            }
        }
        assert!(plugin_list_row(&test_row(ToggleKind::Plugin, "plugin")));
        assert!(plugin_list_row(&test_row(
            ToggleKind::Action,
            "catalog-install:plugin"
        )));
        assert!(!plugin_list_row(&test_row(ToggleKind::Setting, "plugin/key")));
        assert!(!plugin_list_row(&test_row(ToggleKind::Action, "edit:plugin/key")));
    }

    #[test]
    fn splits_mode_prefix() {
        assert_eq!(
            link_mode("@dark  https://a/b.css"),
            (Some("dark"), "https://a/b.css")
        );
        assert_eq!(link_mode("https://a/b.css"), (None, "https://a/b.css"));
        assert_eq!(link_mode("@darkhttps://a"), (None, "@darkhttps://a"));
        assert_eq!(
            theme_links("@light https://a/b.css\nhttps://a/b.css\nnope\n@light https://a/b.css"),
            vec![
                "@light https://a/b.css".to_string(),
                "https://a/b.css".to_string()
            ]
        );
    }
    #[test]
    fn plugin_ui_select_cycles_and_persists() {
        let dir = std::env::temp_dir().join(format!("phoenix-ui-select-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("ui.json"),
            r#"[{"key":"mode","type":"select","value":"all","options":[{"value":"all"},{"value":"messages"}]}]"#,
        )
        .unwrap();
        assert_eq!(cycle_plugin_ui_select(&dir, "mode").as_deref(), Some("messages"));
        assert_eq!(cycle_plugin_ui_select(&dir, "mode").as_deref(), Some("all"));
        let raw = std::fs::read_to_string(dir.join("ui.json")).unwrap();
        assert!(raw.contains("\"value\":\"all\"") || raw.contains("\"value\": \"all\""));
        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn backup_tree_replacement_is_recursive_and_exact() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-backup-tree-test-{}-{}",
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
        std::fs::write(src.join("nested/theme.css"), "new").unwrap();
        std::fs::write(dst.join("stale.css"), "old").unwrap();
        replace_tree_contents(&src, &dst);
        assert_eq!(std::fs::read_to_string(dst.join("nested/theme.css")).unwrap(), "new");
        assert!(!dst.join("stale.css").exists());
        std::fs::remove_dir_all(&src).unwrap();
        replace_tree_contents(&src, &dst);
        assert!(!dst.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn plugin_settings_are_included_in_plugin_backups() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-backup-plugin-settings-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("plugin-settings")).unwrap();
        std::fs::write(root.join("config.json"), "{}").unwrap();
        std::fs::write(root.join("plugin-settings/demo.json"), r#"{"mode":"fast"}"#).unwrap();
        transfer_backup(&root, "plugins", false);
        assert!(root.join("backup/plugin-settings/demo.json").is_file());
        std::fs::remove_dir_all(root.join("plugin-settings")).unwrap();
        transfer_backup(&root, "plugins", true);
        assert_eq!(
            std::fs::read_to_string(root.join("plugin-settings/demo.json")).unwrap(),
            r#"{"mode":"fast"}"#
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn restart_needed_state_deduplicates_and_clears() {
        let dir = std::env::temp_dir().join(format!("phoenix-restart-state-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        mark_restart_needed(&dir, "one");
        mark_restart_needed(&dir, "one");
        mark_restart_needed(&dir, "two");
        assert_eq!(restart_needed_plugins(&dir), vec!["one".to_string(), "two".to_string()]);
        clear_restart_needed(&dir);
        assert!(restart_needed_plugins(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }


}
