//! Hooks Discord Phoenix's User Settings right-hand page renderer, the function that
//! switches over the active `SettingsPanel`, so our `Ashwing` tabs are drawn
//! by GPUI inside Discord's own render tree.

use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

#[cfg(windows)]
use crate::mem as libc;

use phoenix_elf_scanner::{
    SettingsPanelRenderersSeam, SplitGpuiSeam, locate_gpui_builders_bytes,
    locate_macos_page_hooks_bytes, locate_page_render_bytes, locate_settings_panel_renderers_bytes,
    locate_split_gpui_builders_bytes,

};

use phoenix_plugin_runtime::ui_icons as sidebar;

use crate::native_ui;

pub type RenderFn =
    unsafe extern "C" fn(*mut c_void, usize, usize, usize, usize, usize) -> *mut c_void;

static ORIG_RENDER: AtomicUsize = AtomicUsize::new(0);
static PAGE_OFFSET: AtomicU32 = AtomicU32::new(0);
static TABLE_ENTRIES: AtomicUsize = AtomicUsize::new(0);

pub const PATCHER_PAGE: u8 = 0x15;
pub const PLUGINS_PAGE: u8 = 0x16;
pub const THEMES_PAGE: u8 = 0x17;
pub const BACKUP_PAGE: u8 = 0x0d;
pub const UPDATER_PAGE: u8 = 0x20;
pub const CHANGELOG_PAGE: u8 = 0x21;
pub const CLOUD_PAGE: u8 = 0x22;

pub fn original_render() -> Option<RenderFn> {
    let addr = ORIG_RENDER.load(Ordering::Acquire);
    (addr != 0).then(|| unsafe { std::mem::transmute::<usize, RenderFn>(addr) })
}

unsafe extern "C" fn hooked_page_render(
    sret: *mut c_void,
    this: usize,
    a2: usize,
    a3: usize,
    window: usize,
    cx: usize,
) -> *mut c_void {
    let Some(orig) = original_render() else {
        return sret;
    };
    let off = PAGE_OFFSET.load(Ordering::Acquire) as usize;
    let page_ptr = this.wrapping_add(off) as *mut u8;
    let page = if this > 0x10000 {
        unsafe { *page_ptr }
    } else {
        0xff
    };
    if (page as usize) >= TABLE_ENTRIES.load(Ordering::Acquire) {
        return unsafe { orig(sret, this, a2, a3, window, cx) };
    }
    phoenix_plugin_runtime::set_active_settings_panel(match page {
        PATCHER_PAGE | PLUGINS_PAGE | THEMES_PAGE => page,
        _ => 0,
    });
    if matches!(page, PATCHER_PAGE | PLUGINS_PAGE | THEMES_PAGE) {
        let ctx = native_ui::PageCtx { sret, cx, page };
        if let Some(out) = std::panic::catch_unwind(|| unsafe { native_ui::render_page(&ctx) })
            .ok()
            .flatten()
        {
            return out;
        }
    }
    unsafe { orig(sret, this, a2, a3, window, cx) }
}

type SplitSretRenderFn2 = unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void;
type SplitViewRenderFn2 = unsafe extern "C" fn(usize, usize) -> *mut c_void;
type SplitRenderFn3 = unsafe extern "C" fn(*mut c_void, usize, usize) -> *mut c_void;
type SplitPanelTitleFn = unsafe extern "C" fn(*mut c_void, u8) -> *mut c_void;

static ORIG_EXPERIMENTS_RENDER: AtomicUsize = AtomicUsize::new(0);
static ORIG_BUILD_OVERRIDES_RENDER: AtomicUsize = AtomicUsize::new(0);
static ORIG_DEVELOPER_OPTIONS_RENDER: AtomicUsize = AtomicUsize::new(0);
static ORIG_PARTY_MODE_RENDER: AtomicUsize = AtomicUsize::new(0);
static ORIG_OVERLAY_RENDER: AtomicUsize = AtomicUsize::new(0);
static ORIG_SUBSCRIPTIONS_RENDER: AtomicUsize = AtomicUsize::new(0);
static ORIG_REGISTERED_GAMES_RENDER: AtomicUsize = AtomicUsize::new(0);
static ORIG_BILLING_RENDER: AtomicUsize = AtomicUsize::new(0);
static ORIG_PANEL_TITLE: AtomicUsize = AtomicUsize::new(0);
static ORIG_SWITCH_ACTION_ALLOC: AtomicUsize = AtomicUsize::new(0);
static ORIG_SETTINGS_ACTION_HANDLER: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
struct ActionAllocPair(usize, usize);

type SwitchActionAllocFn = unsafe extern "C" fn(*mut u8) -> ActionAllocPair;
type SettingsActionHandlerFn = unsafe extern "C" fn(usize, usize, usize);

unsafe extern "C" fn hooked_switch_action_alloc(input: *mut u8) -> ActionAllocPair {
    let orig = ORIG_SWITCH_ACTION_ALLOC.load(Ordering::Acquire);
    if orig == 0 {
        return ActionAllocPair(0, 0);
    }
    let f: SwitchActionAllocFn = unsafe { std::mem::transmute(orig) };
    let out = unsafe { f(input) };
    let target = native_ui::switch_action_target();
    if target != 0 {
        native_ui::tag_switch_action_allocation(out.0, target);
    }
    out
}

unsafe extern "C" fn hooked_settings_action_handler(view: usize, action: usize, cx: usize) {
    if native_ui::apply_switch_action(action, cx) {
        return;
    }
    let orig = ORIG_SETTINGS_ACTION_HANDLER.load(Ordering::Acquire);
    if orig != 0 {
        let f: SettingsActionHandlerFn = unsafe { std::mem::transmute(orig) };
        unsafe { f(view, action, cx) };
    }
}


unsafe extern "C" fn hooked_experiments_render(
    sret: *mut c_void,
    arg1: usize,
    arg2: usize,
) -> *mut c_void {
    let page = PATCHER_PAGE;
    phoenix_plugin_runtime::set_active_settings_panel(page);
    let orig = ORIG_EXPERIMENTS_RENDER.load(Ordering::Acquire);
    if orig == 0 {
        return sret;
    }
    if let Some(out) = std::panic::catch_unwind(|| unsafe {
        native_ui::render_split_page(sret, arg1, page)
    })
    .ok()
    .flatten()
    {
        return out;
    }
    let f: SplitRenderFn3 = unsafe { std::mem::transmute(orig) };
    unsafe { f(sret, arg1, arg2) }
}

unsafe extern "C" fn hooked_build_overrides_render(sret: *mut c_void, state: usize) -> *mut c_void {
    let page = PLUGINS_PAGE;
    phoenix_plugin_runtime::set_active_settings_panel(page);
    let orig = ORIG_BUILD_OVERRIDES_RENDER.load(Ordering::Acquire);
    if orig == 0 {
        return std::ptr::null_mut();
    }
    if let Some(out) = std::panic::catch_unwind(|| unsafe {
        native_ui::render_split_page(sret, state, page)
    })
    .ok()
    .flatten()
    {
        return out;
    }
    let f: SplitSretRenderFn2 = unsafe { std::mem::transmute(orig) };
    unsafe { f(sret, state) }
}

unsafe extern "C" fn hooked_developer_options_render(arg0: usize, arg1: usize) -> *mut c_void {
    phoenix_plugin_runtime::set_active_settings_panel(THEMES_PAGE);
    if let Some(element) = native_ui::render_view_themes(arg0, arg1) {
        return element;
    }
    let orig = ORIG_DEVELOPER_OPTIONS_RENDER.load(Ordering::Acquire);
    if orig == 0 {
        return std::ptr::null_mut();
    }
    let f: SplitViewRenderFn2 = unsafe { std::mem::transmute(orig) };
    unsafe { f(arg0, arg1) }
}

type SplitSretRenderFn4 = unsafe extern "C" fn(*mut c_void, usize, usize, usize) -> *mut c_void;

unsafe extern "C" fn hooked_party_mode_render(
    sret: *mut c_void,
    state: usize,
    arg2: usize,
    arg3: usize,
) -> *mut c_void {
    phoenix_plugin_runtime::set_active_settings_panel(BACKUP_PAGE);
    let orig = ORIG_PARTY_MODE_RENDER.load(Ordering::Acquire);
    if orig == 0 {
        return sret;
    }
    if let Some(out) = std::panic::catch_unwind(|| unsafe {
        native_ui::render_split_page(sret, state, BACKUP_PAGE)
    })
    .ok()
    .flatten()
    {
        return out;
    }
    let f: SplitSretRenderFn4 = unsafe { std::mem::transmute(orig) };
    unsafe { f(sret, state, arg2, arg3) }
}

unsafe extern "C" fn hooked_overlay_render(
    sret: *mut c_void,
    state: usize,
    arg2: usize,
    arg3: usize,
) -> *mut c_void {
    phoenix_plugin_runtime::set_active_settings_panel(THEMES_PAGE);
    native_ui::capture_active_theme_from_cx(arg3);
    let orig = ORIG_OVERLAY_RENDER.load(Ordering::Acquire);
    if orig == 0 {
        return sret;
    }
    if let Some(out) = std::panic::catch_unwind(|| unsafe {
        native_ui::render_split_page(sret, state, THEMES_PAGE)
    })
    .ok()
    .flatten()
    {
        return out;
    }
    let f: SplitSretRenderFn4 = unsafe { std::mem::transmute(orig) };
    unsafe { f(sret, state, arg2, arg3) }
}

unsafe extern "C" fn hooked_subscriptions_render(
    sret: *mut c_void,
    state: usize,
    arg2: usize,
    arg3: usize,
) -> *mut c_void {
    phoenix_plugin_runtime::set_active_settings_panel(UPDATER_PAGE);
    let orig = ORIG_SUBSCRIPTIONS_RENDER.load(Ordering::Acquire);
    if orig == 0 {
        return sret;
    }
    if let Some(out) = std::panic::catch_unwind(|| unsafe {
        native_ui::render_split_page(sret, state, UPDATER_PAGE)
    })
    .ok()
    .flatten()
    {
        return out;
    }
    let f: SplitSretRenderFn4 = unsafe { std::mem::transmute(orig) };
    unsafe { f(sret, state, arg2, arg3) }
}

unsafe extern "C" fn hooked_registered_games_render(
    sret: *mut c_void,
    state: usize,
    arg2: usize,
    arg3: usize,
) -> *mut c_void {
    phoenix_plugin_runtime::set_active_settings_panel(CHANGELOG_PAGE);
    let orig = ORIG_REGISTERED_GAMES_RENDER.load(Ordering::Acquire);
    if orig == 0 {
        return sret;
    }
    if let Some(out) = std::panic::catch_unwind(|| unsafe {
        native_ui::render_split_page(sret, state, CHANGELOG_PAGE)
    })
    .ok()
    .flatten()
    {
        return out;
    }
    let f: SplitSretRenderFn4 = unsafe { std::mem::transmute(orig) };
    unsafe { f(sret, state, arg2, arg3) }
}

unsafe extern "C" fn hooked_billing_render(
    sret: *mut c_void,
    state: usize,
    arg2: usize,
    arg3: usize,
) -> *mut c_void {
    phoenix_plugin_runtime::set_active_settings_panel(CLOUD_PAGE);
    let orig = ORIG_BILLING_RENDER.load(Ordering::Acquire);
    if orig == 0 {
        return sret;
    }
    if let Some(out) = std::panic::catch_unwind(|| unsafe {
        native_ui::render_split_page(sret, state, CLOUD_PAGE)
    })
    .ok()
    .flatten()
    {
        return out;
    }
    let f: SplitSretRenderFn4 = unsafe { std::mem::transmute(orig) };
    unsafe { f(sret, state, arg2, arg3) }
}

unsafe extern "C" fn hooked_panel_title(out: *mut c_void, panel: u8) -> *mut c_void {
    phoenix_plugin_runtime::record_panel_title_call(panel);
    let [patcher, plugins, themes] = crate::settings_inject::staff_panel_ids();
    let title = if panel == patcher {
        Some(native_ui::sidebar_title(sidebar::OVERVIEW))
    } else if panel == plugins {
        Some(native_ui::sidebar_title(sidebar::PLUGINS))
    } else if panel == themes {
        Some(native_ui::sidebar_title(sidebar::THEMES))
    } else if panel == BACKUP_PAGE {
        Some(native_ui::sidebar_title(sidebar::BACKUP))
    } else {
        let [updater, changelog, cloud] = crate::settings_inject::extra_panel_ids();
        if panel == updater {
            Some(native_ui::sidebar_title(sidebar::UPDATER))
        } else if panel == changelog {
            Some(native_ui::sidebar_title(sidebar::CHANGELOG))
        } else if panel == cloud {
            Some(native_ui::sidebar_title(sidebar::CLOUD))
        } else {
            None
        }
    };
    if let Some(title) = title
        && native_ui::write_split_shared_string(out, title)
    {
        return out;
    }
    let orig = ORIG_PANEL_TITLE.load(Ordering::Acquire);
    if orig == 0 {
        return out;
    }
    let f: SplitPanelTitleFn = unsafe { std::mem::transmute(orig) };
    unsafe { f(out, panel) }
}

unsafe fn hook_got_slot(
    base: usize,
    got_vaddr: u64,
    hook: usize,
    original_out: &AtomicUsize,
) -> Result<(), String> {
    let slot = base.wrapping_add(got_vaddr as usize);
    let original = unsafe { *(slot as *const usize) };
    if original == hook {
        return Err("already hooked".into());
    }
    if original < 0x10000 {
        return Err(format!("invalid original 0x{original:x}"));
    }
    original_out.store(original, Ordering::Release);
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let start = slot & !(page - 1);
    let len = ((slot + 8 + page - 1) & !(page - 1)) - start;
    if unsafe {
        libc::mprotect(
            start as *mut c_void,
            len,
            libc::PROT_READ | libc::PROT_WRITE,
        )
    } != 0
    {
        return Err("mprotect(RW) failed".into());
    }
    unsafe {
        *(slot as *mut usize) = hook;
        libc::mprotect(start as *mut c_void, len, libc::PROT_READ);
    }
    Ok(())
}

fn is_pe_vaddr(va: u64) -> bool {
    va >= crate::mem::PE64_PREFERRED_IMAGE_BASE
}

fn runtime(base: usize, va: u64) -> usize {
    crate::mem::runtime_addr(base, va)
}

unsafe fn direct_call_target(addr: usize) -> Option<usize> {
    unsafe {
        if *(addr as *const u8) != 0xe8 {
            return None;
        }
        let disp = i32::from_le_bytes(*((addr + 1) as *const [u8; 4])) as i64;
        Some((addr as i64 + 5 + disp) as usize)
    }
}

unsafe fn lea_target(addr: usize) -> Option<usize> {
    unsafe {
        let b0 = *(addr as *const u8);
        let b1 = *((addr + 1) as *const u8);
        let b2 = *((addr + 2) as *const u8);
        if (b0 & 0xfb) != 0x48 || b1 != 0x8d || (b2 & 0xc7) != 0x05 {
            return None;
        }
        let disp = i32::from_le_bytes(*((addr + 3) as *const [u8; 4])) as i64;
        Some((addr as i64 + 7 + disp) as usize)
    }
}

unsafe fn pe_renderer_target_valid(
    base: usize,
    panel: &phoenix_elf_scanner::SettingsPanelRendererSeam,
) -> bool {
    let want = runtime(base, panel.render_fn_vaddr);
    const ENTRY_PROLOGUE: [u8; 12] = [
        0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x53,
    ];
    if unsafe { std::slice::from_raw_parts(want as *const u8, ENTRY_PROLOGUE.len()) } == ENTRY_PROLOGUE {
        return true;
    }
    if let Some(lea) = panel.accessor_lea_vaddr {
        return unsafe { lea_target(runtime(base, lea)) } == Some(want);
    }
    panel
        .call_site_vaddrs
        .iter()
        .any(|&call| unsafe { direct_call_target(runtime(base, call)) == Some(want) })
}

/// Patches a direct `call rel32` or function-pointer `lea` site through a nearby
/// absolute-jump trampoline. PE images do not have GOT slots to rewrite.
pub(crate) unsafe fn patch_pe_site(base: usize, insn_va: u64, hook: usize) -> Result<(), String> {
    let insn = runtime(base, insn_va);
    let op = unsafe { *(insn as *const u8) };
    let is_call = op == 0xe8 || op == 0xe9;
    let is_lea = unsafe { lea_target(insn) }.is_some();
    if !is_call && !is_lea {
        return Err(format!("site 0x{insn_va:x} is not a call/jump/lea"));
    }
    let disp_addr = insn + if is_call { 1 } else { 3 };
    let insn_len = if is_call { 5 } else { 7 };
    let next_ip = insn + insn_len;
    let Some(stub) = (unsafe { alloc_trampoline(disp_addr, hook) }) else {
        return Err(format!("no trampoline near 0x{insn_va:x}"));
    };
    let new_disp = stub as i64 - next_ip as i64;
    let Ok(new_disp) = i32::try_from(new_disp) else {
        return Err("trampoline out of rel32 range".into());
    };
    if !unsafe { crate::mem::protect_read_write_exec(disp_addr, 4) } {
        return Err("memory protection failed".into());
    }
    unsafe {
        std::ptr::write_unaligned(disp_addr as *mut i32, new_disp);
        let _ = crate::mem::protect_read_exec(disp_addr, 4);
        crate::mem::flush_instruction_cache(insn, insn_len);
    }
    Ok(())
}


/// Installs a normal inline entry hook for PE functions whose callers are hidden
/// behind GPUI's dynamic view dispatch. The first twelve bytes of the matched
/// prologue are complete register pushes, so they can be copied verbatim.
#[cfg(windows)]
unsafe fn hook_pe_function_entry(
    base: usize,
    fn_va: u64,
    hook: usize,
    original_out: &AtomicUsize,
) -> Result<(), String> {
    let entry = runtime(base, fn_va);
    let expected = [
        0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x53,
    ];
    if unsafe { std::slice::from_raw_parts(entry as *const u8, expected.len()) } != expected {
        return Err("renderer prologue mismatch".into());
    }
    let Some(trampoline) = (unsafe { crate::mem::alloc_memory_near(entry, 0x40) }) else {
        return Err("no prologue trampoline".into());
    };
    unsafe {
        std::ptr::copy_nonoverlapping(entry as *const u8, trampoline as *mut u8, 12);
        let tail = trampoline + 12;
        let tailp = tail as *mut u8;
        *tailp = 0x48;
        *tailp.add(1) = 0xb8;
        std::ptr::write_unaligned(tailp.add(2) as *mut usize, entry + 12);
        *tailp.add(10) = 0xff;
        *tailp.add(11) = 0xe0;
        crate::mem::flush_instruction_cache(trampoline, 24);
    }
    if !unsafe { crate::mem::protect_read_write_exec(entry, 12) } {
        return Err("memory protection failed".into());
    }
    unsafe {
        let patch = entry as *mut u8;
        *patch = 0x48;
        *patch.add(1) = 0xb8;
        std::ptr::write_unaligned(patch.add(2) as *mut usize, hook);
        *patch.add(10) = 0xff;
        *patch.add(11) = 0xe0;
        let _ = crate::mem::protect_read_exec(entry, 12);
        crate::mem::flush_instruction_cache(entry, 12);
    }
    original_out.store(trampoline, Ordering::Release);
    Ok(())
}

#[cfg(not(windows))]
unsafe fn hook_pe_function_entry(
    _base: usize,
    _fn_va: u64,
    _hook: usize,
    _original_out: &AtomicUsize,
) -> Result<(), String> {
    Err("renderer prologue mismatch".into())
}

unsafe fn hook_pe_renderer(
    base: usize,
    panel: &phoenix_elf_scanner::SettingsPanelRendererSeam,
    hook: usize,
    original_out: &AtomicUsize,
) -> Result<(), String> {
    let original = runtime(base, panel.render_fn_vaddr);
    if !unsafe { pe_renderer_target_valid(base, panel) } {
        return Err("renderer target mismatch".into());
    }
    if let Err(entry_err) = unsafe { hook_pe_function_entry(base, panel.render_fn_vaddr, hook, original_out) } {
        if entry_err != "renderer prologue mismatch" {
            return Err(entry_err);
        }
    } else {
        return Ok(());
    }
    original_out.store(original, Ordering::Release);
    if let Some(lea) = panel.accessor_lea_vaddr {
        return unsafe { patch_pe_site(base, lea, hook) };
    }
    let mut errors = Vec::new();
    let mut patched = 0usize;
    for &call in &panel.call_site_vaddrs {
        match unsafe { patch_pe_site(base, call, hook) } {
            Ok(()) => patched += 1,
            Err(err) => errors.push(format!("0x{call:x}: {err}")),
        }
    }
    if patched == 0 {
        Err(errors.join(", "))
    } else {
        Ok(())
    }
}

unsafe fn force_one_hidden_renderer_call(
    base: usize,
    panel: &phoenix_elf_scanner::SettingsPanelRendererSeam,
) -> bool {
    let Some(patch_va) = panel.force_renderer_call_patch_vaddr else {
        return false;
    };
    let addr = runtime(base, patch_va);
    unsafe {
        if *(addr as *const u8) == 0xeb {
            return true;
        }
        if *(addr as *const u8) != 0x74 {
            return false;
        }
        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let start = addr & !(page - 1);
        let len = ((addr + 1 + page - 1) & !(page - 1)) - start;
        if libc::mprotect(
            start as *mut c_void,
            len,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
        ) != 0
        {
            return false;
        }
        *(addr as *mut u8) = 0xeb;
        let _ = libc::mprotect(start as *mut c_void, len, libc::PROT_READ | libc::PROT_EXEC);
        *(addr as *const u8) == 0xeb
    }
}

/// Rewrites the shared two-row subnav sizing block so only the connections subnav
/// keeps its rows. The registered-games and billing panels are repurposed as
/// Changelog and Cloud; their native nested rows would otherwise render above our
/// custom content. The patch jumps to a trampoline that preserves the original Vec
/// capacity in `r13` but zeroes the row count in `r15`, keyed off the subnav
/// ElementId length in `rcx` (`us-connections-subnav` is the only len-0x15 user).
#[cfg(unix)]
unsafe fn patch_donor_subnav_rows(base: usize, seam: &SettingsPanelRenderersSeam) -> bool {
    let Some(patch_va) = seam.subnav_len_patch_vaddr else {
        return false;
    };
    let patch = runtime(base, patch_va);
    unsafe {
        let site = std::slice::from_raw_parts(patch as *const u8, 17);
        let expected = [
            0x41, 0xbd, 0x02, 0x00, 0x00, 0x00, 0x41, 0xbf, 0x02, 0x00, 0x00, 0x00, 0xe9,
        ];
        if site[..13] != expected {
            return false;
        }
        let rel = i32::from_le_bytes(site[13..17].try_into().expect("jmp rel32")) as i64;
        let tail = (patch as i64 + 17 + rel) as usize;

        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let p = libc::mmap(
            std::ptr::null_mut(),
            page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if p == libc::MAP_FAILED {
            return false;
        }
        let mut tramp = Vec::with_capacity(32);
        tramp.extend([0x41, 0xbd, 0x02, 0x00, 0x00, 0x00]); // mov r13d,2
        tramp.extend([0x45, 0x31, 0xff]); // xor r15d,r15d
        tramp.extend([0x83, 0xf9, 0x15]); // cmp ecx,0x15
        tramp.extend([0x75, 0x06]); // jne +6
        tramp.extend([0x41, 0xbf, 0x02, 0x00, 0x00, 0x00]); // mov r15d,2
        tramp.extend([0x48, 0xb8]); // mov rax,tail
        tramp.extend((tail as u64).to_le_bytes());
        tramp.extend([0xff, 0xe0]); // jmp rax
        std::ptr::copy_nonoverlapping(tramp.as_ptr(), p.cast::<u8>(), tramp.len());
        if libc::mprotect(p, page, libc::PROT_READ | libc::PROT_EXEC) != 0 {
            libc::munmap(p, page);
            return false;
        }

        let mut stub = [0x90u8; 17];
        stub[0] = 0x48;
        stub[1] = 0xb8;
        stub[2..10].copy_from_slice(&(p as usize as u64).to_le_bytes());
        stub[10] = 0xff;
        stub[11] = 0xe0;

        let start = patch & !(page - 1);
        let len = ((patch + 17 + page - 1) & !(page - 1)) - start;
        if libc::mprotect(
            start as *mut c_void,
            len,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
        ) != 0
        {
            return false;
        }
        std::ptr::copy_nonoverlapping(stub.as_ptr(), patch as *mut u8, stub.len());
        let _ = libc::mprotect(start as *mut c_void, len, libc::PROT_READ | libc::PROT_EXEC);
        *(patch as *const u8) == 0x48
    }
}

/// Windows compact-settings variant of the donor-subnav patch. The shared block
/// uses `esi`/`r12d` instead of `r15`/`r13`; preserving rows only for the
/// len-0x15 Connections key hides the native child rows under Changelog and Cloud.
#[cfg(windows)]
unsafe fn patch_donor_subnav_rows(base: usize, seam: &SettingsPanelRenderersSeam) -> bool {
    let Some(patch_va) = seam.subnav_len_patch_vaddr else {
        return false;
    };
    let patch = runtime(base, patch_va);
    unsafe {
        let site = std::slice::from_raw_parts(patch as *const u8, 16);
        let expected = [
            0xbe, 0x02, 0x00, 0x00, 0x00, 0x41, 0xbc, 0x02, 0x00, 0x00, 0x00, 0xe9,
        ];
        if site[..12] != expected {
            return false;
        }
        let rel = i32::from_le_bytes(site[12..16].try_into().expect("jmp rel32")) as i64;
        let tail = (patch as i64 + 16 + rel) as usize;
        let Some(trampoline) = crate::mem::alloc_memory_near(patch, 0x40) else {
            return false;
        };

        let mut code = Vec::with_capacity(40);
        code.extend([0xbe, 0x02, 0x00, 0x00, 0x00]); // mov esi,2: keep capacity
        code.extend([0x45, 0x31, 0xe4]); // xor r12d,r12d: empty length
        code.extend([0x83, 0xf9, 0x15]); // cmp ecx,0x15
        code.extend([0x75, 0x06]); // jne tail jump
        code.extend([0x41, 0xbc, 0x02, 0x00, 0x00, 0x00]); // mov r12d,2
        code.extend([0x48, 0xb8]);
        code.extend((tail as u64).to_le_bytes());
        code.extend([0xff, 0xe0]);
        std::ptr::copy_nonoverlapping(code.as_ptr(), trampoline as *mut u8, code.len());

        let mut stub = [0x90u8; 16];
        stub[0] = 0x48;
        stub[1] = 0xb8;
        stub[2..10].copy_from_slice(&(trampoline as u64).to_le_bytes());
        stub[10] = 0xff;
        stub[11] = 0xe0;

        if !crate::mem::protect_read_write_exec(patch, stub.len()) {
            return false;
        }
        std::ptr::copy_nonoverlapping(stub.as_ptr(), patch as *mut u8, stub.len());
        let _ = crate::mem::protect_read_exec(patch, stub.len());
        crate::mem::flush_instruction_cache(patch, stub.len());
        *(patch as *const u8) == 0x48
    }
}

#[cfg(not(any(unix, windows)))]
unsafe fn patch_donor_subnav_rows(_base: usize, _seam: &SettingsPanelRenderersSeam) -> bool {
    false
}

unsafe fn force_hidden_renderer_call(base: usize, seam: &SettingsPanelRenderersSeam) -> bool {
    let mut forced = false;
    for panel in [&seam.party_mode, &seam.subscriptions, &seam.billing]
        .into_iter()
        .flatten()
    {
        forced |= unsafe { force_one_hidden_renderer_call(base, panel) };
    }
    forced
}

fn load_split_cache() -> Option<(SettingsPanelRenderersSeam, SplitGpuiSeam)> {
    crate::scan_cache::load("split-renderers.json")
}

fn store_split_cache(renderers: &SettingsPanelRenderersSeam, gpui: &SplitGpuiSeam) {
    crate::scan_cache::store("split-renderers.json", &(renderers.clone(), gpui.clone()));
}

fn valid_split_targets(base: usize, seam: &SettingsPanelRenderersSeam) -> bool {
    let panels = [
        (&seam.experiments, "experiments"),
        (&seam.build_overrides, "build"),
        (&seam.developer_options, "developer"),
    ];
    let required = panels.into_iter().all(|(panel, _)| {
        if is_pe_vaddr(panel.render_fn_vaddr) {
            unsafe { pe_renderer_target_valid(base, panel) }
        } else {
            let want = base.wrapping_add(panel.render_fn_vaddr as usize);
            let got = base.wrapping_add(panel.render_got_vaddr as usize);
            unsafe { *(got as *const usize) == want }
        }
    });
    required
        && seam.party_mode.as_ref().is_none_or(|panel| {
            if is_pe_vaddr(panel.render_fn_vaddr) {
                unsafe { pe_renderer_target_valid(base, panel) }
            } else {
                let want = base.wrapping_add(panel.render_fn_vaddr as usize);
                let got = base.wrapping_add(panel.render_got_vaddr as usize);
                unsafe { *(got as *const usize) == want }
            }
        })
}

fn install_split(base: usize, bytes: &[u8]) -> String {
    let cached = load_split_cache().filter(|(seam, _)| valid_split_targets(base, seam));
    let (seam, gpui) = if let Some(seams) = cached {
        seams
    } else {
        let seam: SettingsPanelRenderersSeam = match locate_settings_panel_renderers_bytes(bytes) {
            Ok(Some(s)) => s,
            Ok(None) => {
                return "[pages] split panel renderer seam not found; native pages disabled".into();
            }
            Err(err) => return format!("[pages] ELF scan error: {err}"),
        };
        if !valid_split_targets(base, &seam) {
            return "[pages] split renderer GOT targets mismatch; native pages disabled".into();
        }
        let gpui = match locate_split_gpui_builders_bytes(bytes, &seam.build_overrides) {
            Ok(Some(g)) => g,
            _ => return "[pages] split GPUI builders not resolved; native pages disabled".into(),
        };
        store_split_cache(&seam, &gpui);
        (seam, gpui)
    };
    if !native_ui::init_split(base, &gpui, &seam.developer_options) {
        return "[pages] split GPUI builders not initialized; native pages disabled".into();
    }
    for panel in [seam.party_mode.as_ref(), seam.overlay.as_ref()].into_iter().flatten() {
        if let Some(got) = panel.view_output_conversion_got {
            let target = if is_pe_vaddr(got) {
                runtime(base, got)
            } else {
                unsafe { *((base + got as usize) as *const usize) }
            };
            native_ui::init_party_output_conversion(target);
        }
    }
    let forced_backup_renderer = unsafe { force_hidden_renderer_call(base, &seam) };
    let donor_rows_hidden = unsafe { patch_donor_subnav_rows(base, &seam) };

    let experiments = unsafe {
        if is_pe_vaddr(seam.experiments.render_fn_vaddr) {
            hook_pe_renderer(
                base,
                &seam.experiments,
                hooked_experiments_render as *const () as usize,
                &ORIG_EXPERIMENTS_RENDER,
            )
        } else {
            hook_got_slot(
                base,
                seam.experiments.render_got_vaddr,
                hooked_experiments_render as *const () as usize,
                &ORIG_EXPERIMENTS_RENDER,
            )
        }
    };
    let build_overrides = unsafe {
        if is_pe_vaddr(seam.build_overrides.render_fn_vaddr) {
            hook_pe_renderer(
                base,
                &seam.build_overrides,
                hooked_build_overrides_render as *const () as usize,
                &ORIG_BUILD_OVERRIDES_RENDER,
            )
        } else {
            hook_got_slot(
                base,
                seam.build_overrides.render_got_vaddr,
                hooked_build_overrides_render as *const () as usize,
                &ORIG_BUILD_OVERRIDES_RENDER,
            )
        }
    };
    let developer_options = unsafe {
        if is_pe_vaddr(seam.developer_options.render_fn_vaddr) {
            hook_pe_renderer(
                base,
                &seam.developer_options,
                hooked_developer_options_render as *const () as usize,
                &ORIG_DEVELOPER_OPTIONS_RENDER,
            )
        } else {
            hook_got_slot(
                base,
                seam.developer_options.render_got_vaddr,
                hooked_developer_options_render as *const () as usize,
                &ORIG_DEVELOPER_OPTIONS_RENDER,
            )
        }
    };
    let party_mode = seam.party_mode.as_ref().map(|panel| unsafe {
        if is_pe_vaddr(panel.render_fn_vaddr) {
            hook_pe_renderer(
                base,
                panel,
                hooked_party_mode_render as *const () as usize,
                &ORIG_PARTY_MODE_RENDER,
            )
        } else {
            hook_got_slot(
                base,
                panel.render_got_vaddr,
                hooked_party_mode_render as *const () as usize,
                &ORIG_PARTY_MODE_RENDER,
            )
        }
    });

    let overlay = seam.overlay.as_ref().map(|panel| unsafe {
        if is_pe_vaddr(panel.render_fn_vaddr) {
            hook_pe_renderer(
                base,
                panel,
                hooked_overlay_render as *const () as usize,
                &ORIG_OVERLAY_RENDER,
            )
        } else {
            Err("overlay host is only supported on PE".into())
        }
    });

    let subscriptions = seam.subscriptions.as_ref().map(|panel| unsafe {
        if is_pe_vaddr(panel.render_fn_vaddr) {
            hook_pe_renderer(
                base,
                panel,
                hooked_subscriptions_render as *const () as usize,
                &ORIG_SUBSCRIPTIONS_RENDER,
            )
        } else {
            hook_got_slot(
                base,
                panel.render_got_vaddr,
                hooked_subscriptions_render as *const () as usize,
                &ORIG_SUBSCRIPTIONS_RENDER,
            )
        }
    });

    let registered_games = seam.registered_games.as_ref().map(|panel| unsafe {
        if is_pe_vaddr(panel.render_fn_vaddr) {
            hook_pe_renderer(
                base,
                panel,
                hooked_registered_games_render as *const () as usize,
                &ORIG_REGISTERED_GAMES_RENDER,
            )
        } else {
            hook_got_slot(
                base,
                panel.render_got_vaddr,
                hooked_registered_games_render as *const () as usize,
                &ORIG_REGISTERED_GAMES_RENDER,
            )
        }
    });
    let billing = seam.billing.as_ref().map(|panel| unsafe {
        if is_pe_vaddr(panel.render_fn_vaddr) {
            hook_pe_renderer(
                base,
                panel,
                hooked_billing_render as *const () as usize,
                &ORIG_BILLING_RENDER,
            )
        } else {
            hook_got_slot(
                base,
                panel.render_got_vaddr,
                hooked_billing_render as *const () as usize,
                &ORIG_BILLING_RENDER,
            )
        }
    });

    let panel_title = seam.panel_title.as_ref().map(|title| unsafe {
        if is_pe_vaddr(title.render_fn_vaddr) {
            hook_pe_renderer(
                base,
                title,
                hooked_panel_title as *const () as usize,
                &ORIG_PANEL_TITLE,
            )
        } else {
            hook_got_slot(
                base,
                title.render_got_vaddr,
                hooked_panel_title as *const () as usize,
                &ORIG_PANEL_TITLE,
            )
        }
    });
    let _action_alloc = gpui.switch_action_alloc_got.map(|got| unsafe {
        hook_got_slot(
            base,
            got,
            hooked_switch_action_alloc as *const () as usize,
            &ORIG_SWITCH_ACTION_ALLOC,
        )
    });
    let _action_handler = seam
        .developer_options
        .settings_action_handler_got
        .map(|got| unsafe {
            hook_got_slot(
                base,
                got,
                hooked_settings_action_handler as *const () as usize,
                &ORIG_SETTINGS_ACTION_HANDLER,
            )
        });

    if experiments.is_err()
        || build_overrides.is_err()
        || developer_options.is_err()
        || party_mode.is_some_and(|result| result.is_err())
        || overlay.is_some_and(|result| result.is_err())
        || subscriptions.is_some_and(|result| result.is_err())
        || registered_games.is_some_and(|result| result.is_err())
        || billing.is_some_and(|result| result.is_err())
        || panel_title.is_some_and(|result| result.is_err())
    {
        return "[pages] split renderer GOT hook failed; native pages disabled".into();
    }

    format!(
        "[pages] split panel renderer GOTs hooked (experiments 0x{:x}, build overrides 0x{:x}, developer options 0x{:x}, backup forced {}, donor rows hidden {})",
        seam.experiments.render_got_vaddr,
        seam.build_overrides.render_got_vaddr,
        seam.developer_options.render_got_vaddr,
        forced_backup_renderer,
        donor_rows_hidden
    )
}

#[cfg(target_os = "linux")]
fn mmap_fixed_noreplace_flags() -> libc::c_int {
    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE
}

#[cfg(target_os = "macos")]
fn mmap_fixed_noreplace_flags() -> libc::c_int {
    // macOS has no non-destructive fixed mmap. The address is only a hint without
    // MAP_FIXED, and the caller rejects mappings outside the rel32 window.
    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS
}

/// Maps one RWX page within `rel32` reach of `near` holding `movabs rax, target; jmp rax`.
#[cfg(windows)]
unsafe fn alloc_trampoline(near: usize, target: usize) -> Option<usize> {
    let page = crate::mem::page_size();
    let addr = unsafe { crate::mem::alloc_memory_near(near, page) }?;
    let mut stub = [0u8; 12];
    stub[0] = 0x48;
    stub[1] = 0xb8;
    stub[2..10].copy_from_slice(&(target as u64).to_le_bytes());
    stub[10] = 0xff;
    stub[11] = 0xe0;
    unsafe {
        std::ptr::copy_nonoverlapping(stub.as_ptr(), addr as *mut u8, stub.len());
        let _ = crate::mem::protect_read_exec(addr, page);
        crate::mem::flush_instruction_cache(addr, page);
    }
    Some(addr)
}

/// Maps one RWX page within `rel32` reach of `near` holding `movabs rax, target; jmp rax`.
#[cfg(unix)]
unsafe fn alloc_trampoline(near: usize, target: usize) -> Option<usize> {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    for step in 1..512usize {
        for sign in [1isize, -1] {
            let hint = (near as isize + sign * (step as isize) * 0x10_0000) as usize & !(page - 1);
            let p = unsafe {
                libc::mmap(
                    hint as *mut c_void,
                    page,
                    libc::PROT_READ | libc::PROT_WRITE,
                    mmap_fixed_noreplace_flags(),
                    -1,
                    0,
                )
            };
            if p == libc::MAP_FAILED {
                continue;
            }
            let addr = p as usize;
            if (addr as i64 - near as i64).unsigned_abs() > 0x7000_0000 {
                unsafe { libc::munmap(p, page) };
                continue;
            }
            let mut stub = [0u8; 12];
            stub[0] = 0x48;
            stub[1] = 0xb8;
            stub[2..10].copy_from_slice(&(target as u64).to_le_bytes());
            stub[10] = 0xff;
            stub[11] = 0xe0;
            unsafe {
                std::ptr::copy_nonoverlapping(stub.as_ptr(), p.cast::<u8>(), stub.len());
                libc::mprotect(p, page, libc::PROT_READ | libc::PROT_EXEC);
            }
            return Some(addr);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn install_macos(base: usize, bytes: &[u8]) -> String {
    let seam = if let Some(seam) = crate::scan_cache::load("macos-page-hooks.json") {
        seam
    } else {
        let seam = match locate_macos_page_hooks_bytes(bytes) {
            Ok(Some(seam)) => seam,
            Ok(None) => {
                return "[pages] macOS split panel renderer seam not found; native pages disabled"
                    .into();
            }
            Err(err) => return format!("[pages] Mach-O scan error: {err}"),
        };
        crate::scan_cache::store("macos-page-hooks.json", &seam);
        seam
    };
    if !crate::macos_ui::init(base, &seam) {
        return "[pages] macOS GPUI builders already initialized".into();
    }
    let runtime = |vaddr: u64| base.wrapping_add(vaddr as usize);
    let cave_for = |site: u64, used: &[u64]| {
        seam.code_cave_vaddrs
            .iter()
            .copied()
            .filter(|cave| !used.contains(cave))
            .filter(|cave| {
                let at = runtime(*cave);
                unsafe {
                    (at as *const u64).read_unaligned() == 0
                        && ((at + 8) as *const u64).read_unaligned() == 0
                }
            })
            .find(|cave| cave.abs_diff(site) < 0x7c00_0000)
    };
    let mut used = Vec::new();
    let mut hooked = Vec::new();
    let mut errors = Vec::new();

    if let Some(render_va) = seam.registered_games_render_fn_vaddr {
        let original_registered = runtime(render_va);
        for call_va in &seam.registered_games_call_vaddrs {
            let Some(cave) = cave_for(*call_va, &used) else {
                errors.push(format!("registered games 0x{call_va:x}: no code cave"));
                continue;
            };
            match unsafe {
                crate::macos_mem::patch_arm64_call(
                    runtime(*call_va),
                    original_registered,
                    crate::macos_ui::patcher_hook_addr(),
                    runtime(cave),
                )
            } {
                Ok(()) => {
                    used.push(cave);
                    hooked.push(format!("registered games 0x{call_va:x}"));
                }
                Err(err) => errors.push(format!("registered games 0x{call_va:x}: {err}")),
            }
        }
    } else {
        errors.push("registered games renderer not resolved".into());
    }

    if !hooked.is_empty() {
        if errors.is_empty() {
            format!(
                "[pages] macOS split renderers hooked ({})",
                hooked.join(", ")
            )
        } else {
            format!(
                "[pages] macOS split renderers hooked ({}); incomplete: {}",
                hooked.join(", "),
                errors.join(", ")
            )
        }
    } else if errors.is_empty() {
        "[pages] macOS split renderer hook incomplete (no call sites)".into()
    } else {
        format!(
            "[pages] macOS split renderer hook incomplete ({})",
            errors.join(", ")
        )
    }
}

pub fn install(base: usize) -> String {
    if load_split_cache()
        .filter(|(seam, _)| valid_split_targets(base, seam))
        .is_some()
    {
        return install_split(base, &[]);
    }
    let bytes = match crate::mem::current_exe_bytes() {
        Ok(b) => b,
        Err(err) => return format!("[pages] cannot read executable: {err}"),
    };
    #[cfg(target_os = "macos")]
    {
        return install_macos(base, &bytes);
    }
    #[allow(unreachable_code)]
    let seam = match locate_page_render_bytes(&bytes) {
        Ok(Some(s)) => s,
        Ok(None) => return install_split(base, &bytes),
        Err(err) => return format!("[pages] ELF scan error: {err}"),
    };
    let render_fn = base.wrapping_add(seam.render_fn_vaddr as usize);
    let rel_field = base.wrapping_add(seam.call_site_rel32_vaddr as usize);
    let next_ip = rel_field + 4;
    unsafe {
        let cur = i32::from_le_bytes(*(rel_field as *const [u8; 4])) as i64;
        if (next_ip as i64 + cur) as usize != render_fn {
            return "[pages] call site does not reach renderer; native pages disabled".into();
        }
        let Some(stub) = alloc_trampoline(rel_field, hooked_page_render as *const () as usize)
        else {
            return "[pages] no trampoline within rel32 reach; native pages disabled".into();
        };
        let new_rel = stub as i64 - next_ip as i64;
        let Ok(new_rel) = i32::try_from(new_rel) else {
            return "[pages] trampoline out of rel32 range".into();
        };
        let gpui = match locate_gpui_builders_bytes(&bytes, &seam) {
            Ok(Some(g)) => g,
            _ => return "[pages] native GPUI builders not resolved; native pages disabled".into(),
        };
        if !native_ui::init(base, &gpui) {
            return "[pages] native GPUI builders not resolved; native pages disabled".into();
        }
        ORIG_RENDER.store(render_fn, Ordering::Release);
        PAGE_OFFSET.store(seam.active_page_offset, Ordering::Release);
        TABLE_ENTRIES.store(seam.table_entries, Ordering::Release);

        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let p_start = rel_field & !(page - 1);
        let p_len = ((rel_field + 4 + page - 1) & !(page - 1)) - p_start;
        if libc::mprotect(
            p_start as *mut c_void,
            p_len,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
        ) != 0
        {
            return "[pages] mprotect on call site failed".into();
        }
        std::ptr::write_unaligned(rel_field as *mut i32, new_rel);
        libc::mprotect(
            p_start as *mut c_void,
            p_len,
            libc::PROT_READ | libc::PROT_EXEC,
        );
    }
    format!(
        "[pages] page renderer hooked @ 0x{:x} (call 0x{:x}, table 0x{:x}, page field +0x{:x})",
        seam.render_fn_vaddr,
        seam.call_site_rel32_vaddr,
        seam.jump_table_vaddr,
        seam.active_page_offset
    )
}
