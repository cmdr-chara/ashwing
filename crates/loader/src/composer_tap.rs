//! Experimental composer input tap (Windows): subclasses the client window
//! procedure to shadow-track typed text (WM_CHAR) and observe message submits.
//!
//! Input-path findings on this client (2.0.101497): Enter keydowns are never
//! observable anywhere in the Win32 message pipeline — not in the subclassed
//! wndproc, not in WH_GETMESSAGE thread hooks, not even through IAT-patched
//! PeekMessageW/GetMessageW. The client consumes them on a non-queued input
//! path. Enter keyups DO reach the wndproc, so the submit is observed there:
//! exact timing and draft content, but after the fact — no drop through the
//! keyup path. The IAT pump hook stays as an opportunistic drop point: if a
//! keydown is ever queued (real keyboards may differ from synthetic input),
//! mutating the retrieved MSG to WM_NULL is a real pre-pump drop.
//!
//! The shadow buffer mirrors WM_CHAR keystrokes; picker/IME insertions can
//! desync it, so payloads are advisory. Experimental: PHOENIX_COMPOSER_TAP=1.

#[cfg(windows)]
mod imp {
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::sync::Mutex;

    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, CallWindowProcW, EnumChildWindows, EnumWindows, GetMessageW,
        GetWindowThreadProcessId, IsWindowVisible, SetWindowLongPtrW, SetWindowsHookExW,
        GWLP_WNDPROC, KBDLLHOOKSTRUCT, MSG, WH_KEYBOARD_LL, WM_CHAR, WM_KEYDOWN, WM_KEYUP,
        WM_KILLFOCUS, WM_PASTE, WM_SETFOCUS, WM_SYSKEYDOWN, WM_SYSKEYUP,
    };

    const WM_UNICHAR: u32 = 0x0109;
    const WM_IME_CHAR: u32 = 0x0286;
    const VK_BACK: usize = 0x08;
    const VK_ESCAPE: usize = 0x1b;

    const DRAFT_MAX: usize = 8192;
    static DRAFT: Mutex<String> = Mutex::new(String::new());
    static EDIT_MODE: AtomicBool = AtomicBool::new(false);
    // ctrl+A pressed: the whole composer content is selected — the next
    // keystroke replaces it entirely, so the shadow resets first
    static SELECT_ALL: AtomicBool = AtomicBool::new(false);
    static FOCUSED: AtomicBool = AtomicBool::new(true);
    static OLD_WNDPROCS: Mutex<Vec<(isize, isize)>> = Mutex::new(Vec::new());
    static HOOKED: AtomicBool = AtomicBool::new(false);
    static MAIN_HWND: AtomicIsize = AtomicIsize::new(0);
    // set when the ll hook observes the Enter keydown: suppresses the
    // duplicate keyup dispatch (keydown already dispatched or dropped)
    static KEYDOWN_SEEN: AtomicBool = AtomicBool::new(false);

    fn log_line(msg: &str) {
        use std::io::Write;
        let path = phoenix_plugin_runtime::config::default_config_root().join("composer-tap.log");
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{msg}");
        }
    }

    fn dispatch_submit(draft: String) -> bool {
        // returns true = drop the Enter (message suppressed)
        let Some(handle) = crate::ops::runtime() else {
            return false;
        };
        let is_command = draft.starts_with('/');
        let topic = if is_command { "commands:invoke" } else { "messages:send" };
        let payload = serde_json::json!({
            "content": draft,
            "seam": "composer-tap",
            "command": is_command,
        });
        log_line(&format!("submit {topic} draft={draft:?}"));
        match handle.dispatch(topic.to_string(), payload) {
            Ok(phoenix_plugin_runtime::engine::HookAction::Drop) => true,
            _ => false,
        }
    }

    /// Append clipboard text on paste — covers the ctrl+V desync.
    unsafe fn append_clipboard_text() {
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, GetClipboardData, OpenClipboard,
        };
        use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
        const CF_UNICODETEXT: u32 = 13;
        if unsafe { OpenClipboard(std::ptr::null_mut()) } == 0 {
            return;
        }
        let h = unsafe { GetClipboardData(CF_UNICODETEXT) };
        if !h.is_null() {
            let p = unsafe { GlobalLock(h) } as *const u16;
            if !p.is_null() {
                let mut len = 0;
                while unsafe { *p.add(len) } != 0 {
                    len += 1;
                }
                let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) });
                unsafe { GlobalUnlock(h) };
                if let Ok(mut d) = DRAFT.lock() {
                    for c in text.chars() {
                        if !c.is_control() && d.len() < DRAFT_MAX {
                            d.push(c);
                        }
                    }
                }
            }
        }
        unsafe { CloseClipboard() };
    }

    unsafe extern "system" fn tap_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_CHAR | WM_UNICHAR | WM_IME_CHAR => {
                // keydowns never reach the wndproc on this client — editing
                // keys arrive as control WM_CHARs: 0x08 backspace, 0x7f
                // ctrl+backspace (delete word).
                if wparam == 0x08 {
                    let sel = SELECT_ALL.swap(false, Ordering::Relaxed);
                    if let Ok(mut d) = DRAFT.lock() {
                        if sel {
                            d.clear();
                        } else {
                            d.pop();
                        }
                    }
                } else if wparam == 0x7f {
                    if let Ok(mut d) = DRAFT.lock() {
                        while d.pop().map(|c| !c.is_whitespace()).unwrap_or(false) {}
                    }
                } else if let Some(c) = char::from_u32(wparam as u32) {
                    if !c.is_control() {
                        let sel = SELECT_ALL.swap(false, Ordering::Relaxed);
                        if let Ok(mut d) = DRAFT.lock() {
                            if sel {
                                d.clear();
                            }
                            if d.len() < DRAFT_MAX {
                                d.push(c);
                            }
                        }
                    }
                }
            }
            WM_KEYDOWN => {
                let ctrl = unsafe {
                    windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState(0x11)
                } < 0;
                if wparam == 0x41 && ctrl {
                    SELECT_ALL.store(true, Ordering::Relaxed);
                } else if wparam == VK_BACK {
                    let sel = SELECT_ALL.swap(false, Ordering::Relaxed);
                    if let Ok(mut d) = DRAFT.lock() {
                        if sel {
                            d.clear();
                        } else {
                            d.pop();
                        }
                    }
                } else {
                    SELECT_ALL.store(false, Ordering::Relaxed);
                }
            }
            0x101 => {
                // ctrl+V keyup: paste lands without WM_CHARs — read the
                // clipboard text and append it to the shadow buffer.
                if wparam == 0x56 {
                    let ctrl = unsafe {
                        windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState(0x11)
                    } < 0;
                    if ctrl {
                        append_clipboard_text();
                    }
                }
                // WM_KEYUP: the only Enter signal the window pipeline lets
                // through. Skipped when the ll hook already saw the keydown
                // (it dispatched or dropped there).
                if wparam == 0x0d {
                    if KEYDOWN_SEEN.swap(false, Ordering::Relaxed) {
                        return unsafe {
                            let old = OLD_WNDPROCS
                                .lock()
                                .ok()
                                .and_then(|v| v.iter().find(|(h, _)| *h == hwnd as isize).map(|(_, o)| *o))
                                .unwrap_or(0);
                            if old == 0 {
                                return 0;
                            }
                            let prev: unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT =
                                std::mem::transmute(old);
                            CallWindowProcW(Some(prev), hwnd, msg, wparam, lparam)
                        };
                    }
                    let draft = DRAFT.lock().map(|d| d.clone()).unwrap_or_default();
                    if !draft.is_empty() {
                        dispatch_submit(draft);
                        DRAFT.lock().map(|mut d| d.clear()).ok();
                    }
                }
            }
            WM_KILLFOCUS => {
                DRAFT.lock().map(|mut d| d.clear()).ok();
                FOCUSED.store(false, Ordering::Relaxed);
            }
            WM_SETFOCUS => {
                FOCUSED.store(true, Ordering::Relaxed);
            }
            WM_PASTE => {
                EDIT_MODE.store(true, Ordering::Relaxed);
            }
            _ => {}
        }
        let old = OLD_WNDPROCS
            .lock()
            .ok()
            .and_then(|v| v.iter().find(|(h, _)| *h == hwnd as isize).map(|(_, o)| *o))
            .unwrap_or(0);
        if old == 0 {
            return 0;
        }
        let prev: unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT =
            unsafe { std::mem::transmute(old) };
        unsafe { CallWindowProcW(Some(prev), hwnd, msg, wparam, lparam) }
    }

    fn subclass(hwnd: HWND) -> bool {
        let fp: unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT = tap_proc;
        let old = unsafe { SetWindowLongPtrW(hwnd, GWLP_WNDPROC, fp as usize as isize) };
        if old != 0 {
            if let Ok(mut v) = OLD_WNDPROCS.lock() {
                v.push((hwnd as isize, old));
            }
            log_line(&format!("subclassed hwnd={hwnd:?}"));
            true
        } else {
            false
        }
    }

    unsafe extern "system" fn enum_child_cb(hwnd: HWND, _lparam: LPARAM) -> BOOL {
        subclass(hwnd);
        1
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if unsafe { IsWindowVisible(hwnd) } == 0 {
            return 1;
        }
        let mut pid: u32 = 0;
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        if pid != std::process::id() {
            return 1;
        }
        unsafe {
            *(lparam as *mut HWND) = hwnd;
        }
        0
    }

    // IAT hook: intercepts message retrieval in every thread before the
    // client's pump logic consumes Enter keydowns.
    type GetMessageFn = unsafe extern "system" fn(*mut MSG, HWND, u32, u32) -> i32;
    type PeekMessageFn = unsafe extern "system" fn(*mut MSG, HWND, u32, u32, u32) -> i32;
    static mut REAL_GETMESSAGE: usize = 0;
    static mut REAL_PEEKMESSAGE: usize = 0;

    unsafe fn process_msg(m: &mut MSG) {
        if m.message == WM_KEYDOWN {
            if m.wParam == 0x0d {
                let draft = DRAFT.lock().map(|d| d.clone()).unwrap_or_default();
                if !draft.is_empty() {
                    let drop = dispatch_submit(draft.clone());
                    DRAFT.lock().map(|mut d| d.clear()).ok();
                    if drop {
                        m.message = 0; // WM_NULL
                    }
                }
            } else if m.wParam == VK_ESCAPE {
                DRAFT.lock().map(|mut d| d.clear()).ok();
            }
        }
    }

    unsafe extern "system" fn getmessage_detour(
        msg: *mut MSG,
        hwnd: HWND,
        min: u32,
        max: u32,
    ) -> i32 {
        let f: GetMessageFn = unsafe { std::mem::transmute(REAL_GETMESSAGE) };
        let r = unsafe { f(msg, hwnd, min, max) };
        if r > 0 && !msg.is_null() {
            unsafe { process_msg(&mut *msg) };
        }
        r
    }

    unsafe extern "system" fn peekmessage_detour(
        msg: *mut MSG,
        hwnd: HWND,
        min: u32,
        max: u32,
        remove: u32,
    ) -> i32 {
        let f: PeekMessageFn = unsafe { std::mem::transmute(REAL_PEEKMESSAGE) };
        let r = unsafe { f(msg, hwnd, min, max, remove) };
        if r != 0 && !msg.is_null() {
            unsafe { process_msg(&mut *msg) };
        }
        r
    }

    /// Patch the IAT thunks of the main exe for user32 PeekMessageW/GetMessageW.
    unsafe fn patch_iat() {
        #[repr(C)]
        struct ImgImportDesc {
            original_first_thunk: u32,
            time_date_stamp: u32,
            forwarder_chain: u32,
            name: u32,
            first_thunk: u32,
        }
        use windows_sys::Win32::System::Memory::{VirtualProtect, PAGE_READWRITE};
        let base = unsafe {
            windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(std::ptr::null())
        } as usize;
        if base == 0 {
            log_line("iat: no exe base");
            return;
        }
        let dos = base as *const u8;
        let pe_off = unsafe { *(dos.add(0x3c) as *const u32) } as usize;
        let opt = base + pe_off + 0x18;
        let imp_rva = unsafe { *((opt + 0x78) as *const u32) } as usize;
        if imp_rva == 0 {
            log_line("iat: no import dir");
            return;
        }
        let mut desc = (base + imp_rva) as *const ImgImportDesc;
        let mut patched = 0u32;
        while unsafe { (*desc).name } != 0 {
            let name_ptr = (base + unsafe { (*desc).name } as usize) as *const u8;
            let mut modname = Vec::new();
            let mut i = 0;
            loop {
                let c = unsafe { *name_ptr.add(i) };
                if c == 0 {
                    break;
                }
                modname.push(c);
                i += 1;
            }
            if modname.eq_ignore_ascii_case(b"user32.dll") {
                let mut oft =
                    (base + unsafe { (*desc).original_first_thunk } as usize) as *const usize;
                let mut ft = (base + unsafe { (*desc).first_thunk } as usize) as *mut usize;
                while unsafe { *oft } != 0 {
                    let thunk_val = unsafe { *oft };
                    if thunk_val & (1usize << 63) == 0 {
                        let fname_ptr = unsafe { (base + thunk_val) as *const u8 }.wrapping_add(2);
                        let mut fname = Vec::new();
                        let mut j = 0;
                        loop {
                            let c = unsafe { *fname_ptr.add(j) };
                            if c == 0 {
                                break;
                            }
                            fname.push(c);
                            j += 1;
                        }
                        let target: usize = if fname == b"PeekMessageW" {
                            peekmessage_detour as usize
                        } else if fname == b"GetMessageW" {
                            getmessage_detour as usize
                        } else {
                            0
                        };
                        if target != 0 {
                            let cur = unsafe { *ft };
                            let mut old_prot = 0u32;
                            unsafe {
                                VirtualProtect(
                                    ft as *mut core::ffi::c_void,
                                    8,
                                    PAGE_READWRITE,
                                    &mut old_prot,
                                )
                            };
                            if fname == b"PeekMessageW" {
                                unsafe { REAL_PEEKMESSAGE = cur };
                            } else {
                                unsafe { REAL_GETMESSAGE = cur };
                            }
                            unsafe { *ft = target };
                            let mut tmp = 0u32;
                            unsafe {
                                VirtualProtect(ft as *mut core::ffi::c_void, 8, old_prot, &mut tmp)
                            };
                            patched += 1;
                        }
                    }
                    unsafe { oft = oft.add(1) };
                    unsafe { ft = ft.add(1) };
                }
            }
            desc = unsafe { desc.add(1) };
        }
        log_line(&format!(
            "iat patched entries={patched} peek={:#x} get={:#x}",
            unsafe { REAL_PEEKMESSAGE },
            unsafe { REAL_GETMESSAGE }
        ));
    }

    /// Low-level keyboard hook: the only point where Enter keydowns are
    /// observable AND eatable (independent python test confirmed synthetic
    /// input passes the LL hook chain). Returning nonzero eats the key
    /// before the client ever sees it — a real pre-submit drop.
    unsafe extern "system" fn kb_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if code >= 0 {
            let kb = unsafe { &*(lparam as *const KBDLLHOOKSTRUCT) };
            static SEEN: AtomicIsize = AtomicIsize::new(0);
            let n = SEEN.fetch_add(1, Ordering::Relaxed);
            if n < 12 {
                log_line(&format!("ll key vk=0x{:x} wp=0x{:x}", kb.vkCode, wparam));
            }
            let down = matches!(wparam as u32, x if x == WM_KEYDOWN || x == WM_SYSKEYDOWN);
            if down && kb.vkCode == 0x0d {
                let draft = DRAFT.lock().map(|d| d.clone()).unwrap_or_default();
                if !draft.is_empty() {
                    KEYDOWN_SEEN.store(true, Ordering::Relaxed);
                    let drop = dispatch_submit_at_keydown(draft.clone());
                    if drop {
                        DRAFT.lock().map(|mut d| d.clear()).ok();
                        return 1; // eat Enter — submit never happens
                    }
                }
            } else if down && kb.vkCode == 0x1b {
                DRAFT.lock().map(|mut d| d.clear()).ok();
            }
        }
        unsafe { CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam) }
    }

    /// Keydown-level dispatch: returns true only when a plugin explicitly
    /// drops. At keydown time the submit has NOT happened yet, so unlike
    /// the keyup path this one can suppress the message.
    fn dispatch_submit_at_keydown(draft: String) -> bool {
        let Some(handle) = crate::ops::runtime() else {
            return false;
        };
        let is_command = draft.starts_with('/');
        let topic = if is_command { "commands:invoke" } else { "messages:send" };
        let payload = serde_json::json!({
            "content": draft,
            "seam": "composer-tap",
            "command": is_command,
            "phase": "keydown",
        });
        match handle.dispatch(topic.to_string(), payload) {
            Ok(phoenix_plugin_runtime::engine::HookAction::Drop) => {
                log_line("drop at keydown: Enter eaten");
                true
            }
            _ => false,
        }
    }

    fn install_ll_hook() {
        std::thread::spawn(|| unsafe {
            let hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(kb_proc), std::ptr::null_mut(), 0);
            if hook.is_null() {
                let err = windows_sys::Win32::Foundation::GetLastError();
                log_line(&format!("ll hook install failed err={err}"));
                return;
            }
            log_line("ll hook installed");
            let mut msg: MSG = std::mem::zeroed();
            loop {
                let r = GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0);
                if r <= 0 {
                    log_line(&format!("ll pump exited r={r}"));
                    break;
                }
            }
        });
    }

    /// IPC callback for the resident kbdhook companion: an Enter was eaten
    /// at low level. Dispatch the draft to plugins; the companion replays
    /// the key unless the verdict is drop.
    fn ipc_enter() -> Option<serde_json::Value> {
        let draft = DRAFT.lock().map(|d| d.clone()).unwrap_or_default();
        if draft.is_empty() {
            return Some(serde_json::json!({"action":"pass","had_draft":false}));
        }
        KEYDOWN_SEEN.store(true, Ordering::Relaxed);
        let drop = dispatch_submit_at_keydown(draft.clone());
        if !drop {
            // pass: the companion replays Enter, the composer clears itself —
            // keep the shadow in sync. On drop the composer keeps the text,
            // so the shadow stays too.
            DRAFT.lock().map(|mut d| d.clear()).ok();
        }
        Some(serde_json::json!({
            "action": if drop { "drop" } else { "pass" },
            "had_draft": true,
        }))
    }

    fn ipc_state() -> Option<serde_json::Value> {
        let len = DRAFT.lock().map(|d| d.len()).unwrap_or(0);
        Some(serde_json::json!({
            "draft_len": len,
            "pid": std::process::id(),
        }))
    }

    pub fn install() -> String {
        if std::env::var("PHOENIX_COMPOSER_TAP").ok().as_deref() != Some("1") {
            return "[composer-tap] disabled (set PHOENIX_COMPOSER_TAP=1)".into();
        }
        if HOOKED.swap(true, Ordering::Relaxed) {
            return "[composer-tap] already installed".into();
        }
        let _ = phoenix_plugin_runtime::ipc::COMPOSER_TAP_ENTER.set(ipc_enter);
        let _ = phoenix_plugin_runtime::ipc::COMPOSER_TAP_STATE.set(ipc_state);
        install_ll_hook();
        std::thread::spawn(|| {
            for attempt in 0..60 {
                let mut hwnd: HWND = std::ptr::null_mut();
                unsafe {
                    EnumWindows(Some(enum_cb), &mut hwnd as *mut HWND as LPARAM);
                }
                if !hwnd.is_null() {
                    subclass(hwnd);
                    unsafe { EnumChildWindows(hwnd, Some(enum_child_cb), 0) };
                    if OLD_WNDPROCS.lock().map(|v| !v.is_empty()).unwrap_or(false) {
                        MAIN_HWND.store(hwnd as isize, Ordering::Relaxed);
                        unsafe { patch_iat() };
                        log_line(&format!("subclassed all at attempt={attempt}"));
                        return;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            log_line("no visible window found for subclassing");
        });
        "[composer-tap] install scheduled".into()
    }
}

/// Shadow draft state machine, shared by the platform taps and unit-tested
/// without any windowing. Mirrors keystrokes into a draft string; picker/IME
/// insertions and cursor moves can desync it, so content is advisory.
#[cfg(any(target_os = "macos", test))]
pub(crate) struct ComposerShadow {
    draft: String,
    select_all: bool,
}

#[cfg(any(target_os = "macos", test))]
impl ComposerShadow {
    const DRAFT_MAX: usize = 8192;

    pub(crate) fn new() -> Self {
        Self {
            draft: String::new(),
            select_all: false,
        }
    }

    pub(crate) fn draft(&self) -> &str {
        &self.draft
    }

    fn clear_selection(&mut self) -> bool {
        let was = self.select_all;
        self.select_all = false;
        was
    }

    pub(crate) fn push_char(&mut self, c: char) {
        if c.is_control() {
            return;
        }
        if self.clear_selection() {
            self.draft.clear();
        }
        if self.draft.len() < Self::DRAFT_MAX {
            self.draft.push(c);
        }
    }

    pub(crate) fn push_str(&mut self, text: &str) {
        for c in text.chars() {
            self.push_char(c);
        }
    }

    pub(crate) fn newline(&mut self) {
        if self.clear_selection() {
            self.draft.clear();
        }
        if self.draft.len() < Self::DRAFT_MAX {
            self.draft.push('\n');
        }
    }

    pub(crate) fn backspace(&mut self) {
        if self.clear_selection() {
            self.draft.clear();
        } else {
            self.draft.pop();
        }
    }

    pub(crate) fn mark_select_all(&mut self) {
        self.select_all = true;
    }

    pub(crate) fn clear(&mut self) {
        self.draft.clear();
        self.select_all = false;
    }
}

#[cfg(all(test, target_os = "macos"))]
mod shadow_tests {
    use super::ComposerShadow;

    #[test]
    fn typing_backspace_and_select_all() {
        let mut shadow = ComposerShadow::new();
        shadow.push_str("hello");
        shadow.backspace();
        assert_eq!(shadow.draft(), "hell");
        shadow.mark_select_all();
        shadow.push_char('x');
        assert_eq!(shadow.draft(), "x");
        shadow.mark_select_all();
        shadow.backspace();
        assert_eq!(shadow.draft(), "");
    }

    #[test]
    fn paste_newline_and_control_chars() {
        let mut shadow = ComposerShadow::new();
        shadow.push_str("ab");
        shadow.push_str("cd\u{1}e");
        assert_eq!(shadow.draft(), "abcde");
        shadow.newline();
        assert_eq!(shadow.draft(), "abcde\n");
        shadow.clear();
        assert_eq!(shadow.draft(), "");
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::sync::Mutex;

    use objc2_app_kit::{NSEvent, NSEventModifierFlags, NSPasteboard, NSPasteboardTypeString};

    use super::ComposerShadow;

    static SHADOW: Mutex<Option<ComposerShadow>> = Mutex::new(None);

    fn log_line(msg: &str) {
        use std::io::Write;
        let path = phoenix_plugin_runtime::config::default_config_root().join("composer-tap.log");
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{msg}");
        }
    }

    fn with_shadow<R>(f: impl FnOnce(&mut ComposerShadow) -> R) -> R {
        let mut slot = SHADOW.lock().unwrap();
        let shadow = slot.get_or_insert_with(ComposerShadow::new);
        f(shadow)
    }

    pub(crate) fn enabled() -> bool {
        std::env::var("PHOENIX_COMPOSER_TAP").ok().as_deref() == Some("1")
    }

    /// Keydown-time dispatch: on macOS the NSEvent monitor sees Return before
    /// the client, so a drop verdict eats the key and the submit never happens
    /// — the pre-send drop Windows needs a companion process for.
    fn dispatch_submit(draft: &str) -> bool {
        let Some(handle) = crate::ops::runtime() else {
            return false;
        };
        let is_command = draft.starts_with('/');
        let topic = if is_command { "commands:invoke" } else { "messages:send" };
        let payload = serde_json::json!({
            "content": draft,
            "seam": "composer-tap",
            "command": is_command,
            "phase": "keydown",
        });
        // Content is never logged: the shadow mirrors every keystroke in the
        // client window, including login-form input, so persisting it would
        // write credentials to disk. Length is enough for validation.
        log_line(&format!("submit {topic} len={}", draft.len()));
        match handle.dispatch(topic.to_string(), payload) {
            Ok(phoenix_plugin_runtime::engine::HookAction::Drop) => {
                log_line("drop at keydown: Enter eaten");
                true
            }
            _ => false,
        }
    }

    /// Feeds one key-down into the shadow draft and intercepts submits.
    /// Returns true when the event must be eaten. Called from the macOS key
    /// monitor only when no patcher field owns the keyboard.
    pub(crate) fn handle_key_down(event: &NSEvent) -> bool {
        if !enabled() {
            return false;
        }
        let flags = event.modifierFlags();
        let command = flags.contains(NSEventModifierFlags::Command);
        let control = flags.contains(NSEventModifierFlags::Control);
        let shift = flags.contains(NSEventModifierFlags::Shift);
        match event.keyCode() {
            // Return / keypad Enter. Shift+Return is a newline in the composer,
            // not a submit; other modifiers pass through untouched.
            36 | 76 if !command && !control => {
                if shift {
                    with_shadow(|shadow| shadow.newline());
                    return false;
                }
                let draft = with_shadow(|shadow| shadow.draft().to_string());
                if draft.is_empty() {
                    return false;
                }
                if dispatch_submit(&draft) {
                    // drop: the composer keeps the text, so the shadow stays.
                    return true;
                }
                with_shadow(|shadow| shadow.clear());
                false
            }
            // delete backward
            51 if !command => {
                with_shadow(|shadow| shadow.backspace());
                false
            }
            // Escape cancels editing / clears the composer.
            53 if !command && !control => {
                with_shadow(|shadow| shadow.clear());
                false
            }
            // cmd+A: the next keystroke replaces the whole draft.
            0 if command => {
                with_shadow(|shadow| shadow.mark_select_all());
                false
            }
            // cmd+V: paste lands without character events — read the pasteboard.
            9 if command => {
                let pasteboard = NSPasteboard::generalPasteboard();
                if let Some(text) = pasteboard.stringForType(unsafe { NSPasteboardTypeString }) {
                    with_shadow(|shadow| shadow.push_str(&text.to_string()));
                }
                false
            }
            _ if command || control => false,
            _ => {
                let Some(characters) = event.characters() else {
                    return false;
                };
                let text = characters.to_string();
                let mut chars = text.chars();
                let Some(c) = chars.next() else {
                    return false;
                };
                if chars.next().is_none() && !c.is_control() {
                    with_shadow(|shadow| shadow.push_char(c));
                }
                false
            }
        }
    }

    /// Validation harness behind IPC: force-dispatches the current shadow
    /// draft as if Return was pressed, without touching the client.
    fn ipc_enter() -> Option<serde_json::Value> {
        let draft = with_shadow(|shadow| shadow.draft().to_string());
        if draft.is_empty() {
            return Some(serde_json::json!({"action":"pass","had_draft":false}));
        }
        let drop = dispatch_submit(&draft);
        if !drop {
            with_shadow(|shadow| shadow.clear());
        }
        Some(serde_json::json!({
            "action": if drop { "drop" } else { "pass" },
            "had_draft": true,
        }))
    }

    fn ipc_state() -> Option<serde_json::Value> {
        let len = with_shadow(|shadow| shadow.draft().len());
        Some(serde_json::json!({
            "draft_len": len,
            "pid": std::process::id(),
        }))
    }

    pub fn install() -> String {
        if !enabled() {
            return "[composer-tap] disabled (set PHOENIX_COMPOSER_TAP=1)".into();
        }
        let _ = phoenix_plugin_runtime::ipc::COMPOSER_TAP_ENTER.set(ipc_enter);
        let _ = phoenix_plugin_runtime::ipc::COMPOSER_TAP_STATE.set(ipc_state);
        // No separate hook install: the local NSEvent monitor in macos_keys
        // already sees key-downs before the client and routes events here
        // whenever no patcher field owns the keyboard. Unlike the Windows
        // pipeline, Return key-downs are visible and can be eaten directly.
        "[composer-tap] keydown interception active inside the NSEvent monitor".into()
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
mod imp {
    pub fn install() -> String {
        "[composer-tap] windows-only".into()
    }
}

pub fn install_logged() -> String {
    imp::install()
}

#[cfg(target_os = "macos")]
pub(crate) fn handle_key_down(event: &objc2_app_kit::NSEvent) -> bool {
    imp::handle_key_down(event)
}

