//! Keyboard tap for the patcher's own text fields.
//!
//! Phoenix has no text field we can build from outside, but GPUI's X11 backend resolves every
//! key through libxkbcommon, which `LD_PRELOAD` lets us sit in front of. On a key press it calls
//! `xkb_state_key_get_one_sym` and then feeds that keysym to the compose state; releases never
//! reach the compose state, so the feed is the key-press signal.
//!
//! While a field is focused Discord must not see the key (Escape would close settings). Each
//! key event first builds a keystroke (`get_utf32`, `get_utf8`, then `get_one_sym`) and then
//! asks `get_one_sym` again for the compose feed; only the keystroke's calls are blanked, so
//! the feed still gets the real keysym. If that order ever changes, nothing is blanked.

use std::ffi::{c_char, c_int, c_void, CStr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::native_ui::{self, Key};

const XKB_STATE_MODS_EFFECTIVE: c_int = 1 << 3;
const KEY_BACKSPACE: u32 = 0xff08;
const KEY_RETURN: u32 = 0xff0d;
const KEY_KP_ENTER: u32 = 0xff8d;
const KEY_ESCAPE: u32 = 0xff1b;
const KEY_V: u32 = 0x76;
const KEY_V_UPPER: u32 = 0x56;
/// Clipboard owners answer within milliseconds; the cap covers a hung one.
const PASTE_TIMEOUT: Duration = Duration::from_millis(1500);
const PASTE_MAX: u32 = 64 * 1024;

/// The `xkb_state` of the key being handled, for reading modifiers.
static STATE: AtomicUsize = AtomicUsize::new(0);
/// `get_one_sym` calls since the last `get_utf32`, which starts each key event.
static SYM_CALLS: AtomicU32 = AtomicU32::new(u32::MAX);
/// Blanking is only safe once the compose state is known to be fed, or typing would go nowhere.
static COMPOSE_SEEN: AtomicBool = AtomicBool::new(false);

unsafe fn next(cache: &AtomicUsize, name: &CStr) -> Option<usize> {
    let mut f = cache.load(Ordering::Relaxed);
    if f == 0 {
        f = unsafe { libc::dlsym(libc::RTLD_NEXT, name.as_ptr()) } as usize;
        cache.store(f, Ordering::Relaxed);
    }
    (f != 0).then_some(f)
}

unsafe fn held(state: *mut c_void, name: &CStr) -> bool {
    static F: AtomicUsize = AtomicUsize::new(0);
    type Fn = unsafe extern "C" fn(*mut c_void, *const c_char, c_int) -> c_int;
    unsafe {
        match next(&F, c"xkb_state_mod_name_is_active") {
            Some(f) if !state.is_null() => {
                std::mem::transmute::<usize, Fn>(f)(state, name.as_ptr(), XKB_STATE_MODS_EFFECTIVE)
                    > 0
            }
            _ => false,
        }
    }
}

unsafe fn shortcut_held(state: *mut c_void) -> bool {
    unsafe { held(state, c"Control") || held(state, c"Mod1") || held(state, c"Mod4") }
}

/// Whether this key should be hidden from Discord because a patcher field takes it.
unsafe fn capture(state: *mut c_void) -> bool {
    COMPOSE_SEEN.load(Ordering::Relaxed)
        && native_ui::wants_keys()
        && !unsafe { shortcut_held(state) }
}

unsafe fn to_char(keysym: u32) -> Option<char> {
    static F: AtomicUsize = AtomicUsize::new(0);
    type Fn = unsafe extern "C" fn(u32) -> u32;
    unsafe {
        let f = next(&F, c"xkb_keysym_to_utf32")?;
        char::from_u32(std::mem::transmute::<usize, Fn>(f)(keysym)).filter(|c| !c.is_control())
    }
}

fn on_press(keysym: u32) {
    if !native_ui::wants_keys() {
        return;
    }
    let state = STATE.load(Ordering::Relaxed) as *mut c_void;
    let key = match keysym {
        KEY_BACKSPACE => Key::Backspace,
        KEY_RETURN | KEY_KP_ENTER => Key::Enter,
        KEY_ESCAPE => Key::Escape,
        KEY_V | KEY_V_UPPER if unsafe { held(state, c"Control") } => {
            paste();
            return;
        }
        _ => unsafe {
            if shortcut_held(state) {
                return;
            }
            match to_char(keysym) {
                Some(c) => Key::Char(c),
                None => return,
            }
        },
    };
    native_ui::key_input(key);
    repaint();
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn xkb_state_key_get_one_sym(state: *mut c_void, key: u32) -> u32 {
    static F: AtomicUsize = AtomicUsize::new(0);
    type Fn = unsafe extern "C" fn(*mut c_void, u32) -> u32;
    STATE.store(state as usize, Ordering::Relaxed);
    unsafe {
        let Some(f) = next(&F, c"xkb_state_key_get_one_sym") else {
            return 0;
        };
        let first = SYM_CALLS.fetch_add(1, Ordering::Relaxed) == 0;
        if first && capture(state) {
            return 0;
        }
        std::mem::transmute::<usize, Fn>(f)(state, key)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn xkb_state_key_get_utf8(
    state: *mut c_void,
    key: u32,
    buf: *mut c_char,
    size: usize,
) -> c_int {
    static F: AtomicUsize = AtomicUsize::new(0);
    type Fn = unsafe extern "C" fn(*mut c_void, u32, *mut c_char, usize) -> c_int;
    unsafe {
        if capture(state) {
            if !buf.is_null() && size > 0 {
                *buf = 0;
            }
            return 0;
        }
        match next(&F, c"xkb_state_key_get_utf8") {
            Some(f) => std::mem::transmute::<usize, Fn>(f)(state, key, buf, size),
            None => 0,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn xkb_state_key_get_utf32(state: *mut c_void, key: u32) -> u32 {
    static F: AtomicUsize = AtomicUsize::new(0);
    type Fn = unsafe extern "C" fn(*mut c_void, u32) -> u32;
    SYM_CALLS.store(0, Ordering::Relaxed);
    unsafe {
        if capture(state) {
            return 0;
        }
        match next(&F, c"xkb_state_key_get_utf32") {
            Some(f) => std::mem::transmute::<usize, Fn>(f)(state, key),
            None => 0,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn xkb_compose_state_feed(state: *mut c_void, keysym: u32) -> c_int {
    static F: AtomicUsize = AtomicUsize::new(0);
    type Fn = unsafe extern "C" fn(*mut c_void, u32) -> c_int;
    COMPOSE_SEEN.store(true, Ordering::Relaxed);
    let _ = std::panic::catch_unwind(|| on_press(keysym));
    unsafe {
        match next(&F, c"xkb_compose_state_feed") {
            Some(f) => std::mem::transmute::<usize, Fn>(f)(state, keysym),
            None => 0,
        }
    }
}

/// GPUI only redraws a window that asked for it, and a key nobody handled asks for nothing.
/// `Expose` only re-presents the last frame, and GPUI reads the pointer from XInput2, so a
/// sent core `MotionNotify` is ignored. A real pointer move re-renders, so XTEST moves the
/// pointer one pixel and straight back.
pub(crate) fn repaint() {
    static TX: OnceLock<Mutex<Option<Sender<()>>>> = OnceLock::new();
    let tx = TX.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<()>();
        let spawned = std::thread::Builder::new()
            .name("phoenix-repaint".into())
            .spawn(move || {
                use x11rb::connection::Connection;
                use x11rb::protocol::xproto::MOTION_NOTIFY_EVENT;
                use x11rb::protocol::xtest::ConnectionExt;
                let Ok((conn, _)) = x11rb::connect(None) else {
                    return;
                };
                if conn.xtest_get_version(2, 2).ok().and_then(|c| c.reply().ok()).is_none() {
                    return;
                }
                const RELATIVE: u8 = 1;
                while rx.recv().is_ok() {
                    while rx.try_recv().is_ok() {}
                    for dx in [1i16, -1] {
                        let _ = conn.xtest_fake_input(
                            MOTION_NOTIFY_EVENT,
                            RELATIVE,
                            x11rb::CURRENT_TIME,
                            x11rb::NONE,
                            dx,
                            0,
                            0,
                        );
                    }
                    let _ = conn.flush();
                }
            });
        Mutex::new(spawned.ok().map(|_| tx))
    });
    if let Ok(tx) = tx.lock() {
        if let Some(tx) = tx.as_ref() {
            let _ = tx.send(());
        }
    }
}

/// Ctrl+V: reads the CLIPBOARD selection as UTF-8 on its own thread and X connection, since
/// the owner may be Discord itself, whose main thread is the one handling this key.
fn paste() {
    let _ = std::thread::Builder::new().name("phoenix-paste".into()).spawn(|| {
        if let Some(text) = read_clipboard() {
            native_ui::key_input(Key::Paste(text));
            repaint();
        }
    });
}

fn read_clipboard() -> Option<String> {
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::{AtomEnum, ConnectionExt, CreateWindowAux, WindowClass};
    use x11rb::protocol::Event;
    let (conn, screen) = x11rb::connect(None).ok()?;
    let root = conn.setup().roots.get(screen)?.root;
    let win = conn.generate_id().ok()?;
    conn.create_window(0, win, root, 0, 0, 1, 1, 0, WindowClass::INPUT_ONLY, 0, &CreateWindowAux::new())
        .ok()?;
    let atom = |name: &[u8]| Some(conn.intern_atom(false, name).ok()?.reply().ok()?.atom);
    let (clipboard, utf8, prop) = (atom(b"CLIPBOARD")?, atom(b"UTF8_STRING")?, atom(b"PHX_PASTE")?);
    conn.convert_selection(win, clipboard, utf8, prop, x11rb::CURRENT_TIME).ok()?;
    conn.flush().ok()?;
    let deadline = Instant::now() + PASTE_TIMEOUT;
    let mut text = None;
    while Instant::now() < deadline {
        match conn.poll_for_event() {
            Ok(Some(Event::SelectionNotify(e))) if e.requestor == win => {
                if e.property != u32::from(AtomEnum::NONE) {
                    let reply = conn
                        .get_property(true, win, prop, AtomEnum::ANY, 0, PASTE_MAX / 4)
                        .ok()
                        .and_then(|c| c.reply().ok());
                    text = reply.map(|r| String::from_utf8_lossy(&r.value).into_owned());
                }
                break;
            }
            Ok(Some(_)) => {}
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(_) => break,
        }
    }
    let _ = conn.destroy_window(win);
    let _ = conn.flush();
    text.filter(|t| !t.is_empty())
}
