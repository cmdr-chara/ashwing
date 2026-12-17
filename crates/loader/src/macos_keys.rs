//! macOS keyboard capture for patcher-owned text fields.
//!
//! Phoenix receives keyboard input as AppKit events. A local NSEvent monitor sees
//! key-down events before the client does, while `native_ui::wants_keys` keeps the
//! capture scoped to the patcher field that currently has focus. Returning nil for
//! those events keeps Discord from also seeing Escape/typed text.

use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::Once;
use std::time::Duration;

use block2::RcBlock;
use objc2_app_kit::{
    NSEvent, NSEventMask, NSEventModifierFlags, NSPasteboard, NSPasteboardTypeString,
};

use crate::native_ui::{self, Key};
use phoenix_plugin_runtime::RuntimeHandle;

static INSTALL: Once = Once::new();

type DispatchQueue = *mut c_void;
unsafe extern "C" {
    static _dispatch_main_q: c_void;
    fn dispatch_async_f(queue: DispatchQueue, context: *mut c_void, work: extern "C" fn(*mut c_void));
}

fn main_queue() -> DispatchQueue {
    unsafe { &_dispatch_main_q as *const c_void as DispatchQueue }
}

pub(crate) fn install(handle: RuntimeHandle) {
    INSTALL.call_once(|| {
        let _ = std::thread::Builder::new()
            .name("phoenix-macos-keys".to_string())
            .spawn(move || {
                std::thread::sleep(Duration::from_millis(750));
                let context = Box::into_raw(Box::new(handle)).cast::<c_void>();
                unsafe {
                    dispatch_async_f(main_queue(), context, install_on_main);
                }
            });
    });
}

extern "C" fn install_on_main(context: *mut c_void) {
    let handle = unsafe { Box::from_raw(context.cast::<RuntimeHandle>()) };
    let block: RcBlock<dyn Fn(NonNull<NSEvent>) -> *mut NSEvent> = RcBlock::new(|event: NonNull<NSEvent>| {
        let consume = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            handle_key_down(event.as_ref())
        }))
        .unwrap_or(false);
        if consume {
            std::ptr::null_mut()
        } else {
            event.as_ptr()
        }
    });
    unsafe {
        let monitor = NSEvent::addLocalMonitorForEventsMatchingMask_handler(
            NSEventMask::KeyDown,
            &block,
        );
        // The monitor is process-lifetime state. AppKit copies the block, but
        // leaking both is simpler and guarantees the callback can never dangle.
        let installed = monitor.is_some();
        std::mem::forget(monitor);
        std::mem::forget(block);
        if installed {
            handle.push_log("[keys] macOS local NSEvent monitor installed".to_string());
        } else {
            handle.push_log("[keys] macOS local NSEvent monitor unavailable".to_string());
        }
    }
}

fn handle_key_down(event: &NSEvent) -> bool {
    if !native_ui::wants_keys() {
        // No patcher field owns the keyboard: the keystroke belongs to the
        // client, so feed the experimental composer tap (draft shadow plus
        // keydown-time submit interception with a real drop).
        return crate::composer_tap::handle_key_down(event);
    }
    let flags = event.modifierFlags();
    // Option is text input on macOS (é, ß, accents), not a shortcut modifier.
    let shortcut = flags.intersects(
        NSEventModifierFlags::Command | NSEventModifierFlags::Control,
    );
    match event.keyCode() {
        51 => {
            native_ui::key_input(Key::Backspace);
            repaint();
            true
        }
        36 | 76 => {
            native_ui::key_input(Key::Enter);
            repaint();
            true
        }
        53 => {
            native_ui::key_input(Key::Escape);
            repaint();
            true
        }
        9 if flags.contains(NSEventModifierFlags::Command) => {
            paste();
            repaint();
            true
        }
        _ if shortcut => false,
        _ => {
            let Some(characters) = event.characters() else {
                return false;
            };
            let text = characters.to_string();
            let mut chars = text.chars();
            let Some(c) = chars.next() else {
                return false;
            };
            if chars.next().is_some() || c.is_control() {
                return false;
            }
            native_ui::key_input(Key::Char(c));
            repaint();
            true
        }
    }
}

fn paste() {
    let pasteboard = NSPasteboard::generalPasteboard();
    if let Some(text) = pasteboard.stringForType(unsafe { NSPasteboardTypeString }) {
        native_ui::key_input(Key::Paste(text.to_string()));
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CGPoint {
    x: f64,
    y: f64,
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGEventCreate(source: *mut c_void) -> *mut c_void;
    fn CGEventGetLocation(event: *mut c_void) -> CGPoint;
    fn CGEventCreateMouseEvent(
        source: *mut c_void,
        mouse_type: u32,
        position: CGPoint,
        button: u32,
    ) -> *mut c_void;
    fn CGEventPost(tap: u32, event: *mut c_void);
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(value: *mut c_void);
}

fn repaint() {
    // Swallowing the key means GPUI has no user event left to redraw for. Post
    // a zero-distance mouse-move at the current cursor location; Phoenix treats
    // it as ordinary input activity and repaints without changing focus.
    unsafe {
        let current = CGEventCreate(std::ptr::null_mut());
        if current.is_null() {
            return;
        }
        let point = CGEventGetLocation(current);
        CFRelease(current);
        let moved = CGEventCreateMouseEvent(std::ptr::null_mut(), 5, point, 0);
        if moved.is_null() {
            return;
        }
        CGEventPost(0, moved);
        CFRelease(moved);
    }
}
