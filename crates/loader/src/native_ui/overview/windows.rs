//! Decorative Win32 images for the Windows split page. The host still owns
//! the accessible text, controls, tab order, click handlers and scrolling.
mod anchors;
mod drawing;

use super::{Button, QUICK_ACTIONS, Summary, profile_line};
use crate::native_ui::{legacy_text_key, localized};
use anchors::{Layout, Sample};
use phoenix_plugin_runtime::config::RuntimeConfig;
use std::{
    cell::RefCell,
    io::Write,
    ptr::{null, null_mut},
    sync::mpsc::{Receiver, TryRecvError, sync_channel},
    time::{Duration, Instant},
};
use windows::Win32::Foundation::RECT;
use windows_sys::{
    Win32::{
        Foundation::{HWND, POINT},
        Graphics::Gdi::*,
        System::{
            SystemServices::{SS_BITMAP, SS_CENTERIMAGE},
            Threading::GetCurrentThreadId,
        },
        UI::{Input::KeyboardAndMouse::GetActiveWindow, WindowsAndMessaging::*},
    },
    core::w,
};

// Only static phase markers. Never write UI Automation names, profile
// names, screen contents or application window titles to diagnostics.
fn trace(phase: &'static str) {
    if std::env::var_os("PHOENIX_ARTWORK_TRACE").as_deref() != Some(std::ffi::OsStr::new("1")) {
        return;
    }
    let root = phoenix_plugin_runtime::config::default_config_root();
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join("overview-artwork.log"))
    {
        let _ = writeln!(file, "{phase}");
    }
}

fn active_parent() -> Option<HWND> {
    unsafe {
        let hwnd = GetActiveWindow();
        (!hwnd.is_null()
            && GetWindowThreadProcessId(hwnd, null_mut()) == GetCurrentThreadId()
            && IsWindowVisible(hwnd) != 0
            && IsIconic(hwnd) == 0)
            .then_some(hwnd)
    }
}

// UI Automation reports screen coordinates. Reject a sample if the owner
// moved or resized between reading the anchors and displaying the images.
fn client_bounds(parent: HWND) -> Option<RECT> {
    let mut origin = POINT { x: 0, y: 0 };
    let mut bounds = windows_sys::Win32::Foundation::RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    unsafe {
        if GetClientRect(parent, &mut bounds) == 0 || ClientToScreen(parent, &mut origin) == 0 {
            return None;
        }
    }
    Some(RECT {
        left: origin.x,
        top: origin.y,
        right: origin.x + bounds.right,
        bottom: origin.y + bounds.bottom,
    })
}

#[derive(Clone, PartialEq)]
struct Overview {
    title: &'static str,
    profile: String,
    activity: String,
    labels: Vec<&'static str>,
}

fn action_label(lang: &str, button: &Button) -> &'static str {
    localized(lang, legacy_text_key(button.label))
}

struct Picture {
    hwnd: HWND,
    bitmap: HBITMAP,
    size: (i32, i32),
}

impl Drop for Picture {
    fn drop(&mut self) {
        unsafe {
            DestroyWindow(self.hwnd);
            DeleteObject(self.bitmap);
        }
    }
}

impl Picture {
    fn new(
        parent: HWND,
        popup: bool,
        data: &Overview,
        action: Option<&str>,
        width: i32,
        height: i32,
    ) -> Option<Self> {
        let bitmap = drawing::create(parent, width, height, data, action)?;
        unsafe {
            // Even layered children were invisible in the Phoenix client.
            // Owned popups have independent surfaces and stay out of Alt+Tab.
            let (kind, style) = if popup {
                (
                    WS_POPUP,
                    WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW,
                )
            } else {
                (WS_CHILD, WS_EX_NOPARENTNOTIFY)
            };
            let hwnd = CreateWindowExW(
                style | WS_EX_NOACTIVATE,
                w!("STATIC"),
                null(),
                // Clip the static control's paint DC to its region on scroll.
                kind | WS_CLIPSIBLINGS | WS_DISABLED | SS_BITMAP | SS_CENTERIMAGE,
                0,
                0,
                width,
                height,
                parent,
                null_mut(),
                null_mut(),
                null(),
            );
            if hwnd.is_null() {
                DeleteObject(bitmap);
                return None;
            }
            if popup && SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA) == 0 {
                trace("owned image surface unavailable");
                DestroyWindow(hwnd);
                DeleteObject(bitmap);
                return None;
            }
            SendMessageW(hwnd, STM_SETIMAGE, IMAGE_BITMAP as usize, bitmap as isize);
            let displayed = SendMessageW(hwnd, STM_GETIMAGE, IMAGE_BITMAP as usize, 0) as HBITMAP;
            if displayed != bitmap {
                DeleteObject(bitmap);
            }
            if displayed.is_null() {
                DestroyWindow(hwnd);
                return None;
            }
            Some(Self {
                hwnd,
                bitmap: displayed,
                size: (width, height),
            })
        }
    }

    fn place(&self, origin: POINT, bounds: RECT, clip: RECT, rounded: bool) -> bool {
        let (width, height) = self.size;
        let radius = if rounded { height / 7 } else { 0 };
        unsafe {
            let visible = CreateRectRgn(
                clip.left - bounds.left,
                clip.top - bounds.top,
                clip.right - bounds.left,
                clip.bottom - bounds.top,
            );
            if visible.is_null() {
                return false;
            }
            if rounded {
                let corners = CreateRoundRectRgn(0, 0, width + 1, height + 1, radius, radius);
                let clipped =
                    !corners.is_null() && CombineRgn(visible, visible, corners, RGN_AND) != 0;
                DeleteObject(corners);
                if !clipped {
                    DeleteObject(visible);
                    return false;
                }
            }
            // SetWindowRgn takes ownership only on success.
            if SetWindowRgn(self.hwnd, visible, IsWindowVisible(self.hwnd)) == 0 {
                DeleteObject(visible);
                return false;
            }
            if SetWindowPos(
                self.hwnd,
                HWND_TOP,
                bounds.left - origin.x,
                bounds.top - origin.y,
                width,
                height,
                SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_NOOWNERZORDER | SWP_NOZORDER,
            ) == 0
            {
                return false;
            }
            InvalidateRect(self.hwnd, null(), 0) != 0
        }
    }
}

fn intersect(bounds: RECT, pane: RECT) -> Option<RECT> {
    let clip = RECT {
        left: bounds.left.max(pane.left),
        top: bounds.top.max(pane.top),
        right: bounds.right.min(pane.right),
        bottom: bounds.bottom.min(pane.bottom),
    };
    (clip.left < clip.right && clip.top < clip.bottom).then_some(clip)
}

struct Layer {
    parent: HWND,
    popup: bool,
    sampled_client: Option<RECT>,
    data: Overview,
    timer: usize,
    receiver: Option<Receiver<Sample>>,
    last: Instant,
    layout: Option<Layout>,
    pictures: Vec<Option<Picture>>,
}

impl Drop for Layer {
    fn drop(&mut self) {
        unsafe {
            KillTimer(null_mut(), self.timer);
        }
    }
}

impl Layer {
    fn update(&mut self) -> bool {
        if unsafe { IsWindow(self.parent) } == 0 {
            return false;
        }
        let Some(receiver) = &self.receiver else {
            // Only a dispatched timer proves this thread is pumping messages.
            // Recheck ownership in case the host closed or switched pages.
            if active_parent() != Some(self.parent) {
                return false;
            }
            trace("first overview timer tick");
            let (tx, receiver) = sync_channel(1);
            let handle = self.parent as usize;
            let query = self.data.clone();
            if std::thread::Builder::new()
                .name("ashwing-layout".into())
                .spawn(move || anchors::watch(handle, query, tx))
                .is_err()
            {
                trace("observer thread creation failed");
                return false;
            }
            self.receiver = Some(receiver);
            return true;
        };
        let previous_client = self.sampled_client;
        let layout = match receiver.try_recv() {
            Ok((at, client, sample)) => {
                self.last = at;
                self.sampled_client = client;
                sample
            }
            Err(TryRecvError::Disconnected) => return false,
            Err(TryRecvError::Empty) => self.layout.clone(),
        };
        // Never leave stale artwork on a different page if a provider stalls.
        let Some(client) = client_bounds(self.parent) else {
            trace("could not resolve client bounds");
            return false;
        };
        if self.last.elapsed() > Duration::from_millis(400)
            || self.sampled_client != Some(client)
            || unsafe { IsWindowVisible(self.parent) == 0 || IsIconic(self.parent) != 0 }
            || (self.popup && unsafe { GetForegroundWindow() } != self.parent)
        {
            self.layout = None;
            self.pictures.clear();
            return true;
        }
        if layout == self.layout && previous_client == self.sampled_client {
            return true;
        }
        let first_layout = self.layout.is_none() && layout.is_some();
        if first_layout {
            trace("overview layout received");
        }
        self.layout = layout;
        let Some(layout) = &self.layout else {
            self.pictures.clear();
            return true;
        };
        let Some(viewport) = intersect(layout.pane, client) else {
            self.pictures.clear();
            return true;
        };
        let origin = if self.popup {
            POINT { x: 0, y: 0 }
        } else {
            POINT {
                x: client.left,
                y: client.top,
            }
        };
        let mut placed = 0;
        self.pictures.resize_with(1 + QUICK_ACTIONS.len(), || None);
        let bounds = std::iter::once(Some(layout.banner)).chain(layout.icons.iter().copied());
        for (index, (slot, bounds)) in self.pictures.iter_mut().zip(bounds).enumerate() {
            let Some((r, clip)) = bounds.and_then(|r| Some((r, intersect(r, viewport)?))) else {
                if let Some(picture) = slot {
                    unsafe {
                        ShowWindow(picture.hwnd, SW_HIDE);
                    }
                }
                continue;
            };
            let width = r.right - r.left;
            let height = r.bottom - r.top;
            if slot.as_ref().is_none_or(|p| p.size != (width, height)) {
                let action = index.checked_sub(1).map(|i| QUICK_ACTIONS[i].action);
                *slot = Picture::new(self.parent, self.popup, &self.data, action, width, height);
                if slot.is_none() {
                    trace("image creation failed");
                }
            }
            if let Some(picture) = slot {
                if picture.place(origin, r, clip, index == 0) {
                    placed += 1;
                } else {
                    trace("image placement failed");
                    *slot = None;
                }
            }
        }
        if first_layout {
            if placed == self.pictures.len() {
                trace("all seven images positioned");
            } else {
                trace("some images unavailable or outside viewport");
            }
        }
        true
    }
}

// Window ownership never crosses threads. The observer sends only rectangles
// and stops when the page closes or this thread drops the receiver.
thread_local! {
    static LAYER: RefCell<Option<Layer>> = const { RefCell::new(None) };
}

unsafe extern "system" fn tick(_: HWND, _: u32, timer: usize, _: u32) {
    let _ = LAYER.try_with(|cell| {
        let Ok(mut current) = cell.try_borrow_mut() else {
            return;
        };
        if let Some(layer) = current.as_mut() {
            if timer == layer.timer && !layer.update() {
                *current = None;
            }
        }
    });
}

pub(in crate::native_ui) fn detach() {
    LAYER.with(|cell| {
        if let Ok(mut layer) = cell.try_borrow_mut() {
            *layer = None;
        }
    });
}

pub(super) fn attach(config: &RuntimeConfig, summary: &Summary) {
    let Some(parent) = active_parent() else {
        detach();
        trace("no visible active window on render thread");
        return;
    };
    let data = Overview {
        title: localized(&config.language, "app.title"),
        profile: profile_line(config),
        activity: summary.activity(&config.language),
        labels: QUICK_ACTIONS
            .iter()
            .map(|b| action_label(&config.language, b))
            .collect(),
    };
    LAYER.with(|cell| {
        let Ok(mut current) = cell.try_borrow_mut() else {
            return;
        };
        if current
            .as_ref()
            .is_some_and(|layer| layer.parent == parent && layer.data == data)
        {
            return;
        }
        *current = None;
        let timer = unsafe { SetTimer(null_mut(), 0, 34, Some(tick)) };
        if timer == 0 {
            trace("overview timer registration failed");
            return;
        }
        trace("overview timer registered");
        let popup =
            unsafe { GetWindowLongW(parent, GWL_EXSTYLE) as u32 & WS_EX_NOREDIRECTIONBITMAP != 0 };
        if popup {
            trace("using owned artwork windows");
        }
        *current = Some(Layer {
            parent,
            popup,
            sampled_client: None,
            data,
            timer,
            receiver: None,
            last: Instant::now(),
            layout: None,
            pictures: Vec::new(),
        });
    });
}

#[test]
fn closing_before_first_tick_cancels_observation() {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetActiveWindow;
    let config = RuntimeConfig::default();
    let summary = Summary {
        plugins: None,
        errors: 0,
        themes: 0,
    };
    assert!(active_parent().is_none());
    attach(&config, &summary);
    LAYER.with(|layer| assert!(layer.borrow().is_none()));

    unsafe {
        let parent = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            w!("STATIC"),
            null(),
            WS_POPUP,
            0,
            0,
            1,
            1,
            null_mut(),
            null_mut(),
            null_mut(),
            null(),
        );
        assert!(!parent.is_null());
        ShowWindow(parent, SW_SHOWNOACTIVATE);
        SetActiveWindow(parent);
        attach(&config, &summary);
        let timer = LAYER.with(|cell| {
            let layer = cell.borrow();
            let layer = layer.as_ref().unwrap();
            assert!(layer.receiver.is_none());
            layer.timer
        });
        detach();
        // KillTimer can leave an already queued WM_TIMER in the message queue.
        tick(null_mut(), WM_TIMER, timer, 0);
        LAYER.with(|layer| assert!(layer.borrow().is_none()));

        attach(&config, &summary);
        let timer = LAYER.with(|cell| cell.borrow().as_ref().unwrap().timer);
        ShowWindow(parent, SW_HIDE);
        tick(null_mut(), WM_TIMER, timer, 0);
        LAYER.with(|layer| assert!(layer.borrow().is_none()));
        DestroyWindow(parent);
    }
}
