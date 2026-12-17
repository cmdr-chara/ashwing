//! Transient toast overlay for Windows: a small borderless topmost window,
//! painted dark with light text, bottom-center of the client window (or the
//! primary screen as fallback). Created once, reused, hidden by a timer.
//! No client seam needed — the overlay floats over whatever renders below.

#![cfg(windows)]

use std::ptr::null_mut;
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const WM_SHOW_TOAST: u32 = WM_USER + 0x31;
const TOAST_TIMER_ID: usize = 7;
const TOAST_MS: u32 = 4000;
const MAX_W: i32 = 520;
const PAD: i32 = 14;

static PENDING: Mutex<Vec<String>> = Mutex::new(Vec::new());
static mut HWND_TOAST: HWND = null_mut();
static mut TEXT: Vec<u16> = Vec::new();

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_SHOW_TOAST => {
                let next = PENDING.lock().ok().and_then(|mut q| q.pop());
                if let Some(text) = next {
                    TEXT = wide(&text);
                    layout_and_show(hwnd);
                    SetTimer(hwnd, TOAST_TIMER_ID, TOAST_MS, None);
                }
                0
            }
            WM_TIMER => {
                if w == TOAST_TIMER_ID {
                    KillTimer(hwnd, TOAST_TIMER_ID);
                    ShowWindow(hwnd, SW_HIDE);
                }
                0
            }
            WM_PAINT => {
                let mut ps: PAINTSTRUCT = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc: RECT = std::mem::zeroed();
                GetClientRect(hwnd, &mut rc);
                let brush = CreateSolidBrush(0x0028_2623); // dark warm gray (BGR)
                let pen = CreatePen(PS_SOLID, 1, 0x0055_4f47);
                let old_brush = SelectObject(hdc, brush);
                let old_pen = SelectObject(hdc, pen);
                RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, 14, 14);
                SelectObject(hdc, old_brush);
                SelectObject(hdc, old_pen);
                DeleteObject(brush);
                DeleteObject(pen);

                SetBkMode(hdc, TRANSPARENT as i32);
                SetTextColor(hdc, 0x00e8e4de); // near-white (BGR)
                let font = CreateFontW(
                    -14, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0,
                    wide("Segoe UI").as_ptr(),
                );
                let old_font = SelectObject(hdc, font);
                let mut text_rc = RECT {
                    left: rc.left + PAD,
                    top: rc.top + 6,
                    right: rc.right - PAD,
                    bottom: rc.bottom - 6,
                };
                let text = &*(&raw const TEXT);
                if !text.is_empty() {
                    DrawTextW(
                        hdc,
                        text.as_ptr() as *mut u16,
                        -1,
                        &mut text_rc,
                        DT_WORDBREAK | DT_CENTER | DT_VCENTER | DT_NOPREFIX,
                    );
                }
                SelectObject(hdc, old_font);
                DeleteObject(font);
                EndPaint(hwnd, &ps);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, w, l),
        }
    }
}

/// Measures the text and sizes/positions the window bottom-center of the
/// foreground window's monitor area, then shows it without stealing focus.
unsafe fn layout_and_show(hwnd: HWND) {
    unsafe {
        let hdc = GetDC(hwnd);
        let font = CreateFontW(-14, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, wide("Segoe UI").as_ptr());
        let old_font = SelectObject(hdc, font);
        let text = &*(&raw const TEXT);
        let mut measure = RECT {
            left: 0,
            top: 0,
            right: MAX_W - PAD * 2,
            bottom: 0,
        };
        let height = if text.is_empty() {
            20
        } else {
            DrawTextW(
                hdc,
                text.as_ptr() as *mut u16,
                -1,
                &mut measure,
                DT_WORDBREAK | DT_CALCRECT | DT_NOPREFIX,
            )
        };
        SelectObject(hdc, old_font);
        DeleteObject(font);
        ReleaseDC(hwnd, hdc);

        let win_w = MAX_W.min((measure.right - measure.left) + PAD * 2 + 8);
        let win_h = (height + 28).max(36);

        // bottom-center of the foreground window when it has a usable rect,
        // else bottom-center of the primary display
        let mut anchor = RECT {
            left: 0,
            top: 0,
            right: GetSystemMetrics(SM_CXSCREEN),
            bottom: GetSystemMetrics(SM_CYSCREEN),
        };
        let fg = GetForegroundWindow();
        if !fg.is_null() {
            let mut rc: RECT = std::mem::zeroed();
            if GetWindowRect(fg, &mut rc) != 0 && rc.right - rc.left > 200 {
                anchor = rc;
            }
        }
        let x = anchor.left + ((anchor.right - anchor.left) - win_w) / 2;
        let y = anchor.bottom - win_h - 90;
        SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            x.max(anchor.left + 8),
            y,
            win_w,
            win_h,
            SWP_NOACTIVATE | SWP_SHOWWINDOW,
        );
    }
}

/// Spawns the toast thread once; later calls reuse it.
pub fn start() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        std::thread::Builder::new()
            .name("phoenix-toast".into())
            .spawn(|| unsafe {
                let class = wide("PhoenixToastWindow");
                let wc = WNDCLASSW {
                    style: 0,
                    lpfnWndProc: Some(wndproc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: null_mut(),
                    hIcon: null_mut(),
                    hCursor: null_mut(),
                    hbrBackground: null_mut(),
                    lpszMenuName: null_mut(),
                    lpszClassName: class.as_ptr(),
                };
                RegisterClassW(&wc);
                let hwnd = CreateWindowExW(
                    WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                    class.as_ptr(),
                    class.as_ptr(),
                    WS_POPUP,
                    0,
                    0,
                    0,
                    0,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                );
                if hwnd.is_null() {
                    return;
                }
                HWND_TOAST = hwnd;
                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            })
            .ok();
    });
}

/// Queues a toast for display. Safe from any thread; no-op off-Windows or if
/// the window never came up. New text replaces a toast still on screen.
pub fn show(text: &str) {
    start();
    if let Ok(mut q) = PENDING.lock() {
        q.clear();
        q.push(text.chars().take(500).collect());
    }
    unsafe {
        // the first show can race the window creation on the toast thread —
        // give it a brief spin before dropping the message on the floor
        for _ in 0..50 {
            if !HWND_TOAST.is_null() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let hwnd = HWND_TOAST;
        if !hwnd.is_null() {
            PostMessageW(hwnd, WM_SHOW_TOAST, 0, 0);
        }
    }
}
