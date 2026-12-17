//! System tray icon for the Windows launcher, which stays resident for the
//! whole client lifetime. One icon with a popup menu: open the plugins or
//! backup folder, or quit the patcher (the client keeps running).

#![cfg(windows)]

use std::path::PathBuf;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::Console::GetConsoleWindow;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{NOTIFYICONDATAW, Shell_NotifyIconW};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const WM_TRAYICON: u32 = WM_USER + 1;
const IDM_PLUGINS: usize = 1;
const IDM_BACKUP: usize = 2;
const IDM_CONSOLE: usize = 3;
const IDM_QUIT: usize = 4;

struct Menu {
    plugins: &'static str,
    backup: &'static str,
    console_show: &'static str,
    console_hide: &'static str,
    quit: &'static str,
}

fn menu_labels(italian: bool) -> Menu {
    if italian {
        Menu {
            plugins: "Apri cartella plugin",
            backup: "Apri cartella backup",
            console_show: "Mostra console",
            console_hide: "Nascondi console",
            quit: "Esci dal patcher (Discord resta aperto)",
        }
    } else {
        Menu {
            plugins: "Open plugins folder",
            backup: "Open backup folder",
            console_show: "Show console",
            console_hide: "Hide console",
            quit: "Quit patcher (Discord keeps running)",
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

struct State {
    plugins_dir: PathBuf,
    backup_dir: PathBuf,
    italian: bool,
    console_hidden: bool,
}

static mut STATE: Option<State> = None;

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_TRAYICON => {
                let mouse = (l & 0xffff) as u32;
                if mouse == WM_RBUTTONUP || mouse == WM_CONTEXTMENU {
                    show_menu(hwnd);
                }
                0
            }
            WM_COMMAND => {
                let id = w & 0xffff;
                match id {
                    IDM_PLUGINS | IDM_BACKUP => {
                        let path = {
                            let state = (&raw const STATE).as_ref().and_then(|s| s.as_ref());
                            state.map(|s| {
                                if id == IDM_PLUGINS {
                                    s.plugins_dir.clone()
                                } else {
                                    s.backup_dir.clone()
                                }
                            })
                        };
                        if let Some(path) = path {
                            let _ = std::process::Command::new("explorer.exe")
                                .arg(path)
                                .spawn();
                        }
                        0
                    }
                    IDM_CONSOLE => {
                        let console = GetConsoleWindow();
                        if !console.is_null() {
                            let hidden = {
                                let state =
                                    (&raw mut STATE).as_mut().and_then(|s| s.as_mut());
                                match state {
                                    Some(s) => {
                                        s.console_hidden = !s.console_hidden;
                                        s.console_hidden
                                    }
                                    None => false,
                                }
                            };
                            ShowWindow(console, if hidden { SW_HIDE } else { SW_SHOW });
                        }
                        0
                    }
                    IDM_QUIT => {
                        std::process::exit(0);
                    }
                    _ => 0,
                }
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, w, l),
        }
    }
}

unsafe fn show_menu(hwnd: HWND) {
    unsafe {
        let labels = {
            let state = (&raw const STATE).as_ref().and_then(|s| s.as_ref());
            match state {
                Some(s) => (menu_labels(s.italian), s.console_hidden),
                None => return,
            }
        };
        let (menu, hidden) = labels;
        let popup = CreatePopupMenu();
        if popup.is_null() {
            return;
        }
        let add = |id: usize, text: &str| {
            let wide = wide(text);
            AppendMenuW(popup, MF_STRING, id, wide.as_ptr());
        };
        add(IDM_PLUGINS, menu.plugins);
        add(IDM_BACKUP, menu.backup);
        add(
            IDM_CONSOLE,
            if hidden {
                menu.console_show
            } else {
                menu.console_hide
            },
        );
        AppendMenuW(popup, MF_SEPARATOR, 0, null_mut());
        add(IDM_QUIT, menu.quit);
        let mut pt: POINT = std::mem::zeroed();
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(
            popup,
            TPM_RIGHTBUTTON | TPM_BOTTOMALIGN,
            pt.x,
            pt.y,
            0,
            hwnd,
            null_mut(),
        );
        DestroyMenu(popup);
    }
}

/// Spawns the tray thread; returns immediately. The icon lives as long as the
/// launcher process — when the client exits, the launcher exits and the icon
/// goes with it.
pub fn spawn(plugins_dir: PathBuf, backup_dir: PathBuf, italian: bool) {
    std::thread::Builder::new()
        .name("phoenix-tray".into())
        .spawn(move || unsafe {
            STATE = Some(State {
                plugins_dir,
                backup_dir,
                italian,
                console_hidden: false,
            });

            let class_name = wide("PhoenixTrayWindow");
            let instance = GetModuleHandleW(null_mut());
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wndproc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: instance,
                hIcon: null_mut(),
                hCursor: null_mut(),
                hbrBackground: null_mut(),
                lpszMenuName: null_mut(),
                lpszClassName: class_name.as_ptr(),
            };
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                instance,
                null_mut(),
            );
            if hwnd.is_null() {
                eprintln!("tray: window creation failed");
                return;
            }

            let tooltip = wide("Phoenix Patcher");
            let mut icon: NOTIFYICONDATAW = std::mem::zeroed();
            icon.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            icon.hWnd = hwnd;
            icon.uID = 1;
            icon.uFlags = 0x1 | 0x2 | 0x4; // NIF_MESSAGE | NIF_ICON | NIF_TIP
            icon.uCallbackMessage = WM_TRAYICON;
            icon.hIcon = LoadIconW(null_mut(), IDI_APPLICATION);
            let tip_len = tooltip.len().min(127);
            icon.szTip[..tip_len].copy_from_slice(&tooltip[..tip_len]);
            if Shell_NotifyIconW(0x0, &icon) == 0 {
                // NIM_ADD
                eprintln!("tray: Shell_NotifyIconW add failed");
                return;
            }

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            Shell_NotifyIconW(0x2, &icon); // NIM_DELETE
        })
        .ok();
}
