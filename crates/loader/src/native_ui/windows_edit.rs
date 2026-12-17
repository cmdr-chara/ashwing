//! Windows owns editing, selection, paste and IME composition in this dialog.
//! Only IDOK reads the EDIT control. No client keyboard events are involved.

use std::ptr::null;
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::Dialogs::{GetOpenFileNameW, OPENFILENAMEW},
        Input::KeyboardAndMouse::GetActiveWindow,
        WindowsAndMessaging::*,
    },
};

use super::{
    DRAFT, FIELD_MAX, Field, SEARCH, SettingKind, URL_MAX, draft, localized_current,
    localized_format, mark_dirty, notify, plugin_input_kind, plugin_input_multiline, save_field,
    search_query, setting_kind,
};
use std::sync::Mutex;

const EDIT_ID: i32 = 100;
const EDIT_CLASS: u16 = 0x81;
const BUTTON_CLASS: u16 = 0x80;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

// Win32 standard DLGTEMPLATE, followed by DWORD-aligned DLGITEMTEMPLATEs.
// Keep the edited value out of the template. Win32 reads NUL-terminated labels.
fn template(title: &str, multiline: bool, password: bool, confirm: &str, cancel: &str) -> Vec<u32> {
    let height = if multiline { 84 } else { 16 };
    let style =
        WS_POPUP | WS_CAPTION | WS_SYSMENU | (DS_MODALFRAME | DS_CENTER | DS_SETFONT) as u32;
    let mut words = vec![
        style as u16,
        (style >> 16) as u16,
        0,
        0,
        3,
        0,
        0,
        264,
        height + 46,
        0,
        0,
    ];
    words.extend(wide(title));
    words.push(9);
    words.extend(wide("Segoe UI"));

    let mut add = |class, id: i32, rect: [u16; 4], extra: u32, text: &str| {
        if words.len() % 2 != 0 {
            words.push(0);
        }
        let style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | extra;
        words.extend([style as u16, (style >> 16) as u16, 0, 0]);
        words.extend(rect);
        words.extend([id as u16, 0xffff, class]);
        words.extend(wide(text));
        words.push(0);
    };
    let edit_style = if multiline {
        WS_VSCROLL | (ES_MULTILINE | ES_WANTRETURN | ES_AUTOVSCROLL) as u32
    } else if password {
        // ES_PASSWORD masks the control, so tokens never render on screen.
        ES_AUTOHSCROLL as u32 | 0x20
    } else {
        ES_AUTOHSCROLL as u32
    };
    add(
        EDIT_CLASS,
        EDIT_ID,
        [10, 10, 244, height],
        WS_BORDER | edit_style,
        "",
    );
    add(
        BUTTON_CLASS,
        IDOK,
        [134, height + 18, 56, 18],
        BS_DEFPUSHBUTTON as u32,
        confirm,
    );
    add(
        BUTTON_CLASS,
        IDCANCEL,
        [198, height + 18, 56, 18],
        0,
        cancel,
    );
    words
        .chunks(2)
        .map(|pair| {
            u32::from(pair[0]) | (u32::from(pair.get(1).copied().unwrap_or_default()) << 16)
        })
        .collect()
}

unsafe extern "system" fn dialog(hwnd: HWND, message: u32, w: WPARAM, l: LPARAM) -> isize {
    // The synchronous dialog owns the loan of this buffer until EndDialog.
    unsafe {
        match message {
            WM_INITDIALOG => {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, l);
                let buffer = &*(l as *const Vec<u16>);
                if SetDlgItemTextW(hwnd, EDIT_ID, buffer.as_ptr()) == 0 {
                    EndDialog(hwnd, -1);
                }
                1
            }
            WM_COMMAND if w as u16 == IDOK as u16 => {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Vec<u16>;
                let edit = GetDlgItem(hwnd, EDIT_ID);
                if ptr.is_null() || edit.is_null() {
                    EndDialog(hwnd, -1);
                    return 1;
                }
                let len = GetWindowTextLengthW(edit);
                // Each scalar can take two UTF-16 units, including CRLF expansion.
                if !(0..=2 * URL_MAX as i32).contains(&len) {
                    EndDialog(hwnd, -1);
                    return 1;
                }
                let mut output = vec![0; len as usize + 1];
                let copied = GetDlgItemTextW(hwnd, EDIT_ID, output.as_mut_ptr(), len + 1);
                if copied != len as u32 {
                    EndDialog(hwnd, -1);
                    return 1;
                }
                output.truncate(copied as usize);
                *ptr = output;
                EndDialog(hwnd, IDOK as isize);
                1
            }
            WM_CLOSE | WM_COMMAND if message == WM_CLOSE || w as u16 == IDCANCEL as u16 => {
                EndDialog(hwnd, IDCANCEL as isize);
                1
            }
            _ => 0,
        }
    }
}

fn prompt(
    title: &str,
    initial: &str,
    multiline: bool,
    password: bool,
    confirm: &str,
) -> Result<Option<String>, ()> {
    if title.contains('\0') || initial.contains('\0') {
        return Err(());
    }
    let cancel = localized_current("action.cancel");
    let template = template(title, multiline, password, confirm, cancel);
    let mut buffer = wide(&initial.replace("\r\n", "\n").replace('\n', "\r\n"));
    // The template is DWORD-aligned and both allocations outlive the modal loop.
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            template.as_ptr().cast(),
            GetActiveWindow(),
            Some(dialog),
            std::ptr::addr_of_mut!(buffer) as LPARAM,
        )
    };
    match result as i32 {
        IDOK => String::from_utf16(&buffer)
            .map(|value| Some(value.replace("\r\n", "\n")))
            .map_err(|_| ()),
        IDCANCEL => Ok(None),
        _ => Err(()),
    }
}

/// The common file-open dialog for plugin installs: a `.js`/`.wasm` single file, or a
/// `plugin.json` selecting the whole package directory it lives in.
pub(super) fn pick_plugin_file() -> Option<std::path::PathBuf> {
    let filter = wide("Plugin (*.js;*.wasm;plugin.json)\0*.js;*.wasm;plugin.json\0All files\0*.*\0");
    let title = wide("Install Plugin");
    let mut file = [0u16; 1024];
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = unsafe { GetActiveWindow() };
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file.as_mut_ptr();
    ofn.nMaxFile = file.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    // OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_HIDEREADONLY | OFN_NOCHANGEDIR
    ofn.Flags = 0x00000800 | 0x00001000 | 0x00000004 | 0x00000008;
    if unsafe { GetOpenFileNameW(&mut ofn) } == 0 {
        return None;
    }
    let end = file.iter().position(|c| *c == 0).unwrap_or(file.len());
    String::from_utf16(&file[..end]).ok().map(std::path::PathBuf::from)
}

pub(super) fn edit(field: Field) {
    // A modal message loop may re-enter the host. Never open a nested editor.
    static ACTIVE: Mutex<()> = Mutex::new(());
    let Ok(_guard) = ACTIVE.try_lock() else {
        return;
    };
    let (label, multiline, password) = match field {
        Field::Search => (localized_current("action.search"), false, false),
        Field::ThemeUrl => (localized_current("action.edit_online_theme_urls"), true, false),
        Field::ProfileRename(name) => (name, false, false),
        Field::Setting(path) => match setting_kind(path) {
            None => return,
            Some(SettingKind::Secret) => (path, false, true),
            kind => (path, kind == Some(SettingKind::TextArea), false),
        },
        Field::PluginInput(path) => match plugin_input_kind(path).as_deref() {
            None => return,
            Some("secret") => (path, false, true),
            _ => (path, plugin_input_multiline(path), false),
        },
        Field::GithubToken => (localized_current("action.set_github_token"), false, true),
        Field::PluginInstallUrl => (localized_current("action.install_plugin_url"), false, false),
        Field::PluginCode(id) => (id, true, false),
        Field::ConsoleEval => (localized_current("action.console_eval"), true, false),
    };
    let initial = if field == Field::Search {
        search_query()
    } else {
        draft()
    };
    let confirm = localized_current(if field == Field::Search {
        "action.search"
    } else {
        "action.save"
    });
    let limit = if multiline || field == Field::PluginInstallUrl {
        URL_MAX
    } else {
        FIELD_MAX
    };
    let result = prompt(&format!("Ashwing — {label}"), &initial, multiline, password, confirm);
    let value = match result {
        Ok(None) => return,
        Ok(Some(value)) if value.chars().count() <= limit => value,
        problem => {
            let body = if problem.is_err() {
                localized_current("windows.edit_failed").to_owned()
            } else {
                localized_format("windows.too_long", &[("max", &limit.to_string())])
            };
            notify(
                phoenix_plugin_runtime::notifications::NotificationSeverity::Warning,
                "ui",
                localized_current("notice.text_input_unavailable"),
                &body,
            );
            return;
        }
    };
    if field == Field::Search {
        if let Ok(mut query) = SEARCH.lock() {
            *query = value;
        }
    } else {
        let Ok(mut draft) = DRAFT.lock() else { return };
        *draft = value;
        drop(draft);
        save_field(field);
    }
    mark_dirty();
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exercise the real Win32 template and callback. Finish during initialization,
    // before the window becomes visible, without using the desktop or a client.
    unsafe extern "system" fn exercise<const COMMAND: i32>(
        hwnd: HWND,
        msg: u32,
        w: WPARAM,
        l: LPARAM,
    ) -> isize {
        unsafe {
            let handled = dialog(hwnd, msg, w, l);
            if msg == WM_INITDIALOG {
                let value = wide("caffè\r\n東京");
                if GetDlgItem(hwnd, COMMAND).is_null()
                    || GetWindowTextLengthW(GetDlgItem(hwnd, EDIT_ID)) != 3
                    || SetDlgItemTextW(hwnd, EDIT_ID, value.as_ptr()) == 0
                {
                    EndDialog(hwnd, -1);
                } else {
                    dialog(hwnd, WM_COMMAND, COMMAND as WPARAM, 0);
                }
            }
            handled
        }
    }

    fn run<const COMMAND: i32>() -> Vec<u16> {
        let template = template("Ashwing", true, "Salva", "Annulla");
        let mut buffer = wide("abc");
        let result = unsafe {
            DialogBoxIndirectParamW(
                GetModuleHandleW(null()),
                template.as_ptr().cast(),
                std::ptr::null_mut(),
                Some(exercise::<COMMAND>),
                std::ptr::addr_of_mut!(buffer) as LPARAM,
            )
        };
        assert_eq!(result, COMMAND as isize);
        buffer
    }

    #[test]
    fn confirm_reads_multiline_unicode_and_cancel_preserves_original() {
        assert_eq!(String::from_utf16(&run::<IDOK>()).unwrap(), "caffè\r\n東京");
        assert_eq!(run::<IDCANCEL>(), wide("abc"));
    }

    #[test]
    fn reject_embedded_nuls_before_constructing_a_dialog() {
        assert!(prompt("name\0title", "", false, "Save").is_err());
        assert!(prompt("name", "value\0more", false, "Save").is_err());
    }
}
