//! Start Menu/Desktop shortcuts through raw `IShellLinkW` COM, kept minimal.
//! The valuable one is the safe-mode link: when a new client build crashes the
//! runtime, the user can boot past plugins without a terminal.

#![cfg(windows)]

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

// CLSID_ShellLink {00021401-0000-0000-C000-000000000046}
const CLSID_SHELL_LINK: Guid = Guid {
    data1: 0x0002_1401,
    data2: 0,
    data3: 0,
    data4: [0xC0, 0, 0, 0, 0, 0, 0, 0x46],
};
// IID_IShellLinkW {000214F9-0000-0000-C000-000000000046}
const IID_ISHELL_LINK_W: Guid = Guid {
    data1: 0x0002_14F9,
    data2: 0,
    data3: 0,
    data4: [0xC0, 0, 0, 0, 0, 0, 0, 0x46],
};
// IID_IPersistFile {0000010B-0000-0000-C000-000000000046}
const IID_IPERSIST_FILE: Guid = Guid {
    data1: 0x0000_010B,
    data2: 0,
    data3: 0,
    data4: [0xC0, 0, 0, 0, 0, 0, 0, 0x46],
};

const COINIT_APARTMENTTHREADED: u32 = 0x2;
const CLSCTX_INPROC_SERVER: u32 = 0x1;

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoInitializeEx(reserved: *mut c_void, coinit: u32) -> i32;
    fn CoCreateInstance(
        clsid: *const Guid,
        outer: *mut c_void,
        clsctx: u32,
        iid: *const Guid,
        out: *mut *mut c_void,
    ) -> i32;
    fn CoUninitialize();
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetSpecialFolderPathW(hwnd: *mut c_void, path: *mut u16, csidl: i32, create: i32)
        -> i32;
}

const CSIDL_DESKTOPDIRECTORY: i32 = 0x10;
const CSIDL_PROGRAMS: i32 = 0x2;

unsafe fn vtable_entry(obj: *mut c_void, index: usize) -> *const c_void {
    unsafe {
        let vtable = *(obj as *const *const *const c_void);
        *vtable.add(index)
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn os_wide(text: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    text.encode_wide().chain(std::iter::once(0)).collect()
}

fn known_folder(csidl: i32) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut buf = [0u16; 260];
    let ok = unsafe { SHGetSpecialFolderPathW(ptr::null_mut(), buf.as_mut_ptr(), csidl, 0) };
    if ok == 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(PathBuf::from(std::ffi::OsString::from_wide(&buf[..len])))
}

/// Creates or overwrites one `.lnk` pointing at `target` with `args`.
fn create_link(
    link_path: &Path,
    target: &Path,
    args: &str,
    description: &str,
) -> Result<(), String> {
    unsafe {
        let hr = CoInitializeEx(ptr::null_mut(), COINIT_APARTMENTTHREADED);
        // RPC_E_CHANGED_MODE (0x80010106 as i32) means COM is already up here,
        // which is fine for our use.
        if hr < 0 && hr != 0x80010106u32 as i32 {
            return Err(format!("CoInitializeEx failed: {hr:#x}"));
        }
        let result = create_link_inner(link_path, target, args, description);
        CoUninitialize();
        result
    }
}

unsafe fn create_link_inner(
    link_path: &Path,
    target: &Path,
    args: &str,
    description: &str,
) -> Result<(), String> {
    unsafe {
        let mut link: *mut c_void = ptr::null_mut();
        let hr = CoCreateInstance(
            &CLSID_SHELL_LINK,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ISHELL_LINK_W,
            &mut link,
        );
        if hr < 0 || link.is_null() {
            return Err(format!("CoCreateInstance(ShellLink) failed: {hr:#x}"));
        }

        // IShellLinkW vtable slots (after the IUnknown trio):
        // 3 GetPath, 4 GetIDList, 5 SetIDList, 6 GetDescription, 7 SetDescription,
        // 8 GetWorkingDirectory, 9 SetWorkingDirectory, 10 GetArguments,
        // 11 SetArguments, 12 GetHotkey, 13 SetHotkey, 14 GetShowCmd, 15 SetShowCmd,
        // 16 GetIconLocation, 17 SetIconLocation, 18 SetRelativePath, 19 Resolve,
        // 20 SetPath
        type SetText = unsafe extern "system" fn(*mut c_void, *const u16) -> i32;
        let set_path: SetText = std::mem::transmute(vtable_entry(link, 20));
        let set_args: SetText = std::mem::transmute(vtable_entry(link, 11));
        let set_desc: SetText = std::mem::transmute(vtable_entry(link, 7));
        let set_icon: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32 =
            std::mem::transmute(vtable_entry(link, 17));
        type QueryInterface =
            unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32;
        let query_interface: QueryInterface = std::mem::transmute(vtable_entry(link, 0));
        type Release = unsafe extern "system" fn(*mut c_void) -> u32;
        let release: Release = std::mem::transmute(vtable_entry(link, 2));

        let target_w = os_wide(target.as_os_str());
        let args_w = wide(args);
        let desc_w = wide(description);
        let ok = set_path(link, target_w.as_ptr()) >= 0
            && set_args(link, args_w.as_ptr()) >= 0
            && set_desc(link, desc_w.as_ptr()) >= 0
            && set_icon(link, target_w.as_ptr(), 0) >= 0;
        if !ok {
            release(link);
            return Err("IShellLinkW setters failed".to_string());
        }

        let mut persist: *mut c_void = ptr::null_mut();
        let hr = query_interface(link, &IID_IPERSIST_FILE, &mut persist);
        if hr < 0 || persist.is_null() {
            release(link);
            return Err(format!("QueryInterface(IPersistFile) failed: {hr:#x}"));
        }
        // IPersistFile: 5 Load, 6 Save
        type Save = unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32;
        let save: Save = std::mem::transmute(vtable_entry(persist, 6));
        let release_file: Release = std::mem::transmute(vtable_entry(persist, 2));
        let link_w = os_wide(link_path.as_os_str());
        let hr = save(persist, link_w.as_ptr(), 1);
        release_file(persist);
        release(link);
        if hr < 0 {
            return Err(format!("IPersistFile::Save failed: {hr:#x}"));
        }
        Ok(())
    }
}

/// Installs (or with `remove`, deletes) the Phoenix shortcuts:
/// - Desktop + Start Menu: launch normally
/// - Start Menu: launch in safe mode (no plugins), the recovery path for a
///   client update that breaks the runtime.
pub fn sync(launcher: &Path, remove: bool) -> Result<(), String> {
    let Some(programs) = known_folder(CSIDL_PROGRAMS) else {
        return Err("cannot resolve Start Menu Programs folder".to_string());
    };
    let desktop = known_folder(CSIDL_DESKTOPDIRECTORY);
    let mut links = vec![
        (
            programs.join("Phoenix.lnk"),
            "launch".to_string(),
            "Discord with Phoenix",
        ),
        (
            programs.join("Phoenix (modalità sicura).lnk"),
            "launch --safe-mode".to_string(),
            "Discord with Phoenix, no plugins (recovery)",
        ),
    ];
    if let Some(desktop) = desktop {
        links.push((
            desktop.join("Phoenix.lnk"),
            "launch".to_string(),
            "Discord with Phoenix",
        ));
    }
    for (lnk, args, description) in &links {
        if remove {
            let _ = std::fs::remove_file(lnk);
            continue;
        }
        create_link(lnk, launcher, args, description)
            .map_err(|e| format!("{}: {e}", lnk.display()))?;
    }
    Ok(())
}
