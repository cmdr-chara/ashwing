//! Experimental outbound-send feed: hooks the record/dispatch stage
//! `fn 0xe8b4d20` (verified live: outbound requests traverse it) and scans
//! the outgoing byte region for a chat-send body shaped `{"content":"..."}`.
//! Inbound gateway traffic carries `"content"` too but never with content as
//! the first JSON field, so that prefix is the outbound discriminator.
//! Gated by PHOENIX_SEND_HOOK=1 — experimental, observe-only (no drop).

use phoenix_gateway::Mem;

use crate::gateway::collect_image;
use crate::mem;
use crate::ws_probe;

// Same unique 30-byte prologue anchor + 19-byte aligned steal as the
// ws_probe rec_e8b4d20 entry — validated stable on DiscordDevelopment
// 2.0.101497.
const REC_ANCHOR: &[u8] = &[
    0x55, 0x56, 0x57, 0x53, 0x48, 0x81, 0xec, 0xf8, 0x0, 0x0, 0x0, 0x48, 0x8d, 0xac, 0x24, 0x80,
    0x0, 0x0, 0x0, 0x48, 0xc7, 0x45, 0x70, 0xfe, 0xff, 0xff, 0xff, 0x4c, 0x89, 0xc8,
];
const REC_PATCH_LEN: usize = 19;
const SCAN_MAX: usize = 6144;
const TEXT_MAX: usize = 1900;
const PREFIX: &[u8] = b"{\"content\":\"";

fn log_line(msg: &str) {
    use std::io::Write;
    let path =
        phoenix_plugin_runtime::config::default_config_root().join("send-hook.log");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{msg}");
    }
}

#[cfg(windows)]
unsafe fn region_copy(base: usize, want: usize) -> Option<Vec<u8>> {
    use windows_sys::Win32::System::Memory::{
        MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
        VirtualQuery,
    };
    if base < 0x10000 {
        return None;
    }
    let mut info: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    let got = unsafe {
        VirtualQuery(
            base as *const std::ffi::c_void,
            &mut info,
            std::mem::size_of_val(&info),
        )
    };
    if got == 0
        || info.State != MEM_COMMIT
        || info.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY) == 0
    {
        return None;
    }
    let end = info.BaseAddress as usize + info.RegionSize;
    let len = want.min(end.saturating_sub(base));
    if len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    unsafe {
        std::ptr::copy_nonoverlapping(base as *const u8, buf.as_mut_ptr(), len);
    }
    Some(buf)
}

/// Extracts the first `"content":"..."` value when the buffer begins with a
/// send-shaped JSON body. Returns the raw (still escaped) inner text.
fn extract_send_content(buf: &[u8]) -> Option<String> {
    let start = buf
        .windows(PREFIX.len())
        .position(|w| w == PREFIX)
        .map(|p| p + PREFIX.len())?;
    let mut out = Vec::with_capacity(256);
    let mut i = start;
    let mut escaped = false;
    while i < buf.len() && out.len() < TEXT_MAX {
        let b = buf[i];
        if escaped {
            escaped = false;
            out.push(b);
            i += 1;
            continue;
        }
        match b {
            b'\\' => {
                escaped = true;
                i += 1;
            }
            b'"' => break,
            0 => return None,
            _ => {
                out.push(b);
                i += 1;
            }
        }
    }
    if out.is_empty() {
        return None;
    }
    String::from_utf8(out).ok()
}

#[cfg(windows)]
unsafe extern "C" fn on_rec_hit(rcx: usize, _rdx: usize, r8: usize, r9: usize, _idx: usize) {
    // rcx is the record header {tag@0, kind@8, len@0x10 == r9, data_ptr@0x18};
    // the record payload — with the outbound text fragments observed live —
    // sits at data_ptr, not in the r8 scratch region.
    let hdr = match unsafe { region_copy(rcx, 32) } {
        Some(h) => h,
        None => return,
    };
    let data_ptr = usize::from_le_bytes(hdr[0x18..0x20].try_into().unwrap());
    let want = (r9.max(64)).min(SCAN_MAX);
    let Some(buf) = (unsafe { region_copy(data_ptr, want) }) else {
        return;
    };
    let _ = r8;
    let Some(content) = extract_send_content(&buf) else {
        return;
    };
    log_line(&format!("send-hit r8={r8:#x} r9={r9:#x} content={content:?}"));
    let Some(handle) = crate::ops::runtime() else {
        return;
    };
    let payload = serde_json::json!({
        "content": content,
        "seam": "rec_e8b4d20",
        "bytes": r9,
    });
    let _ = handle.dispatch("messages:send".to_string(), payload);
}

#[cfg(not(windows))]
unsafe extern "C" fn on_rec_hit(
    _rcx: usize,
    _rdx: usize,
    _r8: usize,
    _r9: usize,
    _idx: usize,
) {
}

#[cfg(windows)]
pub fn install() -> String {
    if std::env::var("PHOENIX_SEND_HOOK").ok().as_deref() != Some("1") {
        return "[send-hook] disabled (set PHOENIX_SEND_HOOK=1)".into();
    }
    let Some(image) = collect_image() else {
        return "[send-hook] process image not readable".into();
    };
    let hits = image.find_bytes(REC_ANCHOR);
    if hits.len() != 1 {
        return format!("[send-hook] rec anchor matched {}x", hits.len());
    }
    let func = hits[0];
    let replay = &REC_ANCHOR[..REC_PATCH_LEN];
    let handler = on_rec_hit as *const () as usize;
    let code = ws_probe::emit_probe_thunk(func, handler, replay, 0);
    let Some(thunk) = (unsafe { mem::alloc_memory_near(func, code.len()) }) else {
        return "[send-hook] thunk alloc failed".into();
    };
    let suspended = ws_probe::suspend_other_threads();
    unsafe {
        std::ptr::copy_nonoverlapping(code.as_ptr(), thunk as *mut u8, code.len());
        if !mem::protect_read_write_exec(func, REC_PATCH_LEN) {
            ws_probe::resume_threads(&suspended);
            return "[send-hook] protect failed".into();
        }
        let entry = func as *mut u8;
        *entry = 0x48;
        *entry.add(1) = 0xb8;
        std::ptr::write_unaligned(entry.add(2) as *mut u64, thunk as u64);
        *entry.add(10) = 0xff;
        *entry.add(11) = 0xe0;
        for i in 12..REC_PATCH_LEN {
            *entry.add(i) = 0x90;
        }
        let _ = mem::protect_read_exec(func, REC_PATCH_LEN);
        mem::flush_instruction_cache(func, REC_PATCH_LEN);
        mem::flush_instruction_cache(thunk, code.len());
    }
    ws_probe::resume_threads(&suspended);
    format!("[send-hook] rec_e8b4d20 hooked at {func:#x}")
}

#[cfg(not(windows))]
pub fn install() -> String {
    "[send-hook] windows-only seam".into()
}

pub fn install_logged() -> String {
    let msg = install();
    log_line(&msg);
    msg
}
