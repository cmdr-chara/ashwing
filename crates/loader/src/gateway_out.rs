//! Outbound gateway frame hook: detours the serializer function that writes
//! `{"op":..,"d":..}` frames before they reach the websocket. Located via the
//! function's 32-byte prologue (verified stable on 2.0.101497); the thunk
//! replays the prologue, calls the remainder of the original, then inspects
//! the populated output buffer -- a Rust `String`-shaped {ptr, cap, len} -- and
//! dispatches `gateway:send`. A `drop` verdict zeroes the buffer length so
//! the caller enqueues nothing.
//!
//! Seam facts in docs/seam-recon-notes.md ("outbound serializer located").
//! Windows/Linux x86_64 only; macOS uses the separate rustls plaintext seam.

use std::ffi::c_void;
use std::sync::OnceLock;

#[cfg(windows)]
use phoenix_gateway::Mem;
use phoenix_plugin_runtime::RuntimeHandle;
use phoenix_plugin_runtime::engine::HookAction;

#[cfg(windows)]
use crate::gateway::collect_image;
use crate::mem;

/// First 32 bytes of the serializer at rva 0xe8b7a60 on 2.0.101497:
///   push rbp; push r14; push rsi; push rdi; push rbx
///   sub rsp, 0x2a0
///   lea rbp, [rsp+0x80]
///   mov qword [rbp+0x218], -2
const PROLOGUE: &[u8] = &[
    0x55, 0x41, 0x56, 0x56, 0x57, 0x53, 0x48, 0x81, 0xec, 0xa0, 0x02, 0x00,
    0x00, 0x48, 0x8d, 0xac, 0x24, 0x80, 0x00, 0x00, 0x00, 0x48, 0xc7, 0x85,
    0x18, 0x02, 0x00, 0x00, 0xfe, 0xff, 0xff, 0xff,
];
const PROLOGUE_LEN: usize = 32;
const MAX_FRAME: usize = 65536;

/// Prologue of the outbound Vec::push (enqueue) at rva 0xe8af440 on
/// 2.0.101497 — every serialized gateway command flows through this record
/// queue before the transport drains it to the websocket.
///   push rbp; push rsi; push rdi; sub rsp,0x30; lea rbp,[rsp+0x30]
const PUSH_PROLOGUE: &[u8] = &[
    0x55, 0x56, 0x57, 0x48, 0x83, 0xec, 0x30, 0x48, 0x8d, 0x6c, 0x24, 0x30,
];
/// Search anchor: prologue plus the Vec-push body (cap/len check), unique
/// enough to pin the enqueue function alone.
#[cfg(any(windows, test))]
const PUSH_ANCHOR: &[u8] = &[
    0x55, 0x56, 0x57, 0x48, 0x83, 0xec, 0x30, 0x48, 0x8d, 0x6c, 0x24, 0x30,
    0x48, 0xc7, 0x45, 0xf8, 0xfe, 0xff, 0xff, 0xff, 0x48, 0x89, 0x55, 0xf0,
    0x48, 0x89, 0xce, 0x48, 0x8b, 0x79, 0x10, 0x48, 0x3b, 0x39, 0x75, 0x09,
    0x48, 0x89, 0xf1, 0xe8, 0x64, 0x2f, 0x49, 0xf2,
];
const PUSH_PATCH_LEN: usize = 12;
/// Bytes of the outbound record scanned for (ptr,len) JSON fields.
const RECORD_SCAN: usize = 0x48;


static RUNTIME: OnceLock<RuntimeHandle> = OnceLock::new();
static INSTALLED: OnceLock<()> = OnceLock::new();

pub fn attach_runtime(handle: RuntimeHandle) {
    let _ = RUNTIME.set(handle);
}

const VERDICT_CONTINUE: u32 = 0;
const VERDICT_DROP: u32 = 1;

/// Called by the thunk after the original serializer returned.
/// `out` points at the caller's output slot: {ptr, cap, len} (Rust String).
/// Returns VERDICT_DROP to zero `len` so the frame is never enqueued.
unsafe extern "C" fn on_gateway_frame(out: *mut usize, ctx: usize) -> u32 {
    let caught = std::panic::catch_unwind(|| -> u32 {
        if out.is_null() {
            return VERDICT_CONTINUE;
        }
        let (ptr, _cap, len) = unsafe {
            (
                *out as *const u8,
                *out.add(1),
                *out.add(2),
            )
        };
        if ptr.is_null() || len == 0 || len > MAX_FRAME {
            return VERDICT_CONTINUE;
        }
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
        let frame = String::from_utf8_lossy(bytes).into_owned();
        let payload = serde_json::json!({
            "frame": frame,
            "ctx": format!("{:#x}", ctx),
        });
        let Some(handle) = RUNTIME.get() else {
            return VERDICT_CONTINUE;
        };
        match handle.dispatch("gateway-send:frame".to_string(), payload) {
            Ok(HookAction::Drop) => {
                // SAFETY: `out` is the caller's live String field.
                unsafe { *out.add(2) = 0 };
                VERDICT_DROP
            }
            Ok(HookAction::Modify { payload }) => {
                let Some(new_frame) = payload.get("frame").and_then(|v| v.as_str())
                else {
                    return VERDICT_CONTINUE;
                };
                let nb = new_frame.as_bytes();
                if nb.len() <= _cap {
                    // SAFETY: fits inside the existing allocation; `out` is
                    // the caller's live String {ptr, cap, len}.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            nb.as_ptr(),
                            *out as *mut u8,
                            nb.len(),
                        );
                        *out.add(2) = nb.len();
                    }
                } else {
                    // Replacement does not fit the caller's allocation; we
                    // cannot realloc a foreign buffer, so drop instead of
                    // sending a truncated frame.
                    unsafe { *out.add(2) = 0 };
                    return VERDICT_DROP;
                }
                VERDICT_CONTINUE
            }
            _ => VERDICT_CONTINUE,
        }
    });
    caught.unwrap_or(VERDICT_CONTINUE)
}

/// Emits the detour thunk for a post-call serializer hook.
///
/// Layout: replay copied prologue; save volatile regs incl. rcx/rdx (out &
/// ctx args); call original+PROLOGUE_LEN; call handler(out, ctx); restore;
/// ret. The serializer is a normal function so a `ret` returns to its caller.
fn emit_thunk(func: usize, handler: usize, out_saved_slot: usize) -> Vec<u8> {
    let mut code = Vec::with_capacity(160);
    code.extend_from_slice(PROLOGUE); // replay original prologue
    // save volatile regs (rcx=out, rdx=ctx needed afterwards)
    for b in [0x50, 0x51, 0x52] {
        code.push(b); // rax rcx rdx
    }
    code.extend_from_slice(&[0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53]); // r8 r9 r10 r11
    code.push(0x53); // rbx
    code.extend_from_slice(&[0x48, 0x89, 0xe3]); // mov rbx, rsp
    code.extend_from_slice(&[0x48, 0x83, 0xe4, 0xf0]); // and rsp,-16
    code.extend_from_slice(&[0x48, 0x83, 0xec, 0x20]); // sub rsp,0x20
    // stash out ptr into a global slot (survives the call)
    code.extend_from_slice(&[0x48, 0xb8]); // mov rax, out_saved_slot
    code.extend_from_slice(&(out_saved_slot as u64).to_le_bytes());
    code.extend_from_slice(&[0x48, 0x89, 0x08]); // mov [rax], rcx
    code.extend_from_slice(&[0x48, 0x89, 0x50, 0x08]); // mov [rax+8], rdx
    code.extend_from_slice(&[0x48, 0xb8]); // mov rax, func+PROLOGUE_LEN
    code.extend_from_slice(&((func + PROLOGUE_LEN) as u64).to_le_bytes());
    code.extend_from_slice(&[0xff, 0xd0]); // call rax
    // handler(out_saved, ctx_saved)
    code.extend_from_slice(&[0x48, 0xb8]); // mov rax, out_saved_slot
    code.extend_from_slice(&(out_saved_slot as u64).to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8b, 0x08]); // mov rcx, [rax]
    code.extend_from_slice(&[0x48, 0x8b, 0x50, 0x08]); // mov rdx, [rax+8]
    code.extend_from_slice(&[0x48, 0xb8]); // mov rax, handler
    code.extend_from_slice(&(handler as u64).to_le_bytes());
    code.extend_from_slice(&[0xff, 0xd0]); // call rax
    code.extend_from_slice(&[0x48, 0x89, 0xdc]); // mov rsp, rbx
    code.extend_from_slice(&[0x5b]); // pop rbx
    code.extend_from_slice(&[0x41, 0x5b, 0x41, 0x5a, 0x41, 0x59, 0x41, 0x58]); // r11..r8
    code.extend_from_slice(&[0x5a, 0x59]); // rdx rcx
    code.push(0x58); // rax (return value of original is discarded -- the
    // caller only consumes the out buffer)
    code.push(0xc3); // ret
    code
}

use std::sync::atomic::AtomicUsize;

/// Scans the 72-byte outbound record for a (ptr, len) pair whose bytes are a
/// plausible JSON frame (starts with '{').
#[cfg(windows)]
unsafe fn record_frame(record: *const usize) -> Option<String> {
    if record.is_null() {
        return None;
    }
    for off in (0..RECORD_SCAN).step_by(8) {
        let (ptr, len) = unsafe {
            (
                *record.add(off / 8) as *const u8,
                *record.add(off / 8 + 1),
            )
        };
        if ptr.is_null() || !(1..=MAX_FRAME).contains(&len) {
            continue;
        }
        // Validate the candidate pointer before dereferencing: record slots
        // hold small integers (tag/opcode) that are not pointers at all, and
        // reading through them is an access violation catch_unwind cannot
        // stop on Windows.
        let readable = unsafe {
            use windows_sys::Win32::System::Memory::{
                MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_READONLY,
                PAGE_READWRITE, PAGE_WRITECOPY, VirtualQuery,
            };
            let mut info: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let got = VirtualQuery(
                ptr as *const std::ffi::c_void,
                &mut info,
                std::mem::size_of_val(&info),
            );
            got != 0
                && info.State == MEM_COMMIT
                && info.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY) != 0
        };
        if !readable {
            continue;
        }
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len.min(MAX_FRAME)) };
        if bytes.first() != Some(&b'{') || !bytes.is_ascii() {
            continue;
        }
        return Some(String::from_utf8_lossy(bytes).into_owned());
    }
    None
}

/// Linux readability probe: pread one byte from /proc/self/mem at the
/// candidate address — succeeds only when the page is mapped and readable,
/// without risking a SIGSEGV catch_unwind could not stop either.
#[cfg(not(windows))]
fn readable(ptr: *const u8) -> bool {
    if ptr.is_null() {
        return false;
    }
    unsafe {
        let fd = libc::open(b"/proc/self/mem\0".as_ptr() as *const i8, libc::O_RDONLY);
        if fd < 0 {
            return false;
        }
        let mut byte = 0u8;
        let got = libc::pread(fd, &mut byte as *mut u8 as *mut c_void, 1, ptr as i64);
        libc::close(fd);
        got == 1
    }
}

#[cfg(not(windows))]
unsafe fn record_frame(record: *const usize) -> Option<String> {
    if record.is_null() {
        return None;
    }
    for off in (0..RECORD_SCAN).step_by(8) {
        let (ptr, len) = unsafe {
            (
                *record.add(off / 8) as *const u8,
                *record.add(off / 8 + 1),
            )
        };
        if ptr.is_null() || !(1..=MAX_FRAME).contains(&len) {
            continue;
        }
        if !readable(ptr) {
            continue;
        }
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len.min(MAX_FRAME)) };
        if bytes.first() != Some(&b'{') || !bytes.is_ascii() {
            continue;
        }
        return Some(String::from_utf8_lossy(bytes).into_owned());
    }
    None
}

/// Entry-time handler for the enqueue push: `queue` (rcx) is the Vec
/// {cap,data,len}, `record` (rdx) the 72-byte command. Drop verdict skips
/// the push entirely — the frame never reaches the wire.
unsafe extern "C" fn on_outbound(queue: usize, record: *const usize) -> u32 {
    let caught = std::panic::catch_unwind(|| -> u32 {
        let frame = unsafe { record_frame(record) };
        let mut fields = Vec::new();
        if !record.is_null() {
            for i in 0..RECORD_SCAN / 8 {
                fields.push(serde_json::json!(format!(
                    "{:#x}",
                    unsafe { *record.add(i) }
                )));
            }
        }
        let payload = serde_json::json!({
            "frame": frame,
            "queue": format!("{:#x}", queue),
            "record": format!("{:p}", record),
            "fields": fields,
        });
        let Some(handle) = RUNTIME.get() else {
            return VERDICT_CONTINUE;
        };
        match handle.dispatch("gateway-send:frame".to_string(), payload) {
            Ok(HookAction::Drop) => VERDICT_DROP,
            _ => VERDICT_CONTINUE,
        }
    });
    caught.unwrap_or(VERDICT_CONTINUE)
}

/// Entry-detour thunk for a "call-handler-first" hook: replay the patched
/// prologue only when the verdict is CONTINUE; ret early on DROP (the push
/// is skipped, so nothing is enqueued). The original call arguments arrive
/// live in the argument registers on both ABIs (rcx/rdx on Windows,
/// rdi/rsi on SysV) because the register-saving prologue never touches them.
fn emit_entry_thunk_replay(func: usize, handler: usize, replay: &[u8]) -> Vec<u8> {
    let mut code = Vec::with_capacity(128);
    // save volatile regs
    for b in [0x50, 0x51, 0x52] {
        code.push(b); // rax rcx rdx
    }
    code.extend_from_slice(&[0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53]); // r8..r11
    code.push(0x53); // rbx
    code.extend_from_slice(&[0x48, 0x89, 0xe3]); // mov rbx, rsp
    code.extend_from_slice(&[0x48, 0x83, 0xe4, 0xf0]); // and rsp,-16
    code.extend_from_slice(&[0x48, 0x83, 0xec, 0x20]); // sub rsp,0x20
    // rcx=queue, rdx=record already match on_outbound(queue, record)
    code.extend_from_slice(&[0x48, 0xb8]); // mov rax, handler
    code.extend_from_slice(&(handler as u64).to_le_bytes());
    code.extend_from_slice(&[0xff, 0xd0]); // call rax
    code.extend_from_slice(&[0x41, 0x89, 0xc3]); // mov r11d, eax
    code.extend_from_slice(&[0x48, 0x89, 0xdc]); // mov rsp, rbx
    code.extend_from_slice(&[0x5b]); // pop rbx
    code.extend_from_slice(&[0x41, 0x5b, 0x41, 0x5a, 0x41, 0x59, 0x41, 0x58]);
    code.extend_from_slice(&[0x5a, 0x59, 0x58]);
    code.extend_from_slice(&[0x45, 0x85, 0xdb]); // test r11d, r11d
    code.extend_from_slice(&[0x74, 0x01]); // jz +1 → skip ret on CONTINUE
    code.push(0xc3); // ret — reached only when verdict != 0 (drop)
    code.extend_from_slice(replay); // replay patched bytes
    code.extend_from_slice(&[0x48, 0xb8]); // mov rax, func+patch_len
    code.extend_from_slice(&((func + replay.len()) as u64).to_le_bytes());
    code.extend_from_slice(&[0xff, 0xe0]); // jmp rax
    code
}

fn emit_entry_thunk(func: usize, handler: usize) -> Vec<u8> {
    emit_entry_thunk_replay(func, handler, PUSH_PROLOGUE)
}

static OUT_SLOT: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

#[cfg(windows)]
pub fn install() -> String {
    if std::env::var("PHOENIX_DISABLE_GWSEND").ok().as_deref() == Some("1") {
        return "[gw-send] disabled by env".into();
    }
    // The serializer detour at rva 0xe8b7a60 stays disabled: it is the
    // IDENTIFY object builder (fires once per connection), not the generic
    // outbound frame serializer - the enqueue push below is the real seam.
    let Some(image) = collect_image() else {
        return "[gw-send] process image not readable".into();
    };
    let mut report = String::from("[gw-send] serializer detour disabled (identify-only)");

    // Second seam: the outbound enqueue push (entry-time drop).
    let push_hits = image.find_bytes(PUSH_ANCHOR);
    if push_hits.len() == 1 {
        let pfunc = push_hits[0];
        let phandler = on_outbound as *const () as usize;
        let pcode = emit_entry_thunk(pfunc, phandler);
        if let Some(pthunk) =
            (unsafe { mem::alloc_memory_near(pfunc, pcode.len()) })
        {
            // SAFETY: pthunk is ours; entry patch covers PUSH_PATCH_LEN
            // bytes replayed inside the thunk.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    pcode.as_ptr(),
                    pthunk as *mut u8,
                    pcode.len(),
                );
                if mem::protect_read_write_exec(pfunc, PUSH_PATCH_LEN) {
                    let e = pfunc as *mut u8;
                    *e = 0x48;
                    *e.add(1) = 0xb8;
                    std::ptr::write_unaligned(e.add(2) as *mut u64, pthunk as u64);
                    *e.add(10) = 0xff;
                    *e.add(11) = 0xe0;
                    let _ = mem::protect_read_exec(pfunc, PUSH_PATCH_LEN);
                    mem::flush_instruction_cache(pfunc, PUSH_PATCH_LEN);
                    mem::flush_instruction_cache(pthunk, pcode.len());
                    report += &format!("; enqueue push detoured at {pfunc:#x}");
                } else {
                    report += "; enqueue push not writable";
                }
            }
        } else {
            report += "; enqueue alloc failed";
        }
    } else {
        report += &format!(
            "; enqueue prologue {} hits — skipped",
            push_hits.len()
        );
    }
    let _ = INSTALLED.set(());
    report
}

/// Entry-detour patch machinery shared by both platforms: overwrites the
/// first 12 bytes of `func` with mov rax,thunk; jmp rax, after copying the
/// entry thunk into freshly allocated executable memory. `patch_len` is the
/// instruction-aligned length of the bytes the thunk replays.
unsafe fn install_entry_detour(func: usize, patch_len: usize) -> bool {
    let phandler = on_outbound as *const () as usize;
    // Read the bytes the patch will overwrite: they are the replay the thunk
    // must execute before jumping back, exact for any target function.
    let mut replay = vec![0u8; patch_len];
    unsafe {
        std::ptr::copy_nonoverlapping(func as *const u8, replay.as_mut_ptr(), patch_len);
    }
    let pcode = emit_entry_thunk_replay(func, phandler, &replay);
    let Some(pthunk) = (unsafe { mem::alloc_memory_near(func, pcode.len()) }) else {
        return false;
    };
    // SAFETY: pthunk is ours; the entry patch covers patch_len bytes replayed
    // inside the thunk. 12 is the width of the mov rax,imm64; jmp rax patch.
    unsafe {
        std::ptr::copy_nonoverlapping(pcode.as_ptr(), pthunk as *mut u8, pcode.len());
        if !mem::protect_read_write_exec(func, 12) {
            return false;
        }
        let e = func as *mut u8;
        *e = 0x48;
        *e.add(1) = 0xb8;
        std::ptr::write_unaligned(e.add(2) as *mut u64, pthunk as u64);
        *e.add(10) = 0xff;
        *e.add(11) = 0xe0;
        let _ = mem::protect_read_exec(func, 12);
        mem::flush_instruction_cache(func, 12);
        mem::flush_instruction_cache(pthunk, pcode.len());
    }
    true
}

/// Runtime base slide of the PIE executable: the first executable mapping of
/// the main exe in /proc/self/maps, minus its file offset, minus the 0x1000
/// va-vs-offset bias of this binary's text segment.
#[cfg(not(windows))]
fn text_slide() -> Option<usize> {
    let exe = std::env::current_exe().ok()?;
    let exe = exe.canonicalize().unwrap_or(exe);
    let exe = exe.to_str()?.to_string();
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (Some(range), Some(perms), Some(off)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if !perms.contains('x') {
            let _ = fields.nth(2);
            continue;
        }
        let path = fields.nth(2).unwrap_or("");
        if path != exe {
            continue;
        }
        let mut bounds = range.split('-');
        let lo = usize::from_str_radix(bounds.next()?, 16).ok()?;
        let foff = usize::from_str_radix(off, 16).ok()?;
        return Some(lo - foff - 0x1000);
    }
    None
}

/// Linux validation path: the enqueue push anchor is not pinned yet, so the
/// detour target comes from PHOENIX_GWSEND_RVA (linktime text VA, hex) plus
/// PHOENIX_GWSEND_PATCHLEN (instruction-aligned replay length). Both are
/// derived offline with gdb/capstone during seam recon; see
/// docs/seam-recon-notes.md. Without the env vars the hook stays off.
#[cfg(target_os = "linux")]
pub fn install() -> String {
    if std::env::var("PHOENIX_DISABLE_GWSEND").ok().as_deref() == Some("1") {
        return "[gw-send] disabled by env".into();
    }
    let Some(va_hex) = std::env::var("PHOENIX_GWSEND_RVA").ok() else {
        return "[gw-send] linux enqueue anchor unset (PHOENIX_GWSEND_RVA)".into();
    };
    let Some(va) = usize::from_str_radix(va_hex.trim_start_matches("0x"), 16).ok() else {
        return "[gw-send] bad PHOENIX_GWSEND_RVA".into();
    };
    let patch_len = std::env::var("PHOENIX_GWSEND_PATCHLEN")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(PUSH_PATCH_LEN);
    if !(12..=64).contains(&patch_len) {
        return "[gw-send] bad PHOENIX_GWSEND_PATCHLEN".into();
    }
    let Some(slide) = text_slide() else {
        return "[gw-send] text slide unknown".into();
    };
    let func = slide + va;
    // SAFETY: func points into the main executable's text; the detour is
    // installed once at loader constructor time before gateway threads run.
    if unsafe { install_entry_detour(func, patch_len) } {
        let _ = INSTALLED.set(());
        format!("[gw-send] enqueue push detoured at {func:#x} (va {va:#x})")
    } else {
        "[gw-send] enqueue detour install failed".into()
    }
}

#[cfg(target_os = "macos")]
pub fn install() -> String {
    // Outbound frames are covered by the rustls plaintext seam in
    // gateway.rs, which dispatches both typed gateway-send:<op> payloads
    // and raw gateway-send:frame hooks before encryption.
    "[gw-send] covered by the rustls plaintext websocket seam".into()
}

#[cfg(all(not(windows), not(target_os = "linux"), not(target_os = "macos")))]
pub fn install() -> String {
    "[gw-send] x86 enqueue seam unsupported on this platform".into()
}

pub fn install_logged() -> String {
    install()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thunk_replays_prologue_and_calls() {
        static SLOT: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];
        let slot = SLOT.as_ptr() as usize;
        let code = emit_thunk(0x140001000, 0x140002000, slot);
        assert_eq!(&code[..PROLOGUE_LEN], PROLOGUE);
        assert!(code
            .windows(2)
            .filter(|w| *w == [0xff, 0xd0])
            .count() >= 2);
        assert_eq!(*code.last().unwrap(), 0xc3);
        let cont = (0x140001000usize + PROLOGUE_LEN).to_le_bytes();
        assert!(code.windows(8).any(|w| w == cont));
        assert!(code
            .windows(8)
            .any(|w| w == 0x140002000u64.to_le_bytes()));
        assert!(code
            .windows(8)
            .any(|w| w == (slot as u64).to_le_bytes()));
    }

    #[test]
    fn entry_thunk_replays_push_prologue() {
        let code = emit_entry_thunk(0x140001000, 0x140002000);
        // replayed push prologue sits before the tail jmp
        assert!(code
            .windows(PUSH_PROLOGUE.len())
            .any(|w| w == PUSH_PROLOGUE));
        assert_eq!(&code[code.len() - 2..], &[0xff, 0xe0]); // jmp rax tail
        assert!(!code.windows(3).any(|w| w == [0x48, 0x87, 0xca])); // no xchg swap
        // regression: mov rbx,rsp is 48 89 e3, never the inverted 48 89 dc
        assert!(code.windows(3).any(|w| w == [0x48, 0x89, 0xe3]));
        assert!(code.windows(2).any(|w| w == [0x74, 0x01])); // jz skip-ret
        assert!(code
            .windows(8)
            .any(|w| w == (0x140001000usize + PUSH_PATCH_LEN).to_le_bytes()));
        assert!(code
            .windows(8)
            .any(|w| w == 0x140002000u64.to_le_bytes()));
    }
}
