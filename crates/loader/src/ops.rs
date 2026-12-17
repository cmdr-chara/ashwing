//! ops-chat submit dispatch hook: locates the client's op submit dispatcher,
//! a jump-table switch on the op kind byte at `[op + 0xa71]`, and redirects the
//! entries for send-family ops (kinds whose arm references the send-failure
//! marker string) through generated trampolines that let plugins observe —
//! and experimentally cancel — outgoing message submissions as
//! `messages.send` runtime events.
//!
//! Seam facts are documented in docs/seam-recon-notes.md. Unlike the gateway
//! registry this dispatcher is not a {name, handler} table: entries are i32
//! offsets relative to the table base, so trampolines must live within ±2 GiB
//! of it. Arms are tail-jumped with the dispatcher frame already prepared
//! (`r13` = op object), so a trampoline preserves every volatile register,
//! calls the Rust handler, then either jumps to the original arm or returns
//! early to drop the submission.

#![cfg_attr(not(windows), allow(dead_code))]

use std::sync::OnceLock;

use phoenix_gateway::Mem;
use phoenix_plugin_runtime::RuntimeHandle;

#[cfg(any(windows, target_os = "linux"))]
use crate::gateway::collect_image;
#[cfg(any(windows, target_os = "linux"))]
use crate::mem;

/// movzx eax, byte ptr [rcx+0xa71]; lea rcx, [rip+disp32]
/// The dispatcher loads the op kind and the jump-table base. On Linux the
/// op object arrives in rdi, so the movzx sources it from there instead;
/// the table itself is the same i32-offsets-relative-to-base layout.
#[cfg(windows)]
const DISPATCH_ANCHOR: &[u8] =
    b"\x0f\xb6\x81\x71\x0a\x00\x00\x48\x8d\x0d";
#[cfg(not(windows))]
const DISPATCH_ANCHOR: &[u8] =
    b"\x0f\xb6\x87\x71\x0a\x00\x00\x48\x8d\x0d";
/// String referenced by message-send arms while reporting failure.
const SEND_MARKER: &[u8] = b"/msg send failed";
/// String referenced by slash-command submission arms.
const CMD_MARKER: &[u8] = b"Slash Command";
/// Offset of the op kind discriminant inside the op object.
const KIND_FIELD: usize = 0xa71;
/// Bytes scanned inside each arm for marker references.
const ARM_SCAN: usize = 0x1200;
/// Op object span searched for (ptr,len) string candidates.
const OP_SCAN: usize = 0xa70;
/// The kind discriminant is a byte, so at most 256 entries can be live.
const MAX_TABLE: usize = 256;
const MAX_CANDIDATES: usize = 8;
const MAX_TEXT: usize = 8000;

#[derive(Debug, Clone)]
pub struct OpArm {
    pub kind: u32,
    /// Runtime address of the arm entry point.
    pub target: usize,
    /// Address of this kind's entry inside the jump table.
    pub slot: usize,
}

#[derive(Debug)]
pub struct SubmitSeam {
    /// Runtime address of the u32 jump table.
    pub table: usize,
    pub arms: Vec<OpArm>,
    /// Kinds whose arms reference the send-failure marker.
    pub send_kinds: Vec<u32>,
    /// Kinds whose arms reference the slash-command marker.
    pub command_kinds: Vec<u32>,
}

/// Locates the op submit jump table in the process image and classifies the
/// send-family kinds. Works on the live image and on offline buffers.
pub fn locate_submit_seam<M: Mem + ?Sized>(mem: &M) -> Option<SubmitSeam> {
    let markers = mem.find_bytes(SEND_MARKER);
    let cmd_markers = mem.find_bytes(CMD_MARKER);
    let mut heads: Vec<usize> = mem.find_bytes(DISPATCH_ANCHOR);
    let hinted = DISPATCH_HINT.get().copied();
    if heads.is_empty()
        && let Some((anchor, _)) = hinted
    {
        heads.push(anchor);
    }
    for anchor in heads {
        let disp = hinted
            .filter(|(a, _)| *a == anchor)
            .map(|(_, t)| (t as i64) - (anchor as i64) - 14)
            .unwrap_or_else(|| {
                mem.read(anchor + 10, 4)
                    .map(|b| i32::from_le_bytes(b.try_into().unwrap()))
                    .unwrap_or(0) as i64
            });
        // lea rcx,[rip+disp] ends at anchor+14; table = that + disp.
        let table = (anchor as i64 + 14 + disp) as usize;
        let mut arms = Vec::new();
        for kind in 0..MAX_TABLE {
            let slot = table + kind * 4;
            let Some(bytes) = mem.read(slot, 4) else { break };
            let off = i32::from_le_bytes(bytes.try_into().ok()?) as i64;
            let target = (table as i64 + off) as usize;
            if !mem.is_text(target) {
                break;
            }
            arms.push(OpArm {
                kind: kind as u32,
                target,
                slot,
            });
        }
        if arms.len() < 8 {
            continue;
        }
        // Classify: an arm belongs to the send family when its code contains
        // a rip-relative reference to the send-failure marker string.
        let mut send_kinds = Vec::new();
        let mut command_kinds = Vec::new();
        for arm in &arms {
            let Some(code) = mem.read(arm.target, ARM_SCAN) else {
                continue;
            };
            let refs = |set: &[usize]| {
                code.windows(4).enumerate().any(|(pos, w)| {
                    let d = i32::from_le_bytes(w.try_into().unwrap()) as i64;
                    let dst = arm.target as i64 + pos as i64 + 4 + d;
                    set.iter().any(|&m| m as i64 == dst)
                })
            };
            if refs(&markers) {
                send_kinds.push(arm.kind);
            }
            if refs(&cmd_markers) {
                command_kinds.push(arm.kind);
            }
        }
        return Some(SubmitSeam {
            table,
            arms,
            send_kinds,
            command_kinds,
        });
    }
    None
}

#[cfg(any(windows, target_os = "linux"))]
struct Hooked {
    /// Kept so a future unhook path can restore the jump table.
    _originals: Vec<(u32, usize)>,
}

#[cfg(any(windows, target_os = "linux"))]
static HOOKED: OnceLock<Hooked> = OnceLock::new();
static RUNTIME: OnceLock<RuntimeHandle> = OnceLock::new();
#[cfg(any(windows, target_os = "linux", test))]
static CMD_KINDS: OnceLock<Vec<u32>> = OnceLock::new();

/// The op probe patches the dispatcher head before `install` runs and records
/// (anchor, table) here so the seam is still located.
pub(crate) static DISPATCH_HINT: OnceLock<(usize, usize)> = OnceLock::new();

pub fn attach_runtime(handle: RuntimeHandle) {
    let _ = RUNTIME.set(handle);
}

pub(crate) fn runtime() -> Option<&'static RuntimeHandle> {
    RUNTIME.get()
}

/// Verdicts returned by the trampoline handler: continue to the original arm
/// or drop the submission entirely.
#[cfg(any(windows, target_os = "linux", test))]
const VERDICT_CONTINUE: u32 = 0;
#[cfg(any(windows, target_os = "linux", test))]
const VERDICT_DROP: u32 = 1;

/// Reads a NUL-free UTF-8 chunk at `ptr` if the whole range is committed and
/// readable. Conservative: refuses anything unusual instead of risking a
/// fault inside the client.
#[cfg(windows)]
unsafe fn probe_text(ptr: *const u8, len: usize) -> Option<Vec<u8>> {
    use windows_sys::Win32::System::Memory::{
        PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQuery,
    };
    if ptr.is_null() || len == 0 || len > MAX_TEXT {
        return None;
    }
    let mut info = unsafe {
        std::mem::zeroed::<windows_sys::Win32::System::Memory::MEMORY_BASIC_INFORMATION>()
    };
    let got = unsafe {
        VirtualQuery(ptr as *const std::ffi::c_void, &mut info, std::mem::size_of_val(&info))
    };
    if got == 0
        || info.State != windows_sys::Win32::System::Memory::MEM_COMMIT
        || info.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY) == 0
    {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    if !bytes
        .iter()
        .all(|b| *b >= 0x20 || *b == b'\n' || *b == b'\t' || *b >= 0x80)
    {
        return None;
    }
    Some(bytes.to_vec())
}

#[cfg(target_os = "linux")]
unsafe fn probe_text(ptr: *const u8, len: usize) -> Option<Vec<u8>> {
    use std::sync::OnceLock;
    static MEM_FD: OnceLock<i32> = OnceLock::new();
    if ptr.is_null() || len == 0 || len > MAX_TEXT {
        return None;
    }
    let fd = *MEM_FD.get_or_init(|| unsafe {
        libc::open(b"/proc/self/mem\0".as_ptr() as *const _, libc::O_RDONLY)
    });
    if fd < 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let got = unsafe {
        libc::pread(fd, buf.as_mut_ptr() as *mut std::ffi::c_void, len, ptr as i64)
    };
    if got != len as isize {
        return None;
    }
    if !buf
        .iter()
        .all(|b| *b >= 0x20 || *b == b'\n' || *b == b'\t' || *b >= 0x80)
    {
        return None;
    }
    Some(buf)
}

#[cfg(all(not(windows), not(target_os = "linux")))]
unsafe fn probe_text(_ptr: *const u8, _len: usize) -> Option<Vec<u8>> {
    None
}

/// Scans the op object for Rust (ptr, len) or (ptr, cap, len) string fields
/// and returns plausible UTF-8 text payloads.
#[cfg(any(windows, target_os = "linux", test))]
unsafe fn extract_text_candidates(op: *const u8) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if op.is_null() {
        return out;
    }
    for off in (0..OP_SCAN).step_by(8) {
        if out.len() >= MAX_CANDIDATES {
            break;
        }
        // SAFETY: the op object is live for the duration of the dispatch; the
        // scanned span is inside the allocation by construction.
        let (ptr, len) = unsafe {
            (
                std::ptr::read_unaligned(op.add(off) as *const usize),
                std::ptr::read_unaligned(op.add(off + 8) as *const usize),
            )
        };
        if !(1..=MAX_TEXT).contains(&len) {
            continue;
        }
        // Rust String layout is {ptr, cap, len}; the field right after the
        // pointer may be cap or len depending on the struct — try both the
        // (ptr, len) and (ptr, cap, len) readings.
        let third = unsafe {
            std::ptr::read_unaligned(op.add(off + 16) as *const usize)
        };
        for plen in [len, third] {
            if !(1..=MAX_TEXT).contains(&plen) {
                continue;
            }
            let Some(bytes) = (unsafe { probe_text(ptr as *const u8, plen) })
            else {
                continue;
            };
            if let Ok(text) = String::from_utf8(bytes) {
                if !out.iter().any(|s| s == &text) {
                    out.push(text);
                }
                break;
            }
        }
    }
    out
}

/// Entry called by every generated trampoline while the dispatcher frame is
/// live. `op` is the submit object (`r13`); `kind` is the hooked table index.
#[cfg(any(windows, target_os = "linux", test))]
fn diag_log(msg: &str) {
    use std::io::Write;
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*ENABLED.get_or_init(|| std::env::var("PHOENIX_OP_DIAG").ok().as_deref() == Some("1")) {
        return;
    }
    let path = phoenix_plugin_runtime::config::default_config_root().join("op-diag.log");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", msg);
    }
}

#[cfg(any(windows, target_os = "linux", test))]
unsafe extern "C" fn on_op_submit(op: *const u8, kind: u32) -> u32 {
    let caught = std::panic::catch_unwind(|| -> u32 {
        diag_log(&format!("op-submit entry kind={} op={:p} tid={:?}", kind, op, std::thread::current().id()));
        let texts = unsafe { extract_text_candidates(op) };
        diag_log(&format!("op-submit extracted n={}", texts.len()));
        let payload = serde_json::json!({
            "kind": kind,
            "op": format!("{:p}", op),
            "kindByte": unsafe { *op.add(KIND_FIELD) },
            "candidates": texts,
        });
        let Some(handle) = RUNTIME.get() else {
            return VERDICT_CONTINUE;
        };
        let topic = if CMD_KINDS
            .get()
            .is_some_and(|kinds| kinds.contains(&kind))
        {
            "commands:invoke"
        } else {
            "messages:send"
        };
        diag_log(&format!("op-submit dispatching topic={}", topic));
        let r = match handle.dispatch(topic.to_string(), payload) {
            Ok(phoenix_plugin_runtime::engine::HookAction::Drop) => VERDICT_DROP,
            _ => VERDICT_CONTINUE,
        };
        diag_log(&format!("op-submit dispatched r={}", r));
        r
    });
    caught.unwrap_or(VERDICT_CONTINUE)
}

/// Emits a trampoline for one hooked kind. Register state on entry matches
/// the arm's expectations; `r13` is the op object.
///
/// Layout (arg regs differ: rcx/edx on Win64, rdi/esi on SysV):
///   push r12; push rax rcx rdx r8 r9 r10 r11 rbx
///   mov rbx, rsp; and rsp,-16; sub rsp,0x20
///   mov rcx, r13; mov edx, kind; mov rax, handler; call rax
///   mov r12d, eax; mov rsp, rbx
///   pop rbx r11 r10 r9 r8 rdx rcx rax
///   test r12d, r12d; pop r12
///   jnz drop → xor eax,eax; ret
///   mov rax, orig; jmp rax
#[cfg(any(windows, target_os = "linux", test))]
fn emit_trampoline(kind: u32, original: usize, handler: usize) -> Vec<u8> {
    let mut code = Vec::with_capacity(96);
    code.extend_from_slice(&[0x41, 0x54]); // push r12
    for b in [0x50, 0x51, 0x52] { code.push(b); } // rax rcx rdx
    code.extend_from_slice(&[0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53]); // r8 r9 r10 r11
    code.push(0x53); // rbx
    code.extend_from_slice(&[0x48, 0x89, 0xe3]); // mov rbx, rsp
    code.extend_from_slice(&[0x48, 0x83, 0xe4, 0xf0]); // and rsp,-16
    code.extend_from_slice(&[0x48, 0x83, 0xec, 0x20]); // sub rsp,0x20
    // SysV passes args in rdi/esi, Win64 in rcx/edx.
    #[cfg(windows)]
    {
        code.extend_from_slice(&[0x4c, 0x89, 0xe9]); // mov rcx, r13
        code.push(0xba); // mov edx, imm32
    }
    #[cfg(not(windows))]
    {
        code.extend_from_slice(&[0x4c, 0x89, 0xef]); // mov rdi, r13
        code.push(0xbe); // mov esi, imm32
    }
    code.extend_from_slice(&kind.to_le_bytes());
    code.extend_from_slice(&[0x48, 0xb8]); // mov rax, handler
    code.extend_from_slice(&(handler as u64).to_le_bytes());
    code.extend_from_slice(&[0xff, 0xd0]); // call rax
    code.extend_from_slice(&[0x41, 0x89, 0xc4]); // mov r12d, eax
    code.extend_from_slice(&[0x48, 0x89, 0xdc]); // mov rsp, rbx
    code.extend_from_slice(&[0x5b]); // pop rbx
    code.extend_from_slice(&[0x41, 0x5b, 0x41, 0x5a, 0x41, 0x59, 0x41, 0x58]); // r11 r10 r9 r8
    code.extend_from_slice(&[0x5a, 0x59, 0x58]); // rdx rcx rax
    code.extend_from_slice(&[0x45, 0x85, 0xe4]); // test r12d, r12d
    code.extend_from_slice(&[0x41, 0x5c]); // pop r12
    // jnz +12 → drop path (skips mov rax,imm64 [10] + jmp rax [2])
    code.extend_from_slice(&[0x75, 0x0c]);
    code.extend_from_slice(&[0x48, 0xb8]); // mov rax, original
    code.extend_from_slice(&(original as u64).to_le_bytes());
    code.extend_from_slice(&[0xff, 0xe0]); // jmp rax
    // drop: xor eax,eax; ret
    code.extend_from_slice(&[0x31, 0xc0, 0xc3]);
    code
}

#[cfg(any(windows, target_os = "linux"))]
pub fn install() -> String {
    let Some(image) = collect_image() else {
        return "[ops] process image not readable".into();
    };
    let Some(seam) = locate_submit_seam(&image) else {
        return "[ops] submit dispatcher seam not found".into();
    };
    let mut hook_kinds: Vec<u32> = seam.send_kinds.clone();
    for kind in &seam.command_kinds {
        if !hook_kinds.contains(kind) {
            hook_kinds.push(*kind);
        }
    }
    if hook_kinds.is_empty() {
        return format!(
            "[ops] dispatch table found ({} arms) but no send/command arms; \
             leaving table untouched",
            seam.arms.len()
        );
    }
    let _ = CMD_KINDS.set(seam.command_kinds.clone());
    let handler = on_op_submit as *const () as usize;
    let mut originals = Vec::new();
    let mut swapped = 0usize;
    for arm in &seam.arms {
        if !hook_kinds.contains(&arm.kind) {
            continue;
        }
        let code = emit_trampoline(arm.kind, arm.target, handler);
        let Some(thunk) =
            (unsafe { mem::alloc_memory_near(seam.table, code.len()) })
        else {
            continue;
        };
        // SAFETY: thunk is freshly allocated executable memory owned by us.
        unsafe {
            std::ptr::copy_nonoverlapping(
                code.as_ptr(),
                thunk as *mut u8,
                code.len(),
            );
            if !mem::protect_read_write(arm.slot, 4) {
                continue;
            }
            let Ok(new_off) =
                i32::try_from(thunk as i64 - seam.table as i64)
            else {
                continue;
            };
            std::ptr::write_volatile(arm.slot as *mut i32, new_off);
            let _ = mem::protect_read(arm.slot, 4);
            mem::flush_instruction_cache(thunk, code.len());
        }
        originals.push((arm.kind, arm.target));
        swapped += 1;
    }
    if swapped == 0 {
        return "[ops] send-family kinds identified but no slots were writable"
            .into();
    }
    let _ = HOOKED.set(Hooked {
        _originals: originals,
    });
    format!(
        "[ops] hooked {swapped} submit arm(s), send kinds {:?}, command kinds {:?}",
        seam.send_kinds, seam.command_kinds
    )
}

#[cfg(target_os = "macos")]
pub fn install() -> String {
    crate::ops_macos::install()
}

#[cfg(all(not(windows), not(target_os = "linux"), not(target_os = "macos")))]
pub fn install() -> String {
    "[ops] submit dispatcher seam unsupported on this platform".into()
}

pub fn install_logged() -> String {
    install()
}

#[cfg(test)]
mod tests {
    use super::*;
    use phoenix_gateway::SliceMem;

    /// Builds a synthetic image: a .text region containing the anchor and a
    /// send arm that references the marker, plus a .rdata region holding the
    /// marker and the jump table.
    fn synthetic() -> (Vec<u8>, SubmitSeam) {
        // Layout in one contiguous buffer with absolute addressing disabled
        // is impractical for rip-relative math; instead build a SliceMem whose
        // base is 0 and craft self-consistent addresses.
        let text_base = 0x1000usize;
        let rdata_base = 0x4000usize;
        let table_rva = 0x4100usize;
        let marker_rva = 0x4300usize;
        let arm_rva = 0x1200usize;
        let anchor_rva = 0x1010usize;

        let mut bytes = vec![0u8; 0x8000];
        // anchor at 0x1010: movzx eax,[rcx+0xa71]; lea rcx,[rip+disp]
        bytes[anchor_rva..anchor_rva + 10].copy_from_slice(DISPATCH_ANCHOR);
        let disp = table_rva as i64 - (anchor_rva as i64 + 14);
        bytes[anchor_rva + 10..anchor_rva + 14]
            .copy_from_slice(&(disp as i32).to_le_bytes());
        // arm at 0x1200: lea rax,[rip+d] → marker; ret
        bytes[arm_rva] = 0x48;
        bytes[arm_rva + 1] = 0x8d;
        bytes[arm_rva + 2] = 0x05;
        let d = marker_rva as i64 - (arm_rva as i64 + 7);
        bytes[arm_rva + 3..arm_rva + 7]
            .copy_from_slice(&(d as i32).to_le_bytes());
        bytes[arm_rva + 7] = 0xc3;
        // jump table: kind 0 → other arm, kind 3 → send arm, kind 5 →
        // slash-command arm (same lea trick pointing at CMD_MARKER)
        let cmd_arm_rva = 0x5000usize;
        bytes[cmd_arm_rva] = 0x48;
        bytes[cmd_arm_rva + 1] = 0x8d;
        bytes[cmd_arm_rva + 2] = 0x05;
        let cmd_marker_rva = 0x4380usize;
        let d2 = cmd_marker_rva as i64 - (cmd_arm_rva as i64 + 7);
        bytes[cmd_arm_rva + 3..cmd_arm_rva + 7]
            .copy_from_slice(&(d2 as i32).to_le_bytes());
        bytes[cmd_arm_rva + 7] = 0xc3;
        bytes[cmd_marker_rva..cmd_marker_rva + CMD_MARKER.len()]
            .copy_from_slice(CMD_MARKER);
        for kind in 0..16usize {
            let tgt = if kind == 3 {
                arm_rva
            } else if kind == 5 {
                cmd_arm_rva
            } else {
                0x3000
            };
            let off = tgt as i64 - table_rva as i64;
            bytes[table_rva + kind * 4..table_rva + kind * 4 + 4]
                .copy_from_slice(&(off as i32).to_le_bytes());
        }
        // terminator (invalid → stops the walk)
        bytes[table_rva + 16 * 4..table_rva + 16 * 4 + 4]
            .copy_from_slice(&0x40000000i32.to_le_bytes());
        bytes[marker_rva..marker_rva + SEND_MARKER.len()]
            .copy_from_slice(SEND_MARKER);

        let mem = SliceMem {
            base: 0,
            bytes: &bytes,
            text_lo: text_base,
            text_hi: 0x7000,
        };
        let _ = rdata_base;
        let seam = locate_submit_seam(&mem).expect("seam");
        (bytes, seam)
    }

    #[test]
    fn locates_table_and_send_kinds() {
        let (_b, seam) = synthetic();
        assert_eq!(seam.arms.len(), 16);
        assert_eq!(seam.send_kinds, vec![3]);
        assert_eq!(seam.command_kinds, vec![5]);
        let send = &seam.arms[3];
        assert_eq!(send.target, 0x1200);
    }

    #[test]
    fn trampoline_layout_decodes() {
        let code = emit_trampoline(75, 0x140001000, 0x140002000);
        assert_eq!(&code[0..2], &[0x41, 0x54]);
        assert!(code
            .windows(2)
            .any(|w| w == [0xff, 0xd0])); // call rax
        assert!(code
            .windows(2)
            .any(|w| w == [0xff, 0xe0])); // jmp rax
        assert_eq!(&code[code.len() - 3..], &[0x31, 0xc0, 0xc3]); // xor; ret
        assert!(code
            .windows(4)
            .any(|w| w == 75u32.to_le_bytes()));
        assert!(code
            .windows(8)
            .any(|w| w == 0x140001000u64.to_le_bytes()));
    }

    #[test]
    fn trampoline_uses_correct_mov_rbx_rsp() {
        let code = emit_trampoline(19, 0x140001000, 0x140002000);
        // regression: frame setup must be mov rbx,rsp (48 89 e3); the
        // inverted 48 89 dc (mov rsp,rbx) destroys rsp on first hit.
        assert!(code.windows(3).any(|w| w == [0x48, 0x89, 0xe3]));
        let first_e3 = code.windows(3).position(|w| w == [0x48, 0x89, 0xe3]).unwrap();
        let first_dc = code.windows(3).position(|w| w == [0x48, 0x89, 0xdc]).unwrap();
        assert!(first_e3 < first_dc, "setup must precede restore");
    }
}
