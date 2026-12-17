//! macOS ops-chat submit hook. The ARM64 build has no jump-table dispatcher:
//! submit ops are type-erased into a boxed future whose vtable `poll` slot is
//! the send pipeline. A small boxing glue copies the assembled future onto
//! the heap and spawns it — that glue is the single funnel for submits and is
//! the hook point. Runtime resolution mirrors the offline scanner:
//!   send-failure string → ADRP xrefs → poll fn (via LC_FUNCTION_STARTS) →
//!   vtable slot → vtable → ADRP xrefs → boxing glue fn.
//!
//! The detour is a generated ARM64 thunk: it preserves every argument and
//! volatile register, calls `on_submit` with the future object, then either
//! resumes the original glue (pass) or returns early with a zeroed result
//! slot (drop — experimental, pending live validation).

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::collections::HashSet;
use std::sync::OnceLock;

use phoenix_gateway::Mem;
use phoenix_plugin_runtime::RuntimeHandle;

use crate::gateway::ProcImage;

const SEND_MARKER: &[u8] = b"/msg send failed";
const MAX_TEXT: usize = 8000;
const MAX_CANDIDATES: usize = 8;
/// The assembled submit future is 0xa78 bytes on this build; scan a bounded
/// span so the heuristic stays safe on layout changes.
const OBJECT_SCAN: usize = 0xb00;
/// Bytes zeroed into the caller's indirect-result slot on drop.
const DROP_RESULT_ZERO: usize = 0x20;

static RUNTIME: OnceLock<RuntimeHandle> = OnceLock::new();

pub fn attach_runtime(handle: RuntimeHandle) {
    let _ = RUNTIME.set(handle);
}

const VERDICT_CONTINUE: u32 = 0;
const VERDICT_DROP: u32 = 1;

#[cfg(target_os = "macos")]
fn u32_at(code: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(code[off..off + 4].try_into().unwrap_or([0; 4]))
}

/// Reads `len` bytes at `ptr` if the whole range is mapped readable, using a
/// kernel copy so a bogus pointer can never fault inside the client.
#[cfg(target_os = "macos")]
#[allow(deprecated)]
unsafe fn probe_text(ptr: *const u8, len: usize) -> Option<Vec<u8>> {
    unsafe extern "C" {
        fn mach_vm_read_overwrite(
            task: u32,
            address: u64,
            size: usize,
            data: u64,
            out_size: *mut usize,
        ) -> i32;
    }
    if ptr.is_null() || len == 0 || len > MAX_TEXT {
        return None;
    }
    let mut buf = vec![0u8; len];
    let mut out = 0usize;
    let kr = unsafe {
        mach_vm_read_overwrite(
            libc::mach_task_self(),
            ptr as u64,
            len,
            buf.as_mut_ptr() as u64,
            &mut out,
        )
    };
    if kr != 0 || out < len {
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

#[cfg(not(target_os = "macos"))]
unsafe fn probe_text(_ptr: *const u8, _len: usize) -> Option<Vec<u8>> {
    None
}

/// Scans the submit future for Rust (ptr, len) or (ptr, cap, len) string
/// fields and returns plausible UTF-8 payloads, mirroring the x86 heuristic.
unsafe fn extract_text_candidates(object: *const u8) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if object.is_null() {
        return out;
    }
    for off in (0..OBJECT_SCAN).step_by(8) {
        if out.len() >= MAX_CANDIDATES {
            break;
        }
        // SAFETY: the future object is live on the caller's stack for the
        // duration of the glue call; the span is inside its allocation.
        let (ptr, len) = unsafe {
            (
                std::ptr::read_unaligned(object.add(off) as *const usize),
                std::ptr::read_unaligned(object.add(off + 8) as *const usize),
            )
        };
        if !(1..=MAX_TEXT).contains(&len) {
            continue;
        }
        let third = unsafe { std::ptr::read_unaligned(object.add(off + 16) as *const usize) };
        for plen in [len, third] {
            if !(1..=MAX_TEXT).contains(&plen) {
                continue;
            }
            let Some(bytes) = (unsafe { probe_text(ptr as *const u8, plen) }) else {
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

/// Entry called by the generated thunk while the glue frame is live. `object`
/// is the assembled submit future (`x0` at glue entry).
unsafe extern "C" fn on_submit(object: *const u8) -> u32 {
    let caught = std::panic::catch_unwind(|| -> u32 {
        let Some(handle) = RUNTIME.get() else {
            return VERDICT_CONTINUE;
        };
        let texts = unsafe { extract_text_candidates(object) };
        let payload = serde_json::json!({
            "op": format!("{:p}", object),
            "candidates": texts,
        });
        match handle.dispatch("messages:send".to_string(), payload) {
            Ok(phoenix_plugin_runtime::engine::HookAction::Drop) => VERDICT_DROP,
            _ => VERDICT_CONTINUE,
        }
    });
    caught.unwrap_or(VERDICT_CONTINUE)
}

// ---------------------------------------------------------------------------
// Runtime seam resolution
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
#[allow(deprecated)]
fn mach_load_commands() -> Option<(*const libc::mach_header_64, usize, Vec<(u32, usize)>)> {
    #[allow(deprecated)]
    unsafe {
        let mut header = std::ptr::null::<libc::mach_header_64>();
        let mut slide = 0usize;
        for index in 0..libc::_dyld_image_count() {
            let candidate =
                libc::_dyld_get_image_header(index) as *const libc::mach_header_64;
            if !candidate.is_null() && (*candidate).filetype == 2 {
                header = candidate;
                slide = libc::_dyld_get_image_vmaddr_slide(index) as usize;
                break;
            }
        }
        if header.is_null() {
            return None;
        }
        let mut command = header
            .cast::<u8>()
            .add(std::mem::size_of::<libc::mach_header_64>())
            as *const libc::load_command;
        let mut out = Vec::new();
        for _ in 0..(*header).ncmds {
            if command.is_null() || (*command).cmdsize < 8 {
                break;
            }
            out.push(((*command).cmd, command as usize));
            command = (command as *const u8).add((*command).cmdsize as usize)
                as *const libc::load_command;
        }
        Some((header, slide, out))
    }
}

/// Decodes LC_FUNCTION_STARTS from the live image: the blob lives in
/// __LINKEDIT, which dyld keeps mapped for the process lifetime.
#[cfg(target_os = "macos")]
fn function_starts() -> Option<Vec<usize>> {
    let (header, slide, commands) = mach_load_commands()?;
    let mut functions_data = None;
    let mut linkedit = None;
    let mut text_vmaddr = None;
    for (cmd, addr) in &commands {
        match *cmd {
            0x26 => {
                // LC_FUNCTION_STARTS: {cmd, cmdsize, dataoff, datasize}
                let (dataoff, datasize) = unsafe {
                    (
                        *(*addr as *const u32).add(2) as usize,
                        *(*addr as *const u32).add(3) as usize,
                    )
                };
                functions_data = Some((dataoff, datasize));
            }
            libc::LC_SEGMENT_64 => {
                let segment = unsafe { &*(*addr as *const libc::segment_command_64) };
                let name = segment
                    .segname
                    .iter()
                    .take_while(|&&b| b != 0)
                    .map(|&b| b as u8 as char)
                    .collect::<String>();
                if name == "__LINKEDIT" {
                    linkedit = Some((segment.vmaddr as usize, segment.fileoff as usize));
                } else if name == "__TEXT" {
                    text_vmaddr = Some(segment.vmaddr as usize);
                }
            }
            _ => {}
        }
    }
    let (dataoff, datasize) = functions_data?;
    let (vmaddr, fileoff) = linkedit?;
    let text_vmaddr = text_vmaddr?;
    let blob_addr = vmaddr.wrapping_add(slide).wrapping_add(dataoff.wrapping_sub(fileoff));
    // SAFETY: __LINKEDIT stays mapped; the blob bounds come from the image's
    // own load commands.
    let bytes = unsafe { std::slice::from_raw_parts(blob_addr as *const u8, datasize) };
    let mut out = Vec::new();
    let mut offset = 0u64;
    let mut at = 0usize;
    while at < bytes.len() && bytes[at] != 0 {
        let mut delta = 0u64;
        let mut shift = 0u32;
        loop {
            let &byte = bytes.get(at)?;
            at += 1;
            delta |= ((byte & 0x7f) as u64) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
            if shift >= 64 {
                return None;
            }
        }
        offset = offset.checked_add(delta)?;
        // File vmaddrs are relative to __TEXT's preferred base; add slide.
        out.push(text_vmaddr.wrapping_add(slide).wrapping_add(offset as usize));
    }
    let _ = header;
    Some(out)
}

#[cfg(target_os = "macos")]
fn function_containing(starts: &[usize], addr: usize) -> Option<usize> {
    let index = starts.partition_point(|start| *start <= addr).checked_sub(1)?;
    starts.get(index).copied()
}

/// ADRP/ADD or ADRP/LDR xrefs to any of `targets` across live text ranges.
#[cfg(target_os = "macos")]
fn xrefs_in_image(image: &ProcImage, targets: &HashSet<u64>) -> Vec<u64> {
    let mut out = Vec::new();
    for &(lo, hi) in image.text_ranges() {
        if hi <= lo {
            continue;
        }
        // SAFETY: executable image memory, read-only, mapped for the
        // process lifetime.
        let bytes = unsafe { std::slice::from_raw_parts(lo as *const u8, hi - lo) };
        out.extend(
            phoenix_elf_scanner::macho::arm64_refs_to_targets(lo as u64, bytes, targets)
                .into_iter()
                .map(|reference| reference.start),
        );
    }
    out
}

/// Resolves the boxing-glue entry address in the live image.
#[cfg(target_os = "macos")]
fn locate_submit_glue(image: &ProcImage, starts: &[usize]) -> Option<usize> {
    let markers = image.find_bytes(SEND_MARKER);
    if markers.is_empty() {
        return None;
    }
    let marker_set: HashSet<u64> = markers.iter().map(|&m| m as u64).collect();
    let mut polls = Vec::new();
    for site in xrefs_in_image(image, &marker_set) {
        if let Some(start) = function_containing(starts, site as usize) {
            if !polls.contains(&start) {
                polls.push(start);
            }
        }
    }
    for poll in polls {
        for slot in image.pointers_to(poll) {
            let Some(vtable) = slot.checked_sub(0x18) else {
                continue;
            };
            let Some(size_bytes) = image.read(vtable + 8, 8) else {
                continue;
            };
            let size = usize::from_le_bytes(size_bytes.try_into().unwrap());
            let Some(align_bytes) = image.read(vtable + 0x10, 8) else {
                continue;
            };
            let align = usize::from_le_bytes(align_bytes.try_into().unwrap());
            if !(0x20..0x4000).contains(&size) || !align.is_power_of_two() || align > 0x100 {
                continue;
            }
            for site in xrefs_in_image(image, &HashSet::from([vtable as u64])) {
                let Some(glue) = function_containing(starts, site as usize) else {
                    continue;
                };
                if !image.is_text(glue) {
                    continue;
                }
                // Sanity: the glue allocates `size` bytes via movz w0, #size
                // within its first 0x80 bytes.
                let mut head = [0u8; 0x80];
                // SAFETY: `glue` is executable image memory.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        glue as *const u8,
                        head.as_mut_ptr(),
                        head.len(),
                    )
                };
                let imm = ((size as u32) << 5) & 0x1fff_e0;
                let has_size_move = head
                    .chunks_exact(4)
                    .map(|raw| u32_at(raw, 0))
                    .any(|insn| {
                        insn & 0xff80_0000 == 0x5280_0000
                            && insn & 0x1fff_e0 == imm
                            && insn & 31 == 0
                    });
                if has_size_move {
                    return Some(glue);
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// ARM64 thunk emission
// ---------------------------------------------------------------------------

/// Emits the detour thunk. Register contract: entered from the glue entry
/// with the caller's registers intact; the thunk preserves x0..x15 and x30,
/// calls `handler(x0)`, then branches to `original` (continue) or returns to
/// the glue's caller with a bounded zeroed sret (drop).
#[cfg(any(target_os = "macos", test))]
fn emit_thunk(handler: usize, original: usize) -> Vec<u8> {
    let mut code: Vec<u8> = Vec::with_capacity(0xa0);
    macro_rules! insn {
        ($w:expr) => {
            code.extend_from_slice(&($w as u32).to_le_bytes())
        };
    }
    // sub sp, sp, #0xb0
    insn!(0xd100_0000u32 | (0xb0 << 10) | (31 << 5) | 31);
    // stp pairs x0..x15, x30
    for (rt, off) in [
        (0u32, 0usize),
        (2, 0x10),
        (4, 0x20),
        (6, 0x30),
        (8, 0x40),
        (10, 0x50),
        (12, 0x60),
        (14, 0x70),
    ] {
        insn!(0xa900_0000u32 | (((off / 8) as u32) << 15) | ((rt + 1) << 10) | (31 << 5) | rt);
    }
    // str x30, [sp, #0x80]
    insn!(0xf900_0000u32 | ((0x80 / 8) << 10) | (31 << 5) | 30);
    // ldr x16, ->handler literal (patched below)
    let ldr_handler_at = code.len();
    insn!(0);
    insn!(0xd63f_0200); // blr x16
    // str w0, [sp, #0x88] — verdict
    insn!(0xb900_0000u32 | ((0x88 / 4) << 10) | (31 << 5));
    // restore pairs
    for (rt, off) in [
        (0u32, 0usize),
        (2, 0x10),
        (4, 0x20),
        (6, 0x30),
        (8, 0x40),
        (10, 0x50),
        (12, 0x60),
        (14, 0x70),
    ] {
        insn!(0xa940_0000u32 | (((off / 8) as u32) << 15) | ((rt + 1) << 10) | (31 << 5) | rt);
    }
    // ldr x30, [sp, #0x80]
    insn!(0xf940_0000u32 | ((0x80 / 8) << 10) | (31 << 5) | 30);
    // ldr w17, [sp, #0x88] — verdict into scratch
    insn!(0xb940_0000u32 | ((0x88 / 4) << 10) | (31 << 5) | 17);
    // add sp, sp, #0xb0
    insn!(0x9100_0000u32 | (0xb0 << 10) | (31 << 5) | 31);
    // cbnz w17, drop
    let cbnz_at = code.len();
    insn!(0);
    // continue: ldr x16, ->original literal; br x16
    let ldr_orig_at = code.len();
    insn!(0);
    insn!(0xd61f_0200); // br x16
    // drop: zero DROP_RESULT_ZERO bytes at x8, then ret
    let drop_at = code.len();
    for off in (0..DROP_RESULT_ZERO).step_by(16) {
        insn!(0xa900_0000u32 | (((off / 8) as u32) << 15) | (31 << 10) | (8 << 5) | 31);
    }
    insn!(0xd65f_03c0); // ret
    // literals
    let handler_lit_at = code.len();
    code.extend_from_slice(&(handler as u64).to_le_bytes());
    let orig_lit_at = code.len();
    code.extend_from_slice(&(original as u64).to_le_bytes());
    // patch pc-relative loads / cbnz (offset in words from the insn)
    for (at, lit) in [(ldr_handler_at, handler_lit_at), (ldr_orig_at, orig_lit_at)] {
        let disp = ((lit - at) / 4) as u32;
        let w = 0x5800_0000u32 | (disp << 5) | 16;
        code[at..at + 4].copy_from_slice(&w.to_le_bytes());
    }
    let disp = ((drop_at - cbnz_at) / 4) as u32;
    let w = 0x3500_0000u32 | (disp << 5) | 17;
    code[cbnz_at..cbnz_at + 4].copy_from_slice(&w.to_le_bytes());
    code
}

#[cfg(target_os = "macos")]
fn absolute_branch(target: usize) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&0x5800_0050u32.to_le_bytes()); // ldr x16, #8
    out[4..8].copy_from_slice(&0xd61f_0200u32.to_le_bytes()); // br x16
    out[8..].copy_from_slice(&(target as u64).to_le_bytes());
    out
}

/// Builds the continue trampoline: replays the patched head (16 bytes must
/// not contain PC-relative instructions — the glue head is positional moves
/// and stores) then branches back to `target + 16`.
#[cfg(target_os = "macos")]
unsafe fn branch_trampoline(target: usize) -> Option<usize> {
    let mut head = [0u8; 16];
    // SAFETY: the resolver only returns executable image addresses.
    unsafe {
        std::ptr::copy_nonoverlapping(target as *const u8, head.as_mut_ptr(), head.len())
    };
    for raw in head.chunks_exact(4) {
        let insn = u32_at(raw, 0);
        // Reject PC-relative heads (adr/adrp/b/bl/literal ldr branches).
        if insn & 0x9f00_0000 == 0x1000_0000
            || insn & 0x7c00_0000 == 0x1400_0000
            || insn & 0xff00_0010 == 0x5400_0000
            || insn & 0x3b00_0000 == 0x1800_0000
        {
            return None;
        }
    }
    let mut trampoline = Vec::with_capacity(32);
    trampoline.extend_from_slice(&head);
    trampoline.extend_from_slice(&absolute_branch(target + 16));
    unsafe { crate::macos_mem::alloc_exec(&trampoline) }
}

#[cfg(target_os = "macos")]
pub fn install() -> String {
    let Some(image) = crate::gateway::collect_image() else {
        return "[ops] process image not readable".into();
    };
    let Some(starts) = function_starts() else {
        return "[ops] function starts not decodable".into();
    };
    let Some(glue) = locate_submit_glue(&image, &starts) else {
        return "[ops] submit glue seam not found".into();
    };
    let Some(trampoline) = (unsafe { branch_trampoline(glue) }) else {
        return "[ops] glue prologue not replayable".into();
    };
    let thunk = emit_thunk(on_submit as *const () as usize, trampoline);
    let Some(detour) = (unsafe { crate::macos_mem::alloc_exec(&thunk) }) else {
        return "[ops] detour allocation failed".into();
    };
    if !unsafe { crate::macos_mem::patch_text(glue, &absolute_branch(detour)) } {
        return "[ops] glue entry patch failed".into();
    }
    format!("[ops] hooked macOS submit glue at {glue:#x} (detour {detour:#x})")
}

#[cfg(all(not(target_os = "macos"), not(test)))]
pub fn install() -> String {
    "[ops] submit glue seam unsupported on this platform".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thunk_emits_expected_shape() {
        let code = emit_thunk(0x1000_2000, 0x1000_4000);
        // entry: sub sp, sp, #0xb0
        assert_eq!(
            u32::from_le_bytes(code[0..4].try_into().unwrap()),
            0xd100_0000u32 | (0xb0 << 10) | (31 << 5) | 31
        );
        // blr x16 present
        assert!(code
            .chunks_exact(4)
            .any(|w| u32::from_le_bytes(w.try_into().unwrap()) == 0xd63f_0200));
        // br x16 and ret present
        assert!(code
            .chunks_exact(4)
            .any(|w| u32::from_le_bytes(w.try_into().unwrap()) == 0xd61f_0200));
        assert!(code
            .chunks_exact(4)
            .any(|w| u32::from_le_bytes(w.try_into().unwrap()) == 0xd65f_03c0));
        // literals appended
        assert!(code
            .windows(8)
            .any(|w| w == 0x1000_2000u64.to_le_bytes()));
        assert!(code
            .windows(8)
            .any(|w| w == 0x1000_4000u64.to_le_bytes()));
        // every pc-relative ldr lands on a literal
        for (i, raw) in code.chunks_exact(4).enumerate() {
            let w = u32::from_le_bytes(raw.try_into().unwrap());
            if w & 0xffe0_001f == 0x5800_0010 {
                let lit = i * 4 + (((w >> 5) & 0x7ffff) as usize) * 4;
                assert!(lit + 8 <= code.len(), "literal out of thunk");
            }
        }
    }

    #[test]
    fn thunk_drop_path_zeroes_sret() {
        let code = emit_thunk(0x1000_2000, 0x1000_4000);
        // two stp xzr,xzr,[x8] pairs write DROP_RESULT_ZERO bytes
        let stp_zero = 0xa900_0000u32 | (31 << 10) | (8 << 5) | 31;
        let hits = code
            .chunks_exact(4)
            .filter(|w| {
                let v = u32::from_le_bytes((*w).try_into().unwrap());
                v & !(0x7f << 15) == stp_zero
            })
            .count();
        assert_eq!(hits, (DROP_RESULT_ZERO / 16) as usize);
    }
}
