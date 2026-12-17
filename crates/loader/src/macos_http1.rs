//! Force rustls clients to advertise HTTP/1.1 so the plaintext REST seam sees
//! the HTTP/1 parser format instead of HTTP/2 frames.

use phoenix_elf_scanner::macho::arm64_refs_to_targets;
use phoenix_gateway::Mem;

use crate::gateway::ProcImage;

const HTTP11: &[u8] = b"http/1.1";
const MOVZ_W0: u32 = 0x5280_0000;

fn read_insn(image: &ProcImage, addr: usize) -> Option<u32> {
    if addr == 0 || addr % 4 != 0 || !image.is_text(addr) || !image.is_text(addr + 3) {
        return None;
    }
    // SAFETY: both ends of the aligned instruction are inside executable text.
    Some(unsafe { std::ptr::read_volatile(addr as *const u32) })
}

fn flag_load_candidate(image: &ProcImage, reference: usize) -> Option<usize> {
    for distance in (4..=0x100).step_by(4) {
        let candidate = reference.checked_sub(distance)?;
        let insn = read_insn(image, candidate)?;
        // LDRB Wt, [SP, #imm]. The generated code assigns the negotiated
        // protocol mode to a byte and branches on 0/1/other.
        if insn & 0xffc0_03e0 != 0x3940_03e0 {
            continue;
        }
        let reg = insn & 31;
        let Some(cbz) = read_insn(image, candidate + 4) else {
            continue;
        };
        let Some(cmp) = read_insn(image, candidate + 8) else {
            continue;
        };
        if cbz & 0xff00_001f != 0x3400_0000 | reg {
            continue;
        }
        let expected_cmp = 0x7100_001f | (reg << 5) | (1 << 10);
        if cmp != expected_cmp {
            continue;
        }
        return Some(candidate);
    }
    None
}

pub(crate) unsafe fn install(image: &ProcImage) -> Option<String> {
    let strings = image.find_bytes(HTTP11);
    if strings.is_empty() {
        return None;
    }
    let targets = strings.iter().map(|addr| *addr as u64).collect();
    let mut refs = Vec::new();
    for &(lo, hi) in image.text_ranges() {
        if hi <= lo {
            continue;
        }
        // SAFETY: executable text is mapped and read-only for this scan.
        let bytes = unsafe { std::slice::from_raw_parts(lo as *const u8, hi - lo) };
        refs.extend(arm64_refs_to_targets(lo as u64, bytes, &targets));
    }
    let mut candidates = Vec::new();
    for reference in refs {
        if let Some(candidate) = usize::try_from(reference.start)
            .ok()
            .and_then(|addr| flag_load_candidate(image, addr))
            && !candidates.contains(&candidate)
        {
            candidates.push(candidate);
        }
    }
    if candidates.is_empty() {
        return None;
    }
    let mut patched = 0usize;
    for candidate in candidates {
        let insn = read_insn(image, candidate)?;
        let reg = insn & 31;
        let patch = MOVZ_W0 | reg;
        if unsafe { crate::macos_mem::patch_text(candidate, &patch.to_le_bytes()) } {
            patched += 1;
        }
    }
    (patched > 0).then(|| {
        format!("[gateway] forced rustls ALPN to HTTP/1.1 at {patched} config sites")
    })
}
