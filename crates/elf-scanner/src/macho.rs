use std::collections::{HashMap, HashSet};

const MH_MAGIC_64: u32 = 0xfeedfacf;
const LC_SEGMENT_64: u32 = 0x19;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
const DYLD_CHAINED_PTR_64: u16 = 2;
const DYLD_CHAINED_PTR_64_OFFSET: u16 = 6;
const DYLD_CHAINED_PTR_START_NONE: u16 = 0xffff;
const DYLD_CHAINED_PTR_START_MULTI: u16 = 0x8000;
const DYLD_CHAINED_PTR_START_LAST: u16 = 0x8000;

#[derive(Debug, Clone)]
pub struct MachOSectionInfo {
    pub segment: String,
    pub name: String,
    pub address: u64,
    pub offset: u64,
    pub size: u64,
    pub flags: u32,
}

impl MachOSectionInfo {
    pub fn end_address(&self) -> u64 {
        self.address + self.size
    }

    pub fn contains_file_offset(&self, offset: u64) -> bool {
        offset >= self.offset && offset < self.offset + self.size
    }
}

#[derive(Debug, Clone)]
pub struct MachOSegmentInfo {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub initprot: u32,
}

#[derive(Debug)]
pub struct MachOImage<'a> {
    pub data: &'a [u8],
    pub segments: Vec<MachOSegmentInfo>,
    pub sections: Vec<MachOSectionInfo>,
    pub text_base: u64,
    pub cpu_type: u32,
    pub is_pie: bool,
    pub function_starts: Vec<u64>,
    rebases: HashMap<u64, u64>,
}

fn u16le(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(off..off + 2)?.try_into().ok()?))
}

fn u32le(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?))
}

fn u64le(data: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(off..off + 8)?.try_into().ok()?))
}

fn name16(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

fn chained_file_backed_page_count(
    segments: &[MachOSegmentInfo],
    text_base: u64,
    segment_offset: u64,
    page_size: u64,
) -> usize {
    let Some(file_bytes) = segments
        .iter()
        .find(|segment| {
            segment.fileoff == segment_offset
                || segment.vmaddr.wrapping_sub(text_base) == segment_offset
        })
        .map(|segment| segment.filesize)
    else {
        return 0;
    };
    if page_size == 0 {
        return 0;
    }
    file_bytes.div_ceil(page_size) as usize
}

impl<'a> MachOImage<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < 32 || u32le(data, 0) != Some(MH_MAGIC_64) {
            return Err("expected a 64-bit little-endian Mach-O".into());
        }
        let ncmds = u32le(data, 16).ok_or("missing Mach-O load command count")? as usize;
        let cpu_type = u32le(data, 4).ok_or("missing Mach-O CPU type")?;
        let flags = u32le(data, 24).ok_or("missing Mach-O flags")?;
        let mut cmdoff = 32usize;
        let mut segments = Vec::new();
        let mut sections = Vec::new();
        let mut function_starts_data = None;
        let mut chained_fixups = None;
        let mut text_base = 0u64;

        for _ in 0..ncmds {
            let cmd = u32le(data, cmdoff).ok_or("truncated Mach-O load command")?;
            let size =
                u32le(data, cmdoff + 4).ok_or("truncated Mach-O load command size")? as usize;
            if size < 8 || cmdoff.checked_add(size).is_none_or(|end| end > data.len()) {
                return Err("invalid Mach-O load command size".into());
            }
            match cmd {
                LC_SEGMENT_64 => {
                    let segname = name16(&data[cmdoff + 8..cmdoff + 24]);
                    let vmaddr = u64le(data, cmdoff + 24).ok_or("truncated segment")?;
                    let vmsize = u64le(data, cmdoff + 32).ok_or("truncated segment")?;
                    let fileoff = u64le(data, cmdoff + 40).ok_or("truncated segment")?;
                    let filesize = u64le(data, cmdoff + 48).ok_or("truncated segment")?;
                    let initprot = u32le(data, cmdoff + 60).ok_or("truncated segment")?;
                    let nsects = u32le(data, cmdoff + 64).ok_or("truncated segment")? as usize;
                    if segname == "__TEXT" {
                        text_base = vmaddr;
                    }
                    segments.push(MachOSegmentInfo {
                        name: segname,
                        vmaddr,
                        vmsize,
                        fileoff,
                        filesize,
                        initprot,
                    });
                    for index in 0..nsects {
                        let at = cmdoff + 72 + index * 80;
                        if at + 80 > cmdoff + size || at + 80 > data.len() {
                            return Err("truncated Mach-O section".into());
                        }
                        sections.push(MachOSectionInfo {
                            segment: name16(&data[at + 16..at + 32]),
                            name: name16(&data[at..at + 16]),
                            address: u64le(data, at + 32).ok_or("truncated section")?,
                            size: u64le(data, at + 40).ok_or("truncated section")?,
                            offset: u32le(data, at + 48).ok_or("truncated section")? as u64,
                            flags: u32le(data, at + 64).ok_or("truncated section")?,
                        });
                    }
                }
                LC_FUNCTION_STARTS => {
                    let off = u32le(data, cmdoff + 8).ok_or("truncated function starts")? as usize;
                    let len = u32le(data, cmdoff + 12).ok_or("truncated function starts")? as usize;
                    function_starts_data = data.get(off..off + len);
                }
                LC_DYLD_CHAINED_FIXUPS => {
                    let off = u32le(data, cmdoff + 8).ok_or("truncated chained fixups")? as usize;
                    let len = u32le(data, cmdoff + 12).ok_or("truncated chained fixups")? as usize;
                    chained_fixups = data.get(off..off + len).map(|bytes| (off, bytes));
                }
                _ => {}
            }
            cmdoff += size;
        }
        if text_base == 0 {
            return Err("missing __TEXT segment".into());
        }

        let mut function_starts = Vec::new();
        if let Some(bytes) = function_starts_data {
            let mut offset = 0u64;
            let mut at = 0usize;
            while at < bytes.len() && bytes[at] != 0 {
                let mut delta = 0u64;
                let mut shift = 0u32;
                loop {
                    let Some(&byte) = bytes.get(at) else {
                        return Err("truncated Mach-O function start".into());
                    };
                    at += 1;
                    delta |= ((byte & 0x7f) as u64) << shift;
                    shift += 7;
                    if byte & 0x80 == 0 {
                        break;
                    }
                    if shift >= 64 {
                        return Err("invalid Mach-O function start delta".into());
                    }
                }
                offset = offset
                    .checked_add(delta)
                    .ok_or("Mach-O function start overflow")?;
                function_starts.push(text_base + offset);
            }
            function_starts.sort_unstable();
        }

        let mut image = Self {
            data,
            segments,
            sections,
            text_base,
            cpu_type,
            is_pie: flags & 0x20_0000 != 0,
            function_starts,
            rebases: HashMap::new(),
        };
        if let Some((absolute_off, bytes)) = chained_fixups {
            image.parse_chained_rebases(absolute_off, bytes)?;
        }
        Ok(image)
    }

    fn parse_chained_rebases(&mut self, absolute_off: usize, fixups: &[u8]) -> Result<(), String> {
        if fixups.len() < 28 || u32le(fixups, 0) != Some(0) {
            return Err("unsupported Mach-O chained fixups header".into());
        }
        let starts_offset = u32le(fixups, 4).ok_or("missing chained starts offset")? as usize;
        let starts_base = absolute_off
            .checked_add(starts_offset)
            .ok_or("chained starts overflow")?;
        let seg_count = u32le(self.data, starts_base).ok_or("truncated chained starts")? as usize;
        for segment_index in 0..seg_count {
            let info_rel = u32le(self.data, starts_base + 4 + segment_index * 4)
                .ok_or("truncated chained segment table")? as usize;
            if info_rel == 0 {
                continue;
            }
            let info = starts_base + info_rel;
            let page_size = u16le(self.data, info + 4).ok_or("truncated chained segment")? as u64;
            let pointer_format = u16le(self.data, info + 6).ok_or("truncated chained segment")?;
            if !matches!(
                pointer_format,
                DYLD_CHAINED_PTR_64 | DYLD_CHAINED_PTR_64_OFFSET
            ) {
                continue;
            }
            let segment_offset = u64le(self.data, info + 8).ok_or("truncated chained segment")?;
            // `dyld_chained_starts_in_segment` has no page-count field. Its
            // page_start array covers the segment's file-backed pages; any
            // trailing bytes are the variable-length multi-start table.
            let page_count = chained_file_backed_page_count(
                &self.segments,
                self.text_base,
                segment_offset,
                page_size,
            );
            if page_count == 0 {
                continue;
            }
            let page_starts_at = info + 20;
            let chain_starts_at = page_starts_at + page_count * 2;
            if chain_starts_at > info + u32le(self.data, info).unwrap_or(0) as usize {
                continue;
            }

            for page_index in 0..page_count {
                let page_start = u16le(self.data, page_starts_at + page_index * 2)
                    .ok_or("truncated chained page starts")?;
                if page_start == DYLD_CHAINED_PTR_START_NONE {
                    continue;
                }
                let mut starts = Vec::new();
                if page_start & DYLD_CHAINED_PTR_START_MULTI != 0 {
                    let mut index = (page_start & !DYLD_CHAINED_PTR_START_MULTI) as usize;
                    loop {
                        let start = u16le(self.data, chain_starts_at + index * 2)
                            .ok_or("truncated chained multi-starts")?;
                        starts.push(start & !DYLD_CHAINED_PTR_START_LAST);
                        if start & DYLD_CHAINED_PTR_START_LAST != 0 {
                            break;
                        }
                        index += 1;
                        if index > page_count * 8 + 64 {
                            return Err("unterminated chained multi-start list".into());
                        }
                    }
                } else {
                    starts.push(page_start);
                }

                for start in starts {
                    let start_vmoff = segment_offset + page_index as u64 * page_size + start as u64;
                    self.walk_chain(pointer_format, start_vmoff)?;
                }
            }
        }
        Ok(())
    }

    fn walk_chain(&mut self, pointer_format: u16, start_vmoff: u64) -> Result<(), String> {
        let mut vmoff = start_vmoff;
        for _ in 0..4096 {
            let vmaddr = self.text_base.wrapping_add(vmoff);
            let Some(file_off) = self.vaddr_to_file_offset(vmaddr) else {
                return Ok(());
            };
            let Some(raw) = u64le(self.data, file_off as usize) else {
                return Ok(());
            };
            let bind = (raw >> 63) != 0;
            if !bind {
                let low = raw & 0xffff_fffff;
                let high8 = (raw >> 36) & 0xff;
                let mut target = low + (high8 << 36);
                if pointer_format == DYLD_CHAINED_PTR_64_OFFSET {
                    target = target.wrapping_add(self.text_base);
                }
                if target != 0 {
                    self.rebases.insert(vmaddr, target);
                }
            }
            let next = ((raw >> 51) & 0xfff) as u64;
            if next == 0 {
                break;
            }
            vmoff = vmoff
                .checked_add(next * 4)
                .ok_or("chained fixup overflow")?;
        }
        Ok(())
    }

    pub fn is_macho64(data: &[u8]) -> bool {
        data.len() >= 4 && u32le(data, 0) == Some(MH_MAGIC_64)
    }

    pub fn section(&self, segment: &str, name: &str) -> Option<&MachOSectionInfo> {
        self.sections
            .iter()
            .find(|section| section.segment == segment && section.name == name)
    }

    pub fn sections_named(&self, name: &str) -> impl Iterator<Item = &MachOSectionInfo> {
        self.sections
            .iter()
            .filter(move |section| section.name == name)
    }

    pub fn text_section(&self) -> Option<&MachOSectionInfo> {
        self.section("__TEXT", "__text")
    }

    pub fn section_data<'b>(&self, section: &MachOSectionInfo) -> Option<&'b [u8]>
    where
        'a: 'b,
    {
        self.data
            .get(section.offset as usize..(section.offset + section.size) as usize)
    }

    pub fn vaddr_to_file_offset(&self, vaddr: u64) -> Option<u64> {
        for section in &self.sections {
            if vaddr >= section.address && vaddr < section.end_address() {
                return Some(section.offset + (vaddr - section.address));
            }
        }
        for segment in &self.segments {
            if vaddr >= segment.vmaddr && vaddr < segment.vmaddr + segment.filesize {
                return Some(segment.fileoff + (vaddr - segment.vmaddr));
            }
        }
        None
    }

    pub fn file_offset_to_vaddr(&self, offset: u64) -> Option<u64> {
        self.sections
            .iter()
            .find(|section| section.contains_file_offset(offset))
            .map(|section| section.address + (offset - section.offset))
    }

    pub fn read_u64(&self, vaddr: u64) -> Option<u64> {
        let off = self.vaddr_to_file_offset(vaddr)?;
        u64le(self.data, off as usize)
    }

    pub fn read_bytes(&self, vaddr: u64, len: usize) -> Option<&'a [u8]> {
        let off = self.vaddr_to_file_offset(vaddr)? as usize;
        self.data.get(off..off + len)
    }

    pub fn rebases_len(&self) -> usize {
        self.rebases.len()
    }

    pub fn rebase_target(&self, slot_vaddr: u64) -> Option<u64> {
        self.rebases.get(&slot_vaddr).copied()
    }

    pub fn rebases_in_range(&self, start: u64, end: u64) -> HashMap<u64, u64> {
        self.rebases
            .iter()
            .filter(|(slot, _)| **slot >= start && **slot < end)
            .map(|(slot, target)| (*slot, *target))
            .collect()
    }

    pub fn rebases_to_targets(&self, targets: &HashSet<u64>) -> Vec<(u64, u64)> {
        self.rebases
            .iter()
            .filter(|(_, target)| targets.contains(*target))
            .map(|(slot, target)| (*slot, *target))
            .collect()
    }

    pub fn function_containing(&self, vaddr: u64) -> Option<(u64, u64)> {
        let starts = &self.function_starts;
        let index = starts
            .partition_point(|start| *start <= vaddr)
            .checked_sub(1)?;
        let start = starts[index];
        let end = starts
            .get(index + 1)
            .copied()
            .or_else(|| self.text_section().map(MachOSectionInfo::end_address))?;
        (vaddr >= start && vaddr < end).then_some((start, end))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arm64Reference {
    pub target: u64,
    pub start: u64,
    pub end: u64,
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value as u64) << shift) as i64 >> shift
}

pub fn arm64_pc_relative_address(instruction: u32, pc: u64) -> Option<u64> {
    if instruction & 0x1f00_0000 != 0x1000_0000 {
        return None;
    }
    let immlo = (instruction >> 29) & 0x3;
    let immhi = (instruction >> 5) & 0x7ffff;
    let imm = sign_extend((immhi << 2) | immlo, 21);
    if instruction & 0x8000_0000 != 0 {
        let page = pc & !0xfff;
        Some((page as i64 + (imm << 12)) as u64)
    } else {
        Some((pc as i64 + imm) as u64)
    }
}

/// Finds ADRP+ADD and ADRP+LDR pairs in AArch64 code that compute any target in `targets`.
/// The returned range starts at the ADRP and ends after the consuming instruction.
pub fn arm64_refs_to_targets(
    text_va: u64,
    text: &[u8],
    targets: &HashSet<u64>,
) -> Vec<Arm64Reference> {
    let mut out = Vec::new();
    // In little-endian AArch64 the top byte of every ADRP is one of these four
    // values; bits 30..29 are the low immediate bits. Scanning those byte lanes
    // with memchr avoids decoding the overwhelmingly non-ADRP instruction stream.
    for high_byte in [0x90u8, 0xb0, 0xd0, 0xf0] {
        for byte_pos in memchr::memchr_iter(high_byte, text) {
            if byte_pos % 4 != 3 {
                continue;
            }
            let offset = byte_pos - 3;
            let instruction = u32::from_le_bytes(text[offset..offset + 4].try_into().unwrap());
            if instruction & 0x9f00_0000 != 0x9000_0000 {
                continue;
            }
            let pc = text_va + offset as u64;
            let Some(page) = arm64_pc_relative_address(instruction, pc) else {
                continue;
            };
            let register = instruction & 31;
            let next = offset + 4;
            if next + 4 > text.len() {
                continue;
            }
            let partner = u32::from_le_bytes(text[next..next + 4].try_into().unwrap());
            if (partner >> 5) & 31 != register {
                continue;
            }
            let displacement = ((partner >> 10) & 0xfff) as u64;
            let opcode = partner & 0xffc0_0000;
            let target = match opcode {
                0x9100_0000 => page.wrapping_add(displacement),
                0xf940_0000 => page.wrapping_add(displacement * 8),
                _ => continue,
            };
            if targets.contains(&target) {
                out.push(Arm64Reference {
                    target,
                    start: pc,
                    end: text_va + next as u64 + 4,
                });
            }
        }
    }
    out.sort_by_key(|reference| reference.start);
    out
}

/// Direct BL/B instructions in `body` that target any of `wanted`.
/// Each hit is `(instruction address, target, is_bl)`.
pub fn arm64_direct_branches_to_targets(
    base_va: u64,
    body: &[u8],
    wanted: &HashSet<u64>,
) -> Vec<(u64, u64, bool)> {
    let mut out = Vec::new();
    for (index, raw) in body.chunks_exact(4).enumerate() {
        let instruction = u32::from_le_bytes(raw.try_into().unwrap());
        let top = instruction & 0xfc00_0000;
        let is_call = top == 0x9400_0000;
        if !is_call && top != 0x1400_0000 {
            continue;
        }
        let displacement = sign_extend(instruction & 0x03ff_ffff, 26) << 2;
        let pc = base_va + (index * 4) as u64;
        let target = (pc as i64 + displacement) as u64;
        if wanted.contains(&target) {
            out.push((pc, target, is_call));
        }
    }
    out
}

/// Direct BL/B instructions in `body` that target `wanted`, returned as instruction addresses.
pub fn arm64_direct_branches_to_target(base_va: u64, body: &[u8], wanted: u64) -> Vec<u64> {
    arm64_direct_branches_to_targets(base_va, body, &HashSet::from([wanted]))
        .into_iter()
        .map(|(pc, _, _)| pc)
        .collect()
}

pub fn arm64_direct_calls(base_va: u64, body: &[u8]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for (index, raw) in body.chunks_exact(4).enumerate() {
        let instruction = u32::from_le_bytes(raw.try_into().unwrap());
        if instruction & 0xfc00_0000 != 0x9400_0000 {
            continue;
        }
        let displacement = sign_extend(instruction & 0x03ff_ffff, 26) << 2;
        let pc = base_va + (index * 4) as u64;
        out.push((pc, (pc as i64 + displacement) as u64));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adrp(rd: u32, imm: i32) -> u32 {
        let value = (imm as u32) & 0x1f_ffff;
        0x9000_0000 | ((value & 3) << 29) | ((value >> 2) << 5) | rd
    }

    fn add_imm(rd: u32, rn: u32, imm: u32) -> u32 {
        0x9100_0000 | (imm << 10) | (rn << 5) | rd
    }

    fn ldr64_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
        0xf940_0000 | (imm12 << 10) | (rn << 5) | rd
    }

    #[test]
    fn decodes_adrp_add_and_ldr_references() {
        let pc = 0x1_0000_0000u64;
        let target = pc + 0x1234;
        let mut code = Vec::new();
        code.extend_from_slice(&adrp(8, 1).to_le_bytes());
        code.extend_from_slice(&add_imm(0, 8, 0x234).to_le_bytes());
        code.extend_from_slice(&adrp(9, 1).to_le_bytes());
        code.extend_from_slice(&ldr64_imm(10, 9, 2).to_le_bytes());
        let targets = HashSet::from([target, pc + 0x1010]);
        let refs = arm64_refs_to_targets(pc, &code, &targets);
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0].target, target);
        assert_eq!(refs[0].start, pc);
        assert_eq!(refs[1].target, pc + 0x1010);
    }

    #[test]
    fn rejects_adrp_consumers_using_another_input_register() {
        let pc = 0x1_0000_0000u64;
        let mut code = Vec::new();
        code.extend_from_slice(&adrp(8, 1).to_le_bytes());
        code.extend_from_slice(&add_imm(0, 9, 0x234).to_le_bytes());
        assert!(arm64_refs_to_targets(pc, &code, &HashSet::from([pc + 0x1234])).is_empty());
    }

    #[test]
    fn decodes_direct_calls_and_branches() {
        let pc = 0x1_0000_0000u64;
        let mut code = Vec::new();
        code.extend_from_slice(&0x9400_0001u32.to_le_bytes());
        code.extend_from_slice(&0x1400_0001u32.to_le_bytes());
        assert_eq!(arm64_direct_calls(pc, &code), vec![(pc, pc + 4)]);
        assert_eq!(
            arm64_direct_branches_to_target(pc, &code, pc + 8),
            vec![pc + 4]
        );
    }

    #[test]
    fn chained_page_count_uses_file_backed_segment_size() {
        let segments = vec![
            MachOSegmentInfo {
                name: "__DATA".into(),
                vmaddr: 0x10000c000,
                vmsize: 0x9000,
                fileoff: 0xc000,
                filesize: 0x5000,
                initprot: 3,
            },
            MachOSegmentInfo {
                name: "__DATA_CONST".into(),
                vmaddr: 0x100014000,
                vmsize: 0x4000,
                fileoff: 0x14000,
                filesize: 0x4001,
                initprot: 3,
            },
        ];
        assert_eq!(chained_file_backed_page_count(&segments, 0x100000000, 0xc000, 0x4000), 2);
        assert_eq!(chained_file_backed_page_count(&segments, 0x100000000, 0x14000, 0x4000), 2);
        assert_eq!(chained_file_backed_page_count(&segments, 0x100000000, 0xdead, 0x4000), 0);
    }

    #[test]
    fn final_function_uses_text_section_end() {
        let image = MachOImage {
            data: &[],
            segments: Vec::new(),
            sections: vec![MachOSectionInfo {
                segment: "__TEXT".into(),
                name: "__text".into(),
                address: 0x1000,
                size: 0x100,
                offset: 0,
                flags: 0,
            }],
            text_base: 0x1000,
            cpu_type: 0,
            is_pie: true,
            function_starts: vec![0x1000, 0x1080],
            rebases: HashMap::new(),
        };
        assert_eq!(image.function_containing(0x1040), Some((0x1000, 0x1080)));
        assert_eq!(image.function_containing(0x1090), Some((0x1080, 0x1100)));
        assert_eq!(image.function_containing(0x1100), None);
    }
}
