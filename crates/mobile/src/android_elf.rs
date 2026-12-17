use std::collections::HashMap;

use thiserror::Error;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NeededLibrary {
    pub name: String,
    pub dynamic_entry_offset: u64,
    pub string_file_offset: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ElfInspection {
    pub is_64_bit: bool,
    pub machine: u16,
    pub needed_libraries: Vec<NeededLibrary>,
}

#[derive(Debug, Error)]
pub enum ElfError {
    #[error("input is not a little-endian ELF binary")]
    UnknownMagic,
    #[error("truncated ELF data")]
    Truncated,
    #[error("malformed ELF program headers or dynamic entries")]
    Malformed,
    #[error("ELF dynamic string table is missing")]
    MissingStringTable,
    #[error("replacement library name must have the same byte length")]
    ReplacementLengthMismatch,
    #[error("dynamic string does not contain the expected library name")]
    ReplacementTargetMismatch,
}

#[derive(Clone, Copy, Debug)]
struct ProgramHeader {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
}

fn parse_elf_headers(data: &[u8]) -> Result<(bool, u16, Vec<ProgramHeader>), ElfError> {
    if data.len() < 16 || data[..4] != [0x7f, b'E', b'L', b'F'] || data[5] != 1 {
        return Err(ElfError::UnknownMagic);
    }
    let is_64_bit = match data[4] {
        1 => false,
        2 => true,
        _ => return Err(ElfError::UnknownMagic),
    };
    let machine = le_u16(data, 18)?;
    let (phoff, phentsize, phnum) = if is_64_bit {
        (
            le_u64(data, 32)?,
            le_u16(data, 54)? as u64,
            le_u16(data, 56)? as u64,
        )
    } else {
        (
            le_u32(data, 28)? as u64,
            le_u16(data, 42)? as u64,
            le_u16(data, 44)? as u64,
        )
    };
    let minimum_phentsize = if is_64_bit { 56 } else { 32 };
    if phentsize < minimum_phentsize {
        return Err(ElfError::Malformed);
    }

    let mut headers = Vec::with_capacity(phnum as usize);
    for index in 0..phnum {
        let offset = phoff
            .checked_add(index * phentsize)
            .ok_or(ElfError::Malformed)?;
        let offset = usize::try_from(offset).map_err(|_| ElfError::Malformed)?;
        let kind = le_u32(data, offset)?;
        let (flags, header_offset, vaddr, filesz) = if is_64_bit {
            (
                le_u32(data, offset + 4)?,
                le_u64(data, offset + 8)?,
                le_u64(data, offset + 16)?,
                le_u64(data, offset + 32)?,
            )
        } else {
            (
                le_u32(data, offset + 24)?,
                le_u32(data, offset + 4)? as u64,
                le_u32(data, offset + 8)? as u64,
                le_u32(data, offset + 16)? as u64,
            )
        };
        headers.push(ProgramHeader {
            kind,
            flags,
            offset: header_offset,
            vaddr,
            filesz,
        });
    }
    Ok((is_64_bit, machine, headers))
}

pub fn inspect_elf(data: &[u8]) -> Result<ElfInspection, ElfError> {
    let (is_64_bit, machine, headers) = parse_elf_headers(data)?;

    let mut needed_libraries = Vec::new();
    for dynamic in headers.iter().filter(|header| header.kind == PT_DYNAMIC) {
        let entry_size = if is_64_bit { 16u64 } else { 8u64 };
        let count = dynamic.filesz / entry_size;
        let mut strtab_vaddr = None;
        let mut strsz = None;
        let mut needed = Vec::new();
        for index in 0..count {
            let entry_offset = dynamic
                .offset
                .checked_add(index * entry_size)
                .ok_or(ElfError::Malformed)?;
            let entry_offset_usize =
                usize::try_from(entry_offset).map_err(|_| ElfError::Malformed)?;
            let (tag, value) = if is_64_bit {
                (
                    le_i64(data, entry_offset_usize)?,
                    le_u64(data, entry_offset_usize + 8)?,
                )
            } else {
                (
                    le_u32(data, entry_offset_usize)? as i32 as i64,
                    le_u32(data, entry_offset_usize + 4)? as u64,
                )
            };
            match tag {
                DT_NEEDED => needed.push((entry_offset, value)),
                DT_STRTAB => strtab_vaddr = Some(value),
                DT_STRSZ => strsz = Some(value),
                _ => {}
            }
        }
        let Some(strtab_vaddr) = strtab_vaddr else {
            continue;
        };
        let strtab_offset =
            vaddr_to_offset(&headers, strtab_vaddr).ok_or(ElfError::MissingStringTable)?;
        for (entry_offset, name_offset) in needed {
            let string_file_offset = strtab_offset
                .checked_add(name_offset)
                .ok_or(ElfError::Malformed)?;
            if let Some(size) = strsz {
                if name_offset >= size {
                    return Err(ElfError::Malformed);
                }
            }
            let name = read_c_string(data, string_file_offset)?;
            needed_libraries.push(NeededLibrary {
                name,
                dynamic_entry_offset: entry_offset,
                string_file_offset,
            });
        }
    }

    Ok(ElfInspection {
        is_64_bit,
        machine,
        needed_libraries,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Arm64StringXref {
    pub string_file_offset: u64,
    pub instruction_file_offset: u64,
    pub target_vaddr: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Arm64AccessEvaluator {
    pub xref_instruction_file_offset: u64,
    pub call_file_offset: u64,
    pub function_file_offset: u64,
}

/// Find adjacent AArch64 ADRP+ADD references to a byte string inside executable
/// PT_LOAD data. This is an xref primitive, not proof that the referenced code
/// is the experiment evaluator.
pub fn find_arm64_string_xrefs(
    data: &[u8],
    needle: &[u8],
) -> Result<Vec<Arm64StringXref>, ElfError> {
    let (is_64_bit, machine, headers) = parse_elf_headers(data)?;
    if !is_64_bit || machine != 183 {
        return Ok(Vec::new());
    }
    let string_hits = memchr::memmem::find_iter(data, needle)
        .filter_map(|offset| {
            offset_to_vaddr(&headers, offset as u64).map(|vaddr| (offset as u64, vaddr))
        })
        .collect::<Vec<_>>();
    let mut xrefs = Vec::new();
    for header in headers
        .iter()
        .filter(|header| header.kind == PT_LOAD && header.flags & 1 != 0)
    {
        let start = usize::try_from(header.offset).map_err(|_| ElfError::Malformed)?;
        let len = usize::try_from(header.filesz).map_err(|_| ElfError::Malformed)?;
        let Some(bytes) = data.get(start..start.saturating_add(len)) else {
            return Err(ElfError::Truncated);
        };
        if bytes.len() < 8 {
            continue;
        }
        for pos in (0..=bytes.len() - 8).step_by(4) {
            let adrp = u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("adrp"));
            if adrp & 0x9f00_0000 != 0x9000_0000 {
                continue;
            }
            let add = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().expect("add"));
            let adrp_rd = adrp & 0x1f;
            if add & 0xff00_0000 != 0x9100_0000 || (add >> 5) & 0x1f != adrp_rd {
                continue;
            }
            let pc = header.vaddr + pos as u64;
            let mut imm = (((adrp >> 5) & 0x7ffff) << 2) | ((adrp >> 29) & 3);
            if imm & (1 << 20) != 0 {
                imm |= 0xffe0_0000;
            }
            let page_target =
                ((pc & !0xfff) as i64).wrapping_add(((imm as i32) as i64) << 12) as u64;
            let target = page_target + (((add >> 10) & 0xfff) as u64);
            let instruction_file_offset = header.offset + pos as u64;
            for (string_file_offset, string_vaddr) in &string_hits {
                if *string_vaddr == target
                    && !xrefs.iter().any(|xref: &Arm64StringXref| {
                        xref.instruction_file_offset == instruction_file_offset
                    })
                {
                    xrefs.push(Arm64StringXref {
                        string_file_offset: *string_file_offset,
                        instruction_file_offset,
                        target_vaddr: target,
                    });
                }
            }
        }
    }
    Ok(xrefs)
}

/// Locate the experiment evaluator conservatively: the evaluator is the first
/// function after an experiment-string xref that has exactly one direct call
/// site. This avoids patching shared parsing or logging helpers reached from
/// the same anchor.
pub fn find_arm64_access_evaluator(
    data: &[u8],
    xrefs: &[Arm64StringXref],
) -> Result<Option<Arm64AccessEvaluator>, ElfError> {
    let (is_64_bit, machine, headers) = parse_elf_headers(data)?;
    if !is_64_bit || machine != 183 || xrefs.is_empty() {
        return Ok(None);
    }
    let executable_headers = headers
        .iter()
        .filter(|header| header.kind == PT_LOAD && header.flags & 1 != 0)
        .collect::<Vec<_>>();
    let mut call_counts = HashMap::<u64, u32>::new();
    for header in &executable_headers {
        let start = usize::try_from(header.offset).map_err(|_| ElfError::Malformed)?;
        let len = usize::try_from(header.filesz).map_err(|_| ElfError::Malformed)?;
        let Some(bytes) = data.get(start..start.saturating_add(len)) else {
            return Err(ElfError::Truncated);
        };
        for pos in (0..bytes.len().saturating_sub(3)).step_by(4) {
            let instruction = u32::from_le_bytes(
                bytes[pos..pos + 4].try_into().expect("arm64 instruction"),
            );
            if instruction >> 26 != 0x25 {
                continue;
            }
            let pc = header.vaddr + pos as u64;
            let target_vaddr = branch_target(pc, instruction);
            if let Some(target) = vaddr_to_offset(&headers, target_vaddr) {
                *call_counts.entry(target).or_default() += 1;
            }
        }
    }

    let mut xrefs = xrefs.to_vec();
    xrefs.sort_by_key(|xref| xref.instruction_file_offset);
    let mut best: Option<Arm64AccessEvaluator> = None;
    for xref in xrefs {
        let Some(header) = executable_headers.iter().find(|header| {
            xref.instruction_file_offset >= header.offset
                && xref.instruction_file_offset < header.offset + header.filesz
        }) else {
            continue;
        };
        let pos = usize::try_from(
            xref.instruction_file_offset
                .checked_sub(header.offset)
                .ok_or(ElfError::Malformed)?,
        )
        .map_err(|_| ElfError::Malformed)?;
        let start = usize::try_from(header.offset).map_err(|_| ElfError::Malformed)?;
        let len = usize::try_from(header.filesz).map_err(|_| ElfError::Malformed)?;
        let Some(bytes) = data.get(start..start.saturating_add(len)) else {
            return Err(ElfError::Truncated);
        };
        let scan_start = pos.saturating_add(8);
        let scan_end = pos.saturating_add(0x100).min(bytes.len().saturating_sub(3));
        for scan_pos in (scan_start..scan_end).step_by(4) {
            let instruction = u32::from_le_bytes(
                bytes[scan_pos..scan_pos + 4]
                    .try_into()
                    .expect("arm64 instruction"),
            );
            if instruction >> 26 != 0x25 {
                continue;
            }
            let pc = header.vaddr + scan_pos as u64;
            let Some(function_file_offset) =
                vaddr_to_offset(&headers, branch_target(pc, instruction))
            else {
                continue;
            };
            if call_counts.get(&function_file_offset).copied() != Some(1) {
                continue;
            }
            let call_file_offset = header.offset + scan_pos as u64;
            let candidate = Arm64AccessEvaluator {
                xref_instruction_file_offset: xref.instruction_file_offset,
                call_file_offset,
                function_file_offset,
            };
            let closer = best.as_ref().map_or(true, |current| {
                candidate.call_file_offset - candidate.xref_instruction_file_offset
                    < current.call_file_offset - current.xref_instruction_file_offset
            });
            if closer {
                best = Some(candidate);
            }
            break;
        }
    }
    Ok(best)
}

/// Patch a resolved AArch64 evaluator to return true immediately.
pub fn patch_arm64_return_true(
    data: &mut [u8],
    evaluator: &Arm64AccessEvaluator,
) -> Result<(), ElfError> {
    let offset = usize::try_from(evaluator.function_file_offset)
        .map_err(|_| ElfError::Malformed)?;
    let target = data.get_mut(offset..offset + 8).ok_or(ElfError::Truncated)?;
    target.copy_from_slice(&[0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]);
    Ok(())
}

fn branch_target(pc: u64, instruction: u32) -> u64 {
    let mut imm = instruction & 0x03ff_ffff;
    if imm & 0x0200_0000 != 0 {
        imm |= 0xfc00_0000;
    }
    pc.wrapping_add_signed(((imm as i32) as i64) << 2)
}

fn offset_to_vaddr(headers: &[ProgramHeader], offset: u64) -> Option<u64> {
    headers
        .iter()
        .filter(|header| header.kind == PT_LOAD)
        .find(|header| offset >= header.offset && offset < header.offset + header.filesz)
        .map(|header| header.vaddr + (offset - header.offset))
}

pub fn patch_needed_library_name(
    data: &mut [u8],
    needed: &NeededLibrary,
    replacement: &str,
) -> Result<(), ElfError> {
    if replacement.len() != needed.name.len() {
        return Err(ElfError::ReplacementLengthMismatch);
    }
    let offset = usize::try_from(needed.string_file_offset).map_err(|_| ElfError::Malformed)?;
    let end = offset
        .checked_add(needed.name.len())
        .ok_or(ElfError::Malformed)?;
    let target = data.get_mut(offset..end).ok_or(ElfError::Truncated)?;
    if target != needed.name.as_bytes() {
        return Err(ElfError::ReplacementTargetMismatch);
    }
    target.copy_from_slice(replacement.as_bytes());
    Ok(())
}

fn vaddr_to_offset(headers: &[ProgramHeader], vaddr: u64) -> Option<u64> {
    headers
        .iter()
        .filter(|header| header.kind == PT_LOAD)
        .find(|header| vaddr >= header.vaddr && vaddr < header.vaddr + header.filesz)
        .map(|header| header.offset + (vaddr - header.vaddr))
}

fn read_c_string(data: &[u8], offset: u64) -> Result<String, ElfError> {
    let offset = usize::try_from(offset).map_err(|_| ElfError::Malformed)?;
    let bytes = data.get(offset..).ok_or(ElfError::Truncated)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(ElfError::Truncated)?;
    Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

fn le_u16(data: &[u8], offset: usize) -> Result<u16, ElfError> {
    Ok(u16::from_le_bytes(
        data.get(offset..offset + 2)
            .ok_or(ElfError::Truncated)?
            .try_into()
            .expect("u16"),
    ))
}

fn le_u32(data: &[u8], offset: usize) -> Result<u32, ElfError> {
    Ok(u32::from_le_bytes(
        data.get(offset..offset + 4)
            .ok_or(ElfError::Truncated)?
            .try_into()
            .expect("u32"),
    ))
}

fn le_u64(data: &[u8], offset: usize) -> Result<u64, ElfError> {
    Ok(u64::from_le_bytes(
        data.get(offset..offset + 8)
            .ok_or(ElfError::Truncated)?
            .try_into()
            .expect("u64"),
    ))
}

fn le_i64(data: &[u8], offset: usize) -> Result<i64, ElfError> {
    Ok(i64::from_le_bytes(
        data.get(offset..offset + 8)
            .ok_or(ElfError::Truncated)?
            .try_into()
            .expect("i64"),
    ))
}
