use thiserror::Error;

pub const ARM64_RETURN_TRUE: [u8; 8] = [0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6];
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
pub const LC_SEGMENT: u32 = 0x1;
pub const LC_LOAD_DYLIB: u32 = 0xc;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_CODE_SIGNATURE: u32 = 0x1d;
pub const LC_RPATH: u32 = 0x1c;
pub const LC_REQ_DYLD: u32 = 0x8000_0000;
pub const LC_LOAD_WEAK_DYLIB: u32 = 0x18 | LC_REQ_DYLD;

/// Size of a dylib load command whose payload is a NUL-terminated install path.
pub fn weak_dylib_command_size(name: &str) -> u32 {
    (24 + (name.len() + 1).div_ceil(8) * 8) as u32
}

pub fn build_weak_dylib_command(name: &str, endianness: Endianness) -> Vec<u8> {
    let cmdsize = weak_dylib_command_size(name);
    let mut output = vec![0u8; cmdsize as usize];
    write_u32(&mut output, 0, LC_LOAD_WEAK_DYLIB, endianness);
    write_u32(&mut output, 4, cmdsize, endianness);
    write_u32(&mut output, 8, 24, endianness);
    write_u32(&mut output, 12, 2, endianness);
    output[24..24 + name.len()].copy_from_slice(name.as_bytes());
    output
}

pub fn can_insert_weak_dylib(slice: &MachoSliceInfo, name: &str) -> bool {
    slice
        .inferred_header_padding
        .is_some_and(|padding| padding >= weak_dylib_command_size(name) as u64)
}

/// Insert a weak dylib load command into existing header padding without
/// moving section content. The caller must still re-sign the binary.
pub fn insert_weak_dylib(
    data: &mut [u8],
    slice: &MachoSliceInfo,
    name: &str,
) -> Result<(), MachoError> {
    if slice
        .load_commands
        .iter()
        .any(|command| command.name.as_deref() == Some(name))
    {
        return Err(MachoError::AlreadyPresent);
    }
    if !can_insert_weak_dylib(slice, name) {
        return Err(MachoError::InsufficientPadding);
    }
    let command = build_weak_dylib_command(name, slice.endianness);
    let insert_at = usize::try_from(slice.load_commands_end).map_err(|_| MachoError::Malformed)?;
    let end = insert_at
        .checked_add(command.len())
        .ok_or(MachoError::Malformed)?;
    let target = data.get_mut(insert_at..end).ok_or(MachoError::Truncated)?;
    target.copy_from_slice(&command);

    let header = usize::try_from(slice.offset).map_err(|_| MachoError::Malformed)?;
    write_u32(data, header + 16, slice.ncmds + 1, slice.endianness);
    write_u32(
        data,
        header + 20,
        slice.sizeofcmds + command.len() as u32,
        slice.endianness,
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Endianness {
    Little,
    Big,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MachoContainer {
    Thin,
    Fat { arch_count: u32 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoadCommandInfo {
    pub offset: u64,
    pub cmd: u32,
    pub cmdsize: u32,
    pub name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CodeSignatureInfo {
    pub command_offset: u64,
    pub data_file_offset: u64,
    pub data_size: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachoSliceInfo {
    pub offset: u64,
    pub size: u64,
    pub cpu_type: u32,
    pub endianness: Endianness,
    pub is_64_bit: bool,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub load_commands_end: u64,
    pub inferred_header_padding: Option<u64>,
    pub code_signature: Option<CodeSignatureInfo>,
    pub load_commands: Vec<LoadCommandInfo>,
    pub arm64_return_true_offsets: Vec<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachoInspection {
    pub container: MachoContainer,
    pub slices: Vec<MachoSliceInfo>,
}

#[derive(Debug, Error)]
pub enum MachoError {
    #[error("input is not a supported Mach-O or fat Mach-O")]
    UnknownMagic,
    #[error("truncated Mach-O data")]
    Truncated,
    #[error("malformed Mach-O load commands")]
    Malformed,
    #[error("the requested dylib load command is already present")]
    AlreadyPresent,
    #[error("not enough Mach-O header padding for the load command")]
    InsufficientPadding,
}

pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
pub const CSMAGIC_ENTITLEMENTS: u32 = 0xfade_7171;
pub const CSSLOT_ENTITLEMENTS: u32 = 5;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CodeSignatureBlob {
    pub slot_type: u32,
    pub offset: u64,
    pub magic: u32,
    pub length: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CodeSignatureInspection {
    pub length: u32,
    pub blobs: Vec<CodeSignatureBlob>,
    pub entitlements_xml: Option<String>,
}

/// Parse the embedded code-signature superblob when present. This identifies
/// entitlement blobs but does not validate hashes or the signature chain.
pub fn inspect_code_signature(
    data: &[u8],
    slice: &MachoSliceInfo,
) -> Result<Option<CodeSignatureInspection>, MachoError> {
    let Some(info) = &slice.code_signature else {
        return Ok(None);
    };
    let start = usize::try_from(info.data_file_offset).map_err(|_| MachoError::Malformed)?;
    let end = start
        .checked_add(info.data_size as usize)
        .ok_or(MachoError::Malformed)?;
    let blob = data.get(start..end).ok_or(MachoError::Truncated)?;
    if blob.len() < 12 || be_u32(blob, 0) != CSMAGIC_EMBEDDED_SIGNATURE {
        return Err(MachoError::Malformed);
    }
    let length = be_u32(blob, 4);
    if length as usize > blob.len() {
        return Err(MachoError::Truncated);
    }
    let count = be_u32(blob, 8);
    if 12usize + count as usize * 8 > blob.len() {
        return Err(MachoError::Truncated);
    }
    let mut blobs = Vec::new();
    let mut entitlements_xml = None;
    for index in 0..count as usize {
        let entry = 12 + index * 8;
        let slot_type = be_u32(blob, entry);
        let offset = be_u32(blob, entry + 4) as usize;
        if offset + 8 > blob.len() {
            return Err(MachoError::Malformed);
        }
        let magic = be_u32(blob, offset);
        let blob_length = be_u32(blob, offset + 4);
        if blob_length < 8 || offset + blob_length as usize > blob.len() {
            return Err(MachoError::Malformed);
        }
        if slot_type == CSSLOT_ENTITLEMENTS && magic == CSMAGIC_ENTITLEMENTS {
            let xml = &blob[offset + 8..offset + blob_length as usize];
            entitlements_xml = Some(String::from_utf8_lossy(xml).into_owned());
        }
        blobs.push(CodeSignatureBlob {
            slot_type,
            offset: info.data_file_offset + offset as u64,
            magic,
            length: blob_length,
        });
    }
    Ok(Some(CodeSignatureInspection {
        length,
        blobs,
        entitlements_xml,
    }))
}

pub fn inspect_macho(data: &[u8]) -> Result<MachoInspection, MachoError> {
    if data.len() < 4 {
        return Err(MachoError::Truncated);
    }
    match &data[..4] {
        [0xca, 0xfe, 0xba, 0xbe] => inspect_fat(data, false),
        [0xca, 0xfe, 0xba, 0xbf] => inspect_fat(data, true),
        _ => {
            let slice = inspect_thin(data, 0, data.len() as u64)?;
            Ok(MachoInspection {
                container: MachoContainer::Thin,
                slices: vec![slice],
            })
        }
    }
}

fn inspect_fat(data: &[u8], is_64_bit: bool) -> Result<MachoInspection, MachoError> {
    if data.len() < 8 {
        return Err(MachoError::Truncated);
    }
    let arch_count = be_u32(data, 4);
    let arch_size = if is_64_bit { 32usize } else { 20usize };
    let table_end = 8usize
        .checked_add(arch_count as usize * arch_size)
        .ok_or(MachoError::Malformed)?;
    if data.len() < table_end {
        return Err(MachoError::Truncated);
    }
    let mut slices = Vec::new();
    for index in 0..arch_count as usize {
        let base = 8 + index * arch_size;
        let cpu_type = be_u32(data, base);
        let (offset, size) = if is_64_bit {
            (be_u64(data, base + 8), be_u64(data, base + 16))
        } else {
            (
                be_u32(data, base + 8) as u64,
                be_u32(data, base + 12) as u64,
            )
        };
        let end = offset.checked_add(size).ok_or(MachoError::Malformed)?;
        if end as usize > data.len() {
            return Err(MachoError::Truncated);
        }
        let mut slice = inspect_thin(&data[offset as usize..end as usize], offset, size)?;
        slice.cpu_type = cpu_type;
        slices.push(slice);
    }
    Ok(MachoInspection {
        container: MachoContainer::Fat { arch_count },
        slices,
    })
}

fn inspect_thin(data: &[u8], file_offset: u64, size: u64) -> Result<MachoSliceInfo, MachoError> {
    if data.len() < 28 {
        return Err(MachoError::Truncated);
    }
    let (endianness, is_64_bit) = match &data[..4] {
        [0xce, 0xfa, 0xed, 0xfe] => (Endianness::Little, false),
        [0xcf, 0xfa, 0xed, 0xfe] => (Endianness::Little, true),
        [0xfe, 0xed, 0xfa, 0xce] => (Endianness::Big, false),
        [0xfe, 0xed, 0xfa, 0xcf] => (Endianness::Big, true),
        _ => return Err(MachoError::UnknownMagic),
    };
    let header_size = if is_64_bit { 32u64 } else { 28u64 };
    let cpu_type = read_u32(data, 4, endianness)?;
    let ncmds = read_u32(data, 16, endianness)?;
    let sizeofcmds = read_u32(data, 20, endianness)?;
    let commands_start = header_size as usize;
    let commands_end = commands_start
        .checked_add(sizeofcmds as usize)
        .ok_or(MachoError::Malformed)?;
    if commands_end > data.len() {
        return Err(MachoError::Truncated);
    }

    let mut commands = Vec::with_capacity(ncmds as usize);
    let mut cursor = commands_start;
    let mut min_segment_fileoff = None;
    let mut code_signature = None;
    for _ in 0..ncmds {
        if cursor + 8 > commands_end {
            return Err(MachoError::Malformed);
        }
        let cmd = read_u32(data, cursor, endianness)?;
        let cmdsize = read_u32(data, cursor + 4, endianness)?;
        if cmdsize < 8 || cursor + cmdsize as usize > commands_end {
            return Err(MachoError::Malformed);
        }
        let name = if matches!(cmd, LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_RPATH) {
            read_command_string(data, cursor, cmdsize, endianness)
        } else {
            None
        };
        let fileoff = match cmd {
            LC_SEGMENT if cmdsize >= 40 => Some(read_u32(data, cursor + 32, endianness)? as u64),
            LC_SEGMENT_64 if cmdsize >= 56 => Some(read_u64(data, cursor + 40, endianness)?),
            _ => None,
        };
        let mut found_section_fileoff = false;
        if cmd == LC_SEGMENT_64 && cmdsize >= 72 {
            let nsects = read_u32(data, cursor + 64, endianness)?;
            let available = (cmdsize as usize - 72) / 80;
            for index in 0..(nsects as usize).min(available) {
                let section = cursor + 72 + index * 80;
                let section_fileoff = read_u32(data, section + 48, endianness)? as u64;
                if section_fileoff != 0 {
                    found_section_fileoff = true;
                    min_segment_fileoff = Some(
                        min_segment_fileoff
                            .map_or(section_fileoff, |old: u64| old.min(section_fileoff)),
                    );
                }
            }
        } else if cmd == LC_SEGMENT && cmdsize >= 56 {
            let nsects = read_u32(data, cursor + 48, endianness)?;
            let available = (cmdsize as usize - 56) / 68;
            for index in 0..(nsects as usize).min(available) {
                let section = cursor + 56 + index * 68;
                let section_fileoff = read_u32(data, section + 32, endianness)? as u64;
                if section_fileoff != 0 {
                    found_section_fileoff = true;
                    min_segment_fileoff = Some(
                        min_segment_fileoff
                            .map_or(section_fileoff, |old: u64| old.min(section_fileoff)),
                    );
                }
            }
        }
        if let Some(fileoff) = fileoff {
            if fileoff != 0 && !found_section_fileoff {
                min_segment_fileoff =
                    Some(min_segment_fileoff.map_or(fileoff, |old: u64| old.min(fileoff)));
            }
        }
        if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
            code_signature = Some(CodeSignatureInfo {
                command_offset: file_offset + cursor as u64,
                data_file_offset: file_offset + read_u32(data, cursor + 8, endianness)? as u64,
                data_size: read_u32(data, cursor + 12, endianness)?,
            });
        }
        commands.push(LoadCommandInfo {
            offset: file_offset + cursor as u64,
            cmd,
            cmdsize,
            name,
        });
        cursor += cmdsize as usize;
    }
    if cursor != commands_end {
        return Err(MachoError::Malformed);
    }

    let load_commands_end = file_offset + commands_end as u64;
    let inferred_header_padding = min_segment_fileoff.and_then(|fileoff| {
        fileoff
            .checked_sub(commands_end as u64)
            .filter(|padding| *padding > 0)
    });
    let arm64_return_true_offsets = memchr::memmem::find_iter(data, &ARM64_RETURN_TRUE)
        .map(|offset| file_offset + offset as u64)
        .collect();

    Ok(MachoSliceInfo {
        offset: file_offset,
        size,
        cpu_type,
        endianness,
        is_64_bit,
        ncmds,
        sizeofcmds,
        load_commands_end,
        inferred_header_padding,
        code_signature,
        load_commands: commands,
        arm64_return_true_offsets,
    })
}

fn read_command_string(
    data: &[u8],
    cursor: usize,
    cmdsize: u32,
    endianness: Endianness,
) -> Option<String> {
    let name_offset = read_u32(data, cursor + 8, endianness).ok()? as usize;
    if name_offset >= cmdsize as usize {
        return None;
    }
    let start = cursor.checked_add(name_offset)?;
    let end = cursor.checked_add(cmdsize as usize)?;
    let bytes = data.get(start..end)?;
    let nul = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Some(String::from_utf8_lossy(&bytes[..nul]).into_owned())
}

fn read_u32(data: &[u8], offset: usize, endianness: Endianness) -> Result<u32, MachoError> {
    let bytes: [u8; 4] = data
        .get(offset..offset + 4)
        .ok_or(MachoError::Truncated)?
        .try_into()
        .expect("u32");
    Ok(match endianness {
        Endianness::Little => u32::from_le_bytes(bytes),
        Endianness::Big => u32::from_be_bytes(bytes),
    })
}

fn read_u64(data: &[u8], offset: usize, endianness: Endianness) -> Result<u64, MachoError> {
    let bytes: [u8; 8] = data
        .get(offset..offset + 8)
        .ok_or(MachoError::Truncated)?
        .try_into()
        .expect("u64");
    Ok(match endianness {
        Endianness::Little => u64::from_le_bytes(bytes),
        Endianness::Big => u64::from_be_bytes(bytes),
    })
}

fn write_u32(data: &mut [u8], offset: usize, value: u32, endianness: Endianness) {
    let bytes = match endianness {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    };
    data[offset..offset + 4].copy_from_slice(&bytes);
}

fn be_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(data[offset..offset + 4].try_into().expect("be u32"))
}

fn be_u64(data: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(data[offset..offset + 8].try_into().expect("be u64"))
}
