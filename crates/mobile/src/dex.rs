use thiserror::Error;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DexAccessCandidate {
    pub string_index: u32,
    pub method_index: u32,
    pub class_name: String,
    pub method_name: String,
    pub return_type: String,
    pub access_flags: u32,
    pub code_offset: u64,
    pub instruction_offsets: Vec<u64>,
    pub returns_boolean: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DexAnalysis {
    pub string_count: u32,
    pub method_count: u32,
    pub anchor_string_indices: Vec<u32>,
    pub access_candidates: Vec<DexAccessCandidate>,
}

#[derive(Debug, Error)]
pub enum DexError {
    #[error("input is not a little-endian DEX file")]
    UnknownMagic,
    #[error("truncated DEX data")]
    Truncated,
    #[error("malformed DEX table or encoded item")]
    Malformed,
    #[error("candidate method does not return boolean")]
    NotBoolean,
    #[error("candidate method has no patchable code item")]
    MissingCode,
}

#[derive(Clone, Debug)]
struct DexStrings {
    values: Vec<String>,
}

impl DexStrings {
    fn get(&self, index: u32) -> Result<&str, DexError> {
        self.values
            .get(index as usize)
            .map(String::as_str)
            .ok_or(DexError::Malformed)
    }
}

pub fn analyze_dex(data: &[u8], anchor: &[u8]) -> Result<DexAnalysis, DexError> {
    if data.len() < 0x70 || !data.starts_with(b"dex\n") {
        return Err(DexError::UnknownMagic);
    }
    let endian = le_u32(data, 0x28)?;
    if endian != 0x1234_5678 {
        return Err(DexError::UnknownMagic);
    }
    let string_ids_size = le_u32(data, 0x38)?;
    let string_ids_off = le_u32(data, 0x3c)?;
    let type_ids_size = le_u32(data, 0x40)?;
    let type_ids_off = le_u32(data, 0x44)?;
    let proto_ids_size = le_u32(data, 0x48)?;
    let proto_ids_off = le_u32(data, 0x4c)?;
    let method_ids_size = le_u32(data, 0x58)?;
    let method_ids_off = le_u32(data, 0x5c)?;
    let class_defs_size = le_u32(data, 0x60)?;
    let class_defs_off = le_u32(data, 0x64)?;

    check_table(data, string_ids_off, string_ids_size, 4)?;
    check_table(data, type_ids_off, type_ids_size, 4)?;
    check_table(data, proto_ids_off, proto_ids_size, 12)?;
    check_table(data, method_ids_off, method_ids_size, 8)?;
    check_table(data, class_defs_off, class_defs_size, 32)?;

    let mut values = Vec::with_capacity(string_ids_size as usize);
    for index in 0..string_ids_size {
        let string_data_off = le_u32(data, string_ids_off as usize + index as usize * 4)?;
        values.push(read_dex_string(data, string_data_off)?);
    }
    let strings = DexStrings { values };
    let anchor_string = String::from_utf8_lossy(anchor);
    let anchor_string_indices = strings
        .values
        .iter()
        .enumerate()
        .filter_map(|(index, value)| value.contains(anchor_string.as_ref()).then_some(index as u32))
        .collect::<Vec<_>>();

    let type_descriptors = (0..type_ids_size)
        .map(|index| {
            let descriptor_index = le_u32(data, type_ids_off as usize + index as usize * 4)?;
            strings.get(descriptor_index).map(str::to_string)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let proto_return_types = (0..proto_ids_size)
        .map(|index| {
            let return_type_index = le_u32(data, proto_ids_off as usize + index as usize * 12 + 4)?;
            type_descriptors
                .get(return_type_index as usize)
                .cloned()
                .ok_or(DexError::Malformed)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut access_candidates = Vec::new();
    for class_index in 0..class_defs_size {
        let class_def = class_defs_off as usize + class_index as usize * 32;
        let class_type_index = le_u32(data, class_def)?;
        let class_name = type_descriptors
            .get(class_type_index as usize)
            .cloned()
            .ok_or(DexError::Malformed)?;
        let class_data_off = le_u32(data, class_def + 24)?;
        if class_data_off == 0 {
            continue;
        }
        let mut cursor = class_data_off as usize;
        let static_fields_size = read_uleb128(data, &mut cursor)?;
        let instance_fields_size = read_uleb128(data, &mut cursor)?;
        let direct_methods_size = read_uleb128(data, &mut cursor)?;
        let virtual_methods_size = read_uleb128(data, &mut cursor)?;
        for _ in 0..static_fields_size + instance_fields_size {
            let _field_index_diff = read_uleb128(data, &mut cursor)?;
            let _access_flags = read_uleb128(data, &mut cursor)?;
        }

        let mut method_index = 0u32;
        for _ in 0..direct_methods_size + virtual_methods_size {
            let method_index_diff = read_uleb128(data, &mut cursor)?;
            method_index = method_index
                .checked_add(method_index_diff)
                .ok_or(DexError::Malformed)?;
            let access_flags = read_uleb128(data, &mut cursor)?;
            let code_offset = read_uleb128(data, &mut cursor)?;
            if method_index >= method_ids_size || code_offset == 0 {
                continue;
            }

            let method_id = method_ids_off as usize + method_index as usize * 8;
            let proto_index = le_u16(data, method_id + 2)? as u32;
            let name_index = le_u32(data, method_id + 4)?;
            let method_name = strings.get(name_index)?.to_string();
            let return_type = proto_return_types
                .get(proto_index as usize)
                .cloned()
                .ok_or(DexError::Malformed)?;
            let instruction_hits =
                scan_code_for_strings(data, code_offset, &anchor_string_indices)?;
            for (string_index, instruction_offsets) in instruction_hits {
                access_candidates.push(DexAccessCandidate {
                    string_index,
                    method_index,
                    class_name: class_name.clone(),
                    method_name: method_name.clone(),
                    returns_boolean: return_type == "Z",
                    return_type: return_type.clone(),
                    access_flags,
                    code_offset: code_offset as u64,
                    instruction_offsets,
                });
            }
        }
    }

    Ok(DexAnalysis {
        string_count: string_ids_size,
        method_count: method_ids_size,
        anchor_string_indices,
        access_candidates,
    })
}

/// Rewrite a resolved boolean method as `const/4 v0, #1; return v0` and pad the
/// remaining instruction units with NOPs. The instruction count is preserved so
/// no linked DEX structures have to move.
pub fn patch_boolean_method_true(
    data: &mut [u8],
    candidate: &DexAccessCandidate,
) -> Result<(), DexError> {
    if !candidate.returns_boolean {
        return Err(DexError::NotBoolean);
    }
    let code_offset = usize::try_from(candidate.code_offset).map_err(|_| DexError::Malformed)?;
    if code_offset + 16 > data.len() {
        return Err(DexError::MissingCode);
    }
    let insns_size = le_u32(data, code_offset + 12)? as usize;
    if insns_size < 2 {
        return Err(DexError::MissingCode);
    }
    let insns_start = code_offset + 16;
    let insns_len = insns_size.checked_mul(2).ok_or(DexError::Malformed)?;
    let insns_end = insns_start
        .checked_add(insns_len)
        .ok_or(DexError::Malformed)?;
    let insns = data
        .get_mut(insns_start..insns_end)
        .ok_or(DexError::Truncated)?;
    for unit in insns.chunks_exact_mut(2) {
        unit.copy_from_slice(&[0x00, 0x00]);
    }
    insns[0..4].copy_from_slice(&[0x12, 0x10, 0x0f, 0x00]);
    update_dex_checksums(data);
    Ok(())
}

pub fn update_dex_checksums(data: &mut [u8]) {
    if data.len() < 0x70
        || !data.starts_with(
            b"dex
",
        )
    {
        return;
    }
    let signature = sha1(&data[32..]);
    data[12..32].copy_from_slice(&signature);
    let checksum = adler32(&data[12..]);
    data[8..12].copy_from_slice(&checksum.to_le_bytes());
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut a = 1u32;
    let mut b = 0u32;
    for chunk in data.chunks(5_552) {
        for byte in chunk {
            a = (a + u32::from(*byte)) % MOD;
            b = (b + a) % MOD;
        }
    }
    (b << 16) | a
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0 = 0x6745_2301u32;
    let mut h1 = 0xefcd_ab89u32;
    let mut h2 = 0x98ba_dcfeu32;
    let mut h3 = 0x1032_5476u32;
    let mut h4 = 0xc3d2_e1f0u32;

    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend(bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut words = [0u32; 80];
        for index in 0..16 {
            words[index] = u32::from_be_bytes(
                chunk[index * 4..index * 4 + 4]
                    .try_into()
                    .expect("sha1 word"),
            );
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }
        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;
        for (index, word) in words.iter().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut output = [0u8; 20];
    output[..4].copy_from_slice(&h0.to_be_bytes());
    output[4..8].copy_from_slice(&h1.to_be_bytes());
    output[8..12].copy_from_slice(&h2.to_be_bytes());
    output[12..16].copy_from_slice(&h3.to_be_bytes());
    output[16..20].copy_from_slice(&h4.to_be_bytes());
    output
}

fn scan_code_for_strings(
    data: &[u8],
    code_offset: u32,
    anchor_indices: &[u32],
) -> Result<Vec<(u32, Vec<u64>)>, DexError> {
    if anchor_indices.is_empty() {
        return Ok(Vec::new());
    }
    let code_offset = code_offset as usize;
    if code_offset + 16 > data.len() {
        return Err(DexError::Truncated);
    }
    let insns_size = le_u32(data, code_offset + 12)? as usize;
    let insns_start = code_offset + 16;
    let insns_len = insns_size.checked_mul(2).ok_or(DexError::Malformed)?;
    let insns_end = insns_start
        .checked_add(insns_len)
        .ok_or(DexError::Malformed)?;
    if insns_end > data.len() {
        return Err(DexError::Truncated);
    }
    let insns = &data[insns_start..insns_end];
    let mut hits = Vec::<(u32, Vec<u64>)>::new();
    for pos in (0..insns.len()).step_by(2) {
        let opcode = insns[pos];
        let string_index = match opcode {
            0x1a if pos + 4 <= insns.len() => {
                u16::from_le_bytes([insns[pos + 2], insns[pos + 3]]) as u32
            }
            0x1b if pos + 6 <= insns.len() => u32::from_le_bytes([
                insns[pos + 2],
                insns[pos + 3],
                insns[pos + 4],
                insns[pos + 5],
            ]),
            _ => continue,
        };
        if !anchor_indices.contains(&string_index) {
            continue;
        }
        let file_offset = (insns_start + pos) as u64;
        if let Some((_, offsets)) = hits.iter_mut().find(|(index, _)| *index == string_index) {
            offsets.push(file_offset);
        } else {
            hits.push((string_index, vec![file_offset]));
        }
    }
    Ok(hits)
}

fn read_dex_string(data: &[u8], offset: u32) -> Result<String, DexError> {
    let mut cursor = offset as usize;
    let _utf16_len = read_uleb128(data, &mut cursor)?;
    let bytes = data.get(cursor..).ok_or(DexError::Truncated)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(DexError::Truncated)?;
    Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

fn read_uleb128(data: &[u8], cursor: &mut usize) -> Result<u32, DexError> {
    let mut result = 0u32;
    for shift in (0..35).step_by(7) {
        let byte = *data.get(*cursor).ok_or(DexError::Truncated)?;
        *cursor += 1;
        if shift == 28 && byte > 0x0f {
            return Err(DexError::Malformed);
        }
        result |= ((byte & 0x7f) as u32) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
    }
    Err(DexError::Malformed)
}

fn check_table(data: &[u8], offset: u32, count: u32, item_size: u32) -> Result<(), DexError> {
    if count == 0 {
        return Ok(());
    }
    let len = (count as u64)
        .checked_mul(item_size as u64)
        .and_then(|size| (offset as u64).checked_add(size))
        .ok_or(DexError::Malformed)?;
    if len > data.len() as u64 {
        return Err(DexError::Truncated);
    }
    Ok(())
}

fn le_u16(data: &[u8], offset: usize) -> Result<u16, DexError> {
    Ok(u16::from_le_bytes(
        data.get(offset..offset + 2)
            .ok_or(DexError::Truncated)?
            .try_into()
            .expect("u16"),
    ))
}

fn le_u32(data: &[u8], offset: usize) -> Result<u32, DexError> {
    Ok(u32::from_le_bytes(
        data.get(offset..offset + 4)
            .ok_or(DexError::Truncated)?
            .try_into()
            .expect("u32"),
    ))
}
