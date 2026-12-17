use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::android_elf::{
    Arm64StringXref, find_arm64_access_evaluator, find_arm64_string_xrefs, inspect_elf,
    patch_arm64_return_true, patch_needed_library_name,
};
use crate::dex::{DexAnalysis, analyze_dex, patch_boolean_method_true};
use crate::zip::{ZipError, ZipPackage, ZipWriter};

pub const PHOENIX_HOST_LIBRARY: &str = "liblibdiscord_wasm_host.so";
pub const DEX_ACCESS_ANCHOR: &[u8] = b"Phoenix didn't stay up for 3 launches";
pub const NATIVE_ACCESS_ANCHOR: &[u8] = b"2026-11-phoenix-app-access";
pub const LOG_NEEDED_NAME: &[u8] = b"liblog.so";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnchorHit {
    pub entry: String,
    pub offset: u64,
    pub anchor: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NeededLibraryHit {
    pub entry: String,
    pub library: String,
    pub dynamic_entry_offset: u64,
    pub string_file_offset: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DexAccessResolution {
    pub entry: String,
    pub analysis: DexAnalysis,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApkSigningBlockInfo {
    pub offset: u64,
    pub size: u64,
    pub value_ids: Vec<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Arm64StringXrefHit {
    pub entry: String,
    pub xref: Arm64StringXref,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AndroidPatchReport {
    pub output_path: PathBuf,
    pub entries_written: usize,
    pub dex_methods_patched: usize,
    pub dex_candidates_skipped: usize,
    pub needed_libraries_patched: usize,
    pub access_evaluators_patched: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AndroidSplitSetReport {
    pub reports: Vec<AndroidApkReport>,
    pub has_base_apk: bool,
    pub has_resources_arsc: bool,
    pub abis_with_phoenix_host: Vec<String>,
    pub signing_value_ids: Vec<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AndroidApkReport {
    pub path: PathBuf,
    pub dex_files: Vec<String>,
    pub native_libraries: Vec<String>,
    pub has_android_manifest: bool,
    pub has_resources_arsc: bool,
    pub has_phoenix_host_library: bool,
    pub dex_access_anchor_hits: Vec<AnchorHit>,
    pub native_access_anchor_hits: Vec<AnchorHit>,
    pub liblog_name_hits: Vec<AnchorHit>,
    pub liblog_dt_needed_hits: Vec<NeededLibraryHit>,
    pub dex_access_resolutions: Vec<DexAccessResolution>,
    pub apk_signing_block: Option<ApkSigningBlockInfo>,
    pub native_access_arm64_xrefs: Vec<Arm64StringXrefHit>,
}

pub fn inspect_apk(path: impl AsRef<Path>) -> Result<AndroidApkReport, ZipError> {
    let path = path.as_ref().to_path_buf();
    let zip = ZipPackage::open(&path)?;
    let mut dex_files = Vec::new();
    let mut native_libraries = Vec::new();
    let mut dex_access_anchor_hits = Vec::new();
    let mut native_access_anchor_hits = Vec::new();
    let mut liblog_name_hits = Vec::new();
    let mut liblog_dt_needed_hits = Vec::new();
    let mut dex_access_resolutions = Vec::new();
    let mut native_access_arm64_xrefs = Vec::new();

    for entry in zip.entries() {
        let is_dex = entry.name.starts_with("classes") && entry.name.ends_with(".dex");
        let is_native = entry.name.starts_with("lib/") && entry.name.ends_with(".so");
        if is_dex {
            dex_files.push(entry.name.clone());
        }
        if is_native {
            native_libraries.push(entry.name.clone());
        }
        if !is_dex && !is_native {
            continue;
        }
        let data = zip.read_entry(entry)?;
        if is_dex {
            collect_hits(
                &data,
                DEX_ACCESS_ANCHOR,
                &entry.name,
                "dex-access-gate",
                &mut dex_access_anchor_hits,
            );
            if let Ok(analysis) = analyze_dex(&data, DEX_ACCESS_ANCHOR) {
                if !analysis.anchor_string_indices.is_empty() {
                    dex_access_resolutions.push(DexAccessResolution {
                        entry: entry.name.clone(),
                        analysis,
                    });
                }
            }
        }
        if is_native {
            collect_hits(
                &data,
                NATIVE_ACCESS_ANCHOR,
                &entry.name,
                "native-access-experiment",
                &mut native_access_anchor_hits,
            );
            collect_hits(
                &data,
                LOG_NEEDED_NAME,
                &entry.name,
                "dt-needed-liblog",
                &mut liblog_name_hits,
            );
            if let Ok(xrefs) = find_arm64_string_xrefs(&data, NATIVE_ACCESS_ANCHOR) {
                for xref in xrefs {
                    native_access_arm64_xrefs.push(Arm64StringXrefHit {
                        entry: entry.name.clone(),
                        xref,
                    });
                }
            }
            if let Ok(elf) = inspect_elf(&data) {
                for needed in elf
                    .needed_libraries
                    .iter()
                    .filter(|needed| needed.name == "liblog.so")
                {
                    liblog_dt_needed_hits.push(NeededLibraryHit {
                        entry: entry.name.clone(),
                        library: needed.name.clone(),
                        dynamic_entry_offset: needed.dynamic_entry_offset,
                        string_file_offset: needed.string_file_offset,
                    });
                }
            }
        }
    }

    let apk_signing_block = inspect_signing_block(&path, zip.central_directory_offset());

    Ok(AndroidApkReport {
        has_android_manifest: zip.entry("AndroidManifest.xml").is_some(),
        has_resources_arsc: zip.entry("resources.arsc").is_some(),
        has_phoenix_host_library: native_libraries
            .iter()
            .any(|name| name.rsplit('/').next() == Some(PHOENIX_HOST_LIBRARY)),
        path,
        dex_files,
        native_libraries,
        dex_access_anchor_hits,
        native_access_anchor_hits,
        liblog_name_hits,
        liblog_dt_needed_hits,
        dex_access_resolutions,
        apk_signing_block,
        native_access_arm64_xrefs,
    })
}

pub fn inspect_split_set(paths: &[PathBuf]) -> Result<AndroidSplitSetReport, ZipError> {
    let reports = paths
        .iter()
        .map(inspect_apk)
        .collect::<Result<Vec<_>, _>>()?;
    let mut abis_with_phoenix_host = Vec::new();
    let mut signing_value_ids = Vec::new();
    for report in &reports {
        for library in &report.native_libraries {
            let components = library.split('/').collect::<Vec<_>>();
            if components.len() == 3
                && components[0] == "lib"
                && components[2] == PHOENIX_HOST_LIBRARY
                && !abis_with_phoenix_host
                    .iter()
                    .any(|abi| abi == components[1])
            {
                abis_with_phoenix_host.push(components[1].to_string());
            }
        }
        if let Some(block) = &report.apk_signing_block {
            for id in &block.value_ids {
                if !signing_value_ids.contains(id) {
                    signing_value_ids.push(*id);
                }
            }
        }
    }
    abis_with_phoenix_host.sort();
    signing_value_ids.sort_unstable();
    Ok(AndroidSplitSetReport {
        has_base_apk: reports
            .iter()
            .any(|report| report.has_android_manifest && !report.dex_files.is_empty()),
        has_resources_arsc: reports.iter().any(|report| report.has_resources_arsc),
        reports,
        abis_with_phoenix_host,
        signing_value_ids,
    })
}

/// Write an unsigned patched copy of one APK. The original signing block is
/// intentionally not copied; the output must be signed again before install.
pub fn write_patched_apk(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
) -> Result<AndroidPatchReport, ZipError> {
    write_patched_apk_with_entries(input, output, &[])
}

/// Write an unsigned patched APK and append additional stored entries. This is
/// used for the Android loader library, which must live beside the ABI split's
/// existing native libraries without moving or compressing them.
pub fn write_patched_apk_with_entries(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    extra_entries: &[(&str, &[u8])],
) -> Result<AndroidPatchReport, ZipError> {
    let input = input.as_ref().to_path_buf();
    let output = output.as_ref().to_path_buf();
    if input == output {
        return Err(ZipError::InvalidInput(
            "input and output APK paths must differ".to_string(),
        ));
    }
    let zip = ZipPackage::open(&input)?;
    let mut writer = ZipWriter::create(&output)?;
    let mut entries_written = 0usize;
    let mut dex_methods_patched = 0usize;
    let mut dex_candidates_skipped = 0usize;
    let mut needed_libraries_patched = 0usize;
    let mut access_evaluators_patched = 0usize;
    for entry in zip.entries() {
        let mut data = zip.read_entry(entry)?;
        if entry.name.starts_with("classes") && entry.name.ends_with(".dex") {
            if let Ok(analysis) = analyze_dex(&data, DEX_ACCESS_ANCHOR) {
                let candidates = analysis
                    .access_candidates
                    .iter()
                    .filter(|candidate| candidate.returns_boolean)
                    .collect::<Vec<_>>();
                if candidates.len() == 1 {
                    if patch_boolean_method_true(&mut data, candidates[0]).is_ok() {
                        dex_methods_patched += 1;
                    }
                } else {
                    dex_candidates_skipped += candidates.len();
                }
            }
        }
        if entry.name.rsplit('/').next() == Some(PHOENIX_HOST_LIBRARY) {
            if let Ok(elf) = inspect_elf(&data) {
                for needed in elf
                    .needed_libraries
                    .iter()
                    .filter(|needed| needed.name == "liblog.so")
                {
                    if patch_needed_library_name(&mut data, needed, "libplm.so").is_ok() {
                        needed_libraries_patched += 1;
                    }
                }
            }
            if let Ok(xrefs) = find_arm64_string_xrefs(&data, NATIVE_ACCESS_ANCHOR) {
                if let Ok(Some(evaluator)) = find_arm64_access_evaluator(&data, &xrefs) {
                    if patch_arm64_return_true(&mut data, &evaluator).is_ok() {
                        access_evaluators_patched += 1;
                    }
                }
            }
        }
        writer.write_entry(&entry.name, entry.compression_method, &data)?;
        entries_written += 1;
    }
    for (name, data) in extra_entries {
        if name.is_empty() || zip.entry(name).is_some() {
            return Err(ZipError::InvalidInput(format!(
                "invalid or duplicate extra APK entry: {name}"
            )));
        }
        writer.write_entry(name, 0, data)?;
        entries_written += 1;
    }
    writer.finish()?;
    Ok(AndroidPatchReport {
        entries_written,
        output_path: output,
        dex_methods_patched,
        dex_candidates_skipped,
        needed_libraries_patched,
        access_evaluators_patched,
    })
}

fn inspect_signing_block(
    path: &Path,
    central_directory_offset: u64,
) -> Option<ApkSigningBlockInfo> {
    if central_directory_offset < 24 {
        return None;
    }
    let mut file = File::open(path).ok()?;
    file.seek(SeekFrom::Start(central_directory_offset - 24))
        .ok()?;
    let mut footer = [0u8; 24];
    file.read_exact(&mut footer).ok()?;
    if footer[8..24] != *b"APK Sig Block 42" {
        return None;
    }
    let size = u64::from_le_bytes(footer[..8].try_into().expect("signing block size"));
    let total_size = size.checked_add(8)?;
    if size < 24 || total_size > central_directory_offset {
        return None;
    }
    let offset = central_directory_offset.checked_sub(total_size)?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut first_size = [0u8; 8];
    file.read_exact(&mut first_size).ok()?;
    if u64::from_le_bytes(first_size) != size {
        return None;
    }

    let entries_end = central_directory_offset.checked_sub(24)?;
    let mut cursor = offset.checked_add(8)?;
    let mut value_ids = Vec::new();
    while cursor + 12 <= entries_end {
        let mut pair_header = [0u8; 12];
        file.seek(SeekFrom::Start(cursor)).ok()?;
        file.read_exact(&mut pair_header).ok()?;
        let value_len = u64::from_le_bytes(pair_header[..8].try_into().expect("value length"));
        if value_len < 4 {
            return None;
        }
        let pair_len = value_len.checked_add(8)?;
        if cursor.checked_add(pair_len)? > entries_end {
            return None;
        }
        value_ids.push(u32::from_le_bytes(
            pair_header[8..12].try_into().expect("value id"),
        ));
        cursor = cursor.checked_add(pair_len)?;
    }
    if cursor != entries_end {
        return None;
    }
    Some(ApkSigningBlockInfo {
        offset,
        size: total_size,
        value_ids,
    })
}

fn collect_hits(
    data: &[u8],
    needle: &[u8],
    entry: &str,
    anchor: &'static str,
    hits: &mut Vec<AnchorHit>,
) {
    for offset in memchr::memmem::find_iter(data, needle) {
        hits.push(AnchorHit {
            entry: entry.to_string(),
            offset: offset as u64,
            anchor,
        });
    }
}
