use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::macho::{CPU_TYPE_ARM64, MachoError, MachoInspection, insert_weak_dylib, inspect_macho};
use crate::zip::{ZipError, ZipPackage, ZipWriter};

#[derive(Debug, Error)]
pub enum IosInspectError {
    #[error(transparent)]
    Zip(#[from] ZipError),
    #[error(transparent)]
    Macho(#[from] MachoError),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IosPatchReport {
    pub output_path: PathBuf,
    pub entries_written: usize,
    pub executable: String,
    pub slices_patched: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IosIpaInventory {
    pub path: PathBuf,
    pub app_executable: Option<String>,
    pub main_jsbundle: Option<String>,
    pub phoenix_fat_client: Option<String>,
    pub embedded_mobileprovision: Option<String>,
    pub frameworks: Vec<String>,
}

pub fn inventory_ipa(path: impl AsRef<Path>) -> Result<IosIpaInventory, ZipError> {
    let path = path.as_ref().to_path_buf();
    let zip = ZipPackage::open(&path)?;
    let mut app_executable = None;
    let mut main_jsbundle = None;
    let mut phoenix_fat_client = None;
    let mut embedded_mobileprovision = None;
    let mut frameworks = Vec::new();

    for entry in zip.entries() {
        let name = entry.name.as_str();
        if name.starts_with("Payload/") && name.contains(".app/") && !name.ends_with('/') {
            let app_prefix = name
                .split(".app/")
                .next()
                .map(|prefix| format!("{prefix}.app"));
            if let Some(prefix) = app_prefix {
                let bundle_name = prefix.rsplit('/').next().unwrap_or_default();
                let exe_name = bundle_name.strip_suffix(".app").unwrap_or(bundle_name);
                if name == format!("{prefix}/{exe_name}") {
                    app_executable = Some(name.to_string());
                }
                if name == format!("{prefix}/main.jsbundle") {
                    main_jsbundle = Some(name.to_string());
                }
                if name == format!("{prefix}/embedded.mobileprovision") {
                    embedded_mobileprovision = Some(name.to_string());
                }
            }
        }
        if name.ends_with("PhoenixFatClient.framework/PhoenixFatClient") {
            phoenix_fat_client = Some(name.to_string());
        }
        if name.contains(".framework/") && !name.ends_with('/') {
            frameworks.push(name.to_string());
        }
    }

    Ok(IosIpaInventory {
        path,
        app_executable,
        main_jsbundle,
        phoenix_fat_client,
        embedded_mobileprovision,
        frameworks,
    })
}

pub const PHOENIX_DYLIB_INSTALL_PATH: &str = "@executable_path/Frameworks/libphoenix.dylib";

/// Write an unsigned IPA copy with a weak Phoenix dylib load command inserted
/// into existing Mach-O header padding. The output must be re-signed before install.
pub fn write_patched_ipa(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
) -> Result<IosPatchReport, IosInspectError> {
    let input = input.as_ref().to_path_buf();
    let output = output.as_ref().to_path_buf();
    if input == output {
        return Err(
            ZipError::InvalidInput("input and output IPA paths must differ".to_string()).into(),
        );
    }
    let inventory = inventory_ipa(&input)?;
    let executable = inventory
        .app_executable
        .clone()
        .ok_or_else(|| ZipError::MissingEntry("Payload app executable".to_string()))?;
    let zip = ZipPackage::open(&input)?;
    let mut writer = ZipWriter::create(&output)?;
    let mut entries_written = 0usize;
    let mut slices_patched = 0usize;
    for entry in zip.entries() {
        let mut data = zip.read_entry(entry)?;
        if entry.name == executable {
            let inspection = inspect_macho(&data)?;
            for slice in inspection
                .slices
                .iter()
                .filter(|slice| slice.cpu_type == CPU_TYPE_ARM64)
            {
                match insert_weak_dylib(&mut data, slice, PHOENIX_DYLIB_INSTALL_PATH) {
                    Ok(()) => slices_patched += 1,
                    Err(MachoError::AlreadyPresent | MachoError::InsufficientPadding) => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        writer.write_entry(&entry.name, entry.compression_method, &data)?;
        entries_written += 1;
    }
    writer.finish()?;
    Ok(IosPatchReport {
        entries_written,
        output_path: output,
        executable,
        slices_patched,
    })
}

pub fn inspect_ipa_executable(
    path: impl AsRef<Path>,
) -> Result<(IosIpaInventory, Option<MachoInspection>), IosInspectError> {
    let inventory = inventory_ipa(&path)?;
    let zip = ZipPackage::open(path)?;
    let macho = match inventory.app_executable.as_deref() {
        Some(name) => {
            let data = zip.read_named_entry(name)?;
            Some(inspect_macho(&data)?)
        }
        None => None,
    };
    Ok((inventory, macho))
}
