pub mod android;
pub mod android_elf;
pub mod dex;
pub mod ios;
pub mod macho;
pub mod zip;

pub use android::{
    AnchorHit, AndroidApkReport, AndroidPatchReport, AndroidSplitSetReport, ApkSigningBlockInfo,
    Arm64StringXrefHit, DexAccessResolution, NeededLibraryHit, inspect_apk, inspect_split_set,
    write_patched_apk, write_patched_apk_with_entries,
};
pub use android_elf::{
    Arm64AccessEvaluator, Arm64StringXref, ElfInspection, NeededLibrary,
    find_arm64_access_evaluator, find_arm64_string_xrefs, inspect_elf, patch_arm64_return_true,
    patch_needed_library_name,
};
pub use dex::{DexAccessCandidate, DexAnalysis, analyze_dex, patch_boolean_method_true};
pub use ios::{
    IosIpaInventory, IosPatchReport, inspect_ipa_executable, inventory_ipa, write_patched_ipa,
};
pub use macho::{
    CodeSignatureInspection, MachoInspection, MachoSliceInfo, inspect_code_signature, inspect_macho,
};
pub use zip::{ZipEntry, ZipPackage, ZipWriteEntry, ZipWriter, write_zip};

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn inspects_android_apk_entries_and_anchors() {
        let native = elf64_with_liblog();
        let path = std::env::temp_dir().join("phoenix-mobile-test.apk");
        write_zip_with_signing_block(
            &path,
            &[
                ("AndroidManifest.xml", b"manifest".as_slice()),
                ("resources.arsc", b"resources".as_slice()),
                ("classes.dex", dex_with_access_gate().as_slice()),
                (
                    "lib/arm64-v8a/liblibdiscord_wasm_host.so",
                    native.as_slice(),
                ),
            ],
        );
        let report = inspect_apk(&path).expect("inspect apk");
        assert!(report.has_android_manifest);
        assert!(report.has_resources_arsc);
        assert!(report.has_phoenix_host_library);
        assert_eq!(report.dex_files, ["classes.dex"]);
        assert_eq!(report.dex_access_anchor_hits.len(), 1);
        assert_eq!(report.dex_access_resolutions.len(), 1);
        assert_eq!(
            report.dex_access_resolutions[0]
                .analysis
                .access_candidates
                .len(),
            1
        );
        assert_eq!(report.native_access_anchor_hits.len(), 1);
        assert_eq!(report.native_access_arm64_xrefs.len(), 1);
        assert_eq!(report.liblog_name_hits.len(), 1);
        assert_eq!(report.liblog_dt_needed_hits.len(), 1);
        assert_eq!(report.liblog_dt_needed_hits[0].dynamic_entry_offset, 0x100);
        assert_eq!(report.liblog_dt_needed_hits[0].string_file_offset, 0x141);
        let signing = report.apk_signing_block.expect("signing block");
        assert_eq!(signing.value_ids, [0x7109_871a]);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn patches_validated_needed_library_name() {
        let mut data = elf64_with_liblog();
        let inspected = inspect_elf(&data).expect("elf");
        let needed = inspected.needed_libraries[0].clone();
        assert_eq!(needed.name, "liblog.so");
        patch_needed_library_name(&mut data, &needed, "libplm.so").expect("patch");
        let inspected = inspect_elf(&data).expect("patched elf");
        assert_eq!(inspected.needed_libraries[0].name, "libplm.so");
    }

    #[test]
    fn writes_unsigned_patched_android_apk() {
        let input = std::env::temp_dir().join("phoenix-mobile-input.apk");
        let output = std::env::temp_dir().join("phoenix-mobile-output.apk");
        write_zip_with_signing_block(
            &input,
            &[
                ("AndroidManifest.xml", b"manifest".as_slice()),
                ("resources.arsc", b"resources".as_slice()),
                ("classes.dex", dex_with_access_gate().as_slice()),
                (
                    "lib/arm64-v8a/liblibdiscord_wasm_host.so",
                    elf64_with_liblog().as_slice(),
                ),
            ],
        );
        let patch = write_patched_apk(&input, &output).expect("patch apk");
        assert_eq!(patch.dex_methods_patched, 1);
        assert_eq!(patch.needed_libraries_patched, 1);
        assert_eq!(patch.entries_written, 4);
        let report = inspect_apk(&output).expect("inspect patched apk");
        assert!(report.apk_signing_block.is_none());
        assert!(report.liblog_dt_needed_hits.is_empty());
        assert_eq!(report.dex_access_resolutions.len(), 1);
        assert!(
            report.dex_access_resolutions[0]
                .analysis
                .access_candidates
                .is_empty()
        );
        let output_with_loader = std::env::temp_dir().join("phoenix-mobile-output-loader.apk");
        let patch = write_patched_apk_with_entries(
            &input,
            &output_with_loader,
            &[("lib/arm64-v8a/libplm.so", b"payload")],
        )
        .expect("patch apk with loader");
        assert_eq!(patch.entries_written, 5);
        let output_zip = ZipPackage::open(&output_with_loader).expect("open patched apk");
        assert_eq!(
            output_zip
                .read_named_entry("lib/arm64-v8a/libplm.so")
                .expect("loader entry"),
            b"payload"
        );
        std::fs::remove_file(input).ok();
        std::fs::remove_file(output).ok();
        std::fs::remove_file(output_with_loader).ok();
    }

    #[test]
    fn inspects_android_split_set() {
        let base = std::env::temp_dir().join("phoenix-mobile-base.apk");
        let abi = std::env::temp_dir().join("phoenix-mobile-arm64.apk");
        write_zip(
            &base,
            &[
                ("AndroidManifest.xml", b"manifest".as_slice()),
                ("resources.arsc", b"resources".as_slice()),
                ("classes.dex", dex_with_access_gate().as_slice()),
            ],
        );
        write_zip(
            &abi,
            &[(
                "lib/arm64-v8a/liblibdiscord_wasm_host.so",
                elf64_with_liblog().as_slice(),
            )],
        );
        let report = inspect_split_set(&[base.clone(), abi.clone()]).expect("split set");
        assert!(report.has_base_apk);
        assert!(report.has_resources_arsc);
        assert_eq!(report.abis_with_phoenix_host, ["arm64-v8a"]);
        assert_eq!(report.reports.len(), 2);
        std::fs::remove_file(base).ok();
        std::fs::remove_file(abi).ok();
    }

    #[test]
    fn inspects_ios_ipa_and_macho_slice() {
        let macho = thin_arm64_macho();
        let path = std::env::temp_dir().join("phoenix-mobile-test.ipa");
        write_zip(
            &path,
            &[
                ("Payload/Discord.app/Discord", macho.as_slice()),
                ("Payload/Discord.app/main.jsbundle", b"bundle".as_slice()),
                (
                    "Payload/Discord.app/Frameworks/PhoenixFatClient.framework/PhoenixFatClient",
                    b"fat".as_slice(),
                ),
            ],
        );
        let (inventory, macho) = inspect_ipa_executable(&path).expect("inspect ipa");
        assert_eq!(
            inventory.app_executable.as_deref(),
            Some("Payload/Discord.app/Discord")
        );
        assert_eq!(
            inventory.main_jsbundle.as_deref(),
            Some("Payload/Discord.app/main.jsbundle")
        );
        assert_eq!(
            inventory.phoenix_fat_client.as_deref(),
            Some("Payload/Discord.app/Frameworks/PhoenixFatClient.framework/PhoenixFatClient")
        );
        let macho = macho.expect("macho");
        assert_eq!(macho.slices.len(), 1);
        assert_eq!(macho.slices[0].cpu_type, macho::CPU_TYPE_ARM64);
        assert_eq!(macho.slices[0].arm64_return_true_offsets, [48]);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn inserts_ios_weak_dylib_command_and_writes_ipa() {
        let input = std::env::temp_dir().join("phoenix-mobile-input.ipa");
        let output = std::env::temp_dir().join("phoenix-mobile-output.ipa");
        write_zip(
            &input,
            &[(
                "Payload/Discord.app/Discord",
                macho_with_text_padding().as_slice(),
            )],
        );
        let patch = write_patched_ipa(&input, &output).expect("patch ipa");
        assert_eq!(patch.slices_patched, 1);
        let (_, macho) = inspect_ipa_executable(&output).expect("inspect patched ipa");
        let slice = &macho.expect("macho").slices[0];
        assert_eq!(slice.ncmds, 2);
        assert!(slice.load_commands.iter().any(|command| {
            command.cmd == macho::LC_LOAD_WEAK_DYLIB
                && command.name.as_deref() == Some(ios::PHOENIX_DYLIB_INSTALL_PATH)
        }));
        std::fs::remove_file(input).ok();
        std::fs::remove_file(output).ok();
    }

    #[test]
    fn parses_macho_load_command_names() {
        let mut data = thin_arm64_macho_with_commands();
        let inspected = inspect_macho(&data).expect("macho");
        let slice = &inspected.slices[0];
        assert_eq!(slice.ncmds, 1);
        assert_eq!(slice.load_commands[0].cmd, macho::LC_LOAD_WEAK_DYLIB);
        assert_eq!(
            slice.load_commands[0].name.as_deref(),
            Some("@executable_path/Frameworks/libphoenix.dylib")
        );
        data.clear();
    }

    #[test]
    fn estimates_macho_header_padding_from_text_section() {
        let cmdsize = 72 + 80;
        let mut data = thin_header(1, cmdsize as u32);
        data.resize(32 + cmdsize, 0);
        put_u32(&mut data, 32, macho::LC_SEGMENT_64);
        put_u32(&mut data, 36, cmdsize as u32);
        data[40..46].copy_from_slice(b"__TEXT");
        put_u32(&mut data, 32 + 64, 1);
        let section = 32 + 72;
        data[section..section + 6].copy_from_slice(b"__text");
        data[section + 16..section + 22].copy_from_slice(b"__TEXT");
        put_u32(&mut data, section + 48, 0x200);
        let inspected = inspect_macho(&data).expect("macho");
        let slice = &inspected.slices[0];
        assert_eq!(
            slice.inferred_header_padding,
            Some(0x200 - (32 + cmdsize) as u64)
        );
        let path = "@executable_path/Frameworks/libphoenix.dylib";
        assert_eq!(macho::weak_dylib_command_size(path), 72);
        assert!(macho::can_insert_weak_dylib(slice, path));
        let command = macho::build_weak_dylib_command(path, macho::Endianness::Little);
        assert_eq!(command.len(), 72);
        assert_eq!(
            u32::from_le_bytes(command[0..4].try_into().unwrap()),
            macho::LC_LOAD_WEAK_DYLIB
        );
        assert_eq!(&command[24..24 + path.len()], path.as_bytes());
    }

    #[test]
    fn resolves_dex_anchor_to_boolean_method() {
        let data = dex_with_access_gate();
        let analysis = analyze_dex(&data, android::DEX_ACCESS_ANCHOR).expect("dex");
        assert_eq!(analysis.anchor_string_indices, [0]);
        assert_eq!(analysis.access_candidates.len(), 1);
        let candidate = &analysis.access_candidates[0];
        assert_eq!(candidate.class_name, "Lcom/discord/phoenix/AccessGate;");
        assert_eq!(candidate.method_name, "isAllowed");
        assert_eq!(candidate.return_type, "Z");
        assert!(candidate.returns_boolean);
        assert_eq!(candidate.instruction_offsets.len(), 1);
    }

    #[test]
    fn patches_resolved_dex_boolean_method() {
        let mut data = dex_with_access_gate();
        let analysis = analyze_dex(&data, android::DEX_ACCESS_ANCHOR).expect("dex");
        let candidate = analysis.access_candidates[0].clone();
        patch_boolean_method_true(&mut data, &candidate).expect("patch");
        let insns_start = candidate.code_offset as usize + 16;
        assert_eq!(
            &data[insns_start..insns_start + 4],
            [0x12, 0x10, 0x0f, 0x00]
        );
        assert_ne!(&data[8..12], [0, 0, 0, 0]);
        assert_ne!(&data[12..32], [0; 20]);
    }

    #[test]
    fn parses_macho_code_signature_command() {
        let segment_size = 72 + 80;
        let cmdsize = segment_size + 16;
        let mut data = thin_header(2, cmdsize as u32);
        data.resize(32 + cmdsize, 0);
        put_u32(&mut data, 32, macho::LC_SEGMENT_64);
        put_u32(&mut data, 36, segment_size as u32);
        let command = 32 + segment_size;
        put_u32(&mut data, command, macho::LC_CODE_SIGNATURE);
        put_u32(&mut data, command + 4, 16);
        put_u32(&mut data, command + 8, 0x300);
        put_u32(&mut data, command + 12, 0x20);
        let inspected = inspect_macho(&data).expect("macho");
        let signature = inspected.slices[0]
            .code_signature
            .as_ref()
            .expect("code signature");
        assert_eq!(signature.data_file_offset, 0x300);
        assert_eq!(signature.data_size, 0x20);
    }

    #[test]
    fn parses_code_signature_entitlements() {
        let segment_size = 72 + 80;
        let cmdsize = segment_size + 16;
        let mut data = thin_header(2, cmdsize as u32);
        data.resize(32 + cmdsize, 0);
        put_u32(&mut data, 32, macho::LC_SEGMENT_64);
        put_u32(&mut data, 36, segment_size as u32);
        let command = 32 + segment_size;
        put_u32(&mut data, command, macho::LC_CODE_SIGNATURE);
        put_u32(&mut data, command + 4, 16);
        put_u32(&mut data, command + 8, 0x300);
        put_u32(&mut data, command + 12, 0x80);
        data.resize(0x300, 0);
        let xml = b"<plist/>";
        let blob_len = 8 + xml.len() as u32;
        let total_len = 12 + 8 + blob_len;
        data.extend(0xfade_0cc0u32.to_be_bytes());
        data.extend(total_len.to_be_bytes());
        data.extend(1u32.to_be_bytes());
        data.extend(5u32.to_be_bytes());
        data.extend(20u32.to_be_bytes());
        data.extend(0xfade_7171u32.to_be_bytes());
        data.extend(blob_len.to_be_bytes());
        data.extend(xml);
        data.resize(0x380, 0);
        let inspected = inspect_macho(&data).expect("macho");
        let signature = inspect_code_signature(&data, &inspected.slices[0])
            .expect("signature parse")
            .expect("signature");
        assert_eq!(signature.blobs.len(), 1);
        assert_eq!(signature.entitlements_xml.as_deref(), Some("<plist/>"));
    }

    fn macho_with_text_padding() -> Vec<u8> {
        let cmdsize = 72 + 80;
        let mut data = thin_header(1, cmdsize as u32);
        data.resize(32 + cmdsize, 0);
        put_u32(&mut data, 32, macho::LC_SEGMENT_64);
        put_u32(&mut data, 36, cmdsize as u32);
        data[40..46].copy_from_slice(b"__TEXT");
        put_u32(&mut data, 32 + 64, 1);
        let section = 32 + 72;
        data[section..section + 6].copy_from_slice(b"__text");
        data[section + 16..section + 22].copy_from_slice(b"__TEXT");
        put_u32(&mut data, section + 48, 0x200);
        data.resize(0x200, 0);
        data
    }

    fn thin_arm64_macho() -> Vec<u8> {
        let mut data = thin_header(0, 0);
        data.resize(48, 0);
        data.extend(macho::ARM64_RETURN_TRUE);
        data
    }

    fn thin_arm64_macho_with_commands() -> Vec<u8> {
        let name = b"@executable_path/Frameworks/libphoenix.dylib\0";
        let cmdsize = 24 + name.len().div_ceil(8) * 8;
        let mut data = thin_header(1, cmdsize as u32);
        data.extend((macho::LC_LOAD_WEAK_DYLIB).to_le_bytes());
        data.extend((cmdsize as u32).to_le_bytes());
        data.extend(24u32.to_le_bytes());
        data.extend(0u32.to_le_bytes());
        data.extend(0u32.to_le_bytes());
        data.extend(0u32.to_le_bytes());
        data.extend(name);
        data.resize(32 + cmdsize, 0);
        data
    }

    fn thin_header(ncmds: u32, sizeofcmds: u32) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend([0xcf, 0xfa, 0xed, 0xfe]);
        data.extend(macho::CPU_TYPE_ARM64.to_le_bytes());
        data.extend(0u32.to_le_bytes());
        data.extend(2u32.to_le_bytes());
        data.extend(ncmds.to_le_bytes());
        data.extend(sizeofcmds.to_le_bytes());
        data.extend(0u32.to_le_bytes());
        data.extend(0u32.to_le_bytes());
        data
    }

    fn dex_with_access_gate() -> Vec<u8> {
        let class = b"Lcom/discord/phoenix/AccessGate;";
        let method = b"isAllowed";
        let boolean = b"Z";
        let mut data = vec![0u8; 0xbc];
        data[..8].copy_from_slice(
            b"dex
035 ",
        );
        put_u32(&mut data, 0x24, 0x70);
        put_u32(&mut data, 0x28, 0x1234_5678);
        put_u32(&mut data, 0x38, 4);
        put_u32(&mut data, 0x3c, 0x70);
        put_u32(&mut data, 0x40, 2);
        put_u32(&mut data, 0x44, 0x80);
        put_u32(&mut data, 0x48, 1);
        put_u32(&mut data, 0x4c, 0x88);
        put_u32(&mut data, 0x58, 1);
        put_u32(&mut data, 0x5c, 0x94);
        put_u32(&mut data, 0x60, 1);
        put_u32(&mut data, 0x64, 0x9c);

        put_u32(&mut data, 0x80, 1);
        put_u32(&mut data, 0x84, 3);
        put_u32(&mut data, 0x88, 3);
        put_u32(&mut data, 0x8c, 1);
        put_u32(&mut data, 0x90, 0);
        put_u16(&mut data, 0x94, 0);
        put_u16(&mut data, 0x96, 0);
        put_u32(&mut data, 0x98, 2);
        put_u32(&mut data, 0x9c, 0);

        let full_log_message = b"Phoenix didn't stay up for 3 launches; launching React Native";
        let strings: [&[u8]; 4] = [full_log_message, class, method, boolean];
        let mut string_offsets = Vec::new();
        for value in strings {
            string_offsets.push(data.len() as u32);
            data.extend(uleb128(value.len() as u32));
            data.extend_from_slice(value);
            data.push(0);
        }
        for (index, offset) in string_offsets.iter().enumerate() {
            put_u32(&mut data, 0x70 + index * 4, *offset);
        }

        let class_data_off = data.len() as u32;
        let base_len = 6usize;
        let mut encoded_len = 2usize;
        let mut code_off = (class_data_off as usize + base_len + encoded_len + 3) & !3;
        encoded_len = uleb128(code_off as u32).len();
        code_off = (class_data_off as usize + base_len + encoded_len + 3) & !3;
        assert_eq!(encoded_len, uleb128(code_off as u32).len());
        data.extend([0, 0, 1, 0, 0, 1]);
        data.extend(uleb128(code_off as u32));
        while data.len() < code_off {
            data.push(0);
        }
        assert_eq!(data.len(), code_off);
        data.extend(2u16.to_le_bytes());
        data.extend(0u16.to_le_bytes());
        data.extend(0u16.to_le_bytes());
        data.extend(0u16.to_le_bytes());
        data.extend(0u32.to_le_bytes());
        data.extend(4u32.to_le_bytes());
        data.extend([0x1a, 0x00, 0x00, 0x00, 0x12, 0x10, 0x0f, 0x01]);

        let file_size = data.len() as u32;
        put_u32(&mut data, 0x20, file_size);
        put_u32(&mut data, 0x9c + 24, class_data_off);
        put_u32(&mut data, 0x68, file_size - class_data_off);
        put_u32(&mut data, 0x6c, class_data_off);
        data
    }

    fn uleb128(mut value: u32) -> Vec<u8> {
        let mut output = Vec::new();
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            output.push(byte);
            if value == 0 {
                return output;
            }
        }
    }

    fn elf64_with_liblog() -> Vec<u8> {
        let mut data = vec![0u8; 0x200];
        data[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        data[4] = 2;
        data[5] = 1;
        data[6] = 1;
        put_u16(&mut data, 16, 3);
        put_u16(&mut data, 18, 183);
        put_u32(&mut data, 20, 1);
        put_u64(&mut data, 32, 64);
        put_u16(&mut data, 52, 64);
        put_u16(&mut data, 54, 56);
        put_u16(&mut data, 56, 2);

        let file_size = data.len() as u64;
        write_program_header(&mut data, 64, 1, 0, 0, file_size);
        put_u32(&mut data, 64 + 4, 5);
        write_program_header(&mut data, 120, 2, 0x100, 0x100, 4 * 16);

        put_u64(&mut data, 0x100, 1);
        put_u64(&mut data, 0x108, 1);
        put_u64(&mut data, 0x110, 5);
        put_u64(&mut data, 0x118, 0x140);
        put_u64(&mut data, 0x120, 10);
        put_u64(&mut data, 0x128, 11);
        data[0x140] = 0;
        data[0x141..0x14a].copy_from_slice(b"liblog.so");
        data[0x14a] = 0;
        data[0x180..0x180 + 26].copy_from_slice(b"2026-11-phoenix-app-access");
        put_u32(&mut data, 0x1c0, 0x9000_0000);
        put_u32(&mut data, 0x1c4, 0x9106_0000);
        data
    }

    fn write_program_header(
        data: &mut [u8],
        offset: usize,
        kind: u32,
        fileoff: u64,
        vaddr: u64,
        size: u64,
    ) {
        put_u32(data, offset, kind);
        put_u32(data, offset + 4, 6);
        put_u64(data, offset + 8, fileoff);
        put_u64(data, offset + 16, vaddr);
        put_u64(data, offset + 24, vaddr);
        put_u64(data, offset + 32, size);
        put_u64(data, offset + 40, size);
        put_u64(data, offset + 48, 8);
    }

    fn put_u16(data: &mut [u8], offset: usize, value: u16) {
        data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(data: &mut [u8], offset: usize, value: u64) {
        data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn write_zip(path: &std::path::Path, entries: &[(&str, &[u8])]) {
        write_zip_impl(path, entries, false);
    }

    fn write_zip_with_signing_block(path: &std::path::Path, entries: &[(&str, &[u8])]) {
        write_zip_impl(path, entries, true);
    }

    fn write_zip_impl(path: &std::path::Path, entries: &[(&str, &[u8])], signing_block: bool) {
        let mut file = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let local_offset = file.len() as u32;
            file.extend(0x0403_4b50u32.to_le_bytes());
            file.extend(20u16.to_le_bytes());
            file.extend(0u16.to_le_bytes());
            file.extend(0u16.to_le_bytes());
            file.extend(0u16.to_le_bytes());
            file.extend(0u16.to_le_bytes());
            file.extend(0u32.to_le_bytes());
            file.extend((data.len() as u32).to_le_bytes());
            file.extend((data.len() as u32).to_le_bytes());
            file.extend((name.len() as u16).to_le_bytes());
            file.extend(0u16.to_le_bytes());
            file.extend(name.as_bytes());
            file.extend_from_slice(data);

            central.extend(0x0201_4b50u32.to_le_bytes());
            central.extend(20u16.to_le_bytes());
            central.extend(20u16.to_le_bytes());
            central.extend(0u16.to_le_bytes());
            central.extend(0u16.to_le_bytes());
            central.extend(0u16.to_le_bytes());
            central.extend(0u16.to_le_bytes());
            central.extend(0u32.to_le_bytes());
            central.extend((data.len() as u32).to_le_bytes());
            central.extend((data.len() as u32).to_le_bytes());
            central.extend((name.len() as u16).to_le_bytes());
            central.extend(0u16.to_le_bytes());
            central.extend(0u16.to_le_bytes());
            central.extend(0u16.to_le_bytes());
            central.extend(0u16.to_le_bytes());
            central.extend(0u32.to_le_bytes());
            central.extend(local_offset.to_le_bytes());
            central.extend(name.as_bytes());
        }
        if signing_block {
            let size = 12u64 + 8 + 16;
            file.extend(size.to_le_bytes());
            file.extend(4u64.to_le_bytes());
            file.extend(0x7109_871au32.to_le_bytes());
            file.extend(size.to_le_bytes());
            file.extend(b"APK Sig Block 42");
        }
        let cd_offset = file.len() as u32;
        file.extend(&central);
        file.extend(0x0605_4b50u32.to_le_bytes());
        file.extend(0u16.to_le_bytes());
        file.extend(0u16.to_le_bytes());
        file.extend((entries.len() as u16).to_le_bytes());
        file.extend((entries.len() as u16).to_le_bytes());
        file.extend((central.len() as u32).to_le_bytes());
        file.extend(cd_offset.to_le_bytes());
        file.extend(0u16.to_le_bytes());
        std::fs::File::create(path)
            .expect("create zip")
            .write_all(&file)
            .expect("write zip");
    }
}
