use std::collections::{HashMap, HashSet};

use memchr::memmem;
use object::pe::{
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, IMAGE_REL_BASED_DIR64,
};
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile64};
use object::{Architecture, Object, ObjectSection};

use crate::{
    AnchorHit, AnchorResult, AnchorSpec, BinaryCheckReport, RelocationHit, ScanError,
    SectionSummary, SettingsPanelNodeMapperSeam, SettingsPanelRendererAbi,
    SettingsPanelRendererSeam, SettingsPanelRenderersSeam, SplitGpuiSeam, UserSettingsSeam,
    SETTINGS_NODE_SIZE,
};

#[derive(Debug)]
struct PeSection<'a> {
    name: String,
    address: u64,
    offset: u64,
    data: &'a [u8],
}

#[derive(Debug)]
struct PeImage<'a> {
    file: PeFile64<'a>,
    sections: Vec<PeSection<'a>>,
}

impl<'a> PeImage<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, ScanError> {
        let file = PeFile64::parse(bytes).map_err(|err| ScanError::InvalidPe(err.to_string()))?;
        let mut sections = Vec::new();
        for section in file.sections() {
            let data = section
                .data()
                .map_err(|err| ScanError::InvalidPe(err.to_string()))?;
            let (offset, _) = section.file_range().unwrap_or((0, 0));
            sections.push(PeSection {
                name: section.name().unwrap_or_default().to_string(),
                address: section.address(),
                offset,
                data,
            });
        }
        Ok(Self { file, sections })
    }

    fn image_base(&self) -> u64 {
        self.file.relative_address_base()
    }

    fn section(&self, name: &str) -> Option<&PeSection<'a>> {
        self.sections.iter().find(|section| section.name == name)
    }

    fn read_u64(&self, va: u64) -> Option<u64> {
        let section = self
            .sections
            .iter()
            .find(|section| va >= section.address && va + 8 <= section.address + section.data.len() as u64)?;
        let at = (va - section.address) as usize;
        Some(u64::from_le_bytes(
            section.data[at..at + 8].try_into().ok()?,
        ))
    }

    fn relocation_slots(&self, targets: Option<&HashSet<u64>>) -> Vec<RelocationHit> {
        let mut out = Vec::new();
        let sections = self.file.section_table();
        let Ok(Some(mut blocks)) = self
            .file
            .data_directories()
            .relocation_blocks(self.file.data(), &sections)
        else {
            return out;
        };
        let image_base = self.image_base();
        while let Ok(Some(block)) = blocks.next() {
            for relocation in block {
                if relocation.typ != IMAGE_REL_BASED_DIR64 {
                    continue;
                }
                let slot_vaddr = image_base + relocation.virtual_address as u64;
                let Some(target_vaddr) = self.read_u64(slot_vaddr) else {
                    continue;
                };
                if targets.is_none_or(|set| set.contains(&target_vaddr)) {
                    out.push(RelocationHit {
                        slot_vaddr,
                        target_vaddr,
                    });
                }
            }
        }
        out
    }

    fn relocation_map(&self) -> HashMap<u64, u64> {
        self.relocation_slots(None)
            .into_iter()
            .map(|hit| (hit.slot_vaddr, hit.target_vaddr))
            .collect()
    }

    fn function_ranges(&self) -> Option<Vec<(u64, u64)>> {
        let section = self.section(".pdata")?;
        let mut ranges = Vec::with_capacity(section.data.len() / 12);
        for entry in section.data.chunks_exact(12) {
            let start = u32::from_le_bytes(entry[0..4].try_into().ok()?) as u64;
            let end = u32::from_le_bytes(entry[4..8].try_into().ok()?) as u64;
            ranges.push((self.image_base() + start, self.image_base() + end));
        }
        ranges.sort_unstable();
        Some(ranges)
    }
}

fn enclosing_range(ranges: &[(u64, u64)], va: u64) -> Option<(u64, u64)> {
    let index = ranges
        .partition_point(|&(start, _)| start <= va)
        .checked_sub(1)?;
    let (start, end) = ranges[index];
    (va >= start && va < end).then_some((start, end))
}

/// `lea <reg>, [rip + disp32]` instruction VAs in `.text` that address `target_va`.
fn lea_refs(text_va: u64, text: &[u8], target_va: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let mut i = 3usize;
    while i + 4 <= text.len() {
        let disp = i32::from_le_bytes([text[i], text[i + 1], text[i + 2], text[i + 3]]) as i64;
        if (text_va + i as u64 + 4).wrapping_add_signed(disp) == target_va
            && (text[i - 3] & 0xfb) == 0x48
            && text[i - 2] == 0x8d
            && (text[i - 1] & 0xc7) == 0x05
        {
            out.push(text_va + i as u64 - 3);
        }
        i += 1;
    }
    out
}

/// Instruction-start VAs of direct `call rel32` instructions reaching `target_va`.
fn direct_call_sites(text_va: u64, text: &[u8], target_va: u64) -> Vec<u64> {
    let mut out = Vec::new();
    for (i, _) in text.iter().enumerate().take(text.len().saturating_sub(4)) {
        if text[i] != 0xe8 {
            continue;
        }
        let disp = i32::from_le_bytes(text[i + 1..i + 5].try_into().expect("call disp"));
        if (text_va + i as u64 + 5).wrapping_add_signed(disp as i64) == target_va {
            out.push(text_va + i as u64);
        }
    }
    out
}

pub(crate) fn inspect_pe_bytes(
    label: &str,
    bytes: &[u8],
    specs: &[AnchorSpec],
) -> Result<BinaryCheckReport, ScanError> {
    let image = PeImage::parse(bytes)?;
    let arch = match image.file.architecture() {
        Architecture::X86_64 => "x86_64".to_string(),
        Architecture::Aarch64 => "aarch64".to_string(),
        other => format!("{other:?}"),
    };
    let is_pie = image
        .file
        .nt_headers()
        .optional_header()
        .dll_characteristics()
        & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
        != 0;

    let tracked = [".text", ".rdata", ".data", ".pdata", ".reloc"];
    let sections = image
        .sections
        .iter()
        .filter(|section| tracked.contains(&section.name.as_str()))
        .map(|section| SectionSummary {
            name: section.name.clone(),
            address: section.address,
            offset: section.offset,
            size: section.data.len() as u64,
        })
        .collect();

    let Some(rdata) = image.section(".rdata") else {
        return Err(ScanError::MissingSection(".rdata"));
    };
    let rodata_bytes = rdata.data;
    let rodata_file_off = rdata.offset;
    let rodata_vaddr = rdata.address;

    let mut anchors = Vec::with_capacity(specs.len());
    let mut wanted_targets = HashSet::new();
    for spec in specs {
        let finder = memmem::Finder::new(spec.needle.as_bytes());
        let mut hits = Vec::new();
        for rel in finder.find_iter(rodata_bytes) {
            let vaddr = rodata_vaddr + rel as u64;
            hits.push(AnchorHit {
                file_offset: rodata_file_off + rel as u64,
                vaddr,
            });
            if spec.resolve_relocations {
                wanted_targets.insert(vaddr);
            }
            if hits.len() >= 16 {
                break;
            }
        }
        anchors.push(AnchorResult {
            id: spec.id.clone(),
            needle: spec.needle.clone(),
            required: spec.required,
            found: !hits.is_empty(),
            hits,
            relocations: Vec::new(),
        });
    }

    if !wanted_targets.is_empty() {
        let reloc_hits = image.relocation_slots(Some(&wanted_targets));
        for anchor in &mut anchors {
            let hit_addrs: HashSet<u64> = anchor.hits.iter().map(|h| h.vaddr).collect();
            anchor.relocations = reloc_hits
                .iter()
                .filter(|r| hit_addrs.contains(&r.target_vaddr))
                .cloned()
                .collect();
        }
    }

    let passed = anchors.iter().all(|a| !a.required || a.found);
    Ok(BinaryCheckReport {
        path: label.to_string(),
        arch,
        is_pie,
        sections,
        anchors,
        passed,
    })
}

fn read_node_str<'a>(
    image: &PeImage<'a>,
    relocs: &HashMap<u64, u64>,
    rdata_va: u64,
    rdata: &'a [u8],
    node_va: u64,
    field_off: u64,
) -> Option<&'a str> {
    let ptr = *relocs.get(&(node_va + field_off))?;
    let len = image.read_u64(node_va + field_off + 8)? as usize;
    if ptr < rdata_va || len > 128 {
        return None;
    }
    let start = (ptr - rdata_va) as usize;
    let end = start.checked_add(len)?;
    std::str::from_utf8(rdata.get(start..end)?).ok()
}

fn resolve_desktop_staff_section(
    exp_hits: &[RelocationHit],
    image: &PeImage<'_>,
    relocs: &HashMap<u64, u64>,
    rdata_va: u64,
    rdata: &[u8],
) -> Option<u64> {
    let rdata_end = rdata_va + rdata.len() as u64;
    for hit in exp_hits {
        if hit.slot_vaddr < rdata_va + 8 || hit.slot_vaddr + 0x100 > rdata_end {
            continue;
        }
        let exp_sec = hit.slot_vaddr - 8;
        if read_node_str(image, relocs, rdata_va, rdata, exp_sec, 0x18) != Some("Experience") {
            continue;
        }
        for step in 1..=6u64 {
            let cand = exp_sec + step * 0x40;
            if read_node_str(image, relocs, rdata_va, rdata, cand, 0x08)
                == Some("USER_SETTINGS_STAFF_ONLY_SECTION")
                && read_node_str(image, relocs, rdata_va, rdata, cand, 0x18) == Some("Staff Only")
            {
                return Some(cand);
            }
        }
    }
    None
}

fn resolve_dev_panels(
    sections_vaddr: u64,
    sections_len: u64,
    image: &PeImage<'_>,
    relocs: &HashMap<u64, u64>,
    rdata_va: u64,
    rdata: &[u8],
) -> (Option<u64>, Option<u64>) {
    let mut build_panel = None;
    let mut dev_panel = None;
    for i in 0..sections_len {
        let sec_va = sections_vaddr + i * SETTINGS_NODE_SIZE as u64;
        if read_node_str(image, relocs, rdata_va, rdata, sec_va, 0x40)
            != Some("developer_section")
        {
            continue;
        }
        let Some(&children) = relocs.get(&(sec_va + 0x60)) else {
            break;
        };
        let Some(children_len) = image.read_u64(sec_va + 0x68) else {
            break;
        };
        for j in 0..children_len.min(32) {
            let item_va = children + j * SETTINGS_NODE_SIZE as u64;
            match read_node_str(image, relocs, rdata_va, rdata, item_va, 0x40) {
                Some("build_overrides_sidebar_item") => {
                    build_panel = relocs.get(&(item_va + 0x60)).copied();
                }
                Some("developer_options_sidebar_item") => {
                    dev_panel = relocs.get(&(item_va + 0x60)).copied();
                }
                _ => {}
            }
        }
        break;
    }
    (build_panel, dev_panel)
}

fn resolve_overlay_panel(
    sections_vaddr: u64,
    sections_len: u64,
    image: &PeImage<'_>,
    relocs: &HashMap<u64, u64>,
    rdata_va: u64,
    rdata: &[u8],
) -> Option<u64> {
    for i in 0..sections_len {
        let sec_va = sections_vaddr + i * SETTINGS_NODE_SIZE as u64;
        let Some(&children) = relocs.get(&(sec_va + 0x60)) else {
            continue;
        };
        let Some(children_len) = image.read_u64(sec_va + 0x68) else {
            continue;
        };
        for j in 0..children_len.min(32) {
            let item_va = children + j * SETTINGS_NODE_SIZE as u64;
            if read_node_str(image, relocs, rdata_va, rdata, item_va, 0x40)
                == Some("overlay_sidebar_item")
            {
                return relocs.get(&(item_va + 0x60)).copied();
            }
        }
    }
    None
}

fn locate_panel_visible_pe(image: &PeImage<'_>) -> Option<(u64, Vec<u64>)> {
    let text = image.section(".text")?;
    let text_va = text.address;
    let text_bytes = text.data;
    // `is_panel_visible(panel, flags)` starts by bit-testing the caller-supplied
    // flags with a large feature mask. This prologue is small and distinctive.
    let prologue = [
        0x49, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x48, 0x89, 0xd0,
        0x48, 0xc1, 0xe8, 0x28, 0x83, 0xe0, 0x01, 0xf6, 0xc2, 0x01,
    ];
    let pos = memmem::find(text_bytes, &prologue)?;
    let visible_fn = text_va + pos as u64;
    let text_len = text_bytes.len() as u64;
    let mut call_sites = Vec::new();
    for (idx, window) in text_bytes.windows(5).enumerate() {
        if window[0] != 0xe8 && window[0] != 0xe9 {
            continue;
        }
        let va = text_va + idx as u64;
        let disp = i32::from_le_bytes(window[1..5].try_into().ok()?) as i64;
        let target = va.wrapping_add(5).wrapping_add_signed(disp);
        if target == visible_fn && target >= text_va && target < text_va + text_len {
            call_sites.push(va);
        }
    }
    if call_sites.is_empty() {
        None
    } else {
        Some((visible_fn, call_sites))
    }
}

fn locate_panel_section_filter_pe(image: &PeImage<'_>, sections_vaddr: u64) -> Option<(u64, u64)> {
    let text = image.section(".text")?;
    let ranges = image.function_ranges()?;
    let text_va = text.address;
    let text_bytes = text.data;
    let text_len = text_bytes.len() as u64;
    let cmp_all_sections = [0x49, 0x81, 0xfd, 0x80, 0x01, 0x00, 0x00];
    let mut seen = Vec::new();
    for lea_va in lea_refs(text_va, text_bytes, sections_vaddr) {
        let Some((fn_start, fn_end)) = enclosing_range(&ranges, lea_va) else {
            continue;
        };
        if seen.contains(&fn_start) || fn_end - fn_start > 0x200 {
            continue;
        }
        seen.push(fn_start);
        if fn_start < text_va || fn_end > text_va + text_len {
            continue;
        }
        let body = &text_bytes[(fn_start - text_va) as usize..(fn_end - text_va) as usize];
        if memmem::find(body, &cmp_all_sections).is_none() {
            continue;
        }
        let calls = direct_calls_ordered(fn_start, body, text_va, text_len);
        if let Some(&(call, target)) = calls.get(1) {
            return Some((call, target));
        }
    }
    None
}

fn locate_settings_panel_node_mapper_pe(image: &PeImage<'_>) -> Option<SettingsPanelNodeMapperSeam> {
    let text = image.section(".text")?;
    let rdata = image.section(".rdata")?;
    let text_va = text.address;
    let text_bytes = text.data;
    let ranges = image.function_ranges()?;
    let table_signature = [0x48, 0x63, 0x04, 0x81, 0x48, 0x01, 0xc8];
    let jump_lea = [
        0x0f, 0xb6, 0xc0, 0xba, 0x0d, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x0d,
    ];

    for anchor_off in memmem::find_iter(rdata.data, b"family_center_panel") {
        let anchor_va = rdata.address + anchor_off as u64;
        for lea_va in lea_refs(text_va, text_bytes, anchor_va) {
            let Some((fn_start, fn_end)) = enclosing_range(&ranges, lea_va) else {
                continue;
            };
            if fn_start < text_va || fn_end > text_va + text_bytes.len() as u64 {
                continue;
            }
            let body = &text_bytes[(fn_start - text_va) as usize..(fn_end - text_va) as usize];
            if memmem::find(body, &table_signature).is_none() {
                continue;
            }
            let Some(at) = memmem::find(body, &jump_lea) else {
                continue;
            };
            let disp_at = at + jump_lea.len();
            let disp = i32::from_le_bytes(body.get(disp_at..disp_at + 4)?.try_into().ok()?) as i64;
            let next_ip = fn_start + (disp_at + 4) as u64;
            let jump_table_vaddr = next_ip.wrapping_add_signed(disp);
            return Some(SettingsPanelNodeMapperSeam {
                map_fn_vaddr: fn_start,
                map_fn_end_vaddr: fn_end,
                jump_table_vaddr,
            });
        }
    }
    None
}

/// Locates the epilogue of the compact navigation mapper for Overlay. The
/// overlay case builds four child descriptors. Replacing its epilogue with a
/// canonical empty vector hides the stock expanded child rows while keeping the
/// top-level Overlay/Phoenix Themes item navigable.
fn locate_overlay_nav_len_pe(image: &PeImage<'_>) -> Option<u64> {
    let text = image.section(".text")?;
    let pattern = [
        0xb9, 0x11, 0x00, 0x00, 0x00, // mov ecx, 0x11
        0xbe, 0x04, 0x00, 0x00, 0x00, // mov esi, 4
        0x41, 0xbc, 0x04, 0x00, 0x00, 0x00, // mov r12d, 4
        0xe9,
    ];
    let pos = memmem::find(text.data, &pattern)?;
    Some(text.address + pos as u64)
}

/// Shared two-row navigation epilogue used by Connections, Registered Games
/// and Billing in the compact Windows settings mapper.
fn locate_subnav_len_patch_pe(image: &PeImage<'_>) -> Option<u64> {
    let text = image.section(".text")?;
    let pattern = [
        0xbe, 0x02, 0x00, 0x00, 0x00, // mov esi, 2
        0x41, 0xbc, 0x02, 0x00, 0x00, 0x00, // mov r12d, 2
        0xe9,
    ];
    let pos = memmem::find(text.data, &pattern)?;
    Some(text.address + pos as u64)
}

pub(crate) fn locate_user_settings_pe(
    bytes: &[u8],
) -> Result<Option<UserSettingsSeam>, ScanError> {
    let image = PeImage::parse(bytes)?;
    let Some(rdata) = image.section(".rdata") else {
        return Ok(None);
    };
    let rdata_va = rdata.address;
    let rdata_bytes = rdata.data;
    let rdata_end = rdata_va + rdata_bytes.len() as u64;

    let Some(exp_rel) = memmem::find(rdata_bytes, b"USER_SETTINGS_EXPERIENCE_SECTION") else {
        return Ok(None);
    };
    let exp_va = rdata_va + exp_rel as u64;
    let mut targets = HashSet::new();
    targets.insert(exp_va);
    let hits = image.relocation_slots(Some(&targets));
    let relocs = image.relocation_map();

    // Windows keeps the `$Root` node apart from the top-level section array instead of
    // placing it a few nodes after `app_section` as the Linux builds do. Find every
    // relocated `$Root` id field directly, then validate the surrounding node shape.
    for root_rel in memmem::find_iter(rdata_bytes, b"$Root") {
        let root_string_va = rdata_va + root_rel as u64;
        let mut root_targets = HashSet::new();
        root_targets.insert(root_string_va);
        for hit in image.relocation_slots(Some(&root_targets)) {
            if hit.slot_vaddr < rdata_va + 0x40 || hit.slot_vaddr >= rdata_end {
                continue;
            }
            let candidate = hit.slot_vaddr - 0x40;
            if image.read_u64(candidate + 0x48) != Some(5)
                || image.read_u64(candidate + 0xc0) != Some(0)
            {
                continue;
            }
            let Some(&sections_vaddr) = relocs.get(&(candidate + 0x60)) else {
                continue;
            };
            let Some(sections_len) = image.read_u64(candidate + 0x68) else {
                continue;
            };
            if !(3..=32).contains(&sections_len) {
                continue;
            }
            let mut section_like = 0u64;
            for i in 0..sections_len.min(8) {
                let sec_va = sections_vaddr + i * SETTINGS_NODE_SIZE as u64;
                if read_node_str(&image, &relocs, rdata_va, rdata_bytes, sec_va, 0x40)
                    .is_some_and(|id| id.ends_with("_section"))
                {
                    section_like += 1;
                }
            }
            if section_like < 3 {
                continue;
            }
            let desktop_staff_section_vaddr = resolve_desktop_staff_section(
                &hits,
                &image,
                &relocs,
                rdata_va,
                rdata_bytes,
            );
            let (build_overrides_panel_vaddr, dev_options_panel_vaddr) = resolve_dev_panels(
                sections_vaddr,
                sections_len,
                &image,
                &relocs,
                rdata_va,
                rdata_bytes,
            );
            let overlay_panel_vaddr = resolve_overlay_panel(
                sections_vaddr,
                sections_len,
                &image,
                &relocs,
                rdata_va,
                rdata_bytes,
            );
            let panel_node_mapper = locate_settings_panel_node_mapper_pe(&image);
            let overlay_nav_len_vaddr = locate_overlay_nav_len_pe(&image);
            let (panel_visible_fn_vaddr, panel_visible_call_vaddrs) = locate_panel_visible_pe(&image)
                .map(|(f, sites)| (Some(f), sites))
                .unwrap_or((None, Vec::new()));
            let (panel_section_filter_call_vaddr, panel_section_filter_fn_vaddr) =
                locate_panel_section_filter_pe(&image, desktop_staff_section_vaddr.unwrap_or(0).saturating_sub(4 * 0x40))
                    .map(|(call, target)| (Some(call), Some(target)))
                    .unwrap_or((None, None));
            return Ok(Some(UserSettingsSeam {
                root_vaddr: candidate,
                sections_vaddr,
                sections_len,
                node_size: SETTINGS_NODE_SIZE,
                predicate_got_vaddr: None,
                desktop_staff_section_vaddr,
                staff_panel_ids: None,
                developer_panel_id: None,
                panel_visible_got_vaddr: None,
                panel_title_got_vaddr: None,
                shared_string_got_vaddr: None,
                dev_options_panel_vaddr,
                build_overrides_panel_vaddr,
                overlay_panel_vaddr,
                overlay_nav_len_vaddr,
                plugins_render_got_vaddr: None,
                themes_render_got_vaddr: None,
                panel_node_mapper,
                panel_section_filter_call_vaddr,
                panel_section_filter_fn_vaddr,
                panel_visible_call_vaddrs,
                panel_visible_fn_vaddr,
            }));
        }
    }

    for hit in &hits {
        if hit.slot_vaddr < rdata_va + 8 {
            continue;
        }
        let exp_sec = hit.slot_vaddr - 8;
        if read_node_str(&image, &relocs, rdata_va, rdata_bytes, exp_sec, 0x08)
            != Some("USER_SETTINGS_EXPERIENCE_SECTION")
            || read_node_str(&image, &relocs, rdata_va, rdata_bytes, exp_sec, 0x18)
                != Some("Experience")
        {
            continue;
        }
        // Desktop sections are compact 0x40-byte records in a static array ordered
        // User, Billing, Experience, Games, Staff, Utility.
        let sections_vaddr = exp_sec - 2 * 0x40;
        if read_node_str(&image, &relocs, rdata_va, rdata_bytes, sections_vaddr, 0x08)
            != Some("USER_SETTINGS_USER_SECTION")
        {
            continue;
        }
        let Some(desktop_staff_section_vaddr) = resolve_desktop_staff_section(
            &hits,
            &image,
            &relocs,
            rdata_va,
            rdata_bytes,
        ) else {
            continue;
        };
        let panel_node_mapper = locate_settings_panel_node_mapper_pe(&image);
        let overlay_nav_len_vaddr = locate_overlay_nav_len_pe(&image);
        let (panel_visible_fn_vaddr, panel_visible_call_vaddrs) = locate_panel_visible_pe(&image)
            .map(|(f, sites)| (Some(f), sites))
            .unwrap_or((None, Vec::new()));
        let (panel_section_filter_call_vaddr, panel_section_filter_fn_vaddr) =
            locate_panel_section_filter_pe(&image, desktop_staff_section_vaddr.saturating_sub(4 * 0x40))
                .map(|(call, target)| (Some(call), Some(target)))
                .unwrap_or((None, None));
        return Ok(Some(UserSettingsSeam {
            root_vaddr: sections_vaddr,
            sections_vaddr,
            sections_len: 6,
            node_size: 0x40,
            predicate_got_vaddr: None,
            desktop_staff_section_vaddr: Some(desktop_staff_section_vaddr),
            staff_panel_ids: None,
            developer_panel_id: None,
            panel_visible_got_vaddr: None,
            panel_title_got_vaddr: None,
            shared_string_got_vaddr: None,
            dev_options_panel_vaddr: None,
            build_overrides_panel_vaddr: None,
            overlay_panel_vaddr: None,
            overlay_nav_len_vaddr,
            plugins_render_got_vaddr: None,
            themes_render_got_vaddr: None,
            panel_node_mapper,
            panel_section_filter_call_vaddr,
            panel_section_filter_fn_vaddr,
            panel_visible_call_vaddrs,
            panel_visible_fn_vaddr,
        }));
    }
    Ok(None)
}

/// `(call-site, target)` pairs for direct `call rel32` instructions, filtered to
/// targets inside `.text`. This intentionally does not decode the whole instruction
/// stream; the range filter removes the rare `0xe8` byte inside an immediate.
fn direct_calls_ordered(
    fn_start: u64,
    body: &[u8],
    text_va: u64,
    text_len: u64,
) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for i in 0..body.len().saturating_sub(4) {
        if body[i] != 0xe8 {
            continue;
        }
        let disp = i32::from_le_bytes(body[i + 1..i + 5].try_into().expect("call disp")) as i64;
        let call_va = fn_start + i as u64;
        let target = (call_va + 5).wrapping_add_signed(disp);
        if target >= text_va && target < text_va + text_len {
            out.push((call_va, target));
        }
    }
    out
}


fn target_bytes<'a>(text: &PeSection<'a>, target: u64, len: usize) -> Option<&'a [u8]> {
    let at = target.checked_sub(text.address)? as usize;
    text.data.get(at..at + len)
}

fn function_body<'a>(
    text: &PeSection<'a>,
    ranges: &[(u64, u64)],
    va: u64,
) -> Option<(u64, u64, &'a [u8])> {
    let (start, end) = enclosing_range(ranges, va)?;
    if start < text.address || end > text.address + text.data.len() as u64 || end <= start {
        return None;
    }
    Some((
        start,
        end,
        &text.data[(start - text.address) as usize..(end - text.address) as usize],
    ))
}

/// Finds the raw-`&str` variant of `Switch::new`: `(out, ptr, len, checked)`.
/// Several adjacent constructors share the same object layout but accept different
/// `ElementId` representations; only this one materializes the static-string variant
/// directly from `rdx/r8`.
fn locate_switch_constructor_pe(text: &PeSection<'_>, ranges: &[(u64, u64)]) -> Option<u64> {
    let object_shape = [
        0x88, 0x9e, 0x50, 0x02, 0x00, 0x00, 0x66, 0xc7, 0x86, 0x51, 0x02, 0x00, 0x00,
        0x00, 0x00, 0xc6, 0x86, 0x53, 0x02, 0x00, 0x00, 0x02,
    ];
    for &(start, end) in ranges {
        if !(0x80..=0x130).contains(&(end - start)) {
            continue;
        }
        let Some((_, _, body)) = function_body(text, ranges, start) else {
            continue;
        };
        if memmem::find(body, &object_shape).is_none() {
            continue;
        }
        let head = &body[..body.len().min(0x70)];
        for i in 0..head.len().saturating_sub(0x1c) {
            if head[i] == 0xc6
                && head[i + 1] == 0x85
                && head[i + 6] == 0x18
                && head[i + 7..i + 10] == [0x48, 0x89, 0x95]
                && head[i + 14..i + 17] == [0x4c, 0x89, 0x85]
                && head[i + 21] == 0xc6
                && head[i + 22] == 0x85
                && head[i + 27] == 0x02
            {
                return Some(start);
            }
        }
    }
    None
}

/// Finds a `Switch::on_change` monomorphization for an opaque 0x18-byte capture.
/// Any instantiation works for Phoenix because the loader replaces the vtable after
/// the callback allocation has been created.
fn locate_switch_on_change_pe(text: &PeSection<'_>, ranges: &[(u64, u64)]) -> Option<u64> {
    let alloc_28 = [0xb9, 0x28, 0x00, 0x00, 0x00];
    let handler_alloc_offset = [0x40, 0x02, 0x00, 0x00];
    let handler_vtable_offset = [0x48, 0x02, 0x00, 0x00];
    let copy_switch = [0x41, 0xb8, 0x58, 0x02, 0x00, 0x00];
    for &(start, end) in ranges {
        if !(0x70..=0x120).contains(&(end - start)) {
            continue;
        }
        let Some((_, _, body)) = function_body(text, ranges, start) else {
            continue;
        };
        if memmem::find(body, &alloc_28).is_some()
            && memmem::find(body, &handler_alloc_offset).is_some()
            && memmem::find(body, &handler_vtable_offset).is_some()
            && memmem::find(body, &copy_switch).is_some()
        {
            return Some(start);
        }
    }
    None
}

/// Finds `Switch -> AnyElement`. The conversion wraps the switch in a Div, copies the
/// 0x258-byte object into it, then passes that Div through the ordinary element
/// conversion used by split settings pages.
fn locate_switch_into_element_pe(
    text: &PeSection<'_>,
    ranges: &[(u64, u64)],
    div_new: u64,
    div_flex: u64,
) -> Option<u64> {
    let copy_switch = [0x41, 0xb8, 0x58, 0x02, 0x00, 0x00];
    for &(start, end) in ranges {
        if !(0x80..=0x120).contains(&(end - start)) {
            continue;
        }
        let Some((_, _, body)) = function_body(text, ranges, start) else {
            continue;
        };
        if memmem::find(body, &copy_switch).is_none() {
            continue;
        }
        let calls = direct_calls_ordered(start, body, text.address, text.data.len() as u64);
        let targets = || calls.iter().map(|&(_, target)| target);
        if targets().any(|target| target == div_new)
            && targets().any(|target| target == div_flex)
            && targets().any(|target| valid_output_conversion_target(text, target))
        {
            return Some(start);
        }
    }
    None
}

/// Finds the internal `Vec<AnyElement>` append helper. The first vector access uses
/// the distinctive inline-capacity layout at `+0x40` and element size shift 5.
fn locate_div_child_element_append_pe(text: &PeSection<'_>, ranges: &[(u64, u64)]) -> Option<u64> {
    let vector_shape = [
        0x48, 0x8b, 0x46, 0x40, 0xba, 0x02, 0x00, 0x00, 0x00, 0x48, 0x83, 0xf8, 0x03,
    ];
    let at = memmem::find(text.data, &vector_shape)? as u64;
    enclosing_range(ranges, text.address + at).map(|(start, _)| start)
}

/// Finds the two small `Div` style methods needed for labelled switch rows:
/// `w_full` and `justify_between`. PE emits several identical copies; requiring the
/// same style accessor as `Div::gap` keeps the match tied to the concrete builder type.
fn locate_switch_row_styles_pe(
    text: &PeSection<'_>,
    ranges: &[(u64, u64)],
    div_gap: u64,
) -> (Option<u64>, Option<u64>) {
    let accessor = function_body(text, ranges, div_gap).and_then(|(start, end, body)| {
        direct_calls_ordered(start, body, text.address, text.data.len() as u64)
            .into_iter()
            .find(|&(_, target)| target < start || target >= end)
            .map(|(_, target)| target)
    });
    let Some(accessor) = accessor else {
        return (None, None);
    };
    let copy_div = [0x41, 0xb8, 0x88, 0x00, 0x00, 0x00];
    let width_const = [0x48, 0xb9, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x3f];
    let width_store = [0x48, 0x89, 0x88, 0xe8, 0x01, 0x00, 0x00];
    let justify_store = [0xc6, 0x80, 0x7c, 0x02, 0x00, 0x00, 0x06];
    let mut width = None;
    let mut justify = None;
    for &(start, end) in ranges {
        if !(0x30..=0x80).contains(&(end - start)) {
            continue;
        }
        if start < text.address || end > text.address + text.data.len() as u64 {
            continue;
        }
        let body = &text.data[(start - text.address) as usize..(end - text.address) as usize];
        if memmem::find(body, &copy_div).is_none() {
            continue;
        }
        let calls = direct_calls_ordered(start, body, text.address, text.data.len() as u64);
        if !calls.iter().any(|&(_, target)| target == accessor) {
            continue;
        }
        if width.is_none()
            && memmem::find(body, &width_const).is_some()
            && memmem::find(body, &width_store).is_some()
        {
            width = Some(start);
        }
        if justify.is_none() && memmem::find(body, &justify_store).is_some() {
            justify = Some(start);
        }
        if width.is_some() && justify.is_some() {
            break;
        }
    }
    (width, justify)
}

/// Resolves the pointer-based `Div` builder chain used by the Windows
/// `ViewCxToElement` settings renderer. The compiler emits the same small chain
/// several times: `div()`, `Div::id`, `Div::flex`, `Div::flex_col`.
fn locate_view_builders_pe(text: &PeSection<'_>, panel: &mut SettingsPanelRendererSeam) {
    if panel.render_fn_vaddr < text.address
        || panel.render_fn_end_vaddr > text.address + text.data.len() as u64
        || panel.render_fn_end_vaddr <= panel.render_fn_vaddr
    {
        return;
    }
    let start = panel.render_fn_vaddr;
    let body = &text.data[(start - text.address) as usize
        ..(panel.render_fn_end_vaddr - text.address) as usize];
    let calls = direct_calls_ordered(start, body, text.address, text.data.len() as u64);
    // Windows inlines the GPUI state accessor as a direct call immediately before
    // the caller reads the standard state fields at +0xb8/+8/+0.
    let state_read_shape = [
        0x40, 0x8a, 0xb0, 0xb8, 0x00, 0x00, 0x00, 0x4c, 0x8b, 0x70, 0x08, 0x83, 0x38,
        0x01,
    ];
    for at in memmem::find_iter(body, &state_read_shape) {
        if at < 5 || body[at - 5] != 0xe8 {
            continue;
        }
        let rel = i32::from_le_bytes(body[at - 4..at].try_into().unwrap_or([0; 4])) as i64;
        let target = (start + at as u64).wrapping_add_signed(rel);
        if target >= text.address && target < text.address + text.data.len() as u64 {
            panel.view_state_got = Some(target);
            break;
        }
    }
    let div_new_prologue = [0x55, 0x56, 0x48, 0x81, 0xec, 0x38, 0x01, 0x00, 0x00];
    let div_id_prologue = [0x55, 0x48, 0x81, 0xec, 0x80, 0x00, 0x00, 0x00];
    let small_style_prologue = [0x55, 0x48, 0x83, 0xec, 0x30, 0x48, 0x8d, 0x6c, 0x24, 0x30];
    let has = |target: u64, bytes: &[u8]| {
        target_bytes(text, target, bytes.len()).is_some_and(|head| head == bytes)
    };
    for window in calls.windows(4) {
        let [(_, div_new), (_, div_id), (_, flex), (_, flex_col)] = window else {
            continue;
        };
        if !has(*div_new, &div_new_prologue)
            || !has(*div_id, &div_id_prologue)
            || !has(*flex, &small_style_prologue)
            || !has(*flex_col, &small_style_prologue)
            || flex == flex_col
        {
            continue;
        }
        // Both flex wrappers are near-identical small functions; the byte they set
        // (`+0x277` row versus `+0x278` column) is the only meaningful difference.
        let same_shape = target_bytes(text, *flex, 0x28)
            .zip(target_bytes(text, *flex_col, 0x28))
            .is_some_and(|(a, b)| a[..0x1c] == b[..0x1c]);
        if !same_shape {
            continue;
        }
        panel.view_div_new_got = Some(*div_new);
        panel.view_div_id_got = Some(*div_id);
        panel.view_div_flex_got = Some(*flex);
        panel.view_div_flex_col_got = Some(*flex_col);
        break;
    }

    let child_element_prologue = [
        0x55, 0x56, 0x48, 0x81, 0xec, 0x88, 0x00, 0x00, 0x00, 0x48, 0x8d, 0xac, 0x24,
        0x80, 0x00, 0x00, 0x00, 0x48, 0xc7, 0x45, 0x00, 0xfe, 0xff, 0xff, 0xff, 0x48,
        0x89, 0xd6,
    ];
    let child_shared_string_prologue = [
        0x55, 0x48, 0x81, 0xec, 0xb0, 0x00, 0x00, 0x00, 0x48, 0x8d, 0xac, 0x24, 0x80,
        0x00, 0x00, 0x00, 0x48, 0xc7, 0x45, 0x28, 0xfe, 0xff, 0xff, 0xff,
    ];
    let mut targets: Vec<u64> = calls.iter().map(|&(_, target)| target).collect();
    targets.sort_unstable();
    targets.dedup();
    for target in targets {
        if has(target, &child_element_prologue) {
            panel.view_div_child_element_got = Some(target);
        }
        if has(target, &child_shared_string_prologue) {
            panel.view_div_child_shared_string_vaddr = Some(target);
        }
    }
}

pub(crate) fn locate_split_gpui_pe(
    bytes: &[u8],
    panel: &SettingsPanelRendererSeam,
) -> Result<Option<SplitGpuiSeam>, ScanError> {
    let image = PeImage::parse(bytes)?;
    let (Some(text), Some(ranges)) = (image.section(".text"), image.function_ranges()) else {
        return Ok(None);
    };
    let start = panel.render_fn_vaddr;
    let end = panel.render_fn_end_vaddr;
    if start < text.address || end <= start || end - text.address > text.data.len() as u64 {
        return Ok(None);
    }
    let body = &text.data[(start - text.address) as usize..(end - text.address) as usize];
    let calls = direct_calls_ordered(start, body, text.address, text.data.len() as u64);
    if calls.len() < 30 {
        return Ok(None);
    }
    let target = |i: usize| calls.get(i).map(|&(_, target)| target);
    let target_len = |i: usize| -> Option<u64> {
        let target = target(i)?;
        let (s, e) = enclosing_range(&ranges, target)?;
        Some(e - s)
    };
    // The Windows build keeps the same declarative row construction order as the
    // Linux split renderer, but uses direct calls rather than GOT slots. Indices 0,
    // 7, 10 and others are helpers/conversions not used by the patcher.
    let plausible = matches!(target_len(1), Some(0x150..=0x190))
        && matches!(target_len(2), Some(0x60..=0x90))
        && matches!(target_len(3), Some(0x60..=0x90))
        && matches!(target_len(5), Some(0x60..=0x80))
        && matches!(target_len(6), Some(0x140..=0x180))
        && matches!(target_len(8), Some(0x60..=0x90))
        && matches!(target_len(12), Some(0x40..=0x60))
        && matches!(target_len(19), Some(0x60..=0x80))
        && matches!(target_len(28), Some(0x60..=0x90))
        && matches!(target_len(29), Some(0x60..=0x90))
        && target(1) == target(9);
    if !plausible {
        return Ok(None);
    }

    let caller_loc_vaddr = (|| {
        let call_va = calls[1].0;
        let at = (call_va - start) as usize;
        let back = &body[at.saturating_sub(20)..at];
        let pos = memmem::rfind(back, &[0x48, 0x8d, 0x15])
            .or_else(|| memmem::rfind(back, &[0x48, 0x8d, 0x35]))?;
        let ins_off = at.saturating_sub(20) + pos;
        let ins_va = start + ins_off as u64;
        let disp = i32::from_le_bytes(body[ins_off + 3..ins_off + 7].try_into().ok()?) as i64;
        Some((ins_va + 7).wrapping_add_signed(disp))
    })();
    let Some(caller_loc_vaddr) = caller_loc_vaddr else {
        return Ok(None);
    };

    let (
        Some(div_new),
        Some(div_flex),
        Some(div_flex_col),
        Some(spacing),
        Some(div_gap),
        Some(text_new),
        Some(div_child_text),
        Some(div_items_center),
        Some(div_child_div),
        Some(section),
        Some(div_child_section),
    ) = (
        target(1),
        target(2),
        target(3),
        target(4),
        target(5),
        target(6),
        target(8),
        target(12),
        target(19),
        target(28),
        target(29),
    ) else {
        return Ok(None);
    };

    let switch_new_vaddr = locate_switch_constructor_pe(text, &ranges);
    let switch_on_change_vaddr = locate_switch_on_change_pe(text, &ranges);
    let switch_into_element_vaddr =
        locate_switch_into_element_pe(text, &ranges, div_new, div_flex);
    let div_child_element_append_vaddr = locate_div_child_element_append_pe(text, &ranges);
    let (switch_row_width_got, switch_row_justify_got) =
        locate_switch_row_styles_pe(text, &ranges, div_gap);

    Ok(Some(SplitGpuiSeam {
        caller_loc_vaddr,
        div_new_got: div_new,
        div_flex_got: div_flex,
        div_flex_col_got: div_flex_col,
        spacing_got: spacing,
        div_gap_got: div_gap,
        text_new_got: text_new,
        div_child_text_got: div_child_text,
        div_items_center_got: div_items_center,
        div_child_div_got: div_child_div,
        section_got: section,
        div_child_section_got: div_child_section,
        shared_string_got: target(25),
        switch_new_vaddr,
        switch_on_change_vaddr,
        switch_on_change_capture_size: switch_on_change_vaddr.map(|_| 0x18),
        div_child_switch_got: None,
        switch_into_element_vaddr,
        div_child_element_append_vaddr,
        switch_row_width_got,
        switch_row_justify_got,
        switch_control_vaddr: None,
        switch_action_alloc_got: None,
    }))
}

fn valid_output_conversion_target(text: &PeSection<'_>, target: u64) -> bool {
    if target < text.address || target >= text.address + text.data.len() as u64 {
        return false;
    }
    let mut at = target;
    let rel = (at - text.address) as usize;
    let mut bytes = &text.data[rel..];
    if bytes.first() == Some(&0xe9) && bytes.len() >= 5 {
        let disp = i32::from_le_bytes(bytes[1..5].try_into().unwrap()) as i64;
        let next = at as i64 + 5 + disp;
        if next < 0 {
            return false;
        }
        at = next as u64;
        if at < text.address || at >= text.address + text.data.len() as u64 {
            return false;
        }
        bytes = &text.data[(at - text.address) as usize..];
    }
    bytes
        .get(..0x100)
        .is_some_and(|head| memmem::find(head, &[0x41, 0xb8, 0x88, 0, 0, 0]).is_some())
}

fn locate_output_conversion(text: &PeSection<'_>, start: u64, end: u64) -> Option<u64> {
    if start < text.address || end <= start {
        return None;
    }
    let body = &text.data[(start - text.address) as usize..(end - text.address) as usize];
    for at in 0..body.len().saturating_sub(12) {
        // mov rcx, [rbp + disp32]; call rel32. Split renderers keep the caller's
        // output pointer in a frame slot and reload it exactly for the final
        // Div -> AnyElement conversion.
        if body[at] != 0x48 || body[at + 1] != 0x8b || body[at + 2] != 0x8d || body[at + 7] != 0xe8 {
            continue;
        }
        let call_va = start + at as u64 + 7;
        let rel = i32::from_le_bytes(body[at + 8..at + 12].try_into().unwrap()) as i64;
        let target = (call_va as i64 + 5 + rel) as u64;
        if valid_output_conversion_target(text, target) {
            return Some(target);
        }
    }
    None
}

fn renderer_seam(
    ranges: &[(u64, u64)],
    text: &PeSection<'_>,
    rdata: &PeSection<'_>,
    anchor: &[u8],
    abi: SettingsPanelRendererAbi,
) -> Option<SettingsPanelRendererSeam> {
    let anchor_rel = memmem::find(rdata.data, anchor)?;
    let anchor_va = rdata.address + anchor_rel as u64;
    let table_signature = [0x48, 0x63, 0x04, 0x81, 0x48, 0x01, 0xc8];
    let mut candidates = Vec::new();

    for lea_va in lea_refs(text.address, text.data, anchor_va) {
        let Some((start, end)) = enclosing_range(ranges, lea_va) else {
            continue;
        };
        let body = &text.data[(start - text.address) as usize..(end - text.address) as usize];
        if memmem::find(body, &table_signature).is_some() {
            continue;
        }
        candidates.push((start, end));
    }
    candidates.sort_unstable();
    candidates.dedup();
    let (render_fn_vaddr, render_fn_end_vaddr) = candidates.first().copied()?;
    let call_site_vaddrs = direct_call_sites(text.address, text.data, render_fn_vaddr);
    let accessor_lea_vaddr = lea_refs(text.address, text.data, render_fn_vaddr)
        .into_iter()
        .next();

    Some(SettingsPanelRendererSeam {
        render_fn_vaddr,
        render_fn_end_vaddr,
        render_got_vaddr: accessor_lea_vaddr
            .or_else(|| call_site_vaddrs.first().copied())
            .unwrap_or(0),
        abi,
        view_page_wrapper_got: None,
        view_output_conversion_got: locate_output_conversion(text, render_fn_vaddr, render_fn_end_vaddr),
        view_div_new_got: None,
        view_div_id_got: None,
        view_div_flex_got: None,
        view_div_flex_col_got: None,
        view_div_child_element_got: None,
        view_div_child_any_vaddr: None,
        view_state_got: None,
        view_shared_string_element_vaddr: None,
        view_text_element_vaddr: None,
        view_div_child_shared_string_vaddr: None,
        view_size_full_vaddr: None,
        view_gap_px_vaddr: None,
        view_padding_px_vaddr: None,
        settings_action_handler_got: None,
        force_renderer_call_patch_vaddr: None,
        call_site_vaddrs,
        accessor_lea_vaddr,
        settings_action_handler_call_sites: Vec::new(),
    })
}

/// PE sometimes places a panel's most specific string in a small leaf helper and
/// calls that helper from the real panel renderer. Subscriptions is such a panel:
/// the anchor owner is a tiny card builder, while its caller is the large
/// top-level renderer with the normal four-argument sret ABI.
fn widen_renderer_to_caller(
    ranges: &[(u64, u64)],
    mut panel: SettingsPanelRendererSeam,
) -> SettingsPanelRendererSeam {
    let inner_len = panel.render_fn_end_vaddr.saturating_sub(panel.render_fn_vaddr);
    let Some(&call) = panel.call_site_vaddrs.first() else {
        return panel;
    };
    let Some((start, end)) = enclosing_range(ranges, call) else {
        return panel;
    };
    let outer_len = end.saturating_sub(start);
    if inner_len < 0x400 && outer_len > 0x1000 {
        panel.render_fn_vaddr = start;
        panel.render_fn_end_vaddr = end;
        panel.render_got_vaddr = 0;
        panel.accessor_lea_vaddr = None;
        panel.call_site_vaddrs = Vec::new();
        panel.view_output_conversion_got = None;
    }
    panel
}

fn locate_panel_title(
    ranges: &[(u64, u64)],
    text: &PeSection<'_>,
    rdata: &PeSection<'_>,
) -> Option<SettingsPanelRendererSeam> {
    let table_signature = [0x48, 0x63, 0x04, 0x81, 0x48, 0x01, 0xc8];
    let mut candidates = Vec::new();
    for anchor_rel in memmem::find_iter(rdata.data, b"DESKTOP_EXPERIMENTS") {
        let anchor_va = rdata.address + anchor_rel as u64;
        for lea_va in lea_refs(text.address, text.data, anchor_va) {
            let Some((start, end)) = enclosing_range(ranges, lea_va) else {
                continue;
            };
            let body = &text.data[(start - text.address) as usize..(end - text.address) as usize];
            if memmem::find(body, &table_signature).is_some() {
                candidates.push((start, end));
            }
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    let (render_fn_vaddr, render_fn_end_vaddr) = candidates.first().copied()?;
    let call_site_vaddrs = direct_call_sites(text.address, text.data, render_fn_vaddr);
    Some(SettingsPanelRendererSeam {
        render_fn_vaddr,
        render_fn_end_vaddr,
        render_got_vaddr: call_site_vaddrs.first().copied().unwrap_or(0),
        abi: SettingsPanelRendererAbi::PanelTitle,
        view_page_wrapper_got: None,
        view_output_conversion_got: None,
        view_div_new_got: None,
        view_div_id_got: None,
        view_div_flex_got: None,
        view_div_flex_col_got: None,
        view_div_child_element_got: None,
        view_div_child_any_vaddr: None,
        view_state_got: None,
        view_shared_string_element_vaddr: None,
        view_text_element_vaddr: None,
        view_div_child_shared_string_vaddr: None,
        view_size_full_vaddr: None,
        view_gap_px_vaddr: None,
        view_padding_px_vaddr: None,
        settings_action_handler_got: None,
        force_renderer_call_patch_vaddr: None,
        call_site_vaddrs,
        accessor_lea_vaddr: None,
        settings_action_handler_call_sites: Vec::new(),
    })
}

pub(crate) fn locate_settings_panel_renderers_pe(
    bytes: &[u8],
) -> Result<Option<SettingsPanelRenderersSeam>, ScanError> {
    let image = PeImage::parse(bytes)?;
    let (Some(text), Some(rdata), Some(ranges)) = (
        image.section(".text"),
        image.section(".rdata"),
        image.function_ranges(),
    ) else {
        return Ok(None);
    };

    let Some(experiments) = renderer_seam(
        &ranges,
        text,
        rdata,
        b"DESKTOP_NO_EXPERIMENTS_FOUND",
        SettingsPanelRendererAbi::SretStateCx,
    ) else {
        return Ok(None);
    };
    let Some(build_overrides) = renderer_seam(
        &ranges,
        text,
        rdata,
        b"Build Overrides",
        SettingsPanelRendererAbi::SretState,
    ) else {
        return Ok(None);
    };
    let Some(mut developer_options) = renderer_seam(
        &ranges,
        text,
        rdata,
        b"set-devmode",
        SettingsPanelRendererAbi::ViewCxToElement,
    ) else {
        return Ok(None);
    };
    locate_view_builders_pe(text, &mut developer_options);
    let mut party_mode = renderer_seam(
        &ranges,
        text,
        rdata,
        b"POGGERMODE_ENABLE",
        SettingsPanelRendererAbi::SretStateCx,
    );
    if let Some(panel) = party_mode.as_mut()
        && let Some(call_va) = panel.call_site_vaddrs.first().copied()
        && call_va >= text.address + 0x50
        && call_va < text.address + text.data.len() as u64
    {
        let start = (call_va - 0x50 - text.address) as usize;
        let end = (call_va - text.address) as usize;
        let back = &text.data[start..end];
        panel.force_renderer_call_patch_vaddr = memmem::rfind(back, &[0x45, 0x84, 0xc9, 0x74])
            .or_else(|| memmem::rfind(back, &[0x85, 0xc9, 0x74]))
            .map(|at| call_va - 0x50 + at as u64 + 3);
    }
    let overlay = renderer_seam(
        &ranges,
        text,
        rdata,
        b"Running Game Overlay",
        SettingsPanelRendererAbi::SretStateCx,
    );
    let subscriptions = renderer_seam(
        &ranges,
        text,
        rdata,
        b"USER_SETTINGS_SUBSCRIPTIONS_HEADER",
        SettingsPanelRendererAbi::SretStateCx,
    )
    .map(|panel| widen_renderer_to_caller(&ranges, panel));
    let registered_games = renderer_seam(
        &ranges,
        text,
        rdata,
        b"SETTINGS_GAMES_CURRENT_GAME_LABEL",
        SettingsPanelRendererAbi::SretStateCx,
    );
    let billing = renderer_seam(
        &ranges,
        text,
        rdata,
        b"BILLING_NO_PAYMENT_METHOD",
        SettingsPanelRendererAbi::SretStateCx,
    );
    let panel_title = locate_panel_title(&ranges, text, rdata);

    Ok(Some(SettingsPanelRenderersSeam {
        experiments,
        build_overrides,
        developer_options,
        party_mode,
        overlay,
        subscriptions,
        registered_games,
        billing,
        panel_title,
        subnav_len_patch_vaddr: locate_subnav_len_patch_pe(&image),
    }))
}

pub(crate) fn locate_mana_theme_pe(bytes: &[u8]) -> Result<Option<crate::ManaThemeSeam>, ScanError> {
    let image = PeImage::parse(bytes)?;
    let Some(rdata) = image.section(".rdata") else {
        return Ok(None);
    };
    let ro = rdata.data;
    let ro_va = rdata.address;
    let Some(anchor) = memmem::find(ro, crate::MANA_THEME_ANCHOR) else {
        return Ok(None);
    };
    let window = &ro[anchor.saturating_sub(512)..anchor];
    let Some(open) = memmem::rfind(window, b"{
  \"name\": ") else {
        return Ok(None);
    };
    let start = anchor.saturating_sub(512) + open;
    let Some(len) = crate::json_object_len(&ro[start..]) else {
        return Ok(None);
    };
    let Some(slots) = crate::parse_theme_slots(&ro[start..start + len]) else {
        return Ok(None);
    };
    let base = ro_va + start as u64;
    Ok(Some(crate::ManaThemeSeam {
        vaddr: base,
        len: len as u64,
        slots: slots
            .into_iter()
            .map(|s| crate::ThemeColorSlot {
                theme: s.theme,
                mode: s.mode,
                token: s.token,
                vaddr: base + s.offset as u64,
                value: s.value,
            })
            .collect(),
    }))
}
