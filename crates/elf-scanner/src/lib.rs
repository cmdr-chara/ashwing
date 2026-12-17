pub mod macho;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use memchr::memmem;
use object::elf::{FileHeader64, R_X86_64_RELATIVE, SHT_RELA};
use object::read::elf::{ElfFile64, FileHeader, Rela, SectionHeader};
use object::{Architecture, Endianness, FileKind, Object, ObjectSection};
use serde::{Deserialize, Serialize};
use thiserror::Error;

mod pe;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("failed to read binary {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid ELF64 binary: {0}")]
    InvalidElf(String),
    #[error("invalid PE64 binary: {0}")]
    InvalidPe(String),
    #[error("missing required ELF section: {0}")]
    MissingSection(&'static str),
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionSummary {
    pub name: String,
    pub address: u64,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnchorSpec {
    pub id: String,
    pub needle: String,
    pub required: bool,
    pub resolve_relocations: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnchorHit {
    pub file_offset: u64,
    pub vaddr: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelocationHit {
    pub slot_vaddr: u64,
    pub target_vaddr: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnchorResult {
    pub id: String,
    pub needle: String,
    pub required: bool,
    pub found: bool,
    pub hits: Vec<AnchorHit>,
    pub relocations: Vec<RelocationHit>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BinaryCheckReport {
    pub path: String,
    pub arch: String,
    pub is_pie: bool,
    pub sections: Vec<SectionSummary>,
    pub anchors: Vec<AnchorResult>,
    pub passed: bool,
}

pub fn default_phoenix_anchors() -> Vec<AnchorSpec> {
    vec![
        AnchorSpec {
            id: "gpui_runtime".into(),
            needle: "mana_gpui".into(),
            required: true,
            resolve_relocations: false,
        },
        AnchorSpec {
            id: "libdiscord_core".into(),
            needle: "libdiscord_disk::secret_policy".into(),
            required: true,
            resolve_relocations: false,
        },
        AnchorSpec {
            id: "appearance_subsystem".into(),
            needle: "discord_desktop_platform::appearance".into(),
            required: true,
            resolve_relocations: false,
        },
        AnchorSpec {
            id: "voice_engine".into(),
            needle: "PhoenixMediaEngine".into(),
            required: true,
            resolve_relocations: false,
        },
        AnchorSpec {
            id: "gateway_host".into(),
            needle: "gateway.discord.gg".into(),
            required: true,
            resolve_relocations: true,
        },
        AnchorSpec {
            id: "desktop_experiments".into(),
            needle: "DESKTOP_EXPERIMENTS".into(),
            required: false,
            resolve_relocations: true,
        },
        AnchorSpec {
            id: "user_settings_experience".into(),
            needle: "USER_SETTINGS_EXPERIENCE_SECTION".into(),
            required: false,
            resolve_relocations: true,
        },
        // ops-chat submit dispatcher seam (jump table + arms reference the
        // send-failure marker); presence keeps messages.onSend hookable.
        AnchorSpec {
            id: "ops_chat_submit".into(),
            needle: "ops-chat/src".into(),
            required: false,
            resolve_relocations: false,
        },
    ]
}

pub const SETTINGS_NODE_SIZE: usize = 0xc8;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSettingsSeam {
    pub root_vaddr: u64,
    pub sections_vaddr: u64,
    pub sections_len: u64,
    pub node_size: usize,
    pub predicate_got_vaddr: Option<u64>,
    pub desktop_staff_section_vaddr: Option<u64>,
    /// Ordered staff panel ids: experiments, build overrides, developer options.
    /// Phoenix 2.0.101081 uses `0x15..=0x17`; newer split-layout builds insert
    /// Overlay before them and use `0x16..=0x18`.
    #[serde(default)]
    pub staff_panel_ids: Option<[u8; 3]>,
    /// Developer panel id read from the utility section next to staff-only panels.
    /// Split builds use this panel for the repurposed Themes page; unlike the real
    /// Developer Options panel it is backed by the hookable `set-devmode` renderer.
    #[serde(default)]
    pub developer_panel_id: Option<u8>,
    pub panel_visible_got_vaddr: Option<u64>,
    pub panel_title_got_vaddr: Option<u64>,
    pub shared_string_got_vaddr: Option<u64>,
    pub dev_options_panel_vaddr: Option<u64>,
    pub build_overrides_panel_vaddr: Option<u64>,
    /// PE only: large settings-tree panel reused as the Windows Themes host.
    #[serde(default)]
    pub overlay_panel_vaddr: Option<u64>,
    /// PE only: instruction assigning Overlay's compact navigation child count.
    #[serde(default)]
    pub overlay_nav_len_vaddr: Option<u64>,
    pub plugins_render_got_vaddr: Option<u64>,
    pub themes_render_got_vaddr: Option<u64>,
    /// Jump-table mapper from a `SettingsPanel` enum to its settings-tree panel node id.
    #[serde(default)]
    pub panel_node_mapper: Option<SettingsPanelNodeMapperSeam>,
    /// PE only: direct call to the filter deciding whether a panel id is present/visible
    /// while walking the compact Desktop section byte lists.
    #[serde(default)]
    pub panel_section_filter_call_vaddr: Option<u64>,
    #[serde(default)]
    pub panel_section_filter_fn_vaddr: Option<u64>,
    /// PE only: direct callers of `is_panel_visible`.
    #[serde(default)]
    pub panel_visible_call_vaddrs: Vec<u64>,
    #[serde(default)]
    pub panel_visible_fn_vaddr: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacOSSettingsHookSeam {
    pub desktop_staff_section_vaddr: Option<u64>,
    pub predicate_vtable_slot_vaddr: Option<u64>,
    pub panel_visible_fn_vaddr: Option<u64>,
    pub panel_visible_call_vaddrs: Vec<u64>,
    pub panel_title_fn_vaddr: Option<u64>,
    pub panel_title_call_vaddrs: Vec<u64>,
    pub shared_string_from_static_vaddr: Option<u64>,
    pub code_cave_vaddrs: Vec<u64>,
}

fn macho_const_occurrences(image: &macho::MachOImage<'_>, needle: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    for sec in &image.sections {
        if !(sec.segment == "__TEXT"
            && matches!(sec.name.as_str(), "__const" | "__cstring" | "__ustring"))
        {
            continue;
        }
        let Some(bytes) = image.section_data(sec) else {
            continue;
        };
        let mut start = 0usize;
        while start + needle.len() <= bytes.len() {
            let Some(rel) = memmem::find(&bytes[start..], needle) else {
                break;
            };
            let at = start + rel;
            out.push(sec.address + at as u64);
            start = at + 1;
        }
    }
    out
}

fn macho_read_string<'a>(
    image: &'a macho::MachOImage<'a>,
    ptr: u64,
    len: usize,
) -> Option<&'a str> {
    if len > 256 {
        return None;
    }
    std::str::from_utf8(image.read_bytes(ptr, len)?).ok()
}

fn macho_desktop_staff_section(image: &macho::MachOImage<'_>) -> Option<u64> {
    for exp_va in macho_const_occurrences(image, b"USER_SETTINGS_EXPERIENCE_SECTION") {
        let mut targets = HashSet::new();
        targets.insert(exp_va);
        for (slot, _) in image.rebases_to_targets(&targets) {
            // macOS DesktopSection layout: key ptr/len at +0x00/+0x08, title at
            // +0x10/+0x18, hash at +0x20, panel ids at +0x30/+0x38.
            if image.rebase_target(slot) != Some(exp_va) {
                continue;
            }
            for step in 1..=6u64 {
                let cand = slot + step * 0x40;
                let key_ptr = image.rebase_target(cand)?;
                let key_len = image.read_u64(cand + 8)? as usize;
                let title_ptr = image.rebase_target(cand + 0x10)?;
                let title_len = image.read_u64(cand + 0x18)? as usize;
                if macho_read_string(image, key_ptr, key_len)
                    == Some("USER_SETTINGS_STAFF_ONLY_SECTION")
                    && macho_read_string(image, title_ptr, title_len) == Some("Staff Only")
                {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn macho_function_references(
    image: &macho::MachOImage<'_>,
    target: u64,
) -> Vec<macho::Arm64Reference> {
    let Some(text) = image.text_section() else {
        return Vec::new();
    };
    let Some(bytes) = image.section_data(text) else {
        return Vec::new();
    };
    let mut targets = HashSet::new();
    targets.insert(target);
    macho::arm64_refs_to_targets(text.address, bytes, &targets)
}

fn macho_predicate_vtable_slot(image: &macho::MachOImage<'_>) -> Option<u64> {
    for root_string in macho_const_occurrences(image, b"$Root") {
        let mut root_strings = HashSet::new();
        root_strings.insert(root_string);
        for (string_slot, _) in image.rebases_to_targets(&root_strings) {
            for reference in macho_function_references(image, string_slot) {
                let Some((fn_start, _)) = image.function_containing(reference.start) else {
                    continue;
                };
                let mut fn_targets = HashSet::new();
                fn_targets.insert(fn_start);
                if let Some((slot, _)) = image.rebases_to_targets(&fn_targets).into_iter().next() {
                    return Some(slot);
                }
            }
        }
    }
    None
}

fn macho_text_bytes<'a>(image: &macho::MachOImage<'a>) -> Option<(u64, &'a [u8])> {
    let text = image.text_section()?;
    Some((text.address, image.section_data(text)?))
}

fn macho_direct_calls_to(image: &macho::MachOImage<'_>, target: u64) -> Vec<u64> {
    let Some((text_va, bytes)) = macho_text_bytes(image) else {
        return Vec::new();
    };
    macho::arm64_direct_branches_to_target(text_va, bytes, target)
        .into_iter()
        .filter(|pc| {
            // Keep BL call sites, not tail-branch sites inside the target's own switch.
            let Some(bytes) = image.read_bytes(*pc, 4) else {
                return false;
            };
            u32::from_le_bytes(bytes.try_into().unwrap()) & 0xfc00_0000 == 0x9400_0000
        })
        .collect()
}

fn macho_code_caves(image: &macho::MachOImage<'_>) -> Vec<u64> {
    let Some((text_va, text)) = macho_text_bytes(image) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for at in (4..text.len().saturating_sub(16)).step_by(4) {
        if text[at..at + 16] != [0u8; 16] {
            continue;
        }
        let previous = u32::from_le_bytes(text[at - 4..at].try_into().unwrap());
        let is_exit = previous == 0xd65f_03c0 || previous & 0xfc00_0000 == 0x1400_0000;
        if is_exit {
            out.push(text_va + at as u64);
        }
    }
    out
}

fn macho_panel_visible(image: &macho::MachOImage<'_>) -> Option<(u64, Vec<u64>)> {
    let (text_va, bytes) = macho_text_bytes(image)?;
    // ubfx x8, x1, #40, #1; and w9, w0, #0xff — the entry sequence of
    // SettingsPanel visibility on arm64 Phoenix.
    let signature = [0x28, 0xa0, 0x68, 0xd3, 0x09, 0x1c, 0x00, 0x12];
    for at in memmem::find_iter(bytes, &signature) {
        if at % 4 != 0 {
            continue;
        }
        let va = text_va + at as u64;
        if image
            .function_containing(va)
            .is_some_and(|(start, _)| start == va)
        {
            return Some((va, macho_direct_calls_to(image, va)));
        }
    }
    None
}

fn macho_panel_title(image: &macho::MachOImage<'_>) -> Option<(u64, Vec<u64>, Option<u64>)> {
    for anchor in macho_const_occurrences(image, b"Developer Options") {
        for reference in macho_function_references(image, anchor) {
            let Some((fn_start, fn_end)) = image.function_containing(reference.start) else {
                continue;
            };
            if fn_end - fn_start > 0x2000 {
                continue;
            }
            let Some((text_va, text)) = macho_text_bytes(image) else {
                continue;
            };
            let body = &text[(fn_start - text_va) as usize..(fn_end - text_va) as usize];
            // The title mapper repeatedly tail-branches to SharedString::from_static
            // after loading a literal pointer and length. Pick the most common direct
            // branch target outside this function.
            let mut counts: HashMap<u64, usize> = HashMap::new();
            for off in (0..body.len().saturating_sub(4)).step_by(4) {
                let insn = u32::from_le_bytes(body[off..off + 4].try_into().unwrap());
                if insn & 0xfc00_0000 != 0x1400_0000 {
                    continue;
                }
                let imm = ((insn & 0x03ff_ffff) << 2) as u64;
                let sign_bit = 1u64 << 27;
                let signed = if imm & sign_bit != 0 {
                    (imm | !0x0fff_ffff) as i64
                } else {
                    imm as i64
                };
                let pc = fn_start + off as u64;
                let target = (pc as i64 + signed) as u64;
                if target < fn_start || target >= fn_end {
                    *counts.entry(target).or_default() += 1;
                }
            }
            let shared = counts
                .into_iter()
                .max_by_key(|(_, count)| *count)
                .map(|(target, _)| target);
            return Some((fn_start, macho_direct_calls_to(image, fn_start), shared));
        }
    }
    None
}

/// Locates arm64 macOS User Settings hooks. Unlike x86 Linux these calls are mostly
/// direct BL instructions or vtable entries, so the seam stores call sites rather than GOT slots.
pub fn locate_macos_settings_hooks_bytes(
    bytes: &[u8],
) -> Result<Option<MacOSSettingsHookSeam>, ScanError> {
    if !macho::MachOImage::is_macho64(bytes) {
        return Ok(None);
    }
    let image = macho::MachOImage::parse(bytes).map_err(ScanError::InvalidElf)?;
    let (panel_visible_fn_vaddr, panel_visible_call_vaddrs) = macho_panel_visible(&image)
        .map(|(va, calls)| (Some(va), calls))
        .unwrap_or((None, Vec::new()));
    let (panel_title_fn_vaddr, panel_title_call_vaddrs, shared_string_from_static_vaddr) =
        macho_panel_title(&image)
            .map(|(va, calls, shared)| (Some(va), calls, shared))
            .unwrap_or((None, Vec::new(), None));
    Ok(Some(MacOSSettingsHookSeam {
        desktop_staff_section_vaddr: macho_desktop_staff_section(&image),
        predicate_vtable_slot_vaddr: macho_predicate_vtable_slot(&image),
        panel_visible_fn_vaddr,
        panel_visible_call_vaddrs,
        panel_title_fn_vaddr,
        panel_title_call_vaddrs,
        shared_string_from_static_vaddr,
        code_cave_vaddrs: macho_code_caves(&image),
    }))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsPanelNodeMapperSeam {
    pub map_fn_vaddr: u64,
    pub map_fn_end_vaddr: u64,
    pub jump_table_vaddr: u64,
}

pub fn locate_user_settings_path(
    path: impl AsRef<Path>,
) -> Result<Option<UserSettingsSeam>, ScanError> {
    let path_ref = path.as_ref();
    let bytes = fs::read(path_ref).map_err(|source| ScanError::Io {
        path: path_ref.display().to_string(),
        source,
    })?;
    locate_user_settings_bytes(&bytes)
}

pub fn locate_user_settings_bytes(bytes: &[u8]) -> Result<Option<UserSettingsSeam>, ScanError> {
    if macho::MachOImage::is_macho64(bytes) {
        let image = macho::MachOImage::parse(bytes).map_err(ScanError::InvalidElf)?;
        return locate_user_settings_macho(&image);
    }
    if matches!(FileKind::parse(bytes), Ok(FileKind::Pe64)) {
        return pe::locate_user_settings_pe(bytes);
    }

    let elf = ElfFile64::<Endianness>::parse(bytes)
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;

    let rodata = elf
        .section_by_name(".rodata")
        .ok_or(ScanError::MissingSection(".rodata"))?;
    let relro = match elf.section_by_name(".data.rel.ro") {
        Some(s) => s,
        None => return Ok(None),
    };

    let ro_bytes = rodata
        .data()
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let ro_va = rodata.address();
    let relro_bytes = relro
        .data()
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let relro_va = relro.address();
    let relro_end = relro_va + relro_bytes.len() as u64;

    let Some(exp_rel) = memmem::find(ro_bytes, b"USER_SETTINGS_EXPERIENCE_SECTION") else {
        return Ok(None);
    };
    let exp_va = ro_va + exp_rel as u64;

    let mut target_set = HashSet::new();
    target_set.insert(exp_va);
    let hits = collect_relative_relocations(&elf, &target_set);

    // Build lookup of R_X86_64_RELATIVE in .data.rel.ro for verifying node strings/pointers
    let endian = elf.endian();
    let mut relro_relocs: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    for section in elf.elf_section_table().iter() {
        if section.sh_type(endian) != SHT_RELA {
            continue;
        }
        if let Ok(Some((relas, _))) = section.rela(endian, elf.data()) {
            for rela in relas {
                if rela.r_type(endian, false) == R_X86_64_RELATIVE {
                    let r_off = rela.r_offset(endian);
                    if r_off >= relro_va && r_off < relro_end {
                        let addend = rela.r_addend(endian);
                        if addend > 0 {
                            relro_relocs.insert(r_off, addend as u64);
                        }
                    }
                }
            }
        }
    }

    let read_u64 = |va: u64| -> Option<u64> {
        if va < relro_va || va + 8 > relro_end {
            return None;
        }
        let off = (va - relro_va) as usize;
        Some(u64::from_le_bytes(
            relro_bytes[off..off + 8].try_into().ok()?,
        ))
    };

    let read_ro_str = |node_va: u64, field_off: u64| -> Option<&str> {
        let ptr = *relro_relocs.get(&(node_va + field_off))?;
        let len = read_u64(node_va + field_off + 8)? as usize;
        if ptr < ro_va || len > 128 {
            return None;
        }
        let start = (ptr - ro_va) as usize;
        let end = start.checked_add(len)?;
        std::str::from_utf8(ro_bytes.get(start..end)?).ok()
    };

    for hit in &hits {
        if hit.slot_vaddr < relro_va + 0x70 || hit.slot_vaddr >= relro_end {
            continue;
        }
        let app_node = hit.slot_vaddr - 0x70;
        if read_ro_str(app_node, 0x40) != Some("app_section") {
            continue;
        }
        if read_u64(app_node + 0xc0) != Some(1) {
            continue;
        }
        // Walk forward up to 16 nodes to locate `$Root` (kind == 0)
        for step in 1..=16u64 {
            let candidate = app_node + step * SETTINGS_NODE_SIZE as u64;
            if read_ro_str(candidate, 0x40) == Some("$Root")
                && read_u64(candidate + 0xc0) == Some(0)
            {
                let Some(&sections_vaddr) = relro_relocs.get(&(candidate + 0x60)) else {
                    continue;
                };
                let Some(sections_len) = read_u64(candidate + 0x68) else {
                    continue;
                };
                if (3..=32).contains(&sections_len) {
                    let predicate_got_vaddr = resolve_predicate_got(
                        &elf,
                        candidate,
                        relro_va,
                        relro_bytes,
                        &relro_relocs,
                    );
                    let desktop_staff_section_vaddr = resolve_desktop_staff_section(
                        &hits,
                        relro_va,
                        relro_end,
                        ro_va,
                        ro_bytes,
                        relro_bytes,
                        &relro_relocs,
                    );
                    let panel_visible_got_vaddr = resolve_panel_visible_got(&elf, candidate);
                    let (panel_title_got_vaddr, shared_string_got_vaddr) =
                        resolve_panel_title_gots(&elf, ro_va, ro_bytes);
                    let (plugins_render_got_vaddr, themes_render_got_vaddr) =
                        resolve_custom_panel_render_gots(&elf, ro_va, ro_bytes);
                    let (build_overrides_panel_vaddr, dev_options_panel_vaddr) = resolve_dev_panels(
                        sections_vaddr,
                        sections_len,
                        relro_va,
                        relro_end,
                        ro_va,
                        ro_bytes,
                        relro_bytes,
                        &relro_relocs,
                    );
                    let staff_panel_ids = desktop_staff_section_vaddr.and_then(|sec| {
                        resolve_staff_panel_ids(
                            sec,
                            relro_va,
                            relro_end,
                            ro_va,
                            ro_bytes,
                            relro_bytes,
                            &relro_relocs,
                        )
                    });
                    let developer_panel_id = desktop_staff_section_vaddr.and_then(|sec| {
                        resolve_developer_panel_id(
                            sec + 0x40,
                            relro_va,
                            relro_end,
                            ro_va,
                            ro_bytes,
                            relro_bytes,
                            &relro_relocs,
                        )
                    });
                    let panel_node_mapper = locate_settings_panel_node_mapper(&elf);
                    return Ok(Some(UserSettingsSeam {
                        root_vaddr: candidate,
                        sections_vaddr,
                        sections_len,
                        node_size: SETTINGS_NODE_SIZE,
                        predicate_got_vaddr,
                        desktop_staff_section_vaddr,
                        staff_panel_ids,
                        developer_panel_id,
                        panel_visible_got_vaddr,
                        panel_title_got_vaddr,
                        shared_string_got_vaddr,
                        dev_options_panel_vaddr,
                        build_overrides_panel_vaddr,
                        overlay_panel_vaddr: None,
                        overlay_nav_len_vaddr: None,
                        plugins_render_got_vaddr,
                        themes_render_got_vaddr,
                        panel_node_mapper,
                        panel_section_filter_call_vaddr: None,
                        panel_section_filter_fn_vaddr: None,
                        panel_visible_call_vaddrs: Vec::new(),
                        panel_visible_fn_vaddr: None,
                    }));
                }
            }
        }
    }

    Ok(None)
}

fn macho_read_rebased_str<'a>(
    image: &macho::MachOImage<'a>,
    node_va: u64,
    field_off: u64,
) -> Option<&'a str> {
    let ptr = image.rebase_target(node_va + field_off)?;
    let len = image.read_u64(node_va + field_off + 8)? as usize;
    if len > 128 {
        return None;
    }
    std::str::from_utf8(image.read_bytes(ptr, len)?).ok()
}

fn resolve_dev_panels_macho(
    image: &macho::MachOImage<'_>,
    sections_vaddr: u64,
    sections_len: u64,
) -> (Option<u64>, Option<u64>) {
    let mut build_panel = None;
    let mut dev_panel = None;
    for i in 0..sections_len {
        let sec_va = sections_vaddr + i * SETTINGS_NODE_SIZE as u64;
        if macho_read_rebased_str(image, sec_va, 0x40) != Some("developer_section") {
            continue;
        }
        let Some(ch_ptr) = image.rebase_target(sec_va + 0x60) else {
            break;
        };
        let Some(ch_len) = image.read_u64(sec_va + 0x68) else {
            break;
        };
        for j in 0..ch_len.min(32) {
            let item_va = ch_ptr + j * SETTINGS_NODE_SIZE as u64;
            match macho_read_rebased_str(image, item_va, 0x40) {
                Some("build_overrides_sidebar_item") => {
                    build_panel = image.rebase_target(item_va + 0x60);
                }
                Some("developer_options_sidebar_item") => {
                    dev_panel = image.rebase_target(item_va + 0x60);
                }
                _ => {}
            }
        }
        break;
    }
    (build_panel, dev_panel)
}

fn resolve_desktop_staff_section_macho(
    image: &macho::MachOImage<'_>,
    exp_hits: &[(u64, u64)],
    data_va: u64,
    data_end: u64,
) -> Option<u64> {
    let read_str_at_slot = |slot_va: u64| -> Option<&str> {
        let ptr = image.rebase_target(slot_va)?;
        let len = image.read_u64(slot_va + 8)? as usize;
        if len > 128 {
            return None;
        }
        std::str::from_utf8(image.read_bytes(ptr, len)?).ok()
    };
    for (slot, _) in exp_hits {
        if *slot < data_va + 8 || *slot + 0x100 > data_end {
            continue;
        }
        let exp_sec = slot - 8;
        if read_str_at_slot(exp_sec + 0x18) != Some("Experience") {
            continue;
        }
        for step in 1..=6u64 {
            let cand = exp_sec + step * 0x40;
            if read_str_at_slot(cand + 0x08) == Some("USER_SETTINGS_STAFF_ONLY_SECTION")
                && read_str_at_slot(cand + 0x18) == Some("Staff Only")
            {
                return Some(cand);
            }
        }
    }
    None
}

fn locate_user_settings_macho(
    image: &macho::MachOImage<'_>,
) -> Result<Option<UserSettingsSeam>, ScanError> {
    let Some(data) = image.segments.iter().find(|seg| seg.name == "__DATA_CONST") else {
        return Ok(None);
    };
    let data_va = data.vmaddr;
    let data_end = data.vmaddr + data.filesize;

    let mut exp_va = None;
    for sec in &image.sections {
        if !(sec.segment == "__TEXT"
            && matches!(sec.name.as_str(), "__const" | "__cstring" | "__ustring"))
        {
            continue;
        }
        let Some(bytes) = image.section_data(sec) else {
            continue;
        };
        if let Some(rel) = memmem::find(bytes, b"USER_SETTINGS_EXPERIENCE_SECTION") {
            exp_va = Some(sec.address + rel as u64);
            break;
        }
    }
    let Some(exp_va) = exp_va else {
        return Ok(None);
    };

    let mut targets = HashSet::new();
    targets.insert(exp_va);
    let hits = image.rebases_to_targets(&targets);

    for (slot, _) in &hits {
        if *slot < data_va + 0x70 || *slot >= data_end {
            continue;
        }
        let app_node = slot - 0x70;
        if macho_read_rebased_str(image, app_node, 0x40) != Some("app_section") {
            continue;
        }
        if image.read_u64(app_node + 0xc0) != Some(1) {
            continue;
        }
        for step in 1..=16u64 {
            let candidate = app_node + step * SETTINGS_NODE_SIZE as u64;
            if macho_read_rebased_str(image, candidate, 0x40) == Some("$Root")
                && image.read_u64(candidate + 0xc0) == Some(0)
            {
                let Some(sections_vaddr) = image.rebase_target(candidate + 0x60) else {
                    continue;
                };
                let Some(sections_len) = image.read_u64(candidate + 0x68) else {
                    continue;
                };
                if (3..=32).contains(&sections_len) {
                    let (build_overrides_panel_vaddr, dev_options_panel_vaddr) =
                        resolve_dev_panels_macho(image, sections_vaddr, sections_len);
                    let desktop_staff_section_vaddr =
                        resolve_desktop_staff_section_macho(image, &hits, data_va, data_end);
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
                        overlay_panel_vaddr: None,
                        overlay_nav_len_vaddr: None,
                        plugins_render_got_vaddr: None,
                        themes_render_got_vaddr: None,
                        panel_node_mapper: None,
                        panel_section_filter_call_vaddr: None,
                        panel_section_filter_fn_vaddr: None,
                        panel_visible_call_vaddrs: Vec::new(),
                        panel_visible_fn_vaddr: None,
                    }));
                }
            }
        }
    }
    Ok(None)
}

/// Locates the jump-table mapper from `SettingsPanel` to the settings-tree panel node id.
/// Phoenix uses the table entry as a dense enum index; unused entries branch to the
/// invalid/default case.
fn locate_settings_panel_node_mapper(
    elf: &ElfFile64<Endianness>,
) -> Option<SettingsPanelNodeMapperSeam> {
    let text = elf.section_by_name(".text")?;
    let rodata = elf.section_by_name(".rodata")?;
    let text_va = text.address();
    let text_bytes = text.data().ok()?;
    let ro_va = rodata.address();
    let ro_bytes = rodata.data().ok()?;
    let starts = eh_frame_starts(elf)?;
    let table_signature = [0x48, 0x63, 0x04, 0x81, 0x48, 0x01, 0xc8];
    let jump_lea = [
        0x0f, 0xb6, 0xc0, 0xbe, 0x0d, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x0d,
    ];

    for anchor_off in memmem::find_iter(ro_bytes, b"family_center_panel") {
        let anchor_va = ro_va + anchor_off as u64;
        for lea_va in lea_refs(text_va, text_bytes, anchor_va) {
            let Some((fn_start, fn_end)) = enclosing_function(&starts, lea_va) else {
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
            let tail_at = disp_at + 4;
            let tail = body.get(tail_at..tail_at + 9)?;
            if tail != [0x48, 0x63, 0x04, 0x81, 0x48, 0x01, 0xc8, 0xff, 0xe0] {
                continue;
            }
            let disp = i32::from_le_bytes(body[disp_at..disp_at + 4].try_into().ok()?) as i64;
            let jump_table_vaddr = (fn_start + tail_at as u64).wrapping_add_signed(disp);
            return Some(SettingsPanelNodeMapperSeam {
                map_fn_vaddr: fn_start,
                map_fn_end_vaddr: fn_end,
                jump_table_vaddr,
            });
        }
    }
    None
}

/// Walks `$Root -> developer_section` in `.data.rel.ro` to find `build_overrides_panel`
/// and `developer_options_panel` dynamically.

fn resolve_dev_panels(
    sections_vaddr: u64,
    sections_len: u64,
    relro_va: u64,
    relro_end: u64,
    ro_va: u64,
    ro_bytes: &[u8],
    relro_bytes: &[u8],
    relro_relocs: &std::collections::HashMap<u64, u64>,
) -> (Option<u64>, Option<u64>) {
    let read_u64 = |va: u64| -> Option<u64> {
        if va < relro_va || va + 8 > relro_end {
            return None;
        }
        let off = (va - relro_va) as usize;
        Some(u64::from_le_bytes(
            relro_bytes[off..off + 8].try_into().ok()?,
        ))
    };
    let read_node_id = |node_va: u64| -> Option<&str> {
        let ptr = *relro_relocs.get(&(node_va + 0x40))?;
        let len = read_u64(node_va + 0x48)? as usize;
        if ptr < ro_va || len > 128 {
            return None;
        }
        let start = (ptr - ro_va) as usize;
        let end = start.checked_add(len)?;
        std::str::from_utf8(ro_bytes.get(start..end)?).ok()
    };

    let mut build_panel = None;
    let mut dev_panel = None;

    for i in 0..sections_len {
        let sec_va = sections_vaddr + i * SETTINGS_NODE_SIZE as u64;
        if read_node_id(sec_va) != Some("developer_section") {
            continue;
        }
        let Some(&ch_ptr) = relro_relocs.get(&(sec_va + 0x60)) else {
            break;
        };
        let Some(ch_len) = read_u64(sec_va + 0x68) else {
            break;
        };
        for j in 0..ch_len.min(32) {
            let item_va = ch_ptr + j * SETTINGS_NODE_SIZE as u64;
            match read_node_id(item_va) {
                Some("build_overrides_sidebar_item") => {
                    build_panel = relro_relocs.get(&(item_va + 0x60)).copied();
                }
                Some("developer_options_sidebar_item") => {
                    dev_panel = relro_relocs.get(&(item_va + 0x60)).copied();
                }
                _ => {}
            }
        }
        break;
    }

    (build_panel, dev_panel)
}

/// Dynamically locates the `.got` slots for `SettingsPanel::title` and `SharedString::from_static`
/// by tracing the `"Developer Options"` `.rodata` string -> `lea rsi, [rip+..]` in `.text`.
fn resolve_panel_title_gots(
    elf: &ElfFile64<Endianness>,
    ro_va: u64,
    ro_bytes: &[u8],
) -> (Option<u64>, Option<u64>) {
    let Some(got) = elf.section_by_name(".got") else {
        return (None, None);
    };
    let got_va = got.address();
    let got_end = got_va + got.size();
    let Some(text) = elf.section_by_name(".text") else {
        return (None, None);
    };
    let text_va = text.address();
    let Ok(text_bytes) = text.data() else {
        return (None, None);
    };

    let Some(dev_rel) = memmem::find(ro_bytes, b"Developer Options") else {
        return (None, None);
    };
    let dev_va = ro_va + dev_rel as u64;

    // Find `48 8d 35 <disp32>` (lea rsi, [rip+disp32]) loading "Developer Options"
    let finder = memmem::Finder::new(&[0x48, 0x8d, 0x35]);
    for pos in finder.find_iter(text_bytes) {
        if pos + 24 > text_bytes.len() {
            continue;
        }
        let disp = i32::from_le_bytes(text_bytes[pos + 3..pos + 7].try_into().unwrap());
        let rip = text_va + pos as u64 + 7;
        if (rip as i64 + disp as i64) as u64 != dev_va {
            continue;
        }
        // Expect `call [rip+disp32]` (`ff 15`) within 20 bytes -> SharedString::from_static GOT slot
        let mut ss_got = None;
        for d in 7..18usize {
            if text_bytes[pos + d..pos + d + 2] == [0xff, 0x15] {
                let c_disp =
                    i32::from_le_bytes(text_bytes[pos + d + 2..pos + d + 6].try_into().unwrap());
                let c_rip = text_va + (pos + d + 6) as u64;
                let cand = (c_rip as i64 + c_disp as i64) as u64;
                if cand >= got_va && cand < got_end {
                    ss_got = Some(cand);
                    break;
                }
            }
        }
        // Scan backwards up to 0x1000 bytes for function prologue `53 48 83 ec 20` (push rbx; sub rsp, 0x20)
        let back_start = pos.saturating_sub(0x1000);
        let mut title_got = None;
        if let Some(p) = memmem::rfind(
            &text_bytes[back_start..pos],
            &[0x53, 0x48, 0x83, 0xec, 0x20],
        ) {
            let fn_va = text_va + (back_start + p) as u64;
            let mut set = HashSet::new();
            set.insert(fn_va);
            for hit in collect_relative_relocations(elf, &set) {
                if hit.slot_vaddr >= got_va && hit.slot_vaddr < got_end {
                    title_got = Some(hit.slot_vaddr);
                    break;
                }
            }
        }
        return (title_got, ss_got);
    }
    (None, None)
}

/// Dynamically locates the `.got` calls exclusively triggered when rendering the right-hand
/// `Build Overrides` and `Developer Options` panels (relabelled as Plugins and Themes;
/// their numeric panel ids are build-dependent) by tracing `.rodata` strings into `.text`.
fn resolve_custom_panel_render_gots(
    elf: &ElfFile64<Endianness>,
    ro_va: u64,
    ro_bytes: &[u8],
) -> (Option<u64>, Option<u64>) {
    let Some(got) = elf.section_by_name(".got") else {
        return (None, None);
    };
    let got_va = got.address();
    let got_end = got_va + got.size();
    let Some(text) = elf.section_by_name(".text") else {
        return (None, None);
    };
    let text_va = text.address();
    let Ok(text_bytes) = text.data() else {
        return (None, None);
    };

    let build_va = memmem::find(ro_bytes, b"Build Overrides").map(|o| ro_va + o as u64);
    let prem_va = memmem::find(ro_bytes, b"Premium Type Override").map(|o| ro_va + o as u64);

    let mut plugins_got = None;
    let mut themes_got = None;

    if let Some(target_va) = build_va {
        // Look for `48 8d 35 <disp32>` (lea rsi, [rip+disp32]) followed shortly by `ff 15 <disp32>`
        let mut cursor = 0usize;
        while let Some(rel) = memmem::find(&text_bytes[cursor..], &[0x48, 0x8d, 0x35]) {
            let pos = cursor + rel;
            cursor = pos + 3;
            if pos + 7 > text_bytes.len() {
                break;
            }
            let disp = i32::from_le_bytes(text_bytes[pos + 3..pos + 7].try_into().unwrap()) as i64;
            if (text_va + pos as u64 + 7).wrapping_add_signed(disp) != target_va {
                continue;
            }
            // Distinguish the Build Overrides panel render (has `6a 0f 5a` = push 0xf; pop rdx)
            let scan_end = (pos + 32).min(text_bytes.len());
            if let Some(cpos) = memmem::find(&text_bytes[pos + 7..scan_end], &[0xff, 0x15]) {
                let abs = pos + 7 + cpos;
                if abs + 6 <= text_bytes.len() {
                    let cdisp =
                        i32::from_le_bytes(text_bytes[abs + 2..abs + 6].try_into().unwrap()) as i64;
                    let cand = (text_va + abs as u64 + 6).wrapping_add_signed(cdisp);
                    if cand >= got_va && cand < got_end {
                        plugins_got = Some(cand);
                        break;
                    }
                }
            }
        }
    }

    if let Some(target_va) = prem_va {
        // Look for `48 8d 15 <disp32>` (lea rdx, [rip+disp32]) -> scan forward ~32 bytes for `ff 15`
        let mut cursor = 0usize;
        while let Some(rel) = memmem::find(&text_bytes[cursor..], &[0x48, 0x8d, 0x15]) {
            let pos = cursor + rel;
            cursor = pos + 3;
            if pos + 7 > text_bytes.len() {
                break;
            }
            let disp = i32::from_le_bytes(text_bytes[pos + 3..pos + 7].try_into().unwrap()) as i64;
            if (text_va + pos as u64 + 7).wrapping_add_signed(disp) != target_va {
                continue;
            }
            let scan_end = (pos + 32).min(text_bytes.len());
            if let Some(cpos) = memmem::find(&text_bytes[pos + 7..scan_end], &[0xff, 0x15]) {
                let abs = pos + 7 + cpos;
                if abs + 6 <= text_bytes.len() {
                    let cdisp =
                        i32::from_le_bytes(text_bytes[abs + 2..abs + 6].try_into().unwrap()) as i64;
                    let cand = (text_va + abs as u64 + 6).wrapping_add_signed(cdisp);
                    if cand >= got_va && cand < got_end {
                        themes_got = Some(cand);
                        break;
                    }
                }
            }
        }
    }

    (plugins_got, themes_got)
}

/// Dynamically locates the Desktop `USER_SETTINGS_STAFF_ONLY_SECTION` entry (`0x40`-byte stride)
/// relative to `USER_SETTINGS_EXPERIENCE_SECTION` in `.data.rel.ro`.
fn resolve_desktop_staff_section(
    exp_hits: &[RelocationHit],
    relro_va: u64,
    relro_end: u64,
    ro_va: u64,
    ro_bytes: &[u8],
    relro_bytes: &[u8],
    relro_relocs: &std::collections::HashMap<u64, u64>,
) -> Option<u64> {
    let read_u64 = |va: u64| -> Option<u64> {
        if va < relro_va || va + 8 > relro_end {
            return None;
        }
        let off = (va - relro_va) as usize;
        Some(u64::from_le_bytes(
            relro_bytes[off..off + 8].try_into().ok()?,
        ))
    };
    let read_ro_str = |slot_va: u64| -> Option<&str> {
        let ptr = *relro_relocs.get(&slot_va)?;
        let len = read_u64(slot_va + 8)? as usize;
        if ptr < ro_va || len > 128 {
            return None;
        }
        let start = (ptr - ro_va) as usize;
        let end = start.checked_add(len)?;
        std::str::from_utf8(ro_bytes.get(start..end)?).ok()
    };

    for hit in exp_hits {
        if hit.slot_vaddr < relro_va + 8 || hit.slot_vaddr + 0x100 > relro_end {
            continue;
        }
        let exp_sec = hit.slot_vaddr - 8;
        if read_ro_str(exp_sec + 0x18) != Some("Experience") {
            continue;
        }
        // Walk forward by 0x40-byte DesktopSection stride to find `USER_SETTINGS_STAFF_ONLY_SECTION`
        for step in 1..=6u64 {
            let cand = exp_sec + step * 0x40;
            if read_ro_str(cand + 0x08) == Some("USER_SETTINGS_STAFF_ONLY_SECTION")
                && read_ro_str(cand + 0x18) == Some("Staff Only")
            {
                return Some(cand);
            }
        }
    }
    None
}

/// Reads the ordered panel byte list stored in the Desktop staff section metadata.
/// The list is the authoritative input passed to the panel-visibility predicate and
/// differs by one between the monolithic and split-layout Phoenix builds.
/// Reads the first panel byte stored in the Desktop utility section metadata.
/// That entry is the regular Developer panel and uses the hookable `set-devmode`
/// renderer, unlike the Developer Options panel in the staff-only section.
fn resolve_developer_panel_id(
    section_vaddr: u64,
    relro_va: u64,
    relro_end: u64,
    ro_va: u64,
    ro_bytes: &[u8],
    relro_bytes: &[u8],
    relro_relocs: &std::collections::HashMap<u64, u64>,
) -> Option<u8> {
    let read_u64 = |va: u64| -> Option<u64> {
        if va < relro_va || va + 8 > relro_end {
            return None;
        }
        let off = (va - relro_va) as usize;
        Some(u64::from_le_bytes(
            relro_bytes.get(off..off + 8)?.try_into().ok()?,
        ))
    };
    let ptr = *relro_relocs.get(&(section_vaddr + 0x30))?;
    let len = read_u64(section_vaddr + 0x38)? as usize;
    if len != 2 || ptr < ro_va {
        return None;
    }
    let start = (ptr - ro_va) as usize;
    let id = *ro_bytes.get(start)?;
    ((0x09..=0x1e).contains(&id)).then_some(id)
}

fn resolve_staff_panel_ids(
    section_vaddr: u64,
    relro_va: u64,
    relro_end: u64,
    ro_va: u64,
    ro_bytes: &[u8],
    relro_bytes: &[u8],
    relro_relocs: &std::collections::HashMap<u64, u64>,
) -> Option<[u8; 3]> {
    let read_u64 = |va: u64| -> Option<u64> {
        if va < relro_va || va + 8 > relro_end {
            return None;
        }
        let off = (va - relro_va) as usize;
        Some(u64::from_le_bytes(
            relro_bytes.get(off..off + 8)?.try_into().ok()?,
        ))
    };
    let ptr = *relro_relocs.get(&(section_vaddr + 0x30))?;
    let len = read_u64(section_vaddr + 0x38)? as usize;
    if len != 3 || ptr < ro_va {
        return None;
    }
    let start = (ptr - ro_va) as usize;
    let bytes = ro_bytes.get(start..start + len)?;
    let ids = [bytes[0], bytes[1], bytes[2]];
    (ids.iter().all(|id| (0x09..=0x1e).contains(id))).then_some(ids)
}

/// Dynamically locates the `.got` slot of `is_panel_visible(panel: u8, flags: u64) -> bool`
/// by finding the `mov rdi, [rip+..]` loading `$Root`'s `.got` slot followed within 48 bytes
/// by `call [rip+..]` into `.got`.
fn resolve_panel_visible_got(elf: &ElfFile64<Endianness>, root_vaddr: u64) -> Option<u64> {
    let got = elf.section_by_name(".got")?;
    let got_va = got.address();
    let got_end = got_va + got.size();
    let text = elf.section_by_name(".text")?;
    let text_va = text.address();
    let text_bytes = text.data().ok()?;

    let mut target_set = HashSet::new();
    target_set.insert(root_vaddr);
    let root_got_slots: Vec<u64> = collect_relative_relocations(elf, &target_set)
        .into_iter()
        .filter(|h| h.slot_vaddr >= got_va && h.slot_vaddr < got_end)
        .map(|h| h.slot_vaddr)
        .collect();
    if root_got_slots.is_empty() {
        return None;
    }

    // Search for `48 8b 3d <disp32>` (mov rdi, [rip+disp32]) loading `$Root` GOT slot
    let finder = memmem::Finder::new(&[0x48, 0x8b, 0x3d]);
    for pos in finder.find_iter(text_bytes) {
        if pos + 48 > text_bytes.len() {
            continue;
        }
        let disp = i32::from_le_bytes(text_bytes[pos + 3..pos + 7].try_into().ok()?);
        let rip = text_va + pos as u64 + 7;
        let loaded = (rip as i64 + disp as i64) as u64;
        if !root_got_slots.contains(&loaded) {
            continue;
        }
        // Scan forward up to 48 bytes for `ff 15 <disp32>` (call [rip+disp32]) into `.got`
        for delta in 7..42usize {
            if text_bytes[pos + delta..pos + delta + 2] == [0xff, 0x15] {
                let c_disp = i32::from_le_bytes(
                    text_bytes[pos + delta + 2..pos + delta + 6]
                        .try_into()
                        .ok()?,
                );
                let c_rip = text_va + (pos + delta + 6) as u64;
                let got_target = (c_rip as i64 + c_disp as i64) as u64;
                if got_target >= got_va && got_target < got_end {
                    return Some(got_target);
                }
            }
        }
    }
    None
}

/// Dynamically resolves the `.got` slot for the Desktop User Settings node visibility predicate
/// by tracing: `$Root` -> `.got` slot -> `mov rsi, [rip+..]` + `lea rcx, [rip+..]` (vtable) ->
/// `vtable[+0x28]` thunk -> `jmp [rip+..]` (`.got` slot). Zero hardcoded offsets.
fn resolve_predicate_got(
    elf: &ElfFile64<Endianness>,
    root_vaddr: u64,
    relro_va: u64,
    relro_bytes: &[u8],
    relro_relocs: &std::collections::HashMap<u64, u64>,
) -> Option<u64> {
    let got = elf.section_by_name(".got")?;
    let got_va = got.address();
    let got_end = got_va + got.size();
    let text = elf.section_by_name(".text")?;
    let text_va = text.address();
    let text_bytes = text.data().ok()?;
    let relro_end = relro_va + relro_bytes.len() as u64;

    // 1. Find `.got` slot holding `root_vaddr` via R_X86_64_RELATIVE
    let mut root_got_slots = Vec::new();
    let mut target_set = HashSet::new();
    target_set.insert(root_vaddr);
    for hit in collect_relative_relocations(elf, &target_set) {
        if hit.slot_vaddr >= got_va && hit.slot_vaddr < got_end {
            root_got_slots.push(hit.slot_vaddr);
        }
    }
    if root_got_slots.is_empty() {
        return None;
    }

    // 2. Scan `.text` for `48 8b 35 <disp32>` (mov rsi, [rip+disp32]) loading a `$Root` GOT slot,
    //    immediately followed by `48 8d 0d <disp32>` (lea rcx, [rip+disp32]) pointing into `.data.rel.ro`.
    let finder = memmem::Finder::new(&[0x48, 0x8b, 0x35]);
    for pos in finder.find_iter(text_bytes) {
        if pos + 14 > text_bytes.len() {
            continue;
        }
        let disp = i32::from_le_bytes(text_bytes[pos + 3..pos + 7].try_into().ok()?);
        let rip = text_va + pos as u64 + 7;
        let loaded = (rip as i64 + disp as i64) as u64;
        if !root_got_slots.contains(&loaded) {
            continue;
        }
        // Expect `48 8d 0d <disp32>` (lea rcx, [rip+disp32]) right after
        if text_bytes[pos + 7..pos + 10] != [0x48, 0x8d, 0x0d] {
            continue;
        }
        let vt_disp = i32::from_le_bytes(text_bytes[pos + 10..pos + 14].try_into().ok()?);
        let vt_rip = text_va + pos as u64 + 14;
        let vtable_va = (vt_rip as i64 + vt_disp as i64) as u64;
        if vtable_va < relro_va || vtable_va + 0x30 > relro_end {
            continue;
        }
        // 3. Read `vtable + 0x28` (Fn::call thunk)
        let Some(&thunk_va) = relro_relocs.get(&(vtable_va + 0x28)) else {
            continue;
        };
        if thunk_va < text_va || thunk_va + 16 > text_va + text_bytes.len() as u64 {
            continue;
        }
        let t_off = (thunk_va - text_va) as usize;
        // Expect `48 8b 3f` (mov rdi, [rdi]) then `ff 25 <disp32>` (jmp [rip+disp32])
        if text_bytes[t_off..t_off + 5] == [0x48, 0x8b, 0x3f, 0xff, 0x25] {
            let g_disp = i32::from_le_bytes(text_bytes[t_off + 5..t_off + 9].try_into().ok()?);
            let g_rip = thunk_va + 9;
            let pred_got = (g_rip as i64 + g_disp as i64) as u64;
            if pred_got >= got_va && pred_got < got_end {
                return Some(pred_got);
            }
        }
    }
    None
}

pub fn inspect_elf_path(
    path: impl AsRef<Path>,
    specs: &[AnchorSpec],
) -> Result<BinaryCheckReport, ScanError> {
    let path_ref = path.as_ref();
    let bytes = fs::read(path_ref).map_err(|source| ScanError::Io {
        path: path_ref.display().to_string(),
        source,
    })?;
    inspect_elf_bytes(&path_ref.display().to_string(), &bytes, specs)
}

pub fn inspect_binary_path(
    path: impl AsRef<Path>,
    specs: &[AnchorSpec],
) -> Result<BinaryCheckReport, ScanError> {
    let path_ref = path.as_ref();
    let bytes = fs::read(path_ref).map_err(|source| ScanError::Io {
        path: path_ref.display().to_string(),
        source,
    })?;
    inspect_binary_bytes(&path_ref.display().to_string(), &bytes, specs)
}

pub fn inspect_binary_bytes(
    label: &str,
    bytes: &[u8],
    specs: &[AnchorSpec],
) -> Result<BinaryCheckReport, ScanError> {
    if matches!(FileKind::parse(bytes), Ok(FileKind::Pe64)) {
        return pe::inspect_pe_bytes(label, bytes, specs);
    }
    inspect_elf_bytes(label, bytes, specs)
}

pub fn inspect_elf_bytes(
    label: &str,
    bytes: &[u8],
    specs: &[AnchorSpec],
) -> Result<BinaryCheckReport, ScanError> {
    if macho::MachOImage::is_macho64(bytes) {
        return inspect_macho_bytes(label, bytes, specs);
    }
    let elf = ElfFile64::<Endianness>::parse(bytes)
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;

    let arch = match elf.architecture() {
        Architecture::X86_64 => "x86_64".to_string(),
        Architecture::Aarch64 => "aarch64".to_string(),
        other => format!("{other:?}"),
    };

    let header: &FileHeader64<Endianness> = elf.elf_header();
    let is_pie = header.e_type(elf.endian()) == object::elf::ET_DYN;

    let tracked = [".text", ".rodata", ".eh_frame", ".rela.dyn", ".dynamic"];
    let mut sections = Vec::new();
    for name in tracked {
        if let Some(sec) = elf.section_by_name(name) {
            let (offset, _) = sec.file_range().unwrap_or((0, 0));
            sections.push(SectionSummary {
                name: name.to_string(),
                address: sec.address(),
                offset,
                size: sec.size(),
            });
        }
    }

    let rodata = elf
        .section_by_name(".rodata")
        .ok_or(ScanError::MissingSection(".rodata"))?;
    let rodata_bytes = rodata
        .data()
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let (rodata_file_off, _) = rodata.file_range().unwrap_or((0, 0));
    let rodata_vaddr = rodata.address();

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
        let reloc_hits = collect_relative_relocations(&elf, &wanted_targets);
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

fn inspect_macho_bytes(
    label: &str,
    bytes: &[u8],
    specs: &[AnchorSpec],
) -> Result<BinaryCheckReport, ScanError> {
    let image = macho::MachOImage::parse(bytes).map_err(ScanError::InvalidElf)?;
    let arch = match image.cpu_type {
        0x0100_000c => "aarch64".to_string(),
        0x0100_0007 => "x86_64".to_string(),
        other => format!("macho-cpu-0x{other:x}"),
    };
    let mut sections = Vec::new();
    for sec in &image.sections {
        if matches!(
            (sec.segment.as_str(), sec.name.as_str()),
            ("__TEXT", "__text")
                | ("__TEXT", "__const")
                | ("__TEXT", "__cstring")
                | ("__DATA_CONST", "__const")
                | ("__DATA_CONST", "__got")
                | ("__DATA", "__data")
        ) {
            sections.push(SectionSummary {
                name: format!("{},{}", sec.segment, sec.name),
                address: sec.address,
                offset: sec.offset,
                size: sec.size,
            });
        }
    }

    let constant_sections: Vec<_> = image
        .sections
        .iter()
        .filter(|sec| {
            (sec.segment == "__TEXT"
                && matches!(sec.name.as_str(), "__const" | "__cstring" | "__ustring"))
                || sec.segment == "__DATA_CONST"
        })
        .collect();

    let mut anchors = Vec::with_capacity(specs.len());
    let mut wanted_targets = HashSet::new();
    for spec in specs {
        let finder = memmem::Finder::new(spec.needle.as_bytes());
        let mut hits = Vec::new();
        for sec in &constant_sections {
            let Some(data) = image.section_data(sec) else {
                continue;
            };
            for rel in finder.find_iter(data) {
                let vaddr = sec.address + rel as u64;
                hits.push(AnchorHit {
                    file_offset: sec.offset + rel as u64,
                    vaddr,
                });
                if spec.resolve_relocations {
                    wanted_targets.insert(vaddr);
                }
                if hits.len() >= 16 {
                    break;
                }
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
        let reloc_hits = image.rebases_to_targets(&wanted_targets);
        for anchor in &mut anchors {
            let hit_addrs: HashSet<u64> = anchor.hits.iter().map(|hit| hit.vaddr).collect();
            anchor.relocations = reloc_hits
                .iter()
                .filter(|(_, target)| hit_addrs.contains(target))
                .map(|(slot, target)| RelocationHit {
                    slot_vaddr: *slot,
                    target_vaddr: *target,
                })
                .collect();
        }
    }

    let passed = anchors
        .iter()
        .all(|anchor| !anchor.required || anchor.found);
    Ok(BinaryCheckReport {
        path: label.to_string(),
        arch,
        is_pie: image.is_pie,
        sections,
        anchors,
        passed,
    })
}

fn collect_relative_relocations(
    elf: &ElfFile64<Endianness>,
    targets: &HashSet<u64>,
) -> Vec<RelocationHit> {
    let endian = elf.endian();
    let mut out = Vec::new();
    let sections = elf.elf_section_table();

    for section in sections.iter() {
        if section.sh_type(endian) != SHT_RELA {
            continue;
        }
        let Ok(Some((relas, _))) = section.rela(endian, elf.data()) else {
            continue;
        };
        for rela in relas {
            if rela.r_type(endian, false) != R_X86_64_RELATIVE {
                continue;
            }
            let addend = rela.r_addend(endian);
            if addend < 0 {
                continue;
            }
            let target_vaddr = addend as u64;
            if targets.contains(&target_vaddr) {
                out.push(RelocationHit {
                    slot_vaddr: rela.r_offset(endian),
                    target_vaddr,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_anchors_are_non_empty() {
        let anchors = default_phoenix_anchors();
        assert!(!anchors.is_empty());
        assert!(anchors.iter().any(|a| a.id == "gpui_runtime" && a.required));
    }

    #[test]
    fn rejects_non_elf_bytes() {
        let err = inspect_elf_bytes("fake", b"not an elf", &default_phoenix_anchors()).unwrap_err();
        assert!(matches!(err, ScanError::InvalidElf(_)));
    }
}

/// Seam of the desktop User Settings right-hand page renderer: one function with a
/// jump table over the active `SettingsPanel`, located from the `set-devmode` row of
/// the `Developer Options` page.
#[derive(Debug, Clone, Serialize)]
pub struct PageRenderSeam {
    pub render_fn_vaddr: u64,
    pub render_fn_end_vaddr: u64,
    /// VA of the `rel32` field of the single `call` reaching the renderer.
    pub call_site_rel32_vaddr: u64,
    pub jump_table_vaddr: u64,
    pub active_page_offset: u32,
    pub table_entries: usize,
    /// Handler VA of the `Developer Options` page, used as a known-good reference.
    pub dev_options_handler_vaddr: Option<u64>,
}

pub fn locate_page_render_path(
    path: impl AsRef<Path>,
) -> Result<Option<PageRenderSeam>, ScanError> {
    let path_ref = path.as_ref();
    let bytes = fs::read(path_ref).map_err(|source| ScanError::Io {
        path: path_ref.display().to_string(),
        source,
    })?;
    locate_page_render_bytes(&bytes)
}

/// Sorted `(initial_location, function_start)` table from `.eh_frame_hdr`, which gives
/// exact function bounds without relying on symbols (the binary is stripped).
fn eh_frame_starts(elf: &ElfFile64<Endianness>) -> Option<Vec<u64>> {
    let hdr = elf.section_by_name(".eh_frame_hdr")?;
    let va = hdr.address();
    let data = hdr.data().ok()?;
    if data.len() < 12 || data[0] != 1 {
        return None;
    }
    // `eh_frame_ptr_enc = DW_EH_PE_pcrel|sdata4`, `fde_count_enc = udata4`,
    // `table_enc = DW_EH_PE_datarel|sdata4`.
    if data[1] != 0x1b || data[2] != 0x03 || data[3] != 0x3b {
        return None;
    }
    let count = u32::from_le_bytes(data[8..12].try_into().ok()?) as usize;
    let need = 12 + count * 8;
    if data.len() < need {
        return None;
    }
    let mut starts = Vec::with_capacity(count);
    for i in 0..count {
        let at = 12 + i * 8;
        let loc = i32::from_le_bytes(data[at..at + 4].try_into().ok()?) as i64;
        starts.push(va.wrapping_add_signed(loc));
    }
    starts.sort_unstable();
    Some(starts)
}

fn enclosing_function(starts: &[u64], va: u64) -> Option<(u64, u64)> {
    let idx = starts.partition_point(|&s| s <= va).checked_sub(1)?;
    let start = starts[idx];
    let end = starts.get(idx + 1).copied()?;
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

fn lea_refs_to_targets(text_va: u64, text: &[u8], targets: &HashSet<u64>) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut i = 3usize;
    while i + 4 <= text.len() {
        let disp = i32::from_le_bytes([text[i], text[i + 1], text[i + 2], text[i + 3]]) as i64;
        let target_va = (text_va + i as u64 + 4).wrapping_add_signed(disp);
        if targets.contains(&target_va)
            && (text[i - 3] & 0xfb) == 0x48
            && text[i - 2] == 0x8d
            && (text[i - 1] & 0xc7) == 0x05
        {
            out.push((target_va, text_va + i as u64 - 3));
        }
        i += 1;
    }
    out
}

fn devmode_string_refs(text_va: u64, text: &[u8], ro_va: u64, rodata: &[u8]) -> Vec<(u64, u64)> {
    let targets: HashSet<u64> = memmem::Finder::new(b"set-devmode")
        .find_iter(rodata)
        .map(|off| ro_va + off as u64)
        .collect();
    lea_refs_to_targets(text_va, text, &targets)
}

pub fn locate_page_render_bytes(bytes: &[u8]) -> Result<Option<PageRenderSeam>, ScanError> {
    if matches!(FileKind::parse(bytes), Ok(FileKind::Pe64)) {
        return Ok(None);
    }
    let elf = ElfFile64::<Endianness>::parse(bytes)
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let (Some(text), Some(rodata)) = (elf.section_by_name(".text"), elf.section_by_name(".rodata"))
    else {
        return Ok(None);
    };
    let text_va = text.address();
    let text_bytes = text
        .data()
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let ro_va = rodata.address();
    let ro_bytes = rodata
        .data()
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let Some(starts) = eh_frame_starts(&elf) else {
        return Ok(None);
    };

    let table_signature = [0x48, 0x63, 0x04, 0x81, 0x48, 0x01, 0xc8];
    let functions_with_table = |refs: Vec<(u64, u64)>| {
        let mut functions = Vec::new();
        for (_, lea_va) in refs {
            let Some((fn_start, fn_end)) = enclosing_function(&starts, lea_va) else {
                continue;
            };
            let body = &text_bytes[(fn_start - text_va) as usize..(fn_end - text_va) as usize];
            if memmem::find(body, &table_signature).is_some() {
                functions.push((fn_start, fn_end));
            }
        }
        functions.sort_unstable();
        functions.dedup();
        functions
    };
    let candidates =
        functions_with_table(devmode_string_refs(text_va, text_bytes, ro_va, ro_bytes));
    let [(fn_start, fn_end)] = candidates[..] else {
        return Ok(None);
    };

    let body = &text_bytes[(fn_start - text_va) as usize..(fn_end - text_va) as usize];
    // `movzx eax, byte ptr [r15 + disp32]` / `lea rcx, [rip + disp32]` /
    // `movsxd rax, dword ptr [rcx + rax*4]` / `add rax, rcx` / `jmp rax`.
    let Some(sw) = memmem::find(body, &[0x48, 0x63, 0x04, 0x81, 0x48, 0x01, 0xc8]) else {
        return Ok(None);
    };
    let back = &body[sw.saturating_sub(32)..sw];
    let Some(lea_at) = memmem::rfind(back, &[0x48, 0x8d, 0x0d]) else {
        return Ok(None);
    };
    let lea_va = fn_start + (sw.saturating_sub(32) + lea_at) as u64;
    let disp = i32::from_le_bytes(
        body[sw.saturating_sub(32) + lea_at + 3..sw.saturating_sub(32) + lea_at + 7]
            .try_into()
            .unwrap(),
    ) as i64;
    let table_va = (lea_va + 7).wrapping_add_signed(disp);

    let Some(mz_at) = memmem::rfind(back, &[0x41, 0x0f, 0xb6, 0x87]) else {
        return Ok(None);
    };
    let active_page_offset = u32::from_le_bytes(
        body[sw.saturating_sub(32) + mz_at + 4..sw.saturating_sub(32) + mz_at + 8]
            .try_into()
            .unwrap(),
    );

    // The table lives in `.rodata`; every entry must resolve back into this function.
    if table_va < ro_va || table_va >= ro_va + ro_bytes.len() as u64 {
        return Ok(None);
    }
    let tbl_off = (table_va - ro_va) as usize;
    let mut handlers = Vec::new();
    while tbl_off + handlers.len() * 4 + 4 <= ro_bytes.len() {
        let at = tbl_off + handlers.len() * 4;
        let d = i32::from_le_bytes(ro_bytes[at..at + 4].try_into().unwrap()) as i64;
        let target = table_va.wrapping_add_signed(d);
        if target < fn_start || target >= fn_end {
            break;
        }
        handlers.push(target);
    }
    if handlers.len() < 0x18 {
        return Ok(None);
    }

    // `call rel32` sites reaching the renderer.
    let mut call_sites = Vec::new();
    let mut i = 0usize;
    while i + 5 <= text_bytes.len() {
        if text_bytes[i] == 0xe8 {
            let d = i32::from_le_bytes(text_bytes[i + 1..i + 5].try_into().unwrap()) as i64;
            if (text_va + i as u64 + 5).wrapping_add_signed(d) == fn_start {
                call_sites.push(text_va + i as u64 + 1);
            }
        }
        i += 1;
    }
    let [call_site_rel32_vaddr] = call_sites[..] else {
        return Ok(None);
    };

    Ok(Some(PageRenderSeam {
        render_fn_vaddr: fn_start,
        render_fn_end_vaddr: fn_end,
        call_site_rel32_vaddr,
        jump_table_vaddr: table_va,
        active_page_offset,
        table_entries: handlers.len(),
        dev_options_handler_vaddr: handlers.get(0x10).copied(),
    }))
}

/// Calling convention of one split User Settings panel renderer, recovered from its
/// prologue, the registers it preserves before the first call, and its normal epilogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SettingsPanelRendererAbi {
    /// `(out, state, cx) -> out`; the large hosted result is written to `out`.
    SretStateCx,
    /// `(out, state) -> out`; the large hosted result is written to `out`.
    SretState,
    /// `(view, cx) -> element`; the result is a computed pointer-sized element handle.
    ViewCxToElement,
    /// `(out, panel) -> out`; the panel title is written to `out`.
    PanelTitle,
}

/// One split User Settings panel renderer on Phoenix builds that no longer use the
/// monolithic jump-table renderer. The function is reached through a relocated `.got` slot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsPanelRendererSeam {
    pub render_fn_vaddr: u64,
    pub render_fn_end_vaddr: u64,
    pub render_got_vaddr: u64,
    pub abi: SettingsPanelRendererAbi,
    /// `ViewCxToElement` only: GOT slot of the settings-page wrapper helper.
    #[serde(default)]
    pub view_page_wrapper_got: Option<u64>,
    /// `ViewCxToElement` only: GOT slot of the final `IntoElement`/type-erasure conversion.
    #[serde(default)]
    pub view_output_conversion_got: Option<u64>,
    /// `ViewCxToElement` only: GOT slot of the pointer-based `div()` constructor.
    #[serde(default)]
    pub view_div_new_got: Option<u64>,
    /// `ViewCxToElement` only: GOT slot of pointer-based `Div::id`.
    #[serde(default)]
    pub view_div_id_got: Option<u64>,
    /// `ViewCxToElement` only: GOT slots of pointer-based `Div::flex` and `Div::flex_col`.
    #[serde(default)]
    pub view_div_flex_got: Option<u64>,
    #[serde(default)]
    pub view_div_flex_col_got: Option<u64>,
    /// `ViewCxToElement` only: GOT slot of pointer-based `Div::child` for element handles.
    #[serde(default)]
    pub view_div_child_element_got: Option<u64>,
    /// `ViewCxToElement` only: pointer-based `Div::child` specialization for `AnyElement`.
    #[serde(default)]
    pub view_div_child_any_vaddr: Option<u64>,
    /// `ViewCxToElement` only: GOT slot of the view-state lookup used by the renderer prologue.
    #[serde(default)]
    pub view_state_got: Option<u64>,
    /// `ViewCxToElement` only: conversion from `SharedString` to its text element object/vtable pair.
    #[serde(default)]
    pub view_shared_string_element_vaddr: Option<u64>,
    /// `ViewCxToElement` only: constructor for a pointer-view text element from a `SharedString`.
    #[serde(default)]
    pub view_text_element_vaddr: Option<u64>,
    /// `ViewCxToElement` only: pointer-view `Div::child` specialization for `SharedString`.
    #[serde(default)]
    pub view_div_child_shared_string_vaddr: Option<u64>,
    /// `ViewCxToElement` only: pointer-view `size_full` style method.
    #[serde(default)]
    pub view_size_full_vaddr: Option<u64>,
    /// `ViewCxToElement` only: pointer-view custom pixel vertical-gap method.
    #[serde(default)]
    pub view_gap_px_vaddr: Option<u64>,
    /// `ViewCxToElement` only: pointer-view custom pixel padding method.
    #[serde(default)]
    pub view_padding_px_vaddr: Option<u64>,
    /// `ViewCxToElement` only: relocated slot of the settings action listener that
    /// follows the renderer in `.text`.
    #[serde(default)]
    pub settings_action_handler_got: Option<u64>,
    /// Optional conditional-branch byte which must become an unconditional jump so the
    /// repurposed renderer is always invoked. Only used for hidden panel renderers.
    #[serde(default)]
    pub force_renderer_call_patch_vaddr: Option<u64>,
    /// PE only: direct `call rel32` sites that invoke this renderer.
    #[serde(default)]
    pub call_site_vaddrs: Vec<u64>,
    /// PE only: `lea` instruction that materializes the renderer function pointer.
    #[serde(default)]
    pub accessor_lea_vaddr: Option<u64>,
    /// PE only: direct-call sites of the settings action handler after the renderer.
    #[serde(default)]
    pub settings_action_handler_call_sites: Vec<u64>,
}

/// The staff panels repurposed by the loader on split-renderer Phoenix builds,
/// plus the unused Party Mode panel repurposed for Backup & Restore.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsPanelRenderersSeam {
    pub experiments: SettingsPanelRendererSeam,
    pub build_overrides: SettingsPanelRendererSeam,
    pub developer_options: SettingsPanelRendererSeam,
    /// Hidden Party Mode renderer. Its panel is unused on Phoenix desktop builds.
    #[serde(default)]
    pub party_mode: Option<SettingsPanelRendererSeam>,
    /// PE only: Overlay settings renderer, repurposed as a live host for Themes.
    #[serde(default)]
    pub overlay: Option<SettingsPanelRendererSeam>,
    #[serde(default)]
    pub subscriptions: Option<SettingsPanelRendererSeam>,
    #[serde(default)]
    pub registered_games: Option<SettingsPanelRendererSeam>,
    #[serde(default)]
    pub billing: Option<SettingsPanelRendererSeam>,
    /// Jump-table mapper from `SettingsPanel` to its displayed title.
    pub panel_title: Option<SettingsPanelRendererSeam>,
    /// Shared `mov r13d,2; mov r15d,2` block that sizes the nested-row Vec of the
    /// two-row settings subnavs (connections, registered games, billing). The loader
    /// rewrites it so only connections keeps its rows; the two donor panels reused as
    /// Changelog and Cloud render without their native nested rows.
    #[serde(default)]
    pub subnav_len_patch_vaddr: Option<u64>,
}

fn locate_settings_panel_renderer(
    elf: &ElfFile64<Endianness>,
    starts: &[u64],
    text_va: u64,
    text_bytes: &[u8],
    ro_va: u64,
    ro_bytes: &[u8],
    anchor: &[u8],
    abi: SettingsPanelRendererAbi,
) -> Option<SettingsPanelRendererSeam> {
    let got = elf.section_by_name(".got")?;
    let got_va = got.address();
    let got_end = got_va + got.size();
    let anchor_va = ro_va + memmem::find(ro_bytes, anchor)? as u64;
    let table_signature = [0x48, 0x63, 0x04, 0x81, 0x48, 0x01, 0xc8];

    let mut candidates = Vec::new();
    for lea_va in lea_refs(text_va, text_bytes, anchor_va) {
        let Some((fn_start, fn_end)) = enclosing_function(starts, lea_va) else {
            continue;
        };
        let body = &text_bytes[(fn_start - text_va) as usize..(fn_end - text_va) as usize];
        // `SettingsPanel::title` is a small jump-table mapper and also references the
        // human-readable panel names; it is not the right-hand panel renderer.
        if fn_end - fn_start < 0x2000 && memmem::find(body, &table_signature).is_some() {
            continue;
        }
        candidates.push((fn_start, fn_end));
    }
    candidates.sort_unstable();
    candidates.dedup();
    let targets: HashSet<u64> = candidates.iter().map(|&(start, _)| start).collect();
    for hit in collect_relative_relocations(elf, &targets) {
        if hit.slot_vaddr < got_va || hit.slot_vaddr >= got_end {
            continue;
        }
        if let Some(&(render_fn_vaddr, render_fn_end_vaddr)) = candidates
            .iter()
            .find(|&&(start, _)| start == hit.target_vaddr)
        {
            return Some(SettingsPanelRendererSeam {
                render_fn_vaddr,
                render_fn_end_vaddr,
                render_got_vaddr: hit.slot_vaddr,
                abi,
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
                call_site_vaddrs: Vec::new(),
                accessor_lea_vaddr: None,
                settings_action_handler_call_sites: Vec::new(),
            });
        }
    }
    None
}

fn locate_settings_panel_title(
    elf: &ElfFile64<Endianness>,
    starts: &[u64],
    text_va: u64,
    text_bytes: &[u8],
    ro_va: u64,
    ro_bytes: &[u8],
) -> Option<SettingsPanelRendererSeam> {
    let got = elf.section_by_name(".got")?;
    let got_va = got.address();
    let got_end = got_va + got.size();
    let table_signature = [0x48, 0x63, 0x04, 0x81, 0x48, 0x01, 0xc8];

    let mut candidates = Vec::new();
    for anchor_off in memmem::find_iter(ro_bytes, b"DESKTOP_EXPERIMENTS") {
        let anchor_va = ro_va + anchor_off as u64;
        for lea_va in lea_refs(text_va, text_bytes, anchor_va) {
            let Some((fn_start, fn_end)) = enclosing_function(starts, lea_va) else {
                continue;
            };
            let body = &text_bytes[(fn_start - text_va) as usize..(fn_end - text_va) as usize];
            if memmem::find(body, &table_signature).is_some() {
                candidates.push((fn_start, fn_end));
            }
        }
    }
    candidates.sort_unstable();
    candidates.dedup();

    let targets: HashSet<u64> = candidates.iter().map(|&(start, _)| start).collect();
    for hit in collect_relative_relocations(elf, &targets) {
        if hit.slot_vaddr < got_va || hit.slot_vaddr >= got_end {
            continue;
        }
        if let Some(&(render_fn_vaddr, render_fn_end_vaddr)) = candidates
            .iter()
            .find(|&&(start, _)| start == hit.target_vaddr)
        {
            return Some(SettingsPanelRendererSeam {
                render_fn_vaddr,
                render_fn_end_vaddr,
                render_got_vaddr: hit.slot_vaddr,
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
                call_site_vaddrs: Vec::new(),
                accessor_lea_vaddr: None,
                settings_action_handler_call_sites: Vec::new(),
            });
        }
    }
    None
}

/// Indirect-call instruction VAs targeting one specific GOT slot.
fn indirect_calls_to_slot(base_va: u64, body: &[u8], wanted_slot: u64) -> Vec<u64> {
    memmem::find_iter(body, &[0xff, 0x15])
        .filter_map(|i| {
            let d = i32::from_le_bytes(body.get(i + 2..i + 6)?.try_into().ok()?) as i64;
            let insn = base_va + i as u64;
            ((insn + 6).wrapping_add_signed(d) == wanted_slot).then_some(insn)
        })
        .collect()
}

/// GOT slot of the first indirect call following `prefix` in a view renderer body.
fn view_pattern_got(base_va: u64, body: &[u8], prefix: &[u8]) -> Option<u64> {
    let pos = memmem::find(body, prefix)?;
    let call = pos + prefix.len();
    if body.get(call..call + 2)? != [0xff, 0x15] {
        return None;
    }
    let disp = i32::from_le_bytes(body[call + 2..call + 6].try_into().ok()?) as i64;
    Some((base_va + call as u64 + 6).wrapping_add_signed(disp))
}

/// GOT slot of the final `mov rdi, rax; call [rip+...]; mov rbx, rax` conversion in a
/// `ViewCxToElement` renderer.
fn view_conversion_got(base_va: u64, body: &[u8]) -> Option<u64> {
    let mut found = None;
    for pos in 0..body.len().saturating_sub(12) {
        if body[pos..pos + 3] == [0x48, 0x89, 0xc7]
            && body[pos + 3..pos + 5] == [0xff, 0x15]
            && body[pos + 9..pos + 12] == [0x48, 0x89, 0xc3]
        {
            let disp = i32::from_le_bytes(body[pos + 5..pos + 9].try_into().ok()?) as i64;
            found = Some((base_va + pos as u64 + 9).wrapping_add_signed(disp));
        }
    }
    found
}

fn view_style_accessor_target(
    text_va: u64,
    text_bytes: &[u8],
    relocs: &std::collections::HashMap<u64, u64>,
    method_target: u64,
) -> Option<u64> {
    let at = method_target.checked_sub(text_va)? as usize;
    let body = text_bytes.get(at..at + 0x20)?;
    let call = memmem::find(body, &[0xff, 0x15])?;
    let disp = i32::from_le_bytes(body.get(call + 2..call + 6)?.try_into().ok()?) as i64;
    let slot = (method_target + call as u64 + 6).wrapping_add_signed(disp);
    relocs.get(&slot).copied()
}

fn locate_view_style_method(
    text_va: u64,
    text_bytes: &[u8],
    relocs: &std::collections::HashMap<u64, u64>,
    accessor_target: u64,
    needle: &[u8],
    back: usize,
) -> Option<u64> {
    for at in memmem::find_iter(text_bytes, needle) {
        let Some(start) = at.checked_sub(back) else {
            continue;
        };
        let method_va = text_va + start as u64;
        if view_style_accessor_target(text_va, text_bytes, relocs, method_va)
            == Some(accessor_target)
        {
            return Some(method_va);
        }
    }
    None
}

/// Locates the split per-panel settings renderers used by Phoenix 2.0.101497. Older
/// builds instead expose the monolithic [`PageRenderSeam`] above.
fn locate_hidden_renderer_gate(
    text_va: u64,
    text_bytes: &[u8],
    panel: &SettingsPanelRendererSeam,
) -> Option<u64> {
    indirect_calls_to_slot(text_va, text_bytes, panel.render_got_vaddr)
        .into_iter()
        .find_map(|callsite| {
            let start_va = callsite.checked_sub(0x50)?;
            let start = start_va.checked_sub(text_va)? as usize;
            let end = callsite.checked_sub(text_va)? as usize;
            let body = text_bytes.get(start..end)?;
            let at = memmem::find(body, &[0x85, 0xc9, 0x74])?;
            Some(start_va + at as u64 + 2)
        })
}

pub fn locate_settings_panel_renderers_bytes(
    bytes: &[u8],
) -> Result<Option<SettingsPanelRenderersSeam>, ScanError> {
    if matches!(FileKind::parse(bytes), Ok(FileKind::Pe64)) {
        return pe::locate_settings_panel_renderers_pe(bytes);
    }
    let elf = ElfFile64::<Endianness>::parse(bytes)
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let (Some(text), Some(rodata)) = (elf.section_by_name(".text"), elf.section_by_name(".rodata"))
    else {
        return Ok(None);
    };
    let text_va = text.address();
    let text_bytes = text
        .data()
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let ro_va = rodata.address();
    let ro_bytes = rodata
        .data()
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let Some(starts) = eh_frame_starts(&elf) else {
        return Ok(None);
    };

    let find = |anchor: &[u8], abi: SettingsPanelRendererAbi| {
        locate_settings_panel_renderer(
            &elf, &starts, text_va, text_bytes, ro_va, ro_bytes, anchor, abi,
        )
    };
    let (Some(experiments), Some(build_overrides), Some(mut developer_options)) = (
        find(
            b"DESKTOP_NO_EXPERIMENTS_FOUND",
            SettingsPanelRendererAbi::SretStateCx,
        ),
        find(b"Build Overrides", SettingsPanelRendererAbi::SretState),
        find(b"set-devmode", SettingsPanelRendererAbi::ViewCxToElement),
    ) else {
        return Ok(None);
    };

    if developer_options.abi == SettingsPanelRendererAbi::ViewCxToElement
        && developer_options.render_fn_vaddr >= text_va
        && developer_options.render_fn_end_vaddr <= text_va + text_bytes.len() as u64
    {
        let body = &text_bytes[(developer_options.render_fn_vaddr - text_va) as usize
            ..(developer_options.render_fn_end_vaddr - text_va) as usize];
        developer_options.view_page_wrapper_got = view_pattern_got(
            developer_options.render_fn_vaddr,
            body,
            &[0x6a, 0x00, 0x41, 0x52, 0x50, 0x6a, 0x00],
        );
        developer_options.view_output_conversion_got =
            view_conversion_got(developer_options.render_fn_vaddr, body);

        let calls = indirect_calls(developer_options.render_fn_vaddr, body);
        let relocs = relative_relocation_map(&elf);
        if let Some(&(_, state_slot)) = calls.get(5) {
            let valid_state = relocs
                .get(&state_slot)
                .and_then(|&target| {
                    if target < text_va || target - text_va >= text_bytes.len() as u64 {
                        return None;
                    }
                    text_bytes.get((target - text_va) as usize..(target - text_va) as usize + 9)
                })
                .is_some_and(|b| b == [0x41, 0x57, 0x41, 0x56, 0x53, 0x48, 0x83, 0xec, 0x60]);
            if valid_state {
                developer_options.view_state_got = Some(state_slot);
            }
        }
        developer_options.settings_action_handler_got = relocs
            .iter()
            .find(|&(_, &target)| target == developer_options.render_fn_end_vaddr)
            .map(|(&slot, _)| slot)
            .filter(|_| {
                let target = developer_options.render_fn_end_vaddr;
                target >= text_va
                    && target - text_va < text_bytes.len() as u64
                    && text_bytes
                        .get((target - text_va) as usize..(target - text_va) as usize + 0x80)
                        .is_some_and(|body| memmem::find(body, &[0x2c, 0x1a]).is_some())
            });
        if let Some(wrapper_got) = developer_options.view_page_wrapper_got
            && let Some(wrapper_ix) = calls.iter().position(|&(_, slot)| slot == wrapper_got)
            && wrapper_ix >= 5
        {
            let child_element = calls[wrapper_ix - 1];
            let div_flex_col = calls[wrapper_ix - 2];
            let div_flex = calls[wrapper_ix - 3];
            let div_id = calls[wrapper_ix - 4];
            let div_new = calls[wrapper_ix - 5];
            let target_bytes = |target: u64, len: usize| -> Option<&[u8]> {
                if target < text_va || target - text_va >= text_bytes.len() as u64 {
                    return None;
                }
                let at = (target - text_va) as usize;
                text_bytes.get(at..at + len)
            };
            let valid_new = relocs
                .get(&div_new.1)
                .and_then(|&target| target_bytes(target, 10))
                .is_some_and(|b| b == [0x41, 0x56, 0x53, 0x48, 0x81, 0xec, 0x18, 0x01, 0x00, 0x00]);
            let valid_id = relocs
                .get(&div_id.1)
                .and_then(|&target| target_bytes(target, 7))
                .is_some_and(|b| b == [0x41, 0x56, 0x53, 0x48, 0x83, 0xec, 0x48]);
            let valid_child = relocs
                .get(&child_element.1)
                .and_then(|&target| target_bytes(target, 7))
                .is_some_and(|b| b == [0x41, 0x56, 0x53, 0x48, 0x83, 0xec, 0x58]);
            if valid_new && valid_id && valid_child {
                developer_options.view_div_new_got = Some(div_new.1);
                developer_options.view_div_id_got = Some(div_id.1);
                developer_options.view_div_flex_got = Some(div_flex.1);
                developer_options.view_div_flex_col_got = Some(div_flex_col.1);
                developer_options.view_div_child_element_got = Some(child_element.1);
                if let Some(&child_target) = relocs.get(&child_element.1)
                    && let Some((_, child_end)) = enclosing_function(&starts, child_target)
                    && target_bytes(child_end, 48).is_some_and(|b| {
                        b.starts_with(&[0x41, 0x56, 0x53, 0x48, 0x83, 0xec, 0x58])
                            && memmem::find(b, &[0x0f, 0x10, 0x06, 0x0f, 0x10, 0x4e, 0x10])
                                .is_some()
                    })
                {
                    developer_options.view_div_child_any_vaddr = Some(child_end);
                    if let Some((&child_slot, _)) =
                        relocs.iter().find(|&(_, &target)| target == child_end)
                    {
                        for callsite in indirect_calls_to_slot(text_va, text_bytes, child_slot) {
                            let Some((fn_start, fn_end)) = enclosing_function(&starts, callsite)
                            else {
                                continue;
                            };
                            if fn_end - fn_start > 0x140 || fn_start < text_va {
                                continue;
                            }
                            let fn_body = &text_bytes
                                [(fn_start - text_va) as usize..(fn_end - text_va) as usize];
                            let fn_calls = indirect_calls(fn_start, fn_body);
                            let Some(child_ix) =
                                fn_calls.iter().position(|&(_, slot)| slot == child_slot)
                            else {
                                continue;
                            };
                            if child_ix == 0 {
                                continue;
                            }
                            let convert_slot = fn_calls[child_ix - 1].1;
                            let valid_convert = relocs.get(&convert_slot).and_then(|&target| {
                                let at = target.checked_sub(text_va)? as usize;
                                let bytes = text_bytes.get(at..at + 0x40)?;
                                (bytes.starts_with(&[0x53, 0x48, 0x83, 0xec, 0x40])
                                    && memmem::find(bytes, &[0xbf, 0x38, 0x00, 0x00, 0x00])
                                        .is_some())
                                .then_some(target)
                            });
                            if let Some(target) = valid_convert {
                                developer_options.view_shared_string_element_vaddr = Some(target);
                                break;
                            }
                        }
                    }
                }
            }
        }

        if let Some(flex_col_got) = developer_options.view_div_flex_col_got
            && let Some(&flex_col_target) = relocs.get(&flex_col_got)
            && let Some(accessor_target) =
                view_style_accessor_target(text_va, text_bytes, &relocs, flex_col_target)
        {
            let size_full_writes = [
                0x48, 0xb9, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x3f, 0x48, 0x89, 0x88, 0xe8,
                0x01, 0x00, 0x00, 0x48, 0x89, 0x88, 0xf0, 0x01, 0x00, 0x00,
            ];
            developer_options.view_size_full_vaddr = locate_view_style_method(
                text_va,
                text_bytes,
                &relocs,
                accessor_target,
                &size_full_writes,
                22,
            );
            let gap_px_writes = [
                0x66, 0x0f, 0x6e, 0x44, 0x24, 0x0c, 0x66, 0x0f, 0x7e, 0xc1, 0x48, 0xc1, 0xe1, 0x20,
                0x48, 0x89, 0x88, 0xc0, 0x01, 0x00, 0x00,
            ];
            developer_options.view_gap_px_vaddr = locate_view_style_method(
                text_va,
                text_bytes,
                &relocs,
                accessor_target,
                &gap_px_writes,
                0x1a,
            );
            let padding_writes = [
                0x48, 0x89, 0x88, 0x98, 0x01, 0x00, 0x00, 0x48, 0x89, 0x88, 0xa8, 0x01, 0x00, 0x00,
                0x48, 0x89, 0x88, 0xb0, 0x01, 0x00, 0x00, 0x48, 0x89, 0x88, 0xa0, 0x01, 0x00, 0x00,
            ];
            developer_options.view_padding_px_vaddr = locate_view_style_method(
                text_va,
                text_bytes,
                &relocs,
                accessor_target,
                &padding_writes,
                0x28,
            );
        }
    }

    let text_pattern = [
        0x48, 0x81, 0xec, 0x88, 0x00, 0x00, 0x00, 0x83, 0xfe, 0x09, 0xb8, 0xff, 0xff, 0xff, 0xff,
        0x0f, 0x45, 0xc6, 0x4c, 0x89, 0x04, 0x24, 0x48, 0x8b, 0x71, 0x10,
    ];
    developer_options.view_text_element_vaddr = memmem::find(text_bytes, &text_pattern)
        .map(|at| text_va + at as u64)
        .filter(|&target| {
            text_bytes
                .get((target - text_va) as usize + 0x1a..(target - text_va) as usize + 0x32)
                .is_some_and(|b| b.starts_with(&[0x48, 0x89, 0x74, 0x24, 0x78, 0x0f, 0x10, 0x01]))
        });

    let mut party_mode = find(b"POGGERMODE_ENABLE", SettingsPanelRendererAbi::SretStateCx);
    if let Some(panel) = party_mode.as_mut() {
        panel.force_renderer_call_patch_vaddr =
            locate_hidden_renderer_gate(text_va, text_bytes, panel);
        if panel.render_fn_vaddr >= text_va
            && panel.render_fn_end_vaddr <= text_va + text_bytes.len() as u64
        {
            let body = &text_bytes[(panel.render_fn_vaddr - text_va) as usize
                ..(panel.render_fn_end_vaddr - text_va) as usize];
            panel.view_output_conversion_got = memmem::find(body, &[0x4c, 0x89, 0xe7, 0xff, 0x15])
                .map(|at| {
                    let disp = i32::from_le_bytes(
                        body[at + 5..at + 9]
                            .try_into()
                            .expect("conversion displacement"),
                    ) as i64;
                    (panel.render_fn_vaddr + at as u64 + 9).wrapping_add_signed(disp)
                });
        }
    }
    let mut subscriptions = find(
        b"USER_SETTINGS_SUBSCRIPTIONS_HEADER",
        SettingsPanelRendererAbi::SretStateCx,
    );
    let registered_games = find(
        b"SETTINGS_GAMES_CURRENT_GAME_LABEL",
        SettingsPanelRendererAbi::SretStateCx,
    );
    let mut billing = find(
        b"BILLING_NO_PAYMENT_METHOD",
        SettingsPanelRendererAbi::SretStateCx,
    );
    for panel in [&mut subscriptions, &mut billing].into_iter().flatten() {
        panel.force_renderer_call_patch_vaddr =
            locate_hidden_renderer_gate(text_va, text_bytes, panel);
    }
    let panel_title =
        locate_settings_panel_title(&elf, &starts, text_va, text_bytes, ro_va, ro_bytes);

    let subnav_len_patch_vaddr = {
        // `mov ecx,0x11` (billing fall-through) immediately precedes the shared
        // `mov r13d,2; mov r15d,2; jmp tail` block, which anchors the match.
        let pattern = [
            0xb9, 0x11, 0x00, 0x00, 0x00, 0x41, 0xbd, 0x02, 0x00, 0x00, 0x00, 0x41, 0xbf,
            0x02, 0x00, 0x00, 0x00, 0xe9,
        ];
        let mut hits = Vec::new();
        let mut at = 0;
        while let Some(hit) = memmem::find(&text_bytes[at..], &pattern) {
            hits.push(at + hit + 5);
            at += hit + 1;
        }
        if hits.len() == 1 {
            Some(text_va + hits[0] as u64)
        } else {
            None
        }
    };

    Ok(Some(SettingsPanelRenderersSeam {
        experiments,
        build_overrides,
        developer_options,
        party_mode,
        overlay: None,
        subscriptions,
        registered_games,
        billing,
        panel_title,
        subnav_len_patch_vaddr,
    }))
}

/// The low-level GPUI builders still used by the split `Build Overrides` renderer.
/// Unlike the monolithic-renderer seam, this is enough to construct and return a raw
/// `Div`: split panel renderers return their concrete root element, not `AnyElement`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitGpuiSeam {
    pub caller_loc_vaddr: u64,
    pub div_new_got: u64,
    pub div_flex_got: u64,
    pub div_flex_col_got: u64,
    pub spacing_got: u64,
    pub div_gap_got: u64,
    pub div_items_center_got: u64,
    /// `Text::new(style, content, location)`; modern `Text` is 0x328 bytes.
    pub text_new_got: u64,
    /// `Div::child::<Text>`.
    pub div_child_text_got: u64,
    /// `Div::child::<Div>`, used for nested groups.
    pub div_child_div_got: u64,
    /// `Section::new`, which the split `Build Overrides` renderer returns as its root.
    pub section_got: u64,
    /// `Div::child::<Section>`.
    pub div_child_section_got: u64,
    /// `SharedString` constructor `(out, ptr, len)`, used for element IDs in modern Mana.
    pub shared_string_got: Option<u64>,
    /// Modern `Switch::new(out, &SharedString, checked)`, resolved directly in `.text`.
    pub switch_new_vaddr: Option<u64>,
    /// A monomorphized `Switch::on_change(out, switch, capture)` implementation.
    pub switch_on_change_vaddr: Option<u64>,
    /// Input capture bytes copied by that `on_change` implementation before boxing.
    pub switch_on_change_capture_size: Option<u32>,
    /// `Div::child::<Switch>`.
    pub div_child_switch_got: Option<u64>,
    /// PE only: converts a concrete `Switch` object into the 0x20-byte element handle.
    #[serde(default)]
    pub switch_into_element_vaddr: Option<u64>,
    /// PE only: appends one already-converted element handle to a `Div` child vector.
    #[serde(default)]
    pub div_child_element_append_vaddr: Option<u64>,
    /// First row-width style setter used by Phoenix's labelled switch-row helper.
    pub switch_row_width_got: Option<u64>,
    /// Row distribution setter used by the same helper before `Div::gap`.
    pub switch_row_justify_got: Option<u64>,
    /// Declarative pointer-view switch control constructor used by the split renderers.
    #[serde(default)]
    pub switch_control_vaddr: Option<u64>,
    /// GOT slot of the allocator/helper that boxes the small settings action payload
    /// for that declarative control.
    #[serde(default)]
    pub switch_action_alloc_got: Option<u64>,
}

/// Resolves core GPUI builders from the first declarative row of the split
/// `Build Overrides` renderer. The call order is significant because every by-value
/// builder consumes the value produced by the previous call.
pub fn locate_split_gpui_builders_bytes(
    bytes: &[u8],
    panel: &SettingsPanelRendererSeam,
) -> Result<Option<SplitGpuiSeam>, ScanError> {
    if matches!(FileKind::parse(bytes), Ok(FileKind::Pe64)) {
        return pe::locate_split_gpui_pe(bytes, panel);
    }
    let elf = ElfFile64::<Endianness>::parse(bytes)
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let Some(text) = elf.section_by_name(".text") else {
        return Ok(None);
    };
    let text_va = text.address();
    let text_bytes = text
        .data()
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let relocs = relative_relocation_map(&elf);
    let starts = eh_frame_starts(&elf).unwrap_or_default();

    let start = panel.render_fn_vaddr;
    let end = panel.render_fn_end_vaddr;
    if start < text_va || end <= start || end - text_va > text_bytes.len() as u64 {
        return Ok(None);
    }
    let body = &text_bytes[(start - text_va) as usize..(end - text_va) as usize];
    let gots = indirect_calls(start, body);
    if gots.len() < 30 {
        return Ok(None);
    }
    let slot = |i: usize| gots.get(i).map(|&(_, slot)| slot);
    let target_len = |i: usize| -> Option<u64> {
        let target = *relocs.get(&slot(i)?)?;
        let (s, e) = enclosing_function(&starts, target)?;
        Some(e - s)
    };
    let plausible = matches!(target_len(1), Some(0x150..=0x190))
        && matches!(target_len(2), Some(0x70..=0x90))
        && matches!(target_len(3), Some(0x70..=0x90))
        && matches!(target_len(4), Some(1..=0x40))
        && matches!(target_len(5), Some(0x60..=0x80))
        && matches!(target_len(6), Some(0x150..=0x180))
        && matches!(target_len(8), Some(0x70..=0x90))
        && matches!(target_len(12), Some(0x40..=0x60))
        && matches!(target_len(19), Some(0x60..=0x80))
        && matches!(target_len(28), Some(0x60..=0x90))
        && matches!(target_len(29), Some(0x60..=0x90));
    if !plausible {
        return Ok(None);
    }

    let caller_loc_vaddr = {
        let at = (gots[1].0 - start) as usize;
        let back = &body[at.saturating_sub(16)..at];
        let Some(pos) = memmem::rfind(back, &[0x48, 0x8d, 0x35]) else {
            return Ok(None);
        };
        let ins_va = start + (at.saturating_sub(16) + pos) as u64;
        let d = i32::from_le_bytes(
            body[(ins_va - start) as usize + 3..(ins_va - start) as usize + 7]
                .try_into()
                .unwrap(),
        ) as i64;
        (ins_va + 7).wrapping_add_signed(d)
    };

    let (
        Some(div_new_got),
        Some(div_flex_got),
        Some(div_flex_col_got),
        Some(spacing_got),
        Some(div_gap_got),
        Some(text_new_got),
        Some(div_child_text_got),
        Some(div_items_center_got),
        Some(div_child_div_got),
        Some(section_got),
        Some(div_child_section_got),
    ) = (
        slot(1),
        slot(2),
        slot(3),
        slot(4),
        slot(5),
        slot(6),
        slot(8),
        slot(12),
        slot(19),
        slot(28),
        slot(29),
    )
    else {
        return Ok(None);
    };

    let switch = locate_split_switch(&relocs, &starts, text_va, text_bytes);
    let switch_control_vaddr = locate_split_switch_control(&starts, text_va, text_bytes);
    let switch_action_alloc_got = switch_control_vaddr.and_then(|control| {
        if control < text_va || control - text_va >= text_bytes.len() as u64 {
            return None;
        }
        let at = (control - text_va) as usize;
        let body = text_bytes.get(at..at + 0x100)?;
        let (_, slot) = indirect_calls(control, body).into_iter().next()?;
        let target = *relocs.get(&slot)?;
        if target < text_va || target - text_va >= text_bytes.len() as u64 {
            return None;
        }
        let at = (target - text_va) as usize;
        text_bytes
            .get(at..at + 16)
            .filter(|b| {
                b.starts_with(&[0x41, 0x56, 0x53, 0x48, 0x83, 0xec, 0x28, 0xb8, 1, 0, 0, 0])
            })
            .map(|_| slot)
    });

    Ok(Some(SplitGpuiSeam {
        caller_loc_vaddr,
        div_new_got,
        div_flex_got,
        div_flex_col_got,
        spacing_got,
        div_gap_got,
        text_new_got,
        div_child_text_got,
        div_items_center_got,
        div_child_div_got,
        section_got,
        div_child_section_got,
        shared_string_got: slot(25),
        switch_new_vaddr: switch.map(|s| s.0),
        switch_on_change_vaddr: switch.map(|s| s.1),
        switch_on_change_capture_size: switch.map(|s| s.2),
        div_child_switch_got: switch.and_then(|s| s.3),
        switch_into_element_vaddr: None,
        div_child_element_append_vaddr: None,
        switch_row_width_got: switch.and_then(|s| s.4),
        switch_row_justify_got: switch.and_then(|s| s.5),
        switch_control_vaddr,
        switch_action_alloc_got,
    }))
}

/// Finds the declarative pointer-view switch control constructor. Unlike the
/// concrete GPUI `Switch`, this constructor takes a 0x90-byte control descriptor and
/// directly returns a pointer-view element handle.
fn locate_split_switch_control(starts: &[u64], text_va: u64, text_bytes: &[u8]) -> Option<u64> {
    let prologue = [
        0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec, 0x98, 0, 0, 0,
    ];
    for &start in starts {
        if start < text_va || start - text_va >= text_bytes.len() as u64 {
            continue;
        }
        let at = (start - text_va) as usize;
        let Some(body) = text_bytes.get(at..at + 0x80) else {
            continue;
        };
        if body.starts_with(&prologue)
            && memmem::find(body, &[0xc6, 0x07, 0x1a]).is_some()
            && memmem::find(body, &[0x0f, 0x10, 0x87, 0x80, 0, 0, 0]).is_some()
        {
            return Some(start);
        }
    }
    None
}

/// Recovers the modern `Switch` methods and the monomorphized `Div::child::<Switch>`.
/// These are absent from the `Build Overrides` seam, so they are identified by object
/// layout (`0x258`-byte switch, handler at `+0x240`) and then followed through the row
/// helper that uses constructor, `on_change`, and child insertion in sequence.
fn locate_split_switch(
    relocs: &std::collections::HashMap<u64, u64>,
    starts: &[u64],
    text_va: u64,
    text_bytes: &[u8],
) -> Option<(u64, u64, u32, Option<u64>, Option<u64>, Option<u64>)> {
    let body_at = |va: u64, end: u64| -> Option<&[u8]> {
        if va < text_va || end <= va || end - text_va > text_bytes.len() as u64 {
            return None;
        }
        Some(&text_bytes[(va - text_va) as usize..(end - text_va) as usize])
    };
    let le32 = |body: &[u8], n: u32| memmem::find(body, &n.to_le_bytes()).is_some();

    let ctor_prologue = [
        0x55, 0x53, 0x48, 0x81, 0xec, 0xf8, 0x03, 0, 0, 0x89, 0xd5, 0x48, 0x89, 0xfb,
    ];
    let ctor = memmem::find_iter(text_bytes, &ctor_prologue).find_map(|pos| {
        let s = text_va + pos as u64;
        let (_, e) = enclosing_function(starts, s)?;
        let body = body_at(s, e)?;
        ((0x90..=0x130).contains(&(e - s))
            && le32(body, 0x250)
            && le32(body, 0x240)
            && le32(body, 0x1e8))
        .then_some((s, e))
    });
    let (ctor, ctor_end) = ctor?;

    // Closure-shape instantiations of `Switch::on_change` are emitted directly after
    // the constructor in this build. The boxed object starts with two refcount words,
    // so the capture size is the allocation size minus 0x10.
    let candidates: Vec<(u64, u32)> = starts
        .iter()
        .copied()
        .filter(|&s| s >= ctor_end && s < ctor_end + 0x300)
        .filter_map(|s| {
            let (_, e) = enclosing_function(starts, s)?;
            let body = body_at(s, e)?;
            let capture = if memmem::find(body, &[0xbf, 0x28, 0, 0, 0]).is_some() {
                0x18
            } else if memmem::find(body, &[0xbf, 0x30, 0, 0, 0]).is_some() {
                0x20
            } else {
                return None;
            };
            (le32(body, 0x258) && le32(body, 0x240) && le32(body, 0x248)).then_some((s, capture))
        })
        .collect();
    let (mut onchange, mut capture_size) = candidates.first().copied()?;

    // Find the monomorphized child inserter from a row helper that calls constructor
    // then `on_change`; the next indirect call is the child inserter. Validate that its
    // conversion function copies the modern 0x258-byte switch.
    let mut child_slot = None;
    let mut row_width_slot = None;
    let mut row_justify_slot = None;
    for i in memchr::memchr_iter(0xff, text_bytes) {
        if i + 6 > text_bytes.len() || text_bytes[i + 1] != 0x15 {
            continue;
        }
        let at = text_va + i as u64;
        let d = i32::from_le_bytes(text_bytes[i + 2..i + 6].try_into().ok()?) as i64;
        let slot = (at + 6).wrapping_add_signed(d);
        let hit_target = relocs.get(&slot).copied();
        if let Some((hit_onchange, hit_capture)) = candidates
            .iter()
            .copied()
            .find(|&(candidate, _)| Some(candidate) == hit_target)
        {
            let Some((fs, fe)) = enclosing_function(starts, at) else {
                continue;
            };
            let Some(helper) = body_at(fs, fe) else {
                continue;
            };
            let calls = indirect_calls(fs, helper);
            if let Some(pos) = calls.iter().position(|&(_, sl)| sl == slot) {
                let uses_ctor = calls
                    .iter()
                    .any(|&(_, sl)| relocs.get(&sl).copied() == Some(ctor));
                if uses_ctor
                    && let Some(&(_, candidate_slot)) = calls.get(pos + 1)
                    && let Some(candidate) = relocs.get(&candidate_slot).copied()
                    && let Some((cs, ce)) = enclosing_function(starts, candidate)
                    && let Some(wrapper) = body_at(cs, ce)
                {
                    let inner = indirect_calls(cs, wrapper)
                        .first()
                        .and_then(|&(_, sl)| relocs.get(&sl).copied())
                        .and_then(|cv| enclosing_function(starts, cv))
                        .and_then(|(s, e)| body_at(s, e));
                    if inner
                        .is_some_and(|body| memmem::find(body, &[0xba, 0x58, 0x02, 0, 0]).is_some())
                    {
                        onchange = hit_onchange;
                        capture_size = hit_capture;
                        child_slot = Some(candidate_slot);
                        row_width_slot = calls.get(1).map(|&(_, sl)| sl);
                        row_justify_slot = calls.get(4).map(|&(_, sl)| sl);
                        break;
                    }
                }
            }
        }
    }

    Some((
        ctor,
        onchange,
        capture_size,
        child_slot,
        row_width_slot,
        row_justify_slot,
    ))
}

/// Discord Phoenix's own GPUI / Mana builders, resolved from the `Developer Mode`
/// switch row that the settings page renderer builds inline.
#[derive(Debug, Clone, Serialize)]
pub struct GpuiSeam {
    /// `Location` static that `Div::new` takes.
    pub caller_loc_vaddr: u64,
    pub div_new_got: u64,
    pub div_flex_got: u64,
    pub div_flex_col_got: u64,
    pub switch_new_got: u64,
    pub switch_on_change_got: u64,
    pub switch_into_element_got: u64,
    pub section_got: u64,
    pub div_child_section_got: u64,
    pub div_into_any_got: u64,
    pub switch_label_vaddr: u64,
    /// `Switch::description`, which takes a rich-text document, not a `SharedString`.
    pub switch_description_vaddr: u64,
    /// The intl formatter that turns a message (or its markdown fallback) into that document.
    pub intl_format_got: u64,
    pub alloc_or_oom_vaddr: u64,
    /// Offset of the `Rc<dyn Fn>` change handler inside `Switch`.
    pub switch_handler_offset: u32,
    /// Mana spacing token -> pixels, `Div::items_center` and `Div::gap`, from the
    /// button row that the first `TextButton::new` caller lays out.
    pub spacing_got: u64,
    pub div_items_center_got: u64,
    pub div_gap_got: u64,
    pub text_button_new_vaddr: u64,
    pub div_child_text_button_vaddr: u64,
    /// Offset of the `Option<Rc<dyn Fn>>` click handler inside `TextButton`.
    pub text_button_handler_offset: u32,
    /// `mana_gpui::components::text::Text::new(style, content, location)`.
    pub text_new_got: u64,
    /// `<Text as IntoElement>::into_any_element`.
    pub text_into_any_got: u64,
    /// `Div` style setters for cards and grids; `None` keeps the plain layout.
    pub style: Option<StyleSetters>,
    /// Mana's filled `Button`; `None` keeps the styled `TextButton` chips.
    pub button: Option<ButtonSeam>,
    /// Mana `IconName` values by icon name (`icons/<name>.svg`); empty when not found.
    pub icons: std::collections::BTreeMap<String, u16>,
}

/// `mana_gpui::components::button::Button`, the filled button of Discord's own pages.
#[derive(Debug, Clone, Serialize)]
pub struct ButtonSeam {
    /// `Button::new(id: &'static str, label: SharedString)`, as a `.got` slot.
    pub new_got: u64,
    /// `Div::child::<Button>`, as a `.got` slot.
    pub div_child_got: u64,
    /// Size of `Button`, from the copy in its `into_any_element`.
    pub size: u32,
    /// Offset of the `Option<Rc<dyn Fn>>` click handler that `on_click` replaces.
    pub handler_offset: u32,
    /// Offset of the variant byte (0 brand, 1 secondary, 2 critical on the current build):
    /// the field Discord's pages set to the most distinct constants right after `new`.
    pub variant_offset: Option<u32>,
    /// Offset of the `full_width` flag: the bool Discord's pages most often set to 1
    /// right after `new`.
    pub full_width_offset: Option<u32>,
    /// Offset of the leading `Option<IconName>` (a `u16`, `0xffff` when unset).
    pub icon_offset: Option<u32>,
    /// Offset of the icon-only flag, the bool right after the icon.
    pub icon_only_offset: Option<u32>,
}

/// By-value `Div` style setters, as `.got` slots. Each one calls the `Div` style
/// accessor that `Div::gap` calls, writes its fields and moves the 0x88-byte `Div` out.
#[derive(Debug, Clone, Serialize)]
pub struct StyleSetters {
    /// `bg(&Hsla)`: `Fill::Color` written as a zero tag and the colour right after it.
    pub bg_got: u64,
    /// `border(px)`: the lower of the two all-edges `AbsoluteLength` groups.
    pub border_got: u64,
    /// `rounded(px)`: the all-corners group 0x20 bytes after the border widths.
    pub rounded_got: u64,
    /// `p(px)`: the four padding edges laid out right before `gap`.
    pub padding_got: u64,
    /// `flex_1()`: grow and shrink `Some(1.0)` and a relative basis.
    pub flex_1_got: u64,
    /// `w_full()` and `w(px)`: `size.width`, 0x30 bytes after `gap`.
    pub w_full_got: u64,
    pub w_px_got: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Store {
    /// `mov qword [rax+d], rcx|r15`
    QReg,
    /// `mov qword [rax+d], imm32`
    QImm(u32),
    /// `mov dword [rax+d], imm32`
    DImm(u32),
    /// `movss dword [rax+d], xmm0`
    Movss,
    /// `movups xmmword [rax+d], xmm0`
    Movups,
    /// `mov byte [rax+d], imm8`
    Byte,
}

fn rax_stores(body: &[u8]) -> Vec<(u32, Store)> {
    let d32 = |i: usize| {
        body.get(i..i + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < body.len() {
        let rest = &body[i..];
        let (len, st, d) =
            if rest.starts_with(&[0x48, 0x89, 0x88]) || rest.starts_with(&[0x4c, 0x89, 0xb8]) {
                (7, Some(Store::QReg), d32(i + 3))
            } else if rest.starts_with(&[0x48, 0xc7, 0x80]) {
                (11, d32(i + 7).map(Store::QImm), d32(i + 3))
            } else if rest.starts_with(&[0xc7, 0x80]) {
                (10, d32(i + 6).map(Store::DImm), d32(i + 2))
            } else if rest.starts_with(&[0xf3, 0x0f, 0x11, 0x80]) {
                (8, Some(Store::Movss), d32(i + 4))
            } else if rest.starts_with(&[0x0f, 0x11, 0x80]) {
                (7, Some(Store::Movups), d32(i + 3))
            } else if rest.starts_with(&[0xc6, 0x80]) {
                (7, Some(Store::Byte), d32(i + 2))
            } else {
                (1, None, None)
            };
        if let (Some(st), Some(d)) = (st, d) {
            out.push((d, st));
        }
        i += len;
    }
    out
}

fn locate_style_setters(
    elf: &ElfFile64<Endianness>,
    text_va: u64,
    text_bytes: &[u8],
    starts: &[u64],
    relocs: &std::collections::HashMap<u64, u64>,
    div_gap_got: u64,
) -> Option<StyleSetters> {
    let got = elf.section_by_name(".got")?;
    let (got_lo, got_hi) = (got.address(), got.address() + got.size());
    let body_of = |f: u64| -> Option<&[u8]> {
        let (s, e) = enclosing_function(starts, f)?;
        (s == f && e - s <= 0xa0)
            .then(|| &text_bytes[(s - text_va) as usize..(e - text_va) as usize])
    };
    let gap_fn = *relocs.get(&div_gap_got)?;
    let gap_body = body_of(gap_fn)?;
    let accessor = *relocs.get(&indirect_calls(gap_fn, gap_body).first()?.1)?;
    let gap_off = rax_stores(gap_body).iter().find(|s| s.1 == Store::QReg)?.0;
    const F32_ARG: &[u8] = &[0xf3, 0x0f, 0x11, 0x44, 0x24, 0x04];
    const MOVE_DIV: &[u8] = &[0xba, 0x88, 0x00, 0x00, 0x00];

    let mut slots: Vec<(u64, u64)> = relocs
        .iter()
        .filter(|(slot, _)| (got_lo..got_hi).contains(*slot))
        .map(|(&s, &t)| (s, t))
        .collect();
    slots.sort_unstable();
    let (mut bg, mut padding, mut flex_1, mut w_full, mut w_px) = (None, None, None, None, None);
    let mut edges: Vec<(u32, u64)> = Vec::new();
    for (slot, target) in slots {
        let Some(body) = body_of(target) else {
            continue;
        };
        if memmem::find(body, MOVE_DIV).is_none() {
            continue;
        }
        let calls = indirect_calls(target, body);
        let Some(&(at, first)) = calls.first() else {
            continue;
        };
        if at - target > 0x20 || relocs.get(&first) != Some(&accessor) {
            continue;
        }
        let f32_arg = memmem::find(body, F32_ARG).is_some();
        let st = rax_stores(body);
        let offs =
            |want: Store| -> Vec<u32> { st.iter().filter(|s| s.1 == want).map(|s| s.0).collect() };
        let q = offs(Store::QReg);
        let all4 = |v: &[u32], base: u32| {
            let mut v = v.to_vec();
            v.sort_unstable();
            v == [base, base + 8, base + 0x10, base + 0x18]
        };
        if f32_arg && st.len() == 4 && all4(&q, gap_off.wrapping_sub(0x20)) {
            padding.get_or_insert(slot);
        } else if f32_arg
            && st.len() == 8
            && offs(Store::Movss).len() == 4
            && offs(Store::DImm(0)).len() == 4
            && all4(
                &offs(Store::DImm(0)),
                offs(Store::DImm(0)).iter().copied().min()?,
            )
        {
            edges.push((offs(Store::DImm(0)).iter().copied().min()?, slot));
        } else if !f32_arg
            && memmem::find(body, &[0x49, 0x89, 0xd7]).is_some()
            && st.len() == 5
            && st[0].1 == Store::QImm(0)
            && st[1] == (st[0].0 + 8, Store::Movups)
            && st[2..].iter().all(|s| s.1 == Store::Movups)
        {
            bg.get_or_insert(slot);
        } else if memmem::find(body, &[0x49, 0xbf, 1, 0, 0, 0, 0, 0, 0x80, 0x3f]).is_some()
            && q.len() == 2
            && offs(Store::QImm(2)).len() == 1
            && st.len() == 3
        {
            flex_1.get_or_insert(slot);
        } else if st.len() == 1 && q == [gap_off + 0x30] {
            if f32_arg {
                w_px.get_or_insert(slot);
            } else if memmem::find(body, &[0x48, 0xb9, 2, 0, 0, 0, 0, 0, 0x80, 0x3f]).is_some() {
                w_full.get_or_insert(slot);
            }
        }
    }
    edges.sort_unstable();
    edges.dedup_by_key(|e| e.0);
    let (border_got, rounded_got) = edges
        .windows(2)
        .find(|w| w[1].0 == w[0].0 + 0x20)
        .map(|w| (w[0].1, w[1].1))?;
    Some(StyleSetters {
        bg_got: bg?,
        border_got,
        rounded_got,
        padding_got: padding?,
        flex_1_got: flex_1?,
        w_full_got: w_full?,
        w_px_got: w_px?,
    })
}

/// `Text::new`: the first GOT call after the `NO_GAMES_CONNECTED` intl lookup that takes
/// its style as `push imm8; pop rsi` and stores it as a `u16` at `+0x308`.
fn locate_text_new(
    text_va: u64,
    text: &[u8],
    ro_va: u64,
    ro: &[u8],
    starts: &[u64],
    relocs: &std::collections::HashMap<u64, u64>,
) -> Option<u64> {
    let off = memmem::find(ro, b"NO_GAMES_CONNECTED")?;
    for lea in lea_refs(text_va, text, ro_va + off as u64) {
        let Some((s, e)) = enclosing_function(starts, lea) else {
            continue;
        };
        let body = &text[(s - text_va) as usize..(e - text_va) as usize];
        for (at, got) in indirect_calls(s, body) {
            let rel = (at - s) as usize;
            let back = &body[rel.saturating_sub(16)..rel];
            if at <= lea || !back.windows(3).any(|w| w[0] == 0x6a && w[2] == 0x5e) {
                continue;
            }
            let target = *relocs.get(&got)?;
            let (ts, te) = enclosing_function(starts, target)?;
            let tb = &text[(ts - text_va) as usize..(te - text_va) as usize];
            if memmem::find(tb, &[0x08, 0x03, 0, 0]).is_some() {
                return Some(got);
            }
            break;
        }
    }
    None
}

/// `Text::into_any_element`: the small function that names the element type
/// `mana_gpui::components::text::Text` and moves the 0x310-byte `Text` into a drawable.
fn locate_text_into_any(
    text_va: u64,
    text: &[u8],
    ro_va: u64,
    ro: &[u8],
    starts: &[u64],
    relocs: &std::collections::HashMap<u64, u64>,
) -> Option<u64> {
    const NAME: &[u8] = b"mana_gpui::components::text::Text";
    let mut pos = 0;
    while let Some(off) = memmem::find(&ro[pos..], NAME) {
        let va = ro_va + (pos + off) as u64;
        pos += off + 1;
        for lea in lea_refs(text_va, text, va) {
            let Some((s, e)) = enclosing_function(starts, lea) else {
                continue;
            };
            let body = &text[(s - text_va) as usize..(e - text_va) as usize];
            if e - s > 0x100 || memmem::find(body, &[0xba, 0x10, 0x03, 0, 0]).is_none() {
                continue;
            }
            let mut slots = relocs.iter().filter(|&(_, &t)| t == s).map(|(&k, _)| k);
            if let (Some(got), None) = (slots.next(), slots.next()) {
                return Some(got);
            }
        }
    }
    None
}

fn single_slot(relocs: &std::collections::HashMap<u64, u64>, target: u64) -> Option<u64> {
    let mut slots = relocs
        .iter()
        .filter(|&(_, &t)| t == target)
        .map(|(&k, _)| k);
    match (slots.next(), slots.next()) {
        (Some(s), None) => Some(s),
        _ => None,
    }
}

/// Mana's `Button`, found from its type name:
/// - `into_any_element` is the small function that names the type and copies the button
///   (`mov edx, size`) into the element;
/// - `Div::child::<Button>` calls it and moves the 0x88-byte `Div` out;
/// - `Button::new` is the constructor called before `Div::child::<Button>` that stores the
///   `&'static str` id as a name (`0x18` tag, pointer, length) and copies the label from `rcx`;
/// - `on_click` monomorphs store the boxed closure and its vtable into the same field.
/// Mana's icon table: 0x30-byte rows `{ path: &str, layer: u64, .. }`, one per SVG layer
/// (`icons/Settings.svg`, `icons/Foo.secondary.svg`), in `IconName` order. Each icon's
/// value is its index among the layer-0 rows.
fn locate_icons(
    elf: &ElfFile64<Endianness>,
    ro_va: u64,
    ro: &[u8],
    relocs: &std::collections::HashMap<u64, u64>,
) -> std::collections::BTreeMap<String, u16> {
    const ROW: u64 = 0x30;
    let mut out = std::collections::BTreeMap::new();
    let Some(sec) = elf.section_by_name(".data.rel.ro") else {
        return out;
    };
    let (Ok(data), va) = (sec.data(), sec.address()) else {
        return out;
    };
    let qword = |at: u64| -> Option<u64> {
        let off = at.checked_sub(va)? as usize;
        Some(u64::from_le_bytes(data.get(off..off + 8)?.try_into().ok()?))
    };
    let path = |row: u64| -> Option<&str> {
        let target = *relocs.get(&row)?;
        let len = qword(row + 8)? as usize;
        let off = target.checked_sub(ro_va)? as usize;
        let s = std::str::from_utf8(ro.get(off..off + len)?).ok()?;
        (len < 128 && s.starts_with("icons/") && s.ends_with(".svg")).then_some(s)
    };
    let Some(anchor_off) = memmem::find(ro, b"icons/Settings.svg") else {
        return out;
    };
    let anchor = ro_va + anchor_off as u64;
    let Some(start) = relocs.iter().find_map(|(&row, &t)| {
        (t == anchor
            && path(row).is_some()
            && path(row + ROW).is_some()
            && qword(row + 16) == Some(0))
        .then_some(row)
    }) else {
        return out;
    };
    let mut first = start;
    while path(first - ROW).is_some() {
        first -= ROW;
    }
    let mut value: u32 = 0;
    let mut row = first;
    while let Some(p) = path(row) {
        if qword(row + 16) == Some(0) {
            let Ok(v) = u16::try_from(value) else {
                return std::collections::BTreeMap::new();
            };
            out.insert(p["icons/".len()..p.len() - ".svg".len()].to_string(), v);
            value += 1;
        }
        row += ROW;
    }
    if out.len() < 100 || !out.contains_key("Settings") {
        out.clear();
    }
    out
}

fn locate_button(
    text_va: u64,
    text: &[u8],
    ro_va: u64,
    ro: &[u8],
    starts: &[u64],
    relocs: &std::collections::HashMap<u64, u64>,
) -> Option<ButtonSeam> {
    const NAME: &[u8] = b"mana_gpui::components::button::Button";
    let body_of = |s: u64, e: u64| &text[(s - text_va) as usize..(e - text_va) as usize];
    let mut into_any = None;
    let mut pos = 0;
    'names: while let Some(off) = memmem::find(&ro[pos..], NAME) {
        let va = ro_va + (pos + off) as u64;
        pos += off + 1;
        for lea in lea_refs(text_va, text, va) {
            let Some((s, e)) = enclosing_function(starts, lea) else {
                continue;
            };
            if e - s > 0x100 {
                continue;
            }
            let body = body_of(s, e);
            let Some(m) = (0..body.len().saturating_sub(5)).find_map(|i| {
                (body[i] == 0xba && body[i + 3] == 0 && body[i + 4] == 0)
                    .then(|| u32::from_le_bytes(body[i + 1..i + 5].try_into().unwrap()))
            }) else {
                continue;
            };
            if (0x200..0x1000).contains(&m) {
                into_any = Some((s, m));
                break 'names;
            }
        }
    }
    let (into_any_fn, size) = into_any?;
    let into_any_slot = single_slot(relocs, into_any_fn)?;

    let all_calls = indirect_calls(text_va, text);
    let calls_to = |slot: u64| {
        all_calls
            .iter()
            .filter(move |&&(_, s)| s == slot)
            .map(|&(at, _)| at)
    };
    let mut div_child_fn = None;
    for at in calls_to(into_any_slot) {
        let Some((s, e)) = enclosing_function(starts, at) else {
            continue;
        };
        if e - s <= 0x100 && memmem::find(body_of(s, e), &[0xba, 0x88, 0, 0, 0]).is_some() {
            div_child_fn = Some(s);
            break;
        }
    }
    let div_child_got = single_slot(relocs, div_child_fn?)?;

    let is_new = |f: u64| -> bool {
        let Some((s, e)) = enclosing_function(starts, f) else {
            return false;
        };
        let body = body_of(s, e);
        if s != f || e - s > 0x300 || !body.starts_with(&[0x48, 0x89, 0xf8]) {
            return false;
        }
        let Some(i) = memmem::find(body, &[0xc6, 0x80]) else {
            return false;
        };
        let Some(d) = body
            .get(i + 2..i + 6)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        else {
            return false;
        };
        let at = |op: &[u8], disp: u32| {
            let mut pat = op.to_vec();
            pat.extend_from_slice(&disp.to_le_bytes());
            memmem::find(body, &pat).is_some()
        };
        body.get(i + 6) == Some(&0x18)
            && at(&[0x48, 0x89, 0xb0], d + 8)
            && at(&[0x48, 0x89, 0x90], d + 0x10)
            && at(&[0x0f, 0x11, 0x80], d + 0x20)
            && d + 0x38 <= size
    };
    let mut news: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    let mut handlers: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    let movsb = {
        let mut p = vec![0xb9];
        p.extend_from_slice(&size.to_le_bytes());
        p
    };
    for at in calls_to(div_child_got) {
        let lo = at.saturating_sub(0x400).max(text_va);
        let window = body_of(lo, at);
        let mut callees: Vec<u64> = indirect_calls(lo, window)
            .into_iter()
            .filter_map(|(_, slot)| relocs.get(&slot).copied())
            .collect();
        callees.extend(direct_calls(lo, window).into_iter().map(|(_, t)| t));
        for f in callees {
            if is_new(f) {
                *news.entry(f).or_default() += 1;
                continue;
            }
            let Some((s, e)) = enclosing_function(starts, f) else {
                continue;
            };
            if s != f || e - s > 0x120 {
                continue;
            }
            let body = body_of(s, e);
            if memmem::find(body, &movsb).is_none() {
                continue;
            }
            for i in 0..body.len().saturating_sub(7) {
                if !matches!(body[i], 0x48 | 0x4c)
                    || body[i + 1] != 0x89
                    || body[i + 2] & 0xc7 != 0x83
                {
                    continue;
                }
                let h = u32::from_le_bytes(body[i + 3..i + 7].try_into().unwrap());
                let mut vt = vec![0x48, 0x89, 0x83];
                vt.extend_from_slice(&(h + 8).to_le_bytes());
                let tail = &body[i + 7..(i + 7 + 0x18).min(body.len())];
                if h + 0x10 <= size && memmem::find(tail, &vt).is_some() {
                    *handlers.entry(h).or_default() += 1;
                }
            }
        }
    }
    let new_fn = news.into_iter().max_by_key(|&(_, n)| n)?.0;
    let handler_offset = handlers.into_iter().max_by_key(|&(_, n)| n)?.0;
    let new_got = single_slot(relocs, new_fn)?;
    let mut values: std::collections::HashMap<u32, std::collections::HashSet<u8>> =
        std::collections::HashMap::new();
    let mut flags: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    for at in calls_to(new_got) {
        let lo = at + 6;
        let after = body_of(lo, (lo + 0x100).min(text_va + text.len() as u64));
        for i in 0..after.len().saturating_sub(8) {
            if after[i] != 0xc6 || after[i + 1] & 0xf8 != 0x80 {
                continue;
            }
            let d = if after[i + 1] == 0x84 {
                if after[i + 2] != 0x24 {
                    continue;
                }
                i + 3
            } else {
                i + 2
            };
            let off = u32::from_le_bytes(after[d..d + 4].try_into().unwrap());
            if off >= size || off < handler_offset {
                continue;
            }
            values.entry(off).or_default().insert(after[d + 4]);
            if after[d + 4] == 1 {
                *flags.entry(off).or_default() += 1;
            }
        }
    }
    let mut words: std::collections::HashMap<u32, std::collections::HashSet<u16>> =
        std::collections::HashMap::new();
    for at in calls_to(new_got) {
        let lo = at + 6;
        let after = body_of(lo, (lo + 0x140).min(text_va + text.len() as u64));
        for i in 0..after.len().saturating_sub(10) {
            let j = if after[i] == 0x66 && after[i + 1] == 0xc7 {
                i + 2
            } else if after[i] == 0x66 && after[i + 1] == 0x41 && after[i + 2] == 0xc7 {
                i + 3
            } else {
                continue;
            };
            if after[j] & 0xf8 != 0x80 || after[j] == 0x84 {
                continue;
            }
            let off = u32::from_le_bytes(after[j + 1..j + 5].try_into().unwrap());
            if off >= size || off < handler_offset {
                continue;
            }
            let v = u16::from_le_bytes(after[j + 5..j + 7].try_into().unwrap());
            words.entry(off).or_default().insert(v);
        }
    }
    let icon_offset = words
        .into_iter()
        .filter(|(off, v)| v.len() >= 8 && off + 2 < size)
        .max_by_key(|(_, v)| v.len())
        .map(|(off, _)| off);
    let icon_only_offset = icon_offset.map(|o| o + 2).filter(|o| {
        values
            .get(o)
            .is_some_and(|v| v.contains(&1) && v.iter().all(|&b| b <= 1))
    });
    let full_width_offset = values
        .iter()
        .filter(|(_, v)| v.iter().all(|&b| b <= 1) && v.contains(&1))
        .map(|(&off, _)| (off, flags.get(&off).copied().unwrap_or(0)))
        .max_by_key(|&(_, n)| n)
        .filter(|&(_, n)| n >= 8)
        .map(|(off, _)| off);
    let variant_offset = values
        .into_iter()
        .filter(|(_, v)| v.len() >= 4 && v.contains(&0) && v.contains(&1) && v.contains(&3))
        .max_by_key(|(_, v)| v.len())
        .map(|(off, _)| off);
    Some(ButtonSeam {
        new_got,
        div_child_got,
        size,
        handler_offset,
        variant_offset: variant_offset.filter(|&v| Some(v) != full_width_offset),
        full_width_offset,
        icon_offset,
        icon_only_offset,
    })
}

/// `TextButton::new(id, label)`: the small function that loads the `text-button` element
/// kind (11 bytes) and clears its click handler with `and qword ptr [r15 + disp32], 0`.
fn locate_text_button_new(
    text_va: u64,
    text: &[u8],
    ro_va: u64,
    ro: &[u8],
    starts: &[u64],
) -> Option<(u64, u32)> {
    let mut pos = 0;
    while let Some(off) = memmem::find(&ro[pos..], b"text-button") {
        let va = ro_va + (pos + off) as u64;
        pos += off + 1;
        for lea in lea_refs(text_va, text, va) {
            let Some((s, e)) = enclosing_function(starts, lea) else {
                continue;
            };
            if e - s > 0x100 {
                continue;
            }
            let body = &text[(s - text_va) as usize..(e - text_va) as usize];
            let after = &body[(lea - s) as usize..];
            if memmem::find(after, &[0x48, 0xc7, 0x46, 0x10, 0x0b, 0, 0, 0]).is_none() {
                continue;
            }
            let Some(st) = memmem::find(after, &[0x49, 0x83, 0xa7]) else {
                continue;
            };
            if after.get(st + 7) != Some(&0) {
                continue;
            }
            let off = u32::from_le_bytes(after[st + 3..st + 7].try_into().ok()?);
            return Some((s, off));
        }
    }
    None
}

/// `Div::child::<TextButton>`: the first GOT call after a `TextButton::new` call whose
/// target moves a 0x88-byte `Div` out, the same shape as every `Div::child` monomorph.
fn locate_div_child_text_button(
    text_va: u64,
    text: &[u8],
    new_fn: u64,
    relocs: &std::collections::HashMap<u64, u64>,
    starts: &[u64],
) -> Option<(u64, u64)> {
    for (at, target) in direct_calls(text_va, text) {
        if target != new_fn {
            continue;
        }
        let rel = (at - text_va) as usize;
        let window = &text[rel + 5..(rel + 0x40).min(text.len())];
        let Some(&(_, slot)) = indirect_calls(at + 5, window).first() else {
            continue;
        };
        let Some(&f) = relocs.get(&slot) else {
            continue;
        };
        let Some((s, e)) = enclosing_function(starts, f) else {
            continue;
        };
        if s != f || e - s > 0x100 {
            continue;
        }
        let body = &text[(s - text_va) as usize..(e - text_va) as usize];
        if memmem::find(body, &[0xb9, 0x88, 0, 0, 0]).is_some()
            && memmem::find(body, &[0xf3, 0xa4]).is_some()
        {
            return Some((f, at));
        }
    }
    None
}

/// `call qword ptr [rip + disp32]` sites in `body`, as `(instruction VA, GOT slot VA)`.
fn indirect_calls(base_va: u64, body: &[u8]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 6 <= body.len() {
        if body[i] == 0xff && body[i + 1] == 0x15 {
            let d = i32::from_le_bytes(body[i + 2..i + 6].try_into().unwrap()) as i64;
            out.push((
                base_va + i as u64,
                (base_va + i as u64 + 6).wrapping_add_signed(d),
            ));
            i += 6;
            continue;
        }
        i += 1;
    }
    out
}

fn direct_calls(base_va: u64, body: &[u8]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 5 <= body.len() {
        if body[i] == 0xe8 {
            let d = i32::from_le_bytes(body[i + 1..i + 5].try_into().unwrap()) as i64;
            out.push((
                base_va + i as u64,
                (base_va + i as u64 + 5).wrapping_add_signed(d),
            ));
            i += 5;
            continue;
        }
        i += 1;
    }
    out
}

pub fn locate_gpui_builders_bytes(
    bytes: &[u8],
    seam: &PageRenderSeam,
) -> Result<Option<GpuiSeam>, ScanError> {
    if matches!(FileKind::parse(bytes), Ok(FileKind::Pe64)) {
        return Ok(None);
    }
    let elf = ElfFile64::<Endianness>::parse(bytes)
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let (Some(text), Some(rodata)) = (elf.section_by_name(".text"), elf.section_by_name(".rodata"))
    else {
        return Ok(None);
    };
    let text_va = text.address();
    let text_bytes = text
        .data()
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let ro_va = rodata.address();
    let ro_bytes = rodata
        .data()
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let relocs = relative_relocation_map(&elf);

    let Some(handler) = seam.dev_options_handler_vaddr else {
        return Ok(None);
    };
    let lea_va = if let Some(off) = memmem::find(ro_bytes, b"set-devmodeDeveloper Mode") {
        let anchor_va = ro_va + off as u64;
        let Some(&lea_va) = lea_refs(text_va, text_bytes, anchor_va).first() else {
            return Ok(None);
        };
        lea_va
    } else {
        let Some((_, lea_va)) = devmode_string_refs(text_va, text_bytes, ro_va, ro_bytes)
            .into_iter()
            .filter(|(_, va)| *va > handler && *va < seam.render_fn_end_vaddr)
            .min_by_key(|(_, va)| *va)
        else {
            return Ok(None);
        };
        lea_va
    };
    if lea_va <= handler || lea_va >= seam.render_fn_end_vaddr {
        return Ok(None);
    }
    let row_end = (lea_va + 0x300).min(seam.render_fn_end_vaddr);
    let body = &text_bytes[(handler - text_va) as usize..(row_end - text_va) as usize];
    let gots = indirect_calls(handler, body);
    if gots.len() < 14 {
        return Ok(None);
    }
    // Call order inside the row, which the compiler keeps because each builder consumes
    // the value the previous one returned.
    let slot = |i: usize| gots[i].1;
    let caller_loc_vaddr = {
        // `lea rsi, [rip + Location]` right before `Div::new`.
        let at = (gots[0].0 - handler) as usize;
        let back = &body[at.saturating_sub(16)..at];
        let Some(pos) = memmem::rfind(back, &[0x48, 0x8d, 0x35]) else {
            return Ok(None);
        };
        let ins_va = handler + (at.saturating_sub(16) + pos) as u64;
        let d = i32::from_le_bytes(
            body[(ins_va - handler) as usize + 3..(ins_va - handler) as usize + 7]
                .try_into()
                .unwrap(),
        ) as i64;
        (ins_va + 7).wrapping_add_signed(d)
    };

    let switch_on_change_got = slot(10);
    let Some(&on_change_fn) = relocs.get(&switch_on_change_got) else {
        return Ok(None);
    };
    let starts = eh_frame_starts(&elf).unwrap_or_default();
    let Some((oc_start, oc_end)) = enclosing_function(&starts, on_change_fn) else {
        return Ok(None);
    };
    let oc_body = &text_bytes[(oc_start - text_va) as usize..(oc_end - text_va) as usize];
    let Some(&(_, alloc_or_oom_vaddr)) = direct_calls(oc_start, oc_body).first() else {
        return Ok(None);
    };
    // `mov qword ptr [rbx + disp32], r15` stores the freshly allocated `Rc`.
    let Some(st) = memmem::find(oc_body, &[0x4c, 0x89, 0xbb]) else {
        return Ok(None);
    };
    let switch_handler_offset = u32::from_le_bytes(oc_body[st + 3..st + 7].try_into().unwrap());

    // `Section::new` boxes its `Div` with `Div::into_any_element` right after copying
    // the 0x88-byte `Div` in, which pins that GOT slot to the `Div` monomorphization.
    let section_got = slot(12);
    let Some(&section_fn) = relocs.get(&section_got) else {
        return Ok(None);
    };
    let Some((so_start, so_end)) = enclosing_function(&starts, section_fn) else {
        return Ok(None);
    };
    let so_body = &text_bytes[(so_start - text_va) as usize..(so_end - text_va) as usize];
    let Some(&(_, inner_got)) = indirect_calls(so_start, so_body).get(1) else {
        return Ok(None);
    };
    let Some(&inner_fn) = relocs.get(&inner_got) else {
        return Ok(None);
    };
    let Some((si_start, si_end)) = enclosing_function(&starts, inner_fn) else {
        return Ok(None);
    };
    let si_body = &text_bytes[(si_start - text_va) as usize..(si_end - text_va) as usize];
    let Some(&(_, div_into_any_got)) = indirect_calls(si_start, si_body)
        .into_iter()
        .find(|&(at, _)| {
            let rel = (at - si_start) as usize;
            memmem::find(&si_body[rel.saturating_sub(16)..rel], &[0xf3, 0xa4]).is_some()
        })
        .as_ref()
    else {
        return Ok(None);
    };

    // The two by-value `Switch` setters are the only direct calls in the row.
    let directs = direct_calls(handler, body);
    let Some(&(_, switch_label_vaddr)) = directs
        .iter()
        .find(|&&(at, _)| at > gots[6].0 && at < gots[7].0)
    else {
        return Ok(None);
    };
    let Some(&(_, switch_description_vaddr)) = directs
        .iter()
        .find(|&&(at, _)| at > gots[8].0 && at < gots[9].0)
    else {
        return Ok(None);
    };
    // The formatter is called with the `DEVELOPER_MODE_HELP_TEXT` key in `rsi`.
    let Some(key_off) = memmem::find(ro_bytes, b"DEVELOPER_MODE_HELP_TEXT") else {
        return Ok(None);
    };
    let key_va = ro_va + key_off as u64;
    let fmt_window = &text_bytes[(gots[7].0 - text_va) as usize..(gots[8].0 - text_va) as usize];
    if lea_refs(gots[7].0, fmt_window, key_va).is_empty() {
        return Ok(None);
    }
    let Some((text_button_new_vaddr, text_button_handler_offset)) =
        locate_text_button_new(text_va, text_bytes, ro_va, ro_bytes, &starts)
    else {
        return Ok(None);
    };
    let Some((div_child_text_button_vaddr, row_fn)) =
        locate_div_child_text_button(text_va, text_bytes, text_button_new_vaddr, &relocs, &starts)
    else {
        return Ok(None);
    };
    // That caller builds its row as `div().flex().flex_wrap().items_center().gap(spacing(12))`,
    // with the token loaded by `push 0xc; pop rdi` right before the spacing call.
    let Some((rf_start, rf_end)) = enclosing_function(&starts, row_fn) else {
        return Ok(None);
    };
    let rf_body = &text_bytes[(rf_start - text_va) as usize..(rf_end - text_va) as usize];
    let rf_calls = indirect_calls(rf_start, rf_body);
    let Some(sp_idx) = rf_calls.iter().position(|&(at, _)| {
        let rel = (at - rf_start) as usize;
        rel >= 3 && rf_body[rel - 3..rel] == [0x6a, 0x0c, 0x5f]
    }) else {
        return Ok(None);
    };
    if sp_idx == 0 || rf_calls[sp_idx - 3].1 != slot(1) {
        return Ok(None);
    }
    let spacing_got = rf_calls[sp_idx].1;
    let div_items_center_got = rf_calls[sp_idx - 1].1;
    let Some(&(_, div_gap_got)) = rf_calls.get(sp_idx + 1) else {
        return Ok(None);
    };

    let Some(text_new_got) =
        locate_text_new(text_va, text_bytes, ro_va, ro_bytes, &starts, &relocs)
    else {
        return Ok(None);
    };
    let Some(text_into_any_got) =
        locate_text_into_any(text_va, text_bytes, ro_va, ro_bytes, &starts, &relocs)
    else {
        return Ok(None);
    };

    let style = locate_style_setters(&elf, text_va, text_bytes, &starts, &relocs, div_gap_got);
    let button = locate_button(text_va, text_bytes, ro_va, ro_bytes, &starts, &relocs);
    let icons = locate_icons(&elf, ro_va, ro_bytes, &relocs);

    Ok(Some(GpuiSeam {
        caller_loc_vaddr,
        div_new_got: slot(0),
        div_flex_got: slot(1),
        div_flex_col_got: slot(2),
        switch_new_got: slot(5),
        switch_on_change_got,
        switch_into_element_got: slot(11),
        section_got,
        div_child_section_got: slot(13),
        div_into_any_got,
        switch_label_vaddr,
        switch_description_vaddr,
        intl_format_got: slot(8),
        alloc_or_oom_vaddr,
        switch_handler_offset,
        spacing_got,
        div_items_center_got,
        div_gap_got,
        text_button_new_vaddr,
        div_child_text_button_vaddr,
        text_button_handler_offset,
        text_new_got,
        text_into_any_got,
        style,
        button,
        icons,
    }))
}

/// `R_X86_64_RELATIVE` slot -> target map, which gives the link-time value of every
/// GOT entry without running the program.
fn relative_relocation_map(elf: &ElfFile64<Endianness>) -> std::collections::HashMap<u64, u64> {
    let endian = elf.endian();
    let mut map = std::collections::HashMap::new();
    for section in elf.elf_section_table().iter() {
        if section.sh_type(endian) != SHT_RELA {
            continue;
        }
        if let Ok(Some((relas, _))) = section.rela(endian, elf.data()) {
            for rela in relas {
                if rela.r_type(endian, false) == R_X86_64_RELATIVE {
                    let addend = rela.r_addend(endian);
                    if addend > 0 {
                        map.insert(rela.r_offset(endian), addend as u64);
                    }
                }
            }
        }
    }
    map
}

/// One colour of Phoenix's built-in theme file, stored as eight lowercase hex digits
/// (`rrggbbaa`) at `vaddr`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThemeColorSlot {
    pub theme: String,
    pub mode: String,
    pub token: String,
    pub vaddr: u64,
    pub value: [u8; 8],
}

/// Phoenix's built-in theme file (`themes/mana.json`), embedded in `.rodata` as the JSON that
/// `mana-gpui` parses at startup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManaThemeSeam {
    pub vaddr: u64,
    pub len: u64,
    pub slots: Vec<ThemeColorSlot>,
}

pub(crate) const MANA_THEME_ANCHOR: &[u8] = b"\"generated\": \"mana-gpui/tools/gen_tokens.py";
const MANA_THEME_MIN_SLOTS: usize = 100;

pub fn locate_mana_theme_path(path: impl AsRef<Path>) -> Result<Option<ManaThemeSeam>, ScanError> {
    let path_ref = path.as_ref();
    let bytes = fs::read(path_ref).map_err(|source| ScanError::Io {
        path: path_ref.display().to_string(),
        source,
    })?;
    locate_mana_theme_bytes(&bytes)
}

pub fn locate_mana_theme_bytes(bytes: &[u8]) -> Result<Option<ManaThemeSeam>, ScanError> {
    if macho::MachOImage::is_macho64(bytes) {
        let image = macho::MachOImage::parse(bytes).map_err(ScanError::InvalidElf)?;
        let Some(anchor) = memmem::find(bytes, MANA_THEME_ANCHOR) else {
            return Ok(None);
        };
        let window = &bytes[anchor.saturating_sub(512)..anchor];
        let Some(open) = memmem::rfind(window, b"{\n  \"name\": ") else {
            return Ok(None);
        };
        let start = anchor.saturating_sub(512) + open;
        let Some(len) = json_object_len(&bytes[start..]) else {
            return Ok(None);
        };
        let Some(slots) = parse_theme_slots(&bytes[start..start + len]) else {
            return Ok(None);
        };
        let Some(base) = image.file_offset_to_vaddr(start as u64) else {
            return Ok(None);
        };
        return Ok(Some(ManaThemeSeam {
            vaddr: base,
            len: len as u64,
            slots: slots
                .into_iter()
                .map(|s| ThemeColorSlot {
                    theme: s.theme,
                    mode: s.mode,
                    token: s.token,
                    vaddr: base + s.offset as u64,
                    value: s.value,
                })
                .collect(),
        }));
    }

    if matches!(FileKind::parse(bytes), Ok(FileKind::Pe64)) {
        return pe::locate_mana_theme_pe(bytes);
    }

    let elf = ElfFile64::<Endianness>::parse(bytes)
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let rodata = elf
        .section_by_name(".rodata")
        .ok_or(ScanError::MissingSection(".rodata"))?;
    let ro = rodata
        .data()
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let ro_va = rodata.address();
    let Some(anchor) = memmem::find(ro, MANA_THEME_ANCHOR) else {
        return Ok(None);
    };
    let window = &ro[anchor.saturating_sub(512)..anchor];
    let Some(open) = memmem::rfind(window, b"{\n  \"name\": ") else {
        return Ok(None);
    };
    let start = anchor.saturating_sub(512) + open;
    let Some(len) = json_object_len(&ro[start..]) else {
        return Ok(None);
    };
    let Some(slots) = parse_theme_slots(&ro[start..start + len]) else {
        return Ok(None);
    };
    let base = ro_va + start as u64;
    Ok(Some(ManaThemeSeam {
        vaddr: base,
        len: len as u64,
        slots: slots
            .into_iter()
            .map(|s| ThemeColorSlot {
                theme: s.theme,
                mode: s.mode,
                token: s.token,
                vaddr: base + s.offset as u64,
                value: s.value,
            })
            .collect(),
    }))
}

/// Length of the JSON object starting at `bytes[0] == b'{'`, string-aware.
pub(crate) fn json_object_len(bytes: &[u8]) -> Option<usize> {
    if bytes.first() != Some(&b'{') {
        return None;
    }
    let (mut depth, mut in_str, mut esc) = (0usize, false, false);
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            match (esc, b) {
                (true, _) => esc = false,
                (false, b'\\') => esc = true,
                (false, b'"') => in_str = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            0 => return None,
            _ => {}
        }
    }
    None
}

pub struct RawThemeSlot {
    pub theme: String,
    pub mode: String,
    pub token: String,
    pub offset: usize,
    pub value: [u8; 8],
}

fn quoted_pair(line: &[u8]) -> Option<(&str, &[u8], usize)> {
    let rest = line.strip_prefix(b"\"")?;
    let k_end = memchr::memchr(b'"', rest)?;
    let key = std::str::from_utf8(&rest[..k_end]).ok()?;
    let after = rest[k_end + 1..].strip_prefix(b": \"")?;
    let v_end = memchr::memchr(b'"', after)?;
    let value_off = 1 + k_end + 1 + 3;
    Some((key, &after[..v_end], value_off))
}

/// Walks the pretty-printed theme file line by line and returns every `colors` entry. Any
/// line inside `colors` that is not `"token": "#rrggbbaa"` rejects the whole file, so a
/// changed format turns the feature off instead of patching the wrong bytes.
pub fn parse_theme_slots(blob: &[u8]) -> Option<Vec<RawThemeSlot>> {
    let (mut theme, mut mode) = (None::<String>, None::<String>);
    let mut in_colors = false;
    let mut out = Vec::new();
    let mut pos = 0;
    for raw in blob.split(|&b| b == b'\n') {
        let line_start = pos;
        pos += raw.len() + 1;
        let indent = raw.iter().take_while(|&&b| b == b' ').count();
        let line = &raw[indent..];
        if in_colors {
            if line.starts_with(b"}") {
                in_colors = false;
                continue;
            }
            let (token, value, voff) = quoted_pair(line)?;
            let hex = value.strip_prefix(b"#")?;
            if hex.len() != 8
                || !hex
                    .iter()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
            {
                return None;
            }
            out.push(RawThemeSlot {
                theme: theme.clone()?,
                mode: mode.clone()?,
                token: token.to_string(),
                offset: line_start + indent + voff + 1,
                value: hex.try_into().ok()?,
            });
        } else if line.starts_with(b"\"colors\": {") {
            in_colors = true;
        } else if let Some((key, value, _)) = quoted_pair(line) {
            match key {
                "id" => theme = Some(std::str::from_utf8(value).ok()?.to_string()),
                "mode" => mode = Some(std::str::from_utf8(value).ok()?.to_string()),
                _ => {}
            }
        }
    }
    (!in_colors && out.len() >= MANA_THEME_MIN_SLOTS).then_some(out)
}

#[cfg(test)]
mod mana_theme_tests {
    use super::*;

    fn sample(n: usize) -> String {
        let mut s = String::from(
            "{\n  \"name\": \"Mana\",\n  \"themes\": [\n    {\n      \"id\": \"dark\",\n      \"mode\": \"dark\",\n      \"colors\": {\n",
        );
        for i in 0..n {
            s += &format!("        \"tok-{i}\": \"#0102030{}\",\n", i % 10);
        }
        s += "      }\n    }\n  ]\n}";
        s
    }

    #[test]
    fn parses_slots_at_hex_offsets() {
        let s = sample(120);
        assert_eq!(json_object_len(s.as_bytes()), Some(s.len()));
        let slots = parse_theme_slots(s.as_bytes()).unwrap();
        assert_eq!(slots.len(), 120);
        let slot = &slots[7];
        assert_eq!(&s.as_bytes()[slot.offset..slot.offset + 8], b"01020307");
        assert_eq!(
            (slot.theme.as_str(), slot.mode.as_str(), slot.token.as_str()),
            ("dark", "dark", "tok-7")
        );
    }

    #[test]
    fn rejects_unexpected_colour_format() {
        let s = sample(120).replace("\"tok-3\": \"#01020303\"", "\"tok-3\": \"red\"");
        assert!(parse_theme_slots(s.as_bytes()).is_none());
        assert!(parse_theme_slots(sample(5).as_bytes()).is_none());
    }
}

/// macOS split-renderer seam. Unlike the ELF build, internal renderers are reached
/// through direct BL instructions or small type-erasure accessors rather than GOT slots.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacOSPageHookSeam {
    pub activity_privacy_render_fn_vaddr: Option<u64>,
    pub activity_privacy_thunk_vaddr: Option<u64>,
    pub registered_games_render_fn_vaddr: Option<u64>,
    pub registered_games_call_vaddrs: Vec<u64>,
    pub experiments_render_fn_vaddr: u64,
    pub experiments_call_vaddrs: Vec<u64>,
    pub build_render_fn_vaddr: u64,
    pub build_type_accessor_vaddr: u64,
    pub build_render_wrapper_vaddr: u64,
    pub developer_render_fn_vaddr: u64,
    pub developer_call_vaddrs: Vec<u64>,
    pub caller_loc_vaddr: u64,
    pub div_new_vaddr: u64,
    pub div_flex_vaddr: u64,
    pub div_flex_col_vaddr: u64,
    pub spacing_vaddr: u64,
    pub div_gap_vaddr: u64,
    pub text_new_vaddr: u64,
    pub div_child_text_vaddr: u64,
    pub button_new_vaddr: Option<u64>,
    pub button_on_click_vaddr: Option<u64>,
    pub button_on_click_capture_size: usize,
    pub button_handler_offset: usize,
    pub div_child_button_vaddr: Option<u64>,
    pub element_append_vaddr: Option<u64>,
    pub switch_new_vaddr: Option<u64>,
    pub switch_label_vaddr: Option<u64>,
    pub switch_on_change_vaddr: Option<u64>,
    pub switch_on_change_capture_size: usize,
    pub switch_handler_offset: usize,
    pub switch_into_element_vaddr: Option<u64>,
    pub section_vaddr: u64,
    pub shared_string_from_static_vaddr: u64,
    pub code_cave_vaddrs: Vec<u64>,
}


pub const MACOS_GATEWAY_HELPER_PROLOGUE: [u8; 44] = [
    0xff, 0x83, 0x05, 0xd1, 0xfc, 0x6f, 0x10, 0xa9, 0xfa, 0x67, 0x11, 0xa9, 0xf8, 0x5f,
    0x12, 0xa9, 0xf6, 0x57, 0x13, 0xa9, 0xf4, 0x4f, 0x14, 0xa9, 0xfd, 0x7b, 0x15, 0xa9,
    0xfd, 0x43, 0x05, 0x91, 0xe6, 0x9f, 0x01, 0xa9, 0xe2, 0x97, 0x00, 0xa9, 0xe3, 0x13,
    0x03, 0xa9,
];

pub const MACOS_GATEWAY_CALLBACK_PROLOGUE: [u8; 64] = [
    0xff, 0x03, 0x02, 0xd1, 0xfc, 0x6f, 0x02, 0xa9, 0xfa, 0x67, 0x03, 0xa9, 0xf8, 0x5f,
    0x04, 0xa9, 0xf6, 0x57, 0x05, 0xa9, 0xf4, 0x4f, 0x06, 0xa9, 0xfd, 0x7b, 0x07, 0xa9,
    0xfd, 0xc3, 0x01, 0x91, 0xf3, 0x03, 0x05, 0xaa, 0xf4, 0x03, 0x04, 0xaa, 0xf5, 0x03,
    0x03, 0xaa, 0xf6, 0x03, 0x02, 0xaa, 0xf7, 0x03, 0x01, 0xaa, 0xf8, 0x03, 0x00, 0xaa,
    0x48, 0x05, 0x80, 0x52, 0xe8, 0x0b, 0x00, 0xb9,
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacOSGatewayDispatchSeam {
    pub helper_vaddr: Option<u64>,
    pub callback_vaddr: Option<u64>,
}

pub fn locate_macos_gateway_dispatch_bytes(
    bytes: &[u8],
) -> Result<Option<MacOSGatewayDispatchSeam>, ScanError> {
    if !macho::MachOImage::is_macho64(bytes) {
        return Ok(None);
    }
    let image = macho::MachOImage::parse(bytes).map_err(ScanError::InvalidElf)?;
    let Some(text) = image.text_section() else {
        return Ok(None);
    };
    let Some(code) = image.section_data(text) else {
        return Ok(None);
    };
    let find = |pattern: &[u8]| {
        memmem::find(code, pattern).map(|pos| text.address + pos as u64)
    };
    let seam = MacOSGatewayDispatchSeam {
        helper_vaddr: find(&MACOS_GATEWAY_HELPER_PROLOGUE),
        callback_vaddr: find(&MACOS_GATEWAY_CALLBACK_PROLOGUE),
    };
    Ok((seam.helper_vaddr.is_some() || seam.callback_vaddr.is_some()).then_some(seam))
}

fn macho_data_addresses(image: &macho::MachOImage<'_>, needle: &[u8]) -> Vec<u64> {
    memmem::find_iter(image.data, needle)
        .filter_map(|off| image.file_offset_to_vaddr(off as u64))
        .collect()
}

fn macho_direct_calls_in(image: &macho::MachOImage<'_>, start: u64, end: u64) -> Vec<(u64, u64)> {
    let Some(section) = image.text_section() else {
        return Vec::new();
    };
    let Some(bytes) = image.section_data(section) else {
        return Vec::new();
    };
    if start < section.address || end <= start || end - section.address > bytes.len() as u64 {
        return Vec::new();
    }
    let body = &bytes[(start - section.address) as usize..(end - section.address) as usize];
    macho::arm64_direct_calls(start, body)
}

#[derive(Debug, Clone, Copy)]
struct MachoAnchorReference {
    needle_index: usize,
    occurrence: usize,
    target: u64,
    reference_start: u64,
    function: (u64, u64),
}

fn macho_anchor_references(
    image: &macho::MachOImage<'_>,
    needles: &[&[u8]],
) -> Vec<MachoAnchorReference> {
    use std::collections::HashSet;

    let Some(text) = image.text_section() else {
        return Vec::new();
    };
    let Some(text_bytes) = image.section_data(text) else {
        return Vec::new();
    };
    let mut owners: HashMap<u64, Vec<(usize, usize)>> = HashMap::new();
    let mut targets = HashSet::new();
    for (needle_index, needle) in needles.iter().enumerate() {
        for (occurrence, target) in macho_data_addresses(image, needle).into_iter().enumerate() {
            owners
                .entry(target)
                .or_default()
                .push((needle_index, occurrence));
            targets.insert(target);
        }
    }
    if targets.is_empty() {
        return Vec::new();
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for reference in macho::arm64_refs_to_targets(text.address, text_bytes, &targets) {
        let Some(function) = image.function_containing(reference.start) else {
            continue;
        };
        if function.1 - function.0 < 0x100 {
            continue;
        }
        let Some(indices) = owners.get(&reference.target) else {
            continue;
        };
        for &(needle_index, occurrence) in indices {
            if seen.insert((needle_index, reference.target, function)) {
                out.push(MachoAnchorReference {
                    needle_index,
                    occurrence,
                    target: reference.target,
                    reference_start: reference.start,
                    function,
                });
            }
        }
    }
    out
}

fn macho_renderer_from_scan(
    scan: &[MachoAnchorReference],
    needle_index: usize,
) -> Option<(u64, u64)> {
    let mut hits = scan
        .iter()
        .filter(|hit| hit.needle_index == needle_index)
        .collect::<Vec<_>>();
    hits.sort_by_key(|hit| (hit.occurrence, hit.reference_start));
    hits.first().map(|hit| hit.function)
}

fn macho_first_ret(image: &macho::MachOImage<'_>, start: u64, end: u64) -> Option<u64> {
    let bytes = image.read_bytes(start, (end - start) as usize)?;
    memmem::find(bytes, &[0xc0, 0x03, 0x5f, 0xd6]).map(|at| start + at as u64)
}

fn macho_adrp_add_result(image: &macho::MachOImage<'_>, at: u64) -> Option<(u64, u64)> {
    let bytes = image.read_bytes(at, 8)?;
    let adrp = u32::from_le_bytes(bytes[..4].try_into().ok()?);
    let add = u32::from_le_bytes(bytes[4..].try_into().ok()?);
    let reg = adrp & 31;
    if add & 0x1f != reg || (add >> 5) & 31 != reg || add & 0x7f80_0000 != 0x1100_0000 {
        return None;
    }
    let page = macho::arm64_pc_relative_address(adrp, at)?;
    let shift = if add & 0x00c0_0000 == 0x0040_0000 {
        12
    } else {
        0
    };
    let imm = ((add >> 10) & 0xfff) as u64;
    Some((reg as u64, page + (imm << shift)))
}

fn macho_caller_loc_before(image: &macho::MachOImage<'_>, call: u64) -> Option<u64> {
    let mut at = call;
    while at > call.saturating_sub(0x30) {
        at -= 4;
        if let Some((0, target)) = macho_adrp_add_result(image, at) {
            return Some(target);
        }
    }
    None
}

fn macho_activity_privacy_render(
    image: &macho::MachOImage<'_>,
    scan: &[MachoAnchorReference],
    branch_hits: &HashMap<u64, Vec<(u64, bool)>>,
    first_needle: usize,
    needle_count: usize,
) -> Option<(u64, Option<u64>)> {
    use std::collections::{HashMap, HashSet};

    let mut functions: HashMap<(u64, u64), HashSet<u64>> = HashMap::new();
    for hit in scan
        .iter()
        .filter(|hit| (first_needle..first_needle + needle_count).contains(&hit.needle_index))
    {
        functions
            .entry(hit.function)
            .or_default()
            .insert(hit.target);
    }
    let ((render, _), _) = functions.into_iter().max_by_key(|(_, hits)| hits.len())?;
    let thunk = branch_hits
        .get(&render)
        .into_iter()
        .flatten()
        .filter(|(_, is_call)| !*is_call)
        .map(|(pc, _)| *pc)
        .find(|pc| {
            image.function_containing(*pc).is_some_and(|(start, end)| {
                start == *pc
                    && end - start == 4
                    && image.read_bytes(start, 4).is_some_and(|raw| {
                        u32::from_le_bytes(raw.try_into().unwrap()) & 0xfc00_0000 == 0x1400_0000
                    })
            })
        });
    Some((render, thunk))
}

fn macho_registered_games_render(
    scan: &[MachoAnchorReference],
    branch_hits: &HashMap<u64, Vec<(u64, bool)>>,
    needle_index: usize,
) -> Option<(u64, Vec<u64>)> {
    let render = macho_renderer_from_scan(scan, needle_index)?.0;
    let call_vaddrs = branch_hits
        .get(&render)
        .into_iter()
        .flatten()
        .filter(|(_, is_call)| *is_call)
        .map(|(pc, _)| *pc)
        .collect();
    Some((render, call_vaddrs))
}

fn macho_function_body<'a>(
    image: &'a macho::MachOImage<'a>,
    start: u64,
    end: u64,
) -> Option<&'a [u8]> {
    let text = image.text_section()?;
    let bytes = image.section_data(text)?;
    if start < text.address || end <= start || end - text.address > bytes.len() as u64 {
        return None;
    }
    Some(&bytes[(start - text.address) as usize..(end - text.address) as usize])
}

fn macho_button_new_from_scan(
    image: &macho::MachOImage<'_>,
    anchor_scan: &[MachoAnchorReference],
    needle_index: usize,
) -> Option<u64> {
    let mut counts: HashMap<u64, usize> = HashMap::new();
    for hit in anchor_scan
        .iter()
        .filter(|hit| hit.needle_index == needle_index)
    {
        for (pc, target) in macho_direct_calls_in(image, hit.function.0, hit.function.1) {
            if pc < hit.reference_start || pc - hit.reference_start > 0x50 {
                continue;
            }
            if image
                .function_containing(target)
                .is_some_and(|(start, _)| start == target)
            {
                *counts.entry(target).or_default() += 1;
            }
        }
    }
    counts
        .into_iter()
        .max_by_key(|(_, count)| *count)
        .map(|(target, _)| target)
}

/// Returns the captured closure size for a monomorphized `Button::on_click`.
/// These helpers box the closure with the global allocator, then store the
/// resulting `Rc` pair at object+0x60. The allocation size is the capture size
/// plus the two refcount words.
fn macho_button_on_click_shape(
    image: &macho::MachOImage<'_>,
    function: u64,
) -> Option<(usize, usize)> {
    let (start, end) = image.function_containing(function)?;
    if start != function || !(0x70..=0x180).contains(&(end - start)) {
        return None;
    }
    let body = macho_function_body(image, start, end)?;
    let mut allocation = None;
    let mut handler_offset = None;
    for insn in body
        .chunks_exact(4)
        .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
    {
        if (insn & 0xff80_0000) == 0x5280_0000 && insn & 0x1f == 0 {
            let imm = ((insn >> 5) & 0xffff) as usize;
            if imm == 0x20 || imm == 0x30 {
                allocation = Some(imm);
            }
        }
        if (insn & 0xffc0_0000) == 0xa900_0000 && ((insn >> 10) & 0x1f) == 8 {
            let offset = ((insn >> 15) & 0x7f) as usize * 8;
            if (0x40..=0x100).contains(&offset) {
                handler_offset = Some(offset);
            }
        }
    }
    Some((allocation?.checked_sub(0x10)?, handler_offset?))
}

fn macho_arm64_movz(insn: u32, register: u32) -> Option<u32> {
    ((insn & 0xff80_001f) == (0x5280_0000 | register)).then(|| (insn >> 5) & 0xffff)
}

fn macho_arm64_str_offset(insn: u32, bytes: u32) -> Option<usize> {
    let (opcode, scale) = match bytes {
        1 => (0x39, 0),
        2 => (0x79, 1),
        4 => (0xb9, 2),
        8 => (0xf9, 3),
        _ => return None,
    };
    if insn >> 24 != opcode || insn & 0x0040_0000 != 0 {
        return None;
    }
    Some((((insn >> 10) & 0xfff) << scale) as usize)
}

fn macho_function_instructions(
    image: &macho::MachOImage<'_>,
    start: u64,
    end: u64,
) -> Option<Vec<u32>> {
    Some(
        macho_function_body(image, start, end)?
            .chunks_exact(4)
            .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
            .collect(),
    )
}

fn macho_switch_constructors(image: &macho::MachOImage<'_>) -> Vec<u64> {
    let Some(text) = image.text_section() else {
        return Vec::new();
    };
    let Some(text_bytes) = image.section_data(text) else {
        return Vec::new();
    };
    let copy_size_insn = 0x5280_3d02u32.to_le_bytes();
    let mut found = Vec::new();
    for offset in memmem::find_iter(text_bytes, &copy_size_insn) {
        let at = text.address + offset as u64;
        let Some((start, end)) = image.function_containing(at) else {
            continue;
        };
        if !(0xc0..=0x180).contains(&(end - start)) {
            continue;
        }
        let Some(insns) = macho_function_instructions(image, start, end) else {
            continue;
        };
        let matches = insns
            .iter()
            .any(|insn| macho_arm64_movz(*insn, 2) == Some(0x1e8))
            && [0x210usize, 0x228, 0x250].iter().all(|offset| {
                insns
                    .iter()
                    .any(|insn| macho_arm64_str_offset(*insn, 1) == Some(*offset))
            })
            && insns
                .iter()
                .any(|insn| macho_arm64_str_offset(*insn, 8) == Some(0x240));
        if matches && !found.contains(&start) {
            found.push(start);
        }
    }
    found
}

fn macho_switch_on_change_shape(
    image: &macho::MachOImage<'_>,
    function: u64,
) -> Option<(usize, usize)> {
    let (start, end) = image.function_containing(function)?;
    if start != function || !(0x70..=0x140).contains(&(end - start)) {
        return None;
    }
    let insns = macho_function_instructions(image, start, end)?;
    let mut allocation = None;
    for insn in insns.iter().copied() {
        if let Some(imm) = macho_arm64_movz(insn, 0) {
            if matches!(imm, 0x20 | 0x28 | 0x30) {
                allocation = Some(imm as usize);
            }
        }
    }
    let copies_object = insns
        .iter()
        .any(|insn| macho_arm64_movz(*insn, 2) == Some(0x258));
    let stores_handler = insns
        .iter()
        .any(|insn| macho_arm64_str_offset(*insn, 8) == Some(0x240));
    let stores_vtable = insns
        .iter()
        .any(|insn| macho_arm64_str_offset(*insn, 8) == Some(0x248));
    (copies_object && stores_handler && stores_vtable)
        .then_some((allocation?.checked_sub(0x10)?, 0x240))
}

fn macho_arm64_add_imm(insn: u32, register: u32) -> Option<usize> {
    if (insn >> 5) & 0x1f != register {
        return None;
    }
    if insn & 0xff80_0000 != 0x9100_0000 {
        return None;
    }
    let shift = if insn & 0x0040_0000 != 0 { 12 } else { 0 };
    Some((((insn >> 10) & 0xfff) << shift) as usize)
}

fn macho_switch_label_shape(image: &macho::MachOImage<'_>, function: u64) -> bool {
    let Some((start, end)) = image.function_containing(function) else {
        return false;
    };
    if start != function || !(0x60..=0xc0).contains(&(end - start)) {
        return false;
    }
    let Some(insns) = macho_function_instructions(image, start, end) else {
        return false;
    };
    insns
        .iter()
        .any(|insn| macho_arm64_movz(*insn, 2) == Some(0x258))
        && insns
            .iter()
            .any(|insn| macho_arm64_add_imm(*insn, 0) == Some(0x228))
        && !insns
            .iter()
            .any(|insn| macho_arm64_str_offset(*insn, 8) == Some(0x240))
}

fn macho_switch_control_seams(
    image: &macho::MachOImage<'_>,
    branch_hits: &HashMap<u64, Vec<(u64, bool)>>,
) -> (Option<u64>, Option<u64>, Option<u64>, usize, usize) {
    for switch_new in macho_switch_constructors(image) {
        let mut label = None;
        let mut on_change = None;
        let mut capture = 0;
        let mut handler_offset = 0;
        for (pc, is_call) in branch_hits.get(&switch_new).into_iter().flatten() {
            if !*is_call {
                continue;
            }
            let Some((caller_start, caller_end)) = image.function_containing(*pc) else {
                continue;
            };
            let calls = macho_direct_calls_in(image, caller_start, caller_end);
            let Some(index) = calls.iter().position(|(_, target)| *target == switch_new) else {
                continue;
            };
            for (_, target) in calls.iter().skip(index + 1).take(12) {
                if label.is_none() && macho_switch_label_shape(image, *target) {
                    label = Some(*target);
                }
                if on_change.is_none() {
                    if let Some((capture_size, offset)) =
                        macho_switch_on_change_shape(image, *target)
                    {
                        on_change = Some(*target);
                        capture = capture_size;
                        handler_offset = offset;
                    }
                }
            }
        }
        if on_change.is_some() && capture == 0x10 {
            return (Some(switch_new), label, on_change, capture, handler_offset);
        }
    }
    (None, None, None, 0, 0)
}

fn macho_switch_into_element_shape(image: &macho::MachOImage<'_>, function: u64) -> bool {
    let Some((start, end)) = image.function_containing(function) else {
        return false;
    };
    if start != function || !(0x70..=0x90).contains(&(end - start)) {
        return false;
    }
    let Some(insns) = macho_function_instructions(image, start, end) else {
        return false;
    };
    insns
        .iter()
        .any(|insn| macho_arm64_movz(*insn, 2) == Some(0x258))
        && macho_direct_calls_in(image, start, end).len() == 2
}

fn macho_switch_into_element(
    image: &macho::MachOImage<'_>,
    branch_hits: &HashMap<u64, Vec<(u64, bool)>>,
) -> Option<u64> {
    for switch_new in macho_switch_constructors(image) {
        for (pc, is_call) in branch_hits.get(&switch_new).into_iter().flatten() {
            if !*is_call {
                continue;
            }
            let Some((caller_start, caller_end)) = image.function_containing(*pc) else {
                continue;
            };
            let calls = macho_direct_calls_in(image, caller_start, caller_end);
            let Some(on_change_index) = calls
                .iter()
                .position(|(_, target)| macho_switch_on_change_shape(image, *target).is_some())
            else {
                continue;
            };
            for (_, target) in calls.iter().skip(on_change_index + 1).take(24) {
                if macho_switch_into_element_shape(image, *target) {
                    return Some(*target);
                }
            }
        }
    }
    None
}

fn macho_button_control_seams(
    image: &macho::MachOImage<'_>,
    branch_hits: &HashMap<u64, Vec<(u64, bool)>>,
    button_new: u64,
) -> (Option<u64>, usize, usize, Option<u64>, Option<u64>) {
    let mut on_click_fallback: Option<(u64, usize, usize)> = None;
    let mut on_click_20: Option<(u64, usize, usize)> = None;
    let mut child_counts: HashMap<u64, usize> = HashMap::new();
    let mut child_append: HashMap<u64, u64> = HashMap::new();
    let mut append_counts: HashMap<u64, usize> = HashMap::new();

    for (pc, is_call) in branch_hits.get(&button_new).into_iter().flatten() {
        if !*is_call {
            continue;
        }
        let Some((caller_start, caller_end)) = image.function_containing(*pc) else {
            continue;
        };
        let calls = macho_direct_calls_in(image, caller_start, caller_end);
        let Some(index) = calls.iter().position(|(_, target)| *target == button_new) else {
            continue;
        };
        for (_, target) in calls.iter().skip(index + 1) {
            let Some((start, end)) = image.function_containing(*target) else {
                continue;
            };
            if start != *target {
                continue;
            }
            if let Some((capture, handler_offset)) = macho_button_on_click_shape(image, *target) {
                if capture == 0x20 {
                    on_click_20.get_or_insert((*target, capture, handler_offset));
                } else {
                    on_click_fallback.get_or_insert((*target, capture, handler_offset));
                }
            }
            if (0x80..=0xa0).contains(&(end - start)) {
                let helper_calls = macho_direct_calls_in(image, start, end);
                if helper_calls.len() >= 2 {
                    let append = helper_calls[1].1;
                    *child_counts.entry(*target).or_default() += 1;
                    child_append.entry(*target).or_insert(append);
                    *append_counts.entry(append).or_default() += 1;
                }
            }
        }
    }

    let best_append = append_counts
        .into_iter()
        .max_by_key(|(_, count)| *count)
        .map(|(append, _)| append);
    let div_child = best_append.and_then(|wanted| {
        child_counts
            .into_iter()
            .filter(|(target, _)| child_append.get(target) == Some(&wanted))
            .max_by_key(|(_, count)| *count)
            .map(|(target, _)| target)
    });
    let (on_click, capture, handler_offset) =
        on_click_20.or(on_click_fallback).unwrap_or((0, 0, 0));
    (
        (on_click != 0).then_some(on_click),
        capture,
        handler_offset,
        div_child,
        best_append,
    )
}

/// Resolves the split settings renderers and the concrete GPUI builder methods on macOS.
pub fn locate_macos_page_hooks_bytes(bytes: &[u8]) -> Result<Option<MacOSPageHookSeam>, ScanError> {
    let image = macho::MachOImage::parse(bytes).map_err(ScanError::InvalidElf)?;
    let (Some(text), Some(settings)) = (
        image.text_section(),
        locate_macos_settings_hooks_bytes(bytes)?,
    ) else {
        return Ok(None);
    };
    let Some(text_bytes) = image.section_data(text) else {
        return Ok(None);
    };
    let mut needles: Vec<&[u8]> = vec![
        b"DESKTOP_NO_EXPERIMENTS_FOUND",
        b"Build Overrides",
        b"set-devmode",
        b"No games added",
        b"add-game-button",
    ];
    let activity_first_needle = needles.len();
    let activity_needles: &[&[u8]] = &[
        b"ActivityPrivacy.ACTIVITY_SHARING_SHARE_MY_ACTIVITY",
        b"ActivityPrivacy.NOTIFY_FRIENDS_WHEN_I_COME_ONLINE_TITLE",
        b"ActivityPrivacy.ACTIVITY_SHARING_SHARE_IN_ALL",
        b"activity_privacy_notify_friends_online_setting",
    ];
    needles.extend_from_slice(activity_needles);
    let anchor_scan = macho_anchor_references(&image, &needles);
    let (
        Some((experiments_render_fn_vaddr, _)),
        Some((build_render_fn_vaddr, build_render_end)),
        Some((developer_render_fn_vaddr, _)),
    ) = (
        macho_renderer_from_scan(&anchor_scan, 0),
        macho_renderer_from_scan(&anchor_scan, 1),
        macho_renderer_from_scan(&anchor_scan, 2),
    )
    else {
        return Ok(None);
    };

    let build_target = std::collections::HashSet::from([build_render_fn_vaddr]);
    let accessor = macho::arm64_refs_to_targets(text.address, text_bytes, &build_target)
        .into_iter()
        .filter_map(|reference| image.function_containing(reference.start))
        .find(|(start, end)| end - start <= 0x30)
        .map(|(start, _)| start);
    let Some(accessor) = accessor else {
        return Ok(None);
    };
    let Some((_, build_render_wrapper_vaddr)) = macho_adrp_add_result(&image, accessor) else {
        return Ok(None);
    };

    let build_calls = macho_direct_calls_in(&image, build_render_fn_vaddr, build_render_end);
    if build_calls.len() < 16 {
        return Ok(None);
    }
    // `Div::new` is the first builder call immediately preceded by an ADRP+ADD
    // pair materializing `core::panic::Location`. Anchoring on that pair avoids
    // depending on the number of prelude calls the compiler emits before it;
    // the following chained layout calls remain relative to that anchor.
    let Some((div_new_index, caller_loc_vaddr)) = build_calls
        .iter()
        .enumerate()
        .take(8)
        .find_map(|(index, call)| macho_caller_loc_before(&image, call.0).map(|loc| (index, loc)))
    else {
        return Ok(None);
    };
    let (
        Some(div_new_vaddr),
        Some(div_flex_vaddr),
        Some(div_flex_col_vaddr),
        Some(spacing_vaddr),
        Some(div_gap_vaddr),
    ) = (
        build_calls.get(div_new_index).map(|call| call.1),
        build_calls.get(div_new_index + 1).map(|call| call.1),
        build_calls.get(div_new_index + 2).map(|call| call.1),
        build_calls.get(div_new_index + 3).map(|call| call.1),
        build_calls.get(div_new_index + 4).map(|call| call.1),
    )
    else {
        return Ok(None);
    };
    let builder_targets = [
        div_new_vaddr,
        div_flex_vaddr,
        div_flex_col_vaddr,
        spacing_vaddr,
        div_gap_vaddr,
    ];
    if !builder_targets.iter().all(|target| {
        image
            .function_containing(*target)
            .is_some_and(|(start, _)| start == *target)
    }) {
        return Ok(None);
    }

    let mut text_new_vaddr = None;
    let mut div_child_text_vaddr = None;
    for (_, helper) in build_calls.iter().skip(div_new_index + 5).take(20) {
        let Some((helper_start, helper_end)) = image.function_containing(*helper) else {
            continue;
        };
        if helper_start != *helper {
            continue;
        }
        let helper_calls = macho_direct_calls_in(&image, helper_start, helper_end);
        if helper_calls.len() > 7
            && helper_calls[0].1 == div_new_vaddr
            && helper_calls[1].1 == div_flex_vaddr
            && helper_calls[2].1 == div_flex_col_vaddr
            && helper_calls[3].1 == spacing_vaddr
            && helper_calls[4].1 == div_gap_vaddr
        {
            text_new_vaddr = Some(helper_calls[5].1);
            div_child_text_vaddr = Some(helper_calls[7].1);
            break;
        }
    }
    let (Some(text_new_vaddr), Some(div_child_text_vaddr)) = (text_new_vaddr, div_child_text_vaddr)
    else {
        return Ok(None);
    };
    if ![text_new_vaddr, div_child_text_vaddr].iter().all(|target| {
        image
            .function_containing(*target)
            .is_some_and(|(start, _)| start == *target)
    }) {
        return Ok(None);
    }

    let Some(ret) = macho_first_ret(&image, build_render_fn_vaddr, build_render_end) else {
        return Ok(None);
    };
    let Some(section_vaddr) = build_calls
        .iter()
        .filter(|(pc, _)| *pc < ret)
        .last()
        .map(|(_, target)| *target)
    else {
        return Ok(None);
    };

    let registered_render_fn = macho_renderer_from_scan(&anchor_scan, 3).map(|(start, _)| start);
    let activity_render_fn = {
        use std::collections::{HashMap, HashSet};
        let mut functions: HashMap<(u64, u64), HashSet<u64>> = HashMap::new();
        for hit in anchor_scan.iter().filter(|hit| {
            (activity_first_needle..activity_first_needle + activity_needles.len())
                .contains(&hit.needle_index)
        }) {
            functions
                .entry(hit.function)
                .or_default()
                .insert(hit.target);
        }
        functions
            .into_iter()
            .max_by_key(|(_, hits)| hits.len())
            .map(|((start, _), _)| start)
    };
    let button_new_vaddr = macho_button_new_from_scan(&image, &anchor_scan, 4);
    let switch_constructor_candidates = macho_switch_constructors(&image);
    let mut branch_targets = HashSet::from([
        experiments_render_fn_vaddr,
        build_render_fn_vaddr,
        developer_render_fn_vaddr,
    ]);
    if let Some(target) = button_new_vaddr {
        branch_targets.insert(target);
    }
    if let Some(render) = registered_render_fn {
        branch_targets.insert(render);
    }
    if let Some(render) = activity_render_fn {
        branch_targets.insert(render);
    }
    branch_targets.extend(switch_constructor_candidates.iter().copied());
    let mut branch_hits: HashMap<u64, Vec<(u64, bool)>> = HashMap::new();
    for (pc, target, is_call) in
        macho::arm64_direct_branches_to_targets(text.address, text_bytes, &branch_targets)
    {
        branch_hits.entry(target).or_default().push((pc, is_call));
    }
    let calls_to = |target| {
        branch_hits
            .get(&target)
            .into_iter()
            .flatten()
            .filter(|(_, is_call)| *is_call)
            .map(|(pc, _)| *pc)
            .collect::<Vec<_>>()
    };

    let (registered_render, registered_calls) =
        macho_registered_games_render(&anchor_scan, &branch_hits, 3)
            .map(|(render, calls)| (Some(render), calls))
            .unwrap_or((None, Vec::new()));
    let (activity_render, activity_thunk) = macho_activity_privacy_render(
        &image,
        &anchor_scan,
        &branch_hits,
        activity_first_needle,
        activity_needles.len(),
    )
    .map(|(render, thunk)| (Some(render), thunk))
    .unwrap_or((None, None));
    let (
        button_on_click_vaddr,
        button_on_click_capture_size,
        button_handler_offset,
        div_child_button_vaddr,
        element_append_vaddr,
    ) = button_new_vaddr
        .map(|target| macho_button_control_seams(&image, &branch_hits, target))
        .unwrap_or((None, 0, 0, None, None));
    let (
        switch_new_vaddr,
        switch_label_vaddr,
        switch_on_change_vaddr,
        switch_on_change_capture_size,
        switch_handler_offset,
    ) = macho_switch_control_seams(&image, &branch_hits);
    let switch_into_element_vaddr = macho_switch_into_element(&image, &branch_hits);

    Ok(Some(MacOSPageHookSeam {
        activity_privacy_render_fn_vaddr: activity_render,
        activity_privacy_thunk_vaddr: activity_thunk,
        registered_games_render_fn_vaddr: registered_render,
        registered_games_call_vaddrs: registered_calls,
        experiments_render_fn_vaddr,
        experiments_call_vaddrs: calls_to(experiments_render_fn_vaddr),
        build_render_fn_vaddr,
        build_type_accessor_vaddr: accessor,
        build_render_wrapper_vaddr,
        developer_render_fn_vaddr,
        developer_call_vaddrs: calls_to(developer_render_fn_vaddr),
        caller_loc_vaddr,
        div_new_vaddr,
        div_flex_vaddr,
        div_flex_col_vaddr,
        spacing_vaddr,
        div_gap_vaddr,
        text_new_vaddr,
        div_child_text_vaddr,
        button_new_vaddr,
        button_on_click_vaddr,
        button_on_click_capture_size,
        button_handler_offset,
        div_child_button_vaddr,
        element_append_vaddr,
        switch_new_vaddr,
        switch_label_vaddr,
        switch_on_change_vaddr,
        switch_on_change_capture_size,
        switch_handler_offset,
        switch_into_element_vaddr,
        section_vaddr,
        shared_string_from_static_vaddr: match settings.shared_string_from_static_vaddr {
            Some(vaddr) => vaddr,
            None => return Ok(None),
        },
        code_cave_vaddrs: settings.code_cave_vaddrs,
    }))
}

/// Seam of the ops-chat submit dispatcher: a jump table over the op kind byte
/// at `[op + 0xa71]`, entries i32 offsets relative to the table base. Offline
/// twin of the runtime locator in `loader::ops` — keeps messages.onSend and
/// commands.onInvoke hookable covered by `check`.
#[derive(Debug, Clone, Serialize)]
pub struct OpsSubmitSeam {
    /// VA of the `movzx eax, byte [reg + 0xa71]` dispatch instruction.
    pub dispatcher_vaddr: u64,
    /// VA of the i32 jump table.
    pub table_vaddr: u64,
    pub table_entries: usize,
    /// Kinds whose arms reference the send-failure marker.
    pub send_kinds: Vec<u32>,
    /// Kinds whose arms reference the slash-command marker.
    pub command_kinds: Vec<u32>,
}

const OPS_KIND_FIELD: u32 = 0xa71;
const OPS_MAX_TABLE: usize = 256;
const OPS_ARM_SCAN: usize = 0x1200;

pub fn locate_ops_submit_bytes(bytes: &[u8]) -> Result<Option<OpsSubmitSeam>, ScanError> {
    if matches!(FileKind::parse(bytes), Ok(FileKind::Pe64)) {
        return Ok(None);
    }
    let elf = ElfFile64::<Endianness>::parse(bytes)
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;
    let Some(text) = elf.section_by_name(".text") else {
        return Ok(None);
    };
    let text_va = text.address();
    let text_bytes = text
        .data()
        .map_err(|err| ScanError::InvalidElf(err.to_string()))?;

    // All alloc sections as (va, bytes) for marker search and table reads.
    let endian = elf.endian();
    let mut sections = Vec::new();
    for s in elf.elf_section_table().iter() {
        if s.sh_type(endian) == object::elf::SHT_NULL
            || s.sh_flags(endian) & object::elf::SHF_ALLOC as u64 == 0
        {
            continue;
        }
        let Ok(data) = s.data(endian, elf.data()) else {
            continue;
        };
        sections.push((s.sh_addr(endian), data));
    }
    let read = |va: u64, len: usize| -> Option<&[u8]> {
        for &(sva, data) in &sections {
            if va >= sva && va + len as u64 <= sva + data.len() as u64 {
                return Some(&data[(va - sva) as usize..(va - sva) as usize + len]);
            }
        }
        None
    };
    let find_vas = |needle: &[u8]| -> Vec<u64> {
        let mut out = Vec::new();
        for &(sva, data) in &sections {
            for off in memmem::find_iter(data, needle) {
                out.push(sva + off as u64);
            }
        }
        out
    };
    let send_markers = find_vas(b"/msg send failed");
    let cmd_markers = find_vas(b"Slash Command");

    // movzx eax, byte [reg + 0xa71]; lea rcx, [rip + disp32]
    let mut i = 0usize;
    while i + 14 <= text_bytes.len() {
        if text_bytes[i] != 0x0f
            || text_bytes[i + 1] != 0xb6
            || !(0x80..=0x87).contains(&text_bytes[i + 2])
            || u32::from_le_bytes(
                text_bytes[i + 3..i + 7].try_into().unwrap(),
            ) != OPS_KIND_FIELD
            || text_bytes[i + 7..i + 10] != [0x48, 0x8d, 0x0d]
        {
            i += 1;
            continue;
        }
        let anchor_va = text_va + i as u64;
        let disp = i32::from_le_bytes(
            text_bytes[i + 10..i + 14].try_into().unwrap(),
        ) as i64;
        let table_va = (anchor_va + 14).wrapping_add_signed(disp);
        i += 1;

        // Walk the table: i32 offsets relative to the table base, targets
        // inside .text; first out-of-range entry ends it.
        let mut arms = Vec::new();
        for kind in 0..OPS_MAX_TABLE {
            let Some(slot) = read(table_va + kind as u64 * 4, 4) else { break };
            let off = i32::from_le_bytes(slot.try_into().unwrap()) as i64;
            let target = table_va.wrapping_add_signed(off);
            if target < text_va || target - text_va >= text_bytes.len() as u64 {
                break;
            }
            arms.push((kind as u32, target));
        }
        if arms.len() < 8 {
            continue;
        }

        let mut send_kinds = Vec::new();
        let mut command_kinds = Vec::new();
        for &(kind, target) in &arms {
            let Some(code) = read(target, OPS_ARM_SCAN) else { continue };
            let refs = |set: &[u64]| {
                code.windows(4).enumerate().any(|(pos, w)| {
                    let d = i32::from_le_bytes(w.try_into().unwrap()) as i64;
                    let dst = target.wrapping_add(pos as u64 + 4).wrapping_add_signed(d);
                    set.contains(&dst)
                })
            };
            if refs(&send_markers) {
                send_kinds.push(kind);
            }
            if refs(&cmd_markers) {
                command_kinds.push(kind);
            }
        }
        if send_kinds.is_empty() && command_kinds.is_empty() {
            continue;
        }
        return Ok(Some(OpsSubmitSeam {
            dispatcher_vaddr: anchor_va,
            table_vaddr: table_va,
            table_entries: arms.len(),
            send_kinds,
            command_kinds,
        }));
    }
    Ok(None)
}

/// macOS ops-chat submit seam: the ARM64 build has no jump-table dispatcher.
/// Instead submit ops are type-erased into a boxed future whose `poll` is the
/// send pipeline; a small boxing glue copies the assembled future onto the
/// heap and spawns it. That glue is the single funnel for message submits and
/// is the macOS hook point. The chain is anchored offline exactly the way the
/// loader resolves it at runtime:
///   send-failure string → ADRP xrefs → poll fn → vtable slot → vtable →
///   ADRP xrefs to the vtable → boxing glue fn.
#[derive(Debug, Clone)]
pub struct MacOpsSubmitSeam {
    /// Entry of the boxing glue (the hook point).
    pub glue_vaddr: u64,
    /// Entry of the future poll state machine.
    pub poll_vaddr: u64,
    /// Trait-object vtable start ({drop, size, align, poll, ...}).
    pub vtable_vaddr: u64,
    /// Size of the boxed future object in bytes.
    pub future_size: u64,
}

pub fn locate_ops_submit_macos(image: &macho::MachOImage<'_>) -> Option<MacOpsSubmitSeam> {
    use std::collections::HashSet;

    let text = image.text_section()?;
    let text_bytes = image.section_data(text)?;
    let mut string_vas = Vec::new();
    for pos in memmem::find_iter(image.data, b"/msg send failed") {
        if let Some(va) = image.file_offset_to_vaddr(pos as u64) {
            string_vas.push(va);
        }
    }
    if string_vas.is_empty() {
        return None;
    }
    let refs = macho::arm64_refs_to_targets(
        text.address,
        text_bytes,
        &string_vas.iter().copied().collect::<HashSet<_>>(),
    );
    // Poll candidates: functions containing a reference to the marker.
    let mut polls = Vec::new();
    for reference in &refs {
        if let Some((start, _)) = image.function_containing(reference.start) {
            if !polls.contains(&start) {
                polls.push(start);
            }
        }
    }
    for poll in polls {
        // The live poll must be registered in a vtable: a rebase slot at
        // vtable+0x18 points at the function entry.
        for (slot, _) in image.rebases_to_targets(&HashSet::from([poll])) {
            if slot < 0x18 {
                continue;
            }
            let vtable = slot - 0x18;
            let size = image.read_u64(vtable + 8).unwrap_or(0);
            let align = image.read_u64(vtable + 0x10).unwrap_or(0);
            if !(0x20..0x4000).contains(&size) || !align.is_power_of_two() || align > 0x100 {
                continue;
            }
            // Glue: functions referencing the vtable start itself.
            let glue_refs = macho::arm64_refs_to_targets(
                text.address,
                text_bytes,
                &HashSet::from([vtable]),
            );
            let mut glues = Vec::new();
            for reference in &glue_refs {
                if let Some((start, _)) = image.function_containing(reference.start) {
                    if !glues.contains(&start) {
                        glues.push(start);
                    }
                }
            }
            for glue in glues {
                // Sanity: the glue allocates `size` bytes — look for
                // `movz w0, #size` (or mov w0) within the first 0x80 bytes.
                let Some(head) = image.read_bytes(glue, 0x80) else {
                    continue;
                };
                let imm = ((size as u32) << 5) & 0x1fff_e0;
                let has_size_move = head.chunks_exact(4).any(|raw| {
                    let insn = u32::from_le_bytes(raw.try_into().unwrap());
                    insn & 0xff80_0000 == 0x5280_0000 && insn & 0x1fff_e0 == imm && insn & 31 == 0
                });
                if !has_size_move {
                    continue;
                }
                return Some(MacOpsSubmitSeam {
                    glue_vaddr: glue,
                    poll_vaddr: poll,
                    vtable_vaddr: vtable,
                    future_size: size,
                });
            }
        }
    }
    None
}

/// rustls `PlaintextSink` vtable resolved offline: the write/write_vectored
/// methods every plaintext websocket frame and REST request passes through
/// before TLS encryption. Mirrors the runtime scan in the loader's gateway
/// module so `check` can prove the seam exists without launching the client.
pub struct MacPlaintextOutgoingSeam {
    pub write_vaddr: u64,
    pub vectored_vaddr: u64,
}

fn mac_text_insn(image: &macho::MachOImage<'_>, vaddr: u64) -> Option<u32> {
    let text = image.text_section()?;
    if vaddr < text.address || vaddr + 4 > text.end_address() {
        return None;
    }
    let bytes = image.read_bytes(vaddr, 4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn mac_branch_target(pc: u64, insn: u32, link: bool) -> Option<u64> {
    let expected = if link { 0x9400_0000 } else { 0x1400_0000 };
    if insn & 0xfc00_0000 != expected {
        return None;
    }
    let mut imm = (insn & 0x03ff_ffff) as i64;
    if imm & 0x0200_0000 != 0 {
        imm -= 0x0400_0000;
    }
    (pc as i64).checked_add(imm << 2).map(|v| v as u64)
}

fn mac_first_call_to(
    image: &macho::MachOImage<'_>,
    function: u64,
    target: u64,
    instructions: usize,
) -> bool {
    (0..instructions).any(|i| {
        let pc = function + (i * 4) as u64;
        mac_text_insn(image, pc)
            .and_then(|insn| mac_branch_target(pc, insn, true))
            == Some(target)
    })
}

pub fn locate_rustls_plaintext_outgoing_macos(
    image: &macho::MachOImage<'_>,
) -> Option<MacPlaintextOutgoingSeam> {
    let text = image.text_section()?;
    let (tlo, thi) = (text.address, text.end_address());
    let in_text = |addr: u64| addr >= tlo && addr < thi;
    for segment in image
        .segments
        .iter()
        .filter(|s| s.name == "__DATA_CONST" || s.name == "__DATA")
    {
        let rebases = image.rebases_in_range(segment.vmaddr, segment.vmaddr + segment.vmsize);
        let mut slots: Vec<u64> = rebases.keys().copied().collect();
        slots.sort_unstable();
        for slot in slots {
            let write = rebases[&slot];
            if !in_text(write) || slot < 0x18 || slot % 8 != 0 {
                continue;
            }
            let vtable = slot - 0x18;
            let (drop, vectored, flush) = (
                image.rebase_target(vtable),
                image.rebase_target(vtable + 0x20),
                image.rebase_target(vtable + 0x28),
            );
            let (Some(drop), Some(vectored), Some(flush)) = (drop, vectored, flush) else {
                continue;
            };
            if ![drop, vectored, flush].iter().all(|addr| in_text(*addr)) {
                continue;
            }
            let size = image.read_u64(vtable + 8).unwrap_or(0);
            let align = image.read_u64(vtable + 0x10).unwrap_or(0);
            if !(0x300..=0x600).contains(&size) || align != 8 {
                continue;
            }
            // rustls' PlaintextSink write methods and flush all delegate to
            // the same connection-state helper; flush opens with a direct
            // branch to it.
            let Some(flush_insn) = mac_text_insn(image, flush) else {
                continue;
            };
            let Some(check_error) = mac_branch_target(flush, flush_insn, false) else {
                continue;
            };
            if mac_first_call_to(image, write, check_error, 12)
                && mac_first_call_to(image, vectored, check_error, 12)
            {
                return Some(MacPlaintextOutgoingSeam {
                    write_vaddr: write,
                    vectored_vaddr: vectored,
                });
            }
        }
    }
    None
}

/// rustls reader `into_first_chunk` resolved offline: the function every
/// decrypted TLS response chunk passes through. Anchored on the unique
/// close_notify error string, validated by its exact prologue shape.
pub fn locate_rustls_plaintext_incoming_macos(image: &macho::MachOImage<'_>) -> Option<u64> {
    use std::collections::HashSet;

    const UNEXPECTED_EOF_MESSAGE: &[u8] =
        b"peer closed connection without sending TLS close_notify";
    const STP_X20_X19: u32 = 0xa9be_4ff4;
    const STP_X29_X30: u32 = 0xa901_7bfd;
    const ADD_X29_SP: u32 = 0x9100_43fd;
    const MOV_X20_X0: u32 = 0xaa00_03f4;
    const MOV_X19_X8: u32 = 0xaa08_03f3;
    const LDR_X0_X0: u32 = 0xf940_0000;

    let text = image.text_section()?;
    let text_bytes = image.section_data(text)?;
    let strings: Vec<u64> = memmem::find_iter(image.data, UNEXPECTED_EOF_MESSAGE)
        .filter_map(|pos| image.file_offset_to_vaddr(pos as u64))
        .collect();
    if strings.len() != 1 {
        return None;
    }
    let refs = macho::arm64_refs_to_targets(
        text.address,
        text_bytes,
        &HashSet::from([strings[0]]),
    );
    let mut starts: Vec<u64> = refs.iter().map(|r| r.start).collect();
    starts.sort_unstable();
    for start in starts {
        for distance in (4u64..=0x100).step_by(4) {
            let Some(candidate) = start.checked_sub(distance) else {
                continue;
            };
            let insn = |off: u64| mac_text_insn(image, candidate + off);
            if insn(0) == Some(STP_X20_X19)
                && insn(4) == Some(STP_X29_X30)
                && insn(8) == Some(ADD_X29_SP)
                && insn(12) == Some(MOV_X20_X0)
                && insn(16) == Some(MOV_X19_X8)
                && insn(20) == Some(LDR_X0_X0)
                && insn(24).is_some_and(|insn| insn & 0xfc00_0000 == 0x9400_0000)
            {
                return Some(candidate);
            }
        }
    }
    None
}
