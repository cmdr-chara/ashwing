//! Per-instance GPUI `StyleRefinement` rule engine.
//!
//! Parses element-targeted CSS rules (`#element-id { ... }`, `#prefix* { ... }`,
//! `[id="..."]`, `[data-phoenix-id="..."]`) from enabled CSS themes and QuickCSS
//! and writes matching properties directly into each element's per-instance
//! `Box<StyleRefinement>` (`*(elem + 0x410)`, size `0x280`).
//!
//! Verified on Discord Phoenix Windows 2.0.101497 via disassembly of:
//! - `0xa73d730` (`Interactivity::new` -> allocates per-instance `0x280`-byte `StyleRefinement` at `elem + 0x410`)
//! - `0xa72dc70` (`Styled::style(&mut self) -> &mut StyleRefinement` -> `*( *(rcx + 8) + 0x410 )`)
//! - `0xa979050` (`StyleRefinement::fmt` -> authoritative field-name to byte-offset table)
//! - `0xa5b4370` (`InteractiveElement::id` -> sets `elem + 0x390..0x3b0`)
//! - `0xa604a30` (`Div::into_any_element` -> runs after all post-`.id()` builder calls)

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

/// Size of GPUI `StyleRefinement` in Phoenix 2.0.101497.
pub const STYLE_REFINEMENT_SIZE: usize = 0x280;

// Verified byte offsets inside `Interactivity` (`elem = *(div + 8)`).
#[cfg(windows)]
const OFF_ELID_TAG: usize = 0x390;
#[cfg(windows)]
const OFF_ELID_STR_KIND: usize = 0x398;
#[cfg(windows)]
const OFF_ELID_PTR: usize = 0x3a0;
#[cfg(windows)]
const OFF_ELID_LEN: usize = 0x3a8;
#[cfg(windows)]
const OFF_STYLE_PTR: usize = 0x410;

// Verified byte offsets inside `StyleRefinement` (`*(elem + 0x410)`).
const OFF_TEXT_COLOR: usize = 0x088; // Option<Hsla>: u32 tag=1, [f32; 4] at +4
const OFF_OPACITY: usize = 0x100; // Option<f32>: u32 tag=1, f32 at +4
const OFF_BORDER_WIDTHS: usize = 0x110; // EdgesRefinement<AbsoluteLength>: 4 x (u32 tag, f32)
const OFF_CORNER_RADII: usize = 0x130; // CornersRefinement<AbsoluteLength>: 4 x (u32 tag, f32)
const OFF_BACKGROUND: usize = 0x150; // Option<Fill>: u64=0, [f32; 4] Hsla at +8, 48 zero bytes at +0x18..+0x48
const OFF_PADDING: usize = 0x198; // EdgesRefinement<DefiniteLength>: 4 x (u32 tag, f32)
const OFF_GAP: usize = 0x1b8; // SizeRefinement<DefiniteLength>: 2 x (u32 tag, f32)
const OFF_SIZE: usize = 0x1e8; // SizeRefinement<Length>: 2 x (u32 tag, f32)
const OFF_MIN_SIZE: usize = 0x1f8; // SizeRefinement<Length>: 2 x (u32 tag, f32)
const OFF_MAX_SIZE: usize = 0x208; // SizeRefinement<Length>: 2 x (u32 tag, f32)
const OFF_MARGIN: usize = 0x218; // EdgesRefinement<Length>: 4 x (u32 tag, f32)
const OFF_BORDER_COLOR: usize = 0x250; // Option<Hsla>: u32 tag=1, [f32; 4] at +4
const OFF_VISIBILITY: usize = 0x272; // Option<Visibility>: u8 (0=Visible, 1=Hidden)
const OFF_DISPLAY: usize = 0x277; // Option<Display>: u8 (0=Block, 1=Flex, 2=Grid, 3=None)
const OFF_MOUSE_CURSOR: usize = 0x27d; // Option<CursorStyle>: u8
// TextStyleRefinement sub-struct base = 0 within StyleRefinement (proven:
// inner color 0x88 == verified absolute text_color 0x088). Inner offsets from
// TextStyleRefinement::fmt extraction, 2026-12-16.
// Encodings decoded from TextStyleRefinement::fmt skip-logic (2026-12-16):
// font_size: u32 tag at +0, 2=None, variants 0/1 (unit enum — rem/px order
// unverified) + f32 at +4. font_weight: u32 tag, 0=None. line_height: i32 tag,
// -1 (0xffffffff)=None. Values written as f32 at +4.
const OFF_FONT_WEIGHT: usize = 0x30;
const OFF_FONT_SIZE: usize = 0x38;
// font_family = 0x60 per std::mem::offset_of! probe crate against gpui-pre
// 0.3.16 (2026-12-17). Option<SharedString>, 24 bytes, inline encoding:
// byte0 = len (≤22), bytes 1..=len = ASCII, rest zeros; None = first byte 0xff.
const OFF_FONT_FAMILY: usize = 0x60;
const OFF_LINE_HEIGHT: usize = 0x58;
// Enum encodings from StyleRefinement::fmt skip-logic (2026-12-16):
const OFF_INSET: usize = 0x1c8; // EdgesRefinement<Length>: 4 x (u32 tag, f32) — assumed same as padding
const OFF_OVERFLOW: usize = 0x270; // u8, 0xff=None
const OFF_POSITION: usize = 0x275; // u8, 2=None (variants 0=relative?, 1=absolute?)
const OFF_FLEX_DIRECTION: usize = 0x278; // u8, 0xff=None
const OFF_ALIGN_ITEMS: usize = 0x279; // u8, 0xff=None
const OFF_ALIGN_SELF: usize = 0x27a; // u8, 0xff=None
const OFF_JUSTIFY_CONTENT: usize = 0x27c; // u8, 0xff=None

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Hsla {
    pub h: f32,
    pub s: f32,
    pub l: f32,
    pub a: f32,
}

/// Rule text-colors registered at .id()-apply time. The textstyle probe
/// matches pushed records against these; a hit means the pushing element is
/// a rule-marked container, and the matched color is what gets propagated
/// to its descendants while it sits on the text-style stack.
#[cfg(windows)]
pub(crate) static TEXT_SENTINELS: std::sync::Mutex<Vec<[f32; 4]>> =
    std::sync::Mutex::new(Vec::new());

/// Optional font properties of the rule whose color heads TEXT_SENTINELS —
/// indexed in lockstep. (tag, val) pairs as written into the stylebox:
/// font_size at rec+0x38, font_weight at rec+0x30, line_height at rec+0x58.
/// font patch of a registered rule: font_size, font_weight, line_height as
/// (tag,val) pairs plus the 24-byte inline SharedString font_family block.
#[cfg(windows)]
pub(crate) type FontSentinel = (
    Option<(u32, f32)>,
    Option<(u32, f32)>,
    Option<(u32, f32)>,
    Option<[u8; 24]>,
);

#[cfg(windows)]
pub(crate) static TEXT_FONT_SENTINELS: std::sync::Mutex<Vec<FontSentinel>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(windows)]
pub(crate) fn register_text_sentinel(c: Hsla, patch: &StylePatch) {
    if let (Ok(mut v), Ok(mut f)) = (TEXT_SENTINELS.lock(), TEXT_FONT_SENTINELS.lock()) {
        let q = [c.h, c.s, c.l, c.a];
        if v.len() < 32 && !v.iter().any(|e| e == &q) {
            v.push(q);
            let fs = patch.font_size.map(|x| (0u32, x));
            let fw = patch.font_weight.map(|x| (1u32, x));
            let lh = patch.line_height.map(|x| (1u32, x));
            let ff = patch.font_family.as_deref().map(font_family_bytes);
            f.push((fs, fw, lh, ff));
        }
    }
}

#[cfg(windows)]
pub(crate) fn lookup_text_sentinel(q: [f32; 4]) -> Option<FontSentinel> {
    if let (Ok(v), Ok(f)) = (TEXT_SENTINELS.try_lock(), TEXT_FONT_SENTINELS.try_lock()) {
        for (i, e) in v.iter().enumerate() {
            if (e[0] - q[0]).abs() < 0.005
                && (e[1] - q[1]).abs() < 0.005
                && (e[2] - q[2]).abs() < 0.005
                && (e[3] - q[3]).abs() < 0.005
            {
                return f.get(i).copied().or(Some((None, None, None, None)));
            }
        }
    }
    None
}

impl Hsla {
    pub fn from_rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        let rf = r as f32 / 255.0;
        let gf = g as f32 / 255.0;
        let bf = b as f32 / 255.0;
        let af = a as f32 / 255.0;
        let max = rf.max(gf).max(bf);
        let min = rf.min(gf).min(bf);
        let delta = max - min;
        let l = (max + min) * 0.5;
        let s = if delta == 0.0 {
            0.0
        } else {
            delta / (1.0 - (2.0 * l - 1.0).abs())
        };
        let mut h = if delta == 0.0 {
            0.0
        } else if (max - rf).abs() < f32::EPSILON {
            ((gf - bf) / delta) % 6.0
        } else if (max - gf).abs() < f32::EPSILON {
            (bf - rf) / delta + 2.0
        } else {
            (rf - gf) / delta + 4.0
        };
        h /= 6.0;
        if h < 0.0 {
            h += 1.0;
        }
        Self { h, s, l, a: af }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AbsLen {
    Px(f32),
    Rems(f32),
}

impl AbsLen {
    fn tag_val(self) -> (u32, f32) {
        match self {
            AbsLen::Px(v) => (0, v),
            AbsLen::Rems(v) => (1, v),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DefLen {
    Px(f32),
    Rems(f32),
    Fraction(f32),
}

impl DefLen {
    fn tag_val(self) -> (u32, f32) {
        match self {
            DefLen::Px(v) => (0, v),
            DefLen::Rems(v) => (1, v),
            DefLen::Fraction(v) => (2, v),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayVal {
    Block = 0,
    Flex = 1,
    Grid = 2,
    None = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisibilityVal {
    Visible = 0,
    Hidden = 1,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct StylePatch {
    pub display: Option<DisplayVal>,
    pub visibility: Option<VisibilityVal>,
    pub opacity: Option<f32>,
    pub background: Option<Hsla>,
    pub text_color: Option<Hsla>,
    pub border_color: Option<Hsla>,
    /// top, right, bottom, left
    pub border_widths: [Option<AbsLen>; 4],
    /// top_left, top_right, bottom_right, bottom_left
    pub corner_radii: [Option<AbsLen>; 4],
    /// top, right, bottom, left
    pub padding: [Option<DefLen>; 4],
    /// top, right, bottom, left
    pub margin: [Option<DefLen>; 4],
    /// width, height
    pub gap: [Option<DefLen>; 2],
    /// width, height
    pub size: [Option<DefLen>; 2],
    pub min_size: [Option<DefLen>; 2],
    pub max_size: [Option<DefLen>; 2],
    pub mouse_cursor: Option<u8>,
    /// px size in logical units (encoding unverified)
    pub font_size: Option<f32>,
    /// css weight 100..=900 as f32 (encoding unverified)
    pub font_weight: Option<f32>,
    /// px line height (encoding unverified)
    pub line_height: Option<f32>,
    /// font family name, ASCII ≤22 bytes (gpui SharedString inline encoding)
    pub font_family: Option<String>,
    /// top, right, bottom, left (inset for positioned elements)
    pub inset: [Option<DefLen>; 4],
    /// raw u8 variant (0/1)
    pub position: Option<u8>,
    /// raw u8 variant
    pub overflow: Option<u8>,
    pub flex_direction: Option<u8>,
    pub align_items: Option<u8>,
    pub align_self: Option<u8>,
    pub justify_content: Option<u8>,
}

impl StylePatch {
    pub fn is_empty(&self) -> bool {
        self.display.is_none()
            && self.visibility.is_none()
            && self.opacity.is_none()
            && self.background.is_none()
            && self.text_color.is_none()
            && self.border_color.is_none()
            && self.border_widths.iter().all(Option::is_none)
            && self.corner_radii.iter().all(Option::is_none)
            && self.padding.iter().all(Option::is_none)
            && self.margin.iter().all(Option::is_none)
            && self.gap.iter().all(Option::is_none)
            && self.size.iter().all(Option::is_none)
            && self.min_size.iter().all(Option::is_none)
            && self.max_size.iter().all(Option::is_none)
            && self.mouse_cursor.is_none()
            && self.font_size.is_none()
            && self.font_weight.is_none()
            && self.line_height.is_none()
            && self.inset.iter().all(Option::is_none)
            && self.position.is_none()
            && self.overflow.is_none()
            && self.flex_direction.is_none()
            && self.align_items.is_none()
            && self.align_self.is_none()
            && self.justify_content.is_none()
    }

    pub fn property_names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.display.is_some() {
            names.push("display");
        }
        if self.visibility.is_some() {
            names.push("visibility");
        }
        if self.opacity.is_some() {
            names.push("opacity");
        }
        if self.background.is_some() {
            names.push("background-color");
        }
        if self.text_color.is_some() {
            names.push("color");
        }
        if self.border_color.is_some() {
            names.push("border-color");
        }
        if self.border_widths.iter().any(Option::is_some) {
            names.push("border-width");
        }
        if self.corner_radii.iter().any(Option::is_some) {
            names.push("border-radius");
        }
        if self.padding.iter().any(Option::is_some) {
            names.push("padding");
        }
        if self.margin.iter().any(Option::is_some) {
            names.push("margin");
        }
        if self.gap.iter().any(Option::is_some) {
            names.push("gap");
        }
        if self.size.iter().any(Option::is_some) {
            names.push("size");
        }
        if self.min_size.iter().any(Option::is_some) {
            names.push("min-size");
        }
        if self.max_size.iter().any(Option::is_some) {
            names.push("max-size");
        }
        if self.mouse_cursor.is_some() {
            names.push("cursor");
        }
        names
    }

    pub fn merge_from(&mut self, other: &StylePatch) {
        if let Some(v) = other.display {
            self.display = Some(v);
        }
        if let Some(v) = other.visibility {
            self.visibility = Some(v);
        }
        if let Some(v) = other.opacity {
            self.opacity = Some(v);
        }
        if let Some(v) = other.background {
            self.background = Some(v);
        }
        if let Some(v) = other.text_color {
            self.text_color = Some(v);
        }
        if let Some(v) = other.border_color {
            self.border_color = Some(v);
        }
        for i in 0..4 {
            if let Some(v) = other.border_widths[i] {
                self.border_widths[i] = Some(v);
            }
            if let Some(v) = other.corner_radii[i] {
                self.corner_radii[i] = Some(v);
            }
            if let Some(v) = other.padding[i] {
                self.padding[i] = Some(v);
            }
            if let Some(v) = other.margin[i] {
                self.margin[i] = Some(v);
            }
        }
        for i in 0..2 {
            if let Some(v) = other.gap[i] {
                self.gap[i] = Some(v);
            }
            if let Some(v) = other.size[i] {
                self.size[i] = Some(v);
            }
            if let Some(v) = other.min_size[i] {
                self.min_size[i] = Some(v);
            }
            if let Some(v) = other.max_size[i] {
                self.max_size[i] = Some(v);
            }
        }
        if let Some(v) = other.mouse_cursor {
            self.mouse_cursor = Some(v);
        }
        if let Some(v) = other.font_size {
            self.font_size = Some(v);
        }
        if let Some(v) = other.font_weight {
            self.font_weight = Some(v);
        }
        if let Some(v) = other.line_height {
            self.line_height = Some(v);
        }
        if let Some(v) = &other.font_family {
            self.font_family = Some(v.clone());
        }
        for i in 0..4 {
            if other.inset[i].is_some() {
                self.inset[i] = other.inset[i];
            }
        }
        if let Some(v) = other.position {
            self.position = Some(v);
        }
        if let Some(v) = other.overflow {
            self.overflow = Some(v);
        }
        if let Some(v) = other.flex_direction {
            self.flex_direction = Some(v);
        }
        if let Some(v) = other.align_items {
            self.align_items = Some(v);
        }
        if let Some(v) = other.align_self {
            self.align_self = Some(v);
        }
        if let Some(v) = other.justify_content {
            self.justify_content = Some(v);
        }
    }

    /// Writes all set fields into a `0x280`-byte `StyleRefinement` buffer.
    /// Returns the number of field writes performed.
    pub fn apply_to_buf(&self, buf: &mut [u8; STYLE_REFINEMENT_SIZE]) -> usize {
        let mut writes = 0usize;

        if let Some(c) = self.text_color {
            write_u32(buf, OFF_TEXT_COLOR, 1);
            write_hsla(buf, OFF_TEXT_COLOR + 4, c);
            writes += 1;
        }
        if let Some(op) = self.opacity {
            write_u32(buf, OFF_OPACITY, 1);
            write_f32(buf, OFF_OPACITY + 4, op.clamp(0.0, 1.0));
            writes += 1;
        }
        for (i, bw) in self.border_widths.iter().enumerate() {
            if let Some(len) = bw {
                let (tag, val) = len.tag_val();
                let off = OFF_BORDER_WIDTHS + i * 8;
                write_u32(buf, off, tag);
                write_f32(buf, off + 4, val);
                writes += 1;
            }
        }
        for (i, cr) in self.corner_radii.iter().enumerate() {
            if let Some(len) = cr {
                let (tag, val) = len.tag_val();
                let off = OFF_CORNER_RADII + i * 8;
                write_u32(buf, off, tag);
                write_f32(buf, off + 4, val);
                writes += 1;
            }
        }
        if let Some(bg) = self.background {
            // Option<Fill>::Some(Fill::Solid(Hsla)) verified at 0xa5b3257..0xa5b3283:
            // +0x150: u64 = 0, +0x158: [f32; 4] Hsla, +0x168..+0x197: 48 zero bytes.
            buf[OFF_BACKGROUND..OFF_BACKGROUND + 8].copy_from_slice(&0u64.to_le_bytes());
            write_hsla(buf, OFF_BACKGROUND + 8, bg);
            buf[OFF_BACKGROUND + 0x18..OFF_BACKGROUND + 0x48].fill(0);
            writes += 1;
        }
        for (i, p) in self.padding.iter().enumerate() {
            if let Some(len) = p {
                let (tag, val) = len.tag_val();
                let off = OFF_PADDING + i * 8;
                write_u32(buf, off, tag);
                write_f32(buf, off + 4, val);
                writes += 1;
            }
        }
        for (i, g) in self.gap.iter().enumerate() {
            if let Some(len) = g {
                let (tag, val) = len.tag_val();
                let off = OFF_GAP + i * 8;
                write_u32(buf, off, tag);
                write_f32(buf, off + 4, val);
                writes += 1;
            }
        }
        for (base, pair) in [
            (OFF_SIZE, &self.size),
            (OFF_MIN_SIZE, &self.min_size),
            (OFF_MAX_SIZE, &self.max_size),
        ] {
            for (i, s) in pair.iter().enumerate() {
                if let Some(len) = s {
                    let (tag, val) = len.tag_val();
                    let off = base + i * 8;
                    write_u32(buf, off, tag);
                    write_f32(buf, off + 4, val);
                    writes += 1;
                }
            }
        }
        for (i, m) in self.margin.iter().enumerate() {
            if let Some(len) = m {
                let (tag, val) = len.tag_val();
                let off = OFF_MARGIN + i * 8;
                write_u32(buf, off, tag);
                write_f32(buf, off + 4, val);
                writes += 1;
            }
        }
        if let Some(bc) = self.border_color {
            write_u32(buf, OFF_BORDER_COLOR, 1);
            write_hsla(buf, OFF_BORDER_COLOR + 4, bc);
            writes += 1;
        }
        if let Some(vis) = self.visibility {
            buf[OFF_VISIBILITY] = vis as u8;
            writes += 1;
        }
        if let Some(disp) = self.display {
            buf[OFF_DISPLAY] = disp as u8;
            writes += 1;
        }
        if let Some(cur) = self.mouse_cursor {
            buf[OFF_MOUSE_CURSOR] = cur;
            writes += 1;
        }
        if let Some(fs) = self.font_size {
            // Option<AbsoluteLength>: tag 0=Pixels, 1=Rems, 2=None (gpui source
            // crates/gpui/src/geometry.rs: AbsoluteLength{Pixels,Rems})
            write_u32(buf, OFF_FONT_SIZE, 0);
            write_f32(buf, OFF_FONT_SIZE + 4, fs);
            writes += 1;
        }
        if let Some(fw) = self.font_weight {
            write_u32(buf, OFF_FONT_WEIGHT, 1); // 0=None per fmt skip-logic
            write_f32(buf, OFF_FONT_WEIGHT + 4, fw);
            writes += 1;
        }
        if let Some(lh) = self.line_height {
            write_u32(buf, OFF_LINE_HEIGHT, 1);
            write_f32(buf, OFF_LINE_HEIGHT + 4, lh);
            writes += 1;
        }
        if let Some(ff) = &self.font_family {
            write_font_family(buf, ff);
            writes += 1;
        }
        for (i, v) in self.inset.iter().enumerate() {
            if let Some(len) = v {
                let (tag, val) = len.tag_val();
                let off = OFF_INSET + i * 8;
                write_u32(buf, off, tag);
                write_f32(buf, off + 4, val);
                writes += 1;
            }
        }
        for (off, val) in [
            (OFF_POSITION, self.position),
            (OFF_OVERFLOW, self.overflow),
            (OFF_FLEX_DIRECTION, self.flex_direction),
            (OFF_ALIGN_ITEMS, self.align_items),
            (OFF_ALIGN_SELF, self.align_self),
            (OFF_JUSTIFY_CONTENT, self.justify_content),
        ] {
            if let Some(v) = val {
                buf[off] = v;
                writes += 1;
            }
        }
        writes
    }

    /// Whether this patch carries any text-cascade property.
    pub fn has_text_props(&self) -> bool {
        self.text_color.is_some()
            || self.font_size.is_some()
            || self.font_weight.is_some()
            || self.line_height.is_some()
    }

    /// Writes only the text-cascade fields — used by the descendant
    /// propagation path so a parent's rule lands on text-bearing children.
    pub fn apply_text_to_buf(&self, buf: &mut [u8; STYLE_REFINEMENT_SIZE]) -> usize {
        let mut writes = 0usize;
        if let Some(c) = self.text_color {
            write_u32(buf, OFF_TEXT_COLOR, 1);
            write_hsla(buf, OFF_TEXT_COLOR + 4, c);
            writes += 1;
        }
        if let Some(fs) = self.font_size {
            write_u32(buf, OFF_FONT_SIZE, 0); // AbsoluteLength::Pixels
            write_f32(buf, OFF_FONT_SIZE + 4, fs);
            writes += 1;
        }
        if let Some(fw) = self.font_weight {
            write_u32(buf, OFF_FONT_WEIGHT, 1);
            write_f32(buf, OFF_FONT_WEIGHT + 4, fw);
            writes += 1;
        }
        if let Some(lh) = self.line_height {
            write_u32(buf, OFF_LINE_HEIGHT, 1);
            write_f32(buf, OFF_LINE_HEIGHT + 4, lh);
            writes += 1;
        }
        writes
    }
}

fn write_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_f32(buf: &mut [u8], off: usize, v: f32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Encoded 24-byte SharedString block for a font family name, in the STATIC
/// variant layout decoded from gpui-pre 0.3.16 probes (2026-12-17):
/// q0 = 0xffffffffffffff18 (static tag + ff padding), q1 = ptr to the string
/// bytes, q2 = byte length. The name is leaked once per unique string so the
/// pointer stays valid forever. Inline encoding (byte0=len) was disproven
/// in-client: no inline-encoded elid strings appear in render-process memory.
#[cfg(windows)]
pub(crate) fn font_family_bytes(name: &str) -> [u8; 24] {
    static LEAKED: std::sync::Mutex<Option<HashMap<String, usize>>> =
        std::sync::Mutex::new(None);
    let ptr = {
        let mut guard = LEAKED.lock().unwrap();
        let map = guard.get_or_insert_with(HashMap::new);
        if let Some(&p) = map.get(name) {
            p
        } else {
            let boxed = name.to_string().into_bytes().into_boxed_slice();
            let p = Box::leak(boxed).as_mut_ptr() as usize;
            map.insert(name.to_string(), p);
            p
        }
    };
    let mut out = [0u8; 24];
    out[0] = 0x18;
    for i in 1..8 {
        out[i] = 0xff;
    }
    out[8..16].copy_from_slice(&ptr.to_le_bytes());
    out[16..24].copy_from_slice(&(name.len() as u64).to_le_bytes());
    out
}

fn write_font_family(buf: &mut [u8], name: &str) {
    let enc = font_family_bytes(name);
    buf[OFF_FONT_FAMILY..OFF_FONT_FAMILY + 24].copy_from_slice(&enc);
}

fn write_hsla(buf: &mut [u8], off: usize, c: Hsla) {
    write_f32(buf, off, c.h);
    write_f32(buf, off + 4, c.s);
    write_f32(buf, off + 8, c.l);
    write_f32(buf, off + 12, c.a);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdMatcher {
    Exact(String),
    Prefix(String),
}

impl IdMatcher {
    pub fn matches(&self, name: &str) -> bool {
        match self {
            IdMatcher::Exact(s) => name == s,
            IdMatcher::Prefix(p) => name.starts_with(p.as_str()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSummary {
    pub selector: String,
    pub is_prefix: bool,
    pub properties: Vec<&'static str>,
    pub hits: usize,
}

#[derive(Debug, Clone, Default)]
pub struct RuleTable {
    exact: HashMap<String, StylePatch>,
    prefix: Vec<(String, StylePatch)>,
}

impl RuleTable {
    pub fn len(&self) -> usize {
        self.exact.len() + self.prefix.len()
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.prefix.is_empty()
    }

    pub fn summaries(&self, hit_counts: &HashMap<String, usize>) -> Vec<RuleSummary> {
        let mut out = Vec::with_capacity(self.len());
        let mut exact_keys: Vec<&String> = self.exact.keys().collect();
        exact_keys.sort();
        for key in exact_keys {
            if let Some(patch) = self.exact.get(key) {
                let hits = hit_counts.get(key).copied().unwrap_or(0);
                out.push(RuleSummary {
                    selector: format!("#{key}"),
                    is_prefix: false,
                    properties: patch.property_names(),
                    hits,
                });
            }
        }
        for (pfx, patch) in &self.prefix {
            let hits: usize = hit_counts
                .iter()
                .filter(|(name, _)| name.starts_with(pfx.as_str()))
                .map(|(_, c)| *c)
                .sum();
            out.push(RuleSummary {
                selector: format!("#{pfx}*"),
                is_prefix: true,
                properties: patch.property_names(),
                hits,
            });
        }
        out
    }

    pub fn resolve(&self, name: &str) -> Option<StylePatch> {
        let mut out: Option<StylePatch> = None;
        for (pfx, patch) in &self.prefix {
            if name.starts_with(pfx.as_str()) {
                out.get_or_insert_with(StylePatch::default)
                    .merge_from(patch);
            }
        }
        if let Some(patch) = self.exact.get(name) {
            out.get_or_insert_with(StylePatch::default)
                .merge_from(patch);
        }
        out
    }

    fn insert(&mut self, matcher: IdMatcher, patch: &StylePatch) {
        if patch.is_empty() {
            return;
        }
        match matcher {
            IdMatcher::Exact(id) => {
                self.exact.entry(id).or_default().merge_from(patch);
            }
            IdMatcher::Prefix(pfx) => {
                if let Some((_, existing)) = self.prefix.iter_mut().find(|(p, _)| p == &pfx) {
                    existing.merge_from(patch);
                } else {
                    self.prefix.push((pfx, patch.clone()));
                }
            }
        }
    }
}

fn strip_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(i) = rest.find("/*") {
        out.push_str(&rest[..i]);
        rest = match rest[i + 2..].find("*/") {
            Some(j) => &rest[i + 2 + j + 2..],
            None => "",
        };
    }
    out.push_str(rest);
    out
}

fn parse_selector_matchers(selector: &str) -> Vec<IdMatcher> {
    let mut out = Vec::new();
    for raw_part in selector.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        // Take the final compound selector (ignoring ancestor combinators).
        let tail = part
            .rsplit(|c: char| c.is_whitespace() || matches!(c, '>' | '+' | '~'))
            .next()
            .unwrap_or("")
            .trim();
        if let Some(id_rest) = tail.strip_prefix('#') {
            // Strip any pseudo-class / class suffix (`#foo:hover` -> skip pseudo? or take base id).
            // Only apply unconditional element rules; ignore pseudo-states like `:hover` / `:active`.
            if id_rest.contains(':') {
                continue;
            }
            let id = id_rest.split('.').next().unwrap_or("").trim();
            if let Some(pfx) = id.strip_suffix('*') {
                if !pfx.is_empty() {
                    out.push(IdMatcher::Prefix(pfx.to_string()));
                }
            } else if !id.is_empty() {
                out.push(IdMatcher::Exact(id.to_string()));
            }
            continue;
        }
        for attr in ["[id=", "[data-phoenix-id="] {
            if let Some(rest) = tail.strip_prefix(attr)
                && let Some(inner) = rest.strip_suffix(']')
            {
                let id = inner.trim().trim_matches('"').trim_matches('\'');
                if let Some(pfx) = id.strip_suffix('*') {
                    if !pfx.is_empty() {
                        out.push(IdMatcher::Prefix(pfx.to_string()));
                    }
                } else if !id.is_empty() {
                    out.push(IdMatcher::Exact(id.to_string()));
                }
            }
        }
    }
    out
}

fn resolve_vars(val: &str, vars: &HashMap<String, String>) -> String {
    let mut cur = val.to_string();
    for _ in 0..6 {
        let Some(start) = cur.find("var(") else {
            break;
        };
        let rest = &cur[start + 4..];
        let mut depth = 1usize;
        let mut end = None;
        for (i, ch) in rest.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = end else {
            break;
        };
        let inner = &rest[..end];
        let (name, fallback) = match inner.split_once(',') {
            Some((n, f)) => (n.trim(), Some(f.trim())),
            None => (inner.trim(), None),
        };
        let replacement = vars
            .get(name)
            .map(String::as_str)
            .or(fallback)
            .unwrap_or("");
        cur = format!("{}{}{}", &cur[..start], replacement, &rest[end + 1..]);
    }
    cur
}

pub fn parse_css_color(raw: &str) -> Option<Hsla> {
    let s = raw.trim().to_ascii_lowercase();
    if s == "transparent" {
        return Some(Hsla {
            h: 0.0,
            s: 0.0,
            l: 0.0,
            a: 0.0,
        });
    }
    if let Some(hex) = s.strip_prefix('#') {
        let bytes = hex.as_bytes();
        let (r, g, b, a) = match bytes.len() {
            3 => {
                let d = |c: u8| u8::from_str_radix(std::str::from_utf8(&[c, c]).ok()?, 16).ok();
                (d(bytes[0])?, d(bytes[1])?, d(bytes[2])?, 255)
            }
            4 => {
                let d = |c: u8| u8::from_str_radix(std::str::from_utf8(&[c, c]).ok()?, 16).ok();
                (d(bytes[0])?, d(bytes[1])?, d(bytes[2])?, d(bytes[3])?)
            }
            6 => (
                u8::from_str_radix(&hex[0..2], 16).ok()?,
                u8::from_str_radix(&hex[2..4], 16).ok()?,
                u8::from_str_radix(&hex[4..6], 16).ok()?,
                255,
            ),
            8 => (
                u8::from_str_radix(&hex[0..2], 16).ok()?,
                u8::from_str_radix(&hex[2..4], 16).ok()?,
                u8::from_str_radix(&hex[4..6], 16).ok()?,
                u8::from_str_radix(&hex[6..8], 16).ok()?,
            ),
            _ => return None,
        };
        return Some(Hsla::from_rgba(r, g, b, a));
    }
    if let Some(inner) = s
        .strip_prefix("rgba(")
        .or_else(|| s.strip_prefix("rgb("))
        .and_then(|x| x.strip_suffix(')'))
    {
        let parts: Vec<&str> = inner
            .split(|c: char| c == ',' || c == '/' || c.is_whitespace())
            .filter(|t| !t.is_empty())
            .collect();
        if parts.len() < 3 {
            return None;
        }
        let chan = |t: &str| -> Option<u8> {
            if let Some(pct) = t.strip_suffix('%') {
                let v: f32 = pct.parse().ok()?;
                Some((v.clamp(0.0, 100.0) * 2.55).round() as u8)
            } else {
                let v: f32 = t.parse().ok()?;
                Some(v.clamp(0.0, 255.0).round() as u8)
            }
        };
        let r = chan(parts[0])?;
        let g = chan(parts[1])?;
        let b = chan(parts[2])?;
        let a = if parts.len() >= 4 {
            if let Some(pct) = parts[3].strip_suffix('%') {
                let v: f32 = pct.parse().ok()?;
                (v.clamp(0.0, 100.0) * 2.55).round() as u8
            } else {
                let v: f32 = parts[3].parse().ok()?;
                (v.clamp(0.0, 1.0) * 255.0).round() as u8
            }
        } else {
            255
        };
        return Some(Hsla::from_rgba(r, g, b, a));
    }
    if let Some(inner) = s
        .strip_prefix("hsla(")
        .or_else(|| s.strip_prefix("hsl("))
        .and_then(|x| x.strip_suffix(')'))
    {
        let parts: Vec<&str> = inner
            .split(|c: char| c == ',' || c == '/' || c.is_whitespace())
            .filter(|t| !t.is_empty())
            .collect();
        if parts.len() < 3 {
            return None;
        }
        let h_deg: f32 = parts[0].trim_end_matches("deg").parse().ok()?;
        let s_pct: f32 = parts[1].strip_suffix('%')?.parse().ok()?;
        let l_pct: f32 = parts[2].strip_suffix('%')?.parse().ok()?;
        let a = if parts.len() >= 4 {
            if let Some(pct) = parts[3].strip_suffix('%') {
                pct.parse::<f32>().ok()?.clamp(0.0, 100.0) / 100.0
            } else {
                parts[3].parse::<f32>().ok()?.clamp(0.0, 1.0)
            }
        } else {
            1.0
        };
        return Some(Hsla {
            h: (h_deg.rem_euclid(360.0)) / 360.0,
            s: s_pct.clamp(0.0, 100.0) / 100.0,
            l: l_pct.clamp(0.0, 100.0) / 100.0,
            a,
        });
    }
    None
}

fn parse_abs_len(raw: &str) -> Option<AbsLen> {
    let s = raw.trim().to_ascii_lowercase();
    if s == "0" {
        return Some(AbsLen::Px(0.0));
    }
    if let Some(v) = s.strip_suffix("px") {
        return v.parse::<f32>().ok().map(AbsLen::Px);
    }
    if let Some(v) = s.strip_suffix("rem") {
        return v.parse::<f32>().ok().map(AbsLen::Rems);
    }
    None
}

fn parse_def_len(raw: &str) -> Option<DefLen> {
    let s = raw.trim().to_ascii_lowercase();
    if s == "0" {
        return Some(DefLen::Px(0.0));
    }
    if let Some(v) = s.strip_suffix("px") {
        return v.parse::<f32>().ok().map(DefLen::Px);
    }
    if let Some(v) = s.strip_suffix("rem") {
        return v.parse::<f32>().ok().map(DefLen::Rems);
    }
    if let Some(v) = s.strip_suffix('%') {
        return v.parse::<f32>().ok().map(|p| DefLen::Fraction(p / 100.0));
    }
    None
}

fn expand_4<T: Copy>(vals: &[T]) -> Option<[T; 4]> {
    match vals.len() {
        1 => Some([vals[0], vals[0], vals[0], vals[0]]),
        2 => Some([vals[0], vals[1], vals[0], vals[1]]),
        3 => Some([vals[0], vals[1], vals[2], vals[1]]),
        4 => Some([vals[0], vals[1], vals[2], vals[3]]),
        _ => None,
    }
}

fn parse_cursor(raw: &str) -> Option<u8> {
    // GPUI CursorStyle enum order
    match raw.trim().to_ascii_lowercase().as_str() {
        "default" | "auto" => Some(0),
        "text" => Some(1),
        "crosshair" => Some(2),
        "grabbing" => Some(3),
        "grab" => Some(4),
        "pointer" => Some(5),
        "ew-resize" | "col-resize" => Some(6),
        "ns-resize" | "row-resize" => Some(7),
        "not-allowed" | "no-drop" => Some(16),
        _ => None,
    }
}

fn apply_decl(patch: &mut StylePatch, prop: &str, val: &str) {
    let prop = prop.trim().to_ascii_lowercase();
    let val = val.trim().trim_end_matches("!important").trim();
    match prop.as_str() {
        "display" => {
            patch.display = match val.to_ascii_lowercase().as_str() {
                "none" => Some(DisplayVal::None),
                "flex" => Some(DisplayVal::Flex),
                "block" => Some(DisplayVal::Block),
                "grid" => Some(DisplayVal::Grid),
                _ => patch.display,
            };
        }
        "visibility" => {
            patch.visibility = match val.to_ascii_lowercase().as_str() {
                "hidden" | "collapse" => Some(VisibilityVal::Hidden),
                "visible" => Some(VisibilityVal::Visible),
                _ => patch.visibility,
            };
        }
        "position" => {
            patch.position = match val.to_ascii_lowercase().as_str() {
                "relative" => Some(0),
                "absolute" => Some(1),
                _ => patch.position,
            };
        }
        "overflow" | "overflow-x" | "overflow-y" => {
            patch.overflow = match val.to_ascii_lowercase().as_str() {
                "visible" => Some(0),
                "hidden" => Some(1),
                "scroll" => Some(2),
                "auto" => Some(3),
                _ => patch.overflow,
            };
        }
        "flex-direction" => {
            patch.flex_direction = match val.to_ascii_lowercase().as_str() {
                "row" => Some(0),
                "column" => Some(1),
                "row-reverse" => Some(2),
                "column-reverse" => Some(3),
                _ => patch.flex_direction,
            };
        }
        "align-items" => {
            patch.align_items = match val.to_ascii_lowercase().as_str() {
                "flex-start" | "start" => Some(0),
                "flex-end" | "end" => Some(1),
                "center" => Some(2),
                "baseline" => Some(3),
                "stretch" => Some(4),
                _ => patch.align_items,
            };
        }
        "align-self" => {
            patch.align_self = match val.to_ascii_lowercase().as_str() {
                "flex-start" | "start" => Some(0),
                "flex-end" | "end" => Some(1),
                "center" => Some(2),
                "baseline" => Some(3),
                "stretch" => Some(4),
                _ => patch.align_self,
            };
        }
        "justify-content" => {
            patch.justify_content = match val.to_ascii_lowercase().as_str() {
                "flex-start" | "start" => Some(0),
                "flex-end" | "end" => Some(1),
                "center" => Some(2),
                "space-between" => Some(3),
                "space-around" => Some(4),
                "space-evenly" => Some(5),
                _ => patch.justify_content,
            };
        }
        "top" => {
            if let Some(l) = parse_def_len(val) {
                patch.inset[0] = Some(l);
            }
        }
        "right" => {
            if let Some(l) = parse_def_len(val) {
                patch.inset[1] = Some(l);
            }
        }
        "bottom" => {
            if let Some(l) = parse_def_len(val) {
                patch.inset[2] = Some(l);
            }
        }
        "left" => {
            if let Some(l) = parse_def_len(val) {
                patch.inset[3] = Some(l);
            }
        }
        "inset" => {
            let toks: Option<Vec<DefLen>> = val.split_whitespace().map(parse_def_len).collect();
            if let Some(v) = toks.and_then(|t| expand_4(&t)) {
                for i in 0..4 {
                    patch.inset[i] = Some(v[i]);
                }
            }
        }
        "font-family" => {
            let name = val.trim().trim_matches('"').trim_matches('\'');
            // SharedString inline encoding holds at most 22 bytes (byte0=len)
            if !name.is_empty() && name.len() <= 22 && name.is_ascii() {
                patch.font_family = Some(name.to_string());
            }
        }
        "font-size" => {
            let v = val.trim_end_matches("px").trim().parse::<f32>();
            if let Ok(v) = v {
                patch.font_size = Some(v);
            }
        }
        "font-weight" => {
            if let Ok(v) = val.trim().parse::<f32>() {
                patch.font_weight = Some(v);
            }
        }
        "line-height" => {
            let v = val.trim_end_matches("px").trim().parse::<f32>();
            if let Ok(v) = v {
                patch.line_height = Some(v);
            }
        }
        "opacity" => {
            if let Ok(v) = val.parse::<f32>() {
                patch.opacity = Some(v.clamp(0.0, 1.0));
            }
        }
        "background" | "background-color" => {
            if let Some(c) = parse_css_color(val) {
                patch.background = Some(c);
            }
        }
        "color" => {
            if let Some(c) = parse_css_color(val) {
                patch.text_color = Some(c);
            }
        }
        "border-color" => {
            if let Some(c) = parse_css_color(val) {
                patch.border_color = Some(c);
            }
        }
        "border-radius" => {
            let toks: Option<Vec<AbsLen>> = val.split_whitespace().map(parse_abs_len).collect();
            if let Some(v) = toks.and_then(|t| expand_4(&t)) {
                for i in 0..4 {
                    patch.corner_radii[i] = Some(v[i]);
                }
            }
        }
        "border-top-left-radius" => {
            if let Some(l) = parse_abs_len(val) {
                patch.corner_radii[0] = Some(l);
            }
        }
        "border-top-right-radius" => {
            if let Some(l) = parse_abs_len(val) {
                patch.corner_radii[1] = Some(l);
            }
        }
        "border-bottom-right-radius" => {
            if let Some(l) = parse_abs_len(val) {
                patch.corner_radii[2] = Some(l);
            }
        }
        "border-bottom-left-radius" => {
            if let Some(l) = parse_abs_len(val) {
                patch.corner_radii[3] = Some(l);
            }
        }
        "border-width" => {
            let toks: Option<Vec<AbsLen>> = val.split_whitespace().map(parse_abs_len).collect();
            if let Some(v) = toks.and_then(|t| expand_4(&t)) {
                for i in 0..4 {
                    patch.border_widths[i] = Some(v[i]);
                }
            }
        }
        "border-top-width" => {
            if let Some(l) = parse_abs_len(val) {
                patch.border_widths[0] = Some(l);
            }
        }
        "border-right-width" => {
            if let Some(l) = parse_abs_len(val) {
                patch.border_widths[1] = Some(l);
            }
        }
        "border-bottom-width" => {
            if let Some(l) = parse_abs_len(val) {
                patch.border_widths[2] = Some(l);
            }
        }
        "border-left-width" => {
            if let Some(l) = parse_abs_len(val) {
                patch.border_widths[3] = Some(l);
            }
        }
        "padding" => {
            let toks: Option<Vec<DefLen>> = val.split_whitespace().map(parse_def_len).collect();
            if let Some(v) = toks.and_then(|t| expand_4(&t)) {
                for i in 0..4 {
                    patch.padding[i] = Some(v[i]);
                }
            }
        }
        "padding-top" => {
            if let Some(l) = parse_def_len(val) {
                patch.padding[0] = Some(l);
            }
        }
        "padding-right" => {
            if let Some(l) = parse_def_len(val) {
                patch.padding[1] = Some(l);
            }
        }
        "padding-bottom" => {
            if let Some(l) = parse_def_len(val) {
                patch.padding[2] = Some(l);
            }
        }
        "padding-left" => {
            if let Some(l) = parse_def_len(val) {
                patch.padding[3] = Some(l);
            }
        }
        "margin" => {
            let toks: Option<Vec<DefLen>> = val.split_whitespace().map(parse_def_len).collect();
            if let Some(v) = toks.and_then(|t| expand_4(&t)) {
                for i in 0..4 {
                    patch.margin[i] = Some(v[i]);
                }
            }
        }
        "margin-top" => {
            if let Some(l) = parse_def_len(val) {
                patch.margin[0] = Some(l);
            }
        }
        "margin-right" => {
            if let Some(l) = parse_def_len(val) {
                patch.margin[1] = Some(l);
            }
        }
        "margin-bottom" => {
            if let Some(l) = parse_def_len(val) {
                patch.margin[2] = Some(l);
            }
        }
        "margin-left" => {
            if let Some(l) = parse_def_len(val) {
                patch.margin[3] = Some(l);
            }
        }
        "gap" => {
            let toks: Vec<&str> = val.split_whitespace().collect();
            if toks.len() == 1
                && let Some(l) = parse_def_len(toks[0])
            {
                patch.gap = [Some(l), Some(l)];
            } else if toks.len() == 2
                && let (Some(r), Some(c)) = (parse_def_len(toks[0]), parse_def_len(toks[1]))
            {
                patch.gap = [Some(c), Some(r)];
            }
        }
        "column-gap" => {
            if let Some(l) = parse_def_len(val) {
                patch.gap[0] = Some(l);
            }
        }
        "row-gap" => {
            if let Some(l) = parse_def_len(val) {
                patch.gap[1] = Some(l);
            }
        }
        "width" => {
            if let Some(l) = parse_def_len(val) {
                patch.size[0] = Some(l);
            }
        }
        "height" => {
            if let Some(l) = parse_def_len(val) {
                patch.size[1] = Some(l);
            }
        }
        "min-width" => {
            if let Some(l) = parse_def_len(val) {
                patch.min_size[0] = Some(l);
            }
        }
        "min-height" => {
            if let Some(l) = parse_def_len(val) {
                patch.min_size[1] = Some(l);
            }
        }
        "max-width" => {
            if let Some(l) = parse_def_len(val) {
                patch.max_size[0] = Some(l);
            }
        }
        "max-height" => {
            if let Some(l) = parse_def_len(val) {
                patch.max_size[1] = Some(l);
            }
        }
        "cursor" => {
            if let Some(c) = parse_cursor(val) {
                patch.mouse_cursor = Some(c);
            }
        }
        _ => {}
    }
}

/// Parses element-ID CSS rules (`#id { ... }`, `#prefix* { ... }`, `[id="..."]`,
/// `[data-phoenix-id="..."]`) from a CSS stylesheet, resolving `--custom-prop`
/// references defined in the same stylesheet.
pub fn parse_rules(css: &str) -> RuleTable {
    let clean = strip_comments(css);
    let mut vars: HashMap<String, String> = HashMap::new();
    let mut blocks: Vec<(Vec<IdMatcher>, Vec<(String, String)>)> = Vec::new();

    let mut stack: Vec<(String, Vec<IdMatcher>, Vec<(String, String)>)> = Vec::new();
    let mut buf = String::new();

    for ch in clean.chars() {
        match ch {
            '{' => {
                let header = buf.trim().to_string();
                let matchers = parse_selector_matchers(&header);
                stack.push((header, matchers, Vec::new()));
                buf.clear();
            }
            ';' | '}' => {
                let stmt = buf.trim();
                if let Some((_hdr, matchers, decls)) = stack.last_mut()
                    && let Some((k, v)) = stmt.split_once(':')
                {
                    let key = k.trim();
                    let val = v.trim().trim_end_matches("!important").trim();
                    if key.starts_with("--") {
                        vars.insert(key.to_string(), val.to_string());
                    } else if !matchers.is_empty() {
                        decls.push((key.to_string(), val.to_string()));
                    }
                }
                buf.clear();
                if ch == '}'
                    && let Some((_hdr, matchers, decls)) = stack.pop()
                    && !matchers.is_empty()
                    && !decls.is_empty()
                {
                    blocks.push((matchers, decls));
                }
            }
            _ => buf.push(ch),
        }
    }

    let mut table = RuleTable::default();
    for (matchers, decls) in blocks {
        let mut patch = StylePatch::default();
        for (k, v) in decls {
            let resolved = resolve_vars(&v, &vars);
            apply_decl(&mut patch, &k, &resolved);
        }
        for m in matchers {
            table.insert(m, &patch);
        }
    }
    table
}

// ---------------------------------------------------------------------------
// Global rule table & live-reload state
// ---------------------------------------------------------------------------

const MAX_SEEN_ELEMENTS: usize = 512;

static RULES: OnceLock<RwLock<Arc<RuleTable>>> = OnceLock::new();
static SEEN_ELEMENTS: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
static ELEMENT_HITS_BY_NAME: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
static ENABLED: AtomicBool = AtomicBool::new(true);
static ID_HOOKED: AtomicBool = AtomicBool::new(false);
static INTO_ANY_HOOKED: AtomicBool = AtomicBool::new(false);
static LAYOUT_HOOKED: AtomicBool = AtomicBool::new(false);
static RULE_COUNT: AtomicUsize = AtomicUsize::new(0);
static ELEMENT_HITS: AtomicUsize = AtomicUsize::new(0);
static FIELD_WRITES: AtomicUsize = AtomicUsize::new(0);

/// Armed parent patches for text-propagation to unnamed descendants.
/// Push on `.id()` of a matching element; pop at its own into_any_element.
/// Build is single-threaded on the UI thread.
/// `(name, patch, remaining_conversions)` — an armed window stays open for a
/// bounded number of element conversions after the parent's `.id()`, because
/// gpui converts children lazily: they can land after the next sibling's
/// `.id()`, so ordering-based disarm misses them. Budget bounds the leak.
const ARM_BACKSTOP: i64 = 20;
static ARM_STACK: OnceLock<Mutex<Vec<(StylePatch, usize, i64)>>> = OnceLock::new();

fn arm_stack() -> &'static Mutex<Vec<(StylePatch, usize, i64)>> {
    ARM_STACK.get_or_init(|| Mutex::new(Vec::new()))
}

/// Ring of recently converted element addresses plus a watermark index:
/// entries since the watermark belong to the subtree of the next element
/// whose .id() fires (children convert before the parent's .id()).
fn leaf_buf() -> &'static Mutex<(Vec<usize>, usize)> {
    static V: OnceLock<Mutex<(Vec<usize>, usize)>> = OnceLock::new();
    V.get_or_init(|| Mutex::new((Vec::new(), 0)))
}

/// Clone-on-write application of only the text properties of a patch to an
/// already-converted element's stylebox. Same sharing safety as
/// apply_to_element: never writes a shared stylebox in place.
fn apply_text_retro(patch: &StylePatch, elem: usize) -> usize {
    if !(0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&elem) || elem % 8 != 0 {
        return 0;
    }
    if !hooks::region_covers(elem, 0x418) {
        return 0;
    }
    let style_ptr = unsafe { (elem as *const usize).add(OFF_STYLE_PTR / 8).read() };
    if !(0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&style_ptr) || style_ptr % 8 != 0 {
        return 0;
    }
    if !hooks::region_covers(style_ptr, STYLE_REFINEMENT_SIZE) {
        return 0;
    }
    let src = unsafe { std::slice::from_raw_parts(style_ptr as *const u8, STYLE_REFINEMENT_SIZE) };
    let mut owned = [0u8; STYLE_REFINEMENT_SIZE];
    owned.copy_from_slice(src);
    let writes = patch.apply_text_to_buf(&mut owned);
    if writes > 0 {
        let leaked = Box::leak(Box::new(owned)) as *mut u8 as usize;
        unsafe {
            (elem as *mut usize).add(OFF_STYLE_PTR / 8).write(leaked);
        }
        ELEMENT_HITS.fetch_add(1, Ordering::Relaxed);
        FIELD_WRITES.fetch_add(writes, Ordering::Relaxed);
    }
    writes
}

/// Structural fingerprint of a converted element object: the qword at
/// +0x410 points at a committed writable 0x280-byte region whose contents
/// validate as a StyleRefinement: the font_size discriminant (+0x38) is a
/// niche value 0..=2, the color Option discriminant byte (+0x88) is 0 or 1
/// and its padding bytes are zeroed. Random heap objects essentially never
/// satisfy all constraints at once — false positives corrupt memory.
fn element_like(elem: usize) -> bool {
    if !(0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&elem) || elem % 8 != 0 {
        return false;
    }
    if !hooks::region_covers(elem, 0x418) {
        return false;
    }
    let sp = unsafe { (elem as *const usize).add(OFF_STYLE_PTR / 8).read() };
    if !(0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&sp)
        || sp % 8 != 0
        || !hooks::region_covers(sp, STYLE_REFINEMENT_SIZE)
    {
        return false;
    }
    let fs_tag = unsafe { (sp as *const u32).add(0x38 / 4).read() };
    if fs_tag > 2 {
        return false;
    }
    let col_tag = unsafe { (sp as *const u8).add(0x88).read() };
    if col_tag > 1 {
        return false;
    }
    let pad = unsafe {
        [
            (sp as *const u8).add(0x89).read(),
            (sp as *const u8).add(0x8a).read(),
            (sp as *const u8).add(0x8b).read(),
        ]
    };
    pad == [0, 0, 0]
}

/// Descendant overriding: at .id() time the element's children are already
/// constructed inside/behind it. Scan the body for element-like pointers
/// (one indirection deep, since children sit behind Vec/Box/AnyElement
/// wrappers), write text props into each, and recurse. This is what makes
/// text rules effective: inner elements carry explicit colors that win
/// over inherited container colors, exactly like CSS — so the rule must
/// reach the leaves, not just the named container.
fn propagate_descendants(patch: &StylePatch, elem: usize, depth: usize, visited: &mut Vec<usize>) -> usize {
    if depth > 2 || visited.len() > 14 || !hooks::region_covers(elem, 0x418) {
        return 0;
    }
    let mut total = 0usize;
    let body = unsafe { std::slice::from_raw_parts(elem as *const usize, 0x418 / 8) };
    let mut candidates: Vec<usize> = Vec::new();
    for &q in body.iter() {
        if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&q) && q % 8 == 0 {
            candidates.push(q);
        }
    }
    // One indirection: follow each heap pointer and collect the qwords in
    // the first 0x100 bytes of its target as candidates too.
    let mut indirect: Vec<usize> = Vec::new();
    for &q in &candidates {
        if q == elem {
            continue;
        }
        if hooks::region_covers(q, 0x100) {
            let inner = unsafe { std::slice::from_raw_parts(q as *const usize, 0x100 / 8) };
            for &r in inner.iter() {
                if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&r) && r % 8 == 0 {
                    indirect.push(r);
                }
            }
        }
    }
    candidates.extend(indirect);
    for q in candidates {
        if q == elem || visited.contains(&q) {
            continue;
        }
        if !element_like(q) {
            continue;
        }
        visited.push(q);
        total += apply_text_retro(patch, q);
        total += propagate_descendants(patch, q, depth + 1, visited);
    }
    total
}

fn resolve_patch(name: &str) -> Option<StylePatch> {
    if !ENABLED.load(Ordering::Relaxed) || RULE_COUNT.load(Ordering::Relaxed) == 0 {
        return None;
    }
    let table = rules_lock().try_read().ok()?;
    table.resolve(name)
}

fn rules_lock() -> &'static RwLock<Arc<RuleTable>> {
    RULES.get_or_init(|| RwLock::new(Arc::new(RuleTable::default())))
}

fn seen_lock() -> &'static Mutex<BTreeSet<String>> {
    SEEN_ELEMENTS.get_or_init(|| Mutex::new(BTreeSet::new()))
}

fn hits_by_name_lock() -> &'static Mutex<HashMap<String, usize>> {
    ELEMENT_HITS_BY_NAME.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn set_enabled(enabled: bool) {
    ENABLED.store(enabled, Ordering::Release);
}

pub fn is_enabled() -> bool {
    ENABLED.load(Ordering::Acquire)
}

pub fn hooks_installed() -> (bool, bool, bool) {
    (
        ID_HOOKED.load(Ordering::Acquire),
        INTO_ANY_HOOKED.load(Ordering::Acquire),
        LAYOUT_HOOKED.load(Ordering::Acquire),
    )
}

pub(crate) fn record_seen_element(name: &str) {
    if name.is_empty() || name.len() > 128 {
        return;
    }
    if let Ok(mut seen) = seen_lock().try_lock() {
        if seen.len() < MAX_SEEN_ELEMENTS && !seen.contains(name) {
            seen.insert(name.to_string());
        }
    }
}

pub fn seen_elements() -> Vec<String> {
    seen_lock()
        .lock()
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default()
}

pub fn rule_summaries() -> Vec<RuleSummary> {
    let table = match rules_lock().read() {
        Ok(g) => Arc::clone(&*g),
        Err(_) => return Vec::new(),
    };
    let hits = hits_by_name_lock()
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    table.summaries(&hits)
}

pub fn status_json() -> serde_json::Value {
    let rep = report();
    let (id_hooked, into_any_hooked, layout_hooked) = hooks_installed();
    let rules: Vec<serde_json::Value> = rule_summaries()
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "selector": r.selector,
                "is_prefix": r.is_prefix,
                "properties": r.properties,
                "hits": r.hits,
            })
        })
        .collect();
    let seen = seen_elements();
    serde_json::json!({
        "enabled": is_enabled(),
        "id_hooked": id_hooked,
        "into_any_hooked": into_any_hooked,
        "layout_hooked": layout_hooked,
        "layout_calls": hooks::LAYOUT_CALLS.load(Ordering::Relaxed),
        "div_layout_calls": hooks::DIV_LAYOUT_CALLS.load(Ordering::Relaxed),
        "propagated": hooks::PROPAGATED.load(Ordering::Relaxed),
        "convert_calls": hooks::CONVERT_CALLS.load(Ordering::Relaxed),
        "rules_count": rep.rules,
        "hits": rep.hits,
        "writes": rep.writes,
        "rules": rules,
        "seen_elements": seen,
    })
}

fn combined_css(css: &str) -> String {
    match std::env::var("PHOENIX_ELEMENT_RULES_CSS") {
        Ok(extra) if !extra.trim().is_empty() => format!("{css}\n{extra}"),
        _ => css.to_string(),
    }
}

pub fn reload(css: &str) -> usize {
    reload_with_override(css, None)
}

pub fn reload_with_override(css: &str, extra_override: Option<&str>) -> usize {
    let mut full = combined_css(css);
    if let Some(extra) = extra_override {
        if !extra.trim().is_empty() {
            full.push('\n');
            full.push_str(extra);
        }
    }
    let table = Arc::new(parse_rules(&full));
    let n = table.len();
    if let Ok(mut w) = rules_lock().write() {
        *w = table;
    }
    RULE_COUNT.store(n, Ordering::Release);
    n
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RulesReport {
    pub rules: usize,
    pub hits: usize,
    pub writes: usize,
}

pub fn report() -> RulesReport {
    RulesReport {
        rules: RULE_COUNT.load(Ordering::Relaxed),
        hits: ELEMENT_HITS.load(Ordering::Relaxed),
        writes: FIELD_WRITES.load(Ordering::Relaxed),
    }
}

/// Applies any matching element rules to `elem`'s per-instance `Box<StyleRefinement>`
/// at `*(elem + 0x410)`. Safe no-op when no rules are loaded or the pointer is invalid.
#[cfg(windows)]
pub(crate) fn apply_to_element(name: &str, elem: usize) -> usize {
    if !ENABLED.load(Ordering::Relaxed) || RULE_COUNT.load(Ordering::Relaxed) == 0 {
        return 0;
    }
    if !(0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&elem) || elem % 8 != 0 {
        return 0;
    }
    let table = match rules_lock().try_read() {
        Ok(g) => Arc::clone(&*g),
        Err(_) => return 0,
    };
    let Some(patch) = table.resolve(name) else {
        return 0;
    };
    let style_ptr = unsafe { (elem as *const usize).add(OFF_STYLE_PTR / 8).read() };
    if !(0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&style_ptr) || style_ptr % 8 != 0 {
        return 0;
    }
    // Same guard write_text_to_elem uses — the stylebox must be a committed
    // writable region covering the full refinement. Unguarded writes here
    // were the boot crasher.
    if !hooks::region_covers(style_ptr, STYLE_REFINEMENT_SIZE) {
        return 0;
    }
    // The stylebox is refcounted and may be SHARED (default refinement across
    // elements — in-place writes leaked onto unrelated elements and crashed
    // the client). Clone-on-write: copy the block, apply to the copy, then
    // swap the element's pointer. The original keeps serving every sharer;
    // its refcount stays nonzero forever, which is a benign leak.
    let src = unsafe { std::slice::from_raw_parts(style_ptr as *const u8, STYLE_REFINEMENT_SIZE) };
    let mut owned = [0u8; STYLE_REFINEMENT_SIZE];
    owned.copy_from_slice(src);
    let diag = std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref() == Some("1");
    let (pre_fs, pre_col) = if diag {
        (
            u32::from_le_bytes(owned[0x38..0x3c].try_into().unwrap()),
            u32::from_le_bytes(owned[0x88..0x8c].try_into().unwrap()),
        )
    } else {
        (0, 0)
    };
    let writes = patch.apply_to_buf(&mut owned);
    if writes > 0 {
        if let Some(c) = patch.text_color {
            register_text_sentinel(c, &patch);
        }
        let leaked = Box::leak(Box::new(owned)) as *mut u8 as usize;
        unsafe {
            (elem as *mut usize).add(OFF_STYLE_PTR / 8).write(leaked);
        }
    }
    if diag && writes > 0 {
        let post_fs = u32::from_le_bytes(owned[0x38..0x3c].try_into().unwrap());
        let post_col = u32::from_le_bytes(owned[0x88..0x8c].try_into().unwrap());
        log_rule_line(&format!(
            "[element-rules] diag {name} pre_fs_tag={pre_fs:#x} post_fs_tag={post_fs:#x} pre_col_tag={pre_col:#x} post_col_tag={post_col:#x} fs_bytes={:02x?} col_bytes={:02x?}",
            &owned[0x38..0x44], &owned[0x88..0x9c]
        ));
    }
    if writes > 0 {
        let hits = ELEMENT_HITS.fetch_add(1, Ordering::Relaxed) + 1;
        FIELD_WRITES.fetch_add(writes, Ordering::Relaxed);
        if let Ok(mut map) = hits_by_name_lock().try_lock() {
            if let Some(c) = map.get_mut(name) {
                *c += 1;
            } else if map.len() < MAX_SEEN_ELEMENTS {
                map.insert(name.to_string(), 1);
            }
        }
        if hits <= 64 && std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref() == Some("1") {
            log_rule_line(&format!(
                "[element-rules] applied {name} elem={elem:#x} style={style_ptr:#x} writes={writes}"
            ));
        }
    }
    writes
}

#[cfg(windows)]
fn log_rule_line(line: &str) {
    use std::io::Write;
    let root = std::env::var("APPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("."));
    let dir = root.join("phoenix-patcher");
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("element-rules.log"))
    {
        let _ = writeln!(f, "{line}");
    }
}

// ---------------------------------------------------------------------------
// Windows runtime hooks: `.id()` (`0xa5b4370`) + `Div::into_any_element` (`0xa604a30`)
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub(crate) mod hooks {
    use super::*;

    // Verified on Discord Phoenix Windows 2.0.101497.
    const ID_SETTER_RVA: usize = 0xa5b4370;
    const ID_STEAL: usize = 19;
    const ID_PROLOGUE: [u8; ID_STEAL] = [
        0x55, 0x56, 0x48, 0x83, 0xec, 0x68, 0x48, 0x8d, 0x6c, 0x24, 0x60, 0x48, 0xc7, 0x45, 0x00,
        0xfe, 0xff, 0xff, 0xff,
    ];

    const INTO_ANY_RVA: usize = 0xa604a30;
    const INTO_ANY_STEAL: usize = 18;
    const INTO_ANY_PROLOGUE: [u8; INTO_ANY_STEAL] = [
        0x55, 0x56, 0x53, 0x48, 0x81, 0xec, 0x70, 0x01, 0x00, 0x00, 0x48, 0x8d, 0xac, 0x24, 0x80,
        0x00, 0x00, 0x00,
    ];

    // `Option<ElementId>` clone, called by the layout functions right after the
    // niche check on `elem + 0x390` — i.e. at LAYOUT time, before the node style
    // is consumed. rdx = elem + 0x390, so the element is rdx - 0x390. Rules
    // written here land after every builder self-prop (children included), so
    // text props win over self-setting children — the write-point the build-time
    // hooks could not give us. Found dynamically via hardware watchpoint on a
    // live element's id record (13 call sites).
    const ELID_CLONE_RVA: usize = 0xa72b7f0;
    const ELID_CLONE_STEAL: usize = 26;
    const ELID_CLONE_PROLOGUE: [u8; ELID_CLONE_STEAL] = [
        0x55, 0x56, 0x57, 0x48, 0x81, 0xec, 0x90, 0x00, 0x00, 0x00, 0x48, 0x8d, 0xac, 0x24, 0x80,
        0x00, 0x00, 0x00, 0x48, 0xc7, 0x45, 0x08, 0xfe, 0xff, 0xff, 0xff,
    ];

    static ID_ORIG: AtomicUsize = AtomicUsize::new(0);
    static INTO_ANY_ORIG: AtomicUsize = AtomicUsize::new(0);
    static ELID_CLONE_ORIG: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn id_detour(rcx: usize, rdx: usize, r8: usize, r9: usize) -> usize {
        let orig: unsafe extern "C" fn(usize, usize, usize, usize) -> usize =
            unsafe { std::mem::transmute(ID_ORIG.load(Ordering::Relaxed)) };
        let ret = unsafe { orig(rcx, rdx, r8, r9) };
        if r8 != 0 && (1..=128).contains(&r9) {
            let bytes = unsafe { std::slice::from_raw_parts(r8 as *const u8, r9) };
            if let Ok(name) = std::str::from_utf8(bytes) {
                let elem = if ret != 0 {
                    unsafe { (ret as *const usize).add(1).read() }
                } else {
                    0
                };
                if elem != 0 {
                    let landed = unsafe { (elem as *const usize).add(OFF_ELID_PTR / 8).read() };
                    let layout_only =
                        std::env::var("PHOENIX_LAYOUT_ONLY").ok().as_deref() == Some("1");
                    if landed == r8 && !layout_only {
                        if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref() == Some("1")
                            && name.starts_with("dm-")
                        {
                            crate::element_rules::log_rule_line(&format!("[seq] ID {name} elem={elem:#x}"));
                        }
                        record_seen_element(name);
                        apply_to_element(name, elem);
                        // Descendant overriding: inner labels carry explicit
                        // colors that beat inherited container colors (like
                        // CSS), so text rules must reach the leaves. At .id()
                        // time the children are already constructed inside
                        // this element — walk down and patch every descendant
                        // stylebox before layout reads them.
                        // GATED OFF by default: heuristic memory scanning
                        // corrupts presentation (false-positive writes).
                        // Opt-in with PHOENIX_DESCEND=1 for experiments only.
                        if std::env::var("PHOENIX_DESCEND").ok().as_deref() == Some("1") {
                        if let Some(patch) = resolve_patch(name) {
                            if patch.has_text_props() {
                                let mut visited = vec![elem];
                                let desc = propagate_descendants(&patch, elem, 0, &mut visited);
                                if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref()
                                    == Some("1")
                                {
                                    crate::element_rules::log_rule_line(&format!(
                                        "[descend] {name} found={} writes={desc}",
                                        visited.len().saturating_sub(1)
                                    ));
                                }
                            }
                        }
                        }
                        // Retroactive propagation: children convert BEFORE
                        // their parent's .id() (verified in the event
                        // interleaving), so forward arming can never hit
                        // them. The span of conversions since the previous
                        // .id() is this element's subtree — apply text props
                        // there when the rule carries any. The watermark
                        // advances at EVERY .id() so spans never mix.
                        if std::env::var("PHOENIX_RETRO").ok().as_deref() == Some("1") {
                            let buf = leaf_buf();
                            if let Ok(mut b) = buf.try_lock() {
                                let start = b.1;
                                let end = b.0.len();
                                if let Some(patch) = resolve_patch(name) {
                                    if patch.has_text_props() {
                                        let mut hits = 0usize;
                                        for i in start..end {
                                            let leaf = b.0[i];
                                            hits += apply_text_retro(&patch, leaf);
                                        }
                                        if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref()
                                            == Some("1")
                                        {
                                            crate::element_rules::log_rule_line(&format!(
                                                "[retro] {name} span={start}..{end} writes={hits}"
                                            ));
                                        }
                                    }
                                }
                                b.1 = end;
                            }
                        }
                        crate::elid_probe::on_id_hit(name, elem);
                    }
                }
            }
        }
        ret
    }

    unsafe extern "C" fn into_any_detour(rcx: usize, rdx: usize) -> usize {
        let rules_active = ENABLED.load(Ordering::Relaxed) && RULE_COUNT.load(Ordering::Relaxed) != 0;
        let armed_nonempty = if let Ok(st) = arm_stack().try_lock() {
            !st.is_empty()
        } else {
            false
        };
        if (rules_active || armed_nonempty)
            && (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&rdx)
            && rdx % 8 == 0
        {
            let elem = unsafe { (rdx as *const usize).add(1).read() };
            if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&elem) && elem % 8 == 0 {
                if let Ok(mut b) = leaf_buf().try_lock() {
                    if b.0.len() >= 512 {
                        let drop = b.0.len() / 2;
                        b.0.drain(..drop);
                        b.1 = b.1.saturating_sub(drop);
                    }
                    b.0.push(elem);
                }
                let tag = unsafe { (elem as *const u8).add(OFF_ELID_TAG).read() };
                let kind = unsafe { (elem as *const u8).add(OFF_ELID_STR_KIND).read() };
                if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref() == Some("1") {
                    static CONV_ADDR: AtomicUsize = AtomicUsize::new(0);
                    let ca = CONV_ADDR.fetch_add(1, Ordering::Relaxed);
                    if ca < 400 {
                        // Container heuristic: a qword triple (ptr,len,cap)
                        // with ptr heap, 0<len<=cap, len<=64 — the children
                        // vector. Leaves never carry one.
                        let mut has_kids = false;
                        if region_covers(elem, 0x418) {
                            let body = unsafe {
                                std::slice::from_raw_parts(elem as *const usize, 0x418 / 8)
                            };
                            for w in body.windows(3) {
                                let (p, l, c) = (w[0], w[1], w[2]);
                                if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&p)
                                    && p % 8 == 0
                                    && (1..=64).contains(&l)
                                    && c >= l
                                    && c <= 128
                                {
                                    has_kids = true;
                                    break;
                                }
                            }
                        }
                        let depth = if let Ok(st) = arm_stack().try_lock() {
                            st.len()
                        } else {
                            99
                        };
                        crate::element_rules::log_rule_line(&format!(
                            "[conv-addr] elem={elem:#x} kids={has_kids} armed={depth}"
                        ));
                    }
                }
                // Diagnostic: hunt inline len-prefixed identifier strings
                // across the element body — the converted elid may be stored
                // inline (like payload strings) rather than as ptr/len.
                if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref() == Some("1")
                    && region_covers(elem, 0x418)
                {
                    static CONV_SEEN: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
                    let body = unsafe { std::slice::from_raw_parts(elem as *const u8, 0x418) };
                    let mut inl: Vec<String> = Vec::new();
                    for p in 1..body.len() {
                        let l = body[p - 1] as usize;
                        if (4..=40).contains(&l) && p + l <= body.len() {
                            let seg = &body[p..p + l];
                            let ok = seg.iter().all(|c| {
                                c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_'
                            });
                            if ok {
                                inl.push(format!(
                                    "{:#x}={}",
                                    p - 1,
                                    String::from_utf8_lossy(seg)
                                ));
                            }
                        }
                    }
                    if !inl.is_empty() {
                        let key = inl.join("|");
                        let v = CONV_SEEN.get_or_init(|| Mutex::new(Vec::new()));
                        if let Ok(mut vv) = v.try_lock() {
                            if !vv.contains(&key) && vv.len() < 120 {
                                vv.push(key);
                                crate::element_rules::log_rule_line(&format!(
                                    "[conv-inline] tag={tag:#x} kind={kind:#x} {inl:?}"
                                ));
                            }
                        }
                    }
                }
                let mut named: Option<String> = None;
                if tag == 2 && kind == 0x18 {
                    let ptr = unsafe { (elem as *const usize).add(OFF_ELID_PTR / 8).read() };
                    let len = unsafe { (elem as *const usize).add(OFF_ELID_LEN / 8).read() };
                    if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&ptr)
                        && (1..=128).contains(&len)
                    {
                        let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
                        if let Ok(name) = std::str::from_utf8(bytes) {
                            named = Some(name.to_string());
                        }
                    }
                }
                // Address-scoped propagation window: an entry closes exactly
                // when its owner element converts, so only elements converted
                // inside the owner's subtree (its descendants) are patched.
                // The backstop expires entries whose owner never converts.
                if let Ok(mut st) = arm_stack().try_lock() {
                    st.retain(|(_, owner, _)| *owner != elem);
                    for entry in st.iter_mut() {
                        entry.2 -= 1;
                    }
                    st.retain(|(_, _, budget)| *budget > 0);
                }
                let layout_only = std::env::var("PHOENIX_LAYOUT_ONLY").ok().as_deref() == Some("1");
                if let Some(name) = &named {
                    if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref() == Some("1")
                        && name.starts_with("dm-")
                    {
                        crate::element_rules::log_rule_line(&format!("[seq] CONV {name}"));
                    }
                    if !layout_only {
                        apply_to_element(name, elem);
                    }
                }
                if armed_nonempty && !layout_only {
                    if let Ok(st) = arm_stack().try_lock() {
                        if let Some((patch, owner, _)) = st.last() {
                            if *owner != elem {
                            let style_ptr =
                                unsafe { (elem as *const usize).add(OFF_STYLE_PTR / 8).read() };
                            if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&style_ptr)
                                && style_ptr % 8 == 0
                            {
                                let buf = unsafe {
                                    &mut *(style_ptr as *mut [u8; STYLE_REFINEMENT_SIZE])
                                };
                                let w = patch.apply_text_to_buf(buf);
                                if w > 0 {
                                    FIELD_WRITES.fetch_add(w, Ordering::Relaxed);
                                    ELEMENT_HITS.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
                }
            }
        }
        let orig: unsafe extern "C" fn(usize, usize) -> usize =
            unsafe { std::mem::transmute(INTO_ANY_ORIG.load(Ordering::Relaxed)) };
        unsafe { orig(rcx, rdx) }
    }

    pub(crate) static LAYOUT_CALLS: AtomicUsize = AtomicUsize::new(0);
    pub(crate) static PROPAGATED: AtomicUsize = AtomicUsize::new(0);

    fn prop_stack() -> &'static Mutex<Vec<(StylePatch, usize)>> {
        static V: OnceLock<Mutex<Vec<(StylePatch, usize)>>> = OnceLock::new();
        V.get_or_init(|| Mutex::new(Vec::new()))
    }

    /// True when [elem, elem+0x418) lies inside one committed private
    /// writable region — required before dereferencing anything in a
    /// propagation target, since standalone elid records yield garbage elems.
    fn elem_region_valid(elem: usize) -> bool {
        region_covers(elem, 0x418)
    }

    pub(crate) fn region_covers(elem: usize, need: usize) -> bool {
        use windows_sys::Win32::System::Memory::{
            MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, VirtualQuery,
        };
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let got = unsafe {
            VirtualQuery(
                elem as *const std::ffi::c_void,
                &mut info,
                std::mem::size_of_val(&info),
            )
        };
        if got == 0 || info.State != MEM_COMMIT || info.Type != MEM_PRIVATE {
            return false;
        }
        let base = info.BaseAddress as usize;
        let end = base + info.RegionSize;
        elem >= base && elem + need <= end && (info.Protect & 0xcc) != 0
    }

    fn write_text_to_elem(patch: &StylePatch, elem: usize) -> usize {
        if !elem_region_valid(elem) {
            return 0;
        }
        let style_ptr = unsafe { (elem as *const usize).add(OFF_STYLE_PTR / 8).read() };
        if !(0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&style_ptr) || style_ptr % 8 != 0 {
            return 0;
        }
        // The style box itself must also be committed writable memory.
        if !region_covers(style_ptr, STYLE_REFINEMENT_SIZE) {
            return 0;
        }
        // Clone-on-write like apply_to_element: the box is refcounted and
        // may be shared; in-place writes corrupt unrelated elements.
        let src = unsafe { std::slice::from_raw_parts(style_ptr as *const u8, STYLE_REFINEMENT_SIZE) };
        let mut owned = [0u8; STYLE_REFINEMENT_SIZE];
        owned.copy_from_slice(src);
        let writes = patch.apply_text_to_buf(&mut owned);
        if writes > 0 {
            let leaked = Box::leak(Box::new(owned)) as *mut u8 as usize;
            unsafe {
                (elem as *mut usize).add(OFF_STYLE_PTR / 8).write(leaked);
            }
        }
        writes
    }

    // ---- real layout hook: the div layout fn at 0xa6b8040 ----
    // (rcx = ctx with element pointer at +0x90, rdx = window, r8 = env).
    // Every element passing through here is a div-family struct, so writing
    // its style box is type-safe; recursion depth gives exact subtree scoping.
    const DIV_LAYOUT_RVA: usize = 0xa6b8040;
    const DIV_LAYOUT_STEAL: usize = 0x29;
    const DIV_LAYOUT_PROLOGUE: [u8; DIV_LAYOUT_STEAL] = [
        0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x53, 0x48, 0x81,
        0xec, 0xb8, 0x02, 0x00, 0x00, 0x48, 0x8d, 0xac, 0x24, 0x80, 0x00, 0x00, 0x00, 0x48,
        0xc7, 0x85, 0x30, 0x02, 0x00, 0x00, 0xfe, 0xff, 0xff, 0xff, 0x4c, 0x89, 0xc7,
    ];
    static DIV_LAYOUT_ORIG: AtomicUsize = AtomicUsize::new(0);
    pub(crate) static DIV_LAYOUT_CALLS: AtomicUsize = AtomicUsize::new(0);

    thread_local! {
        static LAYOUT_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    // ---- walker v2: exact smallvec descent ----
    // gpui-pre 0.3.16 struct facts (probe-verified against the crate source):
    //   Div+0x00 = interactivity box ptr (== the `elem` the hooks see)
    //   Div+0x08 = children SmallVec<[AnyElement;2]> with the `union` feature:
    //     capacity@+0  — capacity<=2: inline, len==capacity, items at +8
    //                    capacity>2:  heap, ptr@+8 len@+0x10
    //   AnyElement = 0x18 bytes {data@+0, vtable@+8, validRc@+0x10}
    //   data points at the arena allocation whose first field IS the child
    //   element — for Div children the child Div starts there.
    // Non-div children fail the smallvec sanity checks, so recursion stops
    // naturally; stylebox writes stay guarded by region_covers inside
    // write_text_to_elem.
    unsafe fn smallvec_items(div_start: usize) -> Option<(usize, usize)> {
        if !(0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&div_start) || div_start % 8 != 0 {
            return None;
        }
        let cap = unsafe { (div_start as *const usize).add(1).read() };
        if cap <= 2 {
            return Some((div_start + 0x10, cap));
        }
        if (3..=4096).contains(&cap) {
            let ptr = unsafe { (div_start as *const usize).add(2).read() };
            let len = unsafe { (div_start as *const usize).add(3).read() };
            if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&ptr)
                && ptr % 8 == 0
                && len <= cap
                && len <= 64
            {
                return Some((ptr, len));
            }
        }
        None
    }

    unsafe fn walk_div_children(
        patch: &StylePatch,
        div_start: usize,
        depth: usize,
        budget: &mut usize,
    ) -> usize {
        if depth > 6 || *budget == 0 {
            return 0;
        }
        let mut writes = 0usize;
        if let Some((base, len)) = smallvec_items(div_start) {
            for i in 0..len {
                if *budget == 0 {
                    break;
                }
                let item = base + i * 0x18;
                if !(0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&item) {
                    continue;
                }
                let data = unsafe { (item as *const usize).read() };
                if !(0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&data) || data % 8 != 0 {
                    continue;
                }
                if !region_covers(data, 8) {
                    continue;
                }
                // data+0 for a Div child is its interactivity box pointer.
                let ibox = unsafe { (data as *const usize).read() };
                if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&ibox) && ibox % 8 == 0 {
                    let w = unsafe { write_text_to_elem(patch, ibox) };
                    if w > 0 {
                        writes += w;
                        *budget -= 1;
                    }
                    writes += unsafe { walk_div_children(patch, data, depth + 1, budget) };
                }
            }
        }
        writes
    }

    // Locate the Div whose interactivity pointer is `elem`, starting from the
    // layout hook context. Primary hypothesis: the Div is embedded at
    // rcx+0x90 (the slot the elem pointer was read from). Fallback: scan the
    // first 0x200 bytes of the context for the exact pointer value.
    unsafe fn find_div_start(rcx: usize, elem: usize) -> Option<usize> {
        // Scan the context for slots holding the exact interactivity pointer.
        // A real Div start is such a slot AND is followed by a smallvec whose
        // len is nonzero (a zero-len smallvec at a stray slot is a degenerate
        // false positive — the dm rows demonstrably have children).
        // Prefer candidates with children; fall back to any slot match.
        let mut zero_len_hit: Option<usize> = None;
        for off in (0..0x400).step_by(8) {
            let cand = rcx + off;
            let v = unsafe { (cand as *const usize).read() };
            if v != elem {
                continue;
            }
            if let Some((base, len)) = smallvec_items(cand) {
                if len > 0 {
                    // Strong validation: first child AnyElement data pointer
                    // leads to memory whose first qword is heapish (the
                    // grandchild interactivity box slot).
                    let data = unsafe { (base as *const usize).read() };
                    if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&data) && data % 8 == 0 {
                        return Some(cand);
                    }
                }
                if zero_len_hit.is_none() {
                    zero_len_hit = Some(cand);
                }
            }
        }
        zero_len_hit
    }

    // ---- proximity painter: leaf writing by arena adjacency ----
    // The client links elements by index, not pointers, so tree walking
    // can't reach the anonymous leaf labels. But the arena is a bump
    // allocator: a row's subtree objects land in consecutive addresses
    // right after the row's interactivity (verified: anonymous child at
    // +0x590, sibling rows >= 0x1400 away). Forward-only scan of the
    // arena window, writing to every object with a plausible
    // interactivity signature (elid tag byte at +0x390 + heap stylebox
    // at +0x410). write_text_to_elem re-validates everything, so
    // false positives degrade to visual bleed, not corruption.
    unsafe fn proximity_paint(patch: &StylePatch, elem: usize) -> usize {
        // Hard cap: every successful write leaks a 0x280 box (CoW swap).
        static PROX_TOTAL: AtomicUsize = AtomicUsize::new(0);
        if PROX_TOTAL.load(Ordering::Relaxed) >= 400 {
            return 0;
        }
        let mut writes = 0usize;
        let mut candidates = 0usize;
        let mut hist: std::collections::HashMap<u8, usize> = std::collections::HashMap::new();
        let hi = elem + 0x1400;
        let mut cand = (elem + 8) & !7;
        let mut valid_end = 0usize;
        while cand < hi {
            if cand + 0x418 > valid_end {
                if !region_covers(cand, 0x418) {
                    cand = (cand + 0x1000) & !0xfff;
                    valid_end = 0;
                    continue;
                }
                // Region boundaries are page-granular; the whole tail of
                // this page is valid once the 0x418 span checks out.
                valid_end = ((cand + 0x418) | 0xfff) + 1;
            }
            let tag = unsafe { (cand as *const u8).add(OFF_ELID_TAG).read() };
            // Moderate signature: any plausible elid tag + valid stylebox.
            // The strict elid-record filter missed the text leaves (14
            // writes, no visual change) — widen to tag<=0x20|0xff.
            if tag == 0xff || tag <= 0x20 {
                let sp = unsafe { (cand as *const usize).add(OFF_STYLE_PTR / 8).read() };
                if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&sp) && sp % 8 == 0 {
                    candidates += 1;
                    *hist.entry(tag).or_default() += 1;
                    let w = unsafe { write_text_to_elem(patch, cand) };
                    writes += w;
                    PROX_TOTAL.fetch_add(w, Ordering::Relaxed);
                }
            }
            cand += 8;
        }
        if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref() == Some("1") {
            let mut h: Vec<String> =
                hist.iter().map(|(t, c)| format!("{t:#x}:{c}")).collect();
            h.sort();
            crate::element_rules::log_rule_line(&format!(
                "[prox-detail] candidates={candidates} tags=[{}]",
                h.join(",")
            ));
        }
        writes
    }

    // Arena scan: the row's objects are bump-allocated in one tight region
    // (verified: interactivity/div/child-interactivity within a few KB), so
    // the real Div — whose first field IS the interactivity pointer — is
    // found by scanning memory around `elem` for the exact pointer value.
    // Independent of the layout-hook context layout.
    unsafe fn find_div_by_scan(elem: usize) -> Option<usize> {
        let lo = elem.saturating_sub(0x1800);
        let hi = elem + 0x1800;
        let mut zero_len_hit: Option<usize> = None;
        let mut cand = lo & !7;
        // Page-validated scan: re-query the memory region only when the
        // cursor leaves the last validated span.
        let mut valid_end = 0usize;
        while cand < hi {
            if cand >= valid_end {
                if !region_covers(cand, 8) {
                    cand = (cand + 0x1000) & !0xfff;
                    valid_end = 0;
                    if cand < lo + 0x1800 * 2 && cand < hi {
                        continue;
                    }
                    break;
                }
                // region_covers validated at least 8 bytes; extend the
                // validated span optimistically to the page end and
                // re-validate page by page.
                valid_end = (cand + 0x1000) & !0xfff;
            }
            let v = unsafe { (cand as *const usize).read() };
            if v == elem {
                if let Some((base, len)) = smallvec_items(cand) {
                    if len > 0 {
                        let data = unsafe { (base as *const usize).read() };
                        if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&data) && data % 8 == 0
                        {
                            return Some(cand);
                        }
                    }
                    if zero_len_hit.is_none() {
                        zero_len_hit = Some(cand);
                    }
                }
            }
            cand += 8;
        }
        zero_len_hit
    }

    unsafe extern "C" fn div_layout_detour(rcx: usize, rdx: usize, r8: usize) -> usize {
        DIV_LAYOUT_CALLS.fetch_add(1, Ordering::Relaxed);
        let depth = LAYOUT_DEPTH.with(|d| {
            let v = d.get() + 1;
            d.set(v);
            v
        });
        if ENABLED.load(Ordering::Relaxed) && RULE_COUNT.load(Ordering::Relaxed) != 0 {
            let elem = unsafe { (rcx as *const usize).add(0x90 / 8).read() };
            if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&elem) && elem % 8 == 0 {
                // Probe-mode tree dump: every layout call logs depth + elem +
                // elid (when readable) so one boot reveals the real tree
                // topology around the targeted rows. Capped, PHOENIX_GRAPH_DUMP=1.
                if std::env::var("PHOENIX_GRAPH_DUMP").ok().as_deref() == Some("1") {
                    static GDUMP: AtomicUsize = AtomicUsize::new(0);
                    let g = GDUMP.fetch_add(1, Ordering::Relaxed);
                    if g < 3000 {
                        let tag = unsafe { (elem as *const u8).add(OFF_ELID_TAG).read() };
                        let kind = unsafe { (elem as *const u8).add(OFF_ELID_STR_KIND).read() };
                        let mut nm = String::new();
                        if tag == 2 && kind == 0x18 {
                            let ptr = unsafe { (elem as *const usize).add(OFF_ELID_PTR / 8).read() };
                            let len = unsafe { (elem as *const usize).add(OFF_ELID_LEN / 8).read() };
                            if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&ptr)
                                && (1..=128).contains(&len)
                            {
                                let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
                                if let Ok(s) = std::str::from_utf8(bytes) {
                                    if s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':' || b == b'.') {
                                        nm = s.to_string();
                                    }
                                }
                            }
                        }
                        let sb = unsafe { (elem as *const usize).add(OFF_STYLE_PTR / 8).read() };
                        let sbok = if region_covers(sb, STYLE_REFINEMENT_SIZE) { 1 } else { 0 };
                        crate::element_rules::log_rule_line(&format!(
                            "[tree] d={depth} elem={elem:#x} tag={tag:#x} kind={kind:#x} sb={sb:#x}/{sbok} name={nm}"
                        ));
                    }
                }
                // Descendant writing is opt-in (PHOENIX_PROP=1) while the
                // crash isolation experiment runs: container-only writes are
                // the always-on path.
                let prop_enabled =
                    std::env::var("PHOENIX_PROP").ok().as_deref() == Some("1");
                if prop_enabled {
                if let Ok(mut st) = prop_stack().try_lock() {
                    if !st.is_empty() {
                        // Expire entries whose subtree we have left, then write
                        // the survivors into this descendant's style box.
                        st.retain(|(_, push_depth)| depth > *push_depth);
                        let mut total = 0usize;
                        for (patch, _) in st.iter() {
                            total += write_text_to_elem(patch, elem);
                        }
                        if total > 0 {
                            PROPAGATED.fetch_add(total, Ordering::Relaxed);
                            if std::env::var("PHOENIX_GRAPH_DUMP").ok().as_deref() == Some("1") {
                                crate::element_rules::log_rule_line(&format!(
                                    "[tree-write] d={depth} elem={elem:#x} writes={total}"
                                ));
                            }
                        }
                    }
                }
                }
                if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref() == Some("1") {
                    static CTXCMP: OnceLock<Mutex<usize>> = OnceLock::new();
                    let n = CTXCMP.get_or_init(|| Mutex::new(0));
                    if let Ok(mut nn) = n.try_lock() {
                        if *nn < 5 {
                            *nn += 1;
                            let ctx8 = unsafe { (rcx as *const usize).add(1).read() };
                            let ctx0 = unsafe { (rcx as *const usize).read() };
                            let sb = unsafe { (elem as *const usize).add(OFF_STYLE_PTR / 8).read() };
                            crate::element_rules::log_rule_line(&format!(
                                "[div] ctx0={ctx0:#x} ctx8={ctx8:#x} elem_stylebox={sb:#x} elem={elem:#x}"
                            ));
                        }
                    }
                }
                let tag = unsafe { (elem as *const u8).add(OFF_ELID_TAG).read() };
                let kind = unsafe { (elem as *const u8).add(OFF_ELID_STR_KIND).read() };
                if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref() == Some("1") {
                    static DTAG: OnceLock<Mutex<Vec<(u8, u8)>>> = OnceLock::new();
                    let v = DTAG.get_or_init(|| Mutex::new(Vec::new()));
                    if let Ok(mut vv) = v.try_lock() {
                        if !vv.contains(&(tag, kind)) && vv.len() < 24 {
                            vv.push((tag, kind));
                            crate::element_rules::log_rule_line(&format!(
                                "[div] tag={tag:#x} kind={kind:#x} elem={elem:#x}"
                            ));
                        }
                    }
                }
                if tag == 2 && kind == 0x18 {
                    let ptr = unsafe { (elem as *const usize).add(OFF_ELID_PTR / 8).read() };
                    let len = unsafe { (elem as *const usize).add(OFF_ELID_LEN / 8).read() };
                    if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&ptr)
                        && (1..=128).contains(&len)
                    {
                        let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
                        if let Ok(name) = std::str::from_utf8(bytes) {
                            if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref()
                                == Some("1")
                            {
                                static DSEEN: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
                                let v = DSEEN.get_or_init(|| Mutex::new(Vec::new()));
                                if let Ok(mut vv) = v.try_lock() {
                                    if !vv.iter().any(|x| x == name) && vv.len() < 60 {
                                        vv.push(name.to_string());
                                        crate::element_rules::log_rule_line(&format!(
                                            "[div] seen {name} elem={elem:#x} depth={depth}"
                                        ));
                                    }
                                }
                            }
                            if prop_enabled {
                            if let Ok(table) = rules_lock().try_read() {
                                if let Some(patch) = table.resolve(name) {
                                    if patch.has_text_props() {
                                        if let Ok(mut st) = prop_stack().try_lock() {
                                            if st.len() < 8 {
                                                st.push((patch, depth));
                                                if std::env::var("PHOENIX_GRAPH_DUMP").ok().as_deref()
                                                    == Some("1")
                                                {
                                                    crate::element_rules::log_rule_line(&format!(
                                                        "[tree-push] d={depth} name={name} elem={elem:#x}"
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            }
                            apply_to_element(name, elem);
                            // Walker v2: exact smallvec descent into the
                            // memory children of this element. Text props
                            // must reach leaf styleboxes because inner
                            // labels carry explicit colors that beat the
                            // inherited container values. Opt-out with
                            // PHOENIX_WALK=0.
                            if std::env::var("PHOENIX_WALK").ok().as_deref() != Some("0") {
                                if let Some(patch) = resolve_patch(name) {
                                    if patch.has_text_props() {
                                        // Proximity painter: writes text
                                        // props to every interactivity-shaped
                                        // object in the forward arena window.
                                        // OPT-IN only (PHOENIX_PROX=1):
                                        // moderate signatures write ~100
                                        // objects per row and kill the
                                        // client; strict signatures write
                                        // ~14 real interactivities but the
                                        // text leaves don't consume them —
                                        // row labels are baked into text
                                        // runs / theme-resolved styles, not
                                        // element styleboxes.
                                        let pw = if std::env::var("PHOENIX_PROX")
                                            .ok()
                                            .as_deref()
                                            == Some("1")
                                        {
                                            unsafe { proximity_paint(&patch, elem) }
                                        } else {
                                            0
                                        };
                                        if std::env::var("PHOENIX_ELEMENT_RULES_LOG")
                                            .ok()
                                            .as_deref()
                                            == Some("1")
                                        {
                                            crate::element_rules::log_rule_line(&format!(
                                                "[prox] {name} elem={elem:#x} writes={pw}"
                                            ));
                                        }
                                        let found = unsafe { find_div_by_scan(elem) }
                                            .or_else(|| unsafe { find_div_start(rcx, elem) });
                                        if let Some(div_start) = found {
                                            if std::env::var("PHOENIX_ELEMENT_RULES_LOG")
                                                .ok()
                                                .as_deref()
                                                == Some("1")
                                            {
                                                // One-shot live capture: at layout time the row's
                                                // children EXIST — dump the hook context, the elem
                                                // neighborhood, and one hop of every arena pointer.
                                                // External snapshots are useless (arena recycles
                                                // per frame); this is the only truthful picture.
                                                static DUMPED: AtomicUsize = AtomicUsize::new(0);
                                                if DUMPED.fetch_add(1, Ordering::Relaxed) < 1 {
                                                    let dump_qwords = |start: usize, n: usize, tag: &str| {
                                                        if !region_covers(start, n * 8) {
                                                            return;
                                                        }
                                                        for chunk in 0..(n / 8) {
                                                            let mut hex = String::new();
                                                            for q in 0..8usize {
                                                                let v = unsafe {
                                                                    (start as *const usize)
                                                                        .add(chunk * 8 + q)
                                                                        .read()
                                                                };
                                                                hex.push_str(&format!("{v:x} "));
                                                            }
                                                            crate::element_rules::log_rule_line(&format!(
                                                                "[cap] {tag} @{:#x}: {}",
                                                                start + chunk * 64,
                                                                hex.trim_end()
                                                            ));
                                                        }
                                                    };
                                                    crate::element_rules::log_rule_line(&format!(
                                                        "[cap] begin elem={elem:#x} rcx={rcx:#x} rdx={rdx:#x} r8={r8:#x} div={div_start:#x}"
                                                    ));
                                                    dump_qwords(rcx, 64, "rcx");
                                                    // rdx/r8 may carry the real element handle —
                                                    // never inspected before.
                                                    if (0x1_0000_0000..0x0000_7fff_ffff_ffff)
                                                        .contains(&rdx)
                                                        && rdx % 8 == 0
                                                    {
                                                        dump_qwords(rdx, 32, "rdx");
                                                    }
                                                    if (0x1_0000_0000..0x0000_7fff_ffff_ffff)
                                                        .contains(&r8)
                                                        && r8 % 8 == 0
                                                    {
                                                        dump_qwords(r8, 32, "r8");
                                                    }
                                                    let lo = (elem.saturating_sub(0x200)) & !7;
                                                    dump_qwords(lo, 128, "elem");
                                                    // one hop: scan rcx window for arena pointers
                                                    // near elem and dump 12 qwords at each target
                                                    if region_covers(rcx, 0x200) {
                                                        let mut hops = 0usize;
                                                        for q in 0..64usize {
                                                            if hops >= 8 { break; }
                                                            let v = unsafe {
                                                                (rcx as *const usize).add(q).read()
                                                            };
                                                            if (0x1_0000_0000..0x0000_7fff_ffff_ffff)
                                                                .contains(&v)
                                                                && v % 8 == 0
                                                                && v.abs_diff(elem) < 0x8000
                                                                && region_covers(v, 0x60)
                                                            {
                                                                hops += 1;
                                                                dump_qwords(v & !7, 12, "hop");
                                                            }
                                                        }
                                                    }
                                                    crate::element_rules::log_rule_line("[cap] end");
                                                }
                                            }
                                            let mut budget = 64usize;
                                            let w = unsafe {
                                                walk_div_children(
                                                    &patch, div_start, 0, &mut budget,
                                                )
                                            };
                                            if std::env::var("PHOENIX_ELEMENT_RULES_LOG")
                                                .ok()
                                                .as_deref()
                                                == Some("1")
                                            {
                                                crate::element_rules::log_rule_line(&format!(
                                                    "[walk] {name} div={div_start:#x} writes={w} left={budget}"
                                                ));
                                            }
                                        } else if std::env::var("PHOENIX_ELEMENT_RULES_LOG")
                                            .ok()
                                            .as_deref()
                                            == Some("1")
                                        {
                                            crate::element_rules::log_rule_line(&format!(
                                                "[walk] {name} elem={elem:#x} div not found"
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let orig: unsafe extern "C" fn(usize, usize, usize) -> usize =
            unsafe { std::mem::transmute(DIV_LAYOUT_ORIG.load(Ordering::Relaxed)) };
        let ret = unsafe { orig(rcx, rdx, r8) };
        LAYOUT_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
        ret
    }

    // ---- conversion hook: shared converter at 0xa72dcb0 ----
    // Diagnostic: scan argument registers for element-typical elid records to
    // learn where the source element lives at conversion time.
    const CONVERT_RVA: usize = 0xa72dcb0;
    const CONVERT_STEAL: usize = 0x34;
    const CONVERT_PROLOGUE: [u8; CONVERT_STEAL] = [
        0x55, 0x41, 0x56, 0x56, 0x57, 0x53, 0x48, 0x81, 0xec, 0xb0, 0x07, 0x00, 0x00, 0x48,
        0x8d, 0xac, 0x24, 0x80, 0x00, 0x00, 0x00, 0x0f, 0x29, 0xbd, 0x20, 0x07, 0x00, 0x00,
        0x0f, 0x29, 0xb5, 0x10, 0x07, 0x00, 0x00, 0x48, 0xc7, 0x85, 0x08, 0x07, 0x00, 0x00,
        0xfe, 0xff, 0xff, 0xff, 0x4c, 0x89, 0xce, 0x48, 0x89, 0xcf,
    ];
    static CONVERT_ORIG: AtomicUsize = AtomicUsize::new(0);
    pub(crate) static CONVERT_CALLS: AtomicUsize = AtomicUsize::new(0);

    fn scan_elid(base: usize) -> Option<(usize, String)> {
        if !(0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&base) || base % 8 != 0 {
            return None;
        }
        for off in (0x300usize..0x500).step_by(8) {
            let rec = base.wrapping_add(off);
            let tag = unsafe { (rec as *const u8).read() };
            if tag != 2 {
                continue;
            }
            let kind = unsafe { (rec as *const u8).add(8).read() };
            if kind != 0x18 {
                continue;
            }
            let ptr = unsafe { (rec as *const usize).add(2).read() };
            let len = unsafe { (rec as *const usize).add(3).read() };
            if !(0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&ptr) || !(1..=96).contains(&len) {
                continue;
            }
            let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
            if let Ok(name) = std::str::from_utf8(bytes) {
                if name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':' || b == b'.') {
                    return Some((off, name.to_string()));
                }
            }
        }
        None
    }

    unsafe extern "C" fn convert_detour(
        rcx: usize,
        rdx: usize,
        r8: usize,
        r9: usize,
    ) -> usize {
        let n = CONVERT_CALLS.fetch_add(1, Ordering::Relaxed);
        if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref() == Some("1") {
            if n < 6 {
                crate::element_rules::log_rule_line(&format!(
                    "[convert] raw rcx={rcx:#x} rdx={rdx:#x} r8={r8:#x} r9={r9:#x}"
                ));
            }
            static CSEEN: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
            for (regname, val) in [("rcx", rcx), ("rdx", rdx), ("r8", r8), ("r9", r9)] {
                for cand in [val, val.wrapping_sub(0x28), val.wrapping_sub(0x40)] {
                    if let Some((off, name)) = scan_elid(cand) {
                        let v = CSEEN.get_or_init(|| Mutex::new(Vec::new()));
                        if let Ok(mut vv) = v.try_lock() {
                            let key = format!("{regname}{cand:#x}+off{off:#x}:{name}");
                            let short = format!("{regname}:{name}");
                            if !vv.iter().any(|x| x == &short) && vv.len() < 80 {
                                vv.push(short);
                                crate::element_rules::log_rule_line(&format!(
                                    "[convert] {key}"
                                ));
                            }
                        }
                    }
                }
            }
        }
        let orig: unsafe extern "C" fn(usize, usize, usize, usize) -> usize =
            unsafe { std::mem::transmute(CONVERT_ORIG.load(Ordering::Relaxed)) };
        unsafe { orig(rcx, rdx, r8, r9) }
    }

    // ---- arena-insert hook: the insert fn at 0xa5ff880 ----
    // Called tail-of-converter as insert(ctx = parent/arena handle, rdx = fully
    // resolved style template (~0x278 bytes), r8 = element type byte, r9 = payload).
    // The template carries the ElementId record at +0xd0 and is what layout
    // actually consumes — patching it here is the single write-point covering
    // every element type with no build-ordering constraints.
    const INSERT_RVA: usize = 0xa5ff880;
    const INSERT_STEAL: usize = 0x13;
    const INSERT_PROLOGUE: [u8; INSERT_STEAL] = [
        0x55, 0x56, 0x57, 0x53, 0x48, 0x81, 0xec, 0x98, 0x03, 0x00, 0x00,
        0x48, 0x8d, 0xac, 0x24, 0x80, 0x00, 0x00, 0x00,
    ];
    const TEMPLATE_LEN: usize = 0x278;
    const OFF_TEMPLATE_ELID: usize = 0xd0;
    static INSERT_ORIG: AtomicUsize = AtomicUsize::new(0);
    pub(crate) static INSERT_CALLS: AtomicUsize = AtomicUsize::new(0);
    pub(crate) static INSERT_WRITES: AtomicUsize = AtomicUsize::new(0);

    // The insert fn is TAIL-CALLED by the converter: its 3rd/4th inputs are
    // the caller's own locals at [rsp+0x3e0] (type byte) and [rsp+0x3e8]
    // (payload ptr), not r8/r9. A normal Rust detour that forwards via a
    // fn-pointer call makes the original read OUR frame — garbage → delayed
    // corruption (the "boot crash"). This stub only inspects: it runs the
    // probe, then tail-jumps into the trampoline with the original stack
    // untouched, so the real fn sees the exact caller layout it expects.
    #[unsafe(naked)]
    unsafe extern "C" fn insert_detour() {
        core::arch::naked_asm!(
            "push rcx",
            "push rdx",
            "push r8",
            "push r9",
            "sub rsp, 8",
            "mov rcx, rsp",
            "add rcx, 0x28",           // entry_rsp (ret addr + 4 pushes + pad)
            "mov rdx, [rsp + 0x20]",   // original rcx = ctx
            "mov r8, [rsp + 0x18]",    // original rdx = style template
            "call {probe}",
            "add rsp, 8",
            "pop r9",
            "pop r8",
            "pop rdx",
            "pop rcx",
            "jmp qword ptr [rip + {orig}]",
            probe = sym insert_probe,
            orig = sym INSERT_ORIG,
        );
    }

    unsafe extern "C" fn insert_probe(
        entry_rsp: usize,
        rcx: usize,
        rdx: usize,
    ) {
        let n = INSERT_CALLS.fetch_add(1, Ordering::Relaxed);
        // Pure passthrough by default — every speculative read below can fault
        // on calls whose rdx/rsp layout differs from the converter's. All
        // diagnostics and the rules scan stay behind PHOENIX_INSERT_SCAN=1.
        if std::env::var("PHOENIX_INSERT_SCAN").ok().as_deref() != Some("1") {
            return;
        }
        let diag = std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref() == Some("1");
        if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&rdx)
            && rdx % 8 == 0
            && region_covers(rdx, TEMPLATE_LEN)
        {
            // The elid sits somewhere inside the 0x278 template; find it by
            // scanning 8-aligned (ptr,len) pairs pointing at a printable name.
            let mut found: Option<(usize, usize, usize)> = None; // (off, ptr, len)
            let mut off = 0usize;
            while off + 16 <= TEMPLATE_LEN {
                let ptr = unsafe { (rdx as *const usize).add(off / 8).read() };
                let len = unsafe { (rdx as *const usize).add(off / 8 + 1).read() };
                if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&ptr)
                    && (3..=40).contains(&len)
                    && region_covers(ptr, len)
                {
                    let bytes =
                        unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
                    if bytes
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                        && bytes.iter().any(|b| b.is_ascii_alphabetic())
                    {
                        found = Some((off, ptr, len));
                        break;
                    }
                }
                off += 8;
            }
            if found.is_none() {
                // Elid is not in the style template — hunt it in the element
                // payload copy (stack arg at entry_rsp+0x30, 0x108 bytes).
                let payl = unsafe { (entry_rsp as *const usize).add(0x30 / 8).read() };
                if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&payl)
                    && payl % 8 == 0
                    && region_covers(payl, 0x108)
                {
                    let mut off = 0usize;
                    while off + 16 <= 0x108 {
                        let ptr = unsafe { (payl as *const usize).add(off / 8).read() };
                        let len = unsafe { (payl as *const usize).add(off / 8 + 1).read() };
                        if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&ptr)
                            && (3..=40).contains(&len)
                            && region_covers(ptr, len)
                        {
                            let bytes = unsafe {
                                std::slice::from_raw_parts(ptr as *const u8, len)
                            };
                            if bytes
                                .iter()
                                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                                && bytes.iter().any(|b| b.is_ascii_alphabetic())
                            {
                                found = Some((off, ptr, len));
                                if diag {
                                    crate::element_rules::log_rule_line(&format!(
                                        "[insert] payload-elid off={off:#x} len={len}"
                                    ));
                                }
                                break;
                            }
                        }
                        off += 8;
                    }
                }
            }
            if let Some((eoff, ptr, len)) = found {
                let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
                if let Ok(name) = std::str::from_utf8(bytes) {
                    if diag {
                        static ISEEN: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
                        let v = ISEEN.get_or_init(|| Mutex::new(Vec::new()));
                        if let Ok(mut vv) = v.try_lock() {
                            if !vv.iter().any(|x| x == name) && vv.len() < 80 {
                                vv.push(name.to_string());
                                crate::element_rules::log_rule_line(&format!(
                                    "[insert] {name} tmpl={rdx:#x} elid_off={eoff:#x}"
                                ));
                            }
                        }
                    }
                    if ENABLED.load(Ordering::Relaxed)
                        && RULE_COUNT.load(Ordering::Relaxed) != 0
                    {
                        if let Ok(table) = rules_lock().try_read() {
                            if let Some(patch) = table.resolve(name) {
                                let mut scratch = [0u8; STYLE_REFINEMENT_SIZE];
                                let src = unsafe {
                                    std::slice::from_raw_parts(
                                        rdx as *const u8,
                                        TEMPLATE_LEN,
                                    )
                                };
                                scratch[..TEMPLATE_LEN].copy_from_slice(src);
                                let writes = patch.apply_to_buf(&mut scratch);
                                if writes > 0 {
                                    unsafe {
                                        std::ptr::copy_nonoverlapping(
                                            scratch.as_ptr(),
                                            rdx as *mut u8,
                                            TEMPLATE_LEN,
                                        );
                                    }
                                    INSERT_WRITES.fetch_add(writes, Ordering::Relaxed);
                                    ELEMENT_HITS.fetch_add(1, Ordering::Relaxed);
                                    FIELD_WRITES.fetch_add(writes, Ordering::Relaxed);
                                    if let Ok(mut map) = hits_by_name_lock().try_lock() {
                                        if let Some(c) = map.get_mut(name) {
                                            *c += 1;
                                        } else if map.len() < MAX_SEEN_ELEMENTS {
                                            map.insert(name.to_string(), 1);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else if diag && n < 12 {
                // Dump inline printable runs (SSO elid?) and the type/payload
                // stack args to locate where the element name actually lives.
                let tpl = unsafe { std::slice::from_raw_parts(rdx as *const u8, TEMPLATE_LEN) };
                let mut runs: Vec<String> = Vec::new();
                let mut i = 0usize;
                while i < tpl.len() {
                    if tpl[i].is_ascii_graphic() {
                        let s = i;
                        while i < tpl.len() && tpl[i].is_ascii_graphic() {
                            i += 1;
                        }
                        if i - s >= 5 {
                            runs.push(format!(
                                "{s:#x}={}",
                                String::from_utf8_lossy(&tpl[s..i])
                            ));
                        }
                    } else {
                        i += 1;
                    }
                }
                // Correct frame math: insert's rbp = entry_rsp - 0x318, so the
                // fn's rbp+0x360 (type) / rbp+0x368 (payload) read entry_rsp
                // +0x48 / +0x50 — the caller's locals it shares via tail-call.
                let typeb = unsafe { (entry_rsp as *const u8).add(0x28).read() };
                let payl = unsafe { (entry_rsp as *const usize).add(0x30 / 8).read() };
                crate::element_rules::log_rule_line(&format!(
                    "[insert] call={n} type={typeb:#x} payload={payl:#x} tmpl={rdx:#x} runs={runs:?}"
                ));
                // Hex dump qwords of payload and template for offline layout
                // analysis; printable runs inside the payload too.
                if region_covers(payl, 0x108) {
                    let mut hexq = String::new();
                    for q in 0..(0x108 / 8) {
                        let v = unsafe { (payl as *const usize).add(q).read() };
                        hexq.push_str(&format!("{q:02x}:{v:x} "));
                    }
                    crate::element_rules::log_rule_line(&format!("[payl-qwords] {hexq}"));
                    let pb = unsafe { std::slice::from_raw_parts(payl as *const u8, 0x108) };
                    let mut pruns: Vec<String> = Vec::new();
                    let mut j = 0usize;
                    while j < pb.len() {
                        if pb[j].is_ascii_graphic() {
                            let s = j;
                            while j < pb.len() && pb[j].is_ascii_graphic() {
                                j += 1;
                            }
                            if j - s >= 4 {
                                pruns.push(format!(
                                    "{s:#x}={}",
                                    String::from_utf8_lossy(&pb[s..j])
                                ));
                            }
                        } else {
                            j += 1;
                        }
                    }
                    crate::element_rules::log_rule_line(&format!("[payl-runs] {pruns:?}"));
                    // Inline-string scan: byte == run length immediately
                    // before a printable ASCII identifier-ish run.
                    let mut inl: Vec<String> = Vec::new();
                    for p in 1..pb.len() {
                        let l = pb[p - 1] as usize;
                        if (3..=40).contains(&l) && p + l <= pb.len() {
                            let seg = &pb[p..p + l];
                            let ok = seg.iter().all(|c| {
                                c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_'
                            });
                            if ok {
                                inl.push(format!(
                                    "{:#x}={}",
                                    p - 1,
                                    String::from_utf8_lossy(seg)
                                ));
                            }
                        }
                    }
                    if !inl.is_empty() {
                        crate::element_rules::log_rule_line(&format!("[payl-inline] {inl:?}"));
                    }
                }
                let mut thex = String::new();
                for q in 0..(TEMPLATE_LEN / 8) {
                    let v = unsafe { (rdx as *const usize).add(q).read() };
                    thex.push_str(&format!("{q:02x}:{v:x} "));
                }
                crate::element_rules::log_rule_line(&format!("[tmpl-qwords] {thex}"));
            }
        }
        // entry_rsp exposes the tail-call inputs: type byte at +0x3e0,
        // payload ptr at +0x3e8 (same offsets the original fn reads).
        let _ = entry_rsp;
    }

    // ---- style-stack push probe (PHOENIX_STYLE_PROBE=1) ----
    // 0xa8fd3d0 pushes a 0x30-byte value (from rdx/r8) plus a chained
    // hash onto a SmallVec at window+0x508 — candidate with_text_style.
    // Detour dumps the pushed bytes so one boot identifies the seam.
    const STYLE_PUSH_RVA: usize = 0xa8fd3d0;
    const STYLE_PUSH_PROLOGUE: [u8; 14] = [
        0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x56, 0x57, 0x53, 0x48,
        0x83, 0xec, 0x60,
    ];
    static STYLE_PUSH_ORIG: AtomicUsize = AtomicUsize::new(0);
    pub(crate) static STYLE_PUSH_CALLS: AtomicUsize = AtomicUsize::new(0);

    #[unsafe(naked)]
    unsafe extern "C" fn style_push_detour() {
        core::arch::naked_asm!(
            "push rcx",
            "push rdx",
            "push r8",
            "push r9",
            "sub rsp, 8",
            "mov rcx, [rsp + 0x20]",
            "mov rdx, [rsp + 0x18]",
            "call {probe}",
            "add rsp, 8",
            "pop r9",
            "pop r8",
            "pop rdx",
            "pop rcx",
            "jmp qword ptr [rip + {orig}]",
            probe = sym style_push_probe,
            orig = sym STYLE_PUSH_ORIG,
        );
    }

    unsafe extern "C" fn style_push_probe(window: usize, val: usize) {
        let n = STYLE_PUSH_CALLS.fetch_add(1, Ordering::Relaxed);
        if n >= 24 || !(0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&val) {
            return;
        }
        if !region_covers(val, 0x30) {
            return;
        }
        let b = unsafe { std::slice::from_raw_parts(val as *const u8, 0x30) };
        let fl: Vec<f32> = b
            .chunks(4)
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        crate::element_rules::log_rule_line(&format!(
            "[style-push] n={n} win={window:#x} val={val:#x} f32={fl:?}"
        ));
    }

    // ---- kind-dispatch probe (PHOENIX_KIND_PROBE=1) ----
    // The 14 thunks at 0xa731xxx are the element-kind layout dispatch:
    // each is a 5-byte `jmp target` padded by int3. We overwrite the jmp
    // (+ its int3 pad) with an abs-jmp to a naked detour that logs and
    // tail-jumps to the original target — no trampoline copy needed.
    // Targets are the per-kind request_layout fns (div = idx 5).
    const KIND_THUNKS: [usize; 14] = [
        0xa731240, 0xa731250, 0xa7313a0, 0xa7313c0, 0xa7313d0, 0xa731440,
        0xa731460, 0xa731750, 0xa731760, 0xa731780, 0xa731790, 0xa7317d0,
        0xa7317f0, 0xa731800,
    ];
    static KIND_ORIG: [AtomicUsize; 14] = [const { AtomicUsize::new(0) }; 14];
    pub(crate) static KIND_HITS: [AtomicUsize; 14] = [const { AtomicUsize::new(0) }; 14];
    pub(crate) static IMG_BASE: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn kind_probe(
        idx: usize,
        rcx: usize,
        rdx: usize,
        r8: usize,
        caller: usize,
    ) {
        static EXTRA_HITS: AtomicUsize = AtomicUsize::new(0);
        let n = if idx < KIND_HITS.len() {
            KIND_HITS[idx].fetch_add(1, Ordering::Relaxed)
        } else {
            EXTRA_HITS.fetch_add(1, Ordering::Relaxed) % 40
        };
        if n >= 40 {
            return;
        }
        let mut elem = 0usize;
        if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&rcx)
            && rcx % 8 == 0
            && region_covers(rcx, 0x98)
        {
            elem = unsafe { (rcx as *const usize).add(0x90 / 8).read() };
        }
        let base = IMG_BASE.load(Ordering::Relaxed);
        crate::element_rules::log_rule_line(&format!(
            "[kind] t={idx} n={n} rcx={rcx:#x} rdx={rdx:#x} r8={r8:#x} elem={elem:#x} caller={:#x}",
            caller.wrapping_sub(base)
        ));
    }

    macro_rules! kind_detour {
        ($name:ident, $idx:literal) => {
            #[unsafe(naked)]
            unsafe extern "C" fn $name() {
                core::arch::naked_asm!(
                    "push rcx",
                    "push rdx",
                    "push r8",
                    "push r9",
                    "sub rsp, 0x28",
                    "mov ecx, {idx}",
                    "mov rdx, [rsp + 0x40]",
                    "mov r8, [rsp + 0x38]",
                    "mov r9, [rsp + 0x30]",
                    "mov rax, [rsp + 0x48]",
                    "mov [rsp + 0x20], rax",
                    "call {probe}",
                    "add rsp, 0x28",
                    "pop r9",
                    "pop r8",
                    "pop rdx",
                    "pop rcx",
                    "lea rax, [rip + {origs}]",
                    "mov rax, [rax + {idx}*8]",
                    "jmp rax",
                    idx = const $idx,
                    probe = sym kind_probe,
                    origs = sym KIND_ORIG,
                );
            }
        };
    }

    kind_detour!(kind_detour_0, 0);
    kind_detour!(kind_detour_1, 1);
    kind_detour!(kind_detour_2, 2);
    kind_detour!(kind_detour_3, 3);
    kind_detour!(kind_detour_4, 4);
    kind_detour!(kind_detour_5, 5);
    kind_detour!(kind_detour_6, 6);
    kind_detour!(kind_detour_7, 7);
    kind_detour!(kind_detour_8, 8);
    kind_detour!(kind_detour_9, 9);
    kind_detour!(kind_detour_10, 10);
    kind_detour!(kind_detour_11, 11);
    kind_detour!(kind_detour_12, 12);
    kind_detour!(kind_detour_13, 13);

    const KIND_DETOURS: [unsafe extern "C" fn(); 14] = [
        kind_detour_0, kind_detour_1, kind_detour_2, kind_detour_3,
        kind_detour_4, kind_detour_5, kind_detour_6, kind_detour_7,
        kind_detour_8, kind_detour_9, kind_detour_10, kind_detour_11,
        kind_detour_12, kind_detour_13,
    ];

    // ---- with_text_style seam (PHOENIX_TEXTSTYLE_PROBE=1) ----
    // 0xa7f5eb0 = with_text_style: [rdx]==2 skips (None), else pushes a
    // 0xd0-byte TextStyleRefinement onto the Vec at window+0x2c80 and
    // runs the child-layout closure. Detour dumps pushed records;
    // PHOENIX_TEXT_OFF=<hex> writes magenta HSLA at that offset in every
    // pushed record — find the color field by bisecting boots.
    const TEXTSTYLE_RVA: usize = 0xa7f5eb0;
    const TEXTSTYLE_STEAL: usize = 19;
    static TEXTSTYLE_ORIG: AtomicUsize = AtomicUsize::new(0);
    pub(crate) static TEXTSTYLE_CALLS: AtomicUsize = AtomicUsize::new(0);

    #[unsafe(naked)]
    unsafe extern "C" fn textstyle_detour() {
        core::arch::naked_asm!(
            "push rcx",
            "push rdx",
            "push r8",
            "push r9",
            "sub rsp, 8",
            "mov rcx, [rsp + 0x20]",
            "mov rdx, [rsp + 0x18]",
            "mov r8, [rsp + 0x10]",
            "mov r9, [rsp + 8]",
            "call {probe}",
            "add rsp, 8",
            "pop r9",
            "pop r8",
            "pop rdx",
            "pop rcx",
            "jmp qword ptr [rip + {orig}]",
            probe = sym textstyle_probe,
            orig = sym TEXTSTYLE_ORIG,
        );
    }

    unsafe extern "C" fn textstyle_probe(window: usize, rec: usize, clo: usize, a4: usize) {
        let n = TEXTSTYLE_CALLS.fetch_add(1, Ordering::Relaxed);
        if !(0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&rec)
            || !region_covers(rec, 0xd0)
        {
            return;
        }
        // closure env recon: r8/r9 + first qwords they point to, correlated
        // offline against .id()-time element addresses.
        if n < 40 {
            let mut r8q: Vec<usize> = Vec::new();
            if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&clo)
                && region_covers(clo, 0x40)
            {
                r8q = (0..8)
                    .map(|i| unsafe { ((clo + i * 8) as *const usize).read() })
                    .collect();
            }
            crate::element_rules::log_rule_line(&format!(
                "[ts-c] n={n} r8={clo:#x} r9={a4:#x} r8q={r8q:x?}"
            ));
        }
        // ElementId stack region raw dump: SmallVec inline layout unknown —
        // dump window+0x500..+0x640 as qwords for offline analysis.
        if n < 12
            && (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&window)
            && region_covers(window + 0x4f8, 0x150)
        {
            let qs: Vec<usize> = (0..42)
                .map(|i| unsafe { ((window + 0x500 + i * 8) as *const usize).read() })
                .collect();
            crate::element_rules::log_rule_line(&format!(
                "[ts-h] n={n} rec={rec:#x} w500={qs:x?}"
            ));
        }
        // subtree targeting: element-rules writes the rule color into the
        // container's stored refinement at .id() time and registers it in
        // TEXT_SENTINELS. When a pushed record carries a registered color,
        // the container's subtree starts: arm and overwrite every descendant
        // record's color with the rule color until the stack depth pops
        // back. len lives at window+0x2c90 (pre-increment at probe time).
        // arm stack: nested rule containers push entries; pops resume the
        // outer rule. Entries: len sentinel + color + font props. Layout is
        // single-threaded so a fixed array with a depth counter suffices.
        // entry layout: [0..4] color bits, [4/5] fs tag/val, [6/7] fw,
        // [8/9] lh, [10..16] font_family block bytes as u32s, [16] ff present
        static mut ARM_STACK: [[u32; 18]; 8] = [[0u32; 18]; 8];
        static ARM_DEPTH: AtomicUsize = AtomicUsize::new(0);
        static ARM_BASE: [AtomicUsize; 8] = [
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        ];
        if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&window)
            && region_covers(window + 0x2c90, 8)
        {
            let len = unsafe { ((window + 0x2c90) as *const usize).read() };
            // pop entries whose container left the stack
            loop {
                let d = ARM_DEPTH.load(Ordering::Relaxed);
                if d == 0 {
                    break;
                }
                let top_len = ARM_BASE[d - 1].load(Ordering::Relaxed);
                if len <= top_len {
                    ARM_DEPTH.store(d - 1, Ordering::Relaxed);
                } else {
                    break;
                }
            }
            let q = unsafe { ((rec + 0x8c) as *const [f32; 4]).read() };
            if let Some((fs, fw, lh, ff)) = crate::element_rules::lookup_text_sentinel(q) {
                let d = ARM_DEPTH.load(Ordering::Relaxed);
                if d < 8 {
                    ARM_BASE[d].store(len, Ordering::Relaxed);
                    let entry = unsafe { &mut ARM_STACK[d] };
                    for i in 0..4 {
                        entry[i] = q[i].to_bits();
                    }
                    entry[4] = fs.map(|x| x.0).unwrap_or(u32::MAX);
                    entry[5] = fs.map(|x| x.1.to_bits()).unwrap_or(0);
                    entry[6] = fw.map(|x| x.0).unwrap_or(u32::MAX);
                    entry[7] = fw.map(|x| x.1.to_bits()).unwrap_or(0);
                    entry[8] = lh.map(|x| x.0).unwrap_or(u32::MAX);
                    entry[9] = lh.map(|x| x.1.to_bits()).unwrap_or(0);
                    if let Some(block) = ff {
                        for i in 0..6 {
                            entry[10 + i] = u32::from_le_bytes([
                                block[i * 4],
                                block[i * 4 + 1],
                                block[i * 4 + 2],
                                block[i * 4 + 3],
                            ]);
                        }
                        entry[16] = 1;
                    } else {
                        entry[16] = 0;
                    }
                    ARM_DEPTH.store(d + 1, Ordering::Relaxed);
                }
            }
            let d = ARM_DEPTH.load(Ordering::Relaxed);
            if d > 0 {
                let entry = unsafe { &ARM_STACK[d - 1] };
                let col: [f32; 4] = [
                    f32::from_bits(entry[0]),
                    f32::from_bits(entry[1]),
                    f32::from_bits(entry[2]),
                    f32::from_bits(entry[3]),
                ];
                unsafe {
                    std::ptr::copy_nonoverlapping(col.as_ptr(), (rec + 0x8c) as *mut f32, 4)
                };
                unsafe { ((rec + 0x88) as *mut u32).write(1) };
                // propagate the rule's font properties onto descendants too
                for (slot, off) in [(0usize, 0x38usize), (1, 0x30), (2, 0x58)] {
                    let tag = entry[4 + slot * 2];
                    let val = entry[5 + slot * 2];
                    if tag != u32::MAX {
                        unsafe { ((rec + off) as *mut u32).write(tag) };
                        unsafe { ((rec + off + 4) as *mut u32).write(val) };
                    }
                }
                if entry[16] == 1 {
                    let mut block = [0u8; 24];
                    for i in 0..6 {
                        block[i * 4..i * 4 + 4].copy_from_slice(&entry[10 + i].to_le_bytes());
                    }
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            block.as_ptr(),
                            (rec + 0x60) as *mut u8,
                            24,
                        )
                    };
                    static FF_LOGS: AtomicUsize = AtomicUsize::new(0);
                    if FF_LOGS.fetch_add(1, Ordering::Relaxed) < 30 {
                        let fb = unsafe {
                            std::slice::from_raw_parts((rec + 0x60) as *const u8, 24)
                        };
                        crate::element_rules::log_rule_line(&format!(
                            "[ts-ff] n={n} rec+0x60={fb:02x?}"
                        ));
                    }
                }
            }
        }
        if n < 24 {
            let b = unsafe { std::slice::from_raw_parts(rec as *const u8, 0xd0) };
            let fl: Vec<f32> = b
                .chunks(4)
                .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            crate::element_rules::log_rule_line(&format!(
                "[ts] n={n} win={window:#x} rec={rec:#x} f32={fl:?}"
            ));
        }
        // font-family recon: scan record qwords for pointers to printable
        // ASCII (font names live behind SharedString ptr+len pairs)
        if n < 40 {
            for i in 0..26 {
                let off = i * 8;
                if off + 8 > 0xd0 {
                    break;
                }
                let ptr = unsafe { ((rec + off) as *const usize).read() };
                if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&ptr)
                    && region_covers(ptr, 24)
                {
                    let bytes =
                        unsafe { std::slice::from_raw_parts(ptr as *const u8, 24) };
                    let printable = bytes
                        .iter()
                        .take_while(|&&c| (0x20..0x7f).contains(&c))
                        .count();
                    if printable >= 4 {
                        let s: String = bytes[..printable.min(24)]
                            .iter()
                            .map(|&c| c as char)
                            .collect();
                        crate::element_rules::log_rule_line(&format!(
                            "[ts-f] n={n} off={off:#x} ptr={ptr:#x} str={s:?}"
                        ));
                    }
                }
            }
        }
        if n == 2000 || n == 8000 {
            crate::element_rules::log_rule_line(&format!("[ts] total-calls n={n}"));
        }
        if let Some(off_s) = std::env::var("PHOENIX_TEXT_OFF").ok() {
            if let Ok(off) = usize::from_str_radix(off_s.trim_start_matches("0x"), 16) {
                if off + 16 <= 0xd0 {
                    // PHOENIX_TEXT_NONEONLY=1: write only where the color
                    // discriminant is None — tests whether labels carry
                    // explicit colors or inherit from ancestors.
                    let noneonly =
                        std::env::var("PHOENIX_TEXT_NONEONLY").ok().as_deref() == Some("1");
                    let force =
                        std::env::var("PHOENIX_TEXT_FORCE").ok().as_deref() == Some("1");
                    let prior_tag = if off >= 4 {
                        unsafe { ((rec + off - 4) as *const u32).read() }
                    } else {
                        0
                    };
                    let had_some = prior_tag == 1;
                    if !(noneonly && had_some) {
                        let mag: [f32; 4] = [0.8333, 1.0, 0.5, 1.0];
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                mag.as_ptr(),
                                (rec + off) as *mut f32,
                                4,
                            )
                        };
                        if force && off >= 4 {
                            unsafe { ((rec + off - 4) as *mut u32).write(1) };
                        }
                    }
                }
            }
        }
    }

    // ---- t6 style-default hook (PHOENIX_T6_PROBE=1) ----
    // 0xa6b89d0 lazily builds a ~0x270-byte Option-rich struct (default
    // style suspect). Wrapper detour: call orig, then dump the produced
    // struct once and (PHOENIX_T6_PAINT=1) overwrite every plausible
    // HSLA quad inside it with magenta to test reachability.
    const T6_RVA: usize = 0xa6b89d0;
    const T6_STEAL: usize = 17;
    static T6_ORIG: AtomicUsize = AtomicUsize::new(0);
    pub(crate) static T6_CALLS: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn t6_detour(
        rcx: usize,
        rdx: usize,
        r8: usize,
        r9: usize,
    ) -> usize {
        let orig: unsafe extern "C" fn(usize, usize, usize, usize) -> usize =
            unsafe { std::mem::transmute(T6_ORIG.load(Ordering::Relaxed)) };
        let ret = unsafe { orig(rcx, rdx, r8, r9) };
        let n = T6_CALLS.fetch_add(1, Ordering::Relaxed);
        // The lazy cell is rcx: [rcx]=tag, [rcx+8]=result ptr.
        let cell = rcx;
        let mut obj = 0usize;
        if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&cell)
            && region_covers(cell, 0x18)
        {
            obj = unsafe { (cell as *const usize).add(1).read() };
        }
        if obj == 0 && (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&ret) {
            obj = ret;
        }
        if n < 12 && (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&obj) && region_covers(obj, 0x280)
        {
            let mut parts = String::new();
            for i in 0..0x18usize {
                let q = unsafe { (obj as *const usize).add(i).read() };
                let f0 = f32::from_le_bytes((q as u32).to_le_bytes());
                let f1 = f32::from_le_bytes(((q >> 32) as u32).to_le_bytes());
                parts.push_str(&format!(" +{:#x}:{q:#x}({f0:.3},{f1:.3})", i * 8));
            }
            crate::element_rules::log_rule_line(&format!(
                "[t6] n={n} obj={obj:#x} ret={ret:#x}{parts}"
            ));
        }
        if std::env::var("PHOENIX_T6_PAINT").ok().as_deref() == Some("1")
            && (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&obj)
            && region_covers(obj, 0x280)
        {
            // Overwrite every 16-byte-aligned f32 quad whose alpha lane
            // reads as 1.0 with magenta HSLA — tests whether this struct
            // feeds the painted text.
            let mag: [f32; 4] = [0.8333, 1.0, 0.5, 1.0];
            let mut patched = 0usize;
            for off in (0..0x270usize).step_by(4) {
                let p = obj + off;
                let f = unsafe { (p as *const f32).read() };
                let f1 = unsafe { (p as *const f32).add(1).read() };
                let f2 = unsafe { (p as *const f32).add(2).read() };
                let f3 = unsafe { (p as *const f32).add(3).read() };
                if f3 == 1.0
                    && (0.0..=1.0).contains(&f)
                    && (0.0..=1.0).contains(&f1)
                    && (0.0..=1.0).contains(&f2)
                {
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            mag.as_ptr(),
                            p as *mut f32,
                            4,
                        )
                    };
                    patched += 1;
                }
            }
            if patched > 0 {
                crate::element_rules::log_rule_line(&format!(
                    "[t6-paint] n={n} obj={obj:#x} quads={patched}"
                ));
            }
        }
        ret
    }

    // ---- callee probes: remaining div_layout callees (PHOENIX_CALLEE_PROBE=1)
    // (rva, steal_len) — prologues are push-only, safe to relocate.
    const CALLEE_HOOKS: [(usize, usize); 5] = [
        (0xa6f5d80, 21),
        (0xa6c80a0, 19),
        (0xa6c7e20, 15),
        (0xa72fd90, 19),
        (0xa68f1e0, 21),
    ];
    static CALLEE_ORIG: [AtomicUsize; 5] = [const { AtomicUsize::new(0) }; 5];

    macro_rules! callee_detour {
        ($name:ident, $idx:literal) => {
            #[unsafe(naked)]
            unsafe extern "C" fn $name() {
                core::arch::naked_asm!(
                    "push rcx",
                    "push rdx",
                    "push r8",
                    "push r9",
                    "sub rsp, 8",
                    "mov ecx, {idx}+20",
                    "mov rdx, [rsp + 0x20]",
                    "mov r8, [rsp + 0x18]",
                    "mov r9, [rsp + 0x10]",
                    "call {probe}",
                    "add rsp, 8",
                    "pop r9",
                    "pop r8",
                    "pop rdx",
                    "pop rcx",
                    "lea rax, [rip + {origs}]",
                    "mov rax, [rax + {idx}*8]",
                    "jmp rax",
                    idx = const $idx,
                    probe = sym kind_probe,
                    origs = sym CALLEE_ORIG,
                );
            }
        };
    }

    callee_detour!(callee_detour_0, 0);
    callee_detour!(callee_detour_1, 1);
    callee_detour!(callee_detour_2, 2);
    callee_detour!(callee_detour_3, 3);
    callee_detour!(callee_detour_4, 4);

    const CALLEE_DETOURS: [unsafe extern "C" fn(); 5] = [
        callee_detour_0, callee_detour_1, callee_detour_2, callee_detour_3,
        callee_detour_4,
    ];

    fn install_callee_probes(base: usize) -> usize {
        let mut ok = 0usize;
        for (i, (rva, steal)) in CALLEE_HOOKS.iter().enumerate() {
            let entry = base + rva;
            let prologue =
                unsafe { std::slice::from_raw_parts(entry as *const u8, *steal) };
            let r = install_trampoline(
                entry,
                prologue,
                CALLEE_DETOURS[i] as usize,
                &CALLEE_ORIG[i],
                "callee",
            );
            if r.is_ok() {
                ok += 1;
            }
        }
        ok
    }

    fn install_kind_probes(base: usize) -> usize {
        let mut ok = 0usize;
        for (i, thunk_rva) in KIND_THUNKS.iter().enumerate() {
            let entry = base + thunk_rva;
            let head = unsafe { std::slice::from_raw_parts(entry as *const u8, 13) };
            if head[0] != 0xe9 || head[5] != 0xcc {
                crate::element_rules::log_rule_line(&format!(
                    "[kind] t={i} thunk check failed {:02x} {:02x}", head[0], head[5]
                ));
                continue;
            }
            let rel = unsafe { std::ptr::read_unaligned((entry + 1) as *const i32) } as isize;
            let target = (entry as isize + 5 + rel) as usize;
            KIND_ORIG[i].store(target, Ordering::Release);
            let rw_ok = unsafe { crate::mem::protect_read_write_exec(entry, 13) };
            if !rw_ok {
                continue;
            }
            unsafe {
                let p = entry as *mut u8;
                *p = 0x49;
                *p.add(1) = 0xba;
                std::ptr::write_unaligned(p.add(2) as *mut usize, KIND_DETOURS[i] as usize);
                *p.add(10) = 0x41;
                *p.add(11) = 0xff;
                *p.add(12) = 0xe2;
                crate::mem::flush_instruction_cache(entry, 13);
                let _ = crate::mem::protect_read_exec(entry, 13);
            }
            ok += 1;
        }
        ok
    }

    unsafe extern "C" fn elid_clone_detour(rcx: usize, rdx: usize) -> usize {
        LAYOUT_CALLS.fetch_add(1, Ordering::Relaxed);
        // rdx = elem + OFF_ELID_TAG for the layout-path callers; a few other
        // callers pass a standalone elid record, so elem must be plausible:
        // real elements have several heap pointers around the style box.
        if ENABLED.load(Ordering::Relaxed)
            && RULE_COUNT.load(Ordering::Relaxed) != 0
            && (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&rdx)
            && rdx % 8 == 0
        {
            let elem = rdx.wrapping_sub(OFF_ELID_TAG);
            if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&elem) && elem % 8 == 0 {
                let tag = unsafe { (rdx as *const u8).read() };
                let kind = unsafe { (rdx as *const u8).add(OFF_ELID_STR_KIND - OFF_ELID_TAG).read() };
                if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref() == Some("1") {
                    static TAG_LOG: OnceLock<Mutex<Vec<(u8, u8)>>> = OnceLock::new();
                    let v = TAG_LOG.get_or_init(|| Mutex::new(Vec::new()));
                    if let Ok(mut vv) = v.try_lock() {
                        if !vv.contains(&(tag, kind)) && vv.len() < 40 {
                            vv.push((tag, kind));
                            crate::element_rules::log_rule_line(&format!(
                                "[layout] tag={tag:#x} kind={kind:#x} rdx={rdx:#x}"
                            ));
                        }
                    }
                }
                if tag == 2 && kind == 0x18 {
                    let ptr = unsafe { (rdx as *const usize).add((OFF_ELID_PTR - OFF_ELID_TAG) / 8).read() };
                    let len = unsafe { (rdx as *const usize).add((OFF_ELID_LEN - OFF_ELID_TAG) / 8).read() };
                    if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&ptr)
                        && (1..=128).contains(&len)
                    {
                        let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
                        if let Ok(name) = std::str::from_utf8(bytes) {
                            // Plausibility: real element structs carry 3+ heap
                            // pointers in the qwords just before the style box.
                            let heapish = (0..8usize)
                                .filter(|&qi| {
                                    let v = unsafe {
                                        (elem as *const usize).add(0x78 + qi).read()
                                    };
                                    (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&v)
                                        && v % 8 == 0
                                })
                                .count();
                            if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref()
                                == Some("1")
                            {
                                static SEEN_LOG: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
                                let v = SEEN_LOG.get_or_init(|| Mutex::new(Vec::new()));
                                if let Ok(mut vv) = v.try_lock() {
                                    if !vv.iter().any(|s| s == name) && vv.len() < 60 {
                                        vv.push(name.to_string());
                                        crate::element_rules::log_rule_line(&format!(
                                            "[layout] seen {name} heapish={heapish} elem={elem:#x}"
                                        ));
                                    }
                                }
                            }
                            if heapish >= 3
                                && std::env::var("PHOENIX_LAYOUT_ONLY").ok().as_deref()
                                    != Some("1")
                            {
                                apply_to_element(name, elem);
                            }
                            // Tree-link probe: cross-reference every qword in
                            // this element against recently seen elements to
                            // locate parent/child/sibling pointer offsets.
                            if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref()
                                == Some("1")
                                && region_covers(elem, 0x418)
                            {
                                static REG: OnceLock<Mutex<Vec<(usize, String)>>> =
                                    OnceLock::new();
                                let reg = REG.get_or_init(|| Mutex::new(Vec::new()));
                                if let Ok(mut rr) = reg.try_lock() {
                                    let body = unsafe {
                                        std::slice::from_raw_parts(elem as *const usize, 0x418 / 8)
                                    };
                                    for (qi, &v) in body.iter().enumerate() {
                                        if let Some((_, tname)) =
                                            rr.iter().find(|(a, _)| *a == v)
                                        {
                                            crate::element_rules::log_rule_line(&format!(
                                                "[tree-link] {name} elem={elem:#x} off={:#x} -> {tname} heapish={heapish}",
                                                qi * 8
                                            ));
                                        }
                                    }
                                    if !rr.iter().any(|(a, _)| *a == elem) {
                                        if rr.len() >= 512 {
                                            rr.remove(0);
                                        }
                                        rr.push((elem, name.to_string()));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let orig: unsafe extern "C" fn(usize, usize) -> usize =
            unsafe { std::mem::transmute(ELID_CLONE_ORIG.load(Ordering::Relaxed)) };
        unsafe { orig(rcx, rdx) }
    }

    fn install_trampoline(
        entry: usize,
        prologue: &[u8],
        detour: usize,
        orig_slot: &AtomicUsize,
        label: &str,
    ) -> Result<(), String> {
        let steal = prologue.len();
        let cur = unsafe { std::slice::from_raw_parts(entry as *const u8, steal) };
        if cur != prologue {
            return Err(format!("{label} prologue mismatch @ {entry:#x}"));
        }
        let tramp = unsafe { crate::mem::alloc_memory_near(entry, 0x40) }
            .ok_or_else(|| format!("{label} no trampoline"))?;
        unsafe {
            std::ptr::copy_nonoverlapping(entry as *const u8, tramp as *mut u8, steal);
            // Jump via r10, never an argument register in any x64 convention.
            // The old movabs rax/jmp rax encoding clobbered rax, which can be
            // a live input (e.g. a hidden sret pointer in the Rust ABI) — the
            // insert fn at INSERT_RVA crashed on entry for exactly this.
            let tail = (tramp + steal) as *mut u8;
            *tail = 0x49;
            *tail.add(1) = 0xba;
            std::ptr::write_unaligned(tail.add(2) as *mut usize, entry + steal);
            *tail.add(10) = 0x41;
            *tail.add(11) = 0xff;
            *tail.add(12) = 0xe2;
            crate::mem::flush_instruction_cache(tramp, steal + 13);
            if !crate::mem::protect_read_write_exec(entry, steal) {
                return Err(format!("{label} protect failed"));
            }
            let p = entry as *mut u8;
            *p = 0x49;
            *p.add(1) = 0xba;
            std::ptr::write_unaligned(p.add(2) as *mut usize, detour);
            *p.add(10) = 0x41;
            *p.add(11) = 0xff;
            *p.add(12) = 0xe2;
            for i in 13..steal {
                *p.add(i) = 0x90;
            }
            crate::mem::flush_instruction_cache(entry, steal);
            let _ = crate::mem::protect_read_exec(entry, steal);
        }
        orig_slot.store(tramp, Ordering::Release);
        Ok(())
    }

    pub fn install(base: usize, css: &str) -> String {
        IMG_BASE.store(base, Ordering::Release);
        let n = reload(css);
        let id_res = install_trampoline(
            base + ID_SETTER_RVA,
            &ID_PROLOGUE,
            id_detour as *const () as usize,
            &ID_ORIG,
            "id_setter",
        );
        let into_res = install_trampoline(
            base + INTO_ANY_RVA,
            &INTO_ANY_PROLOGUE,
            into_any_detour as *const () as usize,
            &INTO_ANY_ORIG,
            "into_any",
        );
        let elid_res = install_trampoline(
            base + ELID_CLONE_RVA,
            &ELID_CLONE_PROLOGUE,
            elid_clone_detour as *const () as usize,
            &ELID_CLONE_ORIG,
            "elid_clone",
        );
        let div_res = install_trampoline(
            base + DIV_LAYOUT_RVA,
            &DIV_LAYOUT_PROLOGUE,
            div_layout_detour as *const () as usize,
            &DIV_LAYOUT_ORIG,
            "div_layout",
        );
        let conv_res = install_trampoline(
            base + CONVERT_RVA,
            &CONVERT_PROLOGUE,
            convert_detour as *const () as usize,
            &CONVERT_ORIG,
            "convert",
        );
        let _ = conv_res;
        // The insert hook crashes the client at boot even as a pure passthrough
        // (root cause unresolved — see docs/seam-recon-notes.md). Opt-in only.
        let ins_res = if std::env::var("PHOENIX_INSERT_HOOK").ok().as_deref() == Some("1") {
            install_trampoline(
                base + INSERT_RVA,
                &INSERT_PROLOGUE,
                insert_detour as *const () as usize,
                &INSERT_ORIG,
                "insert",
            )
        } else {
            Err("insert disabled".to_string())
        };
        let _ = ins_res;
        if std::env::var("PHOENIX_KIND_PROBE").ok().as_deref() == Some("1") {
            let n = install_kind_probes(base);
            crate::element_rules::log_rule_line(&format!(
                "[kind] {n}/14 layout-kind probes installed"
            ));
        }
        if std::env::var("PHOENIX_CALLEE_PROBE").ok().as_deref() == Some("1") {
            let n = install_callee_probes(base);
            crate::element_rules::log_rule_line(&format!(
                "[kind] {n}/5 callee probes installed"
            ));
        }
        if std::env::var("PHOENIX_T6_PROBE").ok().as_deref() == Some("1") {
            let prologue = unsafe {
                std::slice::from_raw_parts((base + T6_RVA) as *const u8, T6_STEAL)
            };
            let r = install_trampoline(
                base + T6_RVA,
                prologue,
                t6_detour as *const () as usize,
                &T6_ORIG,
                "t6",
            );
            crate::element_rules::log_rule_line(&format!(
                "[t6] install={:?}", r.is_ok()
            ));
        }
        // textstyle hook is the production color-injection path: always on.
        // PHOENIX_TEXTSTYLE_PROBE=0 disables for debugging.
        if std::env::var("PHOENIX_TEXTSTYLE_PROBE").ok().as_deref() != Some("0") {
            let prologue = unsafe {
                std::slice::from_raw_parts((base + TEXTSTYLE_RVA) as *const u8, TEXTSTYLE_STEAL)
            };
            let r = install_trampoline(
                base + TEXTSTYLE_RVA,
                prologue,
                textstyle_detour as *const () as usize,
                &TEXTSTYLE_ORIG,
                "textstyle",
            );
            crate::element_rules::log_rule_line(&format!(
                "[ts] install={:?}", r.is_ok()
            ));
        }
        if std::env::var("PHOENIX_STYLE_PROBE").ok().as_deref() == Some("1") {
            let r = install_trampoline(
                base + STYLE_PUSH_RVA,
                &STYLE_PUSH_PROLOGUE,
                style_push_detour as *const () as usize,
                &STYLE_PUSH_ORIG,
                "style_push",
            );
            crate::element_rules::log_rule_line(&format!(
                "[style-push] install={:?}", r.is_ok()
            ));
        }
        ID_HOOKED.store(id_res.is_ok(), Ordering::Release);
        INTO_ANY_HOOKED.store(into_res.is_ok(), Ordering::Release);
        LAYOUT_HOOKED.store(div_res.is_ok(), Ordering::Release);
        let status = format!(
            "[element-rules] {n} rules loaded; id={} into_any={} layout={} insert={}",
            if id_res.is_ok() { "hooked" } else { "skip" },
            if into_res.is_ok() { "hooked" } else { "skip" },
            if div_res.is_ok() { "hooked" } else { "skip" },
            if ins_res.is_ok() { "hooked" } else { "skip" },
        );
        if std::env::var("PHOENIX_ELEMENT_RULES_LOG").ok().as_deref() == Some("1") {
            log_rule_line(&status);
        }
        status
    }
}

#[cfg(windows)]
pub fn install(base: usize, css: &str) -> String {
    hooks::install(base, css)
}

#[cfg(not(windows))]
pub fn install(_base: usize, css: &str) -> String {
    let n = reload(css);
    format!("[element-rules] {n} rules parsed (runtime hook windows-only)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_applies_style_refinement_offsets() {
        let css = r#"
            :root { --accent: #ff0080; }
            #login-card {
                background-color: var(--accent);
                border-color: rgba(0, 255, 0, 0.5);
                border-radius: 12px 4px;
                border-width: 2px;
                padding: 8px 16px;
                margin-top: 10px;
                width: 420px;
                height: 100%;
                opacity: 0.75;
                display: flex;
                visibility: hidden;
                cursor: pointer;
                color: #ffffff;
            }
            #win-* {
                opacity: 0.5;
            }
        "#;
        let table = parse_rules(css);
        assert_eq!(table.len(), 2);

        let patch = table.resolve("login-card").expect("login-card rule");
        let mut buf = [0xAAu8; STYLE_REFINEMENT_SIZE];
        let writes = patch.apply_to_buf(&mut buf);
        assert!(writes >= 16);

        // opacity (+0x100): tag=1, f32=0.75
        assert_eq!(
            u32::from_le_bytes(buf[OFF_OPACITY..OFF_OPACITY + 4].try_into().unwrap()),
            1
        );
        assert_eq!(
            f32::from_le_bytes(buf[OFF_OPACITY + 4..OFF_OPACITY + 8].try_into().unwrap()),
            0.75
        );

        // corner_radii (+0x130): 12px, 4px, 12px, 4px (tag=0 for Px)
        for (i, expected) in [12.0f32, 4.0, 12.0, 4.0].iter().enumerate() {
            let off = OFF_CORNER_RADII + i * 8;
            assert_eq!(u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()), 0);
            assert_eq!(
                f32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap()),
                *expected
            );
        }

        // background (+0x150): tag=0u64, Hsla at +0x158, zeros at +0x168..+0x198
        assert_eq!(
            u64::from_le_bytes(buf[OFF_BACKGROUND..OFF_BACKGROUND + 8].try_into().unwrap()),
            0
        );
        let bg_a =
            f32::from_le_bytes(buf[OFF_BACKGROUND + 20..OFF_BACKGROUND + 24].try_into().unwrap());
        assert!((bg_a - 1.0).abs() < 1e-5);
        assert!(buf[OFF_BACKGROUND + 0x18..OFF_BACKGROUND + 0x48]
            .iter()
            .all(|&b| b == 0));

        // display (+0x277) = Flex(1), visibility (+0x272) = Hidden(1), cursor (+0x27d) = Pointer(5)
        assert_eq!(buf[OFF_DISPLAY], DisplayVal::Flex as u8);
        assert_eq!(buf[OFF_VISIBILITY], VisibilityVal::Hidden as u8);
        assert_eq!(buf[OFF_MOUSE_CURSOR], 5);

        // width (+0x1e8) = Px(420.0), height (+0x1f0) = Fraction(1.0)
        assert_eq!(
            u32::from_le_bytes(buf[OFF_SIZE..OFF_SIZE + 4].try_into().unwrap()),
            0
        );
        assert_eq!(
            f32::from_le_bytes(buf[OFF_SIZE + 4..OFF_SIZE + 8].try_into().unwrap()),
            420.0
        );
        assert_eq!(
            u32::from_le_bytes(buf[OFF_SIZE + 8..OFF_SIZE + 12].try_into().unwrap()),
            2
        );
        assert_eq!(
            f32::from_le_bytes(buf[OFF_SIZE + 12..OFF_SIZE + 16].try_into().unwrap()),
            1.0
        );

        // prefix rule `#win-*`
        let win_patch = table.resolve("win-close").expect("win-close prefix rule");
        assert_eq!(win_patch.opacity, Some(0.5));
    }

    #[test]
    fn parses_attribute_and_comma_selectors_and_ignores_pseudo() {
        let css = r#"
            [data-phoenix-id="dm-nitro-row"], #sidebar-nav { display: none !important; }
            #sidebar-nav:hover { opacity: 0.2; }
        "#;
        let table = parse_rules(css);
        assert_eq!(
            table.resolve("dm-nitro-row").unwrap().display,
            Some(DisplayVal::None)
        );
        let nav = table.resolve("sidebar-nav").unwrap();
        assert_eq!(nav.display, Some(DisplayVal::None));
        assert_eq!(nav.opacity, None);
    }

    #[test]
    fn hsla_conversion_matches_primaries() {
        let red = Hsla::from_rgba(255, 0, 0, 255);
        assert!(red.h.abs() < 1e-5);
        assert!((red.s - 1.0).abs() < 1e-5);
        assert!((red.l - 0.5).abs() < 1e-5);
        assert!((red.a - 1.0).abs() < 1e-5);

        let green = Hsla::from_rgba(0, 255, 0, 128);
        assert!((green.h - (1.0 / 3.0)).abs() < 1e-4);
        assert!((green.a - (128.0 / 255.0)).abs() < 1e-4);
    }

    #[test]
    fn summaries_and_status_json_report_rules_and_seen_elements() {
        let css = r#"
            #login-card { border-radius: 16px; opacity: 0.9; }
            #win-* { background-color: #112233; }
        "#;
        let table = parse_rules(css);
        let mut hits = HashMap::new();
        hits.insert("login-card".to_string(), 4);
        hits.insert("win-close".to_string(), 2);
        hits.insert("win-minimize".to_string(), 3);

        let summaries = table.summaries(&hits);
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].selector, "#login-card");
        assert!(!summaries[0].is_prefix);
        assert_eq!(summaries[0].hits, 4);
        assert!(summaries[0].properties.contains(&"border-radius"));
        assert!(summaries[0].properties.contains(&"opacity"));

        assert_eq!(summaries[1].selector, "#win-*");
        assert!(summaries[1].is_prefix);
        assert_eq!(summaries[1].hits, 5);
        assert!(summaries[1].properties.contains(&"background-color"));

        record_seen_element("login-card");
        record_seen_element("win-close");
        assert!(seen_elements().contains(&"login-card".to_string()));

        set_enabled(false);
        assert!(!is_enabled());
        set_enabled(true);
        assert!(is_enabled());

        let n = reload_with_override("", Some(css));
        assert_eq!(n, 2);
        let json = status_json();
        assert_eq!(json["enabled"], serde_json::json!(true));
        assert_eq!(json["rules_count"], serde_json::json!(2));
        assert!(json["rules"].as_array().unwrap().len() == 2);
    }
}
