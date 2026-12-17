//! Applies the colour custom properties of enabled CSS themes and QuickCSS to Phoenix's
//! built-in theme file. Phoenix has no CSS engine, but its tokens carry the same names as
//! Discord's web CSS variables (`--background-base-low`, `--text-default`, ...), and the
//! theme JSON sits in `.rodata` until `mana-gpui` parses it after `main` starts. Rewriting
//! the eight hex digits of a colour in place keeps the JSON valid and the same length.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use phoenix_elf_scanner::{locate_mana_theme_bytes, ThemeColorSlot};
#[cfg(test)]
use phoenix_elf_scanner::locate_mana_theme_path;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Scope {
    All,
    Mode(&'static str),
    Theme(&'static str),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Decl {
    pub scope: Scope,
    pub name: String,
    pub rgba: [u8; 4],
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Report {
    pub tokens: usize,
    pub written: usize,
    pub error: Option<&'static str>,
}

static REPORT: OnceLock<Report> = OnceLock::new();

pub(crate) fn report() -> Option<&'static Report> {
    REPORT.get()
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

fn selector_scopes(selector: &str) -> Vec<Scope> {
    let mut scopes = Vec::new();
    for part in selector.split(',') {
        let p = part.trim().to_ascii_lowercase();
        // Only the element that gets the properties counts: `.theme-dark .chat` scopes them to
        // a descendant, `body.theme-dark` or `.theme-dark:not(.x)` to the whole app.
        let p = p
            .rsplit(|c: char| c.is_whitespace() || matches!(c, '>' | '+' | '~'))
            .next()
            .unwrap_or("")
            .to_string();
        let scope = if p.contains(".theme-light") {
            Scope::Theme("light")
        } else if p.contains(".theme-midnight") {
            Scope::Theme("midnight")
        } else if p.contains(".theme-darker") {
            Scope::Theme("darker")
        } else if p.contains(".theme-dark") {
            Scope::Mode("dark")
        } else if matches!(p.as_str(), ":root" | "html" | "body" | "*" | ":host") {
            Scope::All
        } else {
            continue;
        };
        if !scopes.contains(&scope) {
            scopes.push(scope);
        }
    }
    scopes
}

/// Custom properties of every rule, in source order, with the selector they were set under.
/// At-rule blocks such as `@media` are entered; their own conditions are ignored.
fn custom_properties(css: &str) -> Vec<(Vec<Scope>, String, String)> {
    let css = strip_comments(css);
    let mut out = Vec::new();
    let mut stack: Vec<Vec<Scope>> = Vec::new();
    let mut buf = String::new();
    for ch in css.chars() {
        match ch {
            '{' => {
                stack.push(selector_scopes(buf.trim()));
                buf.clear();
            }
            ';' | '}' => {
                if let Some(scopes) = stack.last()
                    && let Some((name, value)) = buf.trim().split_once(':')
                    && let Some(name) = name.trim().strip_prefix("--")
                    && !scopes.is_empty()
                {
                    let value = value.trim().trim_end_matches("!important").trim();
                    out.push((scopes.clone(), name.to_string(), value.to_string()));
                }
                buf.clear();
                if ch == '}' {
                    stack.pop();
                }
            }
            _ => buf.push(ch),
        }
    }
    out
}

/// Replaces every `var(--name, fallback)` in `value`, innermost references included.
fn substitute(value: &str, vars: &HashMap<&str, &str>, depth: u8) -> Option<String> {
    if !value.contains("var(") {
        return Some(value.to_string());
    }
    if depth == 0 {
        return None;
    }
    let i = value.find("var(")?;
    let body_start = i + 4;
    let close = matching_paren(&value[body_start..])? + body_start;
    let inner = &value[body_start..close];
    let (name, fallback) = match split_top(inner).as_slice() {
        [n] => (n.trim(), None),
        [n, rest @ ..] => (n.trim(), Some(rest.join(","))),
        [] => return None,
    };
    let replacement = match name.strip_prefix("--").and_then(|n| vars.get(n)) {
        Some(v) => substitute(v, vars, depth - 1)?,
        None => substitute(fallback?.trim(), vars, depth - 1)?,
    };
    let rest = substitute(&value[close + 1..], vars, depth - 1)?;
    Some(format!("{}{}{}", &value[..i], replacement, rest))
}

/// Byte index of the `)` closing an already opened parenthesis.
fn matching_paren(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' if depth == 0 => return Some(i),
            ')' => depth -= 1,
            _ => {}
        }
    }
    None
}

fn split_top(s: &str) -> Vec<&str> {
    let (mut out, mut depth, mut start) = (Vec::new(), 0usize, 0);
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

pub(crate) fn parse(css: &str) -> Vec<Decl> {
    let props = custom_properties(css);
    let mut vars: HashMap<&str, &str> = HashMap::new();
    for (_, name, value) in &props {
        vars.insert(name, value);
    }
    let mut out = Vec::new();
    for (scopes, name, value) in &props {
        let Some(value) = substitute(value, &vars, 16) else { continue };
        if let Some(rgba) = parse_color(&value) {
            for scope in scopes {
                out.push(Decl { scope: scope.clone(), name: name.clone(), rgba });
            }
        }
    }
    out
}

fn unit(s: &str, scale: f32) -> Option<f32> {
    let s = s.trim();
    let v = match s.strip_suffix('%') {
        Some(p) => p.trim().parse::<f32>().ok()? / 100.0 * scale,
        None => s.parse::<f32>().ok()?,
    };
    v.is_finite().then_some(v)
}

fn byte(v: f32) -> u8 {
    v.round().clamp(0.0, 255.0) as u8
}

fn hsl_to_rgb(h: f32, s: f32, l: f32) -> [u8; 3] {
    let h = h.rem_euclid(360.0) / 360.0;
    let q = if l < 0.5 { l * (1.0 + s) } else { l + s - l * s };
    let p = 2.0 * l - q;
    let ch = |mut t: f32| {
        t = t.rem_euclid(1.0);
        let v = if t < 1.0 / 6.0 {
            p + (q - p) * 6.0 * t
        } else if t < 0.5 {
            q
        } else if t < 2.0 / 3.0 {
            p + (q - p) * (2.0 / 3.0 - t) * 6.0
        } else {
            p
        };
        byte(v * 255.0)
    };
    [ch(h + 1.0 / 3.0), ch(h), ch(h - 1.0 / 3.0)]
}

pub(crate) fn parse_color(value: &str) -> Option<[u8; 4]> {
    let v = value.trim().to_ascii_lowercase();
    match v.as_str() {
        "transparent" => return Some([0, 0, 0, 0]),
        "white" => return Some([255, 255, 255, 255]),
        "black" => return Some([0, 0, 0, 255]),
        _ => {}
    }
    if let Some(hex) = v.strip_prefix('#') {
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let digit = |i: usize| u8::from_str_radix(&hex[i..i + 1], 16).ok();
        let pair = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).ok();
        return match hex.len() {
            3 | 4 => {
                let mut c = [255u8; 4];
                for (i, slot) in c.iter_mut().enumerate().take(hex.len()) {
                    *slot = digit(i)? * 17;
                }
                Some(c)
            }
            6 => Some([pair(0)?, pair(2)?, pair(4)?, 255]),
            8 => Some([pair(0)?, pair(2)?, pair(4)?, pair(6)?]),
            _ => None,
        };
    }
    let (func, args) = v.split_once('(')?;
    let args = args.strip_suffix(')')?;
    if func.trim() == "color-mix" {
        return color_mix(args);
    }
    let (main, alpha) = match args.split_once('/') {
        Some((m, a)) => (m, Some(a)),
        None => (args, None),
    };
    let mut parts: Vec<&str> = main
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|p| !p.is_empty())
        .collect();
    let alpha = match (alpha, parts.len()) {
        (Some(a), 3) => unit(a, 1.0)?,
        (None, 4) => unit(parts.pop()?, 1.0)?,
        (None, 3) => 1.0,
        _ => return None,
    };
    let a = byte(alpha.clamp(0.0, 1.0) * 255.0);
    let alpha_byte = a;
    match func.trim() {
        "rgb" | "rgba" => {
            let c = |i: usize| unit(parts[i], 255.0).map(byte);
            Some([c(0)?, c(1)?, c(2)?, a])
        }
        "hsl" | "hsla" => {
            let h = unit(parts[0].trim_end_matches("deg"), 1.0)?;
            let s = unit(parts[1], 1.0)?.clamp(0.0, 100.0) / if parts[1].ends_with('%') { 1.0 } else { 100.0 };
            let l = unit(parts[2], 1.0)?.clamp(0.0, 100.0) / if parts[2].ends_with('%') { 1.0 } else { 100.0 };
            let [r, g, b] = hsl_to_rgb(h, s.clamp(0.0, 1.0), l.clamp(0.0, 1.0));
            Some([r, g, b, a])
        }
        "oklch" | "oklab" => {
            let l = unit(parts[0], 1.0)?;
            let (a, b) = if func.trim() == "oklch" {
                let c = unit(parts[1], 0.4)?;
                let h = unit(parts[2].trim_end_matches("deg"), 1.0)?.to_radians();
                (c * h.cos(), c * h.sin())
            } else {
                (unit(parts[1], 0.4)?, unit(parts[2], 0.4)?)
            };
            let [r, g, bl] = oklab_to_srgb(l, a, b);
            Some([r, g, bl, alpha_byte])
        }
        _ => None,
    }
}

fn oklab_to_srgb(l: f32, a: f32, b: f32) -> [u8; 3] {
    let l_ = (l + 0.396_337_78 * a + 0.215_803_76 * b).powi(3);
    let m_ = (l - 0.105_561_346 * a - 0.063_854_17 * b).powi(3);
    let s_ = (l - 0.089_484_18 * a - 1.291_485_5 * b).powi(3);
    let lin = [
        4.076_741_7 * l_ - 3.307_711_6 * m_ + 0.230_969_94 * s_,
        -1.268_438 * l_ + 2.609_757_4 * m_ - 0.341_319_38 * s_,
        -0.004_196_086_3 * l_ - 0.703_418_6 * m_ + 1.707_614_7 * s_,
    ];
    lin.map(|c| {
        let c = c.clamp(0.0, 1.0);
        let v = if c <= 0.003_130_8 { 12.92 * c } else { 1.055 * c.powf(1.0 / 2.4) - 0.055 };
        byte(v * 255.0)
    })
}

/// `color-mix(in <space>, A [p%], B [q%])`, mixed in sRGB whatever space is named.
fn color_mix(args: &str) -> Option<[u8; 4]> {
    let parts = split_top(args);
    let [space, a, b] = parts.as_slice() else { return None };
    space.trim().strip_prefix("in ")?;
    let side = |s: &str| -> Option<([u8; 4], Option<f32>)> {
        let s = s.trim();
        match s.rsplit_once(char::is_whitespace) {
            Some((c, p)) if p.ends_with('%') => Some((parse_color(c)?, Some(unit(p, 1.0)?))),
            _ => Some((parse_color(s)?, None)),
        }
    };
    let ((ca, pa), (cb, pb)) = (side(a)?, side(b)?);
    let wa = match (pa, pb) {
        (Some(p), _) => p,
        (None, Some(q)) => 1.0 - q,
        (None, None) => 0.5,
    }
    .clamp(0.0, 1.0);
    let mut out = [0u8; 4];
    for i in 0..4 {
        out[i] = byte(ca[i] as f32 * wa + cb[i] as f32 * (1.0 - wa));
    }
    Some(out)
}

/// Vencord's `@light`/`@dark` links: keeps the colours that apply to that theme family,
/// re-emitted under its selector so the rest of the pipeline scopes them.
pub(crate) fn restrict_to_mode(css: &str, mode: &str) -> String {
    let family = |t: &str| if t == "light" { "light" } else { "dark" };
    let mut out = String::new();
    for d in parse(css) {
        let sel = match d.scope {
            Scope::All => format!(".theme-{mode}"),
            Scope::Mode(m) if m == mode => format!(".theme-{m}"),
            Scope::Theme(t) if family(t) == mode => format!(".theme-{t}"),
            _ => continue,
        };
        let [r, g, b, a] = d.rgba;
        out.push_str(&format!("{sel} {{ --{}: #{r:02x}{g:02x}{b:02x}{a:02x} }}\n", d.name));
    }
    out
}

fn scope_matches(scope: &Scope, slot: &ThemeColorSlot) -> bool {
    match scope {
        Scope::All => true,
        Scope::Mode(m) => slot.mode == *m,
        Scope::Theme(t) => slot.theme == *t,
    }
}

fn hex8(c: [u8; 4]) -> [u8; 8] {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 8];
    for (i, b) in c.iter().enumerate() {
        out[i * 2] = H[(b >> 4) as usize];
        out[i * 2 + 1] = H[(b & 15) as usize];
    }
    out
}

fn selected_decl<'a>(slot: &ThemeColorSlot, decls: &'a [Decl]) -> Option<&'a Decl> {
    decls
        .iter()
        .rev()
        .find(|d| d.name == slot.token && scope_matches(&d.scope, slot))
}

/// New hex values for each slot the declarations change, later declarations winning.
pub(crate) fn plan(slots: &[ThemeColorSlot], decls: &[Decl]) -> (usize, Vec<(u64, [u8; 8])>) {
    let mut tokens = std::collections::HashSet::new();
    let mut writes = Vec::new();
    for slot in slots {
        let Some(d) = selected_decl(slot, decls) else { continue };
        tokens.insert(slot.token.as_str());
        let hex = hex8(d.rgba);
        if hex != slot.value {
            writes.push((slot.vaddr, hex));
        }
    }
    (tokens.len(), writes)
}

fn unhex8(hex: [u8; 8]) -> [u8; 4] {
    fn nib(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => 0,
        }
    }
    let mut out = [0u8; 4];
    for i in 0..4 {
        out[i] = (nib(hex[i * 2]) << 4) | nib(hex[i * 2 + 1]);
    }
    out
}

/// Phoenix's parsed theme object stores RGBA colours as bytes in memory order
/// `[alpha, blue, green, red]`, in the same order as the JSON `colors` object.
fn packed_rgba(c: [u8; 4]) -> [u8; 4] {
    [c[3], c[2], c[1], c[0]]
}

fn theme_names(slots: &[ThemeColorSlot]) -> Vec<&str> {
    let mut out = Vec::new();
    for slot in slots {
        if !out.contains(&slot.theme.as_str()) {
            out.push(slot.theme.as_str());
        }
    }
    out
}

fn themed_slots<'a>(slots: &'a [ThemeColorSlot], theme: &str) -> Vec<&'a ThemeColorSlot> {
    slots.iter().filter(|slot| slot.theme == theme).collect()
}

fn original_packed(slot: &ThemeColorSlot) -> [u8; 4] {
    packed_rgba(unhex8(slot.value))
}

fn score_theme(slots: &[ThemeColorSlot], theme: &str, table: &[u8]) -> usize {
    themed_slots(slots, theme)
        .into_iter()
        .enumerate()
        .filter(|(i, slot)| table.get(i * 4..i * 4 + 4) == Some(&original_packed(slot)[..]))
        .count()
}

fn live_table(slots: &[ThemeColorSlot], theme: &str, decls: &[Decl]) -> Vec<u8> {
    let mut out = Vec::new();
    for slot in themed_slots(slots, theme) {
        let rgba = selected_decl(slot, decls).map(|d| d.rgba).unwrap_or_else(|| unhex8(slot.value));
        out.extend_from_slice(&packed_rgba(rgba));
    }
    out
}

static ACTIVE_THEME: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn set_active_theme(ptr: usize) {
    ACTIVE_THEME.store(ptr, Ordering::Release);
}

/// Rewrites the already parsed active Mana theme after a theme toggle. Startup rewriting
/// only affects the next parse; this keeps the running client in sync without a relaunch.
pub(crate) fn reapply_live(css: &str) -> bool {
    let ptr = ACTIVE_THEME.load(Ordering::Acquire);
    if ptr == 0 {
        return false;
    }
    let decls = parse(css);
    let seam = if let Some(seam) = crate::scan_cache::load("mana-theme.json") {
        seam
    } else {
        let Ok(bytes) = crate::mem::current_exe_bytes() else {
            return false;
        };
        let Ok(Some(seam)) = locate_mana_theme_bytes(&bytes) else {
            return false;
        };
        crate::scan_cache::store("mana-theme.json", &seam);
        seam
    };
    let len = themed_slots(&seam.slots, theme_names(&seam.slots).first().copied().unwrap_or("")).len() * 4;
    if len == 0 {
        return false;
    }
    let current = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
    let mut best: Option<(&str, usize)> = None;
    for theme in theme_names(&seam.slots) {
        let score = score_theme(&seam.slots, theme, current);
        if best.is_none_or(|(_, best_score)| score > best_score) {
            best = Some((theme, score));
        }
    }
    let Some((theme, score)) = best else {
        return false;
    };
    // A few dozen mismatches are expected once a theme has been applied. Below half the
    // table means this is not the parsed Mana object and writing it would corrupt memory.
    if score < len / 8 {
        return false;
    }
    let table = live_table(&seam.slots, theme, &decls);
    if table.len() != len {
        return false;
    }
    unsafe { std::ptr::copy_nonoverlapping(table.as_ptr(), ptr as *mut u8, len) };
    true
}


#[cfg(target_os = "macos")]
fn make_theme_pages_writable(lo: usize, hi: usize) -> bool {
    use std::sync::Mutex;

    static REMAPPED: OnceLock<Mutex<Option<(usize, usize)>>> = OnceLock::new();
    let mut remapped = REMAPPED.get_or_init(|| Mutex::new(None)).lock().unwrap();
    if *remapped == Some((lo, hi)) {
        return true;
    }
    let len = hi - lo;
    let backup = unsafe { std::slice::from_raw_parts(lo as *const u8, len).to_vec() };
    let ptr = unsafe {
        libc::mmap(
            lo as *mut libc::c_void,
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
            -1,
            0,
        )
    };
    if ptr != lo as *mut libc::c_void {
        return false;
    }
    unsafe { std::ptr::copy_nonoverlapping(backup.as_ptr(), lo as *mut u8, len) };
    *remapped = Some((lo, hi));
    true
}

/// Runs from the loader constructor, before `main`, so nothing else reads the theme file yet.
pub(crate) fn install(base: usize, css: &str) -> String {
    let report = apply(base, css);
    let line = match report.error {
        Some(e) => format!("[themes] css colours not applied: {e}"),
        None => format!("[themes] css colours: {} tokens, {} values written", report.tokens, report.written),
    };
    let _ = REPORT.set(report);
    line
}

fn apply(base: usize, css: &str) -> Report {
    let fail = |e| Report { error: Some(e), ..Default::default() };
    let decls = parse(css);
    if decls.is_empty() {
        return Report::default();
    }
    let seam = if let Some(seam) = crate::scan_cache::load("mana-theme.json") {
        seam
    } else {
        let Ok(bytes) = crate::mem::current_exe_bytes() else {
            return fail("cannot read executable");
        };
        let seam = match locate_mana_theme_bytes(&bytes) {
            Ok(Some(s)) => s,
            _ => return fail("theme file not found in this Phoenix build"),
        };
        crate::scan_cache::store("mana-theme.json", &seam);
        seam
    };
    let (tokens, writes) = plan(&seam.slots, &decls);
    if writes.is_empty() {
        return Report { tokens, ..Default::default() };
    }
    let start = crate::mem::runtime_addr(base, seam.vaddr);
    let end = start + seam.len as usize;
    // The mapped bytes must still be the ones found in the file, or nothing is written.
    let mapped = unsafe { std::slice::from_raw_parts(start as *const u8, seam.len as usize) };
    for slot in &seam.slots {
        let off = (slot.vaddr - seam.vaddr) as usize;
        if mapped.get(off..off + 8) != Some(&slot.value[..]) {
            return fail("theme file in memory differs from the binary");
        }
    }
    #[cfg(target_os = "macos")]
    {
        let page = crate::mem::page_size();
        let lo = start & !(page - 1);
        let hi = (end + page - 1) & !(page - 1);
        if !make_theme_pages_writable(lo, hi) {
            return fail("theme remap failed");
        }
    }
    #[cfg(not(target_os = "macos"))]
    unsafe {
        if !crate::mem::protect_read_write(start, end - start) {
            return fail("memory protection failed");
        }
    }
    unsafe {
        for (vaddr, hex) in &writes {
            let dst = crate::mem::runtime_addr(base, *vaddr) as *mut u8;
            std::ptr::copy_nonoverlapping(hex.as_ptr(), dst, 8);
        }
    }
    #[cfg(not(target_os = "macos"))]
    unsafe {
        let _ = crate::mem::protect_read(start, end - start);
    }
    Report { tokens, written: writes.len(), error: None }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(theme: &str, mode: &str, token: &str, v: &[u8; 8]) -> ThemeColorSlot {
        ThemeColorSlot { theme: theme.into(), mode: mode.into(), token: token.into(), vaddr: 0, value: *v }
    }

    #[test]
    fn parses_colour_forms() {
        assert_eq!(parse_color("#fff"), Some([255, 255, 255, 255]));
        assert_eq!(parse_color("#11223344"), Some([0x11, 0x22, 0x33, 0x44]));
        assert_eq!(parse_color("rgb(10, 20, 30)"), Some([10, 20, 30, 255]));
        assert_eq!(parse_color("rgba(10,20,30,0.5)"), Some([10, 20, 30, 128]));
        assert_eq!(parse_color("rgb(10 20 30 / 50%)"), Some([10, 20, 30, 128]));
        assert_eq!(parse_color("hsl(0 100% 50%)"), Some([255, 0, 0, 255]));
        assert_eq!(parse_color("hsl(240deg, 100%, 50%)"), Some([0, 0, 255, 255]));
        assert_eq!(parse_color("color-mix(in hsl, #ff0000, transparent 80%)"), Some([51, 0, 0, 51]));
        assert_eq!(parse_color("oklch(1 0 0)"), Some([255, 255, 255, 255]));
        assert_eq!(parse_color("oklch(0.628 0.2577 29.23)"), Some([255, 0, 0, 255]));
        assert_eq!(parse_color("color-mix(in srgb, red, blue)"), None);
        assert_eq!(parse_color("12px"), None);
    }

    #[test]
    fn reads_scoped_variables_and_references() {
        let css = "/* c */ :root { --accent: #ff0000; --brand: var(--accent) !important; }\n\
                   .theme-light { --text-default: #000 }\n\
                   .some-class { --text-default: #123456 }\n\
                   @media (min-width: 1px) { .theme-dark { --text-default: rgb(1 2 3) } }";
        let d = parse(css);
        assert_eq!(d.len(), 4);
        assert_eq!(d[1], Decl { scope: Scope::All, name: "brand".into(), rgba: [255, 0, 0, 255] });
        assert_eq!(d[2].scope, Scope::Theme("light"));
        assert_eq!(d[3], Decl { scope: Scope::Mode("dark"), name: "text-default".into(), rgba: [1, 2, 3, 255] });
    }

    #[test]
    fn scopes_by_the_styled_element() {
        let d = parse(
            "body, .theme-dark:not(.x) { --a: #111 } .theme-dark .chat { --b: #222 } \
             :root { --bg: hsla(220, 15%, 10%, 1); --c: var(--missing, var(--bg)) }",
        );
        let names: Vec<_> = d.iter().map(|d| (d.name.as_str(), d.scope.clone())).collect();
        assert_eq!(
            names,
            vec![("a", Scope::All), ("a", Scope::Mode("dark")), ("bg", Scope::All), ("c", Scope::All)]
        );
        assert_eq!(d[3].rgba, d[2].rgba);
    }

    /// `PHX_CSS=a.css:b.css cargo test -p phoenix-mod-loader -- --ignored real_theme --nocapture`
    #[test]
    #[ignore]
    fn real_theme_against_installed_phoenix() {
        let css: String = std::env::var("PHX_CSS")
            .unwrap_or_default()
            .split(':')
            .filter_map(|p| std::fs::read_to_string(p).ok())
            .collect();
        let bin = std::env::var("PHX_BIN")
            .unwrap_or_else(|_| "/home/ubuntu/discord-phoenix/bin/discord-phoenix".into());
        let seam = locate_mana_theme_path(bin).unwrap().unwrap();
        let (tokens, writes) = plan(&seam.slots, &parse(&css));
        println!("tokens={tokens} writes={}", writes.len());
    }

    #[test]
    fn restricts_to_mode() {
        let css = ":root { --a: #102030 } .theme-light { --b: #ffffff } .theme-midnight { --c: #000000 }";
        let dark = parse(&restrict_to_mode(css, "dark"));
        let got: Vec<_> = dark.iter().map(|d| (d.name.as_str(), d.scope.clone(), d.rgba)).collect();
        assert_eq!(
            got,
            vec![("a", Scope::Mode("dark"), [0x10, 0x20, 0x30, 0xff]), ("c", Scope::Theme("midnight"), [0, 0, 0, 0xff])]
        );
        let light = parse(&restrict_to_mode(css, "light"));
        assert_eq!(light.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(), vec!["a", "b"]);
        assert!(light.iter().all(|d| d.scope == Scope::Theme("light")));
    }

    #[test]
    fn plans_writes_per_theme() {
        let slots = [
            slot("dark", "dark", "text-default", b"f3f3f4ff"),
            slot("light", "light", "text-default", b"000000ff"),
            slot("midnight", "dark", "text-default", b"ffffffff"),
        ];
        let d = parse(":root { --text-default: #000 } .theme-dark { --text-default: #ffffff }");
        let (tokens, writes) = plan(&slots, &d);
        assert_eq!(tokens, 1);
        assert_eq!(writes, vec![(0, *b"ffffffff")]);
    }
}
