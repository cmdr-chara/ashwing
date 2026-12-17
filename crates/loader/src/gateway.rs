//! Gateway event hooks: locates Phoenix's gateway handler registry in process
//! memory, swaps every handler pointer to a detour, and routes events through
//! the plugin runtime as `gateway:<event>` topics.

use std::collections::HashMap;
#[cfg(not(target_os = "macos"))]
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, OnceLock};

use phoenix_elf_scanner::{MACOS_GATEWAY_CALLBACK_PROLOGUE, MACOS_GATEWAY_HELPER_PROLOGUE};
use phoenix_gateway::Mem;
#[cfg(not(target_os = "macos"))]
use phoenix_gateway::{GatewayEvent, GatewayHandler, HandlerResult, RawStr, locate_registry};
use phoenix_plugin_runtime::{RuntimeHandle, SyncHookRequest};
use phoenix_plugin_runtime::engine::HookAction;

#[cfg(not(target_os = "macos"))]
use crate::mem;

pub(crate) struct Region {
    start: usize,
    buf: Vec<u8>,
    scan_pointers: bool,
}

pub(crate) struct ProcImage {
    regions: Vec<Region>,
    text: Vec<(usize, usize)>,
}

impl Region {
    fn contains(&self, addr: usize, len: usize) -> Option<usize> {
        let off = addr.checked_sub(self.start)?;
        if off + len <= self.buf.len() {
            Some(off)
        } else {
            None
        }
    }
}

impl ProcImage {
    #[cfg(target_os = "macos")]
    pub(crate) fn text_ranges(&self) -> &[(usize, usize)] {
        &self.text
    }

    /// x86_64 direct `call rel32` sites whose resolved target is `target`.
    #[cfg(windows)]
    pub(crate) fn direct_calls_to(&self, target: usize) -> Vec<usize> {
        let mut out = Vec::new();
        for region in &self.regions {
            if region.buf.len() < 5 {
                continue;
            }
            for off in memchr::memchr_iter(0xe8, &region.buf[..region.buf.len() - 4]) {
                let site = region.start + off;
                if !self.is_text(site) {
                    continue;
                }
                let rel = i32::from_le_bytes(region.buf[off + 1..off + 5].try_into().unwrap_or([0; 4])) as isize;
                if site.wrapping_add(5).wrapping_add_signed(rel) == target {
                    out.push(site);
                }
            }
        }
        out
    }
}

impl Mem for ProcImage {
    fn read_usize(&self, addr: usize) -> Option<usize> {
        for region in &self.regions {
            if let Some(off) = region.contains(addr, 8) {
                return Some(usize::from_le_bytes(
                    region.buf[off..off + 8].try_into().ok()?,
                ));
            }
        }
        None
    }

    fn read(&self, addr: usize, len: usize) -> Option<Vec<u8>> {
        for region in &self.regions {
            if let Some(off) = region.contains(addr, len) {
                return Some(region.buf[off..off + len].to_vec());
            }
        }
        None
    }

    fn is_text(&self, addr: usize) -> bool {
        self.text.iter().any(|&(lo, hi)| (lo..hi).contains(&addr))
    }

    fn pointers_to(&self, ptr: usize) -> Vec<usize> {
        let needle = ptr.to_le_bytes();
        let mut out = Vec::new();
        for region in &self.regions {
            if !region.scan_pointers {
                continue;
            }
            for off in memchr::memmem::find_iter(&region.buf, &needle) {
                out.push(region.start + off);
            }
        }
        out
    }

    fn find_bytes(&self, bytes: &[u8]) -> Vec<usize> {
        let mut out = Vec::new();
        for region in &self.regions {
            for off in memchr::memmem::find_iter(&region.buf, bytes) {
                out.push(region.start + off);
            }
        }
        out
    }

    #[cfg(target_os = "macos")]
    fn valid_handler(&self, addr: usize) -> bool {
        // AArch64 gateway handlers receive their large Result through hidden
        // register x8 and immediately save it into a callee-saved register.
        // Lookalike `{name, len, fn}` tables elsewhere in the image do not.
        // Rejecting those avoids hooking Phoenix-internal command callbacks.
        if !self
            .text
            .iter()
            .any(|&(lo, hi)| (lo..hi).contains(&addr) && hi.saturating_sub(addr) >= 96)
        {
            return false;
        }
        let mut code = [0u8; 96];
        // SAFETY: `is_text` was checked first, so this is executable memory in
        // the current process and at least the function prologue is readable.
        unsafe { std::ptr::copy_nonoverlapping(addr as *const u8, code.as_mut_ptr(), code.len()) };
        code.chunks_exact(4).take(24).any(|bytes| {
            let insn = u32::from_le_bytes(bytes.try_into().unwrap_or([0; 4]));
            // mov x0..x31, x8
            insn & 0xffff_ffe0 == 0xaa08_03e0
        })
    }

    fn scan_regions(&self) -> Vec<(usize, &[u8])> {
        self.regions
            .iter()
            .filter(|region| region.scan_pointers)
            .map(|region| (region.start, region.buf.as_slice()))
            .collect()
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn collect_image() -> Option<ProcImage> {
    let exe = std::env::current_exe().ok()?;
    let exe = exe.canonicalize().unwrap_or(exe);
    let exe = exe.to_str()?.to_string();
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    let mut regions = Vec::new();
    let mut text = Vec::new();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (Some(range), Some(perms)) = (fields.next(), fields.next()) else {
            continue;
        };
        let path = fields.nth(3).unwrap_or("");
        if path != exe {
            continue;
        }
        let mut bounds = range.split('-');
        let (Some(lo), Some(hi)) = (bounds.next(), bounds.next()) else {
            continue;
        };
        let (Ok(lo), Ok(hi)) = (usize::from_str_radix(lo, 16), usize::from_str_radix(hi, 16))
        else {
            continue;
        };
        if perms.contains('x') {
            text.push((lo, hi));
        }
        if !perms.contains('r') || hi - lo > 400 * 1024 * 1024 {
            continue;
        }
        // SAFETY: the range is a live mapping of the main executable; the copy
        // is atomic enough for static tables read once at startup.
        let buf = unsafe {
            let mut buf = vec![0u8; hi - lo];
            std::ptr::copy_nonoverlapping(lo as *const u8, buf.as_mut_ptr(), buf.len());
            buf
        };
        regions.push(Region {
            start: lo,
            buf,
            scan_pointers: true,
        });
    }
    if regions.is_empty() || text.is_empty() {
        return None;
    }
    Some(ProcImage { regions, text })
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct MachSection64 {
    sectname: [u8; 16],
    segname: [u8; 16],
    addr: u64,
    size: u64,
    offset: u32,
    align: u32,
    reloff: u32,
    nreloc: u32,
    flags: u32,
    reserved1: u32,
    reserved2: u32,
    reserved3: u32,
}

#[cfg(target_os = "macos")]
fn mach_name(name: &[u8; 16]) -> String {
    let len = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    String::from_utf8_lossy(&name[..len]).into_owned()
}

#[cfg(target_os = "macos")]
unsafe fn copy_region(regions: &mut Vec<Region>, start: usize, len: usize, scan_pointers: bool) {
    if len == 0 || len > 256 * 1024 * 1024 {
        return;
    }
    let mut buf = vec![0u8; len];
    // SAFETY: callers pass live segment/section ranges in the current process.
    unsafe { std::ptr::copy_nonoverlapping(start as *const u8, buf.as_mut_ptr(), len) };
    regions.push(Region {
        start,
        buf,
        scan_pointers,
    });
}

#[cfg(target_os = "macos")]
pub(crate) fn collect_image() -> Option<ProcImage> {
    let mut regions = Vec::new();
    let mut text = Vec::new();

    // SAFETY: the selected image is the main executable. Its Mach-O header and load
    // commands are immutable for the lifetime of the process; every range
    // copied here belongs to the current address space.
    #[allow(deprecated)]
    unsafe {
        let mut header = std::ptr::null::<libc::mach_header_64>();
        let mut slide = 0usize;
        for image_index in 0..libc::_dyld_image_count() {
            let candidate =
                libc::_dyld_get_image_header(image_index) as *const libc::mach_header_64;
            if !candidate.is_null() && (*candidate).filetype == 2 {
                header = candidate;
                slide = libc::_dyld_get_image_vmaddr_slide(image_index) as usize;
                break;
            }
        }
        if header.is_null() {
            return None;
        }
        let header_ref = &*header;
        let mut command = header
            .cast::<u8>()
            .add(std::mem::size_of::<libc::mach_header_64>())
            as *const libc::load_command;

        for _ in 0..header_ref.ncmds {
            if command.is_null() {
                break;
            }
            let load = &*command;
            if load.cmdsize < std::mem::size_of::<libc::load_command>() as u32 {
                break;
            }
            if load.cmd == libc::LC_SEGMENT_64 {
                let segment = &*(command as *const libc::segment_command_64);
                let start = (segment.vmaddr as usize).wrapping_add(slide);
                let len = segment.vmsize as usize;
                let segname = {
                    let mut raw = [0u8; 16];
                    for (dst, src) in raw.iter_mut().zip(segment.segname.iter()) {
                        *dst = *src as u8;
                    }
                    mach_name(&raw)
                };

                if matches!(segname.as_str(), "__DATA_CONST" | "__DATA")
                    && segment.initprot & libc::VM_PROT_READ != 0
                {
                    copy_region(&mut regions, start, len, true);
                }

                let mut section = (command as *const u8)
                    .add(std::mem::size_of::<libc::segment_command_64>())
                    as *const MachSection64;
                for _ in 0..segment.nsects {
                    if section.is_null() {
                        break;
                    }
                    let sec = &*section;
                    let sectname = mach_name(&sec.sectname);
                    let sec_start = (sec.addr as usize).wrapping_add(slide);
                    if sectname == "__text" && segname == "__TEXT" {
                        text.push((sec_start, sec_start + sec.size as usize));
                    }
                    if matches!(sectname.as_str(), "__cstring" | "__const") && segname == "__TEXT" {
                        copy_region(&mut regions, sec_start, sec.size as usize, false);
                    }
                    section = section.add(1);
                }
            }
            command =
                (command as *const u8).add(load.cmdsize as usize) as *const libc::load_command;
        }
    }

    if regions.is_empty() || text.is_empty() {
        return None;
    }
    Some(ProcImage { regions, text })
}

#[cfg(not(any(unix, target_os = "macos")))]
pub(crate) fn collect_image() -> Option<ProcImage> {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
    const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

    let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize;
    if base == 0 {
        return None;
    }
    // SAFETY: base is this process's main image; the PE headers and every
    // section are live, committed memory for the process lifetime.
    unsafe {
        let pe_off = std::ptr::read_unaligned((base + 0x3c) as *const u32) as usize;
        let pe = base + pe_off;
        if std::ptr::read_unaligned(pe as *const u32) != 0x0000_4550 {
            return None;
        }
        let num_sections = std::ptr::read_unaligned((pe + 6) as *const u16) as usize;
        let opt_size = std::ptr::read_unaligned((pe + 0x14) as *const u16) as usize;
        let opt = pe + 0x18;
        if std::ptr::read_unaligned(opt as *const u16) != 0x20b {
            return None;
        }
        let sect = opt + opt_size;
        let mut regions = Vec::new();
        let mut text = Vec::new();
        for i in 0..num_sections {
            let s = sect + i * 40;
            let vsize = std::ptr::read_unaligned((s + 8) as *const u32) as usize;
            let vaddr = std::ptr::read_unaligned((s + 0xc) as *const u32) as usize;
            let chars = std::ptr::read_unaligned((s + 0x24) as *const u32);
            if vsize == 0 {
                continue;
            }
            let start = base + vaddr;
            if chars & IMAGE_SCN_MEM_EXECUTE != 0 {
                text.push((start, start + vsize));
            }
            if vsize > 400 * 1024 * 1024 {
                continue;
            }
            if chars & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE) == 0 {
                continue;
            }
            let mut buf = vec![0u8; vsize];
            std::ptr::copy_nonoverlapping(start as *const u8, buf.as_mut_ptr(), vsize);
            regions.push(Region {
                start,
                buf,
                scan_pointers: true,
            });
        }
        if regions.is_empty() || text.is_empty() {
            return None;
        }
        Some(ProcImage { regions, text })
    }
}

#[cfg(not(target_os = "macos"))]
struct Hooked {
    by_name: HashMap<String, usize>,
    originals: Vec<GatewayHandler>,
}

#[cfg(not(target_os = "macos"))]
static LAST_CALL: [std::sync::atomic::AtomicUsize; 2] = [
    std::sync::atomic::AtomicUsize::new(0),
    std::sync::atomic::AtomicUsize::new(0),
];

#[cfg(not(target_os = "macos"))]
static HOOKED: OnceLock<Hooked> = OnceLock::new();
static RUNTIME: OnceLock<RuntimeHandle> = OnceLock::new();
#[cfg(not(target_os = "macos"))]
static DETOUR_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn attach_runtime(handle: RuntimeHandle) {
    let _ = RUNTIME.set(handle);
}

#[cfg(target_os = "macos")]
pub(crate) fn runtime_handle() -> Option<RuntimeHandle> {
    RUNTIME.get().cloned()
}

#[cfg(not(target_os = "macos"))]
fn debug_entry_candidates(image: &ProcImage) -> String {
    if std::env::var("PHOENIX_MOD_GATEWAY_DEBUG").ok().as_deref() != Some("1") {
        return String::new();
    }
    let mut report = String::new();
    for region in &image.regions {
        report.push_str(&format!(
            "region {:#x}+{:#x} scan={}\n",
            region.start,
            region.buf.len(),
            region.scan_pointers
        ));
    }
    for (lo, hi) in &image.text {
        report.push_str(&format!("text {lo:#x}+{:#x}\n", hi - lo));
    }
    for seed in [
        "MESSAGE_CREATE",
        "READY_SUPPLEMENTAL",
        "TYPING_START",
        "PRESENCE_UPDATE",
    ] {
        let positions = image.find_bytes(seed.as_bytes());
        report.push_str(&format!("{seed}: {} string hits\n", positions.len()));
        for pos in positions.into_iter().take(8) {
            let refs: Vec<_> = image
                .pointers_to(pos)
                .into_iter()
                .filter(|slot| slot % 8 == 0)
                .take(8)
                .collect();
            if refs.is_empty() {
                continue;
            }
            report.push_str(&format!("  str {pos:#x} refs {:?}\n", refs));
            for slot in refs.into_iter().take(3) {
                let mut words = Vec::new();
                for delta in [-32isize, -24, -16, -8, 0, 8, 16, 24, 32, 40, 48, 56] {
                    let addr = slot.wrapping_add_signed(delta);
                    let value = image
                        .read_usize(addr)
                        .map(|v| {
                            let marker = if image.is_text(v) { "T" } else { "" };
                            format!("{v:#x}{marker}")
                        })
                        .unwrap_or_else(|| "-".into());
                    words.push(format!("{delta:+}:{value}"));
                }
                report.push_str(&format!("    @{slot:#x} {}\n", words.join(" ")));
            }
        }
    }
    let path = "/tmp/phoenix-gateway-debug.txt";
    let _ = std::fs::write(path, &report);
    format!("; debug refs written to {path}")
}

#[cfg(target_os = "macos")]
type CallbackDispatch =
    unsafe extern "C" fn(usize, usize, usize, usize, usize, usize, usize, usize);
#[cfg(target_os = "macos")]
type HelperDispatch =
    unsafe extern "C" fn(usize, usize, usize, usize, usize, usize, usize, usize, usize);

#[cfg(target_os = "macos")]
static CENTRAL_ORIGINAL: OnceLock<usize> = OnceLock::new();
#[cfg(target_os = "macos")]
static HELPER_HOOKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(target_os = "macos")]
static MESSAGE_INJECTIONS: OnceLock<std::sync::Mutex<std::collections::VecDeque<(String, String)>>> =
    OnceLock::new();

/// Queues a synthetic gateway dispatch for the next real observer-helper call.
/// Non-macOS platforms do not yet expose a central observer snapshot, so they
/// report unsupported instead of pretending the event will be delivered.
#[cfg(target_os = "macos")]
pub fn queue_message_injection(event: &str, payload: &serde_json::Value) -> bool {
    if !HELPER_HOOKED.load(std::sync::atomic::Ordering::Acquire)
        || event.is_empty()
        || event.len() > 128
        || !event
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return false;
    }
    let Ok(payload) = serde_json::to_string(payload) else {
        return false;
    };
    if payload.len() > 1024 * 1024 {
        return false;
    }
    let queue = MESSAGE_INJECTIONS.get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::new()));
    let Ok(mut queue) = queue.lock() else {
        return false;
    };
    if queue.len() >= 64 {
        return false;
    }
    queue.push_back((event.to_string(), payload));
    true
}

#[cfg(not(target_os = "macos"))]
pub fn queue_message_injection(_event: &str, _payload: &serde_json::Value) -> bool {
    false
}

#[cfg(target_os = "macos")]
fn absolute_branch(target: usize) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&0x5800_0050u32.to_le_bytes()); // ldr x16, #8
    out[4..8].copy_from_slice(&0xd61f_0200u32.to_le_bytes()); // br x16
    out[8..].copy_from_slice(&(target as u64).to_le_bytes());
    out
}

#[cfg(target_os = "macos")]
fn find_pattern(image: &ProcImage, pattern: &[u8], cache_name: &str) -> Option<usize> {
    let matches_at = |target: usize| {
        image.text.iter().any(|&(lo, hi)| {
            target >= lo
                && target + pattern.len() <= hi
                // SAFETY: the bounds above are inside the live read-only text mapping.
                && unsafe { std::slice::from_raw_parts(target as *const u8, pattern.len()) }
                    == pattern
        })
    };
    if let Some(offset) = crate::scan_cache::load::<usize>(cache_name)
        && let Some(&(lo, _)) = image.text.first()
    {
        let target = lo.wrapping_add(offset);
        if matches_at(target) {
            return Some(target);
        }
    }
    for &(lo, hi) in &image.text {
        if hi.saturating_sub(lo) < pattern.len() {
            continue;
        }
        // SAFETY: `lo..hi` is the live `__TEXT,__text` mapping of the main
        // executable in this process. It is read-only and remains mapped.
        let bytes = unsafe { std::slice::from_raw_parts(lo as *const u8, hi - lo) };
        if let Some(pos) = memchr::memmem::find(bytes, pattern) {
            let target = lo + pos;
            if let Some(&(first_lo, _)) = image.text.first() {
                crate::scan_cache::store(cache_name, &target.wrapping_sub(first_lo));
            }
            return Some(target);
        }
    }
    None
}

#[cfg(target_os = "macos")]
unsafe fn install_central_dispatch(image: &ProcImage) -> Option<String> {
    let (target, hook, kind) = if let Some(target) = find_pattern(image, &MACOS_GATEWAY_HELPER_PROLOGUE, "gateway-helper.json") {
        (
            target,
            helper_detour as *const () as usize,
            "observer dispatch",
        )
    } else {
        (
            find_pattern(image, &MACOS_GATEWAY_CALLBACK_PROLOGUE, "gateway-callback.json")?,
            central_detour as *const () as usize,
            "message callback",
        )
    };
    let mut original_prologue = [0u8; 16];
    // SAFETY: the scanner found this executable address in live text memory.
    unsafe {
        std::ptr::copy_nonoverlapping(
            target as *const u8,
            original_prologue.as_mut_ptr(),
            original_prologue.len(),
        )
    };

    let mut trampoline = Vec::with_capacity(32);
    trampoline.extend_from_slice(&original_prologue);
    trampoline.extend_from_slice(&absolute_branch(target + 16));
    let trampoline_addr = unsafe { crate::macos_mem::alloc_exec(&trampoline) }?;

    let patch = absolute_branch(hook);
    if !unsafe { crate::macos_mem::patch_text(target, &patch) } {
        return None;
    }
    HELPER_HOOKED.store(kind == "observer dispatch", std::sync::atomic::Ordering::Release);
    let _ = CENTRAL_ORIGINAL.set(trampoline_addr);
    Some(format!(
        "[gateway] hooked macOS {kind} at {target:#x} (trampoline {trampoline_addr:#x})"
    ))
}

#[cfg(target_os = "macos")]
enum CentralAction {
    Pass,
    Drop,
    Modify(String),
}

#[cfg(target_os = "macos")]
struct CentralOutcome {
    action: CentralAction,
    after_topic: Option<String>,
    after_payload: Option<serde_json::Value>,
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
struct HelperCallContext {
    original: usize,
    observer_ptr: usize,
    observer_len: usize,
    context: usize,
    extra: usize,
    stack_extra: usize,
}

#[cfg(target_os = "macos")]
fn process_sync_hook_requests(
    rx: &std::sync::mpsc::Receiver<SyncHookRequest>,
    helper: HelperCallContext,
    handle: &RuntimeHandle,
) {
    while let Ok(request) = rx.try_recv() {
        let SyncHookRequest::GatewayDispatch { event, payload, reply } = request;
        let valid = !event.is_empty()
            && event.len() <= 128
            && event.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            && payload.is_object();
        let payload_json = if valid { serde_json::to_string(&payload).ok() } else { None };
        let Some(payload_json) = payload_json.filter(|json| json.len() <= 1024 * 1024) else {
            let _ = reply.send(false);
            continue;
        };
        // SAFETY: this pump runs on the thread inside the live helper call whose
        // observer/context arguments are captured in `helper`. Calling the
        // original trampoline directly notifies Phoenix's client observers
        // without re-entering plugin hooks.
        unsafe {
            let original: HelperDispatch = std::mem::transmute(helper.original);
            original(
                helper.observer_ptr,
                helper.observer_len,
                helper.context,
                event.as_ptr() as usize,
                event.len(),
                payload_json.as_ptr() as usize,
                payload_json.len(),
                helper.extra,
                helper.stack_extra,
            );
        }
        handle.cache_gateway_message(&topic_name(&event), &payload);
        let _ = reply.send(true);
    }
}

#[cfg(target_os = "macos")]
fn central_detour_inner(
    name_ptr: usize,
    name_len: usize,
    data_ptr: usize,
    data_len: usize,
    helper: Option<HelperCallContext>,
) -> CentralOutcome {
    fn pass() -> CentralOutcome {
        CentralOutcome {
            action: CentralAction::Pass,
            after_topic: None,
            after_payload: None,
        }
    }
    if name_ptr == 0 || data_ptr == 0 || name_len == 0 || name_len > 128 || data_len > 1 << 20 {
        return pass();
    }
    // SAFETY: Phoenix passes live string slices for the duration of this call.
    let name_bytes = unsafe { std::slice::from_raw_parts(name_ptr as *const u8, name_len) };
    let Ok(name) = std::str::from_utf8(name_bytes) else {
        return pass();
    };
    // SAFETY: same lifetime as above; the payload is a JSON string slice.
    let data = unsafe { std::slice::from_raw_parts(data_ptr as *const u8, data_len) };
    if std::env::var("PHOENIX_MOD_GATEWAY_TRACE").ok().as_deref() == Some("1")
        && let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("/tmp/phoenix-gateway-events.txt")
    {
        use std::io::Write;
        let _ = writeln!(file, "central {name} len={data_len}");
    }
    let Some(handle) = RUNTIME.get() else {
        return pass();
    };
    let before_topic = topic_name(name);
    let after_topic_name = format!("gateway-after:{}", name.to_ascii_lowercase());
    let before_interested = handle.has_subscription(&before_topic);
    let after_interested = handle.has_subscription(&after_topic_name);
    if !before_interested && !after_interested {
        return pass();
    }
    let payload: serde_json::Value =
        serde_json::from_slice(data).unwrap_or(serde_json::Value::Null);
    let after_topic = after_interested.then_some(after_topic_name);
    let before_action = if let Some(helper) = helper {
        let (sync_tx, sync_rx) = std::sync::mpsc::channel();
        handle.dispatch_while(before_topic, payload.clone(), sync_tx, || {
            process_sync_hook_requests(&sync_rx, helper, handle);
        })
    } else {
        handle.dispatch(before_topic, payload.clone())
    };
    match before_action {
        Ok(HookAction::Drop) => CentralOutcome {
            action: CentralAction::Drop,
            after_topic: None,
            after_payload: None,
        },
        Ok(HookAction::Modify { payload }) => {
            let after_payload = Some(payload.clone());
            CentralOutcome {
                action: serde_json::to_string(&payload)
                    .map(CentralAction::Modify)
                    .unwrap_or(CentralAction::Pass),
                after_topic,
                after_payload,
            }
        }
        _ => CentralOutcome {
            action: CentralAction::Pass,
            after_topic,
            after_payload: Some(payload),
        },
    }
}

#[cfg(target_os = "macos")]
fn dispatch_central_after(topic: Option<String>, payload: Option<serde_json::Value>) {
    let (Some(topic), Some(payload), Some(handle)) = (topic, payload, RUNTIME.get()) else {
        return;
    };
    let _ = handle.dispatch(
        topic,
        serde_json::json!({ "payload": payload, "ok": true }),
    );
}

#[cfg(target_os = "macos")]
fn dispatch_central_after_controlled(
    topic: Option<String>,
    payload: Option<serde_json::Value>,
    helper: HelperCallContext,
) {
    let (Some(topic), Some(payload), Some(handle)) = (topic, payload, RUNTIME.get()) else {
        return;
    };
    let (sync_tx, sync_rx) = std::sync::mpsc::channel();
    let _ = handle.dispatch_while(
        topic,
        serde_json::json!({ "payload": payload, "ok": true }),
        sync_tx,
        || process_sync_hook_requests(&sync_rx, helper, handle),
    );
}

#[cfg(target_os = "macos")]
unsafe extern "C" fn central_detour(
    arg0: usize,
    name_ptr: usize,
    name_len: usize,
    data_ptr: usize,
    data_len: usize,
    arg5: usize,
    arg6: usize,
    arg7: usize,
) {
    let CentralOutcome {
        action,
        after_topic,
        after_payload,
    } = catch_unwind(AssertUnwindSafe(|| {
        central_detour_inner(name_ptr, name_len, data_ptr, data_len, None)
    }))
    .unwrap_or(CentralOutcome {
        action: CentralAction::Pass,
        after_topic: None,
        after_payload: None,
    });
    if matches!(action, CentralAction::Drop) {
        return;
    }
    let Some(&original) = CENTRAL_ORIGINAL.get() else {
        return;
    };
    // SAFETY: the trampoline contains the original prologue and branches into
    // the original function body; argument registers use the callback ABI.
    let original: CallbackDispatch = unsafe { std::mem::transmute(original) };
    let (out_ptr, out_len) = match &action {
        CentralAction::Modify(json) => (json.as_ptr() as usize, json.len()),
        _ => (data_ptr, data_len),
    };
    unsafe {
        original(arg0, name_ptr, name_len, out_ptr, out_len, arg5, arg6, arg7)
    }
    dispatch_central_after(after_topic, after_payload);
}

#[cfg(target_os = "macos")]
unsafe fn process_message_injections(
    original: HelperDispatch,
    observer_ptr: usize,
    observer_len: usize,
    context: usize,
    extra: usize,
    stack_extra: usize,
) {
    let Some(queue) = MESSAGE_INJECTIONS.get() else {
        return;
    };
    for _ in 0..32 {
        let next = queue.lock().ok().and_then(|mut queue| queue.pop_front());
        let Some((event, payload)) = next else {
            return;
        };
        if std::env::var("PHOENIX_MOD_GATEWAY_TRACE").ok().as_deref() == Some("1")
            && let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open("/tmp/phoenix-gateway-events.txt")
        {
            use std::io::Write;
            let _ = writeln!(file, "inject {event} len={}", payload.len());
        }
        // SAFETY: this runs inside a live observer-helper dispatch, so the
        // observer slice/context arguments are valid on the correct thread.
        // The synthetic strings outlive this call and are passed as slices.
        unsafe {
            original(
                observer_ptr,
                observer_len,
                context,
                event.as_ptr() as usize,
                event.len(),
                payload.as_ptr() as usize,
                payload.len(),
                extra,
                stack_extra,
            )
        }
        if let Some(handle) = RUNTIME.get()
            && let Ok(value) = serde_json::from_str::<serde_json::Value>(&payload)
        {
            handle.cache_gateway_message(&topic_name(&event), &value);
        }
    }
}

#[cfg(target_os = "macos")]
unsafe extern "C" fn helper_detour(
    observer_ptr: usize,
    observer_len: usize,
    context: usize,
    name_ptr: usize,
    name_len: usize,
    data_ptr: usize,
    data_len: usize,
    extra: usize,
    stack_extra: usize,
) {
    let Some(&original) = CENTRAL_ORIGINAL.get() else {
        return;
    };
    let helper = HelperCallContext {
        original,
        observer_ptr,
        observer_len,
        context,
        extra,
        stack_extra,
    };
    let CentralOutcome {
        action,
        after_topic,
        after_payload,
    } = catch_unwind(AssertUnwindSafe(|| {
        central_detour_inner(name_ptr, name_len, data_ptr, data_len, Some(helper))
    }))
    .unwrap_or(CentralOutcome {
        action: CentralAction::Pass,
        after_topic: None,
        after_payload: None,
    });
    // SAFETY: this is the original observer-dispatch helper. The ninth argument
    // is forwarded on the stack with the same AArch64 ABI the caller used.
    let original: HelperDispatch = unsafe { std::mem::transmute(original) };
    // SAFETY: the observer slice is live for the enclosing dispatch, which is
    // exactly the delivery window documented for queued local messages.
    unsafe {
        process_message_injections(original, observer_ptr, observer_len, context, extra, stack_extra);
    }
    if matches!(action, CentralAction::Drop) {
        return;
    }
    let (out_ptr, out_len) = match &action {
        CentralAction::Modify(json) => (json.as_ptr() as usize, json.len()),
        _ => (data_ptr, data_len),
    };
    unsafe {
        original(
            observer_ptr,
            observer_len,
            context,
            name_ptr,
            name_len,
            out_ptr,
            out_len,
            extra,
            stack_extra,
        )
    }
    dispatch_central_after_controlled(after_topic, after_payload, helper);
}

#[cfg(not(target_os = "macos"))]
fn install_registry(image: &ProcImage) -> String {
    let debug = debug_entry_candidates(&image);
    let entries = locate_registry(image);
    if std::env::var("PHOENIX_MOD_GATEWAY_DEBUG").ok().as_deref() == Some("1") {
        let registry = entries
            .iter()
            .map(|entry| {
                format!(
                    "{} handler={:#x} slot={:#x}",
                    entry.name, entry.handler, entry.handler_slot
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let _ = std::fs::write("/tmp/phoenix-gateway-registry.txt", registry);
    }
    if entries.is_empty() {
        return format!("[gateway] registry not found in process image{debug}");
    }
    let mut originals = Vec::new();
    let mut by_name = HashMap::new();
    let mut swapped = 0usize;
    let mut failed = 0usize;
    for entry in &entries {
        let index = originals.len();
        if index >= DETOUR_TABLE.len() {
            failed += 1;
            continue;
        }
        let entry_point = DETOUR_TABLE[index] as *const () as usize;
        // SAFETY: the slots are handler fields of static registry entries in
        // relro memory; writes go through mprotect and the dispatcher reads
        // the pointer on each dispatch.
        unsafe {
            if !mem::protect_read_write(entry.handler_slot, 8) {
                failed += 1;
                continue;
            }
            let original = std::ptr::read_volatile(entry.handler_slot as *const usize);
            if original != entry.handler {
                let _ = mem::protect_read(entry.handler_slot, 8);
                continue;
            }
            std::ptr::write_volatile(entry.handler_slot as *mut usize, entry_point);
            let written = std::ptr::read_volatile(entry.handler_slot as *const usize);
            let _ = mem::protect_read(entry.handler_slot, 8);
            if written != entry_point {
                failed += 1;
                continue;
            }
        }
        by_name.insert(entry.name.clone(), originals.len());
        // SAFETY: the walk only accepts entries whose handler starts a text
        // page, and every registry handler shares this ABI.
        originals.push(unsafe { std::mem::transmute::<usize, GatewayHandler>(entry.handler) });
        swapped += 1;
    }
    if swapped == 0 {
        return "[gateway] registry found but no handler swapped".into();
    }
    let names: Vec<_> = entries.iter().map(|e| e.name.clone()).collect();
    let _ = HOOKED.set(Hooked { by_name, originals });
    format!(
        "[gateway] hooked {swapped} events ({}){}{}",
        names.join(", "),
        if failed > 0 {
            format!(", {failed} slots unwritable")
        } else {
            String::new()
        },
        debug
    )
}


#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct WriteResult {
    tag: usize,
    value: usize,
}

#[cfg(target_os = "macos")]
type PlaintextWrite = unsafe extern "C" fn(usize, usize, usize) -> WriteResult;

#[cfg(target_os = "macos")]
static OUTGOING_WRITE_ORIGINAL: OnceLock<usize> = OnceLock::new();
#[cfg(target_os = "macos")]
static OUTGOING_VECTORED_ORIGINAL: OnceLock<usize> = OnceLock::new();
#[cfg(target_os = "macos")]
static OUTGOING_DEPTH: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(target_os = "macos")]
fn text_insn(image: &ProcImage, addr: usize) -> Option<u32> {
    if !image.text.iter().any(|&(lo, hi)| addr >= lo && addr + 4 <= hi) {
        return None;
    }
    // SAFETY: the address is inside the live executable text mapping.
    Some(unsafe { std::ptr::read_unaligned(addr as *const u32) })
}

#[cfg(target_os = "macos")]
fn arm64_branch_target(pc: usize, insn: u32, link: bool) -> Option<usize> {
    let expected = if link { 0x9400_0000 } else { 0x1400_0000 };
    if insn & 0xfc00_0000 != expected {
        return None;
    }
    let mut imm = (insn & 0x03ff_ffff) as i64;
    if imm & 0x0200_0000 != 0 {
        imm -= 0x0400_0000;
    }
    (pc as i64).checked_add(imm << 2).map(|v| v as usize)
}

#[cfg(target_os = "macos")]
fn first_call_to(image: &ProcImage, function: usize, target: usize, instructions: usize) -> bool {
    (0..instructions).any(|i| {
        let pc = function + i * 4;
        text_insn(image, pc)
            .and_then(|insn| arm64_branch_target(pc, insn, true))
            == Some(target)
    })
}

#[cfg(target_os = "macos")]
struct PlaintextVtable {
    write: usize,
    vectored: usize,
}

#[cfg(target_os = "macos")]
fn find_outgoing_plaintext_vtable(image: &ProcImage) -> Option<PlaintextVtable> {
    for region in &image.regions {
        if !region.scan_pointers {
            continue;
        }
        for off in (0..region.buf.len().saturating_sub(48)).step_by(8) {
            let qword = |n: usize| usize::from_le_bytes(region.buf[off + n..off + n + 8].try_into().unwrap_or([0; 8]));
            let drop = qword(0);
            let size = qword(8);
            let align = qword(16);
            let write = qword(24);
            let vectored = qword(32);
            let flush = qword(40);
            if !(0x300..=0x600).contains(&size) || align != 8 {
                continue;
            }
            if ![drop, write, vectored, flush]
                .iter()
                .all(|addr| image.text.iter().any(|&(lo, hi)| *addr >= lo && *addr < hi))
            {
                continue;
            }
            let Some(flush_insn) = text_insn(image, flush) else { continue };
            let Some(check_error) = arm64_branch_target(flush, flush_insn, false) else { continue };
            // rustls' PlaintextSink vtable is `drop_in_place, size, align,
            // write, write_vectored, flush`. Both write methods first delegate
            // to the same connection-state helper used by flush.
            if first_call_to(image, write, check_error, 12)
                && first_call_to(image, vectored, check_error, 12)
            {
                return Some(PlaintextVtable { write, vectored });
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
struct OutgoingFrame {
    fin: bool,
    opcode: u8,
    mask: [u8; 4],
    header_len: usize,
    total_len: usize,
}

#[cfg(target_os = "macos")]
fn parse_outgoing_frame(buf: &[u8]) -> Option<OutgoingFrame> {
    if buf.len() < 2 {
        return None;
    }
    let fin = buf[0] & 0x80 != 0;
    let opcode = buf[0] & 0x0f;
    if buf[1] & 0x80 == 0 || !(opcode == 0x1 || opcode == 0x2 || (0x8..=0xa).contains(&opcode)) {
        return None;
    }
    let mut len = (buf[1] & 0x7f) as usize;
    let mut pos = 2;
    if len == 126 {
        if buf.len() < pos + 2 { return None; }
        len = u16::from_be_bytes(buf[pos..pos + 2].try_into().ok()?) as usize;
        pos += 2;
    } else if len == 127 {
        if buf.len() < pos + 8 { return None; }
        let wide = u64::from_be_bytes(buf[pos..pos + 8].try_into().ok()?);
        if wide > usize::MAX as u64 { return None; }
        len = wide as usize;
        pos += 8;
    }
    if buf.len() < pos + 4 { return None; }
    let mask = buf[pos..pos + 4].try_into().ok()?;
    pos += 4;
    let total_len = pos.checked_add(len)?;
    if len > 256 * 1024 || total_len > buf.len() {
        return None;
    }
    Some(OutgoingFrame { fin, opcode, mask, header_len: pos, total_len })
}

#[cfg(target_os = "macos")]
fn unmask_frame_payload(frame: &OutgoingFrame, buf: &[u8]) -> Vec<u8> {
    let mut payload = buf[frame.header_len..frame.total_len].to_vec();
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= frame.mask[i % 4];
    }
    payload
}

#[cfg(target_os = "macos")]
fn rebuild_frame(frame: &OutgoingFrame, payload: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + suffix.len() + 14);
    out.push(if frame.fin { 0x80 } else { 0 } | frame.opcode);
    if payload.len() < 126 {
        out.push(0x80 | payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(&frame.mask);
    for (i, byte) in payload.iter().enumerate() {
        out.push(byte ^ frame.mask[i % 4]);
    }
    out.extend_from_slice(suffix);
    out
}

#[cfg(target_os = "macos")]
struct HttpRequestParts {
    method: String,
    path: String,
    target: String,
    query: String,
    header_end: usize,
    total_len: usize,
    body: Vec<u8>,
    has_content_length: bool,
    multipart_boundary: Option<String>,
}

#[cfg(target_os = "macos")]
enum HttpRequestParse {
    Incomplete,
    Complete(HttpRequestParts),
    Invalid,
}

#[cfg(target_os = "macos")]
fn possible_http_api_prefix(buf: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET /api/",
        b"POST /api/",
        b"PUT /api/",
        b"PATCH /api/",
        b"DELETE /api/",
    ];
    !buf.is_empty()
        && PREFIXES.iter().any(|prefix| {
            if buf.len() >= prefix.len() {
                buf.starts_with(prefix)
            } else {
                prefix.starts_with(buf)
            }
        })
}

#[cfg(target_os = "macos")]
enum ChunkedRequestParse {
    Incomplete,
    Complete { body: Vec<u8>, consumed: usize },
    Invalid,
}

#[cfg(target_os = "macos")]
fn parse_chunked_request_body(data: &[u8]) -> ChunkedRequestParse {
    let mut pos = 0usize;
    let mut body = Vec::new();
    loop {
        let Some(line_end) = memchr::memmem::find(&data[pos..], b"\r\n").map(|idx| pos + idx) else {
            return if data.len() - pos > 32 {
                ChunkedRequestParse::Invalid
            } else {
                ChunkedRequestParse::Incomplete
            };
        };
        if line_end == pos || line_end - pos > 24 {
            return ChunkedRequestParse::Invalid;
        }
        let line = std::str::from_utf8(&data[pos..line_end]).unwrap_or("");
        let size_text = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            return ChunkedRequestParse::Invalid;
        };
        pos = line_end + 2;
        if size == 0 {
            if data.len() < pos + 2 {
                return ChunkedRequestParse::Incomplete;
            }
            if data[pos..].starts_with(b"\r\n") {
                return ChunkedRequestParse::Complete {
                    body,
                    consumed: pos + 2,
                };
            }
            let Some(trailer_end) = memchr::memmem::find(&data[pos..], b"\r\n\r\n").map(|idx| pos + idx) else {
                return if data.len() - pos > 8192 {
                    ChunkedRequestParse::Invalid
                } else {
                    ChunkedRequestParse::Incomplete
                };
            };
            return ChunkedRequestParse::Complete {
                body,
                consumed: trailer_end + 4,
            };
        }
        if body.len().saturating_add(size) > 2 * 1024 * 1024 {
            return ChunkedRequestParse::Invalid;
        }
        let Some(end) = pos.checked_add(size) else {
            return ChunkedRequestParse::Invalid;
        };
        if data.len() < end + 2 {
            return ChunkedRequestParse::Incomplete;
        }
        if &data[end..end + 2] != b"\r\n" {
            return ChunkedRequestParse::Invalid;
        }
        body.extend_from_slice(&data[pos..end]);
        pos = end + 2;
    }
}

#[cfg(target_os = "macos")]
fn parse_http_request_progress(buf: &[u8]) -> HttpRequestParse {
    if buf.len() > 2 * 1024 * 1024 || !possible_http_api_prefix(buf) {
        return HttpRequestParse::Invalid;
    }
    let Some(header_end) = memchr::memmem::find(buf, b"\r\n\r\n").map(|pos| pos + 4) else {
        return if buf.len() <= 16 * 1024 { HttpRequestParse::Incomplete } else { HttpRequestParse::Invalid };
    };
    let Ok(head) = std::str::from_utf8(&buf[..header_end.saturating_sub(4)]) else {
        return HttpRequestParse::Invalid;
    };
    let mut lines = head.split("\r\n");
    let Some(request_line) = lines.next() else {
        return HttpRequestParse::Invalid;
    };
    let mut parts_iter = request_line.split_whitespace();
    let (Some(method), Some(target)) = (parts_iter.next(), parts_iter.next()) else {
        return HttpRequestParse::Invalid;
    };
    let method = method.to_ascii_uppercase();
    if parts_iter.next().is_none() || !method.bytes().all(|b| b.is_ascii_alphabetic()) || !target.starts_with("/api/") {
        return HttpRequestParse::Invalid;
    }
    let mut target_parts = target.splitn(2, '?');
    let target_no_query = target_parts.next().unwrap_or(target);
    let query = target_parts.next().unwrap_or_default().to_string();
    let Some(after_api) = target_no_query.strip_prefix("/api/") else {
        return HttpRequestParse::Invalid;
    };
    let path = if let Some(version) = after_api.strip_prefix('v') {
        let digits = version.chars().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 || version.as_bytes().get(digits) != Some(&b'/') {
            return HttpRequestParse::Invalid;
        }
        version[digits..].to_string()
    } else {
        format!("/{after_api}")
    };
    if path.starts_with("/auth") || path.starts_with("/oauth2") {
        return HttpRequestParse::Invalid;
    }
    let mut content_length = None;
    let mut chunked = false;
    let mut encoded = false;
    let mut multipart_boundary = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else { continue };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            content_length = value.parse::<usize>().ok();
        } else if name == "transfer-encoding" {
            chunked = true;
        } else if name == "content-encoding" {
            encoded = true;
        } else if name == "content-type" {
            let lower = value.to_ascii_lowercase();
            if lower.starts_with("multipart/form-data")
                && let Some(start) = lower.find("boundary=").map(|pos| pos + "boundary=".len())
            {
                let boundary = value[start..]
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .trim_matches('"');
                if !boundary.is_empty()
                    && boundary.len() <= 128
                    && boundary.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
                {
                    multipart_boundary = Some(boundary.to_string());
                }
            }
        }
    }
    if encoded || (chunked && content_length.is_some()) {
        return HttpRequestParse::Invalid;
    }
    let has_content_length = content_length.is_some();
    let (body_end, body) = if chunked {
        match parse_chunked_request_body(&buf[header_end..]) {
            ChunkedRequestParse::Incomplete => return HttpRequestParse::Incomplete,
            ChunkedRequestParse::Invalid => return HttpRequestParse::Invalid,
            ChunkedRequestParse::Complete { body, consumed } => {
                let Some(end) = header_end.checked_add(consumed) else {
                    return HttpRequestParse::Invalid;
                };
                (end, body)
            }
        }
    } else {
        let content_length = content_length.unwrap_or(0);
        if content_length > 2 * 1024 * 1024 {
            return HttpRequestParse::Invalid;
        }
        let Some(end) = header_end.checked_add(content_length) else {
            return HttpRequestParse::Invalid;
        };
        if end > buf.len() {
            return HttpRequestParse::Incomplete;
        }
        (end, buf[header_end..end].to_vec())
    };
    HttpRequestParse::Complete(HttpRequestParts {
        method,
        path,
        target: target.to_string(),
        query,
        header_end,
        total_len: body_end,
        body,
        has_content_length,
        multipart_boundary,
    })
}

#[cfg(target_os = "macos")]
fn multipart_payload_json_range(body: &[u8], boundary: &str) -> Option<(usize, usize)> {
    let delimiter = format!("--{boundary}").into_bytes();
    let mut pos = 0usize;
    while pos < body.len() {
        let rel = memchr::memmem::find(&body[pos..], &delimiter)?;
        let delimiter_at = pos + rel;
        let mut cursor = delimiter_at + delimiter.len();
        if body.get(cursor..cursor + 2) == Some(b"--") {
            return None;
        }
        if body.get(cursor..cursor + 2) != Some(b"\r\n") {
            return None;
        }
        cursor += 2;
        let header_rel = memchr::memmem::find(&body[cursor..], b"\r\n\r\n")?;
        let header_end = cursor + header_rel;
        let headers = std::str::from_utf8(&body[cursor..header_end]).ok()?;
        let content_start = header_end + 4;
        let next_rel = memchr::memmem::find(&body[content_start..], &delimiter)?;
        let next_delimiter = content_start + next_rel;
        let lower_headers = headers.to_ascii_lowercase();
        if lower_headers.contains("content-disposition:")
            && (lower_headers.contains("name=\"payload_json\"") || lower_headers.contains("name=payload_json"))
        {
            let content_end = if body.get(next_delimiter.saturating_sub(2)..next_delimiter) == Some(b"\r\n") {
                next_delimiter - 2
            } else {
                next_delimiter
            };
            return Some((content_start, content_end));
        }
        pos = next_delimiter;
    }
    None
}

#[cfg(target_os = "macos")]
fn replace_multipart_payload_json(body: &[u8], boundary: &str, replacement: &[u8]) -> Option<Vec<u8>> {
    let (start, end) = multipart_payload_json_range(body, boundary)?;
    let mut out = Vec::with_capacity(body.len() + replacement.len());
    out.extend_from_slice(&body[..start]);
    out.extend_from_slice(replacement);
    out.extend_from_slice(&body[end..]);
    Some(out)
}

#[cfg(target_os = "macos")]
fn parse_http_request(buf: &[u8]) -> Option<HttpRequestParts> {
    match parse_http_request_progress(buf) {
        HttpRequestParse::Complete(parts) => Some(parts),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn interaction_option_text(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(text) if !text.is_empty() => Some(text.clone()),
        serde_json::Value::Number(number) => Some(number.to_string()),
        serde_json::Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn flatten_interaction_options(
    options: &[serde_json::Value],
    words: &mut Vec<String>,
    candidates: &mut Vec<String>,
) {
    for option in options {
        let Some(name) = option.get("name").and_then(|value| value.as_str()) else {
            continue;
        };
        if name.len() <= 64 {
            words.push(name.to_string());
        }
        let kind = option.get("type").and_then(|value| value.as_u64()).unwrap_or(0);
        if matches!(kind, 1 | 2) {
            if let Some(children) = option.get("options").and_then(|value| value.as_array()) {
                flatten_interaction_options(children, words, candidates);
            }
            continue;
        }
        if let Some(value) = option.get("value").and_then(interaction_option_text) {
            if value.len() <= 1024 {
                candidates.push(value.clone());
                words.push(value);
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn interaction_command_event(body: &str) -> Option<serde_json::Value> {
    let interaction = serde_json::from_str::<serde_json::Value>(body).ok()?;
    if interaction.get("type").and_then(|value| value.as_u64()) != Some(2) {
        return None;
    }
    let data = interaction.get("data")?;
    let name = data.get("name").and_then(|value| value.as_str())?;
    if name.is_empty() || name.len() > 64 {
        return None;
    }
    let mut words = vec![format!("/{name}")];
    let mut candidates = vec![name.to_string()];
    if let Some(options) = data.get("options").and_then(|value| value.as_array()) {
        flatten_interaction_options(options, &mut words, &mut candidates);
    }
    let command = words.join(" ");
    candidates.insert(0, command.clone());
    candidates.dedup();
    Some(serde_json::json!({
        "source": "rest",
        "content": command,
        "candidates": candidates,
        "interaction": {
            "type": interaction.get("type").cloned().unwrap_or(serde_json::Value::Null),
            "applicationId": interaction.get("application_id").cloned().unwrap_or(serde_json::Value::Null),
            "commandId": data.get("id").cloned().unwrap_or(serde_json::Value::Null),
            "commandType": data.get("type").cloned().unwrap_or(serde_json::Value::Null),
            "name": name,
            "options": data.get("options").cloned().unwrap_or(serde_json::Value::Null),
        }
    }))
}

#[cfg(target_os = "macos")]
fn decode_base64_body(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    if text.len() > 4 * 1024 * 1024 {
        return None;
    }
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .ok()
        .filter(|body| body.len() <= 2 * 1024 * 1024)
}

#[cfg(target_os = "macos")]
fn valid_rewritten_method(method: &str) -> bool {
    matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE")
}

#[cfg(target_os = "macos")]
fn valid_rewritten_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && path.len() <= 2048
        && !path.bytes().any(|byte| byte.is_ascii_control() || byte == b' ')
        && !path.contains("/./")
        && !path.contains("/../")
        && !path.ends_with("/.")
        && !path.ends_with("/..")
        && !path.starts_with("/auth")
        && !path.starts_with("/oauth2")
}

#[cfg(target_os = "macos")]
fn valid_rewritten_query(query: &str) -> bool {
    query.len() <= 2048
        && !query.bytes().any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'?' || byte == b'#')
}

#[cfg(target_os = "macos")]
fn valid_request_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

#[cfg(target_os = "macos")]
fn valid_request_header_value(value: &str) -> bool {
    value.len() <= 8192 && !value.contains('\r') && !value.contains('\n')
}

#[cfg(target_os = "macos")]
fn forbidden_request_header(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "content-length"
            | "transfer-encoding"
            | "content-encoding"
            | "accept-encoding"
            | "connection"
            | "authorization"
            | "cookie"
            | "x-token"
    )
}

#[cfg(target_os = "macos")]
enum RequestHeaderEdit {
    Delete,
    Set(Vec<String>),
}

#[cfg(target_os = "macos")]
fn request_header_edits(modification: &serde_json::Value) -> Option<Vec<(String, String, RequestHeaderEdit)>> {
    let object = modification.get("headers")?.as_object()?;
    let mut edits = Vec::new();
    for (name, value) in object.iter().take(64) {
        if !valid_request_header_name(name) {
            return None;
        }
        let lower = name.to_ascii_lowercase();
        if forbidden_request_header(&lower)
            || edits.iter().any(|(existing, _, _): &(String, String, RequestHeaderEdit)| existing == &lower)
        {
            return None;
        }
        let edit = if value.is_null() {
            RequestHeaderEdit::Delete
        } else if let Some(text) = value.as_str() {
            if !valid_request_header_value(text) {
                return None;
            }
            RequestHeaderEdit::Set(vec![text.to_string()])
        } else if let Some(values) = value.as_array() {
            if values.len() > 8 {
                return None;
            }
            let mut strings = Vec::new();
            for item in values {
                let text = item.as_str()?;
                if !valid_request_header_value(text) {
                    return None;
                }
                strings.push(text.to_string());
            }
            RequestHeaderEdit::Set(strings)
        } else {
            return None;
        };
        edits.push((lower, name.clone(), edit));
    }
    Some(edits)
}

#[cfg(target_os = "macos")]
fn rewritten_request_target<'a>(
    parts: &'a HttpRequestParts,
    method: &'a str,
    path: &'a str,
    query: &'a str,
) -> Option<(String, String)> {
    if !valid_rewritten_method(method) || !valid_rewritten_path(path) || !valid_rewritten_query(query) {
        return None;
    }
    if path == parts.path && query == parts.query {
        return Some((method.to_string(), parts.target.clone()));
    }
    let without_query = parts.target.splitn(2, '?').next().unwrap_or(parts.target.as_str());
    let api_prefix = without_query.strip_suffix(&parts.path)?;
    let mut target = String::with_capacity(api_prefix.len() + path.len() + query.len() + 1);
    target.push_str(api_prefix);
    target.push_str(path);
    if !query.is_empty() {
        target.push('?');
        target.push_str(query);
    }
    if target.len() > 4096 {
        return None;
    }
    Some((method.to_string(), target))
}

#[cfg(all(test, target_os = "macos"))]
fn rebuild_http_request(buf: &[u8], parts: &HttpRequestParts, body: &[u8]) -> Vec<u8> {
    rebuild_http_request_mutated(buf, parts, body, &serde_json::Value::Null)
        .unwrap_or_else(|| buf.to_vec())
}

#[cfg(target_os = "macos")]
fn rebuild_http_request_mutated(
    buf: &[u8],
    parts: &HttpRequestParts,
    body: &[u8],
    modification: &serde_json::Value,
) -> Option<Vec<u8>> {
    let method = modification
        .get("method")
        .and_then(|value| value.as_str())
        .unwrap_or(parts.method.as_str())
        .to_ascii_uppercase();
    let path = modification
        .get("path")
        .and_then(|value| value.as_str())
        .unwrap_or(parts.path.as_str());
    let query = modification
        .get("query")
        .and_then(|value| value.as_str())
        .unwrap_or(parts.query.as_str());
    let (method, target) = rewritten_request_target(parts, &method, path, query)?;
    let header_edits = if modification.get("headers").is_some() {
        request_header_edits(modification)?
    } else {
        Vec::new()
    };
    if parts.multipart_boundary.is_some()
        && header_edits.iter().any(|(lower, _, _)| lower == "content-type")
    {
        return None;
    }

    let head_len = parts.header_end.saturating_sub(4);
    let head = std::str::from_utf8(&buf[..head_len]).unwrap_or("");
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let protocol = request_line.split_whitespace().nth(2).unwrap_or("HTTP/1.1");
    if !protocol.starts_with("HTTP/") {
        return None;
    }
    let mut out = Vec::with_capacity(buf.len() + body.len() + 1024);
    out.extend_from_slice(format!("{method} {target} {protocol}").as_bytes());
    let mut wrote_length = false;
    let mut handled_edits = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((raw_name, _)) = line.split_once(':') else {
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(line.as_bytes());
            continue;
        };
        let original_name = raw_name.trim();
        let lower_name = original_name.to_ascii_lowercase();
        if lower_name == "transfer-encoding" {
            continue;
        }
        if lower_name == "content-length" {
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(format!("Content-Length: {}", body.len()).as_bytes());
            wrote_length = true;
            continue;
        }
        if handled_edits.iter().any(|handled| handled == &lower_name) {
            continue;
        }
        if let Some((_, _, edit)) = header_edits.iter().find(|(lower, _, _)| lower == &lower_name) {
            handled_edits.push(lower_name.clone());
            if let RequestHeaderEdit::Set(values) = edit {
                for value in values {
                    out.extend_from_slice(b"\r\n");
                    out.extend_from_slice(format!("{original_name}: {value}").as_bytes());
                }
            }
            continue;
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(line.as_bytes());
    }
    for (lower, name, edit) in &header_edits {
        if handled_edits.iter().any(|handled| handled == lower) {
            continue;
        }
        if let RequestHeaderEdit::Set(values) = edit {
            for value in values {
                out.extend_from_slice(b"\r\n");
                out.extend_from_slice(format!("{name}: {value}").as_bytes());
            }
        }
    }
    if !parts.has_content_length && !wrote_length && !body.is_empty() {
        out.extend_from_slice(format!("\r\nContent-Length: {}", body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    out.extend_from_slice(&buf[parts.total_len..]);
    if out.len() > 4 * 1024 * 1024 {
        return None;
    }
    Some(out)
}


#[cfg(target_os = "macos")]
#[repr(C)]
struct RawIoSlice {
    ptr: usize,
    len: usize,
}

#[cfg(target_os = "macos")]
fn flatten_io_slices(ptr: usize, len: usize) -> Option<Vec<u8>> {
    if ptr == 0 || len == 0 || len > 64 {
        return None;
    }
    // SAFETY: rustls passes a live slice of IoSlice entries for the duration
    // of write_vectored. On Unix Rust IoSlice is a transparent wrapper around
    // libc::iovec, whose layout is pointer followed by length on aarch64.
    let slices = unsafe { std::slice::from_raw_parts(ptr as *const RawIoSlice, len) };
    let total = slices.iter().try_fold(0usize, |acc, slice| acc.checked_add(slice.len))?;
    if total > 2 * 1024 * 1024 {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    for slice in slices {
        if slice.ptr == 0 && slice.len != 0 {
            return None;
        }
        // SAFETY: every IoSlice element points to a live plaintext byte range
        // supplied by the caller for this write call.
        unsafe { out.extend_from_slice(std::slice::from_raw_parts(slice.ptr as *const u8, slice.len)) };
    }
    Some(out)
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
enum OutgoingAction {
    Pass,
    Consume(usize),
    Drop(usize),
    Modify(Vec<u8>),
    Respond { consume: usize, response: Vec<u8> },
}

#[cfg(target_os = "macos")]
fn outgoing_plaintext_action_unbuffered(conn: usize, buf: &[u8]) -> OutgoingAction {
    if buf.is_empty() || buf.len() > 2 * 1024 * 1024
        || OUTGOING_DEPTH.load(std::sync::atomic::Ordering::Acquire) != 0
    {
        return OutgoingAction::Pass;
    }
    let Some(handle) = RUNTIME.get() else {
        return OutgoingAction::Pass;
    };

    if let Some(frame) = parse_outgoing_frame(buf) {
        if !frame.fin || frame.opcode != 0x1 {
            return OutgoingAction::Pass;
        }
        let payload = unmask_frame_payload(&frame, buf);
        // Never expose authentication payloads. Identify and Resume carry
        // tokens and session secrets, so they pass through before plugin code
        // at both the raw frame and the typed payload level.
        let op = serde_json::from_slice::<serde_json::Value>(&payload)
            .ok()
            .and_then(|json| json.get("op").and_then(|v| v.as_u64()));
        let Some(op) = op else {
            return OutgoingAction::Pass;
        };
        if op == 2 || op == 6 || op > u32::MAX as u64 {
            return OutgoingAction::Pass;
        }

        let mut current = payload;
        let original_len = current.len();
        let mut frame_modified = false;
        if handle.has_subscription("gateway-send:frame") {
            let frame_text = String::from_utf8_lossy(&current).into_owned();
            OUTGOING_DEPTH.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            let action = handle.dispatch(
                "gateway-send:frame".to_string(),
                serde_json::json!({ "frame": frame_text }),
            );
            OUTGOING_DEPTH.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            match action {
                Ok(HookAction::Drop) => return OutgoingAction::Drop(frame.total_len),
                Ok(HookAction::Modify { payload }) => {
                    if let Some(next) = payload.get("frame").and_then(|v| v.as_str()) {
                        current = next.as_bytes().to_vec();
                        frame_modified = true;
                    }
                }
                _ => {}
            }
        }

        let topic = format!("gateway-send:{op}");
        if !handle.has_subscription(&topic) {
            if !frame_modified && current.len() == original_len {
                return OutgoingAction::Pass;
            }
            return OutgoingAction::Modify(rebuild_frame(
                &frame,
                &current,
                &buf[frame.total_len..],
            ));
        }
        let rebuilt = || {
            rebuild_frame(&frame, &current, &buf[frame.total_len..])
        };
        let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(&current) else {
            return if frame_modified {
                OutgoingAction::Modify(rebuilt())
            } else {
                OutgoingAction::Pass
            };
        };
        let Some(object) = json.as_object_mut() else {
            return if frame_modified {
                OutgoingAction::Modify(rebuilt())
            } else {
                OutgoingAction::Pass
            };
        };
        let data = object.get("d").cloned().unwrap_or(serde_json::Value::Null);
        OUTGOING_DEPTH.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let action = handle.dispatch(topic, data);
        OUTGOING_DEPTH.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        return match action {
            Ok(HookAction::Drop) => OutgoingAction::Drop(frame.total_len),
            Ok(HookAction::Modify { payload }) => {
                object.insert("d".to_string(), payload);
                match serde_json::to_vec(&json) {
                    Ok(next) => OutgoingAction::Modify(rebuild_frame(
                        &frame,
                        &next,
                        &buf[frame.total_len..],
                    )),
                    Err(_) => OutgoingAction::Pass,
                }
            }
            _ => {
                if !frame_modified {
                    OutgoingAction::Pass
                } else {
                    OutgoingAction::Modify(rebuild_frame(
                        &frame,
                        &current,
                        &buf[frame.total_len..],
                    ))
                }
            }
        };
    }

    let Some(parts) = parse_http_request(buf) else {
        return OutgoingAction::Pass;
    };
    let topic = format!(
        "discord-request:{}:{}",
        parts.method.to_ascii_lowercase(),
        parts.path
    );
    let body_bytes = parts.body.as_slice();
    let multipart = parts
        .multipart_boundary
        .as_deref()
        .and_then(|boundary| multipart_payload_json_range(body_bytes, boundary));
    let body_source = if let Some((start, end)) = multipart {
        &body_bytes[start..end]
    } else {
        body_bytes
    };
    let body_text = std::str::from_utf8(body_source).ok();

    if parts.method == "POST"
        && parts.path == "/interactions"
        && handle.has_subscription("commands:invoke")
        && let Some(event) = body_text.and_then(interaction_command_event)
    {
        OUTGOING_DEPTH.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let command_action = handle.dispatch("commands:invoke".to_string(), event);
        OUTGOING_DEPTH.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        if matches!(command_action, Ok(HookAction::Drop)) {
            return OutgoingAction::Drop(parts.total_len);
        }
    }

    if !handle.has_subscription(&topic) {
        crate::macos_rest_incoming::record_request_context(
            conn,
            &parts.method,
            &parts.path,
            &parts.target,
            &parts.query,
        );
        return OutgoingAction::Pass;
    }
    use base64::Engine;
    let body = String::from_utf8_lossy(body_source).into_owned();
    let mut payload = serde_json::json!({
        "method": parts.method,
        "path": parts.path,
        "target": parts.target,
        "query": parts.query,
        "body": body,
        "multipart": multipart.is_some(),
    });
    if body_text.is_none()
        && !body_source.is_empty()
        && let Some(object) = payload.as_object_mut()
    {
        object.insert(
            "bodyBase64".to_string(),
            serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(body_source)),
        );
    }
    OUTGOING_DEPTH.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    let action = handle.dispatch(topic, payload);
    OUTGOING_DEPTH.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    let record_context = |conn: usize, parts: &HttpRequestParts| {
        crate::macos_rest_incoming::record_request_context(
            conn,
            &parts.method,
            &parts.path,
            &parts.target,
            &parts.query,
        );
    };
    match action {
        Ok(HookAction::Drop) => OutgoingAction::Drop(parts.total_len),
        Ok(HookAction::Modify { payload }) => {
            if let Some(response_definition) = payload.get("response") {
                return crate::macos_rest_incoming::build_synthetic_response(
                    &parts.method,
                    response_definition,
                )
                .map(|response| {
                    record_context(conn, &parts);
                    OutgoingAction::Respond {
                        consume: parts.total_len,
                        response,
                    }
                })
                .unwrap_or_else(|| {
                    record_context(conn, &parts);
                    OutgoingAction::Pass
                });
            }
            let replacement = if let Some(body) = payload.as_str() {
                Some(Some(body.as_bytes().to_vec()))
            } else if let Some(text) = payload.get("bodyBase64").and_then(|value| value.as_str()) {
                Some(decode_base64_body(text))
            } else {
                payload
                    .get("body")
                    .and_then(|value| value.as_str())
                    .map(|body| Some(body.as_bytes().to_vec()))
            };
            let next_body = match replacement {
                Some(Some(body)) => {
                    if let Some(boundary) = parts.multipart_boundary.as_deref() {
                        replace_multipart_payload_json(body_bytes, boundary, &body)
                            .unwrap_or_else(|| body_bytes.to_vec())
                    } else {
                        body
                    }
                }
                Some(None) => {
                    record_context(conn, &parts);
                    return OutgoingAction::Pass;
                }
                None => body_bytes.to_vec(),
            };
            let rewritten = rebuild_http_request_mutated(buf, &parts, &next_body, &payload)
                .and_then(|bytes| parse_http_request(&bytes).map(|next_parts| (bytes, next_parts)));
            if let Some((rewritten, next_parts)) = rewritten {
                record_context(conn, &next_parts);
                OutgoingAction::Modify(rewritten)
            } else {
                record_context(conn, &parts);
                OutgoingAction::Pass
            }
        }
        _ => {
            record_context(conn, &parts);
            OutgoingAction::Pass
        }
    }
}

#[cfg(target_os = "macos")]
struct PendingOutgoingRequest {
    bytes: Vec<u8>,
    created: std::time::Instant,
}

#[cfg(target_os = "macos")]
static PENDING_OUTGOING_REQUESTS: std::sync::LazyLock<Mutex<HashMap<usize, PendingOutgoingRequest>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(target_os = "macos")]
fn outgoing_plaintext_action(conn: usize, buf: &[u8]) -> OutgoingAction {
    const MAX_PENDING: usize = 2 * 1024 * 1024;
    if buf.is_empty() || buf.len() > MAX_PENDING {
        return OutgoingAction::Pass;
    }

    let mut combined = None::<Vec<u8>>;
    let mut should_buffer = false;
    if let Ok(mut pending) = PENDING_OUTGOING_REQUESTS.lock() {
        let cutoff = std::time::Instant::now() - std::time::Duration::from_secs(4);
        let stale: Vec<usize> = pending
            .iter()
            .filter_map(|(conn, item)| (item.created < cutoff).then_some(*conn))
            .collect();
        for conn in stale {
            pending.remove(&conn);
        }

        if let Some(item) = pending.get_mut(&conn) {
            if item.bytes.len().saturating_add(buf.len()) > MAX_PENDING {
                let mut bytes = std::mem::take(&mut item.bytes);
                bytes.extend_from_slice(buf);
                pending.remove(&conn);
                return OutgoingAction::Modify(bytes);
            }
            item.bytes.extend_from_slice(buf);
            let bytes = item.bytes.clone();
            match parse_http_request_progress(&bytes) {
                HttpRequestParse::Incomplete => should_buffer = true,
                _ => {
                    pending.remove(&conn);
                    combined = Some(bytes);
                }
            }
        } else if matches!(parse_http_request_progress(buf), HttpRequestParse::Incomplete) {
            pending.insert(
                conn,
                PendingOutgoingRequest {
                    bytes: buf.to_vec(),
                    created: std::time::Instant::now(),
                },
            );
            should_buffer = true;
        }
    }
    if should_buffer {
        return OutgoingAction::Consume(buf.len());
    }

    let Some(combined) = combined else {
        return outgoing_plaintext_action_unbuffered(conn, buf);
    };
    let prior_len = combined.len().saturating_sub(buf.len());
    match outgoing_plaintext_action_unbuffered(conn, &combined) {
        // Earlier fragments were already reported as consumed. Replaying the
        // combined unchanged bytes is therefore required even when the hook
        // decision is pass.
        OutgoingAction::Pass | OutgoingAction::Consume(_) => OutgoingAction::Modify(combined),
        OutgoingAction::Drop(total) => OutgoingAction::Drop(total.saturating_sub(prior_len).min(buf.len())),
        OutgoingAction::Modify(bytes) => OutgoingAction::Modify(bytes),
        OutgoingAction::Respond { consume, response } => OutgoingAction::Respond {
            consume: consume.saturating_sub(prior_len).min(buf.len()),
            response,
        },
    }
}

#[cfg(target_os = "macos")]
fn outgoing_detour_inner(conn: usize, buf_ptr: usize, buf_len: usize) -> OutgoingAction {
    if buf_ptr == 0 || buf_len == 0 {
        return OutgoingAction::Pass;
    }
    // SAFETY: rustls passes a live plaintext byte slice for the duration of
    // the write call. The buffer is only read here.
    let buf = unsafe { std::slice::from_raw_parts(buf_ptr as *const u8, buf_len) };
    outgoing_plaintext_action(conn, buf)
}

#[cfg(target_os = "macos")]
unsafe fn write_all_plaintext(
    original: PlaintextWrite,
    conn: usize,
    buf: &[u8],
    report_len: usize,
) -> WriteResult {
    // Consume the replacement completely inside this call. rustls may
    // fragment large plaintext writes; returning the original input length is
    // correct because the replacement is the complete transport encoding of
    // that input.
    let mut pos = 0usize;
    while pos < buf.len() {
        let result = unsafe { original(conn, buf.as_ptr().add(pos) as usize, buf.len() - pos) };
        if result.tag != 0 {
            return result;
        }
        if result.value == 0 || result.value > buf.len() - pos {
            return WriteResult { tag: 0, value: report_len };
        }
        pos += result.value;
    }
    WriteResult { tag: 0, value: report_len }
}

#[cfg(target_os = "macos")]
unsafe extern "C" fn outgoing_detour(conn: usize, buf_ptr: usize, buf_len: usize) -> WriteResult {
    let action = catch_unwind(AssertUnwindSafe(|| outgoing_detour_inner(conn, buf_ptr, buf_len)))
        .unwrap_or(OutgoingAction::Pass);
    if let OutgoingAction::Respond { consume, response } = &action
        && unsafe { crate::macos_rest_incoming::append_plaintext(conn, response) }
    {
        return WriteResult { tag: 0, value: *consume };
    }
    if let OutgoingAction::Consume(consumed) | OutgoingAction::Drop(consumed) = action {
        return WriteResult { tag: 0, value: consumed };
    }
    let Some(&original) = OUTGOING_WRITE_ORIGINAL.get() else {
        return WriteResult { tag: 0, value: buf_len };
    };
    // SAFETY: the trampoline preserves the original rustls PlaintextSink::write
    // implementation and ABI. Replacement buffers live for the whole call.
    let original: PlaintextWrite = unsafe { std::mem::transmute(original) };
    match &action {
        OutgoingAction::Modify(buf) => unsafe { write_all_plaintext(original, conn, buf, buf_len) },
        _ => unsafe { original(conn, buf_ptr, buf_len) },
    }
}

#[cfg(target_os = "macos")]
unsafe extern "C" fn outgoing_vectored_detour(conn: usize, vec_ptr: usize, vec_len: usize) -> WriteResult {
    let flattened = catch_unwind(AssertUnwindSafe(|| flatten_io_slices(vec_ptr, vec_len)))
        .ok()
        .flatten();
    let action = flattened
        .as_deref()
        .map(|buf| outgoing_plaintext_action(conn, buf))
        .unwrap_or(OutgoingAction::Pass);
    if let OutgoingAction::Respond { consume, response } = &action
        && unsafe { crate::macos_rest_incoming::append_plaintext(conn, response) }
    {
        return WriteResult { tag: 0, value: *consume };
    }
    if let OutgoingAction::Consume(consumed) | OutgoingAction::Drop(consumed) = action {
        return WriteResult { tag: 0, value: consumed };
    }
    let Some(&original_vectored) = OUTGOING_VECTORED_ORIGINAL.get() else {
        return WriteResult { tag: 0, value: 0 };
    };
    // SAFETY: the trampoline preserves the original write_vectored ABI.
    let original_vectored: PlaintextWrite = unsafe { std::mem::transmute(original_vectored) };
    match &action {
        OutgoingAction::Modify(buf) => {
            let Some(&original_write) = OUTGOING_WRITE_ORIGINAL.get() else {
                return unsafe { original_vectored(conn, vec_ptr, vec_len) };
            };
            // SAFETY: write and write_vectored are methods on the same rustls
            // connection object; the scalar write is a valid way to consume a
            // flattened replacement.
            let original_write: PlaintextWrite = unsafe { std::mem::transmute(original_write) };
            let report_len = flattened.as_ref().map(|buf| buf.len()).unwrap_or(0);
            unsafe { write_all_plaintext(original_write, conn, buf, report_len) }
        }
        _ => unsafe { original_vectored(conn, vec_ptr, vec_len) },
    }
}

#[cfg(target_os = "macos")]
pub(crate) unsafe fn branch_trampoline(target: usize) -> Option<usize> {
    let mut original_prologue = [0u8; 16];
    // SAFETY: the scanner only returns executable text addresses in this process.
    unsafe {
        std::ptr::copy_nonoverlapping(
            target as *const u8,
            original_prologue.as_mut_ptr(),
            original_prologue.len(),
        )
    };
    let mut trampoline = Vec::with_capacity(32);
    trampoline.extend_from_slice(&original_prologue);
    trampoline.extend_from_slice(&absolute_branch(target + 16));
    unsafe { crate::macos_mem::alloc_exec(&trampoline) }
}

#[cfg(target_os = "macos")]
pub(crate) unsafe fn patch_branch_hook(target: usize, detour: usize) -> bool {
    let patch = absolute_branch(detour);
    unsafe { crate::macos_mem::patch_text(target, &patch) }
}

#[cfg(target_os = "macos")]
unsafe fn install_outgoing_gateway(image: &ProcImage) -> Option<String> {
    let vtable = find_outgoing_plaintext_vtable(image)?;
    // Build both trampolines before patching either entry point. Otherwise a
    // failed second allocation could leave the first detour installed without
    // its original-function pointer.
    let write_trampoline = unsafe { branch_trampoline(vtable.write) }?;
    let vectored_trampoline = unsafe { branch_trampoline(vtable.vectored) }?;
    if !unsafe { patch_branch_hook(vtable.write, outgoing_detour as *const () as usize) } {
        return None;
    }
    let _ = OUTGOING_WRITE_ORIGINAL.set(write_trampoline);
    if !unsafe { patch_branch_hook(vtable.vectored, outgoing_vectored_detour as *const () as usize) } {
        return Some(format!(
            "[gateway] hooked macOS plaintext websocket write at {:#x}; vectored REST seam unwritable",
            vtable.write
        ));
    }
    let _ = OUTGOING_VECTORED_ORIGINAL.set(vectored_trampoline);
    Some(format!(
        "[gateway] hooked macOS plaintext websocket/REST writes at {:#x}/{:#x}",
        vtable.write, vtable.vectored
    ))
}

pub fn install() -> String {
    let Some(image) = collect_image() else {
        return "[gateway] process image not readable".into();
    };
    #[cfg(target_os = "macos")]
    {
        let http1 = unsafe { crate::macos_http1::install(&image) };
        let central = unsafe { install_central_dispatch(&image) };
        let outgoing = unsafe { install_outgoing_gateway(&image) };
        let incoming = unsafe { crate::macos_rest_incoming::install(&image) };
        let mut lines = Vec::new();
        if let Some(line) = http1 {
            lines.push(line);
        } else {
            lines.push("[gateway] rustls ALPN HTTP/1.1 patch not found".to_string());
        }
        match central {
            Some(line) => lines.push(line),
            None => lines.push("[gateway] central dispatch seam not found".to_string()),
        }
        match outgoing {
            Some(line) => lines.push(line),
            None => lines.push("[gateway] plaintext websocket write seam not found".to_string()),
        }
        if let Some(line) = incoming {
            lines.push(line);
        } else {
            lines.push("[gateway] plaintext REST response seam not found".to_string());
        }
        lines.join("\n")
    }
    #[cfg(not(target_os = "macos"))]
    {
        install_registry(&image)
    }
}

#[cfg(not(target_os = "macos"))]
/// Windows-only: true when `len` bytes at `p` are committed readable memory.
/// Handlers swapped into registry slots can be invoked with non-event
/// arguments when a slot was misidentified; dereferencing those pointers
/// kills the client, so the detour validates before reading.
#[cfg(windows)]
unsafe fn ptr_readable(p: usize, len: usize) -> bool {
    use windows_sys::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_NOACCESS, PAGE_GUARD,
    };
    if p < 0x1_0000 || len == 0 || p.checked_add(len).is_none() {
        return false;
    }
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let got = unsafe {
        VirtualQuery(
            p as *const core::ffi::c_void,
            &mut mbi,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if got == 0 {
        return false;
    }
    if mbi.State != MEM_COMMIT || mbi.Protect == PAGE_NOACCESS || mbi.Protect == PAGE_GUARD {
        return false;
    }
    // `mbi` covers the region holding `p`; require the whole range inside.
    let end = mbi.BaseAddress as usize + mbi.RegionSize;
    p + len <= end
}

#[cfg(not(windows))]
unsafe fn ptr_readable(_p: usize, _len: usize) -> bool {
    true
}

unsafe fn read_str(raw: RawStr) -> Option<Vec<u8>> {
    if raw.ptr.is_null() || raw.len == 0 || raw.len > 1 << 20 {
        return None;
    }
    if !unsafe { ptr_readable(raw.ptr as usize, raw.len) } {
        return None;
    }
    // SAFETY: the host passes a live event for the duration of the call.
    Some(unsafe { std::slice::from_raw_parts(raw.ptr, raw.len) }.to_vec())
}

fn topic_name(name: &str) -> String {
    format!("gateway:{}", name.to_ascii_lowercase())
}

#[cfg(not(target_os = "macos"))]
fn trace_event_memory(event: *const GatewayEvent, calls: u64) {
    static TRACE: OnceLock<bool> = OnceLock::new();
    if !*TRACE
        .get_or_init(|| std::env::var("PHOENIX_MOD_GATEWAY_TRACE").ok().as_deref() == Some("1"))
    {
        return;
    }
    let mut line = format!("call {calls}");
    for off in [0usize, 8, 16, 24, 32, 40, 48, 56] {
        let value =
            unsafe { std::ptr::read_volatile((event as *const u8).add(off) as *const usize) };
        line.push_str(&format!(" +{off}:{value:#x}"));
    }
    for base in [0usize, 16] {
        let ptr =
            unsafe { std::ptr::read_volatile((event as *const u8).add(base) as *const usize) };
        let len =
            unsafe { std::ptr::read_volatile((event as *const u8).add(base + 8) as *const usize) };
        if ptr != 0 && len > 0 && len <= 128 {
            let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
            line.push_str(&format!(" [{base}]={}", String::from_utf8_lossy(bytes)));
        }
    }
    line.push('\n');
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("/tmp/phoenix-gateway-events.txt")
    {
        use std::io::Write;
        let _ = file.write_all(line.as_bytes());
    }
}

#[cfg(not(target_os = "macos"))]
fn gw_diag(msg: &str) {
    use std::io::Write;
    static ENABLED: OnceLock<bool> = OnceLock::new();
    if !*ENABLED.get_or_init(|| std::env::var("PHOENIX_GW_DIAG").ok().as_deref() == Some("1")) {
        return;
    }
    let path = phoenix_plugin_runtime::config::default_config_root().join("gw-diag.log");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", msg);
    }
}

/// Slot-indexed inner body: every swapped registry entry invokes a distinct
/// thunk that carries its own index, so a failure path can forward the call
/// to the slot's real handler instead of dropping it. Dropping kills the
/// client two ways: the caller loses an event it expects handled, and when
/// the slot's actual ABI differs from the assumed one, fabricating our own
/// 96-byte result corrupts whatever the caller left in the out-pointer slot.
#[cfg(not(target_os = "macos"))]
fn detour_inner(
    store: *mut c_void,
    event: *const GatewayEvent,
    ctx: *mut c_void,
    index: usize,
) -> HandlerResult {
    gw_diag("detour entry");
    LAST_CALL[0].store(store as usize, std::sync::atomic::Ordering::Relaxed);
    LAST_CALL[1].store(ctx as usize, std::sync::atomic::Ordering::Relaxed);
    let calls = DETOUR_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    trace_event_memory(event, calls);
    static TRACE: OnceLock<bool> = OnceLock::new();
    if *TRACE
        .get_or_init(|| std::env::var("PHOENIX_MOD_GATEWAY_TRACE").ok().as_deref() == Some("1"))
        && let Some(handle) = RUNTIME.get()
    {
        let _ = handle.dispatch(
            "gateway:_detour".to_string(),
            serde_json::json!({ "calls": calls }),
        );
    }
    let Some(hooked) = HOOKED.get() else {
        return HandlerResult::OK;
    };
    let original = hooked.originals[index];
    macro_rules! forward {
        ($why:expr) => {{
            gw_diag($why);
            return unsafe { original(store, event, ctx) };
        }};
    }
    if index >= hooked.originals.len() {
        return HandlerResult::OK;
    }
    if event.is_null() || !unsafe { ptr_readable(event as usize, 32) } {
        forward!("wild event pointer — forwarding raw");
    }
    // SAFETY: validated readable above; the host passes a live event for the
    // duration of the call when the slot ABI matches.
    let ev = unsafe { &*event };
    let Some(name_bytes) = (unsafe { read_str(ev.name) }) else {
        forward!("unreadable event name — forwarding raw");
    };
    let Ok(name) = std::str::from_utf8(&name_bytes) else {
        forward!("bad name utf8 — forwarding raw");
    };
    // Event names are SCREAMING_SNAKE; anything else means this slot's
    // second argument is not a GatewayEvent — misidentified registry entry.
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        forward!("implausible event name — forwarding raw");
    }
    if hooked.by_name.get(name) != Some(&index) {
        forward!("slot/name mismatch — forwarding raw");
    }
    gw_diag(&format!("calling original for {name} orig={:?}", original as *const c_void));
    let call = |ev: *const GatewayEvent| unsafe { original(store, ev, ctx) };

    let Some(handle) = RUNTIME.get() else {
        return call(event);
    };
    let Some(data) = (unsafe { read_str(ev.data) }) else {
        return call(event);
    };
    let before_topic = topic_name(name);
    let after_topic = format!("gateway-after:{}", name.to_ascii_lowercase());
    let before_interested = handle.has_subscription(&before_topic);
    let after_interested = handle.has_subscription(&after_topic);
    if !before_interested && !after_interested {
        return call(event);
    }
    let payload: serde_json::Value =
        serde_json::from_slice(&data).unwrap_or(serde_json::Value::Null);
    gw_diag(&format!("dispatching before={before_topic}"));
    let (result, final_payload) = match handle.dispatch(before_topic, payload.clone()) {
        Ok(HookAction::Drop) => return HandlerResult::OK,
        Ok(HookAction::Modify { payload }) => {
            let Ok(json) = serde_json::to_string(&payload) else {
                return call(event);
            };
            let mut replaced = *ev;
            replaced.data = RawStr {
                ptr: json.as_ptr(),
                len: json.len(),
            };
            (call(&raw const replaced), payload)
        }
        _ => (call(event), payload),
    };
    if after_interested {
        let _ = handle.dispatch(
            after_topic,
            serde_json::json!({ "payload": final_payload, "ok": result.is_ok() }),
        );
    }
    // Drain deferred local injections here — post-dispatch, the same position
    // where afterCreate-handler injections proved safe for months. Injecting
    // from foreign threads (scheduler tick, console eval) corrupted client
    // state and killed the process silently — verified live twice.
    for (pending_name, pending_payload) in phoenix_plugin_runtime::messages::drain_pending_injections() {
        if hooked.by_name.contains_key(pending_name.as_str()) {
            inject_gateway_event(&pending_name, &pending_payload.to_string());
        } else {
            phoenix_plugin_runtime::messages::requeue_injection(pending_name, pending_payload);
        }
    }
    result
}

/// Const-generic per-slot detour: `detour_at::<I>` is a distinct entry point
/// for registry slot I, so failure paths forward to *that slot's* original
/// handler with the untouched argument triple. Registry walks have yielded up
/// to 71 entries; 96 slots leave headroom for client updates.
#[cfg(not(target_os = "macos"))]
unsafe extern "C" fn detour_at<const I: usize>(
    store: *mut c_void,
    event: *const GatewayEvent,
    ctx: *mut c_void,
) -> HandlerResult {
    match catch_unwind(AssertUnwindSafe(|| detour_inner(store, event, ctx, I))) {
        Ok(result) => result,
        Err(_) => {
            // Last-resort pass-through: replay this slot's original.
            let Some(hooked) = HOOKED.get() else {
                return HandlerResult::OK;
            };
            if I < hooked.originals.len() {
                unsafe { hooked.originals[I](store, event, ctx) }
            } else {
                HandlerResult::OK
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
macro_rules! detour_entries {
    ($($i:literal),*) => {
        [ $( detour_at::<$i> as DetourFn ),* ]
    };
}

#[cfg(not(target_os = "macos"))]
type DetourFn = unsafe extern "C" fn(*mut c_void, *const GatewayEvent, *mut c_void) -> HandlerResult;

static DETOUR_TABLE: [DetourFn; 96] = detour_entries![
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
    24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45,
    46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67,
    68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89,
    90, 91, 92, 93, 94, 95
];

pub fn install_logged() -> String {
    match catch_unwind(install) {
        Ok(log) => log,
        Err(_) => "[gateway] panic caught during registry install".into(),
    }
}


/// Injects a fabricated inbound gateway event: invokes the client's own
/// registered handler with a synthesized {name, payload} event, reusing the
/// store/ctx pointers captured from the last live dispatch. Registered with
/// the plugin runtime as the event injector backing `phoenix.gateway.emit`.
#[cfg(not(target_os = "macos"))]
pub fn inject_gateway_event(name: &str, payload_json: &str) -> bool {
    let Some(hooked) = HOOKED.get() else {
        return false;
    };
    let Some(&index) = hooked.by_name.get(name) else {
        return false;
    };
    let store = LAST_CALL[0].load(std::sync::atomic::Ordering::Relaxed);
    let ctx = LAST_CALL[1].load(std::sync::atomic::Ordering::Relaxed);
    if store == 0 || ctx == 0 {
        return false; // no live dispatch observed yet; cannot fabricate ctx
    }
    let handler = hooked.originals[index];
    let name_b = name.as_bytes();
    let data_b = payload_json.as_bytes();
    let event = GatewayEvent {
        name: RawStr {
            ptr: name_b.as_ptr(),
            len: name_b.len(),
        },
        data: RawStr {
            ptr: data_b.as_ptr(),
            len: data_b.len(),
        },
        rest: [0; phoenix_gateway::REST_WORDS],
    };
    let result = catch_unwind(AssertUnwindSafe(|| unsafe {
        handler(store as *mut c_void, &event as *const GatewayEvent, ctx as *mut c_void)
    }));
    result.map(|r| r.is_ok()).unwrap_or(false)
}

#[cfg(not(target_os = "macos"))]
pub fn attach_injector() {
    phoenix_plugin_runtime::set_event_injector(std::sync::Arc::new(
        |name: &str, payload: &str| inject_gateway_event(name, payload),
    ));
}

#[cfg(target_os = "macos")]
pub fn attach_injector() {}


#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    fn wire_frame(payload: &[u8]) -> Vec<u8> {
        let frame = OutgoingFrame {
            fin: true,
            opcode: 1,
            mask: [7, 8, 9, 10],
            header_len: 6,
            total_len: 6 + payload.len(),
        };
        rebuild_frame(&frame, payload, b"")
    }

    #[test]
    fn outgoing_frame_topic_reaches_plugins_and_rewrites_wire() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-loader-frame-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("frame-wire");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"frame-wire","name":"frame-wire","version":"1.0.0","entry":"index.js","permissions":["gateway-send"]}"#,
        )
        .unwrap();
        std::fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.gatewaySend.onSend((event) => {
                if (event.frame.includes("blocked")) return { action: "drop" };
                if (event.frame.includes("rewrite-me")) {
                    return { action: "modify", frame: event.frame.replace("rewrite-me", "rewritten") };
                }
            });
            "#,
        )
        .unwrap();
        let handle = phoenix_plugin_runtime::RuntimeHandle::spawn(dir.clone(), None).unwrap();
        let _ = RUNTIME.set(handle);
        for _ in 0..100 {
            if RUNTIME
                .get()
                .map(|h| h.has_subscription("gateway-send:frame"))
                .unwrap_or(false)
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(RUNTIME
            .get()
            .map(|h| h.has_subscription("gateway-send:frame"))
            .unwrap_or(false));

        let normal = wire_frame(br#"{"op":3,"d":{"status":"online"}}"#);
        assert!(matches!(
            outgoing_plaintext_action(77, &normal),
            OutgoingAction::Pass
        ));

        let blocked = wire_frame(br#"{"op":3,"d":{"status":"blocked"}}"#);
        match outgoing_plaintext_action(77, &blocked) {
            OutgoingAction::Drop(total) => assert_eq!(total, blocked.len()),
            other => panic!("blocked frame was not dropped: {other:?}"),
        }

        let rewrite = wire_frame(br#"{"op":3,"d":{"status":"rewrite-me"}}"#);
        match outgoing_plaintext_action(77, &rewrite) {
            OutgoingAction::Modify(bytes) => {
                let parsed = parse_outgoing_frame(&bytes).unwrap();
                let payload = unmask_frame_payload(&parsed, &bytes);
                assert_eq!(payload, br#"{"op":3,"d":{"status":"rewritten"}}"#);
            }
            other => panic!("frame was not rewritten: {other:?}"),
        }

        // Identify frames carry tokens and must never reach plugin code,
        // even when the payload text would otherwise trigger the drop rule.
        let identify = wire_frame(br#"{"op":2,"d":{"token":"blocked"}}"#);
        assert!(matches!(
            outgoing_plaintext_action(77, &identify),
            OutgoingAction::Pass
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn outgoing_masked_text_frame_round_trips_with_suffix() {
        let payload = br#"{"op":3,"d":{"status":"online"}}"#;
        let suffix = b"tail";
        let frame = OutgoingFrame {
            fin: true,
            opcode: 1,
            mask: [1, 2, 3, 4],
            header_len: 6,
            total_len: 6 + payload.len(),
        };
        let wire = rebuild_frame(&frame, payload, suffix);
        let parsed = parse_outgoing_frame(&wire).unwrap();
        assert!(parsed.fin);
        assert_eq!(parsed.opcode, 1);
        assert_eq!(parsed.total_len, wire.len() - suffix.len());
        assert_eq!(unmask_frame_payload(&parsed, &wire), payload);
        assert_eq!(&wire[parsed.total_len..], suffix);
    }

    #[test]
    fn arm64_branch_decoding_matches_rustls_shape() {
        // b +8 and bl -8 respectively.
        assert_eq!(arm64_branch_target(0x1000, 0x1400_0002, false), Some(0x1008));
        assert_eq!(arm64_branch_target(0x1000, 0x97ff_fffe, true), Some(0xff8));
    }

    #[test]
    fn rustls_plaintext_vtable_scanner_accepts_structural_shape() {
        fn bl(pc: usize, target: usize) -> u32 {
            let delta = target as i64 - pc as i64;
            0x9400_0000 | (((delta >> 2) as u32) & 0x03ff_ffff)
        }
        fn b(pc: usize, target: usize) -> u32 {
            let delta = target as i64 - pc as i64;
            0x1400_0000 | (((delta >> 2) as u32) & 0x03ff_ffff)
        }
        let mut code = vec![0u8; 0x200];
        let write_off = 0x40usize;
        let vect_off = 0x80usize;
        let flush_off = 0xc0usize;
        let check_off = 0x100usize;
        // Filled after allocation because branch encodings depend on the base.
        let text_addr = unsafe { crate::macos_mem::alloc_exec(&code) }.unwrap();
        let write = text_addr + write_off;
        let vectored = text_addr + vect_off;
        let flush = text_addr + flush_off;
        let check = text_addr + check_off;
        let writes = [
            (write, 0xd503_201f),
            (write + 4, bl(write + 4, check)),
            (vectored, 0xd503_201f),
            (vectored + 4, bl(vectored + 4, check)),
            (flush, b(flush, check)),
        ];
        // The allocation is already RX; test-only mutation uses the same text
        // patching primitive as production code.
        for (addr, insn) in writes {
            assert!(unsafe { crate::macos_mem::patch_text(addr, &insn.to_le_bytes()) });
        }
        let mut data = Vec::new();
        for value in [text_addr, 0x420, 8, write, vectored, flush] {
            data.extend_from_slice(&(value as u64).to_le_bytes());
        }
        data.resize(64, 0);
        let image = ProcImage {
            regions: vec![Region { start: 0, buf: data, scan_pointers: true }],
            text: vec![(text_addr, text_addr + 0x200)],
        };
        assert_eq!(find_outgoing_plaintext_vtable(&image).map(|v| v.write), Some(write));
        code.clear();
    }

    #[test]
    fn http_request_parser_rewrites_body_and_preserves_suffix() {
        let body = br#"{"content":"hi"}"#;
        let raw = format!(
            "POST /api/v9/channels/1/messages?attachments=true HTTP/1.1\r\nHost: discord.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut wire = raw.into_bytes();
        wire.extend_from_slice(body);
        wire.extend_from_slice(b"NEXT");
        let parts = parse_http_request(&wire).unwrap();
        assert_eq!(parts.method, "POST");
        assert_eq!(parts.path, "/channels/1/messages");
        assert_eq!(parts.target, "/api/v9/channels/1/messages?attachments=true");
        assert_eq!(parts.query, "attachments=true");
        assert_eq!(&wire[parts.header_end..parts.total_len], body);
        let rewritten = rebuild_http_request(&wire, &parts, br#"{"content":"hi!"}"#);
        let reparsed = parse_http_request(&rewritten).unwrap();
        assert_eq!(&rewritten[reparsed.header_end..reparsed.total_len], br#"{"content":"hi!"}"#);
        assert_eq!(&rewritten[reparsed.total_len..], b"NEXT");
        let head = std::str::from_utf8(&rewritten[..reparsed.header_end]).unwrap();
        assert!(head.contains(&format!("Content-Length: {}", br#"{"content":"hi!"}"#.len())));

        let auth = format!(
            "POST /api/v9/auth/login HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut auth_wire = auth.into_bytes();
        auth_wire.extend_from_slice(body);
        assert!(parse_http_request(&auth_wire).is_none());
    }

    #[test]
    fn http_request_mutation_rewrites_route_and_safe_headers() {
        let body = br#"{"content":"hi"}"#;
        let raw = format!(
            "POST /api/v9/channels/1/messages?attachments=true HTTP/1.1\r\nHost: discord.com\r\nContent-Type: application/json\r\nX-Remove: yes\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut wire = raw.into_bytes();
        wire.extend_from_slice(body);
        let parts = parse_http_request(&wire).unwrap();
        let rewritten = rebuild_http_request_mutated(
            &wire,
            &parts,
            body,
            &serde_json::json!({
                "method": "put",
                "path": "/channels/2/messages",
                "query": "x=1",
                "headers": {
                    "content-type": "application/json; charset=utf-8",
                    "x-remove": null,
                    "x-phoenix-test": ["one", "two"]
                }
            }),
        )
        .unwrap();
        let reparsed = parse_http_request(&rewritten).unwrap();
        assert_eq!(reparsed.method, "PUT");
        assert_eq!(reparsed.path, "/channels/2/messages");
        assert_eq!(reparsed.target, "/api/v9/channels/2/messages?x=1");
        assert_eq!(reparsed.query, "x=1");
        let head = std::str::from_utf8(&rewritten[..reparsed.header_end]).unwrap();
        assert!(head.contains("Content-Type: application/json; charset=utf-8"));
        assert!(head.contains("x-phoenix-test: one"));
        assert!(head.contains("x-phoenix-test: two"));
        assert!(!head.to_ascii_lowercase().contains("x-remove"));
        assert!(head.contains("Host: discord.com"));

        assert!(rebuild_http_request_mutated(
            &wire,
            &parts,
            body,
            &serde_json::json!({"headers": {"authorization": "bad"}}),
        ).is_none());
        assert!(rebuild_http_request_mutated(
            &wire,
            &parts,
            body,
            &serde_json::json!({"path": "/auth/login"}),
        ).is_none());
    }

    #[test]
    fn chunked_request_body_is_decoded_and_reframed() {
        let body = br#"{"content":"hi"}"#;
        let mut wire = b"POST /api/v9/channels/1/messages HTTP/1.1\r\nHost: discord.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"co\r\n5;ext=x\r\nntent\r\n".to_vec();
        wire.extend_from_slice(format!("{:x}\r\n", body.len() - 9).as_bytes());
        wire.extend_from_slice(&body[9..]);
        wire.extend_from_slice(b"\r\n0\r\n\r\nNEXT");
        let parts = parse_http_request(&wire).expect("chunked request should parse");
        assert_eq!(parts.body, body);
        assert_eq!(&wire[parts.total_len..], b"NEXT");

        let rewritten = rebuild_http_request(&wire, &parts, body);
        let reparsed = parse_http_request(&rewritten).unwrap();
        assert_eq!(reparsed.body, body);
        assert_eq!(&rewritten[reparsed.total_len..], b"NEXT");
        let head = std::str::from_utf8(&rewritten[..reparsed.header_end]).unwrap();
        assert!(head.contains(&format!("Content-Length: {}", body.len())));
    }

    #[test]
    fn binary_request_body_round_trips_through_parser() {
        let body = [0xff, 0x00, 0xfe, b'a', 0x80];
        let mut wire = format!(
            "POST /api/v9/science HTTP/1.1\r\nHost: discord.com\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        wire.extend_from_slice(&body);
        let parts = parse_http_request(&wire).expect("binary request should parse");
        assert_eq!(parts.method, "POST");
        assert_eq!(parts.path, "/science");
        let rewritten = rebuild_http_request(&wire, &parts, &body);
        assert_eq!(rewritten, wire);
    }

    #[test]
    fn multipart_payload_json_round_trips_binary_attachment() {
        let boundary = "PhoenixBoundaryABC123";
        let payload = br#"{"content":"hi"}"#;
        let binary = [0xff, 0x00, 0xfe, b'a', 0x80];
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"payload_json\"\r\nContent-Type: application/json\r\n\r\n").as_bytes());
        body.extend_from_slice(payload);
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"files[0]\"; filename=\"x.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
        body.extend_from_slice(&binary);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let raw = format!(
            "POST /api/v9/channels/1/messages HTTP/1.1\r\nHost: discord.com\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut wire = raw.into_bytes();
        wire.extend_from_slice(&body);
        let parts = parse_http_request(&wire).unwrap();
        assert_eq!(parts.multipart_boundary.as_deref(), Some(boundary));
        let wire_body = &wire[parts.header_end..parts.total_len];
        let (start, end) = multipart_payload_json_range(wire_body, boundary).unwrap();
        assert_eq!(&wire_body[start..end], payload);

        let replacement = br#"{"content":"hi!"}"#;
        let next_body = replace_multipart_payload_json(wire_body, boundary, replacement).unwrap();
        assert!(next_body.windows(binary.len()).any(|window| window == binary));
        let rewritten = rebuild_http_request(&wire, &parts, &next_body);
        let reparsed = parse_http_request(&rewritten).unwrap();
        let rewritten_body = &rewritten[reparsed.header_end..reparsed.total_len];
        let (start, end) = multipart_payload_json_range(rewritten_body, boundary).unwrap();
        assert_eq!(&rewritten_body[start..end], replacement);
        assert!(rewritten_body.windows(binary.len()).any(|window| window == binary));
        let head = std::str::from_utf8(&rewritten[..reparsed.header_end]).unwrap();
        assert!(head.contains(&format!("Content-Length: {}", next_body.len())));
    }

    #[test]
    fn chunked_multipart_payload_json_is_rewritable() {
        let boundary = "PhoenixChunkedBoundary";
        let payload = br#"{"content":"hi"}"#;
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"payload_json\"\r\n\r\n").as_bytes());
        body.extend_from_slice(payload);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let head = format!(
            "POST /api/v9/channels/1/messages HTTP/1.1\r\nHost: discord.com\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        let mut wire = head.into_bytes();
        wire.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        wire.extend_from_slice(&body);
        wire.extend_from_slice(b"\r\n0\r\n\r\n");
        let parts = parse_http_request(&wire).expect("chunked multipart should parse");
        assert_eq!(parts.body, body);
        let replacement = br#"{"content":"rewritten"}"#;
        let next_body = replace_multipart_payload_json(&parts.body, boundary, replacement).unwrap();
        let rewritten = rebuild_http_request(&wire, &parts, &next_body);
        let reparsed = parse_http_request(&rewritten).unwrap();
        let (start, end) = multipart_payload_json_range(&reparsed.body, boundary).unwrap();
        assert_eq!(&reparsed.body[start..end], replacement);
        let head = std::str::from_utf8(&rewritten[..reparsed.header_end]).unwrap();
        assert!(head.contains(&format!("Content-Length: {}", next_body.len())));
        assert!(!head.to_ascii_lowercase().contains("transfer-encoding"));
    }

    #[test]
    fn interaction_command_event_flattens_chat_input_options() {
        let body = r#"{
            "type":2,
            "application_id":"1",
            "data":{
                "id":"2",
                "type":1,
                "name":"remind",
                "options":[
                    {"type":1,"name":"create","options":[
                        {"type":3,"name":"text","value":"hello world"},
                        {"type":4,"name":"minutes","value":15}
                    ]}
                ]
            }
        }"#;
        let event = interaction_command_event(body).unwrap();
        assert_eq!(event["content"], "/remind create text hello world minutes 15");
        assert_eq!(event["source"], "rest");
        assert_eq!(event["interaction"]["commandId"], "2");
        assert!(event["candidates"].as_array().unwrap().iter().any(|value| value == "hello world"));
        assert!(interaction_command_event(r#"{"type":3,"data":{"name":"x"}}"#).is_none());
    }

    #[test]
    fn split_http_request_buffers_until_complete_and_flushes_unchanged() {
        let conn = 0x7000_0000 + (std::process::id() as usize);
        let body = br#"{"content":"split"}"#;
        let raw = format!(
            "POST /api/v9/channels/1/messages HTTP/1.1\r\nHost: discord.com\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut wire = raw.into_bytes();
        wire.extend_from_slice(body);
        let split = wire.len() - 3;
        match outgoing_plaintext_action(conn, &wire[..split]) {
            OutgoingAction::Consume(len) => assert_eq!(len, split),
            other => panic!("first fragment was not buffered: {other:?}"),
        }
        match outgoing_plaintext_action(conn, &wire[split..]) {
            OutgoingAction::Modify(bytes) => assert_eq!(bytes, wire),
            other => panic!("completed request did not flush unchanged: {other:?}"),
        }
        assert!(PENDING_OUTGOING_REQUESTS.lock().unwrap().get(&conn).is_none());
    }

    #[test]
    fn io_slice_flattening_concatenates_unix_iovecs() {
        let a = b"POST ";
        let b = b"body";
        let slices = [
            RawIoSlice { ptr: a.as_ptr() as usize, len: a.len() },
            RawIoSlice { ptr: b.as_ptr() as usize, len: b.len() },
        ];
        assert_eq!(
            flatten_io_slices(slices.as_ptr() as usize, slices.len()),
            Some(b"POST body".to_vec())
        );
    }
}
