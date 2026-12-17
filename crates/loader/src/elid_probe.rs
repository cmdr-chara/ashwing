//! Element-ID runtime probe: do pointers to Discord's element-ID strings
//! (`sidebar-nav`, `composer`, `chat-input`) materialize in process memory
//! after the client's own init fixups run? Static scans found the strings
//! in `.rdata` with zero absolute refs, zero (ptr,len) descriptors and zero
//! rip-relative lea targets â€” the same fused-blob pattern as the action
//! registry. Sunbird's approach implies a runtime-built table, which would
//! only be visible in a live process. Gated by PHOENIX_ELID_PROBE=1.

#[cfg(windows)]
mod imp {
    use crate::gateway::{ProcImage, collect_image};
    use phoenix_gateway::Mem;
    use std::io::Write;

    // Element-ID string RVAs located offline in DiscordDevelopment.exe
    // 2.0.101497 (VA - image base 0x140000000).
    const IDS: &[(&str, &[usize])] = &[
        ("sidebar-nav", &[0x13383cc9, 0x15ee5ee8]),
        ("composer", &[0x134e316d, 0x135231cd, 0x16e4729d]),
        ("chat-input", &[0x152d7941, 0x17549732]),
    ];

    fn log_path() -> std::path::PathBuf {
        let root = std::env::var("APPDATA")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::path::PathBuf::from("."));
        let dir = root.join("phoenix-patcher");
        let _ = std::fs::create_dir_all(&dir);
        dir.join("elid-probe.log")
    }

    pub(super) fn log_line(line: &str) {
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path())
        {
            let _ = writeln!(f, "{line}");
        }
    }

    fn read_qwords(image: &ProcImage, addr: usize, n: usize) -> Vec<usize> {
        let mut out = Vec::new();
        for i in 0..n {
            match image.read_usize(addr + i * 8) {
                Some(v) => out.push(v),
                None => break,
            }
        }
        out
    }

    pub fn run() -> String {
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize;
        if base == 0 {
            return "[elid] no module base".to_string();
        }
        let Some(image) = collect_image() else {
            return "[elid] collect_image failed".to_string();
        };
        let mut summary = String::new();
        for (name, rvas) in IDS {
            for &rva in *rvas {
                let str_va = base + rva;
                // sanity: confirm the string really lives there at runtime
                let ok = image
                    .read(str_va, name.len())
                    .map(|b| b == name.as_bytes())
                    .unwrap_or(false);
                if !ok {
                    log_line(&format!("elid {name} {str_va:#x} string-mismatch"));
                    continue;
                }
                let hits = image.pointers_to(str_va);
                log_line(&format!(
                    "elid {name} {str_va:#x} ptr-hits {}",
                    hits.len()
                ));
                summary.push_str(&format!("{name}:{} ", hits.len()));
                for hit in hits.iter().take(8) {
                    let ctx = read_qwords(&image, hit.saturating_sub(16), 6);
                    log_line(&format!(
                        "  hit {hit:#x} ctx {}",
                        ctx.iter()
                            .map(|v| format!("{v:#x}"))
                            .collect::<Vec<_>>()
                            .join(" ")
                    ));
                    // second level: who points at the slot holding our string ptr
                    let parents = image.pointers_to(*hit);
                    for parent in parents.iter().take(3) {
                        log_line(&format!("    parent {parent:#x}"));
                    }
                }
            }
        }
        format!("[elid] {summary}")
    }

    /// Read `size` bytes at `addr` via ReadProcessMemory on this process:
    /// returns None on unmapped/freed pages instead of faulting â€” copying
    /// with a raw pointer races the allocator and kills the client.
    fn safe_read(addr: usize, size: usize) -> Option<Vec<u8>> {
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let mut buf = vec![0u8; size];
        let mut got = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                GetCurrentProcess(),
                addr as *const std::ffi::c_void,
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                size,
                &mut got,
            )
        };
        if ok == 0 || got == 0 {
            return None;
        }
        buf.truncate(got);
        Some(buf)
    }

    /// Walk every committed readable region (heap included, not just the
    /// image) and memmem for element-ID string CONTENT â€” the runtime
    /// objects hold interned copies whose pointers are what downstream
    /// structures actually store.
    pub fn heap_scan() -> String {
        use windows_sys::Win32::System::Memory::{
            MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_READONLY,
            PAGE_READWRITE, PAGE_WRITECOPY, VirtualQuery,
        };
        const READABLE: u32 = PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY;
        const NEEDLES: &[&str] = &["settings-sidebar-nav", "composer", "chat-input"];
        const CAP: usize = 64 * 1024 * 1024;

        let mut hits: Vec<(usize, &'static str)> = Vec::new();
        let mut addr = 0x10000usize;
        let mut scanned = 0usize;
        while addr < 0x0000_7fff_ffff_ffff {
            let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let got = unsafe {
                VirtualQuery(
                    addr as *const std::ffi::c_void,
                    &mut info,
                    std::mem::size_of_val(&info),
                )
            };
            if got == 0 {
                break;
            }
            let next = (info.BaseAddress as usize)
                .saturating_add(info.RegionSize as usize);
            if info.State == MEM_COMMIT && info.Protect & READABLE != 0 {
                let size = (info.RegionSize as usize).min(CAP);
                if size > 0 {
                    if let Some(buf) = safe_read(info.BaseAddress as usize, size) {
                        scanned += buf.len();
                        for needle in NEEDLES {
                            for off in memchr::memmem::find_iter(&buf, needle.as_bytes()) {
                                hits.push((info.BaseAddress as usize + off, needle));
                            }
                        }
                    }
                }
            }
            if next <= addr {
                break;
            }
            addr = next;
        }
        log_line(&format!("heap-scan {} bytes, hits {}", scanned, hits.len()));
        for (h, n) in hits.iter().take(12) {
            log_line(&format!("  str {n} @ {h:#x}"));
        }
        // Second pass per hit: scan all committed memory for qword == str addr
        let mut out = String::new();
        let mut first_sites: Vec<(usize, usize)> = Vec::new(); // (hit, site)
        for (h, n) in hits.iter().take(6) {
            let needle = (*h as u64).to_le_bytes();
            let mut addr = 0x10000usize;
            let mut ptr_hits = 0usize;
            while addr < 0x0000_7fff_ffff_ffff {
                let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
                let got = unsafe {
                    VirtualQuery(
                        addr as *const std::ffi::c_void,
                        &mut info,
                        std::mem::size_of_val(&info),
                    )
                };
                if got == 0 {
                    break;
                }
                let next = (info.BaseAddress as usize)
                    .saturating_add(info.RegionSize as usize);
                if info.State == MEM_COMMIT && info.Protect & READABLE != 0 {
                    let size = (info.RegionSize as usize).min(CAP);
                    if let Some(buf) = safe_read(info.BaseAddress as usize, size) {
                        for off in memchr::memmem::find_iter(&buf, &needle) {
                            let site = info.BaseAddress as usize + off;
                            ptr_hits += 1;
                            if ptr_hits <= 4 {
                                log_line(&format!("    ptr-> {n}@{h:#x} at {site:#x}"));
                            }
                            if first_sites.len() < 24 {
                                first_sites.push((*h, site));
                            }
                        }
                    }
                }
                if next <= addr {
                    break;
                }
                addr = next;
            }
            out.push_str(&format!("{n}:{ptr_hits} "));
        }
        // Context dump: for a few distinct pointer sites, dump the qwords
        // around them classified by region type â€” the shape of the records
        // tells us whether we hit the interned table, a vtable, or objects.
        let mut seen: Vec<usize> = Vec::new();
        let mut dumped = 0;
        for (h, site) in &first_sites {
            let base = site & !7usize;
            if seen.iter().any(|s| (*s as i64 - base as i64).abs() < 0x100) {
                continue;
            }
            seen.push(base);
            dumped += 1;
            if dumped > 4 {
                break;
            }
            dump_context(*h, base);
        }
        format!("[elid-heap] hits {} {}", hits.len(), out)
    }

    fn region_kind(addr: usize) -> &'static str {
        use windows_sys::Win32::System::Memory::{
            MEMORY_BASIC_INFORMATION, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, VirtualQuery,
        };
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let got = unsafe {
            VirtualQuery(
                addr as *const std::ffi::c_void,
                &mut info,
                std::mem::size_of_val(&info),
            )
        };
        if got == 0 {
            return "unmapped";
        }
        match info.Type {
            MEM_IMAGE => "img",
            MEM_MAPPED => "map",
            MEM_PRIVATE => "priv",
            _ => "?",
        }
    }

    /// For image-memory pointers, resolve module base+offset so a constant
    /// image pointer can be tied back to the exe or a specific DLL.
    fn module_of(addr: usize) -> Option<(usize, usize)> {
        use windows_sys::Win32::System::Memory::{
            MEMORY_BASIC_INFORMATION, MEM_IMAGE, VirtualQuery,
        };
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let got = unsafe {
            VirtualQuery(
                addr as *const std::ffi::c_void,
                &mut info,
                std::mem::size_of_val(&info),
            )
        };
        if got == 0 || info.Type != MEM_IMAGE {
            return None;
        }
        // AllocationBase of an image region is the module base.
        Some((info.AllocationBase as usize, addr - info.AllocationBase as usize))
    }

    /// Read up to 32 printable bytes at a target for string identification.
    fn ascii_at(addr: usize) -> String {
        let Some(buf) = safe_read(addr, 32) else {
            return "<unread>".to_string();
        };
        let s: String = buf
            .iter()
            .take_while(|b| **b != 0)
            .map(|b| {
                if (0x20..0x7f).contains(b) {
                    *b as char
                } else {
                    '.'
                }
            })
            .collect();
        format!("\"{s}\"")
    }

    /// Hexdump the qwords around a pointer site, annotated with what each
    /// qword points at (image memory = executable/module, priv = heap).
    fn dump_context(target: usize, site: usize) {
        let start = site.saturating_sub(0x80) & !7usize;
        let Some(buf) = safe_read(start, 0x180) else {
            log_line(&format!("  ctx {site:#x}: unreadable"));
            return;
        };
        log_line(&format!(
            "  ctx site {site:#x} (target {target:#x}), base {start:#x}:"
        ));
        for (i, chunk) in buf.chunks_exact(8).enumerate() {
            let addr = start + i * 8;
            let val = u64::from_le_bytes(chunk.try_into().unwrap());
            if val == 0 {
                continue;
            }
            let mut ann = if val >= 0x10000 && val < 0x0000_7fff_ffff_ffff {
                region_kind(val as usize).to_string()
            } else {
                "num".to_string()
            };
            if ann == "img" {
                if let Some((base, off)) = module_of(val as usize) {
                    ann = format!("img base{base:#x}+off{off:#x}");
                }
            } else if ann == "priv" || ann == "map" {
                let txt = ascii_at(val as usize);
                if txt.len() > 4 {
                    ann = format!("{ann} {txt}");
                }
            }
            let mark = if addr == site { " <== ptr here" } else { "" };
            log_line(&format!("    +{:#04x} {:#x} {ann}{mark}", addr - start, val));
        }
    }

    // ---- .id(name) setter hook --------------------------------------------
    // Function at RVA 0xa5b4370 (VA 0x14a5b4370, build 2.0.101497):
    // (rcx=dst builder, rdx=element, r8=name ptr, r9=name len) writes an
    // Option<ElementId>-shaped record at element+0x390. 1,564 call sites â€”
    // one per named element construction â€” so the detour observes every
    // named element the client builds, live. This is the runtime analogue
    // of Sunbird's layout chokepoint: names arrive before layout consumes
    // them, with a live pointer to the element object in rdx.
    const ID_SETTER_RVA: usize = 0xa5b4370;
    const ID_STEAL: usize = 19;
    const ID_PROLOGUE: [u8; ID_STEAL] = [
        0x55, 0x56, 0x48, 0x83, 0xec, 0x68, // push rbp; push rsi; sub rsp,0x68
        0x48, 0x8d, 0x6c, 0x24, 0x60, // lea rbp,[rsp+0x60]
        0x48, 0xc7, 0x45, 0x00, 0xfe, 0xff, 0xff, 0xff, // mov qword [rbp],-2
    ];

    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static ID_ORIG: AtomicUsize = AtomicUsize::new(0);
    static ID_COUNT: AtomicUsize = AtomicUsize::new(0);
    // Bounded buffer: (name, element ptr). Render threads must never block
    // long â€” try_lock and drop on contention, cap at 4096 entries.
    static ID_BUF: Mutex<Vec<(String, usize)>> = Mutex::new(Vec::new());
    // Element snapshots: first 0x500 bytes of each verified element, kept
    // per unique name so the offline diff can find style-field offsets.
    static ID_SNAP: Mutex<Vec<(String, Vec<u8>)>> = Mutex::new(Vec::new());
    const SNAP_LEN: usize = 0x500;
    const SNAP_MAX: usize = 64;

    /// First write-path validation: hide `dm-nitro-row` by writing
    /// `visibility = Hidden` (byte 1) at element+0x272. Offset and the
    /// None=0xff niche come from the derived-Debug extraction â€” see
    /// docs/seam-recon-notes.md. Gated by PHOENIX_ELID_WRITE=1.
    fn apply_probe_rule(name: &str, elem: usize) {
        if std::env::var("PHOENIX_ELID_WRITE").ok().as_deref() != Some("1") {
            return;
        }
        if name == "dm-nitro-row" {
            // Visible-effect validation: inflate the Length-style records in
            // the +0x170..+0x220 range (repeating 0x18-byte stride, small
            // inline values ~8px per the SNAP decode). If these are padding
            // or margin, the row visibly grows — proving .id()-time writes
            // propagate through the conversion copy into the layout tree.
            if std::env::var("PHOENIX_ELID_PADTEST").ok().as_deref() == Some("1") {
                unsafe {
                    for off in (0x170usize..0x220).step_by(0x18) {
                        let p = (elem as *mut usize).add(off / 8);
                        let pre = p.read();
                        if pre < 0x100 {
                            p.write(0x30); // 48px
                        }
                    }
                }
                log_line("PADTEST dm-nitro-row +0x170..+0x220 -> 0x30");
            }
            // Field sweep driver: PHOENIX_ELID_SWEEP=<hex byte offset> writes
            // a garbage qword at exactly ONE slot of the style-box record,
            // once per element build. Automated externally: crash = consumed.
            if let Some(v) = std::env::var("PHOENIX_ELID_SWEEP").ok() {
                if let Ok(off) = usize::from_str_radix(v.trim_start_matches("0x"), 16) {
                    if off >= 0x400 {
                        return;
                    }
                    let rec = unsafe { (elem as *const usize).add(0x3d8 / 8).read() };
                    if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&rec) {
                        unsafe {
                            (rec as *mut usize).add(off / 8).write(0x0202_0202_0202_0202);
                        }
                        log_line(&format!("SWEEP rec={rec:#x} off={off:#x} written"));
                    } else {
                        log_line("SWEEP no rec");
                    }
                }
            }
            // Style-box probe: qidx 0x7b/0x90 point at one per-element record
            // that is Option-heavy (0xff qwords), contains the element's own
            // SSO name ("nitro-home"), and differs per row type — the best
            // base_style/interactivity candidate. Corrupt its None slots:
            // a consumed Option turns garbage-visible; a dead field does
            // nothing. Crash or render change = record is read at layout.
            if std::env::var("PHOENIX_ELID_STYBOX").ok().as_deref() == Some("1") {
                let rec = unsafe { (elem as *const usize).add(0x3d8 / 8).read() };
                if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&rec) {
                    unsafe {
                        for off in [0x18usize, 0x30, 0x50] {
                            let p = (rec as *mut usize).add(off / 8);
                            if p.read() == usize::MAX {
                                p.write(0x2); // Some(2)-looking tag
                            }
                        }
                    }
                    log_line(&format!("STYBOX corrupted rec={rec:#x}"));
                }
            }
            // Prefix flood: write f32=480.0 into every zero qword slot in the
            // verbatim-copied prefix (skipping qwords 0/1 — the converter
            // dereferences [src] and [src+8]). Any consumed layout field
            // (sizes, flex, opacity, gaps) produces a visible distortion.
            if std::env::var("PHOENIX_ELID_FLOOD").ok().as_deref() == Some("1") {
                unsafe {
                    for off in (0x10usize..0x88).step_by(8) {
                        let p = (elem as *mut usize).add(off / 8);
                        if p.read() == 0 {
                            p.write(0x43f0_0000); // f32 480.0
                        }
                    }
                }
                log_line("FLOOD dm-nitro-row prefix zeros -> f32 480");
            }
            // Propagation proof: the conversion copies src[0..0x88] verbatim
            // (r8=0x88 memcpy in 0x14a5da240). Write a marker qword at a
            // zero offset inside that prefix, then scan committed memory for
            // it — a hit outside the builder stack frames proves the copy
            // carried our write into the layout tree.
            if std::env::var("PHOENIX_ELID_MARKER").ok().as_deref() == Some("1") {
                const MARKER: usize = 0x5048_5830_4d41_524b; // "PHX0MARK"
                unsafe {
                    let pre = (elem as *const usize).add(0x40 / 8).read();
                    (elem as *mut usize).add(0x40 / 8).write(MARKER);
                    log_line(&format!("MARKER written at +0x40 pre={pre:#x}"));
                }
                std::thread::spawn(move || {
                    use windows_sys::Win32::System::Memory::{
                        MEMORY_BASIC_INFORMATION, MEM_COMMIT, VirtualQuery,
                    };
                    std::thread::sleep(std::time::Duration::from_millis(1500));
                    let mut hits = 0usize;
                    let mut addr = 0x10000usize;
                    while addr < 0x0000_7fff_ffff_ffff && hits < 8 {
                        let mut info: MEMORY_BASIC_INFORMATION =
                            unsafe { std::mem::zeroed() };
                        let got = unsafe {
                            VirtualQuery(
                                addr as *const std::ffi::c_void,
                                &mut info,
                                std::mem::size_of_val(&info),
                            )
                        };
                        if got == 0 {
                            break;
                        }
                        let next = (info.BaseAddress as usize)
                            .saturating_add(info.RegionSize as usize);
                        if info.State == MEM_COMMIT
                            && (info.BaseAddress as usize) > 0x100_0000
                        {
                            let size = (info.RegionSize as usize).min(0x200_0000);
                            if let Some(buf) =
                                safe_read(info.BaseAddress as usize, size)
                            {
                                let pat = MARKER.to_le_bytes();
                                for pos in memchr::memmem::find_iter(&buf, &pat) {
                                    hits += 1;
                                    log_line(&format!(
                                        "MARKER hit at {:#x}",
                                        info.BaseAddress as usize + pos
                                    ));
                                    if hits >= 8 {
                                        break;
                                    }
                                }
                            }
                        }
                        addr = next.max(addr + 0x1000);
                    }
                    log_line(&format!("MARKER scan done hits={hits}"));
                });
            }
            // mouse_cursor (+0x27d) = Pointer(1): cosmetic-only probe write,
            // cannot perturb layout/logic the way visibility could.
            unsafe {
                let p = (elem as *mut u8).add(0x27d);
                let pre = p.read();
                p.write(1);
                let post = p.read();
                log_line(&format!("WRITE {name} cursor pre={pre:#x} post={post:#x}"));
            }
            // Persistence check: re-read the field + ElementId record after
            // the builder chain finishes. If +0x3a0 still points at the name
            // and our byte survived, .id()-time writes persist for fields
            // the app does not set â€” no layout-time hook needed for those.
            let name_ptr = name.as_ptr() as usize;
            std::thread::spawn(move || {
                for delay_ms in [200u64, 1000, 3000] {
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                    if elem > 0x10000 && elem < 0x0000_7fff_ffff_ffff {
                        let landed = unsafe {
                            (elem as *const usize).add(0x3a0 / 8).read()
                        };
                        let cur = unsafe { (elem as *mut u8).add(0x27d).read() };
                        log_line(&format!(
                            "PERSIST +{delay_ms}ms landed={landled:#x} cursor={cur:#x}",
                            landled = landed
                        ));
                        if landed != name_ptr {
                            break; // element recycled â€” stop probing it
                        }
                    }
                }
            });
        }
    }

    fn record_name(name: &str, elem: usize) {
        ID_COUNT.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut buf) = ID_BUF.try_lock() {
            if buf.len() < 4096 {
                buf.push((name.to_string(), elem));
            }
        }
        if let Ok(mut snaps) = ID_SNAP.try_lock() {
            if snaps.len() < SNAP_MAX && !snaps.iter().any(|(n, _)| n == name) {
                let bytes =
                    unsafe { std::slice::from_raw_parts(elem as *const u8, SNAP_LEN) };
                // Deep snapshot: also capture the first 0x100 bytes behind
                // every heap-looking qword in the element. Style data lives
                // in boxed structs (gpui `base_style: Box<Style>`), so the
                // pointed-to memory is where the real style fields are.
                let mut deep = String::new();
                for i in 0..(SNAP_LEN / 8) {
                    let q = unsafe { (bytes.as_ptr() as *const usize).add(i).read() };
                    if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&q)
                        && q % 8 == 0
                    {
                        let cap = if i == 0x7b { 0x400 } else { 0x100 };
                        if let Some(t) = safe_read(q, cap) {
                            deep.push_str(&format!(" @{i:x}->{q:x}:"));
                            for b in &t[..cap.min(t.len())] {
                                deep.push_str(&format!("{b:02x}"));
                            }
                        }
                    }
                }
                if !deep.is_empty() {
                    log_line(&format!("DEEP {name}{deep}"));
                }
                snaps.push((name.to_string(), bytes.to_vec()));
            }
        }
    }

    unsafe extern "C" fn id_detour(
        rcx: usize,
        rdx: usize,
        r8: usize,
        r9: usize,
    ) -> usize {
        let orig: unsafe extern "C" fn(usize, usize, usize, usize) -> usize =
            unsafe { std::mem::transmute(ID_ORIG.load(Ordering::Relaxed)) };
        let ret = unsafe { orig(rcx, rdx, r8, r9) };
        if r8 != 0 && (1..=128).contains(&r9) {
            let bytes = unsafe { std::slice::from_raw_parts(r8 as *const u8, r9) };
            if let Ok(name) = std::str::from_utf8(bytes) {
                // The builder is copied to dst (ret/rcx); the accessor inside
                // resolves the real element to *(dst+8). Verify the landed
                // ElementId record: elem+0x3a0 must point back at the name.
                let elem = if ret != 0 {
                    unsafe { (ret as *const usize).add(1).read() }
                } else {
                    0
                };
                if elem != 0 {
                    let landed =
                        unsafe { (elem as *const usize).add(0x3a0 / 8).read() };
                    if landed == r8 {
                        record_name(name, elem);
                        apply_probe_rule(name, elem);
                        maybe_arm_framewatch(name, elem);
                        maybe_arm_watch(name, elem);
                        maybe_patch_live_vtable(name, elem);
                        maybe_capture_callsite(name);
                    }
                }
            }
        }
        ret
    }

    pub fn on_id_hit(name: &str, elem: usize) {
        record_name(name, elem);
        apply_probe_rule(name, elem);
        maybe_arm_framewatch(name, elem);
        maybe_arm_watch(name, elem);
        maybe_patch_live_vtable(name, elem);
        maybe_capture_callsite(name);
    }

    pub fn dump_id_log() {
        let count = ID_COUNT.load(Ordering::Relaxed);
        let mut buf = match ID_BUF.lock() {
            Ok(b) => b,
            Err(_) => return,
        };
        let mut uniq: std::collections::BTreeMap<&str, usize> =
            std::collections::BTreeMap::new();
        for (n, _) in buf.iter() {
            *uniq.entry(n.as_str()).or_insert(0) += 1;
        }
        log_line(&format!(
            "[elid-id] {count} calls, {} unique names, buf {}",
            uniq.len(),
            buf.len()
        ));
        // interesting names first
        let interesting: Vec<(&str, usize)> = uniq
            .iter()
            .filter(|(n, _)| {
                ["sidebar", "composer", "chat-input", "dm-list", "message",
                 "channel", "guild", "member", "chat", "nav"]
                    .iter()
                    .any(|k| n.contains(k))
            })
            .map(|(n, c)| (*n, *c))
            .collect();
        for (n, c) in &interesting {
            let elems: Vec<String> = buf
                .iter()
                .filter(|(bn, _)| bn == n)
                .take(3)
                .map(|(_, e)| format!("{e:#x}"))
                .collect();
            log_line(&format!("  !! {n} x{c} elems {}", elems.join(",")));
        }
        for (n, c) in uniq.iter().take(60) {
            if interesting.iter().any(|(i, _)| i == n) {
                continue;
            }
            log_line(&format!("  {n} x{c}"));
        }
        buf.clear();
        // flush snapshots once: name + hex of struct bytes
        static FLUSHED: std::sync::Once = std::sync::Once::new();
        FLUSHED.call_once(|| {
            if let Ok(snaps) = ID_SNAP.lock() {
                for (n, b) in snaps.iter() {
                    let mut hex = String::with_capacity(b.len() * 2);
                    for byte in b {
                        hex.push_str(&format!("{byte:02x}"));
                    }
                    log_line(&format!("SNAP {n} {hex}"));
                }
            }
        });
    }

    pub fn install_id_hook() -> String {
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize;
        if base == 0 {
            return "[elid-id] no module handle".into();
        }
        let entry = base + ID_SETTER_RVA;
        let cur = unsafe { std::slice::from_raw_parts(entry as *const u8, ID_STEAL) };
        if cur != ID_PROLOGUE {
            return format!("[elid-id] prologue mismatch @ {entry:#x}: {}", {
                let mut s = String::new();
                for b in cur {
                    s.push_str(&format!("{b:02x}"));
                }
                s
            });
        }
        let Some(tramp) = (unsafe { crate::mem::alloc_memory_near(entry, 0x40) })
        else {
            return "[elid-id] no trampoline".into();
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                entry as *const u8,
                tramp as *mut u8,
                ID_STEAL,
            );
            let tail = (tramp + ID_STEAL) as *mut u8;
            *tail = 0x48;
            *tail.add(1) = 0xb8;
            std::ptr::write_unaligned(tail.add(2) as *mut usize, entry + ID_STEAL);
            *tail.add(10) = 0xff;
            *tail.add(11) = 0xe0;
            crate::mem::flush_instruction_cache(tramp, ID_STEAL + 12);
            if !crate::mem::protect_read_write_exec(entry, ID_STEAL) {
                return "[elid-id] protect failed".into();
            }
            let p = entry as *mut u8;
            *p = 0x48;
            *p.add(1) = 0xb8;
            std::ptr::write_unaligned(p.add(2) as *mut usize, id_detour as usize);
            *p.add(10) = 0xff;
            *p.add(11) = 0xe0;
            for i in 12..ID_STEAL {
                *p.add(i) = 0x90;
            }
            let _ = crate::mem::protect_read_exec(entry, ID_STEAL);
            crate::mem::flush_instruction_cache(entry, ID_STEAL);
        }
        ID_ORIG.store(tramp, Ordering::Release);
        format!("[elid-id] hooked @{entry:#x}")
    }

    // ---- element boxing/conversion hook ---------------------------------
    // The call at RVA 0xa5da240 (3k callers) is the shared box/convert
    // routine that runs right after .id() in concrete builders — the real
    // write point: element fields are complete and get copied out here.
    const BOX_RVA: usize = 0xa5da240;
    const BOX_PROLOGUE: [u8; 19] = [
        0x55, 0x56, 0x48, 0x83, 0xec, 0x38, 0x48, 0x8d, 0x6c, 0x24, 0x30,
        0x48, 0xc7, 0x45, 0x00, 0xfe, 0xff, 0xff, 0xff,
    ];
    const BOX_STEAL: usize = 19;
    static BOX_ORIG: AtomicUsize = AtomicUsize::new(0);
    static BOX_COUNT: AtomicUsize = AtomicUsize::new(0);

    /// Probe an address for an ElementId record: the arg may point at a
    /// sub-slice of the element (the boxing fn copies 0x88-byte field
    /// groups), so scan a ±0x600 window for the {tag, pad, ptr, len}
    /// record signature rather than requiring it at arg+0x390 exactly.
    fn probe_elem_arg(tag: &str, arg: usize) -> Option<(usize, &'static str)> {
        use windows_sys::Win32::System::Memory::{
            MEMORY_BASIC_INFORMATION, MEM_COMMIT, VirtualQuery,
        };
        if arg > 0x10000 && arg < 0x0000_7fff_ffff_ffff && arg % 8 == 0 {
            // the window must be committed memory, or the scan AVs
            let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let got = unsafe {
                VirtualQuery(
                    arg as *const std::ffi::c_void,
                    &mut info,
                    std::mem::size_of_val(&info),
                )
            };
            if got == 0 || info.State != MEM_COMMIT {
                return None;
            }
            let region_end = (info.BaseAddress as usize) + (info.RegionSize as usize);
            if arg + 0x400 >= region_end {
                return None;
            }
            for off in (-0x40i64..=0x3f8).step_by(8) {
                let rec = (arg as i64 + off) as usize;
                if rec <= 0x10000 {
                    continue;
                }
                let tagb = unsafe { (rec as *const u8).read() };
                // borrowed-str variant tag 0x02 at low byte, rest 0xff pad
                if tagb != 0x02 {
                    continue;
                }
                let name_ptr = unsafe { (rec as *const usize).add(2).read() };
                let name_len = unsafe { (rec as *const usize).add(3).read() };
                if !(0x140000000..0x158000000).contains(&name_ptr)
                    || !(1..=64).contains(&name_len)
                {
                    continue;
                }
                let bytes = unsafe {
                    std::slice::from_raw_parts(name_ptr as *const u8, name_len)
                };
                if let Ok(name) = std::str::from_utf8(bytes) {
                    return Some((rec - 0x390, Box::leak(name.to_string().into_boxed_str())));
                }
            }
        }
        let _ = tag;
        None
    }

    unsafe extern "C" fn box_detour(
        rcx: usize,
        rdx: usize,
        r8: usize,
        r9: usize,
    ) -> usize {
        let orig: unsafe extern "C" fn(usize, usize, usize, usize) -> usize =
            unsafe { std::mem::transmute(BOX_ORIG.load(Ordering::Relaxed)) };
        let ncall = BOX_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
        if ncall == 1 || ncall % 50000 == 0 {
            log_line(&format!("[elid-box] {ncall} calls {rcx:#x} {rdx:#x} {r8:#x} {r9:#x}"));
        }
        // find which arg is the element being boxed (src side)
        let mut found: Option<(usize, &'static str)> = None;
        for (tag, arg) in [("rcx", rcx), ("rdx", rdx), ("r8", r8), ("r9", r9)] {
            if let Some(f) = probe_elem_arg(tag, arg) {
                let n = BOX_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
                if n < 30 {
                    log_line(&format!("BOX-HIT arg={tag} name={} ptr={:#x}", f.1, f.0));
                }
                found = Some(f);
                break;
            }
        }
        let ret = unsafe { orig(rcx, rdx, r8, r9) };
        // Post-orig: ret is the boxed destination; the source element
        // object at found.0 still carries its fields — write rules on the
        // SOURCE before callers copy remaining chunks is wrong; the dest
        // (ret) is what layout consumes. Probe ret too.
        if let Some((_e, name)) = found {
            if ret > 0x10000 && ret < 0x0000_7fff_ffff_ffff {
                // The destination's own ElementId should have been copied:
                // verify +0x390 niche then write the rule byte.
                let niche = unsafe { (ret as *const u8).add(0x390).read() };
                if niche != 0xff && niche < 4 {
                    if std::env::var("PHOENIX_ELID_WRITE").ok().as_deref() == Some("1")
                        && name == "dm-nitro-row"
                    {
                        unsafe {
                            let p = (ret as *mut u8).add(0x27d);
                            let pre = p.read();
                            p.write(1);
                            let post = p.read();
                            log_line(&format!(
                                "BOX-WRITE {name} dest cursor pre={pre:#x} post={post:#x} ret={ret:#x}"
                            ));
                        }
                    }
                }
            }
        }
        ret
    }

    pub fn install_box_hook() -> String {
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize;
        if base == 0 {
            return "[elid-box] no module handle".into();
        }
        let entry = base + BOX_RVA;
        let cur = unsafe { std::slice::from_raw_parts(entry as *const u8, BOX_STEAL) };
        if cur != BOX_PROLOGUE {
            return format!("[elid-box] prologue mismatch @ {entry:#x}: {}", {
                let mut s = String::new();
                for b in cur {
                    s.push_str(&format!("{b:02x}"));
                }
                s
            });
        }
        let Some(tramp) = (unsafe { crate::mem::alloc_memory_near(entry, 0x40) })
        else {
            return "[elid-box] no trampoline".into();
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                entry as *const u8,
                tramp as *mut u8,
                BOX_STEAL,
            );
            let tail = (tramp + BOX_STEAL) as *mut u8;
            *tail = 0x48;
            *tail.add(1) = 0xb8;
            std::ptr::write_unaligned(tail.add(2) as *mut usize, entry + BOX_STEAL);
            *tail.add(10) = 0xff;
            *tail.add(11) = 0xe0;
            crate::mem::flush_instruction_cache(tramp, BOX_STEAL + 12);
            if !crate::mem::protect_read_write_exec(entry, BOX_STEAL) {
                return "[elid-box] protect failed".into();
            }
            let p = entry as *mut u8;
            *p = 0x48;
            *p.add(1) = 0xb8;
            std::ptr::write_unaligned(p.add(2) as *mut usize, box_detour as usize);
            *p.add(10) = 0xff;
            *p.add(11) = 0xe0;
            for i in 12..BOX_STEAL {
                *p.add(i) = 0x90;
            }
            let _ = crate::mem::protect_read_exec(entry, BOX_STEAL);
            crate::mem::flush_instruction_cache(entry, BOX_STEAL);
        }
        BOX_ORIG.store(tramp, Ordering::Release);
        format!("[elid-box] hooked @{entry:#x}")
    }

    // ---- layout-time probe ---------------------------------------------
    // Multi-target: hook the top request_layout candidates found by the
    // vtable scan (docs/seam-recon-notes.md). Each detour probes all four
    // args for the persistent +0x390 ElementId record.
    // (rva, expected prologue): shared impls reached by vtable shuffle
    // thunks (element_id/layout path) + prior style-reader candidates.
    const LAYOUT_TARGETS: [(usize, &[u8], usize); 8] = [
        (0xb4704c, &[0x41,0x57,0x41,0x56,0x56,0x57,0x53,0x48,0x81,0xec,0x90,0x00,0x00,0x00], 14),
        (0xb471cc, &[0x41,0x57,0x41,0x56,0x56,0x57,0x53,0x48,0x81,0xec,0x80,0x00,0x00,0x00], 14),
        (0x67fa300, &[0x55,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x56,0x57,0x53,0x48,0x81,0xec,0x38,0x03], 19),
        (0xa3c41c0, &[0x55,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x56,0x57,0x53,0x48,0x81,0xec,0xf8,0x02], 19),
        (0x1045eb20, &[0x55,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x56,0x57,0x53,0x48,0x81,0xec], 19),
        (0x9532d20, &[0x55,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x56,0x57,0x53,0x48,0x81,0xec], 19),
        (0x6a83a80, &[0x55,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x56,0x57,0x53,0x48,0x81,0xec], 19),
        (0xb5da320, &[0x55,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x56,0x57,0x53,0x48,0x81,0xec], 19),
    ];
    static LAYOUT_ORIGS: [AtomicUsize; 8] = [
        AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
        AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
        AtomicUsize::new(0), AtomicUsize::new(0),
    ];
    static LAYOUT_COUNT: AtomicUsize = AtomicUsize::new(0);
    static LAYOUT_HITS: Mutex<Vec<String>> = Mutex::new(Vec::new());

    fn layout_probe(idx: usize, rcx: usize, rdx: usize, r8: usize, r9: usize) -> usize {
        let ncall = LAYOUT_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
        if ncall == 1 || ncall % 20000 == 0 {
            log_line(&format!("[elid-layout] {ncall} calls (last idx {idx})"));
        }
        if ncall < 3 {
            log_line(&format!("[elid-layout] first call idx={idx} args {rcx:#x} {rdx:#x} {r8:#x} {r9:#x}"));
        }
        for (tag, arg) in [("rcx", rcx), ("rdx", rdx), ("r8", r8), ("r9", r9)] {
            if arg > 0x10000 && arg < 0x0000_7fff_ffff_ffff && arg % 8 == 0 {
                let rec = arg + 0x390;
                let name_ptr = unsafe { (rec as *const usize).add(2).read() };
                let name_len = unsafe { (rec as *const usize).add(3).read() };
                if (0x140000000..0x158000000).contains(&name_ptr)
                    && (1..=64).contains(&name_len)
                {
                    let bytes = unsafe {
                        std::slice::from_raw_parts(name_ptr as *const u8, name_len)
                    };
                    if bytes.iter().all(|b| b.is_ascii_graphic() || *b == b'-')
                        && bytes.iter().any(|b| b.is_ascii_alphabetic())
                    {
                        if let Ok(name) = std::str::from_utf8(bytes) {
                            if let Ok(mut hits) = LAYOUT_HITS.try_lock() {
                                if hits.len() < 256
                                    && !hits.iter().any(|n| n == name)
                                {
                                    log_line(&format!(
                                        "LAYOUT-HIT idx={idx} {tag}={arg:#x} name={name}"
                                    ));
                                    hits.push(name.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        let orig: unsafe extern "C" fn(usize, usize, usize, usize) -> usize =
            unsafe { std::mem::transmute(LAYOUT_ORIGS[idx].load(Ordering::Relaxed)) };
        unsafe { orig(rcx, rdx, r8, r9) }
    }

    macro_rules! mk_lay_detour {
        ($name:ident, $idx:expr) => {
            unsafe extern "C" fn $name(
                rcx: usize,
                rdx: usize,
                r8: usize,
                r9: usize,
            ) -> usize {
                layout_probe($idx, rcx, rdx, r8, r9)
            }
        };
    }
    mk_lay_detour!(lay0, 0);
    mk_lay_detour!(lay1, 1);
    mk_lay_detour!(lay2, 2);
    mk_lay_detour!(lay3, 3);
    mk_lay_detour!(lay4, 4);
    mk_lay_detour!(lay5, 5);
    mk_lay_detour!(lay6, 6);
    mk_lay_detour!(lay7, 7);

    pub fn install_layout_hook() -> String {
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize;
        if base == 0 {
            return "[elid-layout] no module handle".into();
        }
        let detours: [usize; 8] = [
            lay0 as usize, lay1 as usize, lay2 as usize, lay3 as usize,
            lay4 as usize, lay5 as usize, lay6 as usize, lay7 as usize,
        ];
        let mut ok = 0;
        for (idx, (rva, pro, steal)) in LAYOUT_TARGETS.iter().enumerate() {
            let entry = base + rva;
            let steal = *steal;
            let cur = unsafe {
                std::slice::from_raw_parts(entry as *const u8, steal)
            };
            if cur[..pro.len()] != pro[..] {
                log_line(&format!("[elid-layout] {idx} @ {entry:#x} prologue mismatch"));
                continue;
            }
            let Some(tramp) =
                (unsafe { crate::mem::alloc_memory_near(entry, 0x40) })
            else {
                log_line(&format!("[elid-layout] {idx} no trampoline"));
                continue;
            };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    entry as *const u8,
                    tramp as *mut u8,
                    steal,
                );
                let tail = (tramp + steal) as *mut u8;
                *tail = 0x48;
                *tail.add(1) = 0xb8;
                std::ptr::write_unaligned(tail.add(2) as *mut usize, entry + steal);
                *tail.add(10) = 0xff;
                *tail.add(11) = 0xe0;
                crate::mem::flush_instruction_cache(tramp, steal + 12);
                if !crate::mem::protect_read_write_exec(entry, steal) {
                    log_line(&format!("[elid-layout] {idx} protect failed"));
                    continue;
                }
                let p = entry as *mut u8;
                *p = 0x48;
                *p.add(1) = 0xb8;
                std::ptr::write_unaligned(p.add(2) as *mut usize, detours[idx]);
                *p.add(10) = 0xff;
                *p.add(11) = 0xe0;
                for i in 12..steal {
                    *p.add(i) = 0x90;
                }
                let _ = crate::mem::protect_read_exec(entry, steal);
                crate::mem::flush_instruction_cache(entry, steal);
            }
            LAYOUT_ORIGS[idx].store(tramp, Ordering::Release);
            log_line(&format!("[elid-layout] {idx} hooked @{entry:#x}"));
            ok += 1;
        }
        format!("[elid-layout] {ok}/8 hooked")
    }

    // ---- vtable-slot patching ------------------------------------------
    // Patch .rdata vtable slots pointing at known +0x390-reading thunk
    // impls: no prologue steal, fires at trait-call time per element type.
    const VT_RVAS: [usize; 6] = [
        0xadbdd0, 0xadbdf0, 0xadbe10, 0xadbe30, 0xadbe70, 0xadbeb0,
    ];
    static VT_COUNT: AtomicUsize = AtomicUsize::new(0);
    static VT_ORIGS: [AtomicUsize; 6] = [
        AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
        AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
    ];

    fn vt_probe(idx: usize, rcx: usize, rdx: usize, r8: usize, r9: usize) -> usize {
        let n = VT_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
        if n < 4 || n % 20000 == 0 {
            log_line(&format!("[elid-vt] call #{n} idx={idx} args {rcx:#x} {rdx:#x} {r8:#x} {r9:#x}"));
        }
        for (tag, arg) in [("rcx", rcx), ("rdx", rdx), ("r8", r8), ("r9", r9)] {
            if arg > 0x10000 && arg < 0x0000_7fff_ffff_ffff && arg % 8 == 0 {
                let rec = arg + 0x390;
                let name_ptr = unsafe { (rec as *const usize).add(2).read() };
                let name_len = unsafe { (rec as *const usize).add(3).read() };
                if (0x140000000..0x158000000).contains(&name_ptr)
                    && (1..=64).contains(&name_len)
                {
                    let bytes = unsafe {
                        std::slice::from_raw_parts(name_ptr as *const u8, name_len)
                    };
                    if bytes.iter().all(|b| b.is_ascii_graphic() || *b == b'-')
                        && bytes.iter().any(|b| b.is_ascii_alphabetic())
                    {
                        if let Ok(name) = std::str::from_utf8(bytes) {
                            if let Ok(mut hits) = LAYOUT_HITS.try_lock() {
                                if hits.len() < 256 && !hits.iter().any(|x| x == name) {
                                    log_line(&format!("VT-HIT idx={idx} {tag}={arg:#x} name={name}"));
                                    hits.push(name.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        let orig: unsafe extern "C" fn(usize, usize, usize, usize) -> usize =
            unsafe { std::mem::transmute(VT_ORIGS[idx].load(Ordering::Relaxed)) };
        unsafe { orig(rcx, rdx, r8, r9) }
    }

    macro_rules! mk_vt_detour {
        ($name:ident, $idx:expr) => {
            unsafe extern "C" fn $name(
                rcx: usize, rdx: usize, r8: usize, r9: usize,
            ) -> usize {
                vt_probe($idx, rcx, rdx, r8, r9)
            }
        };
    }
    mk_vt_detour!(vt0, 0);
    mk_vt_detour!(vt1, 1);
    mk_vt_detour!(vt2, 2);
    mk_vt_detour!(vt3, 3);
    mk_vt_detour!(vt4, 4);
    mk_vt_detour!(vt5, 5);

    // Explicit (slot_rva, orig_rva) pairs: m0 method slots of confirmed
    // element vtable records (docs/seam-recon-notes.md). These fire at
    // trait-dispatch time for that element type.
    const VT2_PATCHES: [(usize, usize); 10] = [
        (0x153139e80 - 0x140000000, 0xaed520),
        (0x153139eb0 - 0x140000000, 0xaed590),
        (0x153139ee0 - 0x140000000, 0xaed600),
        (0x153139f10 - 0x140000000, 0xaed760),
        (0x153139f40 - 0x140000000, 0xaed7e0),
        (0x153139f70 - 0x140000000, 0xaed600),
        (0x153139fa0 - 0x140000000, 0xaed850),
        (0x153139fd0 - 0x140000000, 0xaed8d0),
        (0x15313a000 - 0x140000000, 0xaeb6c0),
        (0x15313a030 - 0x140000000, 0xaeb7c0),
    ];
    static VT2_ORIGS: [AtomicUsize; 10] = [
        AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
        AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
        AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
        AtomicUsize::new(0),
    ];

    fn vt2_probe(idx: usize, rcx: usize, rdx: usize, r8: usize, r9: usize) -> usize {
        let n = VT_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
        if n < 6 || n % 20000 == 0 {
            log_line(&format!("[elid-vt2] call #{n} idx={idx} args {rcx:#x} {rdx:#x} {r8:#x} {r9:#x}"));
        }
        for (tag, arg) in [("rcx", rcx), ("rdx", rdx), ("r8", r8), ("r9", r9)] {
            if arg > 0x10000 && arg < 0x0000_7fff_ffff_ffff && arg % 8 == 0 {
                let rec = arg + 0x390;
                let name_ptr = unsafe { (rec as *const usize).add(2).read() };
                let name_len = unsafe { (rec as *const usize).add(3).read() };
                if (0x140000000..0x158000000).contains(&name_ptr)
                    && (1..=64).contains(&name_len)
                {
                    let bytes = unsafe {
                        std::slice::from_raw_parts(name_ptr as *const u8, name_len)
                    };
                    if bytes.iter().all(|b| b.is_ascii_graphic() || *b == b'-')
                        && bytes.iter().any(|b| b.is_ascii_alphabetic())
                    {
                        if let Ok(name) = std::str::from_utf8(bytes) {
                            if let Ok(mut hits) = LAYOUT_HITS.try_lock() {
                                if hits.len() < 256 && !hits.iter().any(|x| x == name) {
                                    log_line(&format!("VT2-HIT idx={idx} {tag}={arg:#x} name={name}"));
                                    hits.push(name.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        let orig: unsafe extern "C" fn(usize, usize, usize, usize) -> usize =
            unsafe { std::mem::transmute(VT2_ORIGS[idx].load(Ordering::Relaxed)) };
        unsafe { orig(rcx, rdx, r8, r9) }
    }

    macro_rules! mk_vt2_detour {
        ($name:ident, $idx:expr) => {
            unsafe extern "C" fn $name(
                rcx: usize, rdx: usize, r8: usize, r9: usize,
            ) -> usize {
                vt2_probe($idx, rcx, rdx, r8, r9)
            }
        };
    }
    mk_vt2_detour!(vtb0, 0);  mk_vt2_detour!(vtb1, 1);
    mk_vt2_detour!(vtb2, 2);  mk_vt2_detour!(vtb3, 3);
    mk_vt2_detour!(vtb4, 4);  mk_vt2_detour!(vtb5, 5);
    mk_vt2_detour!(vtb6, 6);  mk_vt2_detour!(vtb7, 7);
    mk_vt2_detour!(vtb8, 8);  mk_vt2_detour!(vtb9, 9);

    pub fn install_vtable_hooks() -> String {
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize;
        if base == 0 {
            return "[elid-vt] no module handle".into();
        }
        let detours: [usize; 6] =
            [vt0 as usize, vt1 as usize, vt2 as usize, vt3 as usize,
             vt4 as usize, vt5 as usize];
        // .rdata section bounds (from PE scan on this build), capped by
        // the real module image size.
        const RDATA_RVA: usize = 0x13082000;
        let mut info = unsafe { std::mem::zeroed::<windows_sys::Win32::System::ProcessStatus::MODULEINFO>() };
        let mut image_size = 0usize;
        unsafe {
            let hmod = GetModuleHandleW(std::ptr::null());
            if windows_sys::Win32::System::ProcessStatus::GetModuleInformation(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                hmod,
                &mut info,
                std::mem::size_of_val(&info) as u32,
            ) != 0
            {
                image_size = info.SizeOfImage as usize;
            }
        }
        let RDATA_SIZE: usize = if image_size > RDATA_RVA + 8 {
            image_size - RDATA_RVA - 8
        } else {
            return "[elid-vt] no image size".into();
        };
        let start = base + RDATA_RVA;
        let mut patched = 0usize;
        for (idx, rva) in VT_RVAS.iter().enumerate() {
            let target = base + rva;
            VT_ORIGS[idx].store(target, Ordering::Release);
            let mut off = 0usize;
            while off + 8 <= RDATA_SIZE {
                let slot = start + off;
                let v = unsafe { (slot as *const usize).read() };
                if v == target {
                    if unsafe { crate::mem::protect_read_write(slot, 8) } {
                        unsafe {
                            (slot as *mut usize).write(detours[idx]);
                            let _ = crate::mem::protect_read(slot, 8);
                        }
                        patched += 1;
                    }
                }
                off += 8;
            }
            log_line(&format!("[elid-vt] idx {idx} target {target:#x} slots done"));
        }
        let detours2: [usize; 10] = [
            vtb0 as usize, vtb1 as usize, vtb2 as usize, vtb3 as usize,
            vtb4 as usize, vtb5 as usize, vtb6 as usize, vtb7 as usize,
            vtb8 as usize, vtb9 as usize,
        ];
        for (idx, (slot_rva, orig_rva)) in VT2_PATCHES.iter().enumerate() {
            let slot = base + slot_rva;
            let target = base + orig_rva;
            if unsafe { (slot as *const usize).read() } != target {
                log_line(&format!("[elid-vt2] {idx} slot {slot:#x} content mismatch"));
                continue;
            }
            if unsafe { crate::mem::protect_read_write(slot, 8) } {
                unsafe {
                    (slot as *mut usize).write(detours2[idx]);
                    let _ = crate::mem::protect_read(slot, 8);
                }
                VT2_ORIGS[idx].store(target, Ordering::Release);
                patched += 1;
            }
        }
        format!("[elid-vt] {patched} slots patched")
    }

    pub fn dump_layout_log() {
        let n = LAYOUT_COUNT.load(Ordering::Relaxed);
        let hits = LAYOUT_HITS.lock().map(|h| h.len()).unwrap_or(0);
        log_line(&format!("[elid-layout] {n} calls, {hits} unique names"));
    }

    // ---- live-vtable layout hook -----------------------------------------
    // The element is moved into its AnyElement box before layout, so a
    // watchpoint on the .id()-time address never fires. Instead: the live
    // element itself points at its REAL vtable (image .rdata). Read it from
    // a captured element and patch slot 3 (m0 = request_layout) live —
    // every layout pass of that element type then routes through our probe
    // with the live element as an arg, exactly the write point Sunbird uses.
    static DYN_M0_ORIGS: [AtomicUsize; 4] = [
        AtomicUsize::new(0), AtomicUsize::new(0),
        AtomicUsize::new(0), AtomicUsize::new(0),
    ];
    static DYN_VT_PATCHED: Mutex<Vec<usize>> = Mutex::new(Vec::new());
    static DYN_VT_HITS: AtomicUsize = AtomicUsize::new(0);

    #[repr(C)]
    struct Ret2(usize, usize);

    fn vt_dyn_probe(idx: usize, rcx: usize, rdx: usize, r8: usize, r9: usize) {
        for (tag, arg) in [("rcx", rcx), ("rdx", rdx), ("r8", r8), ("r9", r9)] {
            if arg > 0x10000 && arg < 0x0000_7fff_ffff_ffff && arg % 8 == 0 {
                let rec = arg + 0x390;
                let niche = unsafe { (rec as *const u8).read() };
                if niche != 0xff {
                    let name_ptr = unsafe { (rec as *const usize).add(2).read() };
                    let name_len = unsafe { (rec as *const usize).add(3).read() };
                    if (0x140000000..0x158000000).contains(&name_ptr)
                        && (1..=64).contains(&name_len)
                    {
                        let bytes = unsafe {
                            std::slice::from_raw_parts(name_ptr as *const u8, name_len)
                        };
                        if let Ok(name) = std::str::from_utf8(bytes) {
                            let n = DYN_VT_HITS.fetch_add(1, Ordering::Relaxed) + 1;
                            if n < 40 {
                                log_line(&format!(
                                    "VTDYN-HIT m0#{idx} {tag}={arg:#x} name={name}"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    macro_rules! mk_dyn {
        ($name:ident, $idx:expr) => {
            unsafe extern "C" fn $name(
                rcx: usize,
                rdx: usize,
                r8: usize,
                r9: usize,
            ) -> Ret2 {
                vt_dyn_probe($idx, rcx, rdx, r8, r9);
                let orig: unsafe extern "C" fn(usize, usize, usize, usize) -> Ret2 =
                    unsafe { std::mem::transmute(DYN_M0_ORIGS[$idx].load(Ordering::Relaxed)) };
                unsafe { orig(rcx, rdx, r8, r9) }
            }
        };
    }
    mk_dyn!(vt_dyn0, 0);
    mk_dyn!(vt_dyn1, 1);
    mk_dyn!(vt_dyn2, 2);
    mk_dyn!(vt_dyn3, 3);

    /// The concrete element has no vtable inside: erasure happens when it is
    /// boxed into an AnyElement {data@0, vtable@8} record in the parent's
    /// children storage. Find that record by scanning committed heap for a
    /// qword == elem immediately followed by an image .rdata pointer — then
    /// patch that vtable's slot 3 (m0 = request_layout). Gated by
    /// PHOENIX_ELID_WATCH=1.
    fn patch_live_vtable(elem: usize, base: usize) {
        if std::env::var("PHOENIX_ELID_WATCH").ok().as_deref() != Some("1") {
            return;
        }
        let rdata_lo = base + 0x13082000;
        let rdata_hi = base + 0x15800000;
        let text_lo = base + 0x400000;
        let text_hi = base + 0x13082000;
        // Walk committed memory for the {elem, vtable} pair. Read via
        // ReadProcessMemory on our own process: regions can be decommitted
        // mid-scan and a raw dereference would AV (proved fatal once).
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows_sys::Win32::System::Memory::{
            VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD,
            PAGE_NOACCESS,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let hproc = unsafe { GetCurrentProcess() };
        let mut buf = vec![0u8; 0x10_0000];
        let mut addr = 0usize;
        let mut hits = 0usize;
        while addr < 0x7fff_ffff_ffff && hits < 4 {
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let got = unsafe {
                VirtualQuery(
                    addr as *const core::ffi::c_void,
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if got == 0 {
                break;
            }
            let size = mbi.RegionSize;
            let prot = mbi.Protect;
            // Heap objects live above 0x100_0000_0000 in this client;
            // skipping lower regions halves the scan surface.
            let readable = mbi.State == MEM_COMMIT
                && prot & (PAGE_NOACCESS | PAGE_GUARD) == 0
                && size < 0x4000_0000
                && (mbi.BaseAddress as usize) >= 0x100_0000_0000;
            if readable {
                let mut q = mbi.BaseAddress as usize;
                let end = q + size;
                while q < end {
                    let chunk = (end - q).min(buf.len());
                    let mut nread = 0usize;
                    let ok = unsafe {
                        ReadProcessMemory(
                            hproc,
                            q as *const core::ffi::c_void,
                            buf.as_mut_ptr() as *mut core::ffi::c_void,
                            chunk,
                            &mut nread,
                        )
                    };
                    if ok != 0 && nread >= 16 {
                        let nq = nread / 8;
                        for k in 0..nq.saturating_sub(1) {
                            let v = unsafe {
                                (buf.as_ptr() as *const usize).add(k).read()
                            };
                            if v == elem {
                                let vt = unsafe {
                                    (buf.as_ptr() as *const usize).add(k + 1).read()
                                };
                                if (rdata_lo..rdata_hi).contains(&vt) && vt % 8 == 0 {
                                    let s0 = unsafe { (vt as *const usize).read() };
                                    let s3 = unsafe {
                                        (vt as *const usize).add(3).read()
                                    };
                                    if (text_lo..text_hi).contains(&s0)
                                        && (text_lo..text_hi).contains(&s3)
                                    {
                                        hits += 1;
                                        patch_vt_slot3(vt, text_lo, text_hi);
                                    }
                                }
                            }
                        }
                    }
                    q += chunk;
                }
            }
            addr = mbi.BaseAddress as usize + size;
        }
        if hits > 0 {
            log_line(&format!("[elid-vtdyn] {hits} AnyElement records patched for elem={elem:#x}"));
        }
    }

    fn patch_vt_slot3(vt: usize, text_lo: usize, text_hi: usize) {
        let s3 = unsafe { (vt as *const usize).add(3).read() };
        if !(text_lo..text_hi).contains(&s3) {
            return;
        }
        let idx = {
            let mut done = match DYN_VT_PATCHED.lock() {
                Ok(d) => d,
                Err(_) => return,
            };
            if done.contains(&vt) {
                return;
            }
            if done.len() >= 4 {
                return;
            }
            done.push(vt);
            done.len() - 1
        };
        let slot = vt + 3 * 8;
        if unsafe { crate::mem::protect_read_write(slot, 8) } {
            let det = [vt_dyn0, vt_dyn1, vt_dyn2, vt_dyn3][idx];
            unsafe {
                (slot as *mut usize).write(det as usize);
                let _ = crate::mem::protect_read(slot, 8);
            }
            DYN_M0_ORIGS[idx].store(s3, Ordering::Release);
            log_line(&format!(
                "[elid-vtdyn] patched vt={vt:#x} slot3 orig={s3:#x}"
            ));
        } else {
            log_line(&format!("[elid-vtdyn] protect failed vt={vt:#x}"));
        }
    }

    /// Capture the .id() call-site: the return address on our stack is the
    /// builder's next instruction — identifies the concrete builder fn for
    /// each element name. Gated by PHOENIX_ELID_WATCH=1, name filter shared.
    fn maybe_capture_callsite(name: &str) {
        if std::env::var("PHOENIX_ELID_WATCH").ok().as_deref() != Some("1") {
            return;
        }
        let target = std::env::var("PHOENIX_ELID_WATCH_NAME")
            .unwrap_or_else(|_| "dm-nitro-row".to_string());
        if name != target {
            return;
        }
        use windows_sys::Win32::System::Diagnostics::Debug::RtlCaptureStackBackTrace;
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        let mut frames = [0usize; 6];
        let n = unsafe {
            RtlCaptureStackBackTrace(1, 6, frames.as_mut_ptr() as *mut _, std::ptr::null_mut())
        };
        let base = unsafe { GetModuleHandleW(std::ptr::null()) as usize };
        let mut out = String::new();
        for i in 0..n as usize {
            let rva = frames[i].wrapping_sub(base);
            out.push_str(&format!(" f{i}=rva{rva:#x}"));
        }
        static LOGGED: AtomicUsize = AtomicUsize::new(0);
        if LOGGED.fetch_add(1, Ordering::Relaxed) < 12 {
            log_line(&format!("[elid-callsite] {name}:{out}"));
        }
    }

    pub fn maybe_patch_live_vtable(name: &str, elem: usize) {
        if std::env::var("PHOENIX_ELID_WATCH").ok().as_deref() != Some("1") {
            return;
        }
        let target = std::env::var("PHOENIX_ELID_WATCH_NAME")
            .unwrap_or_else(|_| "dm-nitro-row".to_string());
        if name != target {
            return;
        }
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        let base = unsafe { GetModuleHandleW(std::ptr::null()) as usize };
        // Delay: at .id()-time the element is still in the builder; the
        // AnyElement box appears only after the chain completes. Rescan
        // briefly later, hunting both {elem,vt} pairs and moved copies
        // (the +0x390 id record survives the move).
        let name_owned = name.to_string();
        std::thread::spawn(move || {
            for delay in [100u64, 400] {
                std::thread::sleep(std::time::Duration::from_millis(delay));
                patch_live_vtable(elem, base);
                // Moved-copy hunt: find live objects whose +0x3a0 still
                // points at our name — those are the boxed element.
                let name_ptr = name_owned.as_ptr() as usize;
                let name_len = name_owned.len();
                scan_for_id_copies(name_ptr, name_len, base);
            }
        });
    }

    /// Find live elements carrying the same ElementId record (moved copies
    /// of a captured element): scan for qword==name_ptr followed by
    /// qword==name_len — that's the +0x3a0/+0x3a8 slot inside a live
    /// element at a different address. Then patch each copy's vtable.
    fn scan_for_id_copies(name_ptr: usize, name_len: usize, base: usize) {
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows_sys::Win32::System::Memory::{
            VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD,
            PAGE_NOACCESS,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let rdata_lo = base + 0x13082000;
        let text_lo = base + 0x400000;
        let text_hi = base + 0x13082000;
        let hproc = unsafe { GetCurrentProcess() };
        let mut buf = vec![0u8; 0x10_0000];
        let mut found: Vec<usize> = Vec::new();
        let mut addr = 0x100_0000_0000usize;
        while addr < 0x7fff_ffff_ffff {
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            if unsafe {
                VirtualQuery(
                    addr as *const core::ffi::c_void,
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            } == 0
            {
                break;
            }
            let size = mbi.RegionSize;
            if mbi.State == MEM_COMMIT
                && mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD) == 0
                && size < 0x4000_0000
                && (mbi.BaseAddress as usize) >= 0x100_0000_0000
            {
                let mut q = mbi.BaseAddress as usize;
                let end = q + size;
                while q < end {
                    let chunk = (end - q).min(buf.len());
                    let mut nread = 0usize;
                    let ok = unsafe {
                        ReadProcessMemory(
                            hproc,
                            q as *const core::ffi::c_void,
                            buf.as_mut_ptr() as *mut core::ffi::c_void,
                            chunk,
                            &mut nread,
                        )
                    };
                    if ok != 0 && nread >= 16 {
                        let nq = nread / 8;
                        for k in 0..nq.saturating_sub(1) {
                            let v = unsafe {
                                (buf.as_ptr() as *const usize).add(k).read()
                            };
                            if v == name_ptr {
                                let nl = unsafe {
                                    (buf.as_ptr() as *const usize).add(k + 1).read()
                                };
                                if nl == name_len {
                                    // record lives at found+0x3a0 inside elem
                                    let elem2 = q + k * 8 - 0x3a0;
                                    if !found.contains(&elem2) {
                                        found.push(elem2);
                                    }
                                }
                            }
                        }
                    }
                    q += chunk;
                }
            }
            addr = mbi.BaseAddress as usize + size;
        }
        // For each live element copy, find its {elem2, vtable} record.
        for e2 in found {
            patch_live_vtable(e2, base);
        }
        let _ = (rdata_lo, text_lo, text_hi);
    }

    // Hardware watchpoint recon: a data breakpoint on element+0x390 makes
    // every reader of the ElementId record (niche check / id push in
    // Drawable::request_layout) reveal its own RIP â€” dynamic locator for
    // the layout-time write point, no static analysis needed. Gated by
    // PHOENIX_ELID_WATCH=1, target name PHOENIX_ELID_WATCH_NAME (default
    // dm-nitro-row).
    static WATCH_RIPS: Mutex<Vec<usize>> = Mutex::new(Vec::new());
    static WATCH_ADDR: AtomicUsize = AtomicUsize::new(0);
    static WATCH_ADDRS: Mutex<[usize; 4]> = Mutex::new([0; 4]);

    unsafe extern "system" fn watch_handler(
        info: *mut windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
    ) -> i32 {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH,
        };
        let info = unsafe { &*info };
        let rec = unsafe { &*info.ExceptionRecord };
        if rec.ExceptionCode as u32 != 0x8000_0004 {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let ctx = unsafe { &mut *info.ContextRecord };
        let dr6 = ctx.Dr6;
        if dr6 & 0xF == 0 {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        // Dr6 bits are sticky — snapshot which bp fired, then clear so the
        // next hit reports only its own bit.
        ctx.Dr6 = 0;
        let rip = ctx.Rip as usize;
        // Log unconditionally first (dedup by rip): the rip filter below
        // used to hide traps raised inside our own DLL, making the
        // self-test blind.
        if let Ok(mut v) = WATCH_RIPS.try_lock() {
            if !v.contains(&rip) && v.len() < 400 {
                v.push(rip);
                log_line(&format!("WATCH-ANY rip={rip:#x} dr6={dr6:#x}"));
            }
        }
        if (0x140_000_000..0x158_000_000).contains(&rip) {
            let rva = rip - 0x140_000_000;
            if let Ok(mut v) = WATCH_RIPS.try_lock() {
                if !v.contains(&rva) {
                    v.push(rva);
                    log_line(&format!("WATCH-READ rip={rip:#x} rva={rva:#x}"));
                }
            }
        }
        // Data breakpoints are traps: the reading instruction already
        // completed, so continuing does not re-trigger it.
        EXCEPTION_CONTINUE_EXECUTION
    }

    pub fn install_watch_handler() {
        use windows_sys::Win32::System::Diagnostics::Debug::AddVectoredExceptionHandler;
        if std::env::var("PHOENIX_ELID_WATCH").ok().as_deref() != Some("1") {
            return;
        }
        unsafe {
            AddVectoredExceptionHandler(1, Some(watch_handler));
        }
        log_line("[elid-watch] vectored handler installed");
        // Re-arm loop: threads created after arming need the breakpoint too.
        std::thread::spawn(|| loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let addr = WATCH_ADDR.load(Ordering::Relaxed);
            if addr != 0 {
                arm_watch(addr);
            }
            // multi-slot variant: up to 4 addrs packed into one static
            let mut multi = WATCH_ADDRS.lock().unwrap();
            if multi[0] != 0 {
                arm_watch_multi(&multi);
            }
            drop(multi);
        });
        // Self-test: arm a watchpoint on our own static in THIS thread and
        // touch it — if no WATCH-READ selftest line ever appears, hardware
        // breakpoints are being swallowed/cleared process-wide and every
        // negative result from the watch experiments is void.
        if std::env::var("PHOENIX_ELID_WATCHSELFTEST").ok().as_deref() != Some("1") {
            return;
        }
        std::thread::spawn(|| {
            static mut SELFTEST_CELL: usize = 0;
            static VICTIM_READY: AtomicUsize = AtomicUsize::new(0);
            // Victim thread: spin touching the cell forever.
            std::thread::spawn(|| {
                VICTIM_READY.store(1, Ordering::SeqCst);
                loop {
                    unsafe {
                        std::ptr::write_volatile(&raw mut SELFTEST_CELL, 1);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            });
            std::thread::sleep(std::time::Duration::from_secs(4));
            unsafe {
                use windows_sys::Win32::Foundation::CloseHandle;
                use windows_sys::Win32::System::Diagnostics::Debug::{
                    GetThreadContext, SetThreadContext, CONTEXT,
                };
                use windows_sys::Win32::System::Diagnostics::ToolHelp::{
                    CreateToolhelp32Snapshot, Thread32First, Thread32Next,
                    TH32CS_SNAPTHREAD, THREADENTRY32,
                };
                use windows_sys::Win32::System::Threading::{
                    GetCurrentProcessId, GetCurrentThreadId, OpenThread,
                    ResumeThread, SuspendThread, THREAD_GET_CONTEXT,
                    THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
                };
                // Arm every thread except ourselves: one of them is the
                // victim spinning on the cell.
                let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
                let mut te: THREADENTRY32 = std::mem::zeroed();
                te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
                let pid = GetCurrentProcessId();
                let me_id = GetCurrentThreadId();
                let cell = &raw const SELFTEST_CELL as usize;
                let mut armed = 0u32;
                let mut ok = Thread32First(snap, &mut te);
                while ok != 0 {
                    if te.th32OwnerProcessID == pid && te.th32ThreadID != me_id {
                        let h = OpenThread(
                            THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
                            0,
                            te.th32ThreadID,
                        );
                        if !h.is_null() {
                            SuspendThread(h);
                            #[repr(C, align(16))]
                            struct AlignedContext(CONTEXT);
                            let mut raw = AlignedContext(std::mem::zeroed());
                            let ctx = &mut raw.0;
                            ctx.ContextFlags = 0x0010_0010;
                            if GetThreadContext(h, ctx) != 0 && ctx.Dr0 as usize != cell {
                                ctx.Dr0 = cell as u64;
                                ctx.Dr7 = (ctx.Dr7 & !0xF_FFFF) | 0xB0001;
                                if SetThreadContext(h, ctx) != 0 {
                                    armed += 1;
                                }
                            }
                            ResumeThread(h);
                            CloseHandle(h);
                        }
                    }
                    ok = Thread32Next(snap, &mut te);
                }
                CloseHandle(snap);
                log_line(&format!(
                    "[elid-watch] selftest2 armed {armed} threads on cell {cell:#x}"
                ));
            }
        });
    }

    fn arm_watch(addr: usize) {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::Debug::{
            GetThreadContext, SetThreadContext, CONTEXT,
        };
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Thread32First, Thread32Next,
            TH32CS_SNAPTHREAD, THREADENTRY32,
        };
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcessId, GetCurrentThreadId, OpenThread, ResumeThread,
            SuspendThread, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT,
            THREAD_SUSPEND_RESUME,
        };
        const CONTEXT_DEBUG_REGISTERS: u32 = 0x0010_0010;
        let mut seen = 0u32;
        let mut opened = 0u32;
        let mut got = 0u32;
        let mut set = 0u32;
        let mut last_err = 0u32;
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snap == INVALID_HANDLE_VALUE {
                log_line("[elid-watch] snapshot failed");
                return;
            }
            let mut te: THREADENTRY32 = std::mem::zeroed();
            te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            let pid = GetCurrentProcessId();
            let me = GetCurrentThreadId();
            let mut ok = Thread32First(snap, &mut te);
            while ok != 0 {
                if te.th32OwnerProcessID == pid && te.th32ThreadID != me {
                    seen += 1;
                    let h = OpenThread(
                        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
                        0,
                        te.th32ThreadID,
                    );
                    if !h.is_null() {
                        opened += 1;
                        SuspendThread(h);
                        // windows-sys x64 CONTEXT lacks align(16) but the
                        // kernel requires it — misaligned pointers fail
                        // GetThreadContext with ERROR_NOACCESS (0x3e6).
                        #[repr(C, align(16))]
                        struct AlignedContext(CONTEXT);
                        let mut raw = AlignedContext(std::mem::zeroed());
                        let ctx = &mut raw.0;
                        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                        let gok = GetThreadContext(h, ctx);
                        if gok == 0 {
                            last_err = windows_sys::Win32::Foundation::GetLastError();
                        }
                        if gok != 0 {
                            got += 1;
                            // skip if already armed on this address
                            if ctx.Dr0 as usize != addr {
                                ctx.Dr0 = addr as u64;
                                // L0=1, RW0=11 (break read+write), LEN0=10 (8 bytes)
                                ctx.Dr7 = (ctx.Dr7 & !0xF_0003) | 0xB_0001;
                                if SetThreadContext(h, ctx) != 0 {
                                    set += 1;
                                } else {
                                    last_err = windows_sys::Win32::Foundation::GetLastError();
                                }
                            }
                        }
                        ResumeThread(h);
                        CloseHandle(h);
                    }
                }
                ok = Thread32Next(snap, &mut te);
            }
            CloseHandle(snap);
        }
        log_line(&format!(
            "[elid-watch] arm {addr:#x} seen={seen} opened={opened} got={got} set={set} err={last_err:#x}"
        ));
    }

    /// All-thread variant of arm_watch: arms DR0..DR3 on up to 4 addresses
    /// on every thread (needed when consumers run on non-builder threads).
    fn arm_watch_multi(addrs: &[usize; 4]) {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::Debug::{
            GetThreadContext, SetThreadContext, CONTEXT,
        };
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Thread32First, Thread32Next,
            TH32CS_SNAPTHREAD, THREADENTRY32,
        };
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcessId, OpenThread, ResumeThread, SuspendThread,
            THREAD_GET_CONTEXT, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
        };
        const CONTEXT_DEBUG_REGISTERS: u32 = 0x0010_0010;
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snap == INVALID_HANDLE_VALUE {
                return;
            }
            let mut te: THREADENTRY32 = std::mem::zeroed();
            te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            let pid = GetCurrentProcessId();
            let mut ok = Thread32First(snap, &mut te);
            while ok != 0 {
                if te.th32OwnerProcessID == pid {
                    let h = OpenThread(
                        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
                        0,
                        te.th32ThreadID,
                    );
                    if !h.is_null() {
                        SuspendThread(h);
                        #[repr(C, align(16))]
                        struct AlignedContext(CONTEXT);
                        let mut raw = AlignedContext(std::mem::zeroed());
                        let ctx = &mut raw.0;
                        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                        if GetThreadContext(h, ctx) != 0
                            && ctx.Dr0 as usize != addrs[0]
                        {
                            ctx.Dr0 = addrs[0] as u64;
                            ctx.Dr1 = addrs[1] as u64;
                            ctx.Dr2 = addrs[2] as u64;
                            ctx.Dr3 = addrs[3] as u64;
                            ctx.Dr7 = 0xBBBB_0055;
                            SetThreadContext(h, ctx);
                        }
                        ResumeThread(h);
                        CloseHandle(h);
                    }
                }
                ok = Thread32Next(snap, &mut te);
            }
            CloseHandle(snap);
        }
    }

    /// In-frame consumer watch: arm ALL FOUR debug registers on candidate
    /// style fields of THIS element inside the .id() detour. The conversion
    /// reads those fields microseconds later on the SAME thread, so the
    /// first traps report the exact extractor instructions (RIP) — a direct
    /// xref to the field-consumption code, no static analysis needed.
    /// Gated by PHOENIX_ELID_FRAMEWATCH=1, same name filter as the watch.
    pub fn maybe_arm_framewatch(name: &str, elem: usize) {
        if std::env::var("PHOENIX_ELID_FRAMEWATCH").ok().as_deref() != Some("1") {
            return;
        }
        let target = std::env::var("PHOENIX_ELID_WATCH_NAME")
            .unwrap_or_else(|_| "dm-nitro-row".to_string());
        if name != target {
            return;
        }
        unsafe {
            use windows_sys::Win32::System::Diagnostics::Debug::{
                GetThreadContext, SetThreadContext, CONTEXT,
            };
            use windows_sys::Win32::System::Threading::GetCurrentThread;
            #[repr(C, align(16))]
            struct AlignedContext(CONTEXT);
            let mut raw = AlignedContext(std::mem::zeroed());
            let ctx = &mut raw.0;
            ctx.ContextFlags = 0x0010_0010;
            let me = GetCurrentThread();
            if GetThreadContext(me, ctx) != 0 {
                // Arm on the first qword of the first four distinct heap
                // targets reachable from the element's copied prefix
                // [elem, elem+0x88). Those boxed sub-objects (style
                // refinements, shared records) ARE read at layout/paint
                // time every frame — traps reveal the consumer code.
                let mut tgts: [usize; 4] = [0; 4];
                let mut n = 0usize;
                for qi in 0..0x11usize {
                    let v = (elem as *const usize).add(qi).read();
                    if (0x1_0000_0000..0x0000_7fff_ffff_ffff).contains(&v)
                        && !tgts[..n].contains(&v)
                    {
                        // plausible committed heap: sanity-check readable
                        let probe = v as *const usize;
                        let first = std::panic::catch_unwind(|| unsafe {
                            probe.read()
                        });
                        if first.is_ok() {
                            tgts[n] = v;
                            n += 1;
                            if n == 4 {
                                break;
                            }
                        }
                    }
                }
                if n == 0 {
                    return;
                }
                ctx.Dr0 = tgts[0] as u64;
                ctx.Dr1 = tgts[1] as u64;
                ctx.Dr2 = tgts[2] as u64;
                ctx.Dr3 = tgts[3] as u64;
                log_line(&format!(
                    "[elid-fwatch] targets {:#x} {:#x} {:#x} {:#x}",
                    tgts[0], tgts[1], tgts[2], tgts[3]
                ));
                if let Ok(mut m) = WATCH_ADDRS.try_lock() {
                    if m[0] == 0 && tgts[0] != 0 {
                        *m = tgts;
                    }
                }
                // L0..L3 local enables (0x55) + RW=3,LEN=2 for all four
                ctx.Dr7 = (ctx.Dr7 & 0xFFFF_0000) | 0x55;
                ctx.Dr7 |= 0xBBBB_0000;
                if SetThreadContext(me, ctx) != 0 {
                    log_line(&format!(
                        "[elid-fwatch] armed 4 bps on {name} elem={elem:#x}"
                    ));
                }
            }
        }
    }

    pub fn maybe_arm_watch(name: &str, elem: usize) {
        if std::env::var("PHOENIX_ELID_WATCH").ok().as_deref() != Some("1") {
            return;
        }
        let target = std::env::var("PHOENIX_ELID_WATCH_NAME")
            .unwrap_or_else(|_| "dm-nitro-row".to_string());
        if name == target {
            let addr = elem + 0x390;
            WATCH_ADDR.store(addr, Ordering::Relaxed);
            // Arm the CURRENT thread's debug registers immediately — the
            // element is transient, so waiting for the re-arm loop misses
            // the layout pass that reads this element's id. A thread can
            // update its own DRs via the pseudo-handle without suspension.
            unsafe {
                use windows_sys::Win32::System::Diagnostics::Debug::{
                    GetThreadContext, SetThreadContext, CONTEXT,
                };
                use windows_sys::Win32::System::Threading::GetCurrentThread;
                #[repr(C, align(16))]
                struct AlignedContext(CONTEXT);
                let mut raw = AlignedContext(std::mem::zeroed());
                let ctx = &mut raw.0;
                ctx.ContextFlags = 0x0010_0010;
                let me = GetCurrentThread();
                if GetThreadContext(me, ctx) != 0 {
                    if ctx.Dr0 as usize != addr {
                        ctx.Dr0 = addr as u64;
                        ctx.Dr7 = (ctx.Dr7 & !0xF_0003) | 0xB_0001;
                        if SetThreadContext(me, ctx) != 0 {
                            log_line(&format!(
                                "[elid-watch] self-armed on {name} elem={elem:#x}"
                            ));
                        }
                    }
                }
            }
        }
    }
}

#[cfg(windows)]
pub(crate) fn on_id_hit(name: &str, elem: usize) {
    static PROBE_ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*PROBE_ENABLED
        .get_or_init(|| std::env::var("PHOENIX_ELID_PROBE").ok().as_deref() == Some("1"))
    {
        return;
    }
    imp::on_id_hit(name, elem);
}

#[cfg(windows)]
pub fn install_logged() -> String {
    if std::env::var("PHOENIX_ELID_PROBE").ok().as_deref() != Some("1") {
        return "[elid] disabled (PHOENIX_ELID_PROBE!=1)".to_string();
    }
    // The table we are hunting is built by client init — scan late, twice.
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(20));
        let result = std::panic::catch_unwind(imp::run)
            .unwrap_or_else(|_| "[elid] panic".to_string());
        imp::log_line(&format!("pass image -> {result}"));
        let heap = std::panic::catch_unwind(imp::heap_scan)
            .unwrap_or_else(|_| "[elid-heap] panic".to_string());
        imp::log_line(&format!("pass heap -> {heap}"));
    });
    // .id() hook is owned by `element_rules` and forwards hits to `on_id_hit`.
    std::thread::spawn(|| loop {
        std::thread::sleep(std::time::Duration::from_secs(15));
        imp::dump_id_log();
    });
    // Layout-time probe: does the ElementId record survive to layout, and
    // which arg is the element? Validates the hybrid write-point design.
    let vthook = std::panic::catch_unwind(imp::install_vtable_hooks)
        .unwrap_or_else(|_| "[elid-vt] panic".to_string());
    imp::log_line(&format!("vt-hook -> {vthook}"));
    let lhook = std::panic::catch_unwind(imp::install_layout_hook)
        .unwrap_or_else(|_| "[elid-layout] panic".to_string());
    imp::log_line(&format!("layout-hook -> {lhook}"));
    // Element boxing/conversion hook — the real write point (fields
    // complete post-.id(), consumed here into the layout node).
    let bhook = std::panic::catch_unwind(imp::install_box_hook)
        .unwrap_or_else(|_| "[elid-box] panic".to_string());
    imp::log_line(&format!("box-hook -> {bhook}"));
    // Hardware watchpoint on element+0x390: dynamic locator for every
    // reader of the ElementId record (the layout-time write point).
    std::panic::catch_unwind(imp::install_watch_handler)
        .unwrap_or_else(|_| imp::log_line("[elid-watch] panic installing"));
    format!("[elid] probe scheduled (+20s); id-hook via element_rules; layout-hook {lhook}")
}

#[cfg(not(windows))]
pub fn install_logged() -> String {
    "[elid] windows-only".to_string()
}
