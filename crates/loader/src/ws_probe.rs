//! Empirical multi-probe for the outbound TLS/ws write path: temporarily
//! hooks several candidate native functions at once and logs their argument
//! registers plus a small memory dump into a lock-free ring buffer, drained
//! to ws-probe.log. Enabled only with PHOENIX_PROBE_WS=1. Used to pin the
//! real outbound gateway seam ABI by observing passive traffic (heartbeats)
//! — no account actions involved.

use std::sync::atomic::{AtomicUsize, Ordering};

use phoenix_gateway::Mem;

use crate::gateway::collect_image;
use crate::mem;

pub(crate) struct ProbeDef {
    pub name: &'static str,
    pub patch_len: usize,
    pub anchor: &'static [u8],
    /// big-object dump instead of the register-window one: which argument
    /// register holds the object to dump into the big ring (0 = off,
    /// 1 = rcx, 2 = rdx).
    pub big_reg: u8,
}

// Generated against DiscordDevelopment 2.0.101497 .text — each anchor is the
// shortest unique byte sequence at the candidate rva; patch_len is the
// shortest instruction-aligned length >= 12 (entry patch size).
pub(crate) const PROBES: &[ProbeDef] = &[
    ProbeDef { name: "ser_e8b7a60", patch_len: 13, anchor: &[0x55,0x41,0x56,0x56,0x57,0x53,0x48,0x81,0xec,0xa0,0x2,0x0,0x0,0x48,0x8d,0xac,0x24,0x80,0x0,0x0,0x0,0x48,0xc7,0x85,0x18,0x2,0x0,0x0,0xfe,0xff,0xff,0xff,0x48,0xc7,0x45,0xb0], big_reg: 0 },
    ProbeDef { name: "orch_e8b2020", patch_len: 12, anchor: &[0x55,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x56,0x57,0x53,0x48,0x81,0xec,0x98,0x3,0x0,0x0,0x48,0x8d,0xac,0x24,0x80,0x0,0x0,0x0,0x66,0xf,0x7f,0xb5,0x0,0x3,0x0,0x0,0x48,0xc7,0x85,0xf8,0x2,0x0,0x0,0xfe,0xff,0xff,0xff,0x4d,0x89], big_reg: 0 },
    ProbeDef { name: "tail_e8b5db0", patch_len: 18, anchor: &[0x55,0x56,0x57,0x48,0x81,0xec,0x50,0x2,0x0,0x0,0x48,0x8d,0xac,0x24,0x80,0x0,0x0,0x0,0x48,0xc7,0x85,0xc8,0x1,0x0,0x0,0xfe,0xff,0xff,0xff,0x48,0x89,0xd7,0x48,0x89,0xce,0x48,0x83,0xba,0xd8,0x1], big_reg: 0 },
    ProbeDef { name: "reg_e889850", patch_len: 12, anchor: &[0x55,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x56,0x57,0x53,0x48,0x81,0xec,0x18,0x2,0x0,0x0,0x48,0x8d,0xac,0x24,0x80,0x0,0x0,0x0,0xf,0x29,0xb5,0x80,0x1,0x0,0x0,0x48,0xc7,0x85,0x78,0x1,0x0,0x0,0xfe,0xff,0xff,0xff,0x4c,0x89,0xce], big_reg: 0 },
    ProbeDef { name: "fn_119ef9e3", patch_len: 15, anchor: &[0x55,0x41,0x57,0x41,0x56,0x56,0x57,0x53,0x48,0x81,0xec,0x78,0x2,0x0,0x0,0x48,0x8d,0xac,0x24,0x80,0x0,0x0,0x0,0x48,0xc7,0x85,0xf0,0x1,0x0,0x0,0xfe,0xff,0xff,0xff,0x80,0x79], big_reg: 0 },
    ProbeDef { name: "t_e880ee0", patch_len: 12, anchor: &[0x55,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x56,0x57,0x53,0xb8,0x58,0x62,0x00,0x00,0xe8,0x4a,0xaa], big_reg: 0 },
    ProbeDef { name: "t_e882a70", patch_len: 12, anchor: &[0x55,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x56,0x57,0x53,0xb8,0xc8,0x34,0x00,0x00,0xe8,0xba,0x8e], big_reg: 0 },
    ProbeDef { name: "push_e8af440", patch_len: 12, anchor: &[0x55,0x56,0x57,0x48,0x83,0xec,0x30,0x48,0x8d,0x6c,0x24,0x30,0x48,0xc7,0x45,0xf8,0xfe,0xff,0xff,0xff,0x48,0x89,0x55,0xf0,0x48,0x89,0xce,0x48,0x8b,0x79,0x10,0x48,0x3b,0x39,0x75,0x9,0x48,0x89,0xf1,0xe8,0x64,0x2f,0x49,0xf2], big_reg: 0 },
    // record/dispatch stage: calls both the orchestrator and the telemetry
    // wrapper, so its first arg should be the full event/request object.
    ProbeDef { name: "rec_e8b4d20", patch_len: 19, anchor: &[0x55,0x56,0x57,0x53,0x48,0x81,0xec,0xf8,0x0,0x0,0x0,0x48,0x8d,0xac,0x24,0x80,0x0,0x0,0x0,0x48,0xc7,0x45,0x70,0xfe,0xff,0xff,0xff,0x4c,0x89,0xc8], big_reg: 2 },
    // central event router: dispatches to the per-family record stages.
    ProbeDef { name: "rtr_f30fb90", patch_len: 12, anchor: &[0x55,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x56,0x57,0x53,0x48,0x81,0xec,0xf8,0x5,0x0,0x0,0x48,0x8d,0xac,0x24,0x80,0x0,0x0,0x0,0x48,0xc7,0x85,0x70,0x5,0x0,0x0,0xfe,0xff,0xff,0xff,0x4c,0x89,0x85,0x58,0x5,0x0,0x0], big_reg: 1 },
];

const RING_ENTRIES: usize = 224;
const RCX_DUMP: usize = 32;
const RDX_DUMP: usize = 32;
const R8_DUMP: usize = 256;
const DUMP_LEN: usize = RCX_DUMP + RDX_DUMP + R8_DUMP;
const REC_SIZE: usize = 48 + DUMP_LEN;
const PER_PROBE_CAP: usize = 80;

static RING: [AtomicUsize; RING_ENTRIES * (REC_SIZE / 8)] =
    [const { AtomicUsize::new(0) }; RING_ENTRIES * (REC_SIZE / 8)];
static WRITE_IDX: AtomicUsize = AtomicUsize::new(0);
static PER_PROBE: [AtomicUsize; 16] = [const { AtomicUsize::new(0) }; 16];

// ---- op submit dispatcher probe (PHOENIX_PROBE_OP=1) ----
// The dispatcher head is `movzx eax, byte [rcx+0xa71]; lea rcx,[rip+disp]`;
// on entry rcx is the op object. The probe copies up to OP_DUMP_MAX bytes of
// the object into a big ring so the exact field offsets of text payloads can
// be derived offline per op kind.
pub(crate) const OP_KIND_OFF: usize = 0xa71;
pub(crate) const OP_DUMP_MAX: usize = 2688;
const BIG_SLOTS: usize = 4;
const BIG_CANDIDATES: usize = 10;
const CAND_BYTES: usize = 96;
// header (64) + object dump + per-candidate (offset,len,bytes) records
const BIG_SLOT_BYTES: usize = OP_DUMP_MAX + 64 + BIG_CANDIDATES * (16 + CAND_BYTES);
const BIG_WORDS: usize = BIG_SLOT_BYTES / 8;

static BIG_RING: [AtomicUsize; BIG_SLOTS * BIG_WORDS] =
    [const { AtomicUsize::new(0) }; BIG_SLOTS * BIG_WORDS];
static OP_WRITE_IDX: AtomicUsize = AtomicUsize::new(0);

fn big_slot(idx: usize) -> *mut usize {
    let slot = (idx % BIG_SLOTS) * BIG_WORDS;
    unsafe { BIG_RING.as_ptr().add(slot) as *mut usize }
}

/// movzx eax, byte ptr [rcx+0xa71]; lea rcx, [rip+disp32] — same anchor as
/// the submit seam in ops.rs.
const OP_DISPATCH_ANCHOR: &[u8] = b"\x0f\xb6\x81\x71\x0a\x00\x00\x48\x8d\x0d";

/// Probe entry for the op dispatcher: records the op kind byte and copies the
/// op object into the big ring, clamped to the end of its memory region.
#[cfg(windows)]
unsafe extern "C" fn probe_entry_op(
    rcx: usize,
    _rdx: usize,
    _r8: usize,
    _r9: usize,
    _probe: usize,
) {
    probe_entry_big(rcx)
}

/// Big-object dump variant reading the object pointer from rdx: the
/// record-stage functions receive the per-request event object there.
#[cfg(windows)]
unsafe extern "C" fn probe_entry_big_rdx(
    _rcx: usize,
    rdx: usize,
    _r8: usize,
    _r9: usize,
    _probe: usize,
) {
    probe_entry_big(rdx)
}

#[cfg(windows)]
unsafe fn probe_entry_big(rcx: usize) {
    use windows_sys::Win32::System::Memory::{
        MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_READONLY, PAGE_READWRITE,
        PAGE_WRITECOPY, VirtualQuery,
    };
    if rcx == 0 {
        return;
    }
    let idx = OP_WRITE_IDX.fetch_add(1, Ordering::Relaxed);
    let rec = big_slot(idx);
    unsafe {
        let tick = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        std::ptr::write(rec, tick as usize);
        std::ptr::write(rec.add(1), rcx);
        std::ptr::write(rec.add(2), 0usize); // kind, filled below
        std::ptr::write(rec.add(3), 0usize); // dump len
        let data = (rec as *mut u8).add(64);
        let mut info: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let got = VirtualQuery(
            rcx as *const std::ffi::c_void,
            &mut info,
            std::mem::size_of_val(&info),
        );
        if got == 0
            || info.State != MEM_COMMIT
            || info.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY) == 0
        {
            return;
        }
        let region_end = info.BaseAddress as usize + info.RegionSize;
        let avail = region_end.saturating_sub(rcx);
        let len = avail.min(OP_DUMP_MAX);
        if len == 0 {
            return;
        }
        std::ptr::copy_nonoverlapping(rcx as *const u8, data, len);
        let kind = if len > OP_KIND_OFF {
            *((rcx + OP_KIND_OFF) as *const u8) as usize
        } else {
            usize::MAX
        };
        std::ptr::write(rec.add(2), kind);
        std::ptr::write(rec.add(3), len);
        // follow (ptr, len) candidates inside the object copy and copy the
        // text they point at — the object bytes alone are useless offline
        // because the payloads live behind pointers.
        let cand_base = data.add(OP_DUMP_MAX);
        let scan_len = len.min(OP_KIND_OFF);
        let mut found = 0usize;
        let mut off = 0usize;
        while off + 16 <= scan_len && found < BIG_CANDIDATES {
            let ptr = std::ptr::read_unaligned(data.add(off) as *const usize);
            let second = std::ptr::read_unaligned(data.add(off + 8) as *const usize);
            let third = if off + 24 <= scan_len {
                std::ptr::read_unaligned(data.add(off + 16) as *const usize)
            } else {
                0
            };
            // try (ptr, len) and (ptr, cap, len) readings
            let plen = if (1..=8000usize).contains(&second) {
                second
            } else if (1..=8000usize).contains(&third) {
                third
            } else {
                0
            };
            if plen != 0 && ptr > 0x10000 {
                let mut cinfo: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
                let cgot = VirtualQuery(
                    ptr as *const std::ffi::c_void,
                    &mut cinfo,
                    std::mem::size_of_val(&cinfo),
                );
                if cgot != 0
                    && cinfo.State == MEM_COMMIT
                    && cinfo.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY) != 0
                {
                    let cend = cinfo.BaseAddress as usize + cinfo.RegionSize;
                    let clen = plen.min(CAND_BYTES).min(cend.saturating_sub(ptr));
                    if clen != 0 {
                        let slotp = cand_base.add(found * (16 + CAND_BYTES));
                        std::ptr::write_unaligned(slotp as *mut usize, off);
                        std::ptr::write_unaligned(slotp.add(8) as *mut usize, plen);
                        std::ptr::copy_nonoverlapping(ptr as *const u8, slotp.add(16), clen);
                        found += 1;
                    }
                }
            }
            off += 8;
        }
        std::ptr::write(rec.add(4), found);
    }
}

#[cfg(not(windows))]
unsafe extern "C" fn probe_entry_op(
    _rcx: usize,
    _rdx: usize,
    _r8: usize,
    _r9: usize,
    _probe: usize,
) {
}

#[cfg(not(windows))]
unsafe extern "C" fn probe_entry_big_rdx(
    _rcx: usize,
    _rdx: usize,
    _r8: usize,
    _r9: usize,
    _probe: usize,
) {
}

#[cfg(not(windows))]
unsafe fn probe_entry_big(_rcx: usize) {}

fn ring_record(idx: usize) -> *mut usize {
    let slot = (idx % RING_ENTRIES) * (REC_SIZE / 8);
    unsafe { RING.as_ptr().add(slot) as *mut usize }
}

/// Probe hook entry: log probe index, argument registers and a bounded dump
/// at rdx. Lock-free; never dereferences unchecked memory without probing.
#[cfg(windows)]
unsafe extern "C" fn probe_entry(
    rcx: usize,
    rdx: usize,
    r8: usize,
    r9: usize,
    probe: usize,
) {
    if probe >= PROBES.len() {
        return;
    }
    let n = PER_PROBE[probe].fetch_add(1, Ordering::Relaxed);
    if n >= PER_PROBE_CAP {
        return;
    }
    use windows_sys::Win32::System::Memory::{
        MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_READONLY, PAGE_READWRITE,
        PAGE_WRITECOPY, VirtualQuery,
    };
    let idx = WRITE_IDX.fetch_add(1, Ordering::Relaxed);
    let rec = ring_record(idx);
    unsafe {
        let tick = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        std::ptr::write(rec, tick as usize);
        std::ptr::write(rec.add(1), probe);
        std::ptr::write(rec.add(2), rcx);
        std::ptr::write(rec.add(3), rdx);
        std::ptr::write(rec.add(4), r8);
        std::ptr::write(rec.add(5), r9);
        for i in 0..(DUMP_LEN / 8) {
            std::ptr::write(rec.add(6 + i), 0usize);
        }
        let mut info: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let got = VirtualQuery(
            rdx as *const std::ffi::c_void,
            &mut info,
            std::mem::size_of_val(&info),
        );
        if got != 0
            && info.State == MEM_COMMIT
            && info.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY) != 0
        {
            let end = info.BaseAddress as usize + info.RegionSize;
            let len = RDX_DUMP.min(end.saturating_sub(rdx));
            let dump = (rec.add(6) as *mut u8).add(RCX_DUMP);
            std::ptr::copy_nonoverlapping(rdx as *const u8, dump, len);
        }
        // first DUMP_LEN slice: RCX_DUMP bytes at rcx (event/self object)
        let mut info0: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let got0 = VirtualQuery(
            rcx as *const std::ffi::c_void,
            &mut info0,
            std::mem::size_of_val(&info0),
        );
        if got0 != 0
            && info0.State == MEM_COMMIT
            && info0.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY) != 0
        {
            let end = info0.BaseAddress as usize + info0.RegionSize;
            let len = RCX_DUMP.min(end.saturating_sub(rcx));
            let dump = rec.add(6) as *mut u8;
            std::ptr::copy_nonoverlapping(rcx as *const u8, dump, len);
        }
        // second half of the dump area: R8_DUMP bytes at r8
        let mut info2: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let got2 = VirtualQuery(
            r8 as *const std::ffi::c_void,
            &mut info2,
            std::mem::size_of_val(&info2),
        );
        if got2 != 0
            && info2.State == MEM_COMMIT
            && info2.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY) != 0
        {
            let end = info2.BaseAddress as usize + info2.RegionSize;
            let len = R8_DUMP.min(end.saturating_sub(r8));
            let dump = (rec.add(6) as *mut u8).add(RCX_DUMP + RDX_DUMP);
            std::ptr::copy_nonoverlapping(r8 as *const u8, dump, len);
        }
    }
}

#[cfg(not(windows))]
unsafe extern "C" fn probe_entry(
    _rcx: usize,
    _rdx: usize,
    _r8: usize,
    _r9: usize,
    _probe: usize,
) {
}

/// Passthrough trampoline: replay overwritten prologue bytes, save volatile
/// regs, call probe_entry(rcx, rdx, r8, r9, probe_index), restore, jmp back.
pub(crate) fn emit_probe_thunk(func: usize, handler: usize, replay: &[u8], index: usize) -> Vec<u8> {
    emit_probe_thunk_cont(func, handler, replay, index, replay.len())
}

fn emit_probe_thunk_cont(
    func: usize,
    handler: usize,
    replay: &[u8],
    index: usize,
    cont_off: usize,
) -> Vec<u8> {
    let passthrough = std::env::var("PHOENIX_PROBE_PASSTHROUGH").ok().as_deref() == Some("1");
    let patch_len = cont_off;
    let mut code = Vec::with_capacity(160);
    code.extend_from_slice(replay);
    for b in [0x50u8, 0x51, 0x52] {
        code.push(b); // rax rcx rdx
    }
    code.extend_from_slice(&[0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53]); // r8-r11
    code.push(0x53); // rbx
    code.extend_from_slice(&[0x48, 0x89, 0xe3]); // mov rbx, rsp
    code.extend_from_slice(&[0x48, 0x83, 0xe4, 0xf0]); // and rsp,-16
    code.extend_from_slice(&[0x48, 0x83, 0xec, 0x30]); // sub rsp,0x30
    // stack layout from rbx: [rbx]=rbx, +8=r11, +0x10=r10, +0x18=r9,
    // +0x20=r8, +0x28=rdx, +0x30=rcx, +0x38=rax
    code.extend_from_slice(&[0x48, 0x8b, 0x4b, 0x30]); // mov rcx,[rbx+0x30]
    code.extend_from_slice(&[0x48, 0x8b, 0x53, 0x28]); // mov rdx,[rbx+0x28]
    code.extend_from_slice(&[0x4c, 0x8b, 0x43, 0x20]); // mov r8,[rbx+0x20]
    code.extend_from_slice(&[0x4c, 0x8b, 0x4b, 0x18]); // mov r9,[rbx+0x18]
    // 5th arg: probe index at [rsp+0x20]
    code.extend_from_slice(&[0x49, 0xba]); // mov r10, index
    code.extend_from_slice(&(index as u64).to_le_bytes());
    code.extend_from_slice(&[0x4c, 0x89, 0x54, 0x24, 0x20]); // mov [rsp+0x20], r10
    if !passthrough {
    code.extend_from_slice(&[0x48, 0xb8]); // mov rax, handler
    code.extend_from_slice(&(handler as u64).to_le_bytes());
    code.extend_from_slice(&[0xff, 0xd0]); // call rax
    }
    code.extend_from_slice(&[0x48, 0x89, 0xdc]); // mov rsp, rbx
    code.extend_from_slice(&[0x5b]); // pop rbx
    code.extend_from_slice(&[0x41, 0x5b, 0x41, 0x5a, 0x41, 0x59, 0x41, 0x58]); // r11-r8
    code.extend_from_slice(&[0x5a, 0x59, 0x58]); // rdx rcx rax
    code.extend_from_slice(&[0x48, 0xb8]); // mov rax, func+patch_len
    code.extend_from_slice(&((func + patch_len) as u64).to_le_bytes());
    code.extend_from_slice(&[0xff, 0xe0]); // jmp rax
    code
}



/// Suspend every other thread in the process so a mid-instruction thread
/// cannot execute a half-written patch. Returns the suspended handles.
#[cfg(windows)]
pub(crate) fn suspend_other_threads() -> Vec<usize> {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First,
        Thread32Next,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentThreadId, GetCurrentProcessId, OpenThread, SuspendThread,
        THREAD_SUSPEND_RESUME,
    };
    let mut handles = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap.is_null() || snap == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return handles;
        }
        let pid = GetCurrentProcessId();
        let tid = GetCurrentThreadId();
        let mut e: THREADENTRY32 = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        if Thread32First(snap, &mut e) != 0 {
            loop {
                if e.th32OwnerProcessID == pid && e.th32ThreadID != tid {
                    let h = OpenThread(THREAD_SUSPEND_RESUME, 0, e.th32ThreadID);
                    if !h.is_null() {
                        if SuspendThread(h) != u32::MAX {
                            handles.push(h as usize);
                        } else {
                            windows_sys::Win32::Foundation::CloseHandle(h);
                        }
                    }
                }
                if Thread32Next(snap, &mut e) == 0 {
                    break;
                }
            }
        }
        windows_sys::Win32::Foundation::CloseHandle(snap);
    }
    handles
}

#[cfg(windows)]
pub(crate) fn resume_threads(handles: &[usize]) {
    use windows_sys::Win32::System::Threading::ResumeThread;
    for &h in handles {
        unsafe {
            ResumeThread(h as _);
            windows_sys::Win32::Foundation::CloseHandle(h as _);
        }
    }
}

fn dbg_log(msg: &str) {
    use std::io::Write;
    let path = phoenix_plugin_runtime::config::default_config_root().join("ws-probe-install.log");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{msg}");
    }
}

fn drain_loop(path: std::path::PathBuf) {
    use std::io::Write;
    let mut seen = 0usize;
    let mut op_seen = 0usize;
    let op_path = path.with_file_name("op-probe.log");
    loop {
        std::thread::sleep(std::time::Duration::from_millis(10));
        // big op-object ring first (independent counters)
        let op_total = OP_WRITE_IDX.load(Ordering::Relaxed);
        while op_seen < op_total {
            let rec = big_slot(op_seen);
            unsafe {
                let tick = std::ptr::read_volatile(rec);
                let op = std::ptr::read_volatile(rec.add(1));
                let kind = std::ptr::read_volatile(rec.add(2));
                let len = std::ptr::read_volatile(rec.add(3));
                if len != 0 {
                    let mut hex = String::with_capacity(len * 2);
                    let data = (rec as *const u8).add(64);
                    for i in 0..len {
                        hex.push_str(&format!("{:02x}", std::ptr::read_volatile(data.add(i))));
                    }
                    let ncand = std::ptr::read_volatile(rec.add(4));
                    let mut cands = String::new();
                    let cbase = data.add(OP_DUMP_MAX);
                    for c in 0..ncand.min(BIG_CANDIDATES) {
                        let slotp = cbase.add(c * (16 + CAND_BYTES));
                        let coff = unsafe { std::ptr::read_unaligned(slotp as *const usize) };
                        let clen = unsafe { std::ptr::read_unaligned(slotp.add(8) as *const usize) };
                        let mut chex = String::new();
                        for i in 0..clen.min(CAND_BYTES) {
                            chex.push_str(&format!("{:02x}", unsafe {
                                std::ptr::read_volatile(slotp.add(16 + i))
                            }));
                        }
                        cands.push_str(&format!(" [{coff:#x}+{clen}]={chex}"));
                    }
                    if let Ok(mut f) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&op_path)
                    {
                        let _ = writeln!(
                            f,
                            "ophit{op_seen} tick={tick} op={op:#x} kind={kind} len={len} dump={hex} cands={cands}"
                        );
                    }
                }
            }
            op_seen += 1;
        }
        let total = WRITE_IDX.load(Ordering::Relaxed);
        if total <= seen {
            continue;
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            while seen < total {
                let rec = ring_record(seen);
                unsafe {
                    let tick = std::ptr::read_volatile(rec);
                    let probe = std::ptr::read_volatile(rec.add(1));
                    let rcx = std::ptr::read_volatile(rec.add(2));
                    let rdx = std::ptr::read_volatile(rec.add(3));
                    let r8 = std::ptr::read_volatile(rec.add(4));
                    let r9 = std::ptr::read_volatile(rec.add(5));
                    let mut dump = String::new();
                    for i in 0..(DUMP_LEN / 8) {
                        let q = std::ptr::read_volatile(rec.add(6 + i));
                        for b in q.to_le_bytes() {
                            dump.push_str(&format!("{b:02x}"));
                        }
                    }
                    let name = PROBES
                        .get(probe)
                        .map(|p| p.name)
                        .unwrap_or("?");
                    let _ = writeln!(
                        f,
                        "hit{seen} probe={probe}:{name} tick={tick} rcx={rcx:#x} rdx={rdx:#x} r8={r8:#x} r9={r9:#x} dump={dump}"
                    );
                }
                seen += 1;
            }
        }
    }
}

#[cfg(windows)]
pub fn install() -> String {
    let ws_on = std::env::var("PHOENIX_PROBE_WS").ok().as_deref() == Some("1");
    let op_on = std::env::var("PHOENIX_PROBE_OP").ok().as_deref() == Some("1");
    if !ws_on && !op_on {
        return "[ws-probe] disabled".into();
    }
    dbg_log("install start");
    let Some(image) = collect_image() else {
        return "[ws-probe] process image not readable".into();
    };
    let only = std::env::var("PHOENIX_PROBE_ONLY").unwrap_or_default();
    let mut hooked = Vec::new();
    let mut misses = Vec::new();

    for (index, def) in PROBES.iter().enumerate().take(if ws_on { PROBES.len() } else { 0 }) {
        if !only.is_empty() && def.name != only {
            continue;
        }
        let hits = image.find_bytes(def.anchor);
        if hits.len() != 1 {
            misses.push(format!("{}:{}", def.name, hits.len()));
            continue;
        }
        let func = hits[0];
        dbg_log(&format!("probe {} anchor at {func:#x} len {}", def.name, def.patch_len));
        let replay = &def.anchor[..def.patch_len];
        let handler = match def.big_reg {
            1 => probe_entry_op as *const () as usize,
            2 => probe_entry_big_rdx as *const () as usize,
            _ => probe_entry as *const () as usize,
        };
        let code = emit_probe_thunk(func, handler, replay, index);
        let Some(thunk) = (unsafe { mem::alloc_memory_near(func, code.len()) }) else {
            misses.push(format!("{}:alloc", def.name));
            continue;
        };
        let suspended = suspend_other_threads();
        unsafe {
            std::ptr::copy_nonoverlapping(code.as_ptr(), thunk as *mut u8, code.len());
            if !mem::protect_read_write_exec(func, def.patch_len) {
                resume_threads(&suspended);
                misses.push(format!("{}:prot", def.name));
                continue;
            }
            let entry = func as *mut u8;
            *entry = 0x48;
            *entry.add(1) = 0xb8;
            std::ptr::write_unaligned(entry.add(2) as *mut u64, thunk as u64);
            *entry.add(10) = 0xff;
            *entry.add(11) = 0xe0;
            for i in 12..def.patch_len {
                *entry.add(i) = 0x90;
            }
            let _ = mem::protect_read_exec(func, def.patch_len);
            mem::flush_instruction_cache(func, def.patch_len);
            mem::flush_instruction_cache(thunk, code.len());
        }
        resume_threads(&suspended);
        dbg_log(&format!("probe {} patched ok", def.name));
        hooked.push(def.name);
    }
    dbg_log(&format!("hooked {:?} misses {:?}", hooked, misses));

    // op submit dispatcher probe: patch every validated dispatcher head.
    // The replay replaces the rip-relative lea with an absolute mov rcx,
    // since rip-relative bytes cannot be replayed at the thunk address.
    let mut op_hooked = 0usize;
    if std::env::var("PHOENIX_PROBE_OP").ok().as_deref() == Some("1") {
        let op_handler = probe_entry_op as *const () as usize;
        for anchor_hit in image.find_bytes(OP_DISPATCH_ANCHOR) {
            let disp = image
                .read(anchor_hit + 10, 4)
                .map(|b| i32::from_le_bytes(b.try_into().unwrap()))
                .unwrap_or(0) as i64;
            let table = (anchor_hit as i64 + 14 + disp) as usize;
            // validate: at least 8 consecutive in-text table entries
            let mut valid = 0usize;
            for kind in 0..16usize {
                let Some(bytes) = image.read(table + kind * 4, 4) else {
                    dbg_log(&format!("op probe dbg: table {table:#x} read fail at kind {kind}"));
                    break;
                };
                let off = i32::from_le_bytes(bytes.try_into().unwrap()) as i64;
                let target = (table as i64 + off) as usize;
                if !image.is_text(target) {
                    dbg_log(&format!("op probe dbg: table {table:#x} kind {kind} off {off:#x} target {target:#x} not text"));
                    break;
                }
                valid += 1;
            }
            if valid < 8 {
                dbg_log(&format!("op probe: anchor {anchor_hit:#x} table invalid ({valid})"));
                continue;
            }
            // replay: movzx eax, byte [rcx+0xa71] verbatim (7 bytes), then
            // mov rcx, imm64 (absolute table) instead of the rip-relative lea.
            let mut replay = Vec::with_capacity(17);
            replay.extend_from_slice(&OP_DISPATCH_ANCHOR[..7]);
            replay.push(0x48);
            replay.push(0xb9);
            replay.extend_from_slice(&(table as u64).to_le_bytes());
            let code = emit_probe_thunk_cont(anchor_hit, op_handler, &replay, 0, 14);
            let Some(thunk) = (unsafe { mem::alloc_memory_near(anchor_hit, code.len()) }) else {
                dbg_log("op probe: alloc failed");
                continue;
            };
            let suspended = suspend_other_threads();
            unsafe {
                std::ptr::copy_nonoverlapping(code.as_ptr(), thunk as *mut u8, code.len());
                if !mem::protect_read_write_exec(anchor_hit, 14) {
                    resume_threads(&suspended);
                    dbg_log("op probe: prot failed");
                    continue;
                }
                let entry = anchor_hit as *mut u8;
                *entry = 0x48;
                *entry.add(1) = 0xb8;
                std::ptr::write_unaligned(entry.add(2) as *mut u64, thunk as u64);
                *entry.add(10) = 0xff;
                *entry.add(11) = 0xe0;
                *entry.add(12) = 0x90;
                *entry.add(13) = 0x90;
                let _ = mem::protect_read_exec(anchor_hit, 14);
                mem::flush_instruction_cache(anchor_hit, 14);
                mem::flush_instruction_cache(thunk, code.len());
            }
            resume_threads(&suspended);
            let _ = crate::ops::DISPATCH_HINT.set((anchor_hit, table));
            op_hooked += 1;
            dbg_log(&format!("op probe: dispatcher patched at {anchor_hit:#x}"));
        }
    }

    if hooked.is_empty() && op_hooked == 0 {
        return format!("[ws-probe] no probes hooked; misses {misses:?}");
    }
    let log = phoenix_plugin_runtime::config::default_config_root().join("ws-probe.log");
    let _ = std::thread::Builder::new()
        .name("phoenix-ws-probe-drain".into())
        .spawn(move || drain_loop(log));
    format!(
        "[ws-probe] hooked {} probe(s) [{}] op-dispatchers {} misses [{}]",
        hooked.len(),
        hooked.join(","),
        op_hooked,
        misses.join(",")
    )
}

#[cfg(not(windows))]
pub fn install() -> String {
    "[ws-probe] windows-only".into()
}

pub fn install_logged() -> String {
    install()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thunk_replays_and_jumps() {
        let replay = &PROBES[0].anchor[..PROBES[0].patch_len];
        let code = emit_probe_thunk(0x140001000, 0x140002000, replay, 3);
        assert_eq!(&code[..replay.len()], replay);
        let cont = (0x140001000usize + PROBES[0].patch_len).to_le_bytes();
        assert!(code.windows(8).any(|w| w == cont));
        assert_eq!(&code[code.len() - 2..], &[0xff, 0xe0]);
        // index baked in as imm64
        assert!(code.windows(8).any(|w| w == 3u64.to_le_bytes()));
    }

    #[test]
    fn probe_anchors_are_at_least_patch_len() {
        for def in PROBES {
            assert!(def.anchor.len() >= def.patch_len);
            assert!(def.patch_len >= 12);
        }
    }
}
