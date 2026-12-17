use std::ffi::c_void;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn sys_icache_invalidate(start: *mut c_void, len: usize);
}

#[cfg(target_os = "macos")]
pub(crate) unsafe fn make_writable(addr: usize, len: usize) -> bool {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let lo = addr & !(page - 1);
    let hi = (addr + len + page - 1) & !(page - 1);
    let copy = unsafe { std::slice::from_raw_parts(lo as *const u8, hi - lo).to_vec() };
    let mapped = unsafe {
        libc::mmap(
            lo as *mut c_void,
            hi - lo,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
            -1,
            0,
        )
    };
    if mapped != lo as *mut c_void {
        return false;
    }
    unsafe { std::ptr::copy_nonoverlapping(copy.as_ptr(), lo as *mut u8, copy.len()) };
    true
}

#[cfg(target_os = "macos")]
pub(crate) unsafe fn write_data(addr: usize, bytes: &[u8]) -> bool {
    if !unsafe { make_writable(addr, bytes.len()) } {
        return false;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, bytes.len());
    }
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let lo = addr & !(page - 1);
    let hi = (addr + bytes.len() + page - 1) & !(page - 1);
    (unsafe { libc::mprotect(lo as *mut c_void, hi - lo, libc::PROT_READ) }) == 0
}

#[cfg(target_os = "macos")]
pub(crate) unsafe fn alloc_exec(bytes: &[u8]) -> Option<usize> {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let len = bytes.len().next_multiple_of(page);
    let addr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if addr.is_null() || addr == libc::MAP_FAILED {
        return None;
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, bytes.len()) };
    if unsafe { libc::mprotect(addr, len, libc::PROT_READ | libc::PROT_EXEC) } != 0 {
        return None;
    }
    unsafe { sys_icache_invalidate(addr, len) };
    Some(addr as usize)
}

#[cfg(target_os = "macos")]
pub(crate) unsafe fn patch_text(addr: usize, bytes: &[u8]) -> bool {
    if !unsafe { make_writable(addr, bytes.len()) } {
        return false;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, bytes.len());
        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let lo = addr & !(page - 1);
        let hi = (addr + bytes.len() + page - 1) & !(page - 1);
        if libc::mprotect(
            lo as *mut c_void,
            hi - lo,
            libc::PROT_READ | libc::PROT_EXEC,
        ) != 0
        {
            return false;
        }
        sys_icache_invalidate(lo as *mut c_void, hi - lo);
    }
    true
}

#[cfg(target_os = "macos")]
pub(crate) unsafe fn patch_arm64_call(
    call_va: usize,
    original_target: usize,
    hook: usize,
    code_cave: usize,
) -> Result<(), &'static str> {
    let raw = unsafe { (call_va as *const u32).read_unaligned() };
    if raw & 0xfc00_0000 != 0x9400_0000 {
        return Err("call site is not BL");
    }
    let imm = raw & 0x03ff_ffff;
    let displacement = (((imm << 6) as i32) >> 4) as i64;
    if (call_va as i64 + displacement) as usize != original_target {
        return Err("BL target mismatch");
    }
    if (code_cave as i64 - call_va as i64).unsigned_abs() >= 0x7c00_0000 {
        return Err("code cave out of BL range");
    }
    if unsafe { (code_cave as *const u64).read_unaligned() } != 0
        || unsafe { (code_cave as *const u64).add(1).read_unaligned() } != 0
    {
        return Err("code cave is not empty");
    }
    let stub = code_cave;
    let trampoline = [
        0x50, 0x00, 0x00, 0x58, // ldr x16, #8
        0x00, 0x02, 0x1f, 0xd6, // br x16
    ];
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&trampoline);
    bytes[8..].copy_from_slice(&(hook as u64).to_le_bytes());
    if !unsafe { patch_text(stub, &bytes) } {
        return Err("trampoline patch failed");
    }
    let delta = stub as i64 - call_va as i64;
    if delta % 4 != 0 || !(-(1 << 27)..(1 << 27)).contains(&delta) {
        return Err("trampoline out of BL range");
    }
    let insn = 0x9400_0000u32 | (((delta >> 2) as u32) & 0x03ff_ffff);
    if unsafe { patch_text(call_va, &insn.to_le_bytes()) } {
        Ok(())
    } else {
        Err("text patch failed")
    }
}
