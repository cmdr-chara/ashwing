pub use std::ffi::c_void;

pub const PE64_PREFERRED_IMAGE_BASE: u64 = 0x140000000;

/// Maps a scanned virtual address to the running image. ELF scanners use small
/// zero-based VAs; PE scanners use the preferred image base embedded in the file.
pub fn runtime_addr(base: usize, vaddr: u64) -> usize {
    let va = vaddr as usize;
    if va >= PE64_PREFERRED_IMAGE_BASE as usize {
        base.wrapping_add(va - PE64_PREFERRED_IMAGE_BASE as usize)
    } else {
        base.wrapping_add(va)
    }
}

pub fn page_size() -> usize {
    #[cfg(windows)]
    {
        4096
    }
    #[cfg(not(windows))]
    unsafe {
        libc::sysconf(libc::_SC_PAGESIZE) as usize
    }
}

fn page_range(addr: usize, len: usize) -> (usize, usize) {
    let page = page_size();
    let start = addr & !(page - 1);
    let end = (addr + len + page - 1) & !(page - 1);
    (start, end - start)
}

#[cfg(windows)]
unsafe fn virtual_protect(addr: usize, len: usize, protect: u32) -> bool {
    use windows_sys::Win32::System::Memory::VirtualProtect;
    let (start, len) = page_range(addr, len);
    let mut old = 0;
    unsafe { VirtualProtect(start as *const c_void, len, protect, &mut old) != 0 }
}

#[cfg(not(windows))]
unsafe fn os_protect(addr: usize, len: usize, protect: i32) -> bool {
    let (start, len) = page_range(addr, len);
    unsafe { libc::mprotect(start as *mut c_void, len, protect) == 0 }
}

#[cfg(not(target_os = "macos"))]
pub unsafe fn protect_read_write(addr: usize, len: usize) -> bool {
    #[cfg(windows)]
    unsafe {
        virtual_protect(
            addr,
            len,
            windows_sys::Win32::System::Memory::PAGE_READWRITE,
        )
    }
    #[cfg(not(windows))]
    unsafe {
        os_protect(addr, len, libc::PROT_READ | libc::PROT_WRITE)
    }
}

#[cfg(not(target_os = "macos"))]
pub unsafe fn protect_read(addr: usize, len: usize) -> bool {
    #[cfg(windows)]
    unsafe {
        virtual_protect(addr, len, windows_sys::Win32::System::Memory::PAGE_READONLY)
    }
    #[cfg(not(windows))]
    unsafe {
        os_protect(addr, len, libc::PROT_READ)
    }
}

pub unsafe fn protect_read_write_exec(addr: usize, len: usize) -> bool {
    #[cfg(windows)]
    unsafe {
        virtual_protect(
            addr,
            len,
            windows_sys::Win32::System::Memory::PAGE_EXECUTE_READWRITE,
        )
    }
    #[cfg(not(windows))]
    unsafe {
        os_protect(
            addr,
            len,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
        )
    }
}

pub unsafe fn protect_read_exec(addr: usize, len: usize) -> bool {
    #[cfg(windows)]
    unsafe {
        virtual_protect(
            addr,
            len,
            windows_sys::Win32::System::Memory::PAGE_EXECUTE_READ,
        )
    }
    #[cfg(not(windows))]
    unsafe {
        os_protect(addr, len, libc::PROT_READ | libc::PROT_EXEC)
    }
}

pub unsafe fn flush_instruction_cache(addr: usize, len: usize) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let _ = FlushInstructionCache(GetCurrentProcess(), addr as *const c_void, len);
    }
    #[cfg(not(windows))]
    {
        let _ = (addr, len);
    }
}

// Minimal `libc` surface used by the older hook code. Windows builds alias this
// module as `libc`, keeping the call sites identical while mapping protection
// operations to VirtualProtect.
pub const _SC_PAGESIZE: i32 = 30;
#[cfg(windows)]
pub const PROT_READ: i32 = 1;
#[cfg(windows)]
pub const PROT_WRITE: i32 = 2;
#[cfg(windows)]
pub const PROT_EXEC: i32 = 4;

#[cfg(windows)]
pub unsafe fn sysconf(name: i32) -> isize {
    if name == _SC_PAGESIZE {
        page_size() as isize
    } else {
        -1
    }
}

#[cfg(windows)]
pub unsafe fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32 {
    let ok = if prot & PROT_EXEC != 0 {
        if prot & PROT_WRITE != 0 {
            unsafe { protect_read_write_exec(addr as usize, len) }
        } else {
            unsafe { protect_read_exec(addr as usize, len) }
        }
    } else if prot & PROT_WRITE != 0 {
        unsafe { protect_read_write(addr as usize, len) }
    } else {
        unsafe { protect_read(addr as usize, len) }
    };
    if ok { 0 } else { -1 }
}

pub fn current_exe_bytes() -> std::io::Result<Vec<u8>> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe()?;
        std::fs::read(exe)
    }
    #[cfg(target_os = "macos")]
    {
        let exe = std::env::current_exe()?;
        std::fs::read(exe)
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        std::fs::read("/proc/self/exe")
    }
}

#[cfg(target_os = "linux")]
const MAP_FIXED_NOREPLACE: i32 = libc::MAP_FIXED_NOREPLACE;
#[cfg(all(not(windows), not(target_os = "linux")))]
const MAP_FIXED_NOREPLACE: i32 = 0;

#[cfg(not(windows))]
pub unsafe fn alloc_memory_near(near: usize, size: usize) -> Option<usize> {
    let page = page_size();
    let len = (size + page - 1) & !(page - 1);
    let prot = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
    // Callers that patch rel32 slots (the ops jump table) need the thunk
    // within ±2 GiB of `near`; try hinted maps first, then fall back to an
    // unrestricted map which still serves absolute-jump users.
    for step in 0..128usize {
        for sign in [1isize, -1] {
            let delta = step as isize * 0x10_0000;
            let hint = (near as isize + sign * delta) as usize & !(page - 1);
            if hint < 0x10000
                || (hint as i64 - near as i64).abs() > 0x7fff_0000
            {
                continue;
            }
            let p = unsafe {
                libc::mmap(
                    hint as *mut c_void,
                    len,
                    prot,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            if p != libc::MAP_FAILED {
                return Some(p as usize);
            }
        }
    }
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            len,
            prot,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if p == libc::MAP_FAILED { None } else { Some(p as usize) }
    }
}

#[cfg(windows)]
pub unsafe fn alloc_memory_near(near: usize, size: usize) -> Option<usize> {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc,
    };
    let page = page_size();
    for step in 1..512usize {
        for sign in [1isize, -1] {
            let hint = (near as isize + sign * (step as isize) * 0x10_0000) as usize & !(page - 1);
            let p = unsafe {
                VirtualAlloc(
                    hint as *const c_void,
                    size,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_EXECUTE_READWRITE,
                )
            };
            if p.is_null() {
                continue;
            }
            let addr = p as usize;
            if (addr as i64 - near as i64).unsigned_abs() > 0x7000_0000 {
                unsafe {
                    windows_sys::Win32::System::Memory::VirtualFree(
                        p,
                        0,
                        windows_sys::Win32::System::Memory::MEM_RELEASE,
                    );
                }
                continue;
            }
            return Some(addr);
        }
    }
    None
}
