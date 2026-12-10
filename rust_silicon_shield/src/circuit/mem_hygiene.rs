//! Volatile memory scrubbing, OS core-dump suppression, and locked guard buffers.
//!
//! All raw OS FFI calls are isolated behind `#[cfg(not(miri))]` so the entire
//! crate remains 100% sound under Miri while still providing genuine page-level
//! hardening (`VirtualAlloc`/`VirtualProtect`/`VirtualLock` on Windows and
//! `mmap`/`mprotect`/`mlock`/`setrlimit`/`prctl` on Unix) at runtime.

use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

/// Outcome of attempting to disable OS crash/core dumps for the current process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreDumpStatus {
    /// True when the OS accepted core-dump / crash-box suppression.
    pub disabled: bool,
    /// Raw platform status code (`0` on success).
    pub platform_code: i32,
}

/// Overwrite every byte in `buf` using volatile stores followed by a `SeqCst` fence.
///
/// The volatile writes prevent dead-store elimination even when `buf` is about
/// to be dropped or go out of scope.
#[allow(unsafe_code)]
pub fn volatile_zero(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is derived from an exclusive mutable reference to valid writable memory.
        unsafe {
            write_volatile(byte as *mut u8, 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite every `u32` word in `buf` using volatile stores plus a `SeqCst` fence.
#[allow(unsafe_code)]
pub fn volatile_zero_u32(buf: &mut [u32]) {
    for word in buf.iter_mut() {
        // SAFETY: `word` is derived from an exclusive mutable reference to valid writable memory.
        unsafe {
            write_volatile(word as *mut u32, 0u32);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite every `u64` word in `buf` using volatile stores plus a `SeqCst` fence.
#[allow(unsafe_code)]
pub fn volatile_zero_u64(buf: &mut [u64]) {
    for word in buf.iter_mut() {
        // SAFETY: `word` is derived from an exclusive mutable reference to valid writable memory.
        unsafe {
            write_volatile(word as *mut u64, 0u64);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite every `u16` word in `buf` using volatile stores plus a `SeqCst` fence.
#[allow(unsafe_code)]
pub fn volatile_zero_u16(buf: &mut [u16]) {
    for word in buf.iter_mut() {
        // SAFETY: `word` is derived from an exclusive mutable reference to valid writable memory.
        unsafe {
            write_volatile(word as *mut u16, 0u16);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite every `i32` word in `buf` using volatile stores plus a `SeqCst` fence.
#[allow(unsafe_code)]
pub fn volatile_zero_i32(buf: &mut [i32]) {
    for word in buf.iter_mut() {
        // SAFETY: `word` is derived from an exclusive mutable reference to valid writable memory.
        unsafe {
            write_volatile(word as *mut i32, 0i32);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Suppress core dumps or crash error dialogs for the calling process.
///
/// - On Unix (non-Miri): sets `RLIMIT_CORE` to `(0, 0)` via `setrlimit`, and on
///   Linux additionally calls `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)`.
/// - On Windows (non-Miri): calls `SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX)`.
/// - Under Miri: returns a deterministic simulated success without raw OS FFI.
#[cfg(miri)]
pub fn disable_core_dumps() -> CoreDumpStatus {
    CoreDumpStatus {
        disabled: true,
        platform_code: 0,
    }
}

/// Suppress Windows crash dialogs via `kernel32!SetErrorMode`.
#[cfg(all(windows, not(miri)))]
#[allow(unsafe_code)]
pub fn disable_core_dumps() -> CoreDumpStatus {
    const SEM_FAILCRITICALERRORS: u32 = 0x0001;
    const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetErrorMode(u_mode: u32) -> u32;
    }

    // SAFETY: `SetErrorMode` is a process-wide Win32 API taking a plain bitmask.
    // Query the current bitmask first so existing process error-mode flags are preserved.
    unsafe {
        let prev = SetErrorMode(0);
        let _ = SetErrorMode(prev | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    }
    CoreDumpStatus {
        disabled: true,
        platform_code: 0,
    }
}

/// Suppress POSIX core dumps via `setrlimit(RLIMIT_CORE, {0, 0})` and Linux `prctl`.
#[cfg(all(unix, not(miri)))]
#[allow(unsafe_code)]
pub fn disable_core_dumps() -> CoreDumpStatus {
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32"))]
    type RlimT = u32;
    #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32")))]
    type RlimT = u64;

    #[repr(C)]
    struct RLimit {
        rlim_cur: RlimT,
        rlim_max: RlimT,
    }

    // RLIMIT_CORE is 4 on Linux, macOS, FreeBSD, OpenBSD, and NetBSD.
    const RLIMIT_CORE: core::ffi::c_int = 4;

    extern "C" {
        fn setrlimit(resource: core::ffi::c_int, rlim: *const RLimit) -> core::ffi::c_int;
    }

    let limit = RLimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a properly initialized `RLimit` structure passed by const pointer.
    let rc = unsafe { setrlimit(RLIMIT_CORE, &limit) };

    #[cfg(target_os = "linux")]
    let final_rc = {
        const PR_SET_DUMPABLE: core::ffi::c_int = 4;
        extern "C" {
            fn prctl(option: core::ffi::c_int, ...) -> core::ffi::c_int;
        }
        // SAFETY: `prctl` is variadic per `<sys/prctl.h>` and takes scalar arguments only.
        let pr_rc = unsafe { prctl(PR_SET_DUMPABLE, 0usize, 0usize, 0usize, 0usize) };
        if rc != 0 {
            rc
        } else {
            pr_rc
        }
    };

    #[cfg(not(target_os = "linux"))]
    let final_rc = rc;

    CoreDumpStatus {
        disabled: final_rc == 0,
        platform_code: final_rc,
    }
}

/// Fallback for exotic non-Unix, non-Windows targets.
#[cfg(all(not(unix), not(windows), not(miri)))]
pub fn disable_core_dumps() -> CoreDumpStatus {
    CoreDumpStatus {
        disabled: false,
        platform_code: -1,
    }
}

/// Backing storage for [`LockedGuardBuffer`].
enum BufferBacking {
    /// Pure-Rust heap fallback (used for zero-size buffers, Miri, or OS mapping denial).
    Heap(Box<[u8]>),
    /// OS virtual memory allocation surrounded by leading and trailing no-access guard pages.
    #[cfg(all(any(unix, windows), not(miri)))]
    Guarded {
        /// Base pointer of the entire allocation (starts at the leading guard page).
        base: *mut u8,
        /// Total mapped size including both guard pages (required by Unix `munmap`).
        #[cfg(unix)]
        total_len: usize,
        /// Start of the writable data pages (`base + page_size`).
        data_ptr: *mut u8,
        /// Byte size of the writable data pages (page-size multiple).
        data_pages_len: usize,
        /// Logical byte length requested by the caller (`<= data_pages_len`).
        requested_len: usize,
        /// True when `mlock` / `VirtualLock` succeeded on the data pages.
        is_locked: bool,
    },
}

/// Secret-holding buffer with guard pages, best-effort RAM pinning, and guaranteed wipe on Drop.
pub struct LockedGuardBuffer {
    backing: BufferBacking,
}

impl LockedGuardBuffer {
    /// Allocate a zero-initialized secret buffer of `len` bytes.
    ///
    /// On Windows and Unix (outside Miri), allocates page-aligned memory with
    /// leading and trailing `PAGE_NOACCESS` / `PROT_NONE` guard pages and attempts
    /// `VirtualLock` / `mlock`. If OS mapping is unavailable or `len == 0`, falls
    /// back cleanly to a zeroized heap slice.
    pub fn new(len: usize) -> Self {
        if len == 0 {
            return Self {
                backing: BufferBacking::Heap(Box::new([])),
            };
        }

        #[cfg(all(windows, not(miri)))]
        {
            if let Some(backing) = Self::alloc_windows(len) {
                return Self { backing };
            }
        }

        #[cfg(all(unix, not(miri)))]
        {
            if let Some(backing) = Self::alloc_unix(len) {
                return Self { backing };
            }
        }

        Self {
            backing: BufferBacking::Heap(vec![0u8; len].into_boxed_slice()),
        }
    }

    #[cfg(all(windows, not(miri)))]
    #[allow(unsafe_code)]
    fn alloc_windows(len: usize) -> Option<BufferBacking> {
        const MEM_COMMIT: u32 = 0x1000;
        const MEM_RESERVE: u32 = 0x2000;
        const MEM_RELEASE: u32 = 0x8000;
        const PAGE_NOACCESS: u32 = 0x01;
        const PAGE_READWRITE: u32 = 0x04;

        #[repr(C)]
        struct SystemInfo {
            oem_id: u32,
            dw_page_size: u32,
            min_app_addr: *mut core::ffi::c_void,
            max_app_addr: *mut core::ffi::c_void,
            active_processor_mask: usize,
            number_of_processors: u32,
            processor_type: u32,
            allocation_granularity: u32,
            processor_level: u16,
            processor_revision: u16,
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn GetSystemInfo(lp_system_info: *mut SystemInfo);
            fn VirtualAlloc(
                lp_address: *mut core::ffi::c_void,
                dw_size: usize,
                fl_allocation_type: u32,
                fl_protect: u32,
            ) -> *mut core::ffi::c_void;
            fn VirtualProtect(
                lp_address: *mut core::ffi::c_void,
                dw_size: usize,
                fl_new_protect: u32,
                lpfl_old_protect: *mut u32,
            ) -> i32;
            fn VirtualLock(lp_address: *mut core::ffi::c_void, dw_size: usize) -> i32;
            fn VirtualFree(
                lp_address: *mut core::ffi::c_void,
                dw_size: usize,
                dw_free_type: u32,
            ) -> i32;
        }

        let mut info = SystemInfo {
            oem_id: 0,
            dw_page_size: 4096,
            min_app_addr: core::ptr::null_mut(),
            max_app_addr: core::ptr::null_mut(),
            active_processor_mask: 0,
            number_of_processors: 0,
            processor_type: 0,
            allocation_granularity: 0,
            processor_level: 0,
            processor_revision: 0,
        };
        // SAFETY: `info` is a valid mutable `SystemInfo` struct passed to `GetSystemInfo`.
        unsafe {
            GetSystemInfo(&mut info);
        }
        let page_size = if info.dw_page_size >= 4096 && info.dw_page_size.is_power_of_two() {
            info.dw_page_size as usize
        } else {
            4096usize
        };

        let data_pages_len = len
            .checked_add(page_size - 1)?
            .checked_div(page_size)?
            .checked_mul(page_size)?;
        let total_len = data_pages_len.checked_add(page_size.checked_mul(2)?)?;

        // SAFETY: Requests a fresh zero-initialized private virtual memory region from Windows.
        let raw = unsafe {
            VirtualAlloc(
                core::ptr::null_mut(),
                total_len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if raw.is_null() {
            return None;
        }

        let base = raw as *mut u8;
        let mut old_protect: u32 = 0;

        // SAFETY: Leading guard page `[base, base + page_size)` lies inside the allocation.
        let lead_ok = unsafe {
            VirtualProtect(
                base as *mut core::ffi::c_void,
                page_size,
                PAGE_NOACCESS,
                &mut old_protect,
            )
        };
        // SAFETY: Trailing guard page starts at `page_size + data_pages_len` inside `total_len`.
        let trail_ptr = unsafe { base.add(page_size + data_pages_len) };
        // SAFETY: Trailing guard page lies strictly inside the allocated `total_len` region.
        let trail_ok = unsafe {
            VirtualProtect(
                trail_ptr as *mut core::ffi::c_void,
                page_size,
                PAGE_NOACCESS,
                &mut old_protect,
            )
        };

        if lead_ok == 0 || trail_ok == 0 {
            // SAFETY: `base` was returned by `VirtualAlloc` and must be released with size 0.
            unsafe {
                let _ = VirtualFree(base as *mut core::ffi::c_void, 0, MEM_RELEASE);
            }
            return None;
        }

        // SAFETY: `data_ptr` starts immediately after the leading guard page inside `total_len`.
        let data_ptr = unsafe { base.add(page_size) };
        // SAFETY: `[data_ptr, data_ptr + data_pages_len)` is committed `PAGE_READWRITE` memory.
        let is_locked =
            unsafe { VirtualLock(data_ptr as *mut core::ffi::c_void, data_pages_len) } != 0;

        Some(BufferBacking::Guarded {
            base,
            data_ptr,
            data_pages_len,
            requested_len: len,
            is_locked,
        })
    }

    #[cfg(all(unix, not(miri)))]
    #[allow(unsafe_code)]
    fn alloc_unix(len: usize) -> Option<BufferBacking> {
        const PROT_NONE: i32 = 0x0;
        const PROT_READ_WRITE: i32 = 0x1 | 0x2;
        const MAP_PRIVATE: i32 = 0x02;
        #[cfg(target_os = "linux")]
        const MAP_ANONYMOUS: i32 = 0x20;
        #[cfg(not(target_os = "linux"))]
        const MAP_ANONYMOUS: i32 = 0x1000;

        #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32"))]
        type OffT = i32;
        #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32")))]
        type OffT = i64;

        extern "C" {
            fn mmap(
                addr: *mut core::ffi::c_void,
                length: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: OffT,
            ) -> *mut core::ffi::c_void;
            fn mprotect(addr: *mut core::ffi::c_void, len: usize, prot: i32) -> i32;
            fn mlock(addr: *const core::ffi::c_void, len: usize) -> i32;
            fn munmap(addr: *mut core::ffi::c_void, length: usize) -> i32;
            fn getpagesize() -> i32;
        }

        // SAFETY: `getpagesize` is a thread-safe POSIX query returning the system page size.
        let raw_page = unsafe { getpagesize() };
        let page_size = if raw_page >= 4096 && (raw_page as usize).is_power_of_two() {
            raw_page as usize
        } else {
            4096usize
        };

        let data_pages_len = len
            .checked_add(page_size - 1)?
            .checked_div(page_size)?
            .checked_mul(page_size)?;
        let total_len = data_pages_len.checked_add(page_size.checked_mul(2)?)?;

        let map_failed = usize::MAX as *mut core::ffi::c_void;
        // SAFETY: Requests a private anonymous zero-filled mapping of `total_len` bytes.
        let raw = unsafe {
            mmap(
                core::ptr::null_mut(),
                total_len,
                PROT_READ_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw.is_null() || raw == map_failed {
            return None;
        }

        let base = raw as *mut u8;
        // SAFETY: Leading guard page `[base, base + page_size)` is page-aligned inside the map.
        let lead_rc = unsafe { mprotect(base as *mut core::ffi::c_void, page_size, PROT_NONE) };
        // SAFETY: Trailing guard page lies at `page_size + data_pages_len` within `total_len`.
        let trail_ptr = unsafe { base.add(page_size + data_pages_len) };
        // SAFETY: Trailing guard page is page-aligned inside the mapping.
        let trail_rc =
            unsafe { mprotect(trail_ptr as *mut core::ffi::c_void, page_size, PROT_NONE) };

        if lead_rc != 0 || trail_rc != 0 {
            // SAFETY: Unmaps the exact region returned by `mmap`.
            unsafe {
                let _ = munmap(base as *mut core::ffi::c_void, total_len);
            }
            return None;
        }

        // SAFETY: `data_ptr` points to the writable interior pages of the mapping.
        let data_ptr = unsafe { base.add(page_size) };
        // SAFETY: `[data_ptr, data_ptr + data_pages_len)` is valid mapped memory.
        let is_locked = unsafe { mlock(data_ptr as *const core::ffi::c_void, data_pages_len) } == 0;

        Some(BufferBacking::Guarded {
            base,
            total_len,
            data_ptr,
            data_pages_len,
            requested_len: len,
            is_locked,
        })
    }

    /// Return the logical byte length of the buffer.
    pub fn len(&self) -> usize {
        match &self.backing {
            BufferBacking::Heap(slice) => slice.len(),
            #[cfg(all(any(unix, windows), not(miri)))]
            BufferBacking::Guarded { requested_len, .. } => *requested_len,
        }
    }

    /// Return `true` when the logical byte length is zero.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return `true` when the OS successfully pinned the data pages into physical RAM.
    pub fn is_locked(&self) -> bool {
        match &self.backing {
            BufferBacking::Heap(_) => false,
            #[cfg(all(any(unix, windows), not(miri)))]
            BufferBacking::Guarded { is_locked, .. } => *is_locked,
        }
    }

    /// Return `true` when leading and trailing no-access guard pages protect this buffer.
    pub fn has_guard_pages(&self) -> bool {
        match &self.backing {
            BufferBacking::Heap(_) => false,
            #[cfg(all(any(unix, windows), not(miri)))]
            BufferBacking::Guarded { .. } => true,
        }
    }

    /// Borrow the logical buffer contents as a shared byte slice.
    #[allow(unsafe_code)]
    pub fn as_slice(&self) -> &[u8] {
        match &self.backing {
            BufferBacking::Heap(slice) => slice,
            #[cfg(all(any(unix, windows), not(miri)))]
            BufferBacking::Guarded {
                data_ptr,
                requested_len,
                ..
            } => {
                // SAFETY: `data_ptr` points to `data_pages_len >= requested_len` valid initialized bytes.
                unsafe { core::slice::from_raw_parts(*data_ptr, *requested_len) }
            }
        }
    }

    /// Borrow the logical buffer contents as a mutable byte slice.
    #[allow(unsafe_code)]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        match &mut self.backing {
            BufferBacking::Heap(slice) => slice,
            #[cfg(all(any(unix, windows), not(miri)))]
            BufferBacking::Guarded {
                data_ptr,
                requested_len,
                ..
            } => {
                // SAFETY: `&mut self` guarantees exclusive access to `data_ptr[..requested_len]`.
                unsafe { core::slice::from_raw_parts_mut(*data_ptr, *requested_len) }
            }
        }
    }

    /// Explicitly scrub the buffer contents to zero using volatile stores.
    pub fn zeroize(&mut self) {
        volatile_zero(self.as_mut_slice());
    }
}

impl Drop for LockedGuardBuffer {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        match &mut self.backing {
            BufferBacking::Heap(slice) => {
                volatile_zero(slice);
            }
            #[cfg(all(windows, not(miri)))]
            BufferBacking::Guarded {
                base,
                data_ptr,
                data_pages_len,
                requested_len: _,
                is_locked,
            } => {
                const MEM_RELEASE: u32 = 0x8000;
                #[link(name = "kernel32")]
                extern "system" {
                    fn VirtualUnlock(lp_address: *mut core::ffi::c_void, dw_size: usize) -> i32;
                    fn VirtualFree(
                        lp_address: *mut core::ffi::c_void,
                        dw_size: usize,
                        dw_free_type: u32,
                    ) -> i32;
                }
                // SAFETY: All `data_pages_len` bytes at `data_ptr` are valid writable pages.
                let full_region =
                    unsafe { core::slice::from_raw_parts_mut(*data_ptr, *data_pages_len) };
                volatile_zero(full_region);
                if *is_locked {
                    // SAFETY: Matches the exact region locked by `VirtualLock`.
                    unsafe {
                        let _ = VirtualUnlock(*data_ptr as *mut core::ffi::c_void, *data_pages_len);
                    }
                    *is_locked = false;
                }
                // SAFETY: Releases the entire `VirtualAlloc` reservation including guard pages.
                unsafe {
                    let _ = VirtualFree(*base as *mut core::ffi::c_void, 0, MEM_RELEASE);
                }
            }
            #[cfg(all(unix, not(miri)))]
            BufferBacking::Guarded {
                base,
                total_len,
                data_ptr,
                data_pages_len,
                requested_len: _,
                is_locked,
            } => {
                extern "C" {
                    fn munlock(addr: *const core::ffi::c_void, len: usize) -> i32;
                    fn munmap(addr: *mut core::ffi::c_void, length: usize) -> i32;
                }
                // SAFETY: All `data_pages_len` bytes at `data_ptr` are valid writable pages.
                let full_region =
                    unsafe { core::slice::from_raw_parts_mut(*data_ptr, *data_pages_len) };
                volatile_zero(full_region);
                if *is_locked {
                    // SAFETY: Matches the exact region locked by `mlock`.
                    unsafe {
                        let _ = munlock(*data_ptr as *const core::ffi::c_void, *data_pages_len);
                    }
                    *is_locked = false;
                }
                // SAFETY: Unmaps the entire `mmap` region including leading and trailing guard pages.
                unsafe {
                    let _ = munmap(*base as *mut core::ffi::c_void, *total_len);
                }
            }
        }
    }
}

/// Test-only RAII guard that restores Linux `PR_SET_DUMPABLE = 1` on drop so
/// LeakSanitizer (`ptrace(PTRACE_ATTACH)`) can inspect the test binary at exit.
#[cfg(test)]
pub(crate) struct RestoreDumpableGuard;

#[cfg(test)]
impl RestoreDumpableGuard {
    /// Construct a guard that restores process dumpability on drop.
    pub(crate) fn new() -> Self {
        Self
    }
}

#[cfg(test)]
impl Drop for RestoreDumpableGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        #[cfg(all(target_os = "linux", not(miri)))]
        {
            const PR_SET_DUMPABLE: core::ffi::c_int = 4;
            extern "C" {
                fn prctl(option: core::ffi::c_int, ...) -> core::ffi::c_int;
            }
            // SAFETY: Restores `PR_SET_DUMPABLE = 1` so Linux LSan can attach at test exit.
            unsafe {
                let _ = prctl(PR_SET_DUMPABLE, 1usize, 0usize, 0usize, 0usize);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        disable_core_dumps, volatile_zero, volatile_zero_u32, volatile_zero_u64, LockedGuardBuffer,
        RestoreDumpableGuard,
    };

    #[test]
    fn volatile_zero_scrubs_byte_and_word_slices() {
        let mut bytes = [0xA5u8; 64];
        volatile_zero(&mut bytes);
        assert!(bytes.iter().all(|&b| b == 0));

        let mut words32 = [0xDEAD_BEEFu32; 16];
        volatile_zero_u32(&mut words32);
        assert!(words32.iter().all(|&w| w == 0));

        let mut words64 = [0xCAFE_BABE_1234_5678u64; 8];
        volatile_zero_u64(&mut words64);
        assert!(words64.iter().all(|&w| w == 0));
    }

    #[test]
    fn disable_core_dumps_returns_structured_status() {
        let _restore_dumpable = RestoreDumpableGuard::new();
        let status = disable_core_dumps();
        #[cfg(any(windows, miri))]
        assert!(status.disabled);
        let _ = status.platform_code;
    }

    #[test]
    fn locked_guard_buffer_lifecycle_and_zeroization() {
        let mut empty = LockedGuardBuffer::new(0);
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.as_slice(), &[]);
        empty.zeroize();
        drop(empty);

        let mut buf = LockedGuardBuffer::new(128);
        assert_eq!(buf.len(), 128);
        assert!(!buf.is_empty());
        assert!(buf.as_slice().iter().all(|&b| b == 0));
        #[cfg(all(any(unix, windows), not(miri)))]
        assert!(buf.has_guard_pages());

        for (idx, slot) in buf.as_mut_slice().iter_mut().enumerate() {
            *slot = (idx as u8) ^ 0x5A;
        }
        assert_eq!(buf.as_slice()[0], 0x5A);
        assert_eq!(buf.as_slice()[127], 127u8 ^ 0x5A);

        buf.zeroize();
        assert!(buf.as_slice().iter().all(|&b| b == 0));
        // Clean drop must scrub, unlock, and unmap/free without leaks.
        drop(buf);
    }

    #[test]
    fn locked_guard_buffer_multi_page_allocation() {
        let mut buf = LockedGuardBuffer::new(10_000);
        assert_eq!(buf.len(), 10_000);
        buf.as_mut_slice()[0] = 0x11;
        buf.as_mut_slice()[9_999] = 0x22;
        assert_eq!(buf.as_slice()[0], 0x11);
        assert_eq!(buf.as_slice()[9_999], 0x22);
        buf.zeroize();
        assert!(buf.as_slice().iter().all(|&b| b == 0));
    }
}
