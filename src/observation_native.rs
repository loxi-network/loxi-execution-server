//! Narrow native read-only boundary for E5a. Fixed keys only; no subprocess,
//! arbitrary path, network, device identifiers, sensors, or permissions.
use crate::observation::{HardwareSource, UnknownReason};
use std::{
    ffi::CStr,
    mem::{size_of, zeroed},
    ptr,
};

type Reading = Result<u64, UnknownReason>;

pub(crate) struct NativeSource;

// Darwin mach/mach_port.h; libc exposes the host port and task port, but
// does not declare this matching release function in the pinned version.
extern "C" {
    fn mach_port_deallocate(
        task: libc::mach_port_t,
        name: libc::mach_port_t,
    ) -> libc::kern_return_t;
}

fn read_i32(key: &CStr) -> Reading {
    let mut n: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>();
    // SAFETY: fixed NUL-terminated key and writable exact-sized output;
    // newp null/newlen zero means read-only sysctl.
    if unsafe {
        libc::sysctlbyname(
            key.as_ptr(),
            (&mut n as *mut libc::c_int).cast(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    } != 0
    {
        return Err(UnknownReason::OsUnavailable);
    }
    if len != size_of::<libc::c_int>() {
        return Err(UnknownReason::InvalidOsValue);
    }
    u64::try_from(n).map_err(|_| UnknownReason::InvalidOsValue)
}

fn read_u64(key: &CStr) -> Reading {
    let mut n: u64 = 0;
    let mut len = size_of::<u64>();
    // SAFETY: fixed NUL-terminated key, writable exact-sized output, no setter.
    if unsafe {
        libc::sysctlbyname(
            key.as_ptr(),
            (&mut n as *mut u64).cast(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    } != 0
    {
        return Err(UnknownReason::OsUnavailable);
    }
    if len != size_of::<u64>() {
        return Err(UnknownReason::InvalidOsValue);
    }
    Ok(n)
}

impl HardwareSource for NativeSource {
    fn logical_cpu(&self) -> Reading {
        read_i32(c"hw.logicalcpu")
    }
    fn physical_cpu(&self) -> Reading {
        read_i32(c"hw.physicalcpu")
    }
    fn active_cpu(&self) -> Reading {
        read_i32(c"hw.activecpu")
    }
    fn ram_total(&self) -> Reading {
        read_u64(c"hw.memsize")
    }
    fn page_size(&self) -> Reading {
        read_i32(c"hw.pagesize")
    }
    fn free_pages(&self) -> Reading {
        // SAFETY: mach_host_self returns a send right owned by the caller.
        // Always deallocate it, even when host_statistics64 fails. The
        // pinned POD struct is zeroed and the provided count is its size
        // in natural integer units. Darwin may return an older ABI prefix;
        // only the first free_count word is used, after count validation.
        #[allow(deprecated)]
        unsafe {
            let host = libc::mach_host_self();
            if host == 0 {
                return Err(UnknownReason::OsUnavailable);
            }
            let mut stats: libc::vm_statistics64 = zeroed();
            let mut count = libc::HOST_VM_INFO64_COUNT;
            let result = libc::host_statistics64(
                host,
                libc::HOST_VM_INFO64,
                (&mut stats as *mut libc::vm_statistics64).cast(),
                &mut count,
            );
            let released = mach_port_deallocate(libc::mach_task_self_, host);
            if result != libc::KERN_SUCCESS || released != libc::KERN_SUCCESS {
                return Err(UnknownReason::OsUnavailable);
            }
            if count < 1 || count > libc::HOST_VM_INFO64_COUNT {
                return Err(UnknownReason::InvalidOsValue);
            }
            Ok(u64::from(stats.free_count))
        }
    }
}
