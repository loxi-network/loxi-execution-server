//! The only native boundary in the daemon. No process launch or network API.
use std::{
    ffi::CString,
    io,
    mem::{size_of, zeroed},
    os::fd::{AsRawFd, FromRawFd, RawFd},
    os::unix::{ffi::OsStrExt, net::UnixStream},
    path::Path,
    ptr,
};

// Darwin sys/acl.h types and constants, not exposed by the pinned libc crate.
// Only ACL inspection; never change ACLs. The caller rechecks the path inode.
type Acl = *mut libc::c_void;
type Entry = *mut libc::c_void;
const ACL_TYPE_EXTENDED: libc::c_int = 0x100;
const ACL_EXTENDED_DENY: libc::c_int = 2;
extern "C" {
    fn acl_get_link_np(path: *const libc::c_char, kind: libc::c_int) -> Acl;
    fn acl_valid(acl: Acl) -> libc::c_int;
    fn acl_get_entry(acl: Acl, index: libc::c_int, entry: *mut Entry) -> libc::c_int;
    fn acl_get_tag_type(entry: Entry, tag: *mut libc::c_int) -> libc::c_int;
    fn acl_free(acl: Acl) -> libc::c_int;
}

struct AclGuard(Acl);
impl Drop for AclGuard {
    fn drop(&mut self) {
        // SAFETY: the non-null ACL allocation is owned exactly once.
        unsafe { acl_free(self.0) };
    }
}

/// POSIX mode alone does not rule out Darwin extended ACL grants.
/// Accept no ACL or deny-only ACLs; refuse grants/unknown ACLs, not just
/// ones we happen to recognize as granting access to another principal.
pub fn no_acl_grants(path: &Path) -> io::Result<bool> {
    let path =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: valid nul-terminated path; link variant does not follow final symlink.
    let acl = unsafe { acl_get_link_np(path.as_ptr(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let e = io::Error::last_os_error();
        // Darwin returns ENOENT for no extended ACL. Host verifies the object
        // still exists with the same inode after this call.
        return if e.raw_os_error() == Some(libc::ENOENT) {
            Ok(true)
        } else {
            Err(e)
        };
    }
    let acl = AclGuard(acl);
    // SAFETY: valid non-null allocation from the OS.
    if unsafe { acl_valid(acl.0) } != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Darwin extended ACLs have at most 169 entries; a validated ACL's
    // out-of-range entry index returns EINVAL.
    for index in 0..=169 {
        let mut entry: Entry = ptr::null_mut();
        // SAFETY: valid ACL; output pointer is writable.
        if unsafe { acl_get_entry(acl.0, index, &mut entry) } != 0 {
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(libc::EINVAL) {
                Ok(true)
            } else {
                Err(e)
            };
        }
        let mut tag = 0;
        // SAFETY: entry is borrowed from the still-live ACL allocation.
        if entry.is_null() || unsafe { acl_get_tag_type(entry, &mut tag) } != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if tag != ACL_EXTENDED_DENY {
            return Ok(false);
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

pub fn owner_uid() -> io::Result<u32> {
    // SAFETY: getuid/geteuid take no arguments and have no failure case.
    let (real, effective) = unsafe { (libc::getuid(), libc::geteuid()) };
    if real != effective {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(real)
}

pub fn private_umask() {
    // SAFETY: called before any threads or filesystem creation. The daemon
    // creates only a regular lock and a socket, both 0600 at publication.
    unsafe { libc::umask(0o177) };
}

pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut uid = 0;
    let mut gid = 0;
    // SAFETY: stream fd is live; outputs are valid uid_t/gid_t pointers.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

fn connected_unix_stream(fd: RawFd) -> io::Result<()> {
    let mut kind: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: storage and length match the SO_TYPE integer output.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut kind as *mut libc::c_int).cast(),
            &mut len,
        )
    } != 0
        || len as usize != size_of::<libc::c_int>()
        || kind != libc::SOCK_STREAM
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: sockaddr_storage accepts all socket address families; getpeername
    // checks that the fd is connected. Length bounds the output buffer.
    let mut addr: libc::sockaddr_storage = unsafe { zeroed() };
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if unsafe {
        libc::getpeername(
            fd,
            (&mut addr as *mut libc::sockaddr_storage).cast(),
            &mut len,
        )
    } != 0
        || len < 2
        || addr.ss_family as libc::c_int != libc::AF_UNIX
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

/// FD 3 is exclusively transferred by the trusted supervisor. It is never
/// opened by pathname, accepted from a client, or inferred from an environment variable.
pub fn take_bootstrap() -> io::Result<UnixStream> {
    const FD: RawFd = 3;
    connected_unix_stream(FD)?;
    // SAFETY: validated connected Unix stream, exclusively owned inherited fd.
    let stream = unsafe { UnixStream::from_raw_fd(FD) };
    // SAFETY: valid fd; set descriptor close-on-exec (no children in E1).
    if unsafe { libc::fcntl(FD, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error());
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// OS-observed identity of this daemon, never an identity of a runner.
/// The OS boot UUID is distinct from the random IPC boot generation.
pub fn daemon_identity(uid: u32) -> io::Result<crate::custody::ProcessIdentity> {
    let mut raw = [0u8; 37];
    let mut len = raw.len();
    // SAFETY: fixed sysctl key; output points to len writable bytes.
    if unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            raw.as_mut_ptr().cast(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    } != 0
        || len != 37
        || raw[36] != 0
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut boot = [0u8; 16];
    let mut n = 0;
    for (i, b) in raw[..36].iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if *b != b'-' {
                return Err(io::ErrorKind::InvalidData.into());
            }
            continue;
        }
        let digit = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        boot[n / 2] |= digit << if n % 2 == 0 { 4 } else { 0 };
        n += 1;
    }
    let pid = std::process::id();
    // SAFETY: proc_bsdinfo is a C POD struct. Exact struct size is checked.
    let mut info: libc::proc_bsdinfo = unsafe { zeroed() };
    let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
    if unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    } != size
        || info.pbi_pid != pid
        || info.pbi_uid != uid
        || info.pbi_ruid != uid
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let id = crate::custody::ProcessIdentity {
        boot,
        pid,
        uid,
        sec: info.pbi_start_tvsec,
        usec: info.pbi_start_tvusec,
    };
    if !id.valid() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(id)
}

#[cfg(test)]
pub fn test_crash_now() -> ! {
    // SAFETY: private test executable only. SIGKILL to the current process,
    // no destructors, no arbitrary target and no production hook.
    unsafe {
        if libc::kill(libc::getpid(), libc::SIGKILL) != 0 {
            libc::_exit(127);
        }
        // Delivery may not be synchronous on a multithreaded process.
        // Do not race it with a normal _exit.
        loop {
            libc::pause();
        }
    }
}
