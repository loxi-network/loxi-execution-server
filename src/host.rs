use crate::{
    auth::{self, Authority, Id},
    ipc::{self, Code, Frame},
    platform,
};
use fs2::FileExt;
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::Duration,
};
use subtle::ConstantTimeEq;

const MAX_CONNECTIONS: usize = 16;

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn same(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn acl_safe(path: &Path, before: &fs::Metadata) -> io::Result<bool> {
    Ok(platform::no_acl_grants(path)? && same(before, &fs::symlink_metadata(path)?))
}

fn private_dir(path: &Path, uid: u32) -> io::Result<fs::Metadata> {
    // Require a canonical absolute path; reject symlinked or normalized spellings.
    if !path.is_absolute() || fs::canonicalize(path)?.as_os_str() != path.as_os_str() {
        return Err(denied());
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir()
        || meta.uid() != uid
        || meta.mode() & 0o7777 != 0o700
        || !acl_safe(path, &meta)?
    {
        return Err(denied());
    }
    // Ancestors must be trusted owner/root directories. Root-owned sticky
    // shared directories (e.g. /private/tmp) are allowed.
    for parent in path.ancestors().skip(1) {
        let m = fs::symlink_metadata(parent)?;
        if !m.is_dir()
            || (m.uid() != uid && m.uid() != 0)
            || (m.mode() & 0o022 != 0 && !(m.uid() == 0 && m.mode() & 0o1000 != 0))
            || !acl_safe(parent, &m)?
        {
            return Err(denied());
        }
    }
    Ok(meta)
}

struct Endpoint {
    listener: UnixListener,
    path: PathBuf,
    directory: PathBuf,
    dir_identity: fs::Metadata,
    socket_identity: fs::Metadata,
    _lock: File,
}

impl Endpoint {
    fn bind(directory: &Path, uid: u32) -> io::Result<Self> {
        let dir_identity = private_dir(directory, uid)?;
        let lock_path = directory.join("server.lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&lock_path)?;
        let m = lock.metadata()?;
        if !m.is_file()
            || m.uid() != uid
            || m.mode() & 0o7777 != 0o600
            || m.nlink() != 1
            || !same(&m, &fs::symlink_metadata(&lock_path)?)
            || !acl_safe(&lock_path, &m)?
        {
            return Err(denied());
        }
        FileExt::try_lock_exclusive(&lock)?;
        if !same(&dir_identity, &private_dir(directory, uid)?)
            || !same(&m, &fs::symlink_metadata(&lock_path)?)
            || !acl_safe(&lock_path, &m)?
        {
            return Err(denied());
        }
        let path = directory.join("execution.sock");
        // No auto-unlink at startup, even if a probe would report ECONNREFUSED.
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(_) => return Err(denied()),
        }
        let listener = UnixListener::bind(&path)?;
        let socket_identity = fs::symlink_metadata(&path)?;
        let endpoint = Self {
            listener,
            path,
            directory: directory.to_owned(),
            dir_identity,
            socket_identity,
            _lock: lock,
        };
        if !endpoint.socket_identity.file_type().is_socket()
            || endpoint.socket_identity.uid() != uid
            || endpoint.socket_identity.mode() & 0o7777 != 0o600
        {
            return Err(denied());
        }
        let socket = fs::symlink_metadata(&endpoint.path)?;
        if !same(&endpoint.socket_identity, &socket)
            || socket.mode() & 0o7777 != 0o600
            || !acl_safe(&endpoint.path, &socket)?
            || !same(&endpoint.dir_identity, &private_dir(directory, uid)?)
        {
            return Err(denied());
        }
        endpoint.listener.set_nonblocking(true)?;
        Ok(endpoint)
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        // Only remove our exact socket on orderly exit, while holding the lock.
        // The trusted owner must not concurrently replace endpoint paths.
        if private_dir(&self.directory, self.dir_identity.uid())
            .is_ok_and(|d| same(&d, &self.dir_identity))
            && fs::symlink_metadata(&self.path).is_ok_and(|m| {
                m.file_type().is_socket()
                    && m.uid() == self.dir_identity.uid()
                    && same(&m, &self.socket_identity)
                    && acl_safe(&self.path, &m).unwrap_or(false)
            })
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn unavailable() -> io::Error {
    io::ErrorKind::Other.into()
}
fn valid_operation(f: &Frame) -> bool {
    matches!(
        f.op,
        ipc::START | ipc::STATUS | ipc::CANCEL | ipc::READ_TERMINAL | ipc::REVOKE | ipc::SHUTDOWN
    )
}

fn operation(a: &mut Authority, app: &Id, f: &Frame) -> Code {
    if !valid_operation(f) {
        return Code::Invalid;
    }
    if !a.permits(app, f.op) {
        return Code::Unauthorized;
    }
    match f.op {
        ipc::START => match loxi_core::decode::<loxi_core::TaskRequest>(&f.body) {
            Ok(task) if loxi_core::encode(&task).is_ok_and(|bytes| bytes == f.body) => {
                Code::ExecutionDisabled
            }
            _ => Code::Invalid,
        },
        ipc::STATUS | ipc::CANCEL | ipc::READ_TERMINAL => {
            if f.body.len() != 16 || f.body == ipc::ZERO {
                Code::Invalid
            } else {
                Code::NotFound
            }
        }
        ipc::REVOKE => match <Id>::try_from(f.body.as_slice()) {
            Ok(id) if id != auth::ADMIN => {
                if a.revoke(id) {
                    Code::Ok
                } else {
                    Code::NotFound
                }
            }
            _ => Code::Invalid,
        },
        ipc::SHUTDOWN => {
            if !f.body.is_empty() {
                return Code::Invalid;
            }
            a.stopping = true;
            Code::Ok
        }
        _ => Code::Invalid,
    }
}

fn serve(mut stream: UnixStream, authority: Arc<Mutex<Authority>>) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    let uid = platform::peer_uid(&stream)?;
    let first = ipc::read(&mut stream)?;
    if first.version != ipc::VERSION {
        return ipc::reply(&mut stream, &first, ipc::ZERO, Code::Version, &[]);
    }
    if first.op != ipc::AUTH
        || first.request != 1
        || first.session != ipc::ZERO
        || first.body.len() != 48
    {
        return ipc::reply(&mut stream, &first, ipc::ZERO, Code::Unauthorized, &[]);
    }
    let app: Id = first.body[..16].try_into().unwrap();
    let cap: &[u8; 32] = first.body[16..].try_into().unwrap();
    let (session, generation) = {
        let a = authority.lock().map_err(|_| unavailable())?;
        if !a.authenticate(uid, &app, cap) {
            return ipc::reply(&mut stream, &first, ipc::ZERO, Code::Unauthorized, &[]);
        }
        (auth::random::<16>()?, a.generation)
    };
    ipc::reply(&mut stream, &first, session, Code::Ok, &generation)?;
    // Drop the credential-bearing frame immediately after authentication.
    drop(first);
    let mut previous = 1_u64;
    loop {
        let f = ipc::read(&mut stream)?;
        let (code, close) = {
            let mut a = authority.lock().map_err(|_| unavailable())?;
            if !a.live(uid, &app)
                || a.generation != generation
                || !bool::from(session.ct_eq(&f.session))
            {
                (Code::Unauthorized, true)
            } else if f.version != ipc::VERSION {
                (Code::Version, true)
            } else if previous.checked_add(1) != Some(f.request) {
                (Code::Replay, true)
            } else {
                previous = f.request;
                let code = operation(&mut a, &app, &f);
                let close = matches!(code, Code::Invalid | Code::Unauthorized) || a.stopping;
                (code, close)
            }
        };
        // The authorization/operation linearization point is under the lock.
        // An earlier response may arrive after revocation; no later operation is authorized.
        ipc::reply(&mut stream, &f, session, code, &[])?;
        if close {
            return Ok(());
        }
    }
}

pub fn run(directory: &Path) -> io::Result<()> {
    let uid = platform::owner_uid()?;
    platform::private_umask();
    let bootstrap = platform::take_bootstrap()?;
    let endpoint = Endpoint::bind(directory, uid)?;
    let authority = Arc::new(Mutex::new(Authority::bootstrap(bootstrap, uid)?));
    let mut clients: Vec<JoinHandle<()>> = Vec::new();
    let result = loop {
        if authority.lock().map_err(|_| unavailable())?.stopping {
            break Ok(());
        }
        let mut i = 0;
        while i < clients.len() {
            if clients[i].is_finished() {
                let _ = clients.swap_remove(i).join();
            } else {
                i += 1;
            }
        }
        match endpoint.listener.accept() {
            Ok((stream, _)) if clients.len() < MAX_CONNECTIONS => {
                let a = Arc::clone(&authority);
                match thread::Builder::new().spawn(move || {
                    let _ = serve(stream, a);
                }) {
                    Ok(handle) => clients.push(handle),
                    Err(e) => break Err(e),
                }
            }
            Ok((stream, _)) => drop(stream),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => break Err(e),
        }
    };
    // Stop authorizing even when accept/spawn fails. Bounded I/O lets workers exit.
    if let Ok(mut a) = authority.lock() {
        a.stopping = true;
    }
    for client in clients {
        let _ = client.join();
    }
    result
}
