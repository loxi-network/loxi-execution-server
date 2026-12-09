use crate::{
    auth::{self, Authority, Id},
    custody, inventory,
    ipc::{self, Code, Frame},
    platform,
};
use fs2::FileExt;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::{
        fs::{FileExt as OsFileExt, FileTypeExt, MetadataExt, OpenOptionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

const MAX_CONNECTIONS: usize = 16;

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
pub(crate) fn same(a: &fs::Metadata, b: &fs::Metadata) -> bool {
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

pub(crate) struct Root {
    pub path: PathBuf,
    pub uid: u32,
    pub dir: File,
    pub identity: fs::Metadata,
    pub lock_identity: fs::Metadata,
    lock: File,
    e2: bool,
}

impl Root {
    // mode: None = E1, Some(true) = explicit virgin, Some(false) = existing.
    fn acquire(directory: &Path, uid: u32, mode: Option<bool>) -> io::Result<Arc<Self>> {
        let identity = private_dir(directory, uid)?;
        if mode == Some(true) && fs::read_dir(directory)?.next().is_some() {
            return Err(denied());
        }
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(directory)?;
        if !same(&identity, &dir.metadata()?) {
            return Err(denied());
        }
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        match mode {
            None => {
                options.create(true);
            }
            Some(true) => {
                options.create_new(true);
            }
            Some(false) => {}
        }
        // E1 must refuse even a partial E2 root, before creating a lock.
        if mode.is_none() {
            Self::no_custody(directory)?;
        }
        let lock = options.open(directory.join("server.lock"))?;
        let lock_identity = lock.metadata()?;
        let root = Arc::new(Self {
            path: directory.to_owned(),
            uid,
            dir,
            identity,
            lock_identity,
            lock,
            e2: mode.is_some(),
        });
        root.check_file(&root.path.join("server.lock"), &root.lock_identity)?;
        FileExt::try_lock_exclusive(&root.lock)?;
        if mode == Some(true) {
            (&root.lock).write_all(b"LOXI-E2-LOCK-V1")?;
            root.lock.sync_all()?;
            root.dir.sync_all()?;
        }
        root.check()?;
        if mode.is_none() {
            Self::no_custody(directory)?;
        }
        if mode == Some(true) {
            // Virgin is allowed only with our newly created lock, no residuals.
            for entry in fs::read_dir(directory)? {
                if entry?.file_name() != "server.lock" {
                    return Err(denied());
                }
            }
            root.lock.sync_all()?;
            root.dir.sync_all()?;
        }
        match fs::symlink_metadata(directory.join("execution.sock")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(_) => return Err(denied()),
        }
        Ok(root)
    }
    fn no_custody(directory: &Path) -> io::Result<()> {
        for name in [custody::MANIFEST, custody::STATE, custody::PENDING] {
            match fs::symlink_metadata(directory.join(name)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
                Ok(_) => return Err(denied()),
            }
        }
        Ok(())
    }
    pub fn check_file(&self, path: &Path, m: &fs::Metadata) -> io::Result<()> {
        let current = fs::symlink_metadata(path)?;
        if !m.is_file()
            || m.uid() != self.uid
            || m.mode() & 0o7777 != 0o600
            || m.nlink() != 1
            || !current.is_file()
            || current.uid() != self.uid
            || current.mode() & 0o7777 != 0o600
            || current.nlink() != 1
            || !same(m, &current)
            || !acl_safe(path, &current)?
        {
            return Err(denied());
        }
        Ok(())
    }
    pub fn check(&self) -> io::Result<()> {
        if !same(&self.identity, &private_dir(&self.path, self.uid)?)
            || !same(&self.identity, &self.dir.metadata()?)
            || !same(&self.lock_identity, &self.lock.metadata()?)
        {
            return Err(denied());
        }
        self.check_file(&self.path.join("server.lock"), &self.lock_identity)?;
        let expected: &[u8] = if self.e2 { b"LOXI-E2-LOCK-V1" } else { b"" };
        let mut buf = [0; 16];
        let n = OsFileExt::read_at(&self.lock, &mut buf, 0)?;
        if n != expected.len()
            || &buf[..n] != expected
            || self.lock.metadata()?.len() != expected.len() as u64
        {
            return Err(denied());
        }
        Ok(())
    }
}

struct Endpoint {
    listener: UnixListener,
    path: PathBuf,
    directory: PathBuf,
    dir_identity: fs::Metadata,
    socket_identity: fs::Metadata,
    root: Arc<Root>,
}

impl Endpoint {
    fn bind(root: Arc<Root>) -> io::Result<Self> {
        root.check()?;
        let directory = &root.path;
        let uid = root.uid;
        let dir_identity = private_dir(directory, uid)?;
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
            root: Arc::clone(&root),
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
        if self.root.check().is_ok()
            && private_dir(&self.directory, self.dir_identity.uid())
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
        ipc::START
            | ipc::STATUS
            | ipc::CANCEL
            | ipc::READ_TERMINAL
            | ipc::REVOKE
            | ipc::SHUTDOWN
            | ipc::CUSTODY_INTENT
            | ipc::CUSTODY_STATUS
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
                if let Some(store) = &mut a.store {
                    let code = match store.revoke(id) {
                        Ok(code) => code,
                        Err(_) => {
                            a.stopping = true;
                            return Code::Uncertain;
                        }
                    };
                    if matches!(code, Code::Ok) {
                        a.revoke(id);
                    }
                    return code;
                }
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

fn serve(
    mut stream: UnixStream,
    authority: Arc<Mutex<Authority>>,
    sampler: Arc<Mutex<inventory::Sampler>>,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    let uid = platform::peer_uid(&stream)?;
    let first = ipc::read(&mut stream)?;
    let version = authority.lock().map_err(|_| unavailable())?.version();
    if first.version != version {
        return ipc::reply_version(&mut stream, &first, version, ipc::ZERO, Code::Version, &[]);
    }
    if first.op != ipc::AUTH
        || first.request != 1
        || first.session != ipc::ZERO
        || first.body.len() != 48
    {
        return ipc::reply_version(
            &mut stream,
            &first,
            version,
            ipc::ZERO,
            Code::Unauthorized,
            &[],
        );
    }
    let app: Id = first.body[..16].try_into().unwrap();
    let cap: &[u8; 32] = first.body[16..].try_into().unwrap();
    let (session, generation) = {
        let mut a = authority.lock().map_err(|_| unavailable())?;
        if a.store.as_mut().is_some_and(|s| s.check().is_err()) {
            a.stopping = true;
            return ipc::reply_version(
                &mut stream,
                &first,
                version,
                ipc::ZERO,
                Code::Uncertain,
                &[],
            );
        }
        if !a.authenticate(uid, &app, cap) {
            return ipc::reply_version(
                &mut stream,
                &first,
                version,
                ipc::ZERO,
                Code::Unauthorized,
                &[],
            );
        }
        (auth::random::<16>()?, a.generation)
    };
    ipc::reply_version(&mut stream, &first, version, session, Code::Ok, &generation)?;
    // Drop the credential-bearing frame immediately after authentication.
    drop(first);
    let mut previous = 1_u64;
    loop {
        let deadline = Instant::now() + ipc::DEADLINE;
        let f = ipc::read(&mut stream)?;
        let (code, payload, close) = if f.op == ipc::INVENTORY_READ
            && version == ipc::INVENTORY_VERSION
        {
            inventory::read(
                &authority,
                &sampler,
                uid,
                app,
                generation,
                session,
                version,
                &mut previous,
                &f,
                deadline,
            )?
        } else {
            let mut a = authority.lock().map_err(|_| unavailable())?;
            if !a.live(uid, &app)
                || a.generation != generation
                || !bool::from(session.ct_eq(&f.session))
            {
                (Code::Unauthorized, vec![], true)
            } else if f.version != version {
                (Code::Version, vec![], true)
            } else if previous.checked_add(1) != Some(f.request) {
                (Code::Replay, vec![], true)
            } else if a.store.as_mut().is_some_and(|s| s.check().is_err()) {
                a.stopping = true;
                (Code::Uncertain, vec![], true)
            } else {
                previous = f.request;
                let (code, payload) = if matches!(f.op, ipc::CUSTODY_INTENT | ipc::CUSTODY_STATUS) {
                    if !a.permits(&app, f.op) || a.store.is_none() {
                        (
                            if version == ipc::VERSION {
                                Code::Invalid
                            } else {
                                Code::Unauthorized
                            },
                            vec![],
                        )
                    } else {
                        match a.store.as_mut().unwrap().operation(app, f.op, &f.body) {
                            Ok(result) => result,
                            Err(_) => {
                                a.stopping = true;
                                (Code::Uncertain, vec![])
                            }
                        }
                    }
                } else {
                    (operation(&mut a, &app, &f), vec![])
                };
                let close = matches!(code, Code::Invalid | Code::Unauthorized) || a.stopping;
                (code, payload, close)
            }
        };
        // The authorization/operation linearization point is under the lock.
        // An earlier response may arrive after revocation; no later operation is authorized.
        ipc::reply_version(&mut stream, &f, version, session, code, &payload)?;
        if close {
            return Ok(());
        }
    }
}

pub fn run(directory: &Path) -> io::Result<()> {
    let uid = platform::owner_uid()?;
    platform::private_umask();
    let mut bootstrap = platform::take_bootstrap()?;
    if platform::peer_uid(&bootstrap)? != uid {
        return Err(denied());
    }
    let until = Instant::now() + ipc::DEADLINE;
    let mut v = [0; 2];
    ipc::read_exact(&mut bootstrap, &mut v, until)?;
    let (root, authority) = match u16::from_be_bytes(v) {
        ipc::VERSION => {
            let root = Root::acquire(directory, uid, None)?;
            let auth = Authority::legacy(&mut bootstrap, uid, until)?;
            (root, auth)
        }
        ipc::CUSTODY_VERSION => {
            let (virgin, policy) = custody::Policy::bootstrap(&mut bootstrap, until)?;
            let root = Root::acquire(directory, uid, Some(virgin))?;
            let store = custody::Store::open(Arc::clone(&root), virgin, policy)?;
            (root, Authority::durable(uid, store)?)
        }
        ipc::INVENTORY_VERSION => {
            let (virgin, policy) = custody::Policy::bootstrap_prefix(&mut bootstrap, until)?;
            let overlay = inventory::Overlay::bootstrap(&mut bootstrap, until, &policy)?;
            let root = Root::acquire(directory, uid, Some(virgin))?;
            let store = custody::Store::open(Arc::clone(&root), virgin, policy)?;
            let mut authority = Authority::durable(uid, store)?;
            authority.inventory = Some(overlay);
            (root, authority)
        }
        _ => return Err(denied()),
    };
    let endpoint = Endpoint::bind(root)?;
    authority.publish(bootstrap)?;
    let authority = Arc::new(Mutex::new(authority));
    let sampler = Arc::new(Mutex::new(inventory::Sampler::new()));
    let mut clients: Vec<JoinHandle<()>> = Vec::new();
    let result = loop {
        {
            let a = authority.lock().map_err(|_| unavailable())?;
            if a.stopping {
                break if a.store.as_ref().is_some_and(custody::Store::poisoned) {
                    Err(unavailable())
                } else {
                    Ok(())
                };
            }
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
                let sampler = Arc::clone(&sampler);
                match thread::Builder::new().spawn(move || {
                    let _ = serve(stream, a, sampler);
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
