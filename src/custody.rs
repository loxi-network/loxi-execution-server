//! Local physical exclusion only. No execution or release authority.
use crate::{
    auth::Id,
    host::Root,
    ipc::{self, Code},
    platform,
};
use loxi_core as core;
use loxi_worker_sdk::InvocationHistory;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::Path,
    sync::Arc,
    time::Instant,
};

pub const MANIFEST: &str = "custody.manifest";
pub const STATE: &str = "custody.state";
pub const PENDING: &str = "custody.pending";
pub const MAX_APPS: usize = 16;
// A single bounded pending IPC body plus the local journal envelope. Never
// allocate a Core frame larger than Core's own canonical limit.
pub const MAX_BYTES: usize = core::MAX_FRAME_BYTES + 8192;
pub const SCOPES: u8 = 0x3f;
const M_MAGIC: &[u8; 8] = b"LXCNMAN1";
const S_MAGIC: &[u8; 8] = b"LXCNSTA1";
const OWNER_BYTES: usize = 42; // exact canonical Owner record
const APP_BYTES: usize = 16 + OWNER_BYTES + 16 + 1;

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn canonical<T: core::Canonical>(bytes: &[u8]) -> io::Result<T> {
    let value = core::decode::<T>(bytes).map_err(|_| invalid())?;
    if core::encode(&value).map_err(|_| invalid())? != bytes {
        return Err(invalid());
    }
    Ok(value)
}

fn put_frame<T: core::Canonical>(out: &mut Vec<u8>, value: &T) -> io::Result<()> {
    let bytes = core::encode(value).map_err(|_| invalid())?;
    let len = u32::try_from(bytes.len()).map_err(|_| invalid())?;
    out.extend(len.to_be_bytes());
    out.extend(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::custody_test_support::*;
    use std::{fs, os::unix::process::ExitStatusExt, path::Path, process::Command};

    fn daemon(dir: &Path, crash: Option<&str>) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--ignored",
            "--exact",
            "custody::tests::crash_daemon",
            "--test-threads=1",
        ]);
        cmd.env("LOXI_TEST_ROOT", dir);
        if let Some(p) = crash {
            cmd.env("LOXI_TEST_CRASH", p);
        } else {
            cmd.env_remove("LOXI_TEST_CRASH");
        }
        cmd
    }
    #[test]
    #[ignore = "private test-build daemon entry; invoked by crash_boundaries"]
    fn crash_daemon() {
        let path = std::env::var_os("LOXI_TEST_ROOT").expect("private test root");
        crate::run(Path::new(&path)).expect("daemon startup/serve");
    }
    #[test]
    fn crash_boundaries() {
        for point in [
            "before-create",
            "create",
            "write",
            "file-sync",
            "pending-dir-sync",
            "rename",
            "publish-dir-sync",
            "readback",
            "before-ack",
        ] {
            let t = Temp::new();
            let (mut p, c) = boot(daemon(&t.0, Some(point)), &config(true));
            let mut a = Client::new(&t.0, &c, A);
            send(
                &mut a.s,
                WIRE,
                CLAIM,
                2,
                a.session,
                &claim(1, ALIAS_A, JOB, INTENT),
            );
            closed(&mut a.s);
            assert_eq!(p.wait().signal(), Some(libc::SIGKILL), "checkpoint {point}");
            clear_stale(&t.0);
            match point {
                "before-create" => {
                    assert!(!t.0.join("custody.pending").exists());
                    let (mut p, c) = boot(daemon(&t.0, None), &config(false));
                    let mut b = Client::new(&t.0, &c, B);
                    assert_eq!(b.revision(), 1);
                    b.call(CLAIM, &claim(1, ALIAS_B, JOB_B, INTENT_B), OK);
                    drop(b);
                    shutdown(&t.0, &c, &mut p);
                }
                "create" | "write" | "file-sync" | "pending-dir-sync" => {
                    let pending = fs::read(t.0.join("custody.pending")).unwrap();
                    let old = fs::read(t.0.join("custody.state")).unwrap();
                    reject(daemon(&t.0, None), &config(false));
                    reject(daemon(&t.0, None), &config(true));
                    assert!(!t.0.join("execution.sock").exists());
                    assert_eq!(fs::read(t.0.join("custody.pending")).unwrap(), pending);
                    assert_eq!(fs::read(t.0.join("custody.state")).unwrap(), old);
                }
                _ => {
                    assert!(!t.0.join("custody.pending").exists());
                    let (mut p, c) = boot(daemon(&t.0, None), &config(false));
                    let mut a = Client::new(&t.0, &c, A);
                    assert_eq!(a.revision(), 3);
                    a.call(STATUS, &key(ALIAS_A, JOB, INTENT), QUARANTINED);
                    let mut b = Client::new(&t.0, &c, B);
                    b.call(CLAIM, &claim(3, ALIAS_B, JOB_B, INTENT_B), BUSY);
                    drop(a);
                    drop(b);
                    shutdown(&t.0, &c, &mut p);
                }
            }
        }
    }
    #[test]
    fn revocation_crash_after_publication() {
        let t = Temp::new();
        let (mut p, c) = boot(daemon(&t.0, Some("before-ack")), &config(true));
        let mut admin = Client::new(&t.0, &c, ADMIN);
        send(&mut admin.s, WIRE, REVOKE, 2, admin.session, &A);
        closed(&mut admin.s);
        assert_eq!(p.wait().signal(), Some(libc::SIGKILL));
        clear_stale(&t.0);
        let (mut p, c) = boot(daemon(&t.0, None), &config(false));
        assert!(!c.caps.contains_key(&A));
        let mut b = Client::new(&t.0, &c, B);
        assert_eq!(b.revision(), 2);
        drop(b);
        shutdown(&t.0, &c, &mut p);
    }
}
fn digest(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
fn seal(mut b: Vec<u8>) -> Vec<u8> {
    let d = digest(&b);
    b.extend_from_slice(&d);
    b
}
fn unseal(b: &[u8]) -> io::Result<&[u8]> {
    if !(32..=MAX_BYTES).contains(&b.len()) {
        return Err(invalid());
    }
    let (data, d) = b.split_at(b.len() - 32);
    if digest(data).as_slice() != d {
        return Err(invalid());
    }
    Ok(data)
}
struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn frame<T: core::Canonical>(&mut self) -> io::Result<T> {
        let n = u32::from_be_bytes(self.take()?) as usize;
        if n == 0 || n > core::MAX_FRAME_BYTES || n > self.0.len() {
            return Err(invalid());
        }
        let (bytes, tail) = self.0.split_at(n);
        self.0 = tail;
        canonical(bytes)
    }
    fn take<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        if self.0.len() < N {
            return Err(invalid());
        }
        let (head, tail) = self.0.split_at(N);
        self.0 = tail;
        Ok(head.try_into().unwrap())
    }
    fn id(&mut self) -> io::Result<Id> {
        let id = self.take()?;
        if id == ipc::ZERO {
            Err(invalid())
        } else {
            Ok(id)
        }
    }
    fn byte(&mut self) -> io::Result<u8> {
        Ok(self.take::<1>()?[0])
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_be_bytes(self.take()?))
    }
    fn done(&self) -> io::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub boot: Id,
    pub pid: u32,
    pub uid: u32,
    pub sec: u64,
    pub usec: u64,
}
impl ProcessIdentity {
    pub fn valid(&self) -> bool {
        self.boot != ipc::ZERO
            && self.pid > 0
            && self.pid <= i32::MAX as u32
            && self.sec > 0
            && self.usec < 1_000_000
    }
    fn encode(&self, b: &mut Vec<u8>) {
        b.extend(self.boot);
        b.extend(self.pid.to_be_bytes());
        b.extend(self.uid.to_be_bytes());
        b.extend(self.sec.to_be_bytes());
        b.extend(self.usec.to_be_bytes());
    }
    fn read(r: &mut Reader) -> io::Result<Self> {
        let p = Self {
            boot: r.id()?,
            pid: u32::from_be_bytes(r.take()?),
            uid: u32::from_be_bytes(r.take()?),
            sec: r.u64()?,
            usec: r.u64()?,
        };
        if !p.valid() {
            return Err(invalid());
        }
        Ok(p)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppPolicy {
    pub app: Id,
    pub owner: core::Owner,
    pub alias: Id,
    pub scopes: u8,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub provision: Id,
    pub store: Id,
    pub host: Id,
    pub atom: Id,
    pub generation: u64,
    pub apps: Vec<AppPolicy>,
    pub provider: core::ProviderPolicy,
}
impl Policy {
    fn read(r: &mut Reader) -> io::Result<Self> {
        let provision = r.id()?;
        let store = r.id()?;
        let host = r.id()?;
        let atom = r.id()?;
        let generation = r.u64()?;
        let count = r.byte()? as usize;
        if generation == 0 || !(1..=MAX_APPS).contains(&count) || provision == store || host == atom
        {
            return Err(invalid());
        }
        let mut apps = Vec::with_capacity(count);
        for _ in 0..count {
            let a = AppPolicy {
                app: r.id()?,
                owner: canonical(&r.take::<OWNER_BYTES>()?)?,
                alias: r.id()?,
                scopes: r.byte()?,
            };
            if a.scopes == 0
                || a.scopes & !SCOPES != 0
                || apps.last().is_some_and(|p: &AppPolicy| p.app >= a.app)
            {
                return Err(invalid());
            }
            apps.push(a);
        }
        let provider = r.frame::<core::ProviderPolicy>()?;
        let p = Self {
            provision,
            store,
            host,
            atom,
            generation,
            apps,
            provider,
        };
        if p.provider.host != core::HostId(p.host)
            || p.provider.generation != p.generation
            || p.provider.base_policy_digest != core::Digest(digest(&p.base_bytes()?))
        {
            return Err(invalid());
        }
        Ok(p)
    }
    fn base_bytes(&self) -> io::Result<Vec<u8>> {
        let mut b = Vec::new();
        b.extend(self.provision);
        b.extend(self.store);
        b.extend(self.host);
        b.extend(self.atom);
        b.extend(self.generation.to_be_bytes());
        b.push(self.apps.len() as u8);
        for a in &self.apps {
            b.extend(a.app);
            let owner = core::encode(&a.owner).map_err(|_| invalid())?;
            if owner.len() != OWNER_BYTES {
                return Err(invalid());
            }
            b.extend(owner);
            b.extend(a.alias);
            b.push(a.scopes);
        }
        Ok(b)
    }
    fn encode(&self, b: &mut Vec<u8>) -> io::Result<()> {
        b.extend(self.base_bytes()?);
        put_frame(b, &self.provider)
    }
    pub fn bootstrap_prefix(s: &mut UnixStream, until: Instant) -> io::Result<(bool, Self)> {
        // mode + exact immutable policy, including expected provisioning/store IDs.
        let mut fixed = [0; 74];
        ipc::read_exact(s, &mut fixed, until)?;
        let virgin = match fixed[0] {
            1 => true,
            2 => false,
            _ => return Err(invalid()),
        };
        let count = fixed[73] as usize;
        if !(1..=MAX_APPS).contains(&count) {
            return Err(invalid());
        }
        let mut buf = fixed[1..].to_vec();
        buf.resize(73 + APP_BYTES * count, 0);
        ipc::read_exact(s, &mut buf[73..], until)?;
        let mut prefix = [0; 4];
        ipc::read_exact(s, &mut prefix, until)?;
        let n = u32::from_be_bytes(prefix) as usize;
        if n == 0 || n > core::MAX_FRAME_BYTES {
            return Err(invalid());
        }
        buf.extend(prefix);
        let start = buf.len();
        buf.resize(start + n, 0);
        ipc::read_exact(s, &mut buf[start..], until)?;
        let mut r = Reader(&buf);
        let policy = Self::read(&mut r)?;
        r.done()?;
        Ok((virgin, policy))
    }
    fn index(&self, app: &Id) -> Option<usize> {
        self.apps.iter().position(|a| &a.app == app)
    }
}

/// Exact ORIGINAL preimages, never authenticated Grid evidence. The only
/// writer in this candidate is the existing locally authenticated custody
/// scope; it retains conservative host-wide exclusion, not a Core Confirmed
/// charge. It cannot emit roles 6/13/14, a permit, stop proof or receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pending {
    history: InvocationHistory,
    profile: core::ProfileIdentity,
    manifest: core::Manifest,
    executor: core::ExecutorDescriptor,
    authorization: core::SignedControl,
}
impl Pending {
    fn read(r: &mut Reader<'_>) -> io::Result<Self> {
        Ok(Self {
            history: InvocationHistory {
                task: r.frame()?,
                grant: r.frame()?,
                admission: r.frame()?,
                hold: r.frame()?,
                confirm_request: r.frame()?,
                confirmation: None,
                intent: None,
                start: None,
                barrier: None,
                settlement_binding: None,
            },
            profile: r.frame()?,
            manifest: r.frame()?,
            executor: r.frame()?,
            authorization: r.frame()?,
        })
    }
    fn encode(&self, b: &mut Vec<u8>) -> io::Result<()> {
        let h = &self.history;
        let start = b.len();
        // There is deliberately no codec for an authorized/effected state.
        if h.confirmation.is_some()
            || h.intent.is_some()
            || h.start.is_some()
            || h.barrier.is_some()
            || h.settlement_binding.is_some()
        {
            return Err(invalid());
        }
        put_frame(b, &h.task)?;
        put_frame(b, &h.grant)?;
        put_frame(b, &h.admission)?;
        put_frame(b, &h.hold)?;
        put_frame(b, &h.confirm_request)?;
        put_frame(b, &self.profile)?;
        put_frame(b, &self.manifest)?;
        put_frame(b, &self.executor)?;
        put_frame(b, &self.authorization)?;
        if b.len() - start + 8 + 16 > core::MAX_FRAME_BYTES {
            return Err(invalid());
        }
        Ok(())
    }
    fn validate(&self, p: &Policy) -> io::Result<()> {
        let h = &self.history;
        h.validate().map_err(|_| invalid())?;
        let a = &h.admission.body;
        let placement = &a.placement;
        let req = &h.task.requirement;
        self.authorization.validate().map_err(|_| invalid())?;
        let core::ControlBody::ExecutionAuthorization(auth) = &self.authorization.message.body
        else {
            return Err(invalid());
        };
        let now = h.confirm_request.message.context.validity.issued_ms;
        let deadline = a.dispatch_deadline_ms;
        let rule = p
            .provider
            .bind(
                a,
                &h.task,
                &self.profile,
                &self.manifest,
                &self.executor,
                auth,
            )
            .map_err(|_| invalid())?;
        let guarantees =
            core::effective_guarantees(&self.profile, rule, auth, &req.policy.duration)
                .map_err(|_| invalid())?;
        self.executor
            .bind_profile(&self.profile, now, deadline)
            .map_err(|_| invalid())?;
        self.executor
            .bind_guarantees(&guarantees, now, deadline)
            .map_err(|_| invalid())?;
        auth.binds_claim(&a.resources).map_err(|_| invalid())?;
        auth.validity.live(now, 0).map_err(|_| invalid())?;
        self.authorization
            .message
            .context
            .validity
            .live(now, 0)
            .map_err(|_| invalid())?;
        if placement.host != core::HostId(p.host)
            || placement.grid != auth.grid
            || placement.authority_epoch != auth.authority_epoch
            || placement.worker != auth.worker
            || placement.registry_rev != auth.registry_rev
            || placement.inventory_digest != auth.inventory_digest
            || placement.topology_digest != auth.topology_digest
            || placement.provision_digest != auth.provision_digest
            || a.policy_digest != auth.domain_policy_digest
            || placement.manifest_digest != core::digest(&self.manifest).map_err(|_| invalid())?
            || placement.manifest_digest != auth.manifest_digest
            || placement.descriptor_digest != core::digest(&self.executor).map_err(|_| invalid())?
            || placement.descriptor_digest != auth.descriptor_digest
            || placement.authorization_digest != core::digest(auth).map_err(|_| invalid())?
            || h.grant.body.context.policy_generation != a.context.policy_generation
            || deadline > req.start_window.expires_ms
            || deadline > auth.validity.expires_ms
            || deadline > self.authorization.message.context.validity.expires_ms
            || !auth
                .bounds
                .within(&self.profile.bounds)
                .map_err(|_| invalid())?
            || !req
                .resources
                .satisfied_by(&a.resources)
                .map_err(|_| invalid())?
            || !self
                .profile
                .bounds
                .satisfied_by(&a.resources)
                .map_err(|_| invalid())?
            || !req.capability_match(&self.profile.capabilities)
            || a.capabilities != self.profile.capabilities
        {
            return Err(invalid());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Intent {
    app: Id,
    alias: Id,
    pending: Pending,
    original: ProcessIdentity,
    quarantined: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    revision: u64,
    revoked: u16,
    intent: Option<Intent>,
}
impl State {
    fn encode(&self, manifest: &[u8], p: &Policy, uid: u32) -> io::Result<Vec<u8>> {
        if self.revision == 0 || (self.revoked as u32) >> p.apps.len() != 0 {
            return Err(invalid());
        }
        // E2 can only commit each revoke once, one intent, and one
        // quarantine (possibly combined with the intent owner's revoke).
        // Reject structurally valid but unreachable revision/state shapes.
        let base = 1 + u64::from(self.revoked.count_ones());
        let (min, max) = match &self.intent {
            None => (base, base),
            Some(i) if !i.quarantined => (base + 1, base + 1),
            Some(i) => {
                let idx = p.index(&i.app).ok_or_else(invalid)?;
                let combined = self.revoked & (1 << idx) != 0;
                (base + if combined { 1 } else { 2 }, base + 2)
            }
        };
        if !(min..=max).contains(&self.revision) {
            return Err(invalid());
        }
        let mut b = S_MAGIC.to_vec();
        b.extend(digest(manifest));
        b.extend(self.revision.to_be_bytes());
        b.extend(self.revoked.to_be_bytes());
        match &self.intent {
            None => b.push(0),
            Some(i) => {
                let idx = p.index(&i.app).ok_or_else(invalid)?;
                let a = &p.apps[idx];
                i.pending.validate(p)?;
                let expected = i.pending.history.hold.placement.expected_custody_rev;
                let owner_revoked = self.revoked & (1 << idx) != 0;
                if i.pending.history.task.key.owner != a.owner
                    || i.alias != a.alias
                    // The original CAS must be reachable before this intent:
                    // revokes preceding it cannot include the owning app.
                    || expected > base - u64::from(owner_revoked)
                    || expected >= self.revision
                    || !i.original.valid()
                    || i.original.uid != uid
                    || a.scopes & 16 == 0
                    || (self.revoked & (1 << idx) != 0 && !i.quarantined)
                {
                    return Err(invalid());
                }
                // 1 = intent without runner; 2 = quarantined. No terminal/release
                // discriminator is accepted in E2. ID can never be evicted.
                b.push(if i.quarantined { 2 } else { 1 });
                b.extend(i.app);
                b.extend(i.alias);
                i.pending.encode(&mut b)?;
                i.original.encode(&mut b);
            }
        }
        let bytes = seal(b);
        if bytes.len() > MAX_BYTES {
            return Err(invalid());
        }
        Ok(bytes)
    }
    fn decode(bytes: &[u8], manifest: &[u8], p: &Policy, uid: u32) -> io::Result<Self> {
        let mut r = Reader(unseal(bytes)?);
        if &r.take::<8>()? != S_MAGIC || r.take::<32>()? != digest(manifest) {
            return Err(invalid());
        }
        let revision = r.u64()?;
        let revoked = u16::from_be_bytes(r.take()?);
        let intent = match r.byte()? {
            0 => None,
            t @ (1 | 2) => Some(Intent {
                app: r.id()?,
                alias: r.id()?,
                pending: Pending::read(&mut r)?,
                original: ProcessIdentity::read(&mut r)?,
                quarantined: t == 2,
            }),
            _ => return Err(invalid()),
        };
        r.done()?;
        let s = Self {
            revision,
            revoked,
            intent,
        };
        if s.encode(manifest, p, uid)? != bytes {
            return Err(invalid());
        }
        Ok(s)
    }
}

pub struct Store {
    root: Arc<Root>,
    policy: Policy,
    manifest: Vec<u8>,
    manifest_identity: fs::Metadata,
    state: State,
    bytes: Vec<u8>,
    state_identity: fs::Metadata,
    original: ProcessIdentity,
    poisoned: bool,
}
fn absent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(invalid()),
    }
}
fn read_private(root: &Root, name: &str) -> io::Result<(Vec<u8>, fs::Metadata)> {
    root.check()?;
    let path = root.path.join(name);
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)?;
    let m = f.metadata()?;
    root.check_file(&path, &m)?;
    if m.len() > MAX_BYTES as u64 {
        return Err(invalid());
    }
    let mut b = Vec::with_capacity(m.len() as usize);
    (&mut f).take((MAX_BYTES + 1) as u64).read_to_end(&mut b)?;
    if b.len() > MAX_BYTES || b.len() as u64 != m.len() {
        return Err(invalid());
    }
    root.check_file(&path, &m)?;
    root.check()?;
    Ok((b, m))
}
fn sync_dir(root: &Root) -> io::Result<()> {
    root.check()?;
    root.dir.sync_all()
}
fn create_private(root: &Root, name: &str, bytes: &[u8]) -> io::Result<fs::Metadata> {
    root.check()?;
    if bytes.len() > MAX_BYTES {
        return Err(invalid());
    }
    let path = root.path.join(name);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)?;
    let m = f.metadata()?;
    root.check_file(&path, &m)?;
    checkpoint("create", name);
    f.write_all(bytes)?;
    checkpoint("write", name);
    f.sync_all()?;
    checkpoint("file-sync", name);
    root.check_file(&path, &m)?;
    sync_dir(root)?;
    checkpoint("pending-dir-sync", name);
    Ok(m)
}
// Compile-time private test harness only; production has no fault control.
#[cfg(not(test))]
fn checkpoint(_: &str, _: &str) {}
#[cfg(test)]
fn checkpoint(point: &str, name: &str) {
    if name == PENDING && std::env::var("LOXI_TEST_CRASH").ok().as_deref() == Some(point) {
        platform::test_crash_now();
    }
}
fn manifest_bytes(root: &Root, p: &Policy) -> io::Result<Vec<u8>> {
    let mut b = M_MAGIC.to_vec();
    p.encode(&mut b)?;
    for v in [
        root.identity.dev(),
        root.identity.ino(),
        root.lock_identity.dev(),
        root.lock_identity.ino(),
    ] {
        b.extend(v.to_be_bytes());
    }
    b.extend(root.uid.to_be_bytes());
    Ok(seal(b))
}
impl Store {
    pub fn open(root: Arc<Root>, virgin: bool, policy: Policy) -> io::Result<Self> {
        let original = platform::daemon_identity(root.uid)?;
        let expected = manifest_bytes(&root, &policy)?;
        absent(&root.path.join(PENDING))?;
        if virgin {
            absent(&root.path.join(MANIFEST))?;
            absent(&root.path.join(STATE))?;
            let s = State {
                revision: 1,
                revoked: 0,
                intent: None,
            };
            let bytes = s.encode(&expected, &policy, root.uid)?;
            create_private(&root, MANIFEST, &expected)?;
            create_private(&root, STATE, &bytes)?;
        }
        let (manifest, manifest_identity) = read_private(&root, MANIFEST)?;
        if manifest != expected {
            return Err(invalid());
        }
        let (bytes, state_identity) = read_private(&root, STATE)?;
        let state = State::decode(&bytes, &manifest, &policy, root.uid)?;
        let mut store = Self {
            root,
            policy,
            manifest,
            manifest_identity,
            state,
            bytes,
            state_identity,
            original,
            poisoned: false,
        };
        store.check()?;
        if !virgin && store.state.intent.as_ref().is_some_and(|i| !i.quarantined) {
            let mut next = store.state.clone();
            next.intent.as_mut().unwrap().quarantined = true;
            store.commit(next)?;
        }
        Ok(store)
    }
    pub fn check(&mut self) -> io::Result<()> {
        if self.poisoned {
            return Err(invalid());
        }
        let result = (|| {
            absent(&self.root.path.join(PENDING))?;
            let (manifest, mi) = read_private(&self.root, MANIFEST)?;
            let (state, si) = read_private(&self.root, STATE)?;
            if manifest != self.manifest
                || state != self.bytes
                || !crate::host::same(&mi, &self.manifest_identity)
                || !crate::host::same(&si, &self.state_identity)
            {
                return Err(invalid());
            }
            Ok(())
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
    pub fn owns_task(&self, app: &Id, task: &core::TaskRequest) -> bool {
        self.policy
            .index(app)
            .is_some_and(|idx| !self.revoked(idx) && self.policy.apps[idx].owner == task.key.owner)
    }
    pub fn owns_correlation(&self, app: &Id, c: &core::LeaseCorrelation) -> bool {
        // A structural owner match is only sufficient to return Disabled,
        // never to assert existence, authorize control, or sign a proof.
        c.placement.host == core::HostId(self.policy.host)
            && self
                .policy
                .index(app)
                .is_some_and(|idx| !self.revoked(idx) && self.policy.apps[idx].owner == c.key.owner)
    }
    // Read-only under the same authority gate as Store::check.
    pub(crate) fn inventory_binding(&self) -> ([u8; 32], u64, u8) {
        (
            digest(&self.manifest),
            self.state.revision,
            match &self.state.intent {
                None => 1,
                Some(i) if i.quarantined => 3,
                Some(_) => 2,
            },
        )
    }
    pub fn revoked(&self, idx: usize) -> bool {
        self.state.revoked & (1 << idx) != 0
    }
    pub fn poisoned(&self) -> bool {
        self.poisoned
    }
    fn commit(&mut self, mut next: State) -> io::Result<()> {
        self.check()?;
        self.poisoned = true;
        next.revision = self.state.revision.checked_add(1).ok_or_else(invalid)?;
        let bytes = next.encode(&self.manifest, &self.policy, self.root.uid)?;
        checkpoint("before-create", PENDING);
        let pending = create_private(&self.root, PENDING, &bytes)?;
        // Old head must still be exact immediately before publication.
        let (old, old_id) = read_private(&self.root, STATE)?;
        let (manifest, mi) = read_private(&self.root, MANIFEST)?;
        if old != self.bytes
            || !crate::host::same(&old_id, &self.state_identity)
            || manifest != self.manifest
            || !crate::host::same(&mi, &self.manifest_identity)
        {
            return Err(invalid());
        }
        self.root
            .check_file(&self.root.path.join(PENDING), &pending)?;
        fs::rename(self.root.path.join(PENDING), self.root.path.join(STATE))?;
        checkpoint("rename", PENDING);
        sync_dir(&self.root)?;
        checkpoint("publish-dir-sync", PENDING);
        let (actual, identity) = read_private(&self.root, STATE)?;
        let (manifest, mi) = read_private(&self.root, MANIFEST)?;
        absent(&self.root.path.join(PENDING))?;
        if actual != bytes
            || !crate::host::same(&identity, &pending)
            || manifest != self.manifest
            || !crate::host::same(&mi, &self.manifest_identity)
        {
            return Err(invalid());
        }
        checkpoint("readback", PENDING);
        self.state = next;
        self.bytes = bytes;
        self.state_identity = identity;
        self.poisoned = false;
        checkpoint("before-ack", PENDING);
        Ok(())
    }
    pub fn revoke(&mut self, app: Id) -> io::Result<Code> {
        self.check()?;
        let Some(idx) = self.policy.index(&app) else {
            return Ok(Code::NotFound);
        };
        if self.revoked(idx) {
            return Ok(Code::Ok);
        }
        let mut next = self.state.clone();
        next.revoked |= 1 << idx;
        if let Some(i) = next.intent.as_mut() {
            if i.app == app {
                i.quarantined = true;
            }
        }
        self.commit(next)?;
        Ok(Code::Ok)
    }
    pub fn operation(&mut self, app: Id, op: u8, body: &[u8]) -> io::Result<(Code, Vec<u8>)> {
        self.check()?;
        let Some(idx) = self.policy.index(&app) else {
            return Ok((Code::Unauthorized, vec![]));
        };
        if self.revoked(idx) {
            return Ok((Code::Unauthorized, vec![]));
        }
        let a = self.policy.apps[idx].clone();
        // Empty status gives current revision only, never another app's record.
        if op == ipc::CUSTODY_STATUS && body.is_empty() {
            return Ok((Code::Ok, self.state.revision.to_be_bytes().to_vec()));
        }
        if op == ipc::CUSTODY_STATUS {
            let parsed = (|| {
                let mut r = Reader(body);
                let alias = r.id()?;
                let c = r.frame::<core::LeaseCorrelation>()?;
                r.done()?;
                Ok::<_, io::Error>((alias, c))
            })();
            let Ok((alias, c)) = parsed else {
                return Ok((Code::Invalid, vec![]));
            };
            if alias != a.alias || !self.owns_correlation(&app, &c) {
                return Ok((Code::Unauthorized, vec![]));
            }
            return Ok(match &self.state.intent {
                Some(i)
                    if i.app == app
                        && i.alias == alias
                        && i.pending.history.correlation().map_err(|_| invalid())? == c =>
                {
                    (
                        if i.quarantined {
                            Code::Quarantined
                        } else {
                            Code::Ok
                        },
                        self.state.revision.to_be_bytes().to_vec(),
                    )
                }
                _ => (Code::NotFound, vec![]),
            });
        }
        if op != ipc::CUSTODY_INTENT {
            return Ok((Code::Invalid, vec![]));
        }
        let parsed = (|| {
            let mut r = Reader(body);
            let expected = r.u64()?;
            let alias = r.id()?;
            let pending = Pending::read(&mut r)?;
            r.done()?;
            Ok::<_, io::Error>((expected, alias, pending))
        })();
        let Ok((expected, alias, pending)) = parsed else {
            return Ok((Code::Invalid, vec![]));
        };
        if alias != a.alias || !self.owns_task(&app, &pending.history.task) {
            return Ok((Code::Unauthorized, vec![]));
        }
        if pending.validate(&self.policy).is_err() {
            return Ok((Code::Invalid, vec![]));
        }
        if expected != self.state.revision
            || pending.history.hold.placement.expected_custody_rev != expected
        {
            return Ok((Code::Stale, vec![]));
        }
        if let Some(i) = &self.state.intent {
            let old = core::WorkerInvocationKey::from_hold(&i.pending.history.hold)
                .map_err(|_| invalid())?;
            let new = core::WorkerInvocationKey::from_hold(&pending.history.hold)
                .map_err(|_| invalid())?;
            if old.key == new.key || old.invocation == new.invocation || old.lease == new.lease {
                return Ok((Code::Conflict, vec![]));
            }
            // No second exclusion, irrespective of the proposed fence,
            // duration, resources, domain or apparent time remaining.
            return Ok((Code::Busy, vec![]));
        }
        let mut next = self.state.clone();
        next.intent = Some(Intent {
            app,
            alias,
            pending,
            original: self.original.clone(),
            quarantined: false,
        });
        self.commit(next)?;
        Ok((Code::Ok, self.state.revision.to_be_bytes().to_vec()))
    }
}
