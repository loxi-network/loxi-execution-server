//! Local physical exclusion only. No execution or release authority.
use crate::{
    auth::Id,
    host::Root,
    ipc::{self, Code},
    platform,
};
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
pub const MAX_BYTES: usize = 4096;
pub const SCOPES: u8 = 0x3f;
const M_MAGIC: &[u8; 8] = b"LXCMAN01";
const S_MAGIC: &[u8; 8] = b"LXCSTA01";

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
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
                2,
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
        send(&mut admin.s, 2, REVOKE, 2, admin.session, &A);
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
    pub owner: Id,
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
                owner: r.id()?,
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
        Ok(Self {
            provision,
            store,
            host,
            atom,
            generation,
            apps,
        })
    }
    fn encode(&self, b: &mut Vec<u8>) {
        b.extend(self.provision);
        b.extend(self.store);
        b.extend(self.host);
        b.extend(self.atom);
        b.extend(self.generation.to_be_bytes());
        b.push(self.apps.len() as u8);
        for a in &self.apps {
            b.extend(a.app);
            b.extend(a.owner);
            b.extend(a.alias);
            b.push(a.scopes);
        }
    }
    pub fn bootstrap(s: &mut UnixStream, until: Instant) -> io::Result<(bool, Self)> {
        let parsed = Self::bootstrap_prefix(s, until)?;
        ipc::expect_eof(s, until)?;
        Ok(parsed)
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
        buf.resize(73 + 49 * count, 0);
        ipc::read_exact(s, &mut buf[73..], until)?;
        let mut r = Reader(&buf);
        let policy = Self::read(&mut r)?;
        r.done()?;
        Ok((virgin, policy))
    }
    fn index(&self, app: &Id) -> Option<usize> {
        self.apps.iter().position(|a| &a.app == app)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Intent {
    app: Id,
    owner: Id,
    alias: Id,
    job: Id,
    intent: Id,
    host: Id,
    atom: Id,
    generation: u64,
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
                if i.owner != a.owner
                    || i.alias != a.alias
                    || i.host != p.host
                    || i.atom != p.atom
                    || i.generation != p.generation
                    || i.job == ipc::ZERO
                    || i.intent == ipc::ZERO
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
                for id in [i.app, i.owner, i.alias, i.job, i.intent, i.host, i.atom] {
                    b.extend(id);
                }
                b.extend(i.generation.to_be_bytes());
                i.original.encode(&mut b);
            }
        }
        Ok(seal(b))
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
                owner: r.id()?,
                alias: r.id()?,
                job: r.id()?,
                intent: r.id()?,
                host: r.id()?,
                atom: r.id()?,
                generation: r.u64()?,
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
fn manifest_bytes(root: &Root, p: &Policy) -> Vec<u8> {
    let mut b = M_MAGIC.to_vec();
    p.encode(&mut b);
    for v in [
        root.identity.dev(),
        root.identity.ino(),
        root.lock_identity.dev(),
        root.lock_identity.ino(),
    ] {
        b.extend(v.to_be_bytes());
    }
    b.extend(root.uid.to_be_bytes());
    seal(b)
}
impl Store {
    pub fn open(root: Arc<Root>, virgin: bool, policy: Policy) -> io::Result<Self> {
        let original = platform::daemon_identity(root.uid)?;
        let expected = manifest_bytes(&root, &policy);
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
        let expected_len = if op == ipc::CUSTODY_INTENT { 56 } else { 48 };
        if body.len() != expected_len {
            return Ok((Code::Invalid, vec![]));
        }
        let mut r = Reader(body);
        let expected = if op == ipc::CUSTODY_INTENT {
            Some(r.u64()?)
        } else {
            None
        };
        let alias: Id = r.take()?;
        let job: Id = r.take()?;
        let intent: Id = r.take()?;
        r.done()?;
        if alias != a.alias {
            return Ok((Code::Unauthorized, vec![]));
        }
        if job == ipc::ZERO || intent == ipc::ZERO {
            return Ok((Code::Invalid, vec![]));
        }
        if op == ipc::CUSTODY_STATUS {
            return Ok(match &self.state.intent {
                Some(i)
                    if i.app == app
                        && i.owner == a.owner
                        && i.alias == alias
                        && i.job == job
                        && i.intent == intent =>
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
        if expected != Some(self.state.revision) {
            return Ok((Code::Stale, vec![]));
        }
        if let Some(i) = &self.state.intent {
            if i.intent == intent || (i.owner == a.owner && i.job == job) {
                return Ok((Code::Conflict, vec![]));
            }
            return Ok((Code::Busy, vec![]));
        }
        let mut next = self.state.clone();
        next.intent = Some(Intent {
            app,
            owner: a.owner,
            alias,
            job,
            intent,
            host: self.policy.host,
            atom: self.policy.atom,
            generation: self.policy.generation,
            original: self.original.clone(),
            quarantined: false,
        });
        self.commit(next)?;
        Ok((Code::Ok, self.state.revision.to_be_bytes().to_vec()))
    }
}
