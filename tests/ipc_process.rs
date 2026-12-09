//! Independent wire client driving the actual daemon binary on macOS.
use loxi_core::*;
use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder},
    io::{self, Read, Write},
    net::Shutdown,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{symlink, DirBuilderExt, FileTypeExt, PermissionsExt},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

const A: [u8; 16] = [1; 16];
const B: [u8; 16] = [2; 16];
const ADMIN: [u8; 16] = [0; 16];
const MISSING: [u8; 16] = [7; 16];
const V: u16 = 1;
const MAX: u32 = 27 + 65_536;
const AUTH: u8 = 1;
const START: u8 = 2;
const STATUS: u8 = 3;
const CANCEL: u8 = 4;
const READ_TERMINAL: u8 = 5;
const REVOKE: u8 = 6;
const SHUTDOWN: u8 = 7;
const OK: u16 = 0;
const UNAUTHORIZED: u16 = 1;
const INVALID: u16 = 2;
const VERSION: u16 = 3;
const REPLAY: u16 = 4;
const DISABLED: u16 = 5;
const NOT_FOUND: u16 = 6;

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let mut rand = [0; 8];
        getrandom::getrandom(&mut rand).unwrap();
        let path = PathBuf::from(format!(
            "/private/tmp/loxi-e1-{:016x}",
            u64::from_be_bytes(rand)
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Daemon(Child);
impl Daemon {
    fn wait(&mut self) -> ExitStatus {
        let until = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < until, "daemon did not exit");
            thread::sleep(Duration::from_millis(20));
        }
    }
    fn pid(&self) -> u32 {
        self.0.id()
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn timed(s: &UnixStream) {
    s.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(6))).unwrap();
}

fn spawn(dir: &Path) -> (Daemon, UnixStream) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_loxi-execution-server"));
    cmd.arg(dir);
    spawn_with_private_fd(cmd)
}

fn spawn_with_private_fd(mut cmd: Command) -> (Daemon, UnixStream) {
    let (owner, child) = UnixStream::pair().unwrap();
    timed(&owner);
    let fd = child.as_raw_fd();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // SAFETY: after fork, only async-signal-safe descriptor operations;
    // child socket lives until spawn returns. FD 3 is the agreed bootstrap FD.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(fd, 3) == -1 || libc::fcntl(3, libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let process = cmd.spawn().unwrap();
    drop(child);
    (Daemon(process), owner)
}

fn config(entries: &[([u8; 16], u8)]) -> Vec<u8> {
    let mut b = V.to_be_bytes().to_vec();
    b.push(entries.len() as u8);
    for (id, scopes) in entries {
        b.extend_from_slice(id);
        b.push(*scopes);
    }
    b
}

struct Credentials {
    generation: [u8; 16],
    caps: BTreeMap<[u8; 16], [u8; 32]>,
}
fn boot(dir: &Path) -> (Daemon, Credentials) {
    let (daemon, mut owner) = spawn(dir);
    owner.write_all(&config(&[(A, 15), (B, 2)])).unwrap();
    owner.shutdown(Shutdown::Write).unwrap();
    let mut head = [0; 19];
    owner.read_exact(&mut head).expect("bootstrap header");
    assert_eq!(&head[..2], &V.to_be_bytes());
    assert_eq!(head[18], 3);
    let generation = head[2..18].try_into().unwrap();
    assert_ne!(generation, ADMIN);
    let mut caps = BTreeMap::new();
    for _ in 0..head[18] {
        let mut entry = [0; 48];
        owner.read_exact(&mut entry).unwrap();
        let id: [u8; 16] = entry[..16].try_into().unwrap();
        let cap: [u8; 32] = entry[16..].try_into().unwrap();
        // Do not print credentials even in assertion failures.
        assert!(cap != [0; 32] && !caps.values().any(|c| c == &cap));
        assert!(caps.insert(id, cap).is_none());
    }
    assert_eq!(owner.read(&mut [0; 1]).unwrap(), 0);
    assert!(caps.contains_key(&A) && caps.contains_key(&B) && caps.contains_key(&ADMIN));
    (daemon, Credentials { generation, caps })
}

fn connect(dir: &Path) -> UnixStream {
    let s = UnixStream::connect(dir.join("execution.sock")).unwrap();
    timed(&s);
    s
}
fn frame(version: u16, op: u8, request: u64, session: [u8; 16], body: &[u8]) -> Vec<u8> {
    let mut b = ((27 + body.len()) as u32).to_be_bytes().to_vec();
    b.extend_from_slice(&version.to_be_bytes());
    b.push(op);
    b.extend_from_slice(&request.to_be_bytes());
    b.extend_from_slice(&session);
    b.extend_from_slice(body);
    b
}
struct Reply {
    op: u8,
    request: u64,
    session: [u8; 16],
    code: u16,
    payload: Vec<u8>,
}
fn response(s: &mut UnixStream) -> Reply {
    let mut len = [0; 4];
    s.read_exact(&mut len).unwrap();
    let len = u32::from_be_bytes(len);
    assert!((29..=45).contains(&len));
    let mut b = vec![0; len as usize];
    s.read_exact(&mut b).unwrap();
    assert_eq!(&b[..2], &V.to_be_bytes());
    Reply {
        op: b[2],
        request: u64::from_be_bytes(b[3..11].try_into().unwrap()),
        session: b[11..27].try_into().unwrap(),
        code: u16::from_be_bytes(b[27..29].try_into().unwrap()),
        payload: b[29..].to_vec(),
    }
}
fn exchange(s: &mut UnixStream, v: u16, op: u8, seq: u64, session: [u8; 16], body: &[u8]) -> Reply {
    s.write_all(&frame(v, op, seq, session, body)).unwrap();
    let r = response(s);
    assert_eq!(r.op, op | 0x80);
    assert_eq!(r.request, seq);
    r
}
fn authenticate(s: &mut UnixStream, app: [u8; 16], cap: &[u8; 32]) -> Reply {
    let mut b = app.to_vec();
    b.extend_from_slice(cap);
    exchange(s, V, AUTH, 1, ADMIN, &b)
}
fn denied_auth(dir: &Path, app: [u8; 16], cap: &[u8; 32]) {
    let mut s = connect(dir);
    let r = authenticate(&mut s, app, cap);
    assert_eq!(r.code, UNAUTHORIZED);
    assert_eq!(r.session, ADMIN);
    assert!(r.payload.is_empty());
    closed(&mut s);
}
fn closed(s: &mut UnixStream) {
    match s.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
            ) => {}
        _ => panic!("expected closed connection"),
    }
}
struct Client {
    s: UnixStream,
    session: [u8; 16],
    seq: u64,
}
impl Client {
    fn new(dir: &Path, creds: &Credentials, app: [u8; 16]) -> Self {
        let mut s = connect(dir);
        let r = authenticate(&mut s, app, &creds.caps[&app]);
        assert_eq!(r.code, OK);
        assert_ne!(r.session, ADMIN);
        assert_eq!(r.payload, creds.generation);
        Self {
            s,
            session: r.session,
            seq: 1,
        }
    }
    fn call(&mut self, op: u8, body: &[u8], expected: u16) {
        self.seq += 1;
        let r = exchange(&mut self.s, V, op, self.seq, self.session, body);
        assert_eq!(r.code, expected);
        assert_eq!(r.session, self.session);
        assert!(r.payload.is_empty());
    }
}
fn shutdown(dir: &Path, creds: &Credentials, daemon: &mut Daemon) {
    Client::new(dir, creds, ADMIN).call(SHUTDOWN, &[], OK);
    assert!(daemon.wait().success());
    assert!(!dir.join("execution.sock").exists());
    let mut stderr = String::new();
    daemon
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(stderr.is_empty(), "unexpected daemon diagnostics");
}

fn task() -> Vec<u8> {
    let name = |s| Name::new(s).unwrap();
    let q = |s| QualifiedId {
        domain: name("compute"),
        name: name(s),
        version: 1,
    };
    let profile = ProfileIdentity {
        schema: q("profile"),
        artifact: Digest([11; 32]),
        descriptor: Digest([12; 32]),
        capabilities: List(vec![q("hash")]),
    };
    encode(&TaskRequest {
        key: IdempotencyKey {
            domain: name("compute"),
            owner: Owner {
                authority: AuthorityId([1; 16]),
                kind: OwnerKind::Client,
                subject: OwnerId([6; 16]),
            },
            request: RequestId([7; 16]),
        },
        requirement: Requirement {
            operation: q("hash"),
            profile: profile.reference().unwrap(),
            required: List(vec![q("hash")]),
            affinities: List(vec![]),
            resources: ResourceBounds {
                minimum: List(vec![ResourceAmount {
                    kind: ResourceKind::Cpu,
                    unit: Unit::Millicores,
                    amount: 1000,
                }]),
            },
            inputs: List(vec![]),
            parameters: None,
            window: Validity {
                issued_ms: 9000,
                expires_ms: 30000,
            },
            policy: ExecutionPolicy {
                retry: RetryPolicy::Never,
                payment: PaymentPolicy::FreeOnly,
                max_runtime_ms: 5000,
            },
        },
    })
    .unwrap()
}

#[test]
fn two_apps_shared_daemon_and_start_is_disabled() {
    let t = Temp::new();
    let (mut daemon, creds) = boot(&t.0);
    assert_eq!(
        fs::metadata(t.0.join("execution.sock"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o600
    );
    let mut a = Client::new(&t.0, &creds, A);
    let mut b = Client::new(&t.0, &creds, B);
    assert_ne!(a.session, b.session);
    a.call(START, &task(), DISABLED);
    a.call(STATUS, &MISSING, NOT_FOUND);
    a.call(CANCEL, &MISSING, NOT_FOUND);
    a.call(READ_TERMINAL, &MISSING, NOT_FOUND);
    b.call(STATUS, &MISSING, NOT_FOUND);
    // E1 has no task state or child; check real OS process tree and private dir.
    let ps = Command::new("/bin/ps")
        .args(["-axo", "ppid="])
        .output()
        .unwrap();
    assert!(ps.status.success());
    assert!(!String::from_utf8(ps.stdout)
        .unwrap()
        .lines()
        .any(|l| l.trim().parse::<u32>().ok() == Some(daemon.pid())));
    let mut names: Vec<_> = fs::read_dir(&t.0)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(names, ["execution.sock", "server.lock"]);
    b.call(START, &task(), UNAUTHORIZED);
    closed(&mut b.s);
    drop(a);
    shutdown(&t.0, &creds, &mut daemon);
}

#[test]
fn invalid_capabilities_scopes_revocation_and_restart() {
    let t = Temp::new();
    let (mut daemon, creds) = boot(&t.0);
    let mut no_auth = connect(&t.0);
    let r = exchange(&mut no_auth, V, STATUS, 1, ADMIN, &MISSING);
    assert_eq!(r.code, UNAUTHORIZED);
    closed(&mut no_auth);
    denied_auth(&t.0, [3; 16], &[0; 32]);
    denied_auth(&t.0, A, &[0; 32]);
    denied_auth(&t.0, A, &creds.caps[&B]);
    denied_auth(&t.0, A, &creds.caps[&ADMIN]);
    let mut a = Client::new(&t.0, &creds, A);
    a.call(REVOKE, &B, UNAUTHORIZED);
    closed(&mut a.s);
    let mut admin = Client::new(&t.0, &creds, ADMIN);
    admin.call(START, &task(), UNAUTHORIZED);
    closed(&mut admin.s);
    let mut a = Client::new(&t.0, &creds, A);
    let mut a2 = Client::new(&t.0, &creds, A);
    let mut b = Client::new(&t.0, &creds, B);
    Client::new(&t.0, &creds, ADMIN).call(REVOKE, &A, OK);
    a.call(STATUS, &MISSING, UNAUTHORIZED);
    a2.call(STATUS, &MISSING, UNAUTHORIZED);
    closed(&mut a.s);
    closed(&mut a2.s);
    denied_auth(&t.0, A, &creds.caps[&A]);
    b.call(STATUS, &MISSING, NOT_FOUND);
    drop(b);
    shutdown(&t.0, &creds, &mut daemon);
    let (mut second, fresh) = boot(&t.0);
    assert_ne!(fresh.generation, creds.generation);
    for id in [A, B, ADMIN] {
        denied_auth(&t.0, id, &creds.caps[&id]);
    }
    Client::new(&t.0, &fresh, A).call(START, &task(), DISABLED);
    shutdown(&t.0, &fresh, &mut second);
}

#[test]
fn session_replay_disconnect_version_and_strict_payloads() {
    let t = Temp::new();
    let (mut daemon, creds) = boot(&t.0);
    let mut a = Client::new(&t.0, &creds, A);
    let mut other = Client::new(&t.0, &creds, A);
    let r = exchange(&mut other.s, V, STATUS, 2, a.session, &MISSING);
    assert_eq!(r.code, UNAUTHORIZED);
    closed(&mut other.s);
    a.call(STATUS, &MISSING, NOT_FOUND);
    let r = exchange(&mut a.s, V, STATUS, a.seq, a.session, &MISSING);
    assert_eq!(r.code, REPLAY);
    closed(&mut a.s);
    let mut new = Client::new(&t.0, &creds, A);
    let r = exchange(&mut new.s, V, STATUS, 2, a.session, &MISSING);
    assert_eq!(r.code, UNAUTHORIZED);
    closed(&mut new.s);
    let mut bad = connect(&t.0);
    let r = exchange(&mut bad, 2, AUTH, 1, ADMIN, &[]);
    assert_eq!(r.code, VERSION);
    closed(&mut bad);
    let mut b = Client::new(&t.0, &creds, A);
    let r = exchange(&mut b.s, 2, STATUS, 2, b.session, &MISSING);
    assert_eq!(r.code, VERSION);
    closed(&mut b.s);
    let mut malformed = task();
    malformed.push(0);
    Client::new(&t.0, &creds, A).call(START, &malformed, INVALID);
    Client::new(&t.0, &creds, A).call(START, b"not canonical", INVALID);
    Client::new(&t.0, &creds, A).call(STATUS, &[0; 17], INVALID);
    Client::new(&t.0, &creds, A).call(42, &[], INVALID);
    shutdown(&t.0, &creds, &mut daemon);
}

#[test]
fn bounded_framing_truncation_and_timeout() {
    let t = Temp::new();
    let (mut daemon, creds) = boot(&t.0);
    for prefix in [0, 26, MAX + 1, u32::MAX] {
        let mut s = connect(&t.0);
        s.write_all(&prefix.to_be_bytes()).unwrap();
        closed(&mut s);
    }
    let mut s = connect(&t.0);
    s.write_all(&frame(V, AUTH, 1, ADMIN, &[0; 48])[..17])
        .unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    closed(&mut s);
    let mut s = connect(&t.0);
    let began = Instant::now();
    s.write_all(&[0]).unwrap();
    thread::sleep(Duration::from_secs(2));
    s.write_all(&[0]).unwrap();
    closed(&mut s);
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "deadline reset by partial input"
    );
    Client::new(&t.0, &creds, A).call(START, &task(), DISABLED);
    shutdown(&t.0, &creds, &mut daemon);
}

fn rejected_boot(dir: &Path, request: &[u8]) {
    let (mut daemon, mut owner) = spawn(dir);
    let _ = owner.write_all(request);
    let _ = owner.shutdown(Shutdown::Write);
    closed(&mut owner);
    assert!(!daemon.wait().success());
    let mut err = String::new();
    daemon
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    assert!(err == "execution server refused or failed\n");
}

#[test]
fn endpoint_exclusion_unsafe_paths_and_stale_socket() {
    let t = Temp::new();
    let (mut daemon, creds) = boot(&t.0);
    rejected_boot(&t.0, &config(&[(A, 15)]));
    Client::new(&t.0, &creds, A).call(STATUS, &MISSING, NOT_FOUND);
    shutdown(&t.0, &creds, &mut daemon);

    let stale = UnixListener::bind(t.0.join("execution.sock")).unwrap();
    // Even a socket owned by another live process must never be unlinked.
    rejected_boot(&t.0, &config(&[(A, 15)]));
    assert!(t.0.join("execution.sock").exists());
    drop(stale);
    rejected_boot(&t.0, &config(&[(A, 15)]));
    assert!(fs::symlink_metadata(t.0.join("execution.sock"))
        .unwrap()
        .file_type()
        .is_socket());
    fs::remove_file(t.0.join("execution.sock")).unwrap();

    fs::set_permissions(&t.0, fs::Permissions::from_mode(0o755)).unwrap();
    rejected_boot(&t.0, &config(&[(A, 15)]));
    fs::set_permissions(&t.0, fs::Permissions::from_mode(0o700)).unwrap();
    let link = t.0.join("alias");
    symlink(&t.0, &link).unwrap();
    rejected_boot(&link, &config(&[(A, 15)]));
    fs::remove_file(&link).unwrap();
    fs::remove_file(t.0.join("server.lock")).unwrap();
    let victim = t.0.join("victim");
    fs::write(&victim, b"untouched").unwrap();
    symlink(&victim, t.0.join("server.lock")).unwrap();
    rejected_boot(&t.0, &config(&[(A, 15)]));
    assert_eq!(fs::read(victim).unwrap(), b"untouched");
    fs::remove_file(t.0.join("server.lock")).unwrap();
    symlink(t.0.join("victim"), t.0.join("execution.sock")).unwrap();
    rejected_boot(&t.0, &config(&[(A, 15)]));
    assert!(fs::symlink_metadata(t.0.join("execution.sock"))
        .unwrap()
        .file_type()
        .is_symlink());
}

#[test]
fn bad_bootstrap_is_closed_and_restart_after_crash_requires_owner_cleanup() {
    let t = Temp::new();
    let mut trailing = config(&[(A, 15)]);
    trailing.push(1);
    for bad in [
        config(&[]),
        config(&[(ADMIN, 15)]),
        config(&[(A, 0)]),
        config(&[(A, 16)]),
        config(&[(A, 15), (A, 2)]),
        trailing,
        vec![0, 2, 1],
    ] {
        rejected_boot(&t.0, &bad);
        assert!(!t.0.join("execution.sock").exists());
    }
    let (mut daemon, creds) = boot(&t.0);
    daemon.0.kill().unwrap();
    assert!(!daemon.wait().success());
    rejected_boot(&t.0, &config(&[(A, 15)]));
    assert!(t.0.join("execution.sock").exists());
    // Explicit owner action after independently observing the original process exit.
    fs::remove_file(t.0.join("execution.sock")).unwrap();
    let (mut fresh_daemon, fresh) = boot(&t.0);
    denied_auth(&t.0, A, &creds.caps[&A]);
    assert_ne!(creds.generation, fresh.generation);
    shutdown(&t.0, &fresh, &mut fresh_daemon);
}

// Invoked only in a subprocess by distinct_client_processes. The owner passes
// the socket path, app ID and its one capability through an inherited socketpair;
// no credential appears in arguments, environment, files or test output.
#[test]
#[ignore = "private-FD subprocess entry; executed by distinct_client_processes"]
fn client_subprocess() {
    // SAFETY: the parent of this test subprocess exclusively passes FD 3.
    let mut owner = unsafe { UnixStream::from_raw_fd(3) };
    timed(&owner);
    let mut length = [0; 2];
    owner.read_exact(&mut length).unwrap();
    let length = u16::from_be_bytes(length) as usize;
    assert!((1..=512).contains(&length));
    let mut path = vec![0; length];
    owner.read_exact(&mut path).unwrap();
    let dir = PathBuf::from(std::ffi::OsString::from_vec(path));
    let mut app = [0; 16];
    let mut cap = [0; 32];
    owner.read_exact(&mut app).unwrap();
    owner.read_exact(&mut cap).unwrap();
    let mut s = connect(&dir);
    let r = authenticate(&mut s, app, &cap);
    owner.write_all(&r.code.to_be_bytes()).unwrap();
    if r.code != OK {
        assert_eq!(r.code, UNAUTHORIZED);
        closed(&mut s);
        return;
    }
    assert_eq!(r.payload.len(), 16);
    owner.write_all(&r.session).unwrap();
    owner.write_all(&r.payload).unwrap();
    // Remain connected concurrently with the other app until the supervisor
    // instructs us to check live authorization.
    let mut go = [0; 1];
    owner.read_exact(&mut go).unwrap();
    assert_eq!(go, [1]);
    let status = exchange(&mut s, V, STATUS, 2, r.session, &MISSING);
    owner.write_all(&status.code.to_be_bytes()).unwrap();
}

fn app_process(dir: &Path, app: [u8; 16], cap: &[u8; 32]) -> (Daemon, UnixStream) {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--ignored",
        "--exact",
        "client_subprocess",
        "--test-threads=1",
    ]);
    let (child, mut owner) = spawn_with_private_fd(cmd);
    let path = dir.as_os_str().as_bytes();
    owner.write_all(&(path.len() as u16).to_be_bytes()).unwrap();
    owner.write_all(path).unwrap();
    owner.write_all(&app).unwrap();
    owner.write_all(cap).unwrap();
    (child, owner)
}

fn subprocess_code(owner: &mut UnixStream) -> u16 {
    let mut b = [0; 2];
    owner.read_exact(&mut b).unwrap();
    u16::from_be_bytes(b)
}

#[test]
fn distinct_client_processes() {
    let t = Temp::new();
    let (mut server, creds) = boot(&t.0);
    let (mut a, mut a_owner) = app_process(&t.0, A, &creds.caps[&A]);
    assert_eq!(subprocess_code(&mut a_owner), OK);
    let mut a_session = [0; 32];
    a_owner.read_exact(&mut a_session).unwrap();
    let (mut b, mut b_owner) = app_process(&t.0, B, &creds.caps[&B]);
    assert_eq!(subprocess_code(&mut b_owner), OK);
    let mut b_session = [0; 32];
    b_owner.read_exact(&mut b_session).unwrap();
    assert_ne!(a.pid(), b.pid());
    assert_ne!(a.pid(), server.pid());
    assert_ne!(b.pid(), server.pid());
    assert_ne!(&a_session[..16], &b_session[..16]);
    assert_eq!(&a_session[16..], &creds.generation);
    assert_eq!(&b_session[16..], &creds.generation);

    let (mut third, mut third_owner) = app_process(&t.0, A, &[0; 32]);
    assert_eq!(subprocess_code(&mut third_owner), UNAUTHORIZED);
    assert!(third.wait().success());
    Client::new(&t.0, &creds, ADMIN).call(REVOKE, &A, OK);
    a_owner.write_all(&[1]).unwrap();
    b_owner.write_all(&[1]).unwrap();
    assert_eq!(subprocess_code(&mut a_owner), UNAUTHORIZED);
    assert_eq!(subprocess_code(&mut b_owner), NOT_FOUND);
    assert!(a.wait().success());
    assert!(b.wait().success());
    shutdown(&t.0, &creds, &mut server);
}

#[test]
fn connection_limit_and_slot_recovery() {
    let t = Temp::new();
    let (mut daemon, creds) = boot(&t.0);
    let mut clients: Vec<_> = (0..16).map(|_| Client::new(&t.0, &creds, A)).collect();
    let mut excess = connect(&t.0);
    closed(&mut excess);
    drop(clients.pop());
    // Closing a client releases its slot after the bounded accept loop reaps it.
    thread::sleep(Duration::from_millis(100));
    Client::new(&t.0, &creds, A).call(STATUS, &MISSING, NOT_FOUND);
    drop(clients);
    thread::sleep(Duration::from_millis(100));
    shutdown(&t.0, &creds, &mut daemon);
}

#[test]
fn darwin_acl_grants_rejected_even_with_private_mode() {
    let t = Temp::new();
    let set_acl = |path: &Path| {
        assert!(Command::new("/bin/chmod")
            .args(["+a", "everyone allow read,write"])
            .arg(path)
            .status()
            .unwrap()
            .success());
    };
    let clear_acl = |path: &Path| {
        assert!(Command::new("/bin/chmod")
            .arg("-N")
            .arg(path)
            .status()
            .unwrap()
            .success());
    };
    let nested = t.0.join("nested");
    DirBuilder::new().mode(0o700).create(&nested).unwrap();
    set_acl(&t.0);
    assert_eq!(
        fs::metadata(&t.0).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    rejected_boot(&t.0, &config(&[(A, 15)]));
    rejected_boot(&nested, &config(&[(A, 15)]));
    assert!(!t.0.join("execution.sock").exists());
    assert!(!nested.join("execution.sock").exists());
    clear_acl(&t.0);
    let lock = t.0.join("server.lock");
    fs::write(&lock, []).unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    set_acl(&lock);
    rejected_boot(&t.0, &config(&[(A, 15)]));
    clear_acl(&lock);
    // A deny-only ACL (common on macOS home directories) is safe, but
    // must not hide an allow entry at a later position.
    assert!(Command::new("/bin/chmod")
        .args(["+a#", "0", "everyone deny delete"])
        .arg(&t.0)
        .status()
        .unwrap()
        .success());
    let (mut daemon, creds) = boot(&t.0);
    shutdown(&t.0, &creds, &mut daemon);
    assert!(Command::new("/bin/chmod")
        .args(["+a#", "1", "everyone allow read,write"])
        .arg(&t.0)
        .status()
        .unwrap()
        .success());
    rejected_boot(&t.0, &config(&[(A, 15)]));
    clear_acl(&t.0);
}
