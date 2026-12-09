//! Private test harness for actual daemon subprocesses. No production control.
#![allow(dead_code)]
use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder},
    io::{self, Read, Write},
    net::Shutdown,
    os::{
        fd::AsRawFd,
        unix::{fs::DirBuilderExt, net::UnixStream, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};
pub type Id = [u8; 16];
pub const A: Id = [1; 16];
pub const B: Id = [2; 16];
pub const ADMIN: Id = [0; 16];
pub const ALIAS_A: Id = [3; 16];
pub const ALIAS_B: Id = [4; 16];
pub const OWNER_A: Id = [5; 16];
pub const OWNER_B: Id = [6; 16];
pub const PROVISION: Id = [7; 16];
pub const STORE: Id = [8; 16];
pub const HOST: Id = [9; 16];
pub const ATOM: Id = [10; 16];
pub const JOB: Id = [11; 16];
pub const INTENT: Id = [12; 16];
pub const JOB_B: Id = [13; 16];
pub const INTENT_B: Id = [14; 16];
pub const OK: u16 = 0;
pub const DENIED: u16 = 1;
pub const INVALID: u16 = 2;
pub const VERSION: u16 = 3;
pub const REPLAY: u16 = 4;
pub const DISABLED: u16 = 5;
pub const NOT_FOUND: u16 = 6;
pub const STALE: u16 = 8;
pub const BUSY: u16 = 9;
pub const CONFLICT: u16 = 10;
pub const QUARANTINED: u16 = 11;
pub const UNCERTAIN: u16 = 12;
pub const AUTH: u8 = 1;
pub const START: u8 = 2;
pub const CANCEL: u8 = 4;
pub const REVOKE: u8 = 6;
pub const SHUTDOWN: u8 = 7;
pub const CLAIM: u8 = 8;
pub const STATUS: u8 = 9;
pub struct Temp(pub PathBuf);
impl Temp {
    pub fn new() -> Self {
        let mut bytes = [0; 8];
        getrandom::getrandom(&mut bytes).unwrap();
        let path = PathBuf::from(format!(
            "/private/tmp/lx-e2-{:016x}",
            u64::from_be_bytes(bytes)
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
pub struct Process(pub Child);
impl Process {
    pub fn wait(&mut self) -> ExitStatus {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(s) = self.0.try_wait().unwrap() {
                return s;
            }
            assert!(Instant::now() < until, "process failed to exit");
            thread::sleep(Duration::from_millis(20));
        }
    }
    pub fn kill(&mut self) {
        self.0.kill().unwrap();
        assert!(!self.wait().success());
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
pub fn timed(s: &UnixStream) {
    s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(8))).unwrap();
}
pub fn spawn(mut cmd: Command) -> (Process, UnixStream) {
    let (owner, child) = UnixStream::pair().unwrap();
    timed(&owner);
    let fd = child.as_raw_fd();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: child inherits exactly the private socketpair end through dup2.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(fd, 3) == -1 || libc::fcntl(3, libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let proc = cmd.spawn().unwrap();
    drop(child);
    (Process(proc), owner)
}
pub fn config(virgin: bool) -> Vec<u8> {
    let mut b = 2u16.to_be_bytes().to_vec();
    b.push(if virgin { 1 } else { 2 });
    for id in [PROVISION, STORE, HOST, ATOM] {
        b.extend(id)
    }
    b.extend(1u64.to_be_bytes());
    b.push(2);
    for (app, owner, alias) in [(A, OWNER_A, ALIAS_A), (B, OWNER_B, ALIAS_B)] {
        b.extend(app);
        b.extend(owner);
        b.extend(alias);
        b.push(0x3f);
    }
    b
}
pub struct Credentials {
    pub generation: Id,
    pub caps: BTreeMap<Id, [u8; 32]>,
}
pub fn boot(cmd: Command, request: &[u8]) -> (Process, Credentials) {
    let (p, mut fd) = spawn(cmd);
    fd.write_all(request).unwrap();
    fd.shutdown(Shutdown::Write).unwrap();
    let mut h = [0; 19];
    fd.read_exact(&mut h).expect("v2 bootstrap");
    assert_eq!(&h[..2], &2u16.to_be_bytes());
    assert!((1..=3).contains(&h[18]));
    let mut caps = BTreeMap::new();
    for _ in 0..h[18] {
        let mut row = [0; 48];
        fd.read_exact(&mut row).unwrap();
        let id = row[..16].try_into().unwrap();
        let cap = row[16..].try_into().unwrap();
        assert!(caps.insert(id, cap).is_none());
    }
    assert!(caps.contains_key(&ADMIN));
    assert_eq!(fd.read(&mut [0; 1]).unwrap(), 0);
    (
        p,
        Credentials {
            generation: h[2..18].try_into().unwrap(),
            caps,
        },
    )
}
pub fn reject(cmd: Command, request: &[u8]) {
    let (mut p, mut fd) = spawn(cmd);
    let _ = fd.write_all(request);
    let _ = fd.shutdown(Shutdown::Write);
    closed(&mut fd);
    assert!(!p.wait().success());
}
pub fn closed(s: &mut UnixStream) {
    match s.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
            ) => {}
        _ => panic!("expected EOF or reset"),
    }
}
pub fn connect(dir: &Path) -> UnixStream {
    let s = UnixStream::connect(dir.join("execution.sock")).unwrap();
    timed(&s);
    s
}
pub struct Reply {
    pub version: u16,
    pub op: u8,
    pub seq: u64,
    pub session: Id,
    pub code: u16,
    pub body: Vec<u8>,
}
pub fn send(s: &mut UnixStream, v: u16, op: u8, seq: u64, session: Id, body: &[u8]) {
    let mut b = ((27 + body.len()) as u32).to_be_bytes().to_vec();
    b.extend(v.to_be_bytes());
    b.push(op);
    b.extend(seq.to_be_bytes());
    b.extend(session);
    b.extend(body);
    s.write_all(&b).unwrap();
}
pub fn recv(s: &mut UnixStream) -> Reply {
    let mut len = [0; 4];
    s.read_exact(&mut len).unwrap();
    let len = u32::from_be_bytes(len) as usize;
    assert!((29..=45).contains(&len));
    let mut b = vec![0; len];
    s.read_exact(&mut b).unwrap();
    Reply {
        version: u16::from_be_bytes(b[..2].try_into().unwrap()),
        op: b[2],
        seq: u64::from_be_bytes(b[3..11].try_into().unwrap()),
        session: b[11..27].try_into().unwrap(),
        code: u16::from_be_bytes(b[27..29].try_into().unwrap()),
        body: b[29..].to_vec(),
    }
}
pub fn exchange(s: &mut UnixStream, v: u16, op: u8, seq: u64, session: Id, body: &[u8]) -> Reply {
    send(s, v, op, seq, session, body);
    let r = recv(s);
    assert_eq!(r.op, op | 0x80);
    assert_eq!(r.seq, seq);
    r
}
pub fn auth(s: &mut UnixStream, v: u16, app: Id, cap: &[u8; 32]) -> Reply {
    let mut b = app.to_vec();
    b.extend(cap);
    exchange(s, v, AUTH, 1, ADMIN, &b)
}
pub struct Client {
    pub s: UnixStream,
    pub session: Id,
    pub seq: u64,
}
impl Client {
    pub fn new(dir: &Path, creds: &Credentials, app: Id) -> Self {
        let mut s = connect(dir);
        let r = auth(&mut s, 2, app, &creds.caps[&app]);
        assert_eq!(r.code, OK);
        assert_eq!(r.version, 2);
        assert_eq!(r.body, creds.generation);
        assert_ne!(r.session, ADMIN);
        Self {
            s,
            session: r.session,
            seq: 1,
        }
    }
    pub fn call(&mut self, op: u8, body: &[u8], expected: u16) -> Reply {
        self.seq += 1;
        let r = exchange(&mut self.s, 2, op, self.seq, self.session, body);
        assert_eq!(r.version, 2);
        assert_eq!(r.session, self.session);
        assert_eq!(r.code, expected);
        r
    }
    pub fn revision(&mut self) -> u64 {
        u64::from_be_bytes(self.call(STATUS, &[], OK).body.try_into().unwrap())
    }
}
pub fn key(alias: Id, job: Id, intent: Id) -> Vec<u8> {
    let mut b = alias.to_vec();
    b.extend(job);
    b.extend(intent);
    b
}
pub fn claim(rev: u64, alias: Id, job: Id, intent: Id) -> Vec<u8> {
    let mut b = rev.to_be_bytes().to_vec();
    b.extend(key(alias, job, intent));
    b
}
pub fn shutdown(dir: &Path, c: &Credentials, p: &mut Process) {
    Client::new(dir, c, ADMIN).call(SHUTDOWN, &[], OK);
    assert!(p.wait().success());
    assert!(!dir.join("execution.sock").exists());
}
pub fn clear_stale(dir: &Path) {
    fs::remove_file(dir.join("execution.sock")).unwrap();
}
