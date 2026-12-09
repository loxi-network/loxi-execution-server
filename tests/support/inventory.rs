#![allow(dead_code)]
use crate::custody_test_support::*;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::Path,
    process::Command,
};

pub const READ: u8 = 10;
pub const C: Id = [15; 16];
pub const PAYLOAD: usize = 410;
pub const HEADER: usize = 128;
pub const LIMITS: usize = 338;

pub fn row(app: Id, mask: u8, cpu: Option<u64>, ram: Option<u64>) -> Vec<u8> {
    let mut b = app.to_vec();
    b.push(mask);
    for n in [cpu, ram] {
        b.push(u8::from(n.is_some()));
        b.extend(n.unwrap_or(0).to_be_bytes());
    }
    b
}

pub fn base(virgin: bool, version: u16) -> Vec<u8> {
    let mut b = config(virgin);
    b[..2].copy_from_slice(&version.to_be_bytes());
    b[75] = 3;
    b.extend(C);
    b.extend([16; 16]);
    b.extend([17; 16]);
    b.push(0x3f);
    b
}

pub fn config3(virgin: bool) -> Vec<u8> {
    let mut b = base(virgin, 3);
    b.extend([1, 2]);
    b.extend(row(A, 31, Some(1000), Some(0)));
    b.extend(row(B, 2, None, Some(1 << 50)));
    b
}

pub fn boot_version(cmd: Command, request: &[u8], version: u16) -> (Process, Credentials) {
    let (p, mut fd) = spawn(cmd);
    fd.write_all(request).unwrap();
    fd.shutdown(Shutdown::Write).unwrap();
    let mut h = [0; 19];
    fd.read_exact(&mut h).unwrap();
    assert_eq!(&h[..2], &version.to_be_bytes());
    assert!((1..=17).contains(&h[18]));
    let mut caps = BTreeMap::new();
    for _ in 0..h[18] {
        let mut row = [0; 48];
        fd.read_exact(&mut row).unwrap();
        assert!(caps
            .insert(row[..16].try_into().unwrap(), row[16..].try_into().unwrap())
            .is_none());
    }
    closed(&mut fd);
    (
        p,
        Credentials {
            generation: h[2..18].try_into().unwrap(),
            caps,
        },
    )
}

pub fn receive(s: &mut UnixStream) -> Reply {
    let mut len = [0; 4];
    s.read_exact(&mut len).unwrap();
    let len = u32::from_be_bytes(len) as usize;
    assert!((29..=1053).contains(&len));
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

pub struct Peer {
    pub s: UnixStream,
    pub session: Id,
    pub seq: u64,
    pub version: u16,
}

impl Peer {
    pub fn new(dir: &Path, c: &Credentials, app: Id, version: u16) -> Self {
        let mut s = connect(dir);
        let r = auth(&mut s, version, app, &c.caps[&app]);
        assert_eq!(r.code, OK);
        assert_eq!(r.body, c.generation);
        Self {
            s,
            session: r.session,
            seq: 1,
            version,
        }
    }
    pub fn begin(&mut self, op: u8, body: &[u8]) {
        self.seq += 1;
        send(&mut self.s, self.version, op, self.seq, self.session, body);
    }
    pub fn end(&mut self, op: u8, code: u16) -> Vec<u8> {
        let r = receive(&mut self.s);
        assert_eq!(
            (r.version, r.op, r.seq, r.session, r.code),
            (self.version, op | 128, self.seq, self.session, code)
        );
        if code != OK {
            assert!(r.body.is_empty());
        }
        r.body
    }
    pub fn call(&mut self, op: u8, body: &[u8], code: u16) -> Vec<u8> {
        self.begin(op, body);
        self.end(op, code)
    }
}

pub fn shutdown_version(dir: &Path, c: &Credentials, p: &mut Process, version: u16) {
    Peer::new(dir, c, ADMIN, version).call(SHUTDOWN, &[], OK);
    assert!(p.wait().success());
    assert!(!dir.join("execution.sock").exists());
}
pub fn u64_at(b: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(b[offset..offset + 8].try_into().unwrap())
}
pub fn field(b: &[u8], id: usize) -> &[u8] {
    &b[HEADER + 14 * (id - 1)..HEADER + 14 * id]
}
pub fn limit(b: &[u8], id: usize) -> &[u8] {
    &b[LIMITS + 12 * (id - 1)..LIMITS + 12 * id]
}
pub fn validate_header(b: &[u8], generation: Id, mask: u8) {
    assert_eq!(b.len(), PAYLOAD);
    assert_eq!(&b[..2], &[0, 1]);
    assert_eq!(&b[2..18], &generation);
    assert!(u64_at(b, 18) > 0);
    assert!(u64_at(b, 26) <= u64_at(b, 34));
    assert_eq!(u64_at(b, 42), u64_at(b, 26) + 5000);
    assert!(u64_at(b, 34) < u64_at(b, 42));
    let ttl = u32::from_be_bytes(b[50..54].try_into().unwrap());
    assert!((1..=5000).contains(&ttl));
    assert_eq!(b[54], mask);
}
