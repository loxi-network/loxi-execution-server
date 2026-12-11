use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

// A single wire discriminator. Earlier bootstrap/frame layouts are rejected.
pub const VERSION: u16 = 4;
pub const HEADER: usize = 2 + 1 + 8 + 16;
pub const MAX_FRAME: usize = HEADER + loxi_core::MAX_FRAME_BYTES;
pub const AUTH: u8 = 1;
pub const START: u8 = 2;
pub const STATUS: u8 = 3;
pub const CANCEL: u8 = 4;
pub const READ_TERMINAL: u8 = 5;
pub const REVOKE: u8 = 6;
pub const SHUTDOWN: u8 = 7;
pub const CUSTODY_INTENT: u8 = 8;
pub const CUSTODY_STATUS: u8 = 9;
pub const INVENTORY_READ: u8 = 10;
pub const ZERO: [u8; 16] = [0; 16];
pub const DEADLINE: Duration = Duration::from_secs(3);

#[derive(Clone, Copy)]
#[repr(u16)]
pub enum Code {
    Ok = 0,
    Unauthorized = 1,
    Invalid = 2,
    Version = 3,
    Replay = 4,
    ExecutionDisabled = 5,
    NotFound = 6,
    Stale = 8,
    Busy = 9,
    Conflict = 10,
    Quarantined = 11,
    Uncertain = 12,
}

pub struct Frame {
    pub version: u16,
    pub op: u8,
    pub request: u64,
    pub session: [u8; 16],
    pub body: Vec<u8>,
}

fn remaining(until: Instant) -> io::Result<Duration> {
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(left)
    }
}

/// A single absolute deadline bounds even a client sending one byte at a time.
pub fn read_exact(s: &mut UnixStream, mut out: &mut [u8], until: Instant) -> io::Result<()> {
    while !out.is_empty() {
        s.set_read_timeout(Some(remaining(until)?))?;
        match s.read(out) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => out = &mut out[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn expect_eof(s: &mut UnixStream, until: Instant) -> io::Result<()> {
    loop {
        s.set_read_timeout(Some(remaining(until)?))?;
        match s.read(&mut [0; 1]) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

pub fn write_all(s: &mut UnixStream, mut bytes: &[u8], until: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        s.set_write_timeout(Some(remaining(until)?))?;
        match s.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn read(s: &mut UnixStream) -> io::Result<Frame> {
    let until = Instant::now() + DEADLINE;
    let mut prefix = [0; 4];
    read_exact(s, &mut prefix, until)?;
    let len = u32::from_be_bytes(prefix) as usize;
    if !(HEADER..=MAX_FRAME).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut header = [0; HEADER];
    read_exact(s, &mut header, until)?;
    let mut body = vec![0; len - HEADER];
    read_exact(s, &mut body, until)?;
    Ok(Frame {
        version: u16::from_be_bytes(header[..2].try_into().unwrap()),
        op: header[2],
        request: u64::from_be_bytes(header[3..11].try_into().unwrap()),
        session: header[11..27].try_into().unwrap(),
        body,
    })
}

pub fn reply_version(
    s: &mut UnixStream,
    frame: &Frame,
    version: u16,
    session: [u8; 16],
    code: Code,
    payload: &[u8],
) -> io::Result<()> {
    let mut bytes = Vec::with_capacity(4 + HEADER + 2 + payload.len());
    bytes.extend_from_slice(&((HEADER + 2 + payload.len()) as u32).to_be_bytes());
    bytes.extend_from_slice(&version.to_be_bytes());
    bytes.push(frame.op | 0x80);
    bytes.extend_from_slice(&frame.request.to_be_bytes());
    bytes.extend_from_slice(&session);
    bytes.extend_from_slice(&(code as u16).to_be_bytes());
    bytes.extend_from_slice(payload);
    write_all(s, &bytes, Instant::now() + DEADLINE)
}
