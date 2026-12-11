//! E5b: process-local, owner-consented observation projection only.
use crate::{
    auth::{Authority, Id},
    custody::Policy,
    ipc::{self, Code, Frame},
    observation::{Field, Observer, Quantity, Semantics, Snapshot, Source, Unit, UnknownReason},
};
use sha2::{Digest, Sha256};
use std::{
    io,
    os::unix::net::UnixStream,
    sync::{Mutex, TryLockError},
    time::Instant,
};
use subtle::ConstantTimeEq;

const CPU: u8 = 1;
const RAM: u8 = 2;
const OTHER: u8 = 4;
const IDENTITY: u8 = 8;
const AGGREGATE: u8 = 16;
const MASK: u8 = 31;
const MAX_PAYLOAD: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    app: Id,
    visibility: u8,
    cpu: Option<u64>,
    ram: Option<u64>,
}

pub(crate) struct Overlay {
    entries: Vec<Entry>,
    digest: [u8; 32],
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn cap(bytes: &[u8], max: u64) -> io::Result<Option<u64>> {
    let n = u64::from_be_bytes(bytes[1..9].try_into().unwrap());
    match bytes[0] {
        0 if n == 0 => Ok(None),
        1 if n <= max => Ok(Some(n)),
        _ => Err(invalid()),
    }
}

impl Overlay {
    pub(crate) fn bootstrap(
        s: &mut UnixStream,
        until: Instant,
        policy: &Policy,
    ) -> io::Result<Self> {
        let mut header = [0; 2];
        ipc::read_exact(s, &mut header, until)?;
        if header[0] != 1 || header[1] > 16 {
            return Err(invalid());
        }
        let mut hash = Sha256::new();
        hash.update(header);
        let mut entries = Vec::with_capacity(header[1] as usize);
        for _ in 0..header[1] {
            let mut raw = [0; 35];
            ipc::read_exact(s, &mut raw, until)?;
            let app: Id = raw[..16].try_into().unwrap();
            let visibility = raw[16];
            let cpu = cap(&raw[17..26], u64::from(loxi_core::MAX_CPU_MILLICORES))?;
            let ram = cap(&raw[26..35], loxi_core::MAX_MEMORY_BYTES)?;
            if app == ipc::ZERO
                || !policy.apps.iter().any(|p| p.app == app)
                || entries.last().is_some_and(|p: &Entry| p.app >= app)
                || visibility & !MASK != 0
                || visibility & CPU == 0 && cpu.is_some()
                || visibility & RAM == 0 && ram.is_some()
            {
                return Err(invalid());
            }
            hash.update(raw);
            entries.push(Entry {
                app,
                visibility,
                cpu,
                ram,
            });
        }
        ipc::expect_eof(s, until)?;
        Ok(Self {
            entries,
            digest: hash.finalize().into(),
        })
    }

    fn entry(&self, app: Id) -> Option<Entry> {
        self.entries.iter().find(|e| e.app == app).copied()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    generation: Id,
    manifest: [u8; 32],
    overlay: [u8; 32],
    revision: u64,
    entry: Entry,
}

fn binding(a: &mut Authority, uid: u32, app: Id, generation: Id) -> Result<Binding, Code> {
    if !a.live(uid, &app) || a.generation != generation {
        return Err(Code::Unauthorized);
    }
    let store = &mut a.store;
    if store.check().is_err() {
        a.stopping = true;
        return Err(Code::Uncertain);
    }
    let overlay = &a.inventory;
    let entry = overlay.entry(app).ok_or(Code::Unauthorized)?;
    let (manifest, revision, _) = store.inventory_binding();
    Ok(Binding {
        generation,
        manifest,
        overlay: overlay.digest,
        revision,
        entry,
    })
}

pub(crate) struct Sampler {
    observer: Observer,
    sequence: u64,
}

impl Sampler {
    pub(crate) fn new() -> Self {
        Self {
            observer: Observer::native(),
            sequence: 0,
        }
    }

    fn prepare(&mut self) -> Result<(), Code> {
        if self.observer.current().map_err(|_| Code::Stale)?.is_none() {
            self.observer.refresh().map_err(|_| Code::Stale)?;
            self.sequence = self.sequence.checked_add(1).ok_or(Code::Stale)?;
        }
        if self.sequence == u64::MAX {
            return Err(Code::Stale);
        }
        Ok(())
    }
}

pub(crate) type Outcome = (Code, Vec<u8>, bool);

fn failure(code: Code) -> Outcome {
    let close = matches!(
        code,
        Code::Unauthorized | Code::Invalid | Code::Version | Code::Replay | Code::Uncertain
    );
    (code, vec![], close)
}

/// The initial gate consumes one sequence even if the sampler is busy.
/// No authority lock is held while waiting on OS queries.
pub(crate) fn read(
    authority: &Mutex<Authority>,
    sampler: &Mutex<Sampler>,
    uid: u32,
    app: Id,
    generation: Id,
    session: Id,
    version: u16,
    previous: &mut u64,
    f: &Frame,
    deadline: Instant,
) -> io::Result<Outcome> {
    let lock_error = |_| io::Error::other("authority unavailable");
    let before = {
        let mut a = authority.lock().map_err(lock_error)?;
        if !a.live(uid, &app)
            || a.generation != generation
            || !bool::from(session.ct_eq(&f.session))
        {
            return Ok(failure(Code::Unauthorized));
        }
        if f.version != version {
            return Ok(failure(Code::Version));
        }
        if previous.checked_add(1) != Some(f.request) {
            return Ok(failure(Code::Replay));
        }
        *previous = f.request;
        if version != ipc::VERSION || !f.body.is_empty() {
            return Ok(failure(Code::Invalid));
        }
        match binding(&mut a, uid, app, generation) {
            Ok(b) => b,
            Err(c) => return Ok(failure(c)),
        }
    };
    if Instant::now() >= deadline {
        return Ok(failure(Code::Stale));
    }
    let mut sampler = match sampler.try_lock() {
        Ok(s) => s,
        Err(TryLockError::WouldBlock) => return Ok(failure(Code::Busy)),
        Err(TryLockError::Poisoned(_)) => return Ok(failure(Code::Stale)),
    };
    let prepared = sampler.prepare();
    // The only nested order is sampler -> authority. Recheck revoke and
    // custody even when sampling failed; no stale fallback or detached permit.
    let mut a = authority.lock().map_err(lock_error)?;
    if !bool::from(session.ct_eq(&f.session)) || *previous != f.request || a.version() != version {
        return Ok(failure(Code::Unauthorized));
    }
    let after = match binding(&mut a, uid, app, generation) {
        Ok(b) => b,
        Err(c) => return Ok(failure(c)),
    };
    if before != after || Instant::now() >= deadline {
        return Ok(failure(Code::Stale));
    }
    if let Err(c) = prepared {
        return Ok(failure(c));
    }
    let seq = sampler.sequence;
    let (snapshot, ttl) = match sampler.observer.current_with_ttl() {
        Ok(Some((s, ttl))) if ttl > 0 => (s, ttl),
        _ => return Ok(failure(Code::Stale)),
    };
    let store = &a.store;
    let (_, revision, hold) = store.inventory_binding();
    let policy = store.policy();
    let own = policy
        .apps
        .iter()
        .find(|e| e.app == app)
        .ok_or_else(invalid)?;
    let bytes = projection(
        snapshot,
        seq,
        ttl,
        generation,
        after.entry,
        policy,
        own.alias,
        revision,
        hold,
    );
    if Instant::now() >= deadline {
        return Ok(failure(Code::Stale));
    }
    Ok((Code::Ok, bytes, false))
}

// These discriminants are the wire schema, independent of Rust enum order.
fn field(out: &mut Vec<u8>, id: u8, visible: bool, f: Field) {
    out.push(id);
    if !visible {
        out.extend([0; 13]);
        return;
    }
    let unit = match f.unit {
        Unit::LogicalThreads => 1,
        Unit::PhysicalCores => 2,
        Unit::Millicores => 3,
        Unit::Pages => 4,
        Unit::Bytes => 5,
        Unit::Devices => 6,
        Unit::BitsPerSecond => 7,
    };
    let source = match f.source {
        Source::HwLogicalCpu => 1,
        Source::HwPhysicalCpu => 2,
        Source::HwActiveCpu => 3,
        Source::LogicalCpuTimes1000 => 4,
        Source::HwMemsize => 5,
        Source::HwPagesize => 6,
        Source::HostVmInfo64 => 7,
        Source::HostVmInfo64TimesHwPagesize => 8,
        Source::None => 9,
    };
    let semantics = match f.semantics {
        Semantics::LogicalCount => 1,
        Semantics::PhysicalCount => 2,
        Semantics::ActiveLogicalCount => 3,
        Semantics::NominalLogicalCapacity => 4,
        Semantics::PhysicalRamTotal => 5,
        Semantics::PageSize => 6,
        Semantics::FreePagesIncludingSpeculative => 7,
        Semantics::FreeBytesProxy => 8,
        Semantics::ExactAvailableRam => 9,
        Semantics::AcceleratorCount => 10,
        Semantics::DedicatedAcceleratorMemory => 11,
        Semantics::SharedAcceleratorMemory => 12,
        Semantics::FilesystemTotal => 13,
        Semantics::FilesystemAvailable => 14,
        Semantics::NetworkThroughput => 15,
        Semantics::OwnerAuthorized => 16,
        Semantics::Reservable => 17,
    };
    let (tag, reason, n) = match f.value {
        Quantity::Known(n) => (1, 0, n),
        Quantity::Unknown(r) => (
            2,
            match r {
                UnknownReason::OsUnavailable => 1,
                UnknownReason::InvalidOsValue => 2,
                UnknownReason::Overflow => 3,
                UnknownReason::Inconsistent => 4,
                UnknownReason::DependencyUnavailable => 5,
                UnknownReason::NoValidatedFilesystem => 6,
                UnknownReason::NotMeasured => 7,
                UnknownReason::NoExactAvailabilitySource => 8,
                UnknownReason::AuthorityNotIntegrated => 9,
            },
            0,
        ),
    };
    out.extend([tag, unit, source, semantics, reason]);
    out.extend(n.to_be_bytes());
}

fn limit(out: &mut Vec<u8>, kind: u8, visible: bool, cap: Option<u64>, ceiling: Quantity) {
    out.push(kind);
    if !visible {
        out.extend([0; 11]);
        return;
    }
    let (tag, n) = match cap {
        None => (1, 0),
        Some(n) => (2, n),
    };
    let reason = match (cap, ceiling) {
        (None, _) => 1,                              // no owner declaration
        (Some(0), _) => 2,                           // explicitly disabled
        (Some(_), Quantity::Unknown(_)) => 3,        // unknown observed ceiling
        (Some(n), Quantity::Known(c)) if n > c => 4, // exceeds observed ceiling
        (Some(_), Quantity::Known(_)) => 5, // within physical ceiling, no reservation authority
    };
    out.extend([tag, reason]);
    out.extend(n.to_be_bytes());
    out.push(2); // reservable quantity: Unknown(AuthorityNotIntegrated)
}

fn projection(
    s: &Snapshot,
    seq: u64,
    ttl: u32,
    generation: Id,
    entry: Entry,
    policy: &Policy,
    alias: Id,
    revision: u64,
    hold: u8,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAX_PAYLOAD);
    out.extend(1u16.to_be_bytes());
    out.extend(generation);
    out.extend(seq.to_be_bytes());
    out.extend(s.started.utc_ms.to_be_bytes());
    out.extend(s.finished.utc_ms.to_be_bytes());
    out.extend(s.expires_utc_ms.to_be_bytes());
    out.extend(ttl.to_be_bytes());
    out.push(entry.visibility);
    if entry.visibility & IDENTITY != 0 {
        out.extend(policy.host);
        out.extend(policy.store);
        out.extend(policy.atom);
        out.extend(alias);
    } else {
        out.extend([0; 64]);
    }
    if entry.visibility & AGGREGATE != 0 {
        out.push(hold);
        out.extend(revision.to_be_bytes());
    } else {
        out.extend([0; 9]);
    }
    let o = &s.observed;
    let fields = [
        (CPU, o.cpu_logical),
        (CPU, o.cpu_physical),
        (CPU, o.cpu_active),
        (CPU, o.cpu_nominal),
        (RAM, o.ram_total),
        (RAM, o.ram_page_size),
        (RAM, o.ram_free_pages),
        (RAM, o.ram_free_proxy),
        (RAM, o.ram_available_exact),
        (OTHER, o.accelerators),
        (OTHER, o.accelerator_dedicated_bytes),
        (OTHER, o.accelerator_shared_bytes),
        (OTHER, o.filesystem_total),
        (OTHER, o.filesystem_available),
        (OTHER, o.network_throughput),
    ];
    for (i, (mask, f)) in fields.into_iter().enumerate() {
        field(&mut out, i as u8 + 1, entry.visibility & mask != 0, f);
    }
    for (kind, mask, cap, ceiling) in [
        (1, CPU, entry.cpu, o.cpu_nominal.value),
        (2, RAM, entry.ram, o.ram_total.value),
        (3, OTHER, None, o.accelerators.value),
        (4, OTHER, None, o.accelerator_dedicated_bytes.value),
        (5, OTHER, None, o.filesystem_total.value),
        (6, OTHER, None, o.network_throughput.value),
    ] {
        limit(&mut out, kind, entry.visibility & mask != 0, cap, ceiling);
    }
    assert!(out.len() <= MAX_PAYLOAD);
    out
}

#[cfg(test)]
pub(crate) fn test_pause() {
    // Private test executable only. Handshake bounded; never compiled into product.
    if let Some(dir) = std::env::var_os("LOXI_TEST_INVENTORY_GATE") {
        let dir = std::path::PathBuf::from(dir);
        let ready = dir.join("ready");
        if std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(ready)
            .is_ok()
        {
            let until = Instant::now() + std::time::Duration::from_secs(7);
            while !dir.join("release").exists() && Instant::now() < until {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "private test daemon for inventory races"]
    fn inventory_daemon() {
        let root = std::env::var_os("LOXI_TEST_ROOT").unwrap();
        crate::run(std::path::Path::new(&root)).unwrap();
    }

    use crate::{custody_test_support::*, inventory_test_support::*};
    use std::{
        fs,
        path::Path,
        process::Command,
        thread,
        time::{Duration, Instant},
    };

    fn harness(root: &Path, gate: &Path) -> Command {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args([
            "--ignored",
            "--exact",
            "inventory::tests::inventory_daemon",
            "--test-threads=1",
        ]);
        c.env("LOXI_TEST_ROOT", root)
            .env("LOXI_TEST_INVENTORY_GATE", gate);
        c
    }
    fn ready(gate: &Temp) {
        let until = Instant::now() + Duration::from_secs(2);
        while !gate.0.join("ready").exists() {
            assert!(Instant::now() < until, "sampler did not enter private gate");
            thread::sleep(Duration::from_millis(5));
        }
    }
    fn release(gate: &Temp) {
        fs::write(gate.0.join("release"), []).unwrap();
    }

    #[test]
    fn hold_during_slow_sample_revalidates_revision_and_busy() {
        let t = Temp::new();
        let gate = Temp::new();
        let (mut p, c) = boot_version(harness(&t.0, &gate.0), &inventory_config(true), WIRE);
        let mut a = Peer::new(&t.0, &c, A, WIRE);
        a.begin(READ, &[]);
        ready(&gate);
        let mut b = Peer::new(&t.0, &c, B, WIRE);
        b.call(READ, &[], BUSY);
        b.call(CLAIM, &claim(1, ALIAS_B, JOB_B, INTENT_B), OK);
        release(&gate);
        a.end(READ, STALE);
        let data = a.call(READ, &[], OK);
        assert_eq!(data[119], 2);
        assert_eq!(u64_at(&data, 120), 2);
        assert_eq!(u64_at(&data, 18), 1); // same sample, new custody projection
        drop(a);
        drop(b);
        shutdown_version(&t.0, &c, &mut p, WIRE);
    }

    #[test]
    fn revoke_during_slow_sample_denies_before_return_and_persists() {
        let t = Temp::new();
        let gate = Temp::new();
        let (mut p, c) = boot_version(harness(&t.0, &gate.0), &inventory_config(true), WIRE);
        let mut a = Peer::new(&t.0, &c, A, WIRE);
        a.begin(READ, &[]);
        ready(&gate);
        let mut admin = Peer::new(&t.0, &c, ADMIN, WIRE);
        admin.call(REVOKE, &A, OK);
        let state = fs::read(t.0.join("custody.state")).unwrap();
        assert_eq!(u64_at(&state, 40), 2);
        release(&gate);
        a.end(READ, DENIED);
        closed(&mut a.s);
        drop(admin);
        shutdown_version(&t.0, &c, &mut p, WIRE);
        let (mut p, c2) = boot_version(harness(&t.0, &gate.0), &inventory_config(false), WIRE);
        assert!(!c2.caps.contains_key(&A));
        let data = Peer::new(&t.0, &c2, B, WIRE).call(READ, &[], OK);
        validate_header(&data, c2.generation, 2);
        shutdown_version(&t.0, &c2, &mut p, WIRE);
    }

    #[test]
    fn overlong_sample_has_no_payload_or_cached_fallback() {
        let t = Temp::new();
        let gate = Temp::new();
        let (mut p, c) = boot_version(harness(&t.0, &gate.0), &inventory_config(true), WIRE);
        let mut a = Peer::new(&t.0, &c, A, WIRE);
        a.begin(READ, &[]);
        ready(&gate);
        // Exceeds both the request budget and E5a dual-clock TTL.
        thread::sleep(Duration::from_millis(5150));
        release(&gate);
        a.end(READ, STALE);
        let b = a.call(READ, &[], OK);
        validate_header(&b, c.generation, 31);
        assert_eq!(u64_at(&b, 18), 1);
        drop(a);
        shutdown_version(&t.0, &c, &mut p, WIRE);
    }

    #[test]
    fn poison_during_slow_sample_never_discloses() {
        let t = Temp::new();
        let gate = Temp::new();
        let (mut p, c) = boot_version(harness(&t.0, &gate.0), &inventory_config(true), WIRE);
        let mut a = Peer::new(&t.0, &c, A, WIRE);
        a.begin(READ, &[]);
        ready(&gate);
        fs::write(t.0.join("custody.pending"), b"unknown").unwrap();
        release(&gate);
        a.end(READ, UNCERTAIN);
        closed(&mut a.s);
        assert!(!p.wait().success());
        assert_eq!(fs::read(t.0.join("custody.pending")).unwrap(), b"unknown");
    }
}
