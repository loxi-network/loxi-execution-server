#[path = "support/custody.rs"]
mod support;
use std::{
    fs,
    io::{Read, Write},
    os::{
        fd::FromRawFd,
        unix::{
            fs::{symlink, PermissionsExt},
            net::UnixStream,
        },
    },
    path::Path,
    process::Command,
    thread,
    time::Duration,
};
use support::*;

fn daemon(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_loxi-execution-server"));
    c.arg(dir);
    c
}
fn boot_at(t: &Temp, virgin: bool) -> (Process, Credentials) {
    boot(daemon(&t.0), &config(virgin))
}
fn reject_at(t: &Temp, req: &[u8]) {
    reject(daemon(&t.0), req);
    assert!(!t.0.join("execution.sock").exists());
}
fn v1() -> Vec<u8> {
    let mut b = vec![0, 1, 1];
    b.extend(A);
    b.push(15);
    b
}
fn native_original(dir: &Path, pid: u32, alias: Id, job: Id, intent: Id) {
    let b = fs::read(dir.join("custody.state")).unwrap();
    assert_eq!(&b[..8], b"LXCNSTA1");
    let offset = b.len() - 72;
    assert_eq!(&b[67..83], &alias);
    assert_eq!(&b[83..offset], &claim(1, alias, job, intent)[24..]);
    let boot = Command::new("/usr/sbin/sysctl")
        .args(["-n", "kern.bootsessionuuid"])
        .output()
        .unwrap();
    assert!(boot.status.success());
    let hex = String::from_utf8(boot.stdout)
        .unwrap()
        .trim()
        .replace("-", "");
    let native: Vec<_> = (0..32)
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(&b[offset..offset + 16], native);
    assert_eq!(
        u32::from_be_bytes(b[offset + 16..offset + 20].try_into().unwrap()),
        pid
    );
    // Independent syscall on the daemon from the QA process.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    assert_eq!(
        unsafe {
            libc::proc_pidinfo(
                pid as i32,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        },
        size
    );
    assert_eq!(
        u32::from_be_bytes(b[offset + 20..offset + 24].try_into().unwrap()),
        info.pbi_uid
    );
    assert_eq!(
        u64::from_be_bytes(b[offset + 24..offset + 32].try_into().unwrap()),
        info.pbi_start_tvsec
    );
    assert_eq!(
        u64::from_be_bytes(b[offset + 32..offset + 40].try_into().unwrap()),
        info.pbi_start_tvusec
    );
}

#[test]
#[ignore = "private FD subprocess entry; exercised by alias_race"]
fn alias_client() {
    // SAFETY: test parent provides exclusive socketpair FD.
    let mut fd = unsafe { UnixStream::from_raw_fd(3) };
    timed(&fd);
    let mut len = [0; 2];
    fd.read_exact(&mut len).unwrap();
    let mut path = vec![0; u16::from_be_bytes(len) as usize];
    fd.read_exact(&mut path).unwrap();
    let dir = std::path::PathBuf::from(String::from_utf8(path).unwrap());
    let mut app = [0; 16];
    let mut cap = [0; 32];
    fd.read_exact(&mut app).unwrap();
    fd.read_exact(&mut cap).unwrap();
    let mut s = connect(&dir);
    let r = auth(&mut s, WIRE, app, &cap);
    assert_eq!(r.code, OK);
    let rev = exchange(&mut s, WIRE, STATUS, 2, r.session, &[]);
    assert_eq!(rev.code, OK);
    fd.write_all(&rev.body).unwrap();
    let mut go = [0; 1];
    fd.read_exact(&mut go).unwrap();
    assert_eq!(go, [1]);
    let (alias, job, intent) = if app == A {
        (ALIAS_A, JOB, INTENT)
    } else {
        (ALIAS_B, JOB_B, INTENT_B)
    };
    let res = exchange(
        &mut s,
        WIRE,
        CLAIM,
        3,
        r.session,
        &claim(
            u64::from_be_bytes(rev.body.try_into().unwrap()),
            alias,
            job,
            intent,
        ),
    );
    fd.write_all(&res.code.to_be_bytes()).unwrap();
}
fn app_process(dir: &Path, app: Id, cap: &[u8; 32]) -> (Process, UnixStream) {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--ignored", "--exact", "alias_client", "--test-threads=1"]);
    let (p, mut fd) = spawn(cmd);
    let path = dir.to_str().unwrap().as_bytes();
    fd.write_all(&(path.len() as u16).to_be_bytes()).unwrap();
    fd.write_all(path).unwrap();
    fd.write_all(&app).unwrap();
    fd.write_all(cap).unwrap();
    (p, fd)
}
fn read_code(fd: &mut UnixStream) -> u16 {
    let mut b = [0; 2];
    fd.read_exact(&mut b).unwrap();
    u16::from_be_bytes(b)
}
#[test]
fn alias_race_restart_and_durable_revocation() {
    let t = Temp::new();
    let (mut p, c) = boot_at(&t, true);
    let (mut a, mut af) = app_process(&t.0, A, &c.caps[&A]);
    let (mut b, mut bf) = app_process(&t.0, B, &c.caps[&B]);
    assert_ne!(a.0.id(), b.0.id());
    assert_ne!(a.0.id(), p.0.id());
    assert_ne!(b.0.id(), p.0.id());
    let mut ar = [0; 8];
    let mut br = [0; 8];
    af.read_exact(&mut ar).unwrap();
    bf.read_exact(&mut br).unwrap();
    assert_eq!(ar, 1u64.to_be_bytes());
    assert_eq!(ar, br);
    af.write_all(&[1]).unwrap();
    bf.write_all(&[1]).unwrap();
    let ac = read_code(&mut af);
    let bc = read_code(&mut bf);
    assert!(a.wait().success() && b.wait().success());
    assert!(matches!((ac, bc), (OK, STALE) | (STALE, OK)));
    let (win, wa, wj, wi, lose, la, lj, li) = if ac == OK {
        (A, ALIAS_A, JOB, INTENT, B, ALIAS_B, JOB_B, INTENT_B)
    } else {
        (B, ALIAS_B, JOB_B, INTENT_B, A, ALIAS_A, JOB, INTENT)
    };
    native_original(&t.0, p.0.id(), wa, wj, wi);
    let mut w = Client::new(&t.0, &c, win);
    let mut l = Client::new(&t.0, &c, lose);
    assert_eq!(w.revision(), 2);
    w.call(STATUS, &key(wa, wj, wi), OK);
    w.call(CLAIM, &claim(2, wa, wj, wi), CONFLICT);
    w.call(STATUS, &key(wa, lj, wi), NOT_FOUND);
    l.call(STATUS, &key(la, wj, wi), NOT_FOUND);
    l.call(CLAIM, &claim(2, la, lj, li), BUSY);
    let mut foreign = Client::new(&t.0, &c, lose);
    foreign.call(STATUS, &key(wa, wj, wi), DENIED);
    closed(&mut foreign.s);
    // No release opcode or E1 cancel can clear a physical intent.
    w.call(
        CANCEL,
        &loxi_core::encode(&correlation(wa, wj, wi)).unwrap(),
        DISABLED,
    );
    let mut invalid = Client::new(&t.0, &c, win);
    invalid.call(10, &wi, INVALID);
    let ps = Command::new("/bin/ps")
        .args(["-axo", "ppid="])
        .output()
        .unwrap();
    assert!(ps.status.success());
    assert!(!String::from_utf8(ps.stdout)
        .unwrap()
        .lines()
        .any(|l| l.trim().parse::<u32>().ok() == Some(p.0.id())));
    let bytes = fs::read(t.0.join("custody.state")).unwrap();
    let original = bytes[bytes.len() - 72..bytes.len() - 32].to_vec();
    // A genuine process death plus socket EOF still cannot release.
    p.kill();
    closed(&mut w.s);
    clear_stale(&t.0);
    reject_at(&t, &v1());
    reject_at(&t, &config(true));
    let (mut p2, c2) = boot_at(&t, false);
    assert_ne!(c.generation, c2.generation);
    let mut w = Client::new(&t.0, &c2, win);
    let mut l = Client::new(&t.0, &c2, lose);
    assert_eq!(w.revision(), 3);
    w.call(STATUS, &key(wa, wj, wi), QUARANTINED);
    l.call(CLAIM, &claim(3, la, lj, li), BUSY);
    let bytes = fs::read(t.0.join("custody.state")).unwrap();
    assert_eq!(&bytes[bytes.len() - 72..bytes.len() - 32], &original);
    Client::new(&t.0, &c2, ADMIN).call(REVOKE, &win, OK);
    w.call(STATUS, &[], DENIED);
    closed(&mut w.s);
    assert_eq!(l.revision(), 4);
    l.call(CLAIM, &claim(4, la, lj, li), BUSY);
    drop(l);
    shutdown(&t.0, &c2, &mut p2);
    let (mut p3, c3) = boot_at(&t, false);
    assert!(!c3.caps.contains_key(&win));
    assert!(c3.caps.contains_key(&lose));
    let mut revoked = connect(&t.0);
    assert_eq!(auth(&mut revoked, WIRE, win, &c2.caps[&win]).code, DENIED);
    closed(&mut revoked);
    let mut l = Client::new(&t.0, &c3, lose);
    assert_eq!(l.revision(), 4);
    l.call(CLAIM, &claim(4, la, lj, li), BUSY);
    drop(l);
    shutdown(&t.0, &c3, &mut p3);
}
#[test]
fn strict_protocol_policy_and_replay() {
    let t = Temp::new();
    let (mut p, c) = boot_at(&t, true);
    let mut wrong = connect(&t.0);
    let r = auth(&mut wrong, 1, A, &c.caps[&A]);
    assert_eq!((r.version, r.code), (WIRE, VERSION));
    closed(&mut wrong);
    let mut wrong = connect(&t.0);
    assert_eq!(auth(&mut wrong, WIRE, A, &c.caps[&B]).code, DENIED);
    closed(&mut wrong);
    let mut admin = Client::new(&t.0, &c, ADMIN);
    admin.call(CLAIM, &claim(1, ALIAS_A, JOB, INTENT), DENIED);
    let mut a = Client::new(&t.0, &c, A);
    a.call(CLAIM, &claim(0, ALIAS_A, JOB, INTENT), STALE);
    a.call(CLAIM, &claim(1, ALIAS_A, JOB, INTENT), OK);
    let r = exchange(&mut a.s, WIRE, STATUS, a.seq, a.session, &[]);
    assert_eq!(r.code, REPLAY);
    closed(&mut a.s);
    let mut a = Client::new(&t.0, &c, A);
    let r = exchange(&mut a.s, 1, STATUS, 2, a.session, &[]);
    assert_eq!(r.code, VERSION);
    closed(&mut a.s);
    let mut a = Client::new(&t.0, &c, A);
    a.call(CLAIM, &[0; 57], INVALID);
    let mut a = Client::new(&t.0, &c, A);
    a.call(STATUS, &key(ALIAS_A, JOB_B, INTENT), NOT_FOUND);
    // Hold survives client disconnect and idle timeout.
    thread::sleep(Duration::from_secs(4));
    closed(&mut a.s);
    let mut b = Client::new(&t.0, &c, B);
    b.call(CLAIM, &claim(2, ALIAS_B, JOB_B, INTENT_B), BUSY);
    drop(b);
    shutdown(&t.0, &c, &mut p);
}
#[test]
fn lost_or_ambiguous_state_never_recreated() {
    for name in ["custody.manifest", "custody.state", "server.lock"] {
        let t = Temp::new();
        reject_at(&t, &config(false));
        assert_eq!(fs::read_dir(&t.0).unwrap().count(), 0);
        let (mut p, c) = boot_at(&t, true);
        shutdown(&t.0, &c, &mut p);
        fs::remove_file(t.0.join(name)).unwrap();
        reject_at(&t, &config(false));
        reject_at(&t, &config(true));
        reject_at(&t, &v1());
        assert!(!t.0.join(name).exists());
    }
    let t = Temp::new();
    let (mut p, c) = boot_at(&t, true);
    reject(daemon(&t.0), &config(false));
    assert!(t.0.join("execution.sock").exists());
    shutdown(&t.0, &c, &mut p);
    let original = fs::read(t.0.join("custody.state")).unwrap();
    for pos in [3, 19, 35, 51, 73, 89] {
        let mut req = config(false);
        req[pos] ^= 1;
        reject_at(&t, &req);
        assert_eq!(fs::read(t.0.join("custody.state")).unwrap(), original);
    }
    fs::write(t.0.join("custody.pending"), b"ambiguous").unwrap();
    reject_at(&t, &config(false));
    assert_eq!(fs::read(t.0.join("custody.pending")).unwrap(), b"ambiguous");
    fs::remove_file(t.0.join("custody.pending")).unwrap();
    let mut bad = original.clone();
    bad[10] ^= 1;
    fs::write(t.0.join("custody.state"), &bad).unwrap();
    reject_at(&t, &config(false));
    assert_eq!(fs::read(t.0.join("custody.state")).unwrap(), bad);
}
#[test]
fn unsafe_files_and_live_mutation_fail_closed() {
    for name in ["custody.manifest", "custody.state", "server.lock"] {
        let t = Temp::new();
        let (mut p, c) = boot_at(&t, true);
        shutdown(&t.0, &c, &mut p);
        let path = t.0.join(name);
        let backup = t.0.join("backup");
        fs::hard_link(&path, &backup).unwrap();
        reject_at(&t, &config(false));
        fs::remove_file(&backup).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        reject_at(&t, &config(false));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Command::new("/bin/chmod")
            .args(["+a", "everyone allow read,write"])
            .arg(&path)
            .status()
            .unwrap()
            .success());
        reject_at(&t, &config(false));
        assert!(Command::new("/bin/chmod")
            .arg("-N")
            .arg(&path)
            .status()
            .unwrap()
            .success());
        fs::rename(&path, &backup).unwrap();
        symlink(&backup, &path).unwrap();
        reject_at(&t, &config(false));
        assert!(fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
    }
    let t = Temp::new();
    let (mut p, c) = boot_at(&t, true);
    let mut a = Client::new(&t.0, &c, A);
    a.call(CLAIM, &claim(1, ALIAS_A, JOB, INTENT), OK);
    let mut b = Client::new(&t.0, &c, B);
    fs::write(t.0.join("custody.pending"), b"unknown").unwrap();
    a.call(STATUS, &[], UNCERTAIN);
    closed(&mut a.s); // later authority denied or disconnected.
    let r = exchange(&mut b.s, WIRE, STATUS, 2, b.session, &[]);
    assert_eq!(r.code, DENIED);
    assert!(!p.wait().success());
    assert_eq!(fs::read(t.0.join("custody.pending")).unwrap(), b"unknown");
    reject_at(&t, &config(false));
}

#[test]
fn start_disabled_and_scope_revocation_before_restart() {
    let t = Temp::new();
    // B has custody status only; the exact provider base commitment includes scopes.
    let entries = [(A, 0x3f), (B, 32), (C, 2)];
    let mut req = config_for(true, &entries, acceptance());
    let policy = provider_for(&entries, acceptance());
    let (mut p, c) = boot(daemon(&t.0), &req);
    let mut a = Client::new(&t.0, &c, A);
    let task = canonical_task();
    a.call(START, &task, DISABLED);
    assert_eq!(a.revision(), 1);
    let mut b = Client::new(&t.0, &c, B);
    b.call(CLAIM, &claim(1, ALIAS_B, JOB_B, INTENT_B), DENIED);
    closed(&mut b.s);
    let mut b = Client::new(&t.0, &c, B);
    b.call(START, &task, DENIED);
    closed(&mut b.s);
    a.call(
        CLAIM,
        &pending_for(
            &policy,
            1,
            ALIAS_A,
            JOB,
            INTENT,
            terms(),
            loxi_core::ContinuationMode::OriginalProcessOnly,
        )
        .claim(1, ALIAS_A),
        OK,
    );
    a.call(START, &task, DISABLED);
    assert_eq!(a.revision(), 2);
    let state = fs::read(t.0.join("custody.state")).unwrap();
    assert_eq!(state[50], 1);
    let mut admin = Client::new(&t.0, &c, ADMIN);
    admin.call(REVOKE, &A, OK);
    let quarantined = fs::read(t.0.join("custody.state")).unwrap();
    assert_eq!(quarantined[50], 2);
    assert_eq!(
        &quarantined[51..quarantined.len() - 32],
        &state[51..state.len() - 32]
    );
    a.call(STATUS, &[], DENIED);
    closed(&mut a.s);
    admin.call(REVOKE, &A, OK); // idempotent, no new revision.
    let mut b = Client::new(&t.0, &c, B);
    assert_eq!(b.revision(), 3);
    drop(b);
    drop(admin);
    shutdown(&t.0, &c, &mut p);
    req[2] = 2;
    let (mut p, fresh) = boot(daemon(&t.0), &req);
    assert!(!fresh.caps.contains_key(&A));
    assert_eq!(fs::read(t.0.join("custody.state")).unwrap(), quarantined);
    assert_eq!(Client::new(&t.0, &fresh, B).revision(), 3);
    shutdown(&t.0, &fresh, &mut p);
}

#[test]
fn provision_policy_root_binding_and_no_downgrade_marker() {
    let t = Temp::new();
    let valid = config(true);
    let mut trailing = valid.clone();
    trailing.push(0);
    let mut zero_id = valid.clone();
    zero_id[3..19].fill(0);
    let mut duplicate_app = valid.clone();
    duplicate_app[151..167].copy_from_slice(&A);
    let mut invalid_scope = valid.clone();
    invalid_scope[150] = 64;
    for invalid in [
        trailing,
        zero_id,
        duplicate_app,
        invalid_scope,
        valid[..valid.len() - 1].to_vec(),
    ] {
        reject_at(&t, &invalid);
        assert_eq!(fs::read_dir(&t.0).unwrap().count(), 0);
    }
    let (mut p, c) = boot_at(&t, true);
    shutdown(&t.0, &c, &mut p);
    let copied = Temp::new();
    for name in ["custody.manifest", "custody.state", "server.lock"] {
        fs::copy(t.0.join(name), copied.0.join(name)).unwrap();
    }
    reject_at(&copied, &config(false));
    reject_at(&copied, &v1());
    fs::remove_file(t.0.join("custody.manifest")).unwrap();
    fs::remove_file(t.0.join("custody.state")).unwrap();
    reject_at(&t, &v1());
    reject_at(&t, &config(false));
    reject_at(&t, &config(true));
    assert_eq!(
        fs::read(t.0.join("server.lock")).unwrap(),
        b"LOXI-NODE-LOCK"
    );
}

#[test]
fn current_preimages_long_and_unbounded_retained_without_execution_or_proof() {
    use loxi_core::*;
    for (duration, mode) in [
        (
            DurationTerms {
                estimate_ms: None,
                max_execution_ms: None,
            },
            ContinuationMode::OriginalProcessOnly,
        ),
        (
            DurationTerms {
                estimate_ms: Some(24 * 3600 * 1000),
                max_execution_ms: Some(48 * 3600 * 1000),
            },
            ContinuationMode::StopOnAuthorityLoss,
        ),
    ] {
        let t = Temp::new();
        let (mut daemon, creds) = boot_at(&t, true);
        let policy = provider_for(&DEFAULT_APPS, acceptance());
        let original = pending_for(&policy, 1, ALIAS_A, JOB, INTENT, duration, mode);
        let correlation = original.history.correlation().unwrap();
        let mut query = ALIAS_A.to_vec();
        frame(&mut query, &correlation);
        let c = encode(&correlation).unwrap();
        let mut a = Client::new(&t.0, &creds, A);
        let empty = fs::read(t.0.join("custody.state")).unwrap();
        assert!(a.call(STATUS, &query, NOT_FOUND).body.is_empty());
        assert!(a
            .call(START, &encode(&original.history.task).unwrap(), DISABLED)
            .body
            .is_empty());
        assert!(a.call(CANCEL, &c, DISABLED).body.is_empty());
        assert!(a.call(5, &c, DISABLED).body.is_empty());
        assert_eq!(fs::read(t.0.join("custody.state")).unwrap(), empty);
        // The supplied original start window is long expired on the actual
        // host. Local retention does not re-admit or authorize any effect.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        assert!(now > u128::from(original.history.admission.body.dispatch_deadline_ms));
        let body = original.claim(1, ALIAS_A);
        assert_eq!(a.call(CLAIM, &body, OK).body, 2u64.to_be_bytes());
        let retained = fs::read(t.0.join("custody.state")).unwrap();
        assert_eq!(&retained[83..retained.len() - 72], &body[24..]);
        assert_eq!(a.call(STATUS, &query, OK).body, 2u64.to_be_bytes());
        assert!(a
            .call(START, &encode(&original.history.task).unwrap(), DISABLED)
            .body
            .is_empty());
        assert!(a.call(CANCEL, &c, DISABLED).body.is_empty());
        assert!(a.call(5, &c, DISABLED).body.is_empty());
        assert!(a
            .call(CLAIM, &original.claim(2, ALIAS_A), STALE)
            .body
            .is_empty());
        let mut contradictory = pending_for(
            &policy,
            2,
            ALIAS_A,
            JOB,
            INTENT_B,
            original.history.task.requirement.policy.duration.clone(),
            mode,
        );
        contradictory.history.hold.recovery_commitment = Digest([99; 32]);
        contradictory.rebind();
        assert!(contradictory.history.validate().is_ok());
        assert!(a
            .call(CLAIM, &contradictory.claim(2, ALIAS_A), CONFLICT)
            .body
            .is_empty());
        let mut unknown = ALIAS_A.to_vec();
        frame(&mut unknown, &contradictory.history.correlation().unwrap());
        assert!(a.call(STATUS, &unknown, NOT_FOUND).body.is_empty());
        assert_eq!(fs::read(t.0.join("custody.state")).unwrap(), retained);
        let mut b = Client::new(&t.0, &creds, B);
        assert!(b
            .call(CLAIM, &claim(2, ALIAS_B, JOB_B, INTENT_B), BUSY)
            .body
            .is_empty());
        // A body with an extra (unauthenticated) control wrapper has no route
        // to change the retained state or to manufacture any positive proof.
        let mut extra = original.claim(2, ALIAS_A);
        frame(&mut extra, &original.history.confirm_request);
        Client::new(&t.0, &creds, A).call(CLAIM, &extra, INVALID);
        assert_eq!(fs::read(t.0.join("custody.state")).unwrap(), retained);
        drop(a);
        drop(b);
        shutdown(&t.0, &creds, &mut daemon);
        let (mut daemon, fresh) = boot_at(&t, false);
        let mut a = Client::new(&t.0, &fresh, A);
        assert_eq!(a.call(STATUS, &query, QUARANTINED).body, 3u64.to_be_bytes());
        let reopened = fs::read(t.0.join("custody.state")).unwrap();
        assert_eq!(
            &reopened[51..reopened.len() - 32],
            &retained[51..retained.len() - 32]
        );
        assert!(a.call(CANCEL, &c, DISABLED).body.is_empty());
        assert_eq!(fs::read(t.0.join("custody.state")).unwrap(), reopened);
        shutdown(&t.0, &fresh, &mut daemon);
    }
}

#[test]
fn provider_duration_terms_and_continuation_are_exact_not_runtime_authority() {
    use loxi_core::*;
    let t = Temp::new();
    let max = 2 * 3600 * 1000;
    let duration = DurationAcceptance {
        max_execution_ms: Some(max),
        allow_unbounded: false,
        max_estimate_ms: Some(max),
        allow_unknown_estimate: false,
    };
    let mut policy = provider_for(&DEFAULT_APPS, duration.clone());
    policy.rules.0[0].continuation = List(vec![ContinuationMode::StopOnAuthorityLoss]);
    let mut config = config_prefix_for(true, &DEFAULT_APPS, &policy);
    config.extend([1, 0]);
    let (mut daemon, creds) = boot(daemon(&t.0), &config);
    let empty = fs::read(t.0.join("custody.state")).unwrap();
    for (terms, mode) in [
        (
            DurationTerms {
                estimate_ms: Some(100),
                max_execution_ms: None,
            },
            ContinuationMode::StopOnAuthorityLoss,
        ),
        (
            DurationTerms {
                estimate_ms: Some(100),
                max_execution_ms: Some(max + 1),
            },
            ContinuationMode::StopOnAuthorityLoss,
        ),
        (
            DurationTerms {
                estimate_ms: None,
                max_execution_ms: Some(max),
            },
            ContinuationMode::StopOnAuthorityLoss,
        ),
        (
            DurationTerms {
                estimate_ms: Some(max + 1),
                max_execution_ms: Some(max),
            },
            ContinuationMode::StopOnAuthorityLoss,
        ),
        (
            DurationTerms {
                estimate_ms: Some(max),
                max_execution_ms: Some(max),
            },
            ContinuationMode::OriginalProcessOnly,
        ),
    ] {
        let f = pending_for(&policy, 1, ALIAS_A, JOB, INTENT, terms, mode);
        Client::new(&t.0, &creds, A).call(CLAIM, &f.claim(1, ALIAS_A), INVALID);
        assert_eq!(fs::read(t.0.join("custody.state")).unwrap(), empty);
    }
    let f = pending_for(
        &policy,
        1,
        ALIAS_A,
        JOB,
        INTENT,
        DurationTerms {
            estimate_ms: Some(max),
            max_execution_ms: Some(max),
        },
        ContinuationMode::StopOnAuthorityLoss,
    );
    let mut a = Client::new(&t.0, &creds, A);
    assert_eq!(
        a.call(CLAIM, &f.claim(1, ALIAS_A), OK).body,
        2u64.to_be_bytes()
    );
    a.call(START, &encode(&f.history.task).unwrap(), DISABLED);
    shutdown(&t.0, &creds, &mut daemon);
    // Replacing the locally consented provider policy (even rehashing its
    // complete base) is not an implicit regrant or a journal migration.
    let before = fs::read(t.0.join("custody.state")).unwrap();
    reject_at(&t, &config_for(false, &DEFAULT_APPS, duration));
    assert_eq!(fs::read(t.0.join("custody.state")).unwrap(), before);
    config[2] = 2;
    let (mut daemon, fresh) = boot(self::daemon(&t.0), &config);
    assert_eq!(Client::new(&t.0, &fresh, A).revision(), 3);
    shutdown(&t.0, &fresh, &mut daemon);
}

#[test]
fn mismatched_original_bindings_fail_before_local_retention() {
    use loxi_core::*;
    let t = Temp::new();
    let (mut daemon, creds) = boot_at(&t, true);
    let empty = fs::read(t.0.join("custody.state")).unwrap();
    let policy = provider_for(&DEFAULT_APPS, acceptance());
    let original = pending_for(
        &policy,
        1,
        ALIAS_A,
        JOB,
        INTENT,
        DurationTerms {
            estimate_ms: None,
            max_execution_ms: Some(48 * 3600 * 1000),
        },
        ContinuationMode::OriginalProcessOnly,
    );
    let mut foreign = original.clone();
    foreign.history.task.key.owner.kind = OwnerKind::Service;
    foreign.rebind();
    assert!(foreign.history.validate().is_ok());
    Client::new(&t.0, &creds, A).call(CLAIM, &foreign.claim(1, ALIAS_A), DENIED);
    let mut wrong = original.clone();
    wrong.history.task.requirement.start_window.expires_ms = 19000;
    wrong.rebind();
    assert!(wrong.history.validate().is_ok());
    Client::new(&t.0, &creds, A).call(CLAIM, &wrong.claim(1, ALIAS_A), INVALID);
    let mut wrong = original.clone();
    wrong.history.admission.body.duration.max_execution_ms = None;
    wrong.rebind();
    Client::new(&t.0, &creds, A).call(CLAIM, &wrong.claim(1, ALIAS_A), INVALID);
    let mut wrong = original.clone();
    let ControlBody::ExecutionAuthorization(auth) = &mut wrong.authorization.message.body else {
        panic!()
    };
    auth.time_limit = None;
    wrong.history.admission.body.placement.authorization_digest = digest(auth).unwrap();
    wrong.rebind();
    Client::new(&t.0, &creds, A).call(CLAIM, &wrong.claim(1, ALIAS_A), INVALID);
    let mut wrong = original.clone();
    wrong.history.hold.recovery_commitment = Digest([99; 32]);
    Client::new(&t.0, &creds, A).call(CLAIM, &wrong.claim(1, ALIAS_A), INVALID);
    let mut other_policy = policy.clone();
    other_policy.rules.0[0].duration.max_estimate_ms = Some(100);
    let wrong = pending_for(
        &other_policy,
        1,
        ALIAS_A,
        JOB,
        INTENT,
        original.history.task.requirement.policy.duration.clone(),
        ContinuationMode::OriginalProcessOnly,
    );
    Client::new(&t.0, &creds, A).call(CLAIM, &wrong.claim(1, ALIAS_A), INVALID);
    // Earlier local opaque tuples cannot be interpreted as Core preimages.
    let mut old = 1u64.to_be_bytes().to_vec();
    old.extend(ALIAS_A);
    old.extend(JOB);
    old.extend(INTENT);
    Client::new(&t.0, &creds, A).call(CLAIM, &old, INVALID);
    let mut oversized = 1u64.to_be_bytes().to_vec();
    oversized.extend(ALIAS_A);
    oversized.extend(u32::MAX.to_be_bytes());
    Client::new(&t.0, &creds, A).call(CLAIM, &oversized, INVALID);
    assert_eq!(fs::read(t.0.join("custody.state")).unwrap(), empty);
    assert_eq!(
        Client::new(&t.0, &creds, A)
            .call(CLAIM, &original.claim(1, ALIAS_A), OK)
            .body,
        2u64.to_be_bytes()
    );
    shutdown(&t.0, &creds, &mut daemon);
}

#[test]
fn authorization_bounds_must_be_contained_in_exact_profile() {
    use loxi_core::*;
    let t = Temp::new();
    let mut policy = provider_for(&DEFAULT_APPS, acceptance());
    policy.rules.0[0].bounds.axes.0[0].min = 250;
    let mut config = config_prefix_for(true, &DEFAULT_APPS, &policy);
    config.extend([1, 0]);
    let (mut daemon, creds) = boot(daemon(&t.0), &config);
    let empty = fs::read(t.0.join("custody.state")).unwrap();
    let original = pending_for(
        &policy,
        1,
        ALIAS_A,
        JOB,
        INTENT,
        terms(),
        ContinuationMode::OriginalProcessOnly,
    );
    let mut wrong = original.clone();
    let ControlBody::ExecutionAuthorization(auth) = &mut wrong.authorization.message.body else {
        panic!()
    };
    auth.bounds.axes.0[0].min = 250;
    assert!(auth.bounds.within(&policy.rules.0[0].bounds).unwrap());
    assert!(!auth.bounds.within(&wrong.profile.bounds).unwrap());
    assert!(auth
        .bounds
        .satisfied_by(&wrong.history.admission.body.resources)
        .unwrap());
    assert!(wrong
        .profile
        .bounds
        .satisfied_by(&wrong.history.admission.body.resources)
        .unwrap());
    wrong.history.admission.body.placement.authorization_digest = digest(auth).unwrap();
    wrong.rebind();
    assert!(wrong.history.validate().is_ok());
    Client::new(&t.0, &creds, A).call(CLAIM, &wrong.claim(1, ALIAS_A), INVALID);
    let mut a = Client::new(&t.0, &creds, A);
    assert_eq!(a.revision(), 1);
    assert_eq!(fs::read(t.0.join("custody.state")).unwrap(), empty);
    assert_eq!(
        a.call(CLAIM, &original.claim(1, ALIAS_A), OK).body,
        2u64.to_be_bytes()
    );
    shutdown(&t.0, &creds, &mut daemon);
}

#[test]
fn earlier_wire_and_disk_discriminators_fail_closed_without_conversion() {
    let t = Temp::new();
    for v in [1u16, 2, 3] {
        let mut old = config(true);
        old[..2].copy_from_slice(&v.to_be_bytes());
        reject_at(&t, &old);
        assert!(fs::read_dir(&t.0).unwrap().next().is_none());
    }
    // Only synthetic artifacts in this private test root. No old journal
    // is decoded, migrated, erased or converted to a new virgin root.
    for (name, bytes) in [
        ("server.lock", &b"LOXI-E2-LOCK-V1"[..]),
        ("custody.manifest", &b"LXCMAN01-old"[..]),
        ("custody.state", &b"LXCSTA01-old"[..]),
    ] {
        fs::write(t.0.join(name), bytes).unwrap();
        fs::set_permissions(t.0.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    }
    reject_at(&t, &config(false));
    reject_at(&t, &config(true));
    assert_eq!(
        fs::read(t.0.join("server.lock")).unwrap(),
        b"LOXI-E2-LOCK-V1"
    );
    assert_eq!(
        fs::read(t.0.join("custody.manifest")).unwrap(),
        b"LXCMAN01-old"
    );
    assert_eq!(
        fs::read(t.0.join("custody.state")).unwrap(),
        b"LXCSTA01-old"
    );
    assert!(!t.0.join("custody.pending").exists());
}
