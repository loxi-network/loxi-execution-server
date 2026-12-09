#[path = "support/custody.rs"]
mod custody_test_support;
#[path = "support/inventory.rs"]
mod support;
use custody_test_support::*;
use std::{
    fs,
    io::{Read, Write},
    os::fd::FromRawFd,
    os::unix::net::UnixStream,
    path::Path,
    process::Command,
};
use support::*;

fn daemon(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_loxi-execution-server"));
    c.arg(dir);
    c
}
fn boot3(t: &Temp, virgin: bool) -> (Process, Credentials) {
    boot_version(daemon(&t.0), &config3(virgin), 3)
}

#[test]
#[ignore = "private FD subprocess; invoked by two_apps_native_projection"]
fn inventory_client() {
    let mut fd = unsafe { UnixStream::from_raw_fd(3) };
    timed(&fd);
    let mut len = [0; 2];
    fd.read_exact(&mut len).unwrap();
    let mut path = vec![0; u16::from_be_bytes(len) as usize];
    fd.read_exact(&mut path).unwrap();
    let dir = std::path::PathBuf::from(String::from_utf8(path).unwrap());
    let mut app = [0; 16];
    let mut cap = [0; 32];
    let mut generation = [0; 16];
    fd.read_exact(&mut app).unwrap();
    fd.read_exact(&mut cap).unwrap();
    fd.read_exact(&mut generation).unwrap();
    let mut caps = std::collections::BTreeMap::new();
    caps.insert(app, cap);
    let mut peer = Peer::new(&dir, &Credentials { generation, caps }, app, 3);
    let b = peer.call(READ, &[], OK);
    fd.write_all(&b).unwrap();
}

fn app_process(dir: &Path, c: &Credentials, app: Id) -> (Process, UnixStream) {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--ignored",
        "--exact",
        "inventory_client",
        "--test-threads=1",
    ]);
    let (p, mut fd) = spawn(cmd);
    let path = dir.to_str().unwrap().as_bytes();
    fd.write_all(&(path.len() as u16).to_be_bytes()).unwrap();
    fd.write_all(path).unwrap();
    fd.write_all(&app).unwrap();
    fd.write_all(&c.caps[&app]).unwrap();
    fd.write_all(&c.generation).unwrap();
    (p, fd)
}

fn sysctl(k: &str) -> u64 {
    let o = Command::new("/usr/sbin/sysctl")
        .args(["-n", k])
        .output()
        .unwrap();
    assert!(o.status.success());
    String::from_utf8(o.stdout).unwrap().trim().parse().unwrap()
}

#[test]
fn two_apps_native_projection() {
    let t = Temp::new();
    let (mut p, c) = boot3(&t, true);
    // Two independently launched client processes, same native server.
    let (mut a, mut af) = app_process(&t.0, &c, A);
    let mut ar = vec![0; PAYLOAD];
    af.read_exact(&mut ar).unwrap();
    let (mut b, mut bf) = app_process(&t.0, &c, B);
    let mut br = vec![0; PAYLOAD];
    bf.read_exact(&mut br).unwrap();
    assert_ne!(a.0.id(), b.0.id());
    assert_ne!(a.0.id(), p.0.id());
    assert_ne!(b.0.id(), p.0.id());
    assert!(a.wait().success() && b.wait().success());
    validate_header(&ar, c.generation, 31);
    validate_header(&br, c.generation, 2);
    assert_eq!(u64_at(&ar, 18), u64_at(&br, 18)); // same unexpired local sample
    assert_eq!(&ar[55..71], &HOST);
    assert_eq!(&ar[71..87], &STORE);
    assert_eq!(&ar[87..103], &ATOM);
    assert_eq!(&ar[103..119], &ALIAS_A);
    assert_eq!(&br[55..128], &[0; 73]);
    assert_eq!(ar[119], 1);
    assert_eq!(u64_at(&ar, 120), 1);
    for id in 1..=4 {
        assert_eq!(&field(&br, id)[1..], &[0; 13]);
    }
    for id in 10..=15 {
        assert_eq!(&field(&br, id)[1..], &[0; 13]);
        assert_eq!(field(&ar, id)[1], 2);
        assert_eq!(u64_at(field(&ar, id), 6), 0);
    }
    for id in 5..=9 {
        assert_eq!(field(&ar, id), field(&br, id));
    }
    assert_eq!(field(&ar, 9)[1], 2);
    assert_eq!(u64_at(field(&ar, 1), 6), sysctl("hw.logicalcpu"));
    assert_eq!(u64_at(field(&ar, 2), 6), sysctl("hw.physicalcpu"));
    assert_eq!(u64_at(field(&ar, 3), 6), sysctl("hw.activecpu"));
    assert_eq!(u64_at(field(&ar, 4), 6), sysctl("hw.logicalcpu") * 1000);
    assert_eq!(u64_at(field(&ar, 5), 6), sysctl("hw.memsize"));
    assert_eq!(u64_at(field(&ar, 6), 6), sysctl("hw.pagesize"));
    assert_eq!(
        u64_at(field(&ar, 8), 6),
        u64_at(field(&ar, 7), 6) * u64_at(field(&ar, 6), 6)
    );
    println!(
        "native IPC CPU={} m RAM={} free proxy={} bytes",
        u64_at(field(&ar, 4), 6),
        u64_at(field(&ar, 5), 6),
        u64_at(field(&ar, 8), 6)
    );
    assert_eq!(&limit(&ar, 1)[1..3], &[2, 5]);
    assert_eq!(u64_at(limit(&ar, 1), 3), 1000);
    assert_eq!(&limit(&ar, 2)[1..3], &[2, 2]);
    assert_eq!(u64_at(limit(&ar, 2), 3), 0);
    assert_eq!(&limit(&br, 1)[1..], &[0; 11]);
    assert_eq!(&limit(&br, 2)[1..3], &[2, 4]);
    assert_eq!(u64_at(limit(&br, 2), 3), 1 << 50);
    for id in 3..=6 {
        assert_eq!(&limit(&ar, id)[1..3], &[1, 1]);
        assert_eq!(&limit(&br, id)[1..], &[0; 11]);
    }
    for id in 1..=6 {
        assert_eq!(limit(&ar, id)[11], 2);
        assert_eq!(limit(&br, id)[11], if id == 2 { 2 } else { 0 });
    }
    for app in [C, ADMIN] {
        let mut x = Peer::new(&t.0, &c, app, 3);
        x.call(READ, &[], DENIED);
        closed(&mut x.s);
    }
    let mut x = connect(&t.0);
    assert_eq!(auth(&mut x, 3, A, &c.caps[&B]).code, DENIED);
    closed(&mut x);
    shutdown_version(&t.0, &c, &mut p, 3);
}

#[test]
fn strict_bootstrap_and_versions_no_durable_change() {
    let valid = config3(true);
    let n = base(true, 3).len();
    let mut wrong = Vec::new();
    for (offset, value) in [(n, 2), (n + 1, 17), (n + 2 + 16, 128), (n + 2 + 17, 2)] {
        let mut b = valid.clone();
        b[offset] = value;
        wrong.push(b);
    }
    let mut b = valid.clone();
    b[n + 2..n + 18].fill(0);
    wrong.push(b);
    let mut b = valid.clone();
    b[n + 2..n + 18].fill(99);
    wrong.push(b);
    let mut b = valid.clone();
    b[n + 37..n + 53].copy_from_slice(&A);
    wrong.push(b);
    let mut b = valid.clone();
    b[n + 2 + 16] = 2;
    wrong.push(b); // hidden CPU cap
    let mut b = valid.clone();
    b[n + 2 + 17] = 0;
    wrong.push(b); // absent with nonzero bytes
    let mut b = valid.clone();
    b[n + 2 + 18..n + 2 + 26].copy_from_slice(&u64::MAX.to_be_bytes());
    wrong.push(b);
    let mut b = valid.clone();
    b.push(0);
    wrong.push(b);
    wrong.push(valid[..valid.len() - 1].to_vec());
    for req in wrong {
        let t = Temp::new();
        reject(daemon(&t.0), &req);
        assert_eq!(fs::read_dir(&t.0).unwrap().count(), 0);
    }
    let t = Temp::new();
    let (mut p, c) = boot3(&t, true);
    let before = fs::read(t.0.join("custody.manifest")).unwrap();
    let old = fs::read(t.0.join("custody.state")).unwrap();
    let mut a = Peer::new(&t.0, &c, A, 3);
    a.call(READ, &[1], INVALID);
    closed(&mut a.s);
    let mut a = Peer::new(&t.0, &c, A, 3);
    a.call(READ, &[], OK);
    send(&mut a.s, 3, READ, a.seq, a.session, &[]);
    assert_eq!(receive(&mut a.s).code, REPLAY);
    closed(&mut a.s);
    let mut a = Peer::new(&t.0, &c, A, 3);
    send(&mut a.s, 2, READ, 2, a.session, &[]);
    let r = receive(&mut a.s);
    assert_eq!(r.code, VERSION);
    assert!(r.body.is_empty());
    closed(&mut a.s);
    let mut a = Peer::new(&t.0, &c, A, 3);
    send(&mut a.s, 3, READ, 2, [9; 16], &[]);
    assert_eq!(receive(&mut a.s).code, DENIED);
    closed(&mut a.s);
    let mut x = connect(&t.0);
    assert_eq!(auth(&mut x, 2, A, &c.caps[&A]).code, VERSION);
    closed(&mut x);
    shutdown_version(&t.0, &c, &mut p, 3);
    assert_eq!(fs::read(t.0.join("custody.state")).unwrap(), old);
    assert_eq!(fs::read(t.0.join("custody.manifest")).unwrap(), before);
    let mut v1 = vec![0, 1, 1];
    v1.extend(A);
    v1.push(15);
    reject(daemon(&t.0), &v1);
    let (mut p, c) = boot_version(daemon(&t.0), &base(false, 2), 2);
    let mut a = Peer::new(&t.0, &c, A, 2);
    a.call(READ, &[], INVALID);
    closed(&mut a.s);
    shutdown_version(&t.0, &c, &mut p, 2);
    assert_eq!(fs::read(t.0.join("custody.state")).unwrap(), old);
    assert_eq!(fs::read(t.0.join("custody.manifest")).unwrap(), before);
}

#[test]
fn hold_restart_revoke_and_poison() {
    let t = Temp::new();
    let (mut p, c) = boot3(&t, true);
    let mut a = Peer::new(&t.0, &c, A, 3);
    a.call(CLAIM, &claim(1, ALIAS_A, JOB, INTENT), OK);
    let b = a.call(READ, &[], OK);
    assert_eq!(b[119], 2);
    assert_eq!(u64_at(&b, 120), 2);
    Peer::new(&t.0, &c, ADMIN, 3).call(REVOKE, &A, OK);
    a.call(READ, &[], DENIED);
    closed(&mut a.s);
    let mut b = Peer::new(&t.0, &c, B, 3);
    let v = b.call(READ, &[], OK);
    assert_eq!(&v[55..128], &[0; 73]);
    b.call(CLAIM, &claim(3, ALIAS_B, JOB_B, INTENT_B), BUSY);
    drop(b);
    shutdown_version(&t.0, &c, &mut p, 3);
    let mut req = config3(false);
    let second_mask = base(false, 3).len() + 2 + 35 + 16;
    req[second_mask] = 2 | 8 | 16;
    let (mut p, fresh) = boot_version(daemon(&t.0), &req, 3);
    assert_ne!(c.generation, fresh.generation);
    assert!(!fresh.caps.contains_key(&A));
    let mut x = connect(&t.0);
    assert_eq!(auth(&mut x, 3, A, &c.caps[&A]).code, DENIED);
    closed(&mut x);
    let mut b = Peer::new(&t.0, &fresh, B, 3);
    let v = b.call(READ, &[], OK);
    validate_header(&v, fresh.generation, 26);
    assert_eq!(&v[55..71], &HOST);
    assert_eq!(&v[71..87], &STORE);
    assert_eq!(&v[87..103], &ATOM);
    assert_eq!(&v[103..119], &ALIAS_B);
    assert_eq!(v[119], 3);
    assert_eq!(u64_at(&v, 120), 3);
    assert_eq!(u64_at(&v, 18), 1);
    b.call(CLAIM, &claim(3, ALIAS_B, JOB_B, INTENT_B), BUSY);
    fs::write(t.0.join("custody.pending"), b"uncertain").unwrap();
    b.call(READ, &[], UNCERTAIN);
    closed(&mut b.s);
    assert!(!p.wait().success());
    reject(daemon(&t.0), &config3(false));
    assert_eq!(fs::read(t.0.join("custody.pending")).unwrap(), b"uncertain");
}

fn canonical_task() -> Vec<u8> {
    use loxi_core::*;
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
fn expiry_and_start_disabled_and_v1_denies_inventory() {
    let t = Temp::new();
    let (mut p, c) = boot3(&t, true);
    let mut a = Peer::new(&t.0, &c, A, 3);
    a.call(START, &canonical_task(), DISABLED);
    let old = a.call(READ, &[], OK);
    drop(a);
    std::thread::sleep(std::time::Duration::from_millis(5100));
    let mut a = Peer::new(&t.0, &c, A, 3);
    let fresh = a.call(READ, &[], OK);
    assert_eq!(u64_at(&fresh, 18), u64_at(&old, 18) + 1);
    assert!(u64_at(&fresh, 26) >= u64_at(&old, 42));
    assert_eq!(fresh[119], 1);
    assert_eq!(u64_at(&fresh, 120), 1);
    let ps = Command::new("/bin/ps")
        .args(["-axo", "ppid="])
        .output()
        .unwrap();
    assert!(ps.status.success());
    assert!(!String::from_utf8(ps.stdout)
        .unwrap()
        .lines()
        .any(|l| l.trim().parse::<u32>().ok() == Some(p.0.id())));
    drop(a);
    shutdown_version(&t.0, &c, &mut p, 3);
    let t = Temp::new();
    let mut req = vec![0, 1, 1];
    req.extend(A);
    req.push(15);
    let (mut p, c) = boot_version(daemon(&t.0), &req, 1);
    let mut a = Peer::new(&t.0, &c, A, 1);
    a.call(READ, &[], INVALID);
    closed(&mut a.s);
    shutdown_version(&t.0, &c, &mut p, 1);
}
