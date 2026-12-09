use super::*;
use std::{cell::RefCell, collections::VecDeque, process::Command};

#[derive(Clone, Copy)]
struct MockSource {
    logical: Reading,
    physical: Reading,
    active: Reading,
    total: Reading,
    page: Reading,
    free: Reading,
}

impl Default for MockSource {
    fn default() -> Self {
        Self {
            logical: Ok(8),
            physical: Ok(4),
            active: Ok(6),
            total: Ok(16 * 1024 * 1024 * 1024),
            page: Ok(16_384),
            free: Ok(10),
        }
    }
}

impl HardwareSource for MockSource {
    fn logical_cpu(&self) -> Reading {
        self.logical
    }
    fn physical_cpu(&self) -> Reading {
        self.physical
    }
    fn active_cpu(&self) -> Reading {
        self.active
    }
    fn ram_total(&self) -> Reading {
        self.total
    }
    fn page_size(&self) -> Reading {
        self.page
    }
    fn free_pages(&self) -> Reading {
        self.free
    }
}

struct ScriptClock(RefCell<VecDeque<Result<ClockSample, ObservationError>>>);

fn stamp(utc_ms: u64, mono_ms: u64) -> Result<ClockSample, ObservationError> {
    Ok(ClockSample {
        utc_ms,
        monotonic: Duration::from_millis(mono_ms),
    })
}

fn scripted(
    samples: impl IntoIterator<Item = Result<ClockSample, ObservationError>>,
) -> Observer<MockSource, ScriptClock> {
    Observer::new(
        MockSource::default(),
        ScriptClock(RefCell::new(samples.into_iter().collect())),
    )
}

impl LocalClock for ScriptClock {
    fn sample(&self) -> Result<ClockSample, ObservationError> {
        self.0
            .borrow_mut()
            .pop_front()
            .expect("unexpected extra clock read")
    }
}

fn known(field: Field) -> u64 {
    match field.value {
        Quantity::Known(n) => n,
        Quantity::Unknown(reason) => panic!("expected known {:?}: {:?}", field.semantics, reason),
    }
}

fn all_authority_unknown(s: &Snapshot) {
    for (group, semantics) in [
        (&s.authorized, Semantics::OwnerAuthorized),
        (&s.reservable, Semantics::Reservable),
    ] {
        for f in [
            group.cpu,
            group.ram,
            group.accelerator,
            group.accelerator_memory,
            group.storage,
            group.network,
        ] {
            assert_eq!(
                f.value,
                Quantity::Unknown(UnknownReason::AuthorityNotIntegrated)
            );
            assert_eq!(f.source, Source::None);
            assert_eq!(f.semantics, semantics);
        }
    }
}

#[test]
fn known_zero_unknown_and_metadata_remain_distinct() {
    let s = Observed::sample(&MockSource {
        free: Ok(0),
        active: Ok(0),
        ..Default::default()
    });
    assert_eq!(s.ram_free_proxy.value, Quantity::Known(0));
    assert_eq!(s.ram_free_pages.value, Quantity::Known(0));
    assert_eq!(s.cpu_active.value, Quantity::Known(0));
    assert_eq!(
        s.ram_available_exact.value,
        Quantity::Unknown(UnknownReason::NoExactAvailabilitySource)
    );
    assert_eq!(
        s.cpu_nominal,
        Field::new(
            Quantity::Known(8000),
            Unit::Millicores,
            Source::LogicalCpuTimes1000,
            Semantics::NominalLogicalCapacity
        )
    );
    assert_eq!(s.ram_free_proxy.unit, Unit::Bytes);
    assert_eq!(s.ram_free_proxy.source, Source::HostVmInfo64TimesHwPagesize);
    assert_eq!(s.ram_free_proxy.semantics, Semantics::FreeBytesProxy);
    for field in [
        s.accelerators,
        s.accelerator_dedicated_bytes,
        s.accelerator_shared_bytes,
        s.network_throughput,
    ] {
        assert_eq!(field.value, Quantity::Unknown(UnknownReason::NotMeasured));
    }
    for field in [s.filesystem_total, s.filesystem_available] {
        assert_eq!(
            field.value,
            Quantity::Unknown(UnknownReason::NoValidatedFilesystem)
        );
    }
    let mut o = scripted([stamp(100, 1), stamp(101, 2)]);
    all_authority_unknown(o.refresh().unwrap());
}

#[test]
fn unavailable_invalid_and_inconsistent_values_fail_closed() {
    use UnknownReason as R;
    let s = Observed::sample(&MockSource {
        logical: Err(R::OsUnavailable),
        total: Err(R::OsUnavailable),
        page: Ok(0),
        ..Default::default()
    });
    assert_eq!(s.cpu_logical.value, Quantity::Unknown(R::OsUnavailable));
    assert_eq!(s.cpu_nominal.value, Quantity::Unknown(R::OsUnavailable));
    assert_eq!(s.ram_page_size.value, Quantity::Unknown(R::InvalidOsValue));
    assert_eq!(
        s.ram_free_proxy.value,
        Quantity::Unknown(R::DependencyUnavailable)
    );
    let s = Observed::sample(&MockSource {
        physical: Ok(9),
        ..Default::default()
    });
    for f in [s.cpu_logical, s.cpu_physical, s.cpu_active, s.cpu_nominal] {
        assert_eq!(f.value, Quantity::Unknown(R::Inconsistent));
    }
    let s = Observed::sample(&MockSource {
        active: Ok(9),
        ..Default::default()
    });
    assert_eq!(s.cpu_nominal.value, Quantity::Unknown(R::Inconsistent));
    let s = Observed::sample(&MockSource {
        logical: Ok(0),
        physical: Ok(0),
        page: Ok(3),
        total: Ok(0),
        ..Default::default()
    });
    for f in [s.cpu_logical, s.cpu_physical, s.ram_page_size, s.ram_total] {
        assert_eq!(f.value, Quantity::Unknown(R::InvalidOsValue));
    }
    let s = Observed::sample(&MockSource {
        free: Ok(1_000_000_000),
        ..Default::default()
    });
    assert_eq!(s.ram_free_proxy.value, Quantity::Unknown(R::Inconsistent));
    let s = Observed::sample(&MockSource {
        free: Err(R::OsUnavailable),
        ..Default::default()
    });
    assert_eq!(s.ram_free_proxy.value, Quantity::Unknown(R::OsUnavailable));
}

#[test]
fn arithmetic_is_checked_not_clamped_or_wrapped() {
    let s = Observed::sample(&MockSource {
        logical: Ok(u64::MAX),
        free: Ok(u64::MAX),
        ..Default::default()
    });
    assert_eq!(
        s.cpu_nominal.value,
        Quantity::Unknown(UnknownReason::Overflow)
    );
    assert_eq!(
        s.ram_free_proxy.value,
        Quantity::Unknown(UnknownReason::Overflow)
    );
    let s = Observed::sample(&MockSource {
        free: Ok(10),
        ..Default::default()
    });
    assert_eq!(known(s.ram_free_proxy), 163_840);
}

#[test]
fn exclusive_expiry_without_cached_renewal() {
    let mut o = scripted([
        stamp(1000, 50),
        stamp(1001, 51),
        stamp(5999, 5049),
        stamp(6000, 5049),
        stamp(7000, 6000),
        stamp(7001, 6001),
    ]);
    let s = o.refresh().unwrap();
    assert_eq!(s.version, 1);
    assert_eq!(s.started.utc_ms, 1000);
    assert_eq!(s.finished.utc_ms, 1001);
    assert_eq!(s.expires_utc_ms, 6000);
    assert_eq!(o.current().unwrap().unwrap().expires_utc_ms, 6000);
    assert!(o.current().unwrap().is_none());
    let s = o.refresh().unwrap();
    assert_eq!(s.expires_utc_ms, 12000);
    let mut o = scripted([stamp(100, 0), stamp(101, 1), stamp(102, 5000)]);
    o.refresh().unwrap();
    assert!(o.current().unwrap().is_none()); // monotonic expiry despite UTC lag
}

#[test]
fn backward_clock_and_clock_errors_poison_observer() {
    for second in [
        stamp(99, 2),
        stamp(102, 0),
        Err(ObservationError::ClockUnavailable),
    ] {
        let mut o = scripted([stamp(100, 0), stamp(101, 1), second]);
        o.refresh().unwrap();
        let err = o.current().unwrap_err();
        assert!(matches!(
            err,
            ObservationError::ClockRegressed | ObservationError::ClockUnavailable
        ));
        assert!(o.latest.is_none());
        assert_eq!(o.refresh().unwrap_err(), err);
        assert_eq!(o.current().unwrap_err(), err);
    }
    let mut o = scripted([stamp(100, 10), stamp(99, 11)]);
    assert_eq!(o.refresh().unwrap_err(), ObservationError::ClockRegressed);
    assert!(o.latest.is_none());
}

#[test]
fn expired_collection_and_failed_refresh_cannot_reuse_previous_sample() {
    let mut o = scripted([
        stamp(100, 0),
        stamp(101, 1),
        stamp(200, 100),
        stamp(5200, 101),
        stamp(5201, 102),
    ]);
    o.refresh().unwrap();
    assert_eq!(o.refresh().unwrap_err(), ObservationError::Expired);
    assert!(o.current().unwrap().is_none());
    let mut o = scripted([stamp(u64::MAX - 1, 0), stamp(u64::MAX, 1)]);
    assert_eq!(o.refresh().unwrap_err(), ObservationError::Overflow);
    assert!(o.latest.is_none());
    let mut o = scripted([
        Ok(ClockSample {
            utc_ms: 1,
            monotonic: Duration::MAX,
        }),
        Ok(ClockSample {
            utc_ms: 2,
            monotonic: Duration::MAX,
        }),
    ]);
    assert_eq!(o.refresh().unwrap_err(), ObservationError::Overflow);
    assert!(o.latest.is_none());
    let mut fresh = scripted([stamp(100, 0)]);
    assert!(fresh.current().unwrap().is_none()); // new instance has no stored snapshot
}

fn output(program: &str, args: &[&str]) -> String {
    let out = Command::new(program)
        .args(args)
        .output()
        .expect("independent OS tool");
    assert!(out.status.success(), "OS comparison tool failed");
    String::from_utf8(out.stdout).expect("numeric OS output")
}

fn sysctl(key: &str) -> u64 {
    output("/usr/sbin/sysctl", &["-n", key])
        .trim()
        .parse()
        .expect("numeric sysctl")
}

fn vm_stat() -> (u64, u64) {
    let out = output("/usr/bin/vm_stat", &[]);
    let first = out.lines().next().expect("vm_stat page size");
    let size: u64 = first
        .split("page size of ")
        .nth(1)
        .expect("page size")
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let pages: u64 = out
        .lines()
        .find_map(|line| line.strip_prefix("Pages free:"))
        .expect("free count")
        .trim()
        .trim_end_matches('.')
        .parse()
        .unwrap();
    (size, pages)
}

#[test]
fn actual_native_pilot_against_independent_os_tools() {
    let before = vm_stat();
    let mut observer = Observer::native();
    let s = observer.refresh().expect("native observation and clock");
    let after = vm_stat();
    let logical = sysctl("hw.logicalcpu");
    let physical = sysctl("hw.physicalcpu");
    let active = sysctl("hw.activecpu");
    let total = sysctl("hw.memsize");
    let page = sysctl("hw.pagesize");
    assert_eq!(known(s.observed.cpu_logical), logical);
    assert_eq!(known(s.observed.cpu_physical), physical);
    assert_eq!(known(s.observed.cpu_active), active);
    assert_eq!(
        known(s.observed.cpu_nominal),
        logical.checked_mul(1000).unwrap()
    );
    assert_eq!(known(s.observed.ram_total), total);
    assert_eq!(known(s.observed.ram_page_size), page);
    assert_eq!(before.0, page);
    assert_eq!(after.0, page);
    let native_pages = known(s.observed.ram_free_pages);
    let native_bytes = known(s.observed.ram_free_proxy);
    assert_eq!(native_bytes, native_pages.checked_mul(page).unwrap());
    assert!(native_bytes <= total);
    for observed in [before.1, after.1] {
        assert!(observed.checked_mul(page).unwrap() <= total);
    }
    // Free memory changes while commands run. Independent samples are
    // printed, not asserted equal nor interpreted as a reservable amount.
    println!("OS comparison logical={logical} physical={physical} active={active} nominal_m={} total_bytes={total} page_bytes={page} free_pages_before={} native={native_pages} after={} free_bytes_proxy={native_bytes}", known(s.observed.cpu_nominal), before.1, after.1);
    all_authority_unknown(s);
    assert_eq!(
        s.observed.ram_available_exact.value,
        Quantity::Unknown(UnknownReason::NoExactAvailabilitySource)
    );
    assert_eq!(
        s.observed.accelerators.value,
        Quantity::Unknown(UnknownReason::NotMeasured)
    );
    assert_eq!(
        s.observed.filesystem_available.value,
        Quantity::Unknown(UnknownReason::NoValidatedFilesystem)
    );
    assert_eq!(
        s.observed.network_throughput.value,
        Quantity::Unknown(UnknownReason::NotMeasured)
    );
}
