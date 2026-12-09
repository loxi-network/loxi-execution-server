//! Local observations, never a permit or a Core inventory.
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::observation_native::NativeSource;

pub(crate) const LOCAL_TTL_MS: u64 = 5_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UnknownReason {
    OsUnavailable,
    InvalidOsValue,
    Overflow,
    Inconsistent,
    DependencyUnavailable,
    NoValidatedFilesystem,
    NotMeasured,
    NoExactAvailabilitySource,
    AuthorityNotIntegrated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Quantity {
    Known(u64),
    Unknown(UnknownReason),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Source {
    HwLogicalCpu,
    HwPhysicalCpu,
    HwActiveCpu,
    LogicalCpuTimes1000,
    HwMemsize,
    HwPagesize,
    HostVmInfo64,
    HostVmInfo64TimesHwPagesize,
    None,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Unit {
    LogicalThreads,
    PhysicalCores,
    Millicores,
    Pages,
    Bytes,
    Devices,
    BitsPerSecond,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Semantics {
    LogicalCount,
    PhysicalCount,
    ActiveLogicalCount,
    NominalLogicalCapacity,
    PhysicalRamTotal,
    PageSize,
    FreePagesIncludingSpeculative,
    FreeBytesProxy,
    ExactAvailableRam,
    AcceleratorCount,
    DedicatedAcceleratorMemory,
    SharedAcceleratorMemory,
    FilesystemTotal,
    FilesystemAvailable,
    NetworkThroughput,
    OwnerAuthorized,
    Reservable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Field {
    pub(crate) value: Quantity,
    pub(crate) unit: Unit,
    pub(crate) source: Source,
    pub(crate) semantics: Semantics,
}

impl Field {
    fn new(value: Quantity, unit: Unit, source: Source, semantics: Semantics) -> Self {
        Self {
            value,
            unit,
            source,
            semantics,
        }
    }
    fn unknown(reason: UnknownReason, unit: Unit, semantics: Semantics) -> Self {
        Self::new(Quantity::Unknown(reason), unit, Source::None, semantics)
    }
}

type Reading = Result<u64, UnknownReason>;

pub(crate) trait HardwareSource {
    fn logical_cpu(&self) -> Reading;
    fn physical_cpu(&self) -> Reading;
    fn active_cpu(&self) -> Reading;
    fn ram_total(&self) -> Reading;
    fn page_size(&self) -> Reading;
    fn free_pages(&self) -> Reading;
}

fn positive(value: Reading) -> Reading {
    value.and_then(|v| {
        if v > 0 {
            Ok(v)
        } else {
            Err(UnknownReason::InvalidOsValue)
        }
    })
}

fn value(reading: Reading) -> Quantity {
    match reading {
        Ok(n) => Quantity::Known(n),
        Err(reason) => Quantity::Unknown(reason),
    }
}

fn field(reading: Reading, unit: Unit, source: Source, semantics: Semantics) -> Field {
    Field::new(value(reading), unit, source, semantics)
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Observed {
    pub(crate) cpu_logical: Field,
    pub(crate) cpu_physical: Field,
    pub(crate) cpu_active: Field,
    pub(crate) cpu_nominal: Field,
    pub(crate) ram_total: Field,
    pub(crate) ram_page_size: Field,
    pub(crate) ram_free_pages: Field,
    pub(crate) ram_free_proxy: Field,
    pub(crate) ram_available_exact: Field,
    pub(crate) accelerators: Field,
    pub(crate) accelerator_dedicated_bytes: Field,
    pub(crate) accelerator_shared_bytes: Field,
    pub(crate) filesystem_total: Field,
    pub(crate) filesystem_available: Field,
    pub(crate) network_throughput: Field,
}

impl Observed {
    fn sample(source: &impl HardwareSource) -> Self {
        use Semantics as S;
        use Unit as U;
        use UnknownReason as R;

        let mut logical = positive(source.logical_cpu());
        let mut physical = positive(source.physical_cpu());
        let mut active = source.active_cpu();
        // No coherent interpretation of contradictory CPU counts. Do not
        // normalize, clamp, or silently repair any of the three fields.
        if matches!((logical, physical), (Ok(l), Ok(p)) if p > l)
            || matches!((logical, active), (Ok(l), Ok(a)) if a > l)
        {
            logical = Err(R::Inconsistent);
            physical = Err(R::Inconsistent);
            active = Err(R::Inconsistent);
        }
        let nominal = logical.and_then(|l| l.checked_mul(1000).ok_or(R::Overflow));

        let total = positive(source.ram_total());
        let page = positive(source.page_size()).and_then(|p| {
            if p.is_power_of_two() {
                Ok(p)
            } else {
                Err(R::InvalidOsValue)
            }
        });
        let pages = source.free_pages();
        let free = match (pages, page, total) {
            (Ok(n), Ok(p), Ok(t)) => n.checked_mul(p).ok_or(R::Overflow).and_then(|b| {
                if b <= t && p <= t && t % p == 0 {
                    Ok(b)
                } else {
                    Err(R::Inconsistent)
                }
            }),
            (Err(reason), _, _) => Err(reason),
            _ => Err(R::DependencyUnavailable),
        };

        Self {
            cpu_logical: field(
                logical,
                U::LogicalThreads,
                Source::HwLogicalCpu,
                S::LogicalCount,
            ),
            cpu_physical: field(
                physical,
                U::PhysicalCores,
                Source::HwPhysicalCpu,
                S::PhysicalCount,
            ),
            cpu_active: field(
                active,
                U::LogicalThreads,
                Source::HwActiveCpu,
                S::ActiveLogicalCount,
            ),
            cpu_nominal: field(
                nominal,
                U::Millicores,
                Source::LogicalCpuTimes1000,
                S::NominalLogicalCapacity,
            ),
            ram_total: field(total, U::Bytes, Source::HwMemsize, S::PhysicalRamTotal),
            ram_page_size: field(page, U::Bytes, Source::HwPagesize, S::PageSize),
            ram_free_pages: field(
                pages,
                U::Pages,
                Source::HostVmInfo64,
                S::FreePagesIncludingSpeculative,
            ),
            ram_free_proxy: field(
                free,
                U::Bytes,
                Source::HostVmInfo64TimesHwPagesize,
                S::FreeBytesProxy,
            ),
            ram_available_exact: Field::unknown(
                R::NoExactAvailabilitySource,
                U::Bytes,
                S::ExactAvailableRam,
            ),
            accelerators: Field::unknown(R::NotMeasured, U::Devices, S::AcceleratorCount),
            accelerator_dedicated_bytes: Field::unknown(
                R::NotMeasured,
                U::Bytes,
                S::DedicatedAcceleratorMemory,
            ),
            accelerator_shared_bytes: Field::unknown(
                R::NotMeasured,
                U::Bytes,
                S::SharedAcceleratorMemory,
            ),
            filesystem_total: Field::unknown(
                R::NoValidatedFilesystem,
                U::Bytes,
                S::FilesystemTotal,
            ),
            filesystem_available: Field::unknown(
                R::NoValidatedFilesystem,
                U::Bytes,
                S::FilesystemAvailable,
            ),
            network_throughput: Field::unknown(
                R::NotMeasured,
                U::BitsPerSecond,
                S::NetworkThroughput,
            ),
        }
    }
}

/// Intentionally contains no Known value in E5a, even for a known physical
/// observation. Authorization and reservability are distinct absent inputs.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ResourceQuantities {
    pub(crate) cpu: Field,
    pub(crate) ram: Field,
    pub(crate) accelerator: Field,
    pub(crate) accelerator_memory: Field,
    pub(crate) storage: Field,
    pub(crate) network: Field,
}

impl ResourceQuantities {
    fn absent(semantics: Semantics) -> Self {
        let f = |unit| Field::unknown(UnknownReason::AuthorityNotIntegrated, unit, semantics);
        Self {
            cpu: f(Unit::Millicores),
            ram: f(Unit::Bytes),
            accelerator: f(Unit::Devices),
            accelerator_memory: f(Unit::Bytes),
            storage: f(Unit::Bytes),
            network: f(Unit::BitsPerSecond),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClockSample {
    pub(crate) utc_ms: u64,
    pub(crate) monotonic: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ObservationError {
    ClockUnavailable,
    ClockRegressed,
    Expired,
    Overflow,
}

pub(crate) trait LocalClock {
    fn sample(&self) -> Result<ClockSample, ObservationError>;
}

pub(crate) struct ProcessClock {
    origin: Instant,
}

impl LocalClock for ProcessClock {
    fn sample(&self) -> Result<ClockSample, ObservationError> {
        let utc_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ObservationError::ClockUnavailable)?
            .as_millis()
            .try_into()
            .map_err(|_| ObservationError::Overflow)?;
        let monotonic = Instant::now()
            .checked_duration_since(self.origin)
            .ok_or(ObservationError::ClockRegressed)?;
        Ok(ClockSample { utc_ms, monotonic })
    }
}

/// No serialization, no public constructors or cross-restart identity.
/// The observer owns this data and checks both clocks on every read.
#[derive(Debug)]
pub(crate) struct Snapshot {
    pub(crate) version: u16,
    pub(crate) started: ClockSample,
    pub(crate) finished: ClockSample,
    pub(crate) expires_utc_ms: u64,
    expires_monotonic: Duration,
    pub(crate) observed: Observed,
    pub(crate) authorized: ResourceQuantities,
    pub(crate) reservable: ResourceQuantities,
}

pub(crate) struct Observer<S = NativeSource, C = ProcessClock> {
    source: S,
    clock: C,
    last: Option<ClockSample>,
    latest: Option<Snapshot>,
    clock_fault: Option<ObservationError>,
}

impl Observer<NativeSource, ProcessClock> {
    pub(crate) fn native() -> Self {
        Self::new(
            NativeSource,
            ProcessClock {
                origin: Instant::now(),
            },
        )
    }
}

impl<S: HardwareSource, C: LocalClock> Observer<S, C> {
    fn new(source: S, clock: C) -> Self {
        Self {
            source,
            clock,
            last: None,
            latest: None,
            clock_fault: None,
        }
    }

    fn sample_clock(&mut self) -> Result<ClockSample, ObservationError> {
        if let Some(fault) = self.clock_fault {
            return Err(fault);
        }
        let next = self.clock.sample().and_then(|n| {
            if self
                .last
                .is_some_and(|p| n.utc_ms < p.utc_ms || n.monotonic < p.monotonic)
            {
                Err(ObservationError::ClockRegressed)
            } else {
                Ok(n)
            }
        });
        match next {
            Ok(n) => {
                self.last = Some(n);
                Ok(n)
            }
            Err(fault) => {
                self.latest = None;
                self.clock_fault = Some(fault);
                Err(fault)
            }
        }
    }

    /// Only a new native sample may create a new validity window. Any
    /// failed refresh discards the previous sample, not a stale fallback.
    pub(crate) fn refresh(&mut self) -> Result<&Snapshot, ObservationError> {
        self.latest = None;
        let started = self.sample_clock()?;
        #[cfg(test)]
        crate::inventory::test_pause();
        let observed = Observed::sample(&self.source);
        let finished = self.sample_clock()?;
        let expires_utc_ms = started
            .utc_ms
            .checked_add(LOCAL_TTL_MS)
            .ok_or(ObservationError::Overflow)?;
        let expires_monotonic = started
            .monotonic
            .checked_add(Duration::from_millis(LOCAL_TTL_MS))
            .ok_or(ObservationError::Overflow)?;
        if finished.utc_ms >= expires_utc_ms || finished.monotonic >= expires_monotonic {
            return Err(ObservationError::Expired);
        }
        self.latest = Some(Snapshot {
            version: 1,
            started,
            finished,
            expires_utc_ms,
            expires_monotonic,
            observed,
            authorized: ResourceQuantities::absent(Semantics::OwnerAuthorized),
            reservable: ResourceQuantities::absent(Semantics::Reservable),
        });
        Ok(self.latest.as_ref().unwrap())
    }

    /// A successful read is an observation only, never a detached permit.
    /// It does not renew TTL or mutate custody. Expiry is exclusive.
    pub(crate) fn current(&mut self) -> Result<Option<&Snapshot>, ObservationError> {
        Ok(self.current_with_ttl()?.map(|(s, _)| s))
    }

    pub(crate) fn current_with_ttl(
        &mut self,
    ) -> Result<Option<(&Snapshot, u32)>, ObservationError> {
        let now = self.sample_clock()?;
        if self
            .latest
            .as_ref()
            .is_some_and(|s| now.utc_ms >= s.expires_utc_ms || now.monotonic >= s.expires_monotonic)
        {
            self.latest = None;
        }
        Ok(self.latest.as_ref().map(|s| {
            let utc = s.expires_utc_ms - now.utc_ms;
            let mono = (s.expires_monotonic - now.monotonic).as_millis();
            (s, utc.min(mono as u64) as u32)
        }))
    }
}

#[cfg(test)]
#[path = "../tests/support/observation.rs"]
mod tests;
