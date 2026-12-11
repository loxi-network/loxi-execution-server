# LOXI-74 E5a — native observation V1

Scope: [ADR-0003-A-E5](ADR-0003-A-E5.md), exact approved E2 base.
This is an internal macOS observation module, not a service, inventory
authority, reservation interface, or deployed feature. The daemon does
not invoke it yet. E5b requires its own reviewed ADR and will connect a
later authenticated consumer to the approved E2 host/store/atom identity.
No new identity, IPC frame/opcode/scope, credential, persisted state,
Core/SDK projection, offer, registration, or runner is introduced.
All E1/E2 wire, custody and test files are unchanged.

## Sources and meanings

The fixed-size native boundary uses only the existing pinned libc and
the standard library. It reads fixed sysctl keys into exact-size native
scalars, rejects errors/length mismatch/negative signed values, and never
sets an OS value. Mach host_statistics64(HOST_VM_INFO64) reads free_count
from the checked returned prefix of the bounded vm_statistics64 POD
buffer; the host send right is released on success or failure. These
are synchronous local kernel queries, not external commands or network
requests. They have a fixed operation count and bounded buffers, but no
guaranteed kernel-call deadline; an overlong completed collection is
discarded. No sensor, serial, hardware UUID, IP, MAC, hostname or raw
system report is collected.

| Field | Source | Unit and meaning |
|---|---|---|
| cpu_logical | hw.logicalcpu | Logical threads, positive count |
| cpu_physical | hw.physicalcpu | Physical cores, positive count |
| cpu_active | hw.activecpu | Active logical CPUs, not idle count |
| cpu_nominal | logical count x 1000 | Nominal millicores, not a performance score or guaranteed share |
| ram_total | hw.memsize | Physical RAM bytes |
| ram_page_size | hw.pagesize | Positive power-of-two page size in bytes, queried independently |
| ram_free_pages | host_statistics64 / HOST_VM_INFO64 | Point-in-time free pages, including speculative pages as documented by Darwin |
| ram_free_proxy | free_count x page size | Free-byte proxy, not exact available or assignable RAM |
| ram_available_exact | none | Unknown(NoExactAvailabilitySource) |
| accelerators, accelerator_dedicated_bytes, accelerator_shared_bytes | none | Unknown(NotMeasured); no count or VRAM defaults |
| filesystem_total, filesystem_available | none | Unknown(NoValidatedFilesystem); no path accepted or custody FD accessed in E5a |
| network_throughput | none | Unknown(NotMeasured); no traffic, link-speed extrapolation or offer |

The sample is an interval of local queries, not an atomic hardware
measurement. Inconsistent CPU counts (physical or active exceeds logical)
invalidate all CPU observations and the derived nominal capacity.
Derived quantities use checked multiplication. Free-byte derivation
requires the page size and physical total, rejects an impossible bound
or incompatible page granularity, and never adds inactive, compressed,
purgeable, speculative or swap counters to free_count. A genuine measured
zero (e.g. free pages) is Known(0), not Unknown. Physical total/count
zero is invalid. If an underlying source is missing, no invented value
or cached fallback substitutes for it.

Storage could later use fstatfs on the existing validated E2 root FD,
with checked available blocks and shared filesystem semantics, not
physical device size or a quota. That wiring is deliberately absent.
Metal runtime enumeration and memory measurements have not been
validated in this implementation; even a future Metal recommended
working-set size is not dedicated VRAM or global free memory. Network
throughput is unknown, not zero or link rate. Other OSes are unsupported.

## Typed interface and local validity

The private Rust module exposes Observer::native, refresh and current
within the crate only; it has no wire codec or persistence. Snapshot V1
has a fixed number of Fields, each Quantity::Known(u64) or
Quantity::Unknown(reason), typed Unit, Source and Semantics. Physical
counts/totals and dynamic observations are explicit; the separate
authorized and reservable ResourceQuantities groups carry only
Unknown(AuthorityNotIntegrated), not derived estimates. No successful
snapshot means that any resource is free, authorized or suitable for a
particular workload. No profiles/capabilities are inferred.

A fresh collection samples local UTC milliseconds and process-local
monotonic time before and after OS reads. A fixed 5000 ms local
observation TTL is measured from the start, with exclusive expiry on
either clock; this is not a future network/auth policy. Reading current
never extends it; only a new successful refresh makes a new snapshot.
A failed refresh discards the previous observation. UTC regressions at
millisecond resolution, monotonic regressions or clock sampling errors
discard state and latch a fault for this observer. Checked expiry
arithmetic rejects overflow. Observer state is memory-only; new process
or observer starts with no snapshot. The clocks are not independently
attested and do not establish cross-process time continuity. Use one
observer in a future authorized host integration, and revalidate at
effect edges rather than treating a borrowed sample as a durable permit.

The current inventory overlay introduces explicit authenticated per-app
read access, owner policy and identity/custody checks before any
projection. It must not change the atom or clear holds because hardware
readings or their TTL changed. Core ResourceAmount rejects zero;
ResourceInventory requires nonempty, canonical exact slices, and
ResourceClaim rejects overlapping slices. CPU and RAM sharing the one
host-wide E2 atom cannot appear together in a current Core claim.
Do not split atoms or silently substitute a CPU-only profile. LOXI-69
compound claim integration remains an ADR decision; LOXI-72/52
registration/transport and LOXI-54 real integration remain pending.

## Reproduce on the macOS pilot

Use the installed Rust/Cargo stable 1.88 binaries directly, the approved
shared offline cache and a bounded ignored target in this checkout.
No rustup sync, version alias, download, or cache copy.

```sh
B="$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin"
export PATH="$B:$PATH" RUSTC="$B/rustc" RUSTDOC="$B/rustdoc"
export CARGO_HOME="$(cd ../loxi-orchestrator-contract/target/c2-contract/cargo-home && pwd)"
export CARGO_TARGET_DIR="$PWD/target/node-duration"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
"$B/rustc" --version
"$B/cargo" --version
"$B/cargo" fmt --all -- --check
"$B/cargo" check --all-targets --offline --locked -j1
"$B/cargo" test --offline --locked -j1 -- --test-threads=1 --nocapture
```

The observation test compares actual native reads with independent
/usr/sbin/sysctl and /usr/bin/vm_stat commands; those subprocesses are
test-only. Static CPU counts, RAM total and page size are checked
against the tools, and dynamic free pages sampled before/after the
native read are printed rather than asserted equal. One real sample:
8 logical, 8 physical, 8 active; 8000 nominal millicores;
17179869184 RAM bytes; 16384-byte pages; vm_stat 5027 free pages before,
native 5637, vm_stat 5024 after; native free proxy 92356608 bytes.
The differing free readings are expected for non-atomic samples on a
running machine; none is a reservation. Fault tests use injected
readings/clocks only to exercise zero, unknown, inconsistency, overflow,
expiry and regression, never as hardware evidence. The real-process
E1/E2 and SIGKILL regression objectives are retained under the current
single protocol.

E5a is not completion of LOXI-74/49, does not validate E4 integration,
and does not claim remote hardware attestation, independent clock,
process isolation or compatibility beyond the native pilot.
