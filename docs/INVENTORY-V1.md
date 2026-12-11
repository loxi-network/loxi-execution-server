# Authenticated local inventory observation (E5b / current C6)

Scope: [ADR-0003-B-E5](ADR-0003-B-E5.md). One existing Execution
Server, macOS pilot; E1/E2 custody and E5a observation meanings remain
unchanged. No runner, scheduling, offer, remote registration, signed
inventory, WorkerAnnouncement, or SDK runtime. This is not a reservation
authority and does not complete LOXI-74 or LOXI-49.

## Current bootstrap

The single current bootstrap on inherited connected Unix stream FD 3
includes the exact custody configuration and Core ProviderPolicy from
CUSTODY-V1.md, followed by the mandatory overlay (which may be empty):

* u8 overlay schema = 1, u8 entry count 0..16;
* each 35-byte entry, in strictly increasing existing app ID order:
  app ID [16], visibility u8, CPU declaration (tag u8, value u64),
  RAM declaration (tag u8, value u64).
* Declaration tag 0 = absent, value must be zero; tag 1 = explicit
  value including zero. CPU is millicores <= Core MAX_CPU_MILLICORES
  (1,024,000); RAM bytes <= MAX_MEMORY_BYTES (2^50).
* Visibility bits 1 CPU fields/limit, 2 RAM fields/limit, 4 other
  resource fields/limits, 8 existing own identity, 16 aggregate custody.
  All other bits invalid. A cap cannot be declared for a hidden group.
  Entry presence grants InventoryRead; mask zero deliberately permits
  only observation correlation metadata. Missing entry denies access.
  Admin zero ID, unknown IDs, duplicates, unsorted entries, extra or
  missing bytes, noncanonical tags and flags are rejected.
* Owner half-closes write; entire current payload is validated before root
  acquire, provisioning, or socket/capability publication.

The custody prefix and ProviderPolicy are validated and committed as
described in CUSTODY-V1.md. The overlay is immutable for that process,
not written into custody files or app scope bits. It grants only
observation visibility and declares ceilings for display, not actual
resource enforcement or Core provider eligibility; the base policy
commitment binds the immutable local app/host/atom policy. Its own
full SHA-256 digest is bound under the authority lock to the exact
manifest, current app, generation and custody revision. No digest
is returned to applications. Revoked apps never receive credentials.
A changed display overlay requires explicit owner restart, never live
regrant. One current discriminator; previous bootstrap/frame layouts
are rejected, no fallback or negotiation.

## Wire

All integers big endian. Existing length-prefixed frame, peer
authentication, session, generation, request sequence, limits and
deadlines apply. Current opcodes 1..9 are defined in IPC-V1.md; START remains
ExecutionDisabled. InventoryRead opcode 10: empty body,
owner overlay entry required even if app has all E2 scopes. Admin is
not implicitly entitled. Error responses carry no inventory payload.
Wrong version/session/replay/invalid/Unauthorized/Uncertain close the
connection; Busy or Stale may be retried only with a new sequential
request, not replay. All existing codes retain their values.

Success payload schema 1 is exactly 410 bytes (bounded <=1024),
following the existing response header/code. No strings or variable
arrays. Fixed layout, offsets zero-based:

| Offset | Bytes | Meaning |
|---:|---:|---|
| 0 | 2 | schema=1 |
| 2 | 16 | existing local IPC generation |
| 18 | 8 | sample sequence, positive, non-wrapping |
| 26 | 8 | local UTC start ms |
| 34 | 8 | local UTC finish ms |
| 42 | 8 | local UTC expiry ms (start + 5000) |
| 50 | 4 | remaining local TTL ms, min of UTC and monotonic at gate |
| 54 | 1 | requesting app visibility mask |
| 55 | 16 | declared host, or all zero when hidden |
| 71 | 16 | declared store, or all zero when hidden |
| 87 | 16 | conservative atom, or all zero when hidden |
| 103 | 16 | requesting app's own alias, or all zero when hidden |
| 119 | 1 | aggregate custody: 0 redacted, 1 no intent, 2 local retained intent, 3 quarantined |
| 120 | 8 | custody revision, zero if redacted |
| 128 | 210 | 15 observation rows, 14 bytes each |
| 338 | 72 | 6 resource declaration rows, 12 bytes each |

Observation row: field ID u8, tag u8, unit u8, source u8, semantics
u8, reason u8, value u64. Tag 0=redacted (all remaining bytes zero),
1=Known(value), reason=0, 2=Unknown(reason), value=0. Known(0) is not
redacted or unknown. IDs and semantics are fixed:

| ID / semantics | Field | Unit | Source | Visibility |
|---:|---|---:|---:|---:|
| 1 | logical threads | 1 | 1 | 1 |
| 2 | physical cores | 2 | 2 | 1 |
| 3 | active logical count | 1 | 3 | 1 |
| 4 | nominal CPU | 3 | 4 | 1 |
| 5 | physical RAM | 5 | 5 | 2 |
| 6 | page size | 5 | 6 | 2 |
| 7 | free pages including speculative | 4 | 7 | 2 |
| 8 | free bytes proxy | 5 | 8 | 2 |
| 9 | exact available RAM | 5 | 9 | 2 |
| 10 | accelerator count | 6 | 9 | 4 |
| 11 | dedicated accelerator memory | 5 | 9 | 4 |
| 12 | shared accelerator memory | 5 | 9 | 4 |
| 13 | filesystem total | 5 | 9 | 4 |
| 14 | filesystem available | 5 | 9 | 4 |
| 15 | network throughput | 7 | 9 | 4 |

Unit codes: 1 logical threads, 2 physical cores, 3 millicores,
4 pages, 5 bytes, 6 devices, 7 bits/s.
Source codes: 1 hw.logicalcpu, 2 hw.physicalcpu, 3 hw.activecpu,
4 logical count x1000, 5 hw.memsize, 6 hw.pagesize,
7 HOST_VM_INFO64, 8 free pages x page size, 9 no source.
Unknown reason codes: 1 OS unavailable, 2 invalid OS value,
3 overflow, 4 inconsistent, 5 dependency unavailable,
6 no validated filesystem, 7 not measured,
8 no exact availability source, 9 authority not integrated.
Semantics 16 owner authorized / 17 reservable are reserved typed
E5a meanings, not emitted as observation rows. Hidden source, units,
semantics, reason and value are zeroed together.

Declaration row: resource kind u8 (1 CPU, 2 RAM, 3 accelerator,
4 accelerator memory, 5 storage, 6 network), declaration tag u8
(0 redacted, 1 absent, 2 explicit), eligibility reason u8, declared
value u64, reservable tag u8. Redacted rows have all bytes after kind
zero; absent has value zero; explicit zero is not absence. Reason:
1 no owner declaration, 2 explicitly disabled, 3 observed ceiling
unknown, 4 declared cap exceeds observed ceiling (not clamped),
5 within observed physical ceiling, **still no reservation authority**.
Reservable tag 0 redacted or 2 Unknown(AuthorityNotIntegrated); no
numeric reservable amount exists in schema 1. Kind units follow Core
(CPU millicores, RAM/memory/storage bytes, accelerator devices,
network bits/s); no cap for kinds 3..6 in this candidate.
The declared ceiling is consented policy, not OS-enforced availability,
not an offer, and not executable authorization. In particular nominal
CPU is not performance, physical RAM is not exact available RAM, and
free atom is not a Grid Idle observation. Aggregate hold state is
independent of measurements; no reading/expiry/revoke can release it.
GPU/storage/network remain explicitly unknown per E5a.

## Concurrency and privacy

One process-local observer, shared by all clients. Initial authority
gate verifies live app/session/generation, request sequence, strict
version/body, store continuity and overlay membership. Capture internal
binding and custody revision; consume the sequence once. Drop authority
lock before trying sampler lock. Busy if contended; no new unbounded
queue. Use fresh E5a sample or current unexpired sample without renewal.
While holding sampler lock, reacquire authority (only nested order).
Verify current session/generation/overlay/app, revoke, exact manifest,
custody revision and disk continuity; check both clocks and absolute
request deadline (from start of frame read). Stale/Busy/Unauthorized/
Uncertain carry no payload. Poisoned store stops service. Encode under
final gate, write outside authority with existing bounded I/O. Kernel
queries are fixed-count/bounded-memory but not hard-deadline
interruptible; never claim shutdown completion if such a query hangs.
The gate rejects an overlong completed query. Restart has empty
observer and new generation; clock regression/error latches fault.

An earlier linearized response can arrive after revoke/expiry, as in
E1. Clients must treat expiry as observation metadata, never as a
detached permit, future availability or trusted remote clock.
Local generation/sequence/timing and contention/Stale may expose
coarse shared activity; no promise of eliminating these side channels
under cooperative honest-owner threat model. Only aggregate consent
exposes exact custody revision/hold category; no other app IDs,
job/intent, credential, overlay digest, path, sensor or raw report.
Identity consent only reveals own alias and existing shared declared IDs.
Policy is neither independent attestation nor protection against
malicious owner, arbitrary same-UID access or coherent rollback.

## Verification

See README.md for the current exact pins and one-checkout offline
validation commands. No cache copying or downloads. Existing real
daemon/client process tests are adapted to the current scheme and
preserve observation, privacy/redaction, owner declarations, dual-clock
freshness, contention, revocation/restart and corruption objectives.
The private test-only pause remains absent from production. Local
aggregate custody state and revision are from the same journal, not
a Core NodeSnapshot or real N projection. No positive reservable
quantity or signed inventory/announcement is emitted. Core can now
represent compound pools/axes and duration terms structurally; the
actual safe mapping, enforceability and registration authorities
remain LOXI-49/68/74/51/72/52. No physical closure from fixture or
observation tests.
