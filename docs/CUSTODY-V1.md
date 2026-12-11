# Current local custody and original preimages (C6 / LOXI-75)

Historical approved E2 boundary: ADR-0002-E2.md. The sole durable store
retains conservative cooperative host-wide exclusion. The current Core
and Worker SDK structural contracts replace the old opaque job/intent
record. A local intent is **not** a positive Grid/Node admission or
authenticated physical N ledger. Core G remains Grid-owned; no Node
claim/report is synthesized from this store. No execution or release.

## Authority and configuration

One trusted owner, one canonical private root per host. The owner
positively verifies a genuinely virgin/drained host before first
provisioning. Stable nonzero provision/store/host/atom IDs are declared,
not attested. All aliases share the same conservative host-wide atom;
no disjointness, capacity, enforceable axes, or physical isolation is
inferred. No other-root/external-process, malicious same-UID, privileged
or deliberate rollback guarantee. SHA-256 detects corruption, not
independent antirollback.

FD3 custody configuration after the current IPC discriminator (all BE):

- mode u8: 1 explicit virgin (root must be empty), 2 exact open-existing;
- provision [16], store [16], host [16], atom [16], generation u64
  nonzero; provision != store, host != atom;
- app count u8 1..16, then strictly increasing nonzero app IDs [16],
  exact canonical Core Owner (42 bytes: full authority/kind/subject,
  not a bare owner subject), nonzero alias [16], nonzero scope mask
  subset 0x3f, 75 bytes per entry;
- u32 length + exact canonical Core ProviderPolicy (1..65536 bytes);
- mandatory observation overlay (separate display consent).

ProviderPolicy.host and generation must match the local declared host
and generation. base_policy_digest is SHA-256 of the exact base bytes
from provision through the last app scope (excludes mode, discriminator,
provider frame and display-only overlay). The trusted local bootstrap
consents to these bytes, not to an authenticated remote provider
identity. Rules are Core's exact canonical operation/module/profile/
executor, resources, permissions, guarantees, duration and continuation.
They do not establish actual eligibility. Immutable base and provider
bytes are bound into the durable manifest, checked at open-existing.
Changed policy requires a reviewed decision; no implicit regrant, reset
or migration. Observation visibility may change on owner restart as
display consent only, never as execution authorization.

## Local retention IPC (not Grid confirmation)

CUSTODY_INTENT (opcode 8) body: expected revision u64, own alias [16],
then nine consecutive frames, each u32 length + current canonical Core
bytes, total body <=65536:

1. TaskRequest
2. SignedOwnerGrant
3. SignedAdmission
4. Hold
5. SignedControl of role5 ConfirmRequest
6. ProfileIdentity
7. Manifest
8. ExecutorDescriptor
9. SignedControl of role3 ExecutionAuthorization

The owner-authorized local custody scope may retain one such original
pending intent. Local app and alias are derived from the IPC session and
immutable policy, full Core owner must match. Each frame is strict
decode/re-encode, bounded; no trailing frames. The existing Worker SDK
InvocationHistory validates exact original task/grant/admission/hold/
role5 structural preimages with no confirmation, dispatch, start,
barrier or settlement. Core ProviderPolicy.bind, effective_guarantees,
descriptor/profile, authorization/claim and exact digest/time relationships
validate the local policy-related selection subset at original role5
issuance, including authorization bounds contained in the exact profile
bounds. The original dispatch deadline must be within the original
grant/task/admission and supplied role3/descriptor/guarantee windows.
The original role5 wrapper expires at or before that deadline; a
narrower wrapper expiry is not extended to the dispatch deadline at a
future authorization gate. DurationTerms Some and None are distinct from the start window;
estimate is not a cap, mode is exact, no clamp/refresh/fallback.

This is not full Admission.bind (no authenticated original G, registry,
offer/provision/report/observation evidence) and no cryptographic
verification of supplied wrappers, membership, actual executor
guarantees or physical mapping is claimed. These are untrusted
structural preimages retained under local consent only. Even an expired
original may be retained conservatively; the record can never authorize
start or release. No current Grid/N or scope authentication is inferred
from the original timestamps. A future actual Node gate must independently
authenticate all required preimages/authority and enforce live UTC/mono
at the actual first-effect edge. No role6/13/14 generation or acceptance,
opaque permit, positive no-effect/cese, settlement, result or data
mediation is implemented in this scope.

CAS requires both outer expected revision and original placement
expected_custody_rev equal current revision. Ok + committed revision u64
means only local cooperative exclusion was durably retained. Reuse of
task key, invocation or lease key conflicts; otherwise any existing
intent (even another domain/fence) is Busy. No second row while held,
no highwater reset, no release path. This is stricter than a future
multi-resource physical ledger, and never creates a second G or N.
CUSTODY_STATUS (opcode 9) empty returns revision only; exact alias [16]
+ length-framed canonical LeaseCorrelation returns Ok or Quarantined
+ revision for the same app and exact retained correlation. Unknown or
foreign own record returns NotFound/Unauthorized without proof or
payload. START/control/terminal remain disabled; no status absence,
timeout, revocation, cancellation, expired deadline, reboot or result
can supply cese/no-effect or release. No admin force unlock.

## Durable layout and recovery

Single bounded format, max Core MAX_FRAME_BYTES + 8192 per file. Root
has server.lock (0600 marker LOXI-NODE-LOCK), custody.manifest,
custody.state, transient custody.pending (0600). Earlier discriminators
reject without reading as current, conversion or erasure. Virgin requires
empty root and create-new lock; existing requires exact marker/identity
and files. Missing/ambiguous/pending/corrupt state refuses service.
No automatic stale socket unlink. Manifest: LXCNMAN1 magic, exact base
policy and provider frame, root and lock dev/inode (four u64), UID u32,
SHA-256 of preceding bytes. State: LXCNSTA1 magic, SHA-256 of sealed
manifest, revision u64, revoked mask u16, tag u8 (0 empty, 1 retained,
2 quarantined). If nonempty: app [16], alias [16], nine exact canonical
frames above, original daemon OS boot UUID [16], PID u32, UID u32,
start sec/usec u64 each. SHA-256 of preceding bytes. Exact canonical
decode/re-encode and reachable revision/owner/policy checks; retain
original bytes on every transition. No terminal discriminator or
migration. OS boot UUID/PID/start of daemon from native sources;
this is not runner identity or cese evidence.

Single serialization with IPC authorization: validate exact disk head,
manifest/file/root/lock identities and absence of pending, checked
revision, create-new/no-follow pending, write bounded bytes, sync file
and directory, validate previous head, atomic same-directory rename,
sync directory, exact readback, only then publish memory and ACK.
Any uncertainty poisons authority. Restart with intact state quarantines
every retained nonterminal intent before publication, keeps revoked
apps excluded and original preimages. Revocation serialized and persisted,
quarantines own retained intent without freeing it. No reset/retry/
roll-forward/settlement. Genuine process exit is not positive proof
of execution cessation. Actual process-crash tests do not prove
physical power-loss durability.

## Scope

C6 verifies current structural identity, exact preimages, local policy
and immutable duration/deadline terms, real cooperative custody,
IPC/restart and observation. LOXI-49/68/74 still require actual
single Node custody integration, enforceable resource mapping, actual
supervisor and time/continuity, role6/13/14, one-use gate, positive cese/
no-effect and exact settlement; LOXI-51/72/52 actual registry/keys/
freshness/control transport and mediated data/result authority.
No NodeIntegration implementation is enabled until those facts exist.
