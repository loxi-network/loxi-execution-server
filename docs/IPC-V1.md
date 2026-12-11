# Current local IPC contract (C6 / LOXI-75)

The historical E1 security boundary remains (ADR-0001-E1.md), now integrated
with one durable custody store and one observation overlay. No E1-only,
custody-only or inventory-only compatibility modes. Technical wire
discriminator u16=4 rejects previous layouts, not a parallel protocol.

## Bootstrap and lifecycle

The owner starts the daemon with the canonical private 0700 root and
inherited connected Unix stream FD 3. Peer UID, private ownership,
ancestor ACLs, no symlink/hardlink, exclusive server lock, and exact
manifest/state continuity must be checked before socket publication.
FD 3 is close-on-exec. No credentials in argv/env/files/diagnostics.
Request is u16 discriminator, then the mandatory custody configuration
and provider policy frame documented in CUSTODY-V1.md, followed by the
mandatory observation overlay documented in INVENTORY-V1.md (may be
empty). Owner half-closes write; reject malformed/trailing bytes before
root acquisition. Reply: u16 discriminator, nonzero random process
generation [16], count u8, sorted app ID [16] + distinct random capability
[32] entries, admin zero ID, no revoked app. No credential regrant.

## Framing

All integers big endian. u32 length excluding prefix, u16 discriminator,
u8 opcode, u64 sequence, session [16], body. Header 27 bytes; maximum
27+Core MAX_FRAME_BYTES (65536) before body allocation. Responses use
the same discriminator, opcode OR 0x80, echoed sequence and session,
u16 result, typed payload. Absolute 3s frame read/write deadlines,
bounded clients and canonical payload validation; no arbitrary commands,
filesystem paths or network destinations.

| Opcode | Body | Scope/result |
|---|---|---|
| 1 AUTH | app [16] + capability [32], seq=1, zero session | Ok with new connection-local nonzero session and generation [16] |
| 2 START | canonical Core TaskRequest | bit 1; exact owner, ExecutionDisabled, no task execution |
| 3 STATUS | canonical Core LeaseCorrelation | bit 2; exact owner/host, ExecutionDisabled, no execution status proof |
| 4 CANCEL | canonical Core LeaseCorrelation | bit 4; exact owner/host, ExecutionDisabled, no cancellation acknowledgement or release |
| 5 READ_TERMINAL | canonical Core LeaseCorrelation | bit 8; exact owner/host, ExecutionDisabled, no result/cese/receipt |
| 6 REVOKE | nonzero app ID [16] | admin only; durable revoke/quarantine, then Ok |
| 7 SHUTDOWN | empty | admin only; orderly stop, no release |
| 8 CUSTODY_INTENT | original preimages, see custody spec | bit 16; cooperative exclusion only, not role6 or execution admission |
| 9 CUSTODY_STATUS | empty or exact local alias + correlation, see custody spec | bit 32; revision or own local retained state, never proof |
| 10 INVENTORY_READ | empty | explicit overlay entry, see inventory spec |

For AUTH, wrong session/seq/op/body/capability/UID closes; wrong discriminator
returns Version without session. After AUTH each request increments seq by
exactly one (no wrap) and must use that connection's session. Local authority
and durable store are revalidated under the same lock; inventory releases
the lock during bounded measurement and checks again before returning.
An earlier linearized response can arrive after revocation, but no later
operation is authorized. Transport loss is uncertainty, not no effect.
No detached permits, recovery/signing endpoints, or proof from NotFound.

Codes u16: 0 Ok, 1 Unauthorized, 2 Invalid, 3 Version, 4 Replay,
5 ExecutionDisabled, 6 NotFound (local record/app absence only),
8 Stale, 9 Busy, 10 Conflict, 11 Quarantined, 12 Uncertain. Invalid,
Unauthorized, Version, Replay and Uncertain close. Only AUTH Ok,
CUSTODY_INTENT Ok, CUSTODY_STATUS Ok/Quarantined and INVENTORY_READ Ok
carry their typed payload; no credential echo or input echo. An uncertain
store poisons authority and stops service.

No old bootstrap/frame parser, no downgrade, no runtime or positive
Node confirmation. See README for scope and remaining physical gates.
