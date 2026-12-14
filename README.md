# loxi-execution-server
Domain-neutral native Loxi Execution Server — C6 contractual alignment (LOXI-75).

One private macOS daemon, one authenticated Unix IPC protocol, one durable
custody store. The existing E1 IPC, E2 cooperative host-wide exclusion and
E5 observation boundaries remain, adapted to the current Core and Worker SDK.
There is no runtime, launch permit, signed Node confirmation or release path.
**START remains ExecutionDisabled; reservable capacity is Unknown.**

- [Current IPC and bootstrap](docs/IPC-V1.md)
- [Current custody and exact preimages](docs/CUSTODY-V1.md)
- [Native observation](docs/OBSERVATION-V1.md)
- [Authenticated inventory projection](docs/INVENTORY-V1.md)

The ADR-0001/0002/0003-A/0003-B files retain the historical approved pilot
evidence. For the current contract the normative LOXI-75 duration ADR and
technical corrections/residuals, revocation clarification, R4 and compatible
R3 clauses, and the owner's preproduction/incremental policies prevail.
There are no legacy operational modes or journal conversions.

## Contract and authority

Core is pinned to `2a3c70f922e6e23b1352fc591cf28d41969c605f` (tree
`149b3088908c91c746115c21d6c8be3bf450462c`). Worker SDK is pinned to
`200b30de6326b3473052541a1fb2769845d1139a` (tree
`93aecd12e29021c49be1c00b21b3e05c08d0afc5`) specifically for the
structural `InvocationHistory` validation, not a second store or an
operating Worker. No production Grid/Architect dependency is needed.
The local owner config commits the exact base app/host/atom policy into
Core ProviderPolicy; the separate observation overlay is display consent
only. The local custody scope can retain one exclusive pending intent
with exact Core preimages, under the existing private IPC authority.
This is NOT authenticated Grid admission, a confirmed N charge, or
a claim on measured/enforceable resources. No report/registration
or capacity is issued from it. The supplied wrappers are untrusted
structural inputs; the daemon never signs or treats them as authority.

The signed original duration/continuation and dispatch deadline are
bound structurally; long and unbounded requested work is representable.
The deadline and optional cap are distinct. Expiry, missing history,
IPC cancellation, revocation, result, loss of connection or daemon
restart cannot release the local exclusion. The physical gate,
first-effect acceptance, dual-clock runtime enforcement, actual
runner continuity and positive cese/no-effect evidence are not implemented.

The daemon is started by a trusted owner supervisor with a canonical
0700 private directory and inherited connected Unix stream FD 3.
Only explicitly virgin or exact open-existing provisioning is permitted.
Earlier discriminators are refused without conversion; an existing
incompatible root requires a separately reviewed owner decision.
Do not erase or reprovision a previously used host, restore old snapshots
or remove the journal. No independent antirollback anchor, isolation
against external processes, hardware attestation or power-loss guarantee
is claimed. After actual daemon exit the owner may explicitly remove
only its stale socket.

## Verification and remaining gates

Use the already installed exact Rust/Cargo 1.100.1 pinned in
`rust-toolchain.toml`, without changing the global default, exact Git objects and locked
crates available locally, shared authorized Cargo home, and one bounded
target in this same checkout. No downloads, worktree or copied cache:

```sh
rustup run 1.100.1 rustc --version
rustup run 1.100.1 cargo --version
export CARGO_HOME="$(cd ../loxi-orchestrator-contract/target/c2-contract/cargo-home && pwd)"
export CARGO_TARGET_DIR="$PWD/target/node-duration"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
rustup run 1.100.1 cargo fmt --all --check
rustup run 1.100.1 cargo check --all-targets --offline --locked
rustup run 1.100.1 cargo test --all-targets --offline --locked -- --test-threads=1
rustup run 1.100.1 cargo doc --no-deps --offline --locked
rustup run 1.100.1 cargo test --doc --offline --locked -- --test-threads=1
rustup run 1.100.1 cargo tree --offline --locked -i loxi-core
git diff --check
```

Tests use actual private daemon/client processes, real native observation,
serialized local custody and crash-boundary tests. Core selection and
signature preimages in contract fixtures are synthetic. These tests
exercise structural binding, not actual signed authority, execution,
hardware constraints or long-running processes. Private test-only fault
hooks are not compiled into the production binary. No network/model,
runner, payments, or deployment.

Remaining scope: LOXI-49/68/74 require actual single Node custody/N
integration, enforceable resource evidence, executor/supervisor,
role6/13/14, opaque invocation permit, effective first-effect gate
(including data), cap and continuation enforcement, positive stop/no-effect
and exact settlement. LOXI-51/72/52 require actual registry, authenticated
control scopes, revocation completeness, report/observation, transport,
data-plane mediation/quotas and historical result/receipt channels.
No NodeCustody/InvocationGate/NodeIntegration/NodeDataGate implementation
is enabled here. No separate authority or scheduler is introduced; no
global closure is asserted by C6.
