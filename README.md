# loxi-execution-server
Domain-neutral native Loxi Execution Server.

LOXI-66 E1 / LOXI-67 E2 pilot: one private macOS daemon with authenticated
Unix IPC, explicit owner bootstrap and shutdown, separate per-app and admin
capabilities, and durable cooperative physical custody. Execution remains
disabled; E2 records exclusion intent but neither starts a runner nor
releases an intent. E3 must supply verified original-process cessation.

- [Approved E1 ADR](docs/ADR-0001-E1.md)
- [E1 IPC protocol, bootstrap and lifecycle](docs/IPC-V1.md)
- [Approved E2 ADR](docs/ADR-0002-E2.md)
- [E2 custody and IPC V2](docs/CUSTODY-V1.md)

The daemon is started by a trusted owner supervisor with a private canonical
0700 directory argument and connected inherited Unix stream FD 3. It is not a
standalone CLI execution tool or an installer. The supervisor supplies the
allowlist and receives fresh credentials via FD 3; it must protect distribution.

Version 2 requires explicit virgin provisioning or open-existing using the
owner's exact durable identity and policy. A provisioned E2 root refuses V1;
the compatibility mode on separate E1 roots has no custody authority.
E2 conservatively maps every authorized alias to the same host-wide atom.
It does not claim measured capacity, antirollback against a dishonest
owner, independent hardware attestation or isolation of external processes.

## Reproduce E1 and E2 tests

With Rust 1.88, the exact Git dependency and all locked crates already present
in a private Cargo cache, use a dedicated initially absent ignored target:

```sh
# Point B at the already installed Rust 1.88 toolchain binaries.
# On the macOS arm64 pilot:
B="$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin"
"$B/rustc" --version
"$B/cargo" --version
PATH="$B:$PATH" RUSTC="$B/rustc" RUSTDOC="$B/rustdoc" \
  CARGO_HOME="$PWD/.local/cargo-home-e2" CARGO_NET_OFFLINE=true \
  CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$PWD/.local/target-e2" \
  "$B/cargo" test --offline --locked -- --test-threads=1
```

Populate the private ignored Cargo home from an already available offline
cache before running the command; never fetch missing dependencies, invoke
rustup synchronization or a version alias.
Integration tests launch the actual daemon with inherited Unix socketpair,
use independent wire clients (including distinct application processes) and
inspect its socket, process and exit. The ignored subprocess entry is
invoked by the integration test through its own private descriptor. E2 also
uses a separate test-only executable of the same daemon implementation to
exercise SIGKILL at real transaction boundaries. Its fault controls are
not compiled into the production daemon.
They require macOS. No network access, model download, payment or runner.
The scope is possession-based IPC authorization and cooperative custody
under the trusted honest owner, not protection from an arbitrary process
with same-UID memory or descriptor access, physical power loss or production
provisioning. After abnormal exit, the owner must confirm the old process
has stopped before explicitly cleaning only its stale socket. Never delete
or recreate the custody journal or unlock a held intent.
