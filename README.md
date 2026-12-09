# loxi-execution-server
Domain-neutral native Loxi Execution Server.

LOXI-66 E1 pilot: one private macOS daemon with authenticated Unix IPC,
explicit owner bootstrap and shutdown, separate per-app and admin capabilities.
Execution is disabled until custody and supervision are approved in E2/E3.

- [Approved ADR](docs/ADR-0001-E1.md)
- [IPC protocol, bootstrap and lifecycle](docs/IPC-V1.md)

The daemon is started by a trusted owner supervisor with a private canonical
0700 directory argument and connected inherited Unix stream FD 3. It is not a
standalone CLI execution tool or an installer. The supervisor supplies the
allowlist and receives fresh credentials via FD 3; it must protect distribution.

## Reproduce E1 tests

With Rust 1.88, the exact Git dependency and all locked crates already present
in a private Cargo cache, use a dedicated initially absent ignored target:

```sh
CARGO_HOME="$PWD/.local/cargo-home-e1" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$PWD/.local/target-e1" cargo test --offline --locked -- --test-threads=1
```

Populate the private ignored Cargo home from an already available offline
cache before running the command; never fetch missing dependencies.
Integration tests launch the actual daemon with inherited Unix socketpair,
use independent wire clients (including distinct application processes) and
inspect its socket, process and exit. The ignored subprocess entry is
invoked by the integration test through its own private descriptor.
They require macOS. No network access, model download, payment or runner.
The scope is possession-based IPC authorization, not protection from an
arbitrary process with same-UID memory or descriptor access, hardware custody
or production provisioning. After an abnormal exit, the owner must confirm
the old process has stopped before explicitly cleaning its stale socket.
