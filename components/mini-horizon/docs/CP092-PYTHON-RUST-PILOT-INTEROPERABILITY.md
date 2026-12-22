# CP092 — Python/Rust checked-add pilot interoperability

## Scope

CP090 introduced a Python Client App Template for the existing checked-add pilot wire contract. CP092 now proves that generated Python client works against the Rust Mini Horizon peer implementation in a separate process over a filesystem AF_UNIX socket.

The disposable Rust example creates a UnixListener, accepts one client, and calls the checked-in linux_peer::receive_pilot_request implementation with an independently supplied Python PID/UID/GID. That function verifies SO_PEERCRED, receives exactly one bounded MHADD001 request and requires write-side EOF. The example replies using the checked-in CheckedAddReply encoder. The Python client independently pins the Rust server PID/UID/GID and requires the exact correlated MHRES001 reply and EOF.

## Standard CI

components/mini-horizon/ci/check.sh now runs ci/check-python-rust-pilot-interop.py. The script builds the example in locked offline mode, generates a fresh Python client project, launches the Rust peer as a child process, waits for its readiness signal, connects the Python client and checks request ID 0x0102030405060708 with operands 6 and 40 returns 46.

## Validation

- Direct Python/Rust interoperability script: PASS.
- Full Mini Horizon CI: PASS, exit 0.
- Rust formatting and strict Clippy: PASS.
- All-target/all-feature Rust test suite: PASS (the pre-existing recovered-client-process fixture remains ignored as documented).
- Python generated app/template tests: PASS.
- Python/Rust cross-process AF_UNIX interop: PASS inside standard CI.
- SSDB restart evidence verifier and optimized locked offline release build: PASS.
- Full log, direct interop output, source hashes and SHA256SUMS: components/mini-horizon/docs/build-log/cp092-python-rust-pilot-interop-20261222/.

## Boundary

The Rust example is a test-only peer, not the production mini-horizon-host executable. This proves protocol interoperability, OS peer credential verification and exact request/reply framing across languages and processes. It does not install/authenticate the app, resolve app/tenant/member/device identity, obtain a resource grant, select or supervise providers, persist results across restart or connect the Python app to a Zero-protected runtime. The production host executable remains configuration/preflight-only. General typed Python capability invocation and production Zero/Mini Horizon composition remain open.
