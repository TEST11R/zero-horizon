# CP092 — generated Python client / Rust peer interoperability

Date: 2026-12-22
Branch: work/cp092-python-rust-pilot-interoperability-20261222

## What is exercised

The V2 Python Client App Template generates the narrow checked-add client. A separate test-only Rust peer executable is built from the Mini Horizon crate and launched as an independent process. It creates a filesystem AF_UNIX listener, accepts the Python connection, checks Python's kernel-reported PID/UID/GID using the actual Rust connected-peer implementation, receives the frame through the actual linux_peer::receive_pilot_request, decodes the checked-in Rust CheckedAddRequest type, and encodes the response with the checked-in Rust CheckedAddReply type.

The Python side pins the Rust process PID/UID/GID using SO_PEERCRED, submits request ID 0x0102030405060708 with operands 6 and 40, and requires the exact correlated value 46 followed by EOF. The Rust side independently pins the Python process identity and requires the request stream write-side EOF.

## Validation

- python3 ci/check-python-rust-pilot-interop.py: PASS.
- sh ci/check.sh: PASS, exit 0.
- cargo fmt --all -- --check: PASS.
- cargo clippy --locked --offline --all-targets --all-features -- -D warnings: PASS.
- cargo test --locked --offline --all-targets --all-features: PASS (the existing recovered-client-process fixture remains ignored by its explicit checked-in contract).
- Generated Python Client App Template tests: PASS.
- Python/Rust interoperability test: PASS as part of standard CI.
- SSDB restart evidence verifier tests: PASS.
- Optimized locked offline release build: PASS.

The complete full-ci.log and direct interop.log are stored beside this README.

## Boundary

The Rust peer is a disposable test fixture, not a production daemon or installed service. This test proves the Python and Rust pilot wire formats, peer-credential checks, request parser, reply encoder, and EOF framing work together across separate processes. It does not create a production host listener, install or authenticate an app, resolve tenant/member/device identity, mint an operation/resource grant, select or supervise a provider, or wire the client to a Zero-managed protected process. The standalone mini-horizon-host binary remains configuration/preflight-only. General typed Python capability invocation, canonical Auth/AMF, production SSDB, the Zero process boundary and Terminal V4 pilot remain open.
