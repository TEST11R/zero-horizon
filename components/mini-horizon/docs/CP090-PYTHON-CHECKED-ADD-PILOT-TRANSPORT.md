# CP090 — Python checked-add pilot transport

## Contract

The V2 Python Client App Template may provide a small, explicit transport
adapter for the already-defined checked-add pilot. It must not invent app
identity, tenant authority, grants, provider placement or an authorization
protocol. The trusted embedding supplies one exclusive connected AF_UNIX
stream and the expected server PID/UID/GID independently.

## Wire behavior

The client sends one exact 32-byte request:
- 8-byte tag MHADD001
- nonzero 64-bit request ID
- two unsigned 64-bit operands

It accepts one exact 24-byte reply:
- 8-byte tag MHRES001
- the same request ID
- one unsigned 64-bit result

The client verifies the connected socket is AF_UNIX/SOCK_STREAM and the
kernel-reported SO_PEERCRED matches the separately supplied host pin before
sending. It consumes exact response bytes and requires EOF, bounds total
response size, applies one absolute monotonic deadline capped once at five
seconds, and always closes the stream. No automatic resend/retry is performed:
a timeout after a request may mean the host executed it, so retry safety must
come from a separately designed idempotency/reconciliation contract.

## Validation

- Generator produces 10 Python app files with no third-party Python dependency.
- Generated app compileall: PASS.
- Generated app unittest suite: 19 passed, 0 failed; run with
  ResourceWarning promoted to error.
- Covers exact golden bytes, every incomplete reply prefix, wrong peer,
  zero request ID, out-of-range operand, wrong reply tag, wrong request ID,
  trailing bytes, expired deadline and slow-drip deadline extension.
- python3 components/mini-horizon/tools/test_client_app_template.py: 12
  tests passed.
- sh components/mini-horizon/ci/check.sh: PASS, exit 0; Rust component suites,
  Python support suites, formatting/lint and optimized release build passed.
  One pre-existing separate recovered-client-process test remains ignored by
  the checked-in test contract.

## Boundary

This is the existing checked-add pilot protocol only. Kernel peer credentials
prove the connected OS peer, not the app, publisher, tenant, installation,
device, resource or requested operation. The Python code does not establish
application identity, sign an app manifest, obtain Auth/AMF grants, select or
execute a provider, supervise a process, persist results across restart, or
connect the client to a protected Zero runtime. General typed Python V2
capability transport and a trusted host adapter remain open.
