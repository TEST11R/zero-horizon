# CP090 — Python checked-add pilot transport

Date: 2026-12-22
Branch: work/cp090-python-checked-add-transport-20261222

## Implemented

The Python Client App Template now includes a narrow standard-library AF_UNIX
client for the existing Mini Horizon checked-add pilot contract.

- Exact 32-byte request: MHADD001, nonzero request ID, two unsigned 64-bit operands.
- Exact 24-byte reply: MHRES001, matching request ID and unsigned 64-bit result.
- Linux SO_PEERCRED verification against an independently supplied expected
  PID/UID/GID, before any request bytes are sent.
- Exclusive one-shot connected stream, exact EOF framing, bounded response
  size and no automatic retry.
- One absolute monotonic deadline for the entire request, capped once at five
  seconds; slow-drip responses cannot reset the timer.
- Stream is closed on success and failure.

This is not general typed capability invocation, a production Python SDK,
app/tenant authentication, grant issuance, provider selection, durable task
results, or a Zero-protected process composition.

## Evidence

- Generator produced 10 files and pinned no external Python dependency.
- Generated Python application compiled successfully.
- Generated app's standalone suite: 19 tests passed, 0 failed, with
  ResourceWarning promoted to error.
- python3 components/mini-horizon/tools/test_client_app_template.py: 12
  tests passed; this includes Rust and Python generated-template acceptance.
- sh components/mini-horizon/ci/check.sh: PASS, exit 0; Rust component suites,
  Python support suites, formatting/lint and optimized release build passed.
  One pre-existing separate recovered-client-process test remains ignored by
  the checked-in test contract.

## Negative coverage

All incomplete 24-byte reply prefixes, wrong tag, wrong request ID, trailing
byte, wrong peer, zero request ID, negative operand, expired deadline and
slow-drip peer extension are rejected. A timed-out request is not retried.

## Boundary

The trusted embedding still has to supply a live, exclusive socket and the
expected server peer from protected supervisor state. SO_PEERCRED proves only
the connected OS peer, not application identity, tenant membership, publisher
approval or an operation grant. The current request type is only the existing
checked-add pilot. General Python V2 transport, the Auth/AMF adapters, Zero
protected process supervisor and production app runtime remain incomplete.
