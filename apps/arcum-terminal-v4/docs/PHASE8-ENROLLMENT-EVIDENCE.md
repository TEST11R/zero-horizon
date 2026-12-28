# Phase 8 bounded enrollment and signed installer

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Base Zero Horizon 10fcab325f71cb13d43e49270bbb5847349a1241.

Implemented the new authenticated issuance/revocation routes and signed
device exchange in the existing Ship store. A bounded token counter
(1–100, short admission TTL) is spent atomically with a distinct server,
public key, connector, generation and durable intent. The initial
credential is read-only and bounded for renewal; the resource identity
persists. Exact signed readback can reconcile an uncertain exchange,
but cannot create another identity, spend capacity, or restore revoked
authority. Legacy enrollment remains unchanged. The connector's new
enroll-phase8 mode never resubmits an uncertain exchange.

The installer is only served when exact architecture/origin/size/hash
and a trusted signed artifact are explicitly configured. The script
verifies the binary, accepts the token on stdin, uses the existing
connector CLI, and only attempts a user-owned recurring heartbeat.
Missing artifact/configuration fails closed. The heartbeat route itself
is in the independent companion development.

Actual tested installed-compatible local durable SSDB adapter:
job_a52bb376c544 and job_5198b6eaa83f passed a two-Ship fixture:
100 cap, short TTL, distinct device keys, read-only initial scope,
over-limit/replay/expired/crossed scope denial, exact readback and
revoked heartbeat denial. Final dedicated-target job_e568c2aa3ac8:
local durable fixture1, control76 (two ignored), connector3 pass.
Signed installer manifest mismatch/tamper/origin/arch denial covered.

The historical native mapper test does not compile against the current
local compatibility client; exact native NSOE descriptors were rejected
before testing. This is a real local durable test, not canonical GRID
qualification. Successful enrollment writes the durable claim intent.
Event-bus projection and live signed installer artifact configuration
remain separate gates. No live service change.
