# Terminal inspection-denial journal correction
AI work, NOT RELEASE, not independently reviewed by a human specialist.

Parent db5253cc2b8b03c27c9d06184f9cbc4dd3f2bb21 tree
615391c93319d304e64896fe002cec51217849e4. Exact source
f6dd39863d410d84428a1026cba6571c9c439243 tree
891122360f860c3fbb459f519e60bc204886d821.

Existing 533662a already limited the 15-second publisher's generic log
to 300 seconds. Its shared timestamp could suppress a new inspection or
signing failure following denial, and it persisted after successful signed
sample. The replacement journal-only, per-publisher fixed-size state
suppresses only contiguous duplicate denials, counts the suppressed denials
with saturating u64 and emits this count on periodic report, a failure class
transition or recovery. Non-denial inspection failures and signing failures
always appear; publication failures remain separately logged. A valid signed
sample resets the denial series; this is not proof that the sample posted or
that any previously denied action became authorized.

Actual source preserves invoke_system_status, signed_observation, post_observation
success-only ordering, argument values and 15-second cadence. Only classification
and journal reporting changed. No change to IPC, authority, checks, observed
metrics or signed sample verification. IPC denial reason remains opaque.
No live logs, services, data or restart touched.

Actual exact Rust1.89 standalone inspection_log.rs tests, compiled with
rustc --edition 2024 --test -D warnings: five passed, no ignored/failures:
first/new publisher; interval summary; changed and unrelated failures;
recovery and new denial; bounded/saturating counter. Focused rustfmt and
git diff --check passed. Full host integration compile not yet performed
in this isolated slice; serial build coordination required before a heavy
host build. No live behavior claimed.

Private evidence .inspection-evidence manifest3 SHA256
5c8fb41331b47a23c7495de229b2793015ed5580fe4e2fe4138c37fced92d791.
Actual standalone test binary SHA256
a6439f6db82b279c72a176ecd4428879c279ec368f10793f6843f1ca29fa7368.

Separate local work branch only. No main, publication, production ANP,
deployment, candidate signing, new TCP ports, protected paths, R2D2 or
Arcum Horizon production edge.
