# Actual signed installer artifact HTTP fixture

AI work, NOT RELEASE, not independently reviewed by a human specialist.

On ERA, job_f0142778e11c exercised the actual optimized ARM64 arcum-enroll
artifact built from the consolidated Phase 8 source. A disposable private
fixture and an in-process ephemeral lab signer produced a manifest binding
the exact bytes, architecture, HTTPS origin and route contract.
Both existing router endpoints returned 200 with no-store; the binary
matched byte-for-byte and the generated shell script passed syntax checking.
Both routes without an artifact returned 503. Tampered bytes and public
file permissions were rejected. One opt-in test passed (0.04s).
The fixture starts no listener or live user services, and does not claim
successful installation, enrollment, or recurring heartbeat in a real
browser or over an actual TLS connection. No live signing or activation.
