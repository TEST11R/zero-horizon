# Actual durable dispatch and signed receipt retention

AI work, NOT RELEASE, not independently reviewed by a human specialist.

ERA job_c46d59ea840c passed the opt-in-source local durable Ship fixture in
10.42s. Normal lab bootstrap already provisions LOCKED policy; the first
attempt exposed that the old fixture's initialization step was stale.
The corrected fixture uses the ordinary policy API for a disposable
READY transition, then Phase 8 enrollment, current RegistryGrant,
read-only FilesRead execution policy, actual scoped member grant, signed
admission and one exact claimed DirectoryList dispatch. A synthetic
dual-signed outcome tied to that actual durable dispatch is retained once.
Tampered outcome signature/output, repeated evidence, unconfirmed terminal
closure and revoked identity are refused. The job remains unchanged in
DispatchClaimed; no terminal closure or slot release is asserted.
No remote worker execution or production policy transition is claimed.
