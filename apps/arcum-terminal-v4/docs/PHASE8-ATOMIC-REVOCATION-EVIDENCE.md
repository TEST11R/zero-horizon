# Atomic Phase 8 revocation event

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Revocation now retains the precise generation retirement, request intent
and normal bounded Ship event in one allocator-fenced commit. The old
HTTP post-mutation projection was removed for this route to avoid a duplicate.
A repeated or foreign generation request is refused. The event identifies the
current authorizing Master, exact resource, connector and generation,
without recording key or token. The existing retained log sequence and
100-entry retention are maintained.

Actual ERA job_6eb8157b3c4c passed three disposable durable fixtures in
36.44s (large cohort still ignored by default). Tests verify the retained
revocation event and current device heartbeat, audit, poll and receipt
refusal; no live changes or remote execution claim.
