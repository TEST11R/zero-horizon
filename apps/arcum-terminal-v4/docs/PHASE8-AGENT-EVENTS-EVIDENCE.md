# Phase 8 signed agent event admission

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Base: exact ERA consolidated 08609e28f6d45c9df7d6e5df27d0f96d363849e1,
published through equivalent tree on 3f50551709b634b916e5c35024d89fd44df61f29.

The existing Ship authority verifies active device generation, scope, key,
observed time and bounded event code. Audit evidence is retained through
the durable adapter under the current Master snapshot. A first actual
local durable test (job_224cb7a06b41) reproduced duplicate event acceptance:
the local adapter did not enforce logical key uniqueness. The correction
checks the key before insert, under the allocator CAS fence, so simultaneous
writes cannot append duplicate rows. The same correction applies to receipt
metadata. Exact claimed dispatch and two signatures are required; a device
report cannot close a job, release capacity or publish success.

Actual job_575f77139e59: local durable two-Ship fixture 1 passed (10.40s)
including duplicate and altered event, crossed Ship, stale poll, wrong
resource and revoked device refusal; control 77 passed, 2 ignored.
The signed receipt retention path is compiled but not independently exercised
with a remote worker. /v4/agent/ws authenticates a current enrolled device
and fails closed (503) because there is no native remote transport bound.
No live service change and no remote execution qualification.
