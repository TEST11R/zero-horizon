# Exact enrolled identity view and Servers revocation control

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The existing Phase 8 authority reads scoped current resource and generation
metadata only, with current Master and Ship checks, current native fence,
and no public key, token, or secret. The Servers UI binds the selected
identity to its precise UUID and generation, requires user confirmation,
and reads back inactive status; clears on navigation and refuses stale
responses. Legacy per-device access is unchanged.

Actual ERA job_097f2999e36e: 3 local durable fixtures and 77 native control
tests passed (4 opt-in ignored across suites), including active/revoked/
expired lookup and crossed-Ship denial. Job_1610a0cc9827: actual Chromium
with intercepted synthetic API fixture passed exact selected identity read,
confirmation, revoke and independent inactive readback, bulk count bounds
and locked tab/Pilot isolation. Actual native route and browser-live
acceptance on the new candidate remain separate checks. No live mutation.


Actual integrated native TLS job_a0217e61dead passed identity lookup 401
without authentication, exact scoped active generation metadata without
key/token, retired generation readback after revocation, fresh heartbeat
403, and the actual Gateway independent Vault reopen proof. This is an
isolated real HTTPS fixture, not the deployed lab panels.
