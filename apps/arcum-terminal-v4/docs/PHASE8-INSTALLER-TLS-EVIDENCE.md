# Real signed installer and enrollment over isolated HTTPS

AI work, NOT RELEASE, not independently reviewed by a human specialist.

ERA built the real native Bridge example from 6abda652 and the optimized
connector from the verified Phase 8 tree. Job_831ba2215412 proved exact
signed artifact download, real shell execution, persistent device identity
and initial HTTPS heartbeat; an immediate repeated sample was correctly
refused by the monotonic observation cache. Job_1e7bedcf9605 then passed
the complete actual sequence with normal 30-second interval: TLS chain
verified using an ephemeral lab CA bound read-only only in a separate
private mount namespace; separate network namespace exposes only loopback.
Actual Master token issuance (wrong Ship rejected), exact signed artifact,
real installer/connector, first and second signed heartbeat HTTP 204,
durable enrollment event, explicit generation revoke, exactly one durable
revocation event, fresh post-revocation heartbeat HTTP 403. Private fixture
removed on completion. No live service, global certificate store, production
signing key, customer data or real token touched. No user timer manager or
remote worker execution claimed.
