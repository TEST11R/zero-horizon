# Phase 8 explicit preflight selection — 2026-12-29

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The historical diagnostic had fixed candidate and rollback paths, even after the newer signed-candidate verification profiles were introduced. The read-only preflight now accepts an explicit candidate path, profile and both independently provided digest pins, together with an explicit backup path and independently provided manifest digest. Incomplete selections are refused before the other diagnostics. The existing owner lab public-key pin, Ed25519 verification and exact copy/hash checks are unchanged; no signature is manufactured. Historical coverage is labeled as such and is not attributed to the selected build. A matching backup file inventory still does not qualify storage consistency. The final preflight remains fail-closed and cannot activate services.

ERA test evidence from isolated source derived from `1c726e186b18beefd0d3bec5b8207705bd744e79`:

- Actual startup-fixed engine binary `bcd44602ba17585b8d8965798c130304b325c24643c60215cbe56c8a7260df85`.
- Real OpenSSL synthetic lab signing and exact verification: unsigned selection refused qualification, correct explicitly selected candidate accepted for lab verification only, wrong manifest/signature/profile refused, previous profile and altered custody regressions preserved. Startup log SHA-256 `466e12f7bf67dd07758efe7f9e7b43cbeaf82bcbc1000b1d6edfa6bba3e81890`.
- Partial candidate and rollback selections reject via the actual preflight CLI; logs `d4c784d1f6211b94efa2b002f511c36c01a701e4706769a1bb5f9ed4baa23242` and `898aab95e7578893d8b11a533be7ded8a44e45e0bf4cf56a80dd7e70fb972c4c`.
- Existing synthetic rollback rejection/interruption/post-replacement/backup integrity tests passed, log `297fc0a8abf3ffe787fbdec9fe001554ca7826c0694b0b9913855691e33acc05`.
- Python compile passed. Tested blob hashes `54cb225600855928619667e43e20266bd42afc2f` and `53c3c7f1a9b816c363a85427cb9f380ff1b94917`. No service or candidate modification. Actual startup candidate remains unsigned and based on 1c726e186b18beefd0d3bec5b8207705bd744e79; native critical Vault, full-size recovery, consistent live backup and independent signature remain open.
