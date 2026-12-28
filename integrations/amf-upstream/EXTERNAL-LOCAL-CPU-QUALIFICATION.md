# External local CPU continuation — 2026-12-28

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Baseline Zero Horizon 771f0aeba9e67ef9d699e5c493a0e986cbab5f80; exact Mini Horizon V2 af7842368fb62d47cfbfa83829db6373bf803009. All three canonical AMF, ANP and metric adapter manifests and lockfiles use that V2 revision.

The existing startup runtime loads an explicitly configured, pinned CPU model and binary using the existing signed provider and workload boundary. Catalogue-only remains the default. Login, catalogue and canonical Guard are not sufficient for effect authority. The independent external destination decision must allow the exact scope, and the existing live ingress fence must remain current. External CPU uses the existing owned asynchronous path; synchronous external CPU is denied. Result disclosure repeats the independent destination decision.

## Actual lab evidence

- ARM64 Linux, Rust 1.89, existing native SSDB server, actual startup binary, synthetic independently trusted hybrid TLS issuer, actual pinned CPU model: three fresh disposable cases passed.
  - allowed: actual model generated 8 tokens / 27 bytes; exact HostManaged workload receipt verified; replay refused; 43.10 seconds end-to-end.
  - denied: independent destination policy refused despite current membership and Guard; no result; 33.73 seconds.
  - revoked: computed result digest independently observed from a freshly opened durable store; independent effect grant revoked before disclosure, while membership remained current; result denied/withheld; 48.74 seconds.
- Rust release external-auth + r2d2-provider tests: 8 passed, 4 ignored (opt-in native cases); strict all-target Clippy passed. ANP draft adapter release test and strict Clippy passed; R2D2 metric release/strict passed (native opted-out test remains ignored). No GitHub Actions used.
- The first revoked test used a stale in-memory store view; corrected the fixture only, not the product result path. The final test log label was shortened after the successful run to avoid describing CPU-enabled mode as catalogue-only.

Limitations: not an installed Arcum Auth issuer, not a live production deployment or browser acceptance; real ZeroProtected mode is not claimed. R2D2 governance persistence and production ANP qualification remain separate open work.
