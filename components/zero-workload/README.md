# Zero Workload

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

Zero Workload is the execution/lifecycle crate for Zero Horizon. It is a library
boundary, not a standalone daemon.

- Versioned spawn/query/stop contract
- Host OS backend with honest host-control detection and `host-managed` receipts
- Test-only plaintext APP_SPAWN / APP_QUERY / APP_STOP harness transport; production Zero-native activation remains fail-closed until the authenticated owner-side proxy is implemented. See docs/CP167-OWNER-CHANNEL-INTEGRATION.md.
- Fail-closed denial when the Zero broker socket is absent, the receipt is
  invalid, the lease expires, or the policy generation is revoked
- No silent downgrade from Zero OS mode to Host OS mode

Mini Horizon V2 calls this crate through `components/mini-horizon/src/workload.rs`.

This crate does not hold broker keys, owner keys, privileged FDs, or unrestricted
signal authority. Host OS execution is never labelled Zero-protected.
