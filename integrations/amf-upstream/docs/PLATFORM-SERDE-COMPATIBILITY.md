# Platform serializer compatibility candidate

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The platform's exact dependency pins are aligned with the tested canonical
AMF candidate: serde 1.0.230 (non-yanked) and serde_json 1.0.154. The previously
attempted 1.0.229 alignment was refused by Cargo because that version is
yanked. The dependency-only upstream AMF candidate is
5223344372bc49a2845615b3c590deb4b20a86d8 (364 upstream ordinary tests,
strict Clippy and optimized build). The platform uses explicit serde std
because the newer serde_json no longer enables that feature on the serde
crate; internally tagged durable state requires it. No durable schema,
authority policy, or application route is intentionally changed.

ERA ARM64, Rust 1.89.0, locked offline:
- 231 ordinary platform tests passed, one ignored, strict all-target
  Clippy and optimized release passed (job_7ce5596d30a0).
- Real old and new optimized runtime binaries were started on the same
  private synthetic data, using the existing authenticated ZHIP SDK.
  The original release created a real workload result and receipt; it was
  stopped. The new runtime reopened the existing state without --fixture-setup,
  preserved the app/action list, exact receipt and idempotency result, and
  refused the second app's cross-app receipt access. Both opt-in runs passed
  (job_01ef7bab8e08, final cleanup-safe job_ce80a072bec4); final strict
  all-target Clippy also passed.
- Exact old runtime SHA256
  3fb05418fc2fa2cdcfc64d3bd0625da5d3ec77200ae6f5f65bf23eac7ccccfe1;
  old worker 4d49617ba784f22704d99d67b753196ffe1b336c5eedbfe255c2994a51562153.
  New runtime 982449a6dd4cd653af6224fb9a270ef3a1349f31de15ba41f3cbf539e115660b;
  new worker d2dbea68a3287596882e9b15483eb8430cf347ee657234feb758683f21ffba77.

This validates forward compatibility for the tested synthetic state, not
an actual production database migration, rollback guarantee or live release.
All live services and owner keys are untouched. No GitHub Actions.
Next: link the canonical V2 candidate to the existing platform-owned
Gateway ingress; retain current identity, signed manifest and effect
authority requirements, never make Terminal a transport owner.
