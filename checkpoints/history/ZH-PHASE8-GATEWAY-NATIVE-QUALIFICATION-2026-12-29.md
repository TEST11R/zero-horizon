# Phase 8 — authenticated Gateway availability and native test staging

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Date: 2026-12-29 UTC. This is source and isolated-build qualification, not Stage 1 activation or a production release.

## Exact source

- Zero Horizon tested commit `312402a52159c82aed82fa3625a572b8eb0891cb`, tree `77c79cac25b5e301ecba247c8aeef96845467698`, descended from the requested branch's previous `eb1a6de4b317ee0b6072c1238fe84b9da1ff2b1f`.
- Canonical SSDB work/phase8-legacy-exact-import-20261229: `cbcd25f01219858ccc93b8d4a97f51e2bfee78f1` (tree `657e0a8471b67269a8fb5bf0ff0ef7c81dbc484d`). Semantic source `ffaed0da598e2b4fd552393ac892b2804b6afdcb` passed 398 Rust tests, zero failures, 30 ignored, strict Clippy and optimized all-bins. The descendant has only four rustfmt line wraps, actual final fmt check passed; no full retest of the formatting-only commit is claimed.
- Native Terminal dependency lock remains `104eb48b0d944e3e7d33869253f9b961367a2266c02154f61a1a95d3d4168427` and canonical native client pin `a1bad442dc705457b856f17a1f7124bac0dcef78`. No replacement source or parallel database.

## Changes

Gateway's availability-only read now checks the existing encrypt-then-MAC envelope (current Rack admission, exact Ship and credential identity, AAD, nonce, ciphertext and tag) without deriving the encryption subkey or creating plaintext. Empty authenticated ciphertext remains unavailable. Missing, crossed, malformed and corrupted data retains the existing error mappings. This is not new credential version policy, an operation grant, or active DROID/Vault authority.

Codex added a real in-process NativeBridge router test using Tower oneshot, actual bundled fixture stores and a synthetic verified-account extension. It tests unauthenticated registration and valid/missing/crossed/corrupted/malformed/restored Vault cases without listeners or a provider. An enhanced TLS fixture is available but not executed here. The native stage now copies the existing Mini Horizon owned-exit producer contract and checks its bytes; native Cargo manifest excludes only the sole bundled-only provisioning example, leaving product bins, libraries and native tests intact. Bundled fixture capability width is corrected without altering the native filtered-paging bitset.

## ERA results

| Check | Actual result |
|---|---|
| Optimized native host and worker build | PASS, 2m 14s |
| Full native workspace release tests | 212 passed, 0 failed, 9 ignored, 25 suites; persisted exit 0 |
| Bundled fixture changed-crate tests | 123 passed, 0 failed, 4 ignored, 9 suites; persisted exit 0 |
| Real in-process Gateway route focused test | 1 passed, 11.51 s |
| Native strict Clippy | NOT PASS: existing domain and store lint failures observed; no suppression or claim of clean workspace |
| TLS/browser Gateway regression | NOT RUN under permitted environment; in-process test is not browser or TLS qualification |
| Native artifact custody | SHA-256 verified; no release selection or activation |

Native host SHA-256 `6f37cb3456fad07b62fb145eddcf9fef197f2c37f02041dc879467d0664dfb13`; worker `0142c3a4bf592cddd9106a1d8aae6bf80e8f1835ab68f33daa05616e1bdbceb4`.

Evidence is preserved on ERA at `/data/zeromium-build/phase8-gateway-mac.5X5fIjrS`. SHA256SUMS `ab3061b2cd88598e710faa1858d083e5e87fe82ab72d8fb90ba17a5e910732b3`; native build log `e87b5490f8362612084f7fc5a369a67edf758b9cc99edc4027a55e466d124cc1`, native full log `1c6d0c30f9493682233dc052d36ba2f6c249cad06b814a86143e48569e88d643`, bundled full log `6254f6b09415c8435c5220e11feec156f06a574cf8421b9ce3a3f31297cc704d`, in-process focused log `7d8a3bf2a2c3ba9df4fc94fb1f3603577347505869cbbc525092f2dd007a328e`. Previous failed preflights, build logs and exact verified source preserved. Completed disposable targets cleaned (687.5 MiB and 390.4 MiB); root 77%, /data 83%, no live/shared data deleted.

Canonical reconciliation evidence `/data/zeromium-build/phase8-codex-reconcile.kweRyFEC`, manifest `1a24744c56b26271a133e304b3460e4283d48465573d7057f0d7bc0b796d156f`. Reconciliation proves pending custody only, never active execution.

## Existing live installation (22:04 UTC)

Pinned TLS on 39443, 39444 and 39445 returned HTTP 200; Terminal User and Admin login returned 303 followed by signed-in HTTP 200. Original four active service PIDs 2291863, 2564611, 2447281, 3273307 unchanged. These are the pre-existing services, NOT the new build.

## Go-live gate

The previous 26-member unsigned critical-proof-only candidate (source `a9a70592f2dc558a443216f86506ef89e7831edf`, selected SSDB `4529e4f618468b5bec02406d74128338e5d9983f`) is unchanged. It cannot substitute for an independently current consistent live-native SSDB backup or actual destination-bound DROID/Vault provider operation with witnessed consumption, isolated effect, reseal and independent closure. Live SSDB is still running a deleted executable. No restart or candidate signature requested. Once the actual current backup and provider gates are qualified, take dated rollback backup, verify the independently signed new candidate, and follow Stage 1 / gap checks / Stage 3 in order. Production ANP remains closed and R2D2 out of scope.
