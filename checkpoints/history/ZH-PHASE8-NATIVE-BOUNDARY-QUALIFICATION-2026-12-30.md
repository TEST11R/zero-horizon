# Phase 8 native allocator boundary qualification — 2026-12-30

AI work, NOT RELEASE, not independently reviewed by a human specialist.

## Source and scope

- Base integrated checkpoint: `d84f7d779773d8177686b35f38658478296ca66a`.
- Tested source: `a3351a5fe728f44fea32b335cf329882b69e01e4`, tree `4ffa87c8cae680edfd0464de5d95bb8bc1359e04`, branch `work/phase8-native-boundary-lint`. Clean ERA clone verified both values.
- Five redundant maximum comparisons removed; the existing `MAX_STORED_ROWS = u64::MAX - 1` and exhausted-next sentinel `u64::MAX` are now tied by a compile-time invariant. Canonical parsing, lower bounds, checked advancement, revision fences, quota and authority checks remain. Regression `fence_requires_exact_revision_and_bounded_allocator` passed in both builds.

## Actual ERA ARM64 execution (Rust 1.89, offline locked, no listeners)

| Check | Result |
|---|---|
| Native production host and worker optimized build | Exit 0, 1m42s |
| Native arcum-store + arcum-control | 111 passed, 0 failed, 4 ignored, 9 suites |
| Bundled arcum-store + arcum-control | 123 passed, 0 failed, 4 ignored, 9 suites |
| Native and bundled all-target arcum-store Clippy with `-D clippy::absurd_extreme_comparisons` | Both exit 0 |
| Full formatting check | Exit 1; baseline also fails. After normalizing checkout paths and line offsets, exact diff output is identical. No added formatting findings. |

Full strict Clippy remains open (existing domain/store warnings; this is not an all-lints pass). Previous full native workspace and Stage 2 results are separate evidence, not rerun here.

## Evidence and artifacts

ERA directory `/data/zeromium-build/phase8-native-boundary.ldc7rotp`.
`EVIDENCE.sha256` SHA-256 `b59b985b55f1e9879eeb3270f2a363353578b348cbea616bec96ed7a6add51d8`; all 19 entries verified. Host binary SHA-256 `dc46a58419f746abfc52a8f0a452e4c00f15effbf74a8b9ca959558d0f5e18a3`; worker `fdb2906557889c00a6242d3f1a10560dc86430363837a1e1d5be06bb95a58096`; native dependency lock `104eb48b0d944e3e7d33869253f9b961367a2266c02154f61a1a95d3d4168427`. Both exact optimized binaries preserved in `verified-binaries/`. Disposable target cleaned (638.7 MiB, root 77%, data 84%).

## Remaining gate

Source and lab evidence only. This does not change the selected unsigned package, activate any services or provide the missing independently consistent native SSDB backup or witnessed active Vault provider. Remain fail-closed; production ANP closed, R2D2 excluded, no main or live changes.
