# ZH Phase 8 — native legacy ordinary package and rollback custody — 2026-12-29

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

## Exact source checkpoints

- Canonical SSDB ordinary native registration: `726fc3574f07c7b256f01f90c49b3c397281012f`, tree `c98cc6b9d880321a67cf9dc9f597590d023084c2`. Full optimized workspace: 395 passed, 0 failed, 30 ignored, 91 suites; strict Clippy and optimized binaries.
- Canonical hardened critical fence quarantine: `4faf51aab486e62288da114f9b468ac5643a891e`, tree `e53fa64397a390ab3b9f9132ba9045c145efb12b`. Full 397 passed, 0 failed, 30 ignored; strict Clippy, formatting, optimized binaries. Canonical legacy work branch now at this revision. Durable critical evidence index `4b6f24e1651b8caf0267e6c6bdaa25cb8ce2378e680cc18015e19b05034f8901`. **No active Vault route or credential release.**
- Terminal source metadata stage `72ba34c5816a6160d5ee7c339129d55b09174b6c`; native ordinary probe/unsigned destination plan `da7c115fcdb433b3fd6a609a1b659e344207994a`; checked rollback capture `6a4415fe9f1347fca617da074533d2b9655e296f`.
- Ordinary build-only package source `f06cff16ffd519e4c2593b89aa70fa780ab64d1c`, tree `99e7f0761770e811ca79f64dcc66ad5676e49277`.
- Combined source `2afcff28801d4fc6a93ba064e4bbca7dd50b7f9f`, tree `aff4fdc51e77071b2e010c4194855958e900390e`, merges both preceding tested package and rollback capture lines without rewriting their history. Combined capture (11 tests) and exact package-profile regression passed; historical-engine backup was disposable synthetic, not live. Combined evidence index `9c62fbbde3c6ce400b3ebd3a77af6856cd39254e893723a895b04a3c3d3231df`. The shared feature ref `work/phase8-legacy-replica-20261229` is at this combined source. The requested deployment integration ref is not yet advanced to this feature line.

## Actual ordinary build-only candidate

ERA ARM64, unprivileged exact source and locked offline builds; both persisted stage and qualification exits were zero. Actual selected native engine on the rebuilt package probe passed one isolated restart/readback test (2.79 s). The staging/configuration Python suite passed 10 tests (1.288 s), the unsigned plan and package profile checks passed, and the exact rebuilt native probe/validator were compared with staged bytes. The package manifest has 23 verified members.

- Candidate: `/data/zeromium-build/candidates/phase8-ordinary-native-f06cff1-unsigned-package`
- SHA256SUMS SHA-256: `914ff61d3fad830e960bb660c82ee4843e10203bd678a7584cf9358e50a64c16`
- Build receipt: `bafe1019301407877b6ce532218d3bb40ebf85abea64f28aca28bb3eaf2abf61`
- Stage log: `44df694fa7f65f84690cf80e553f05ae275f0f8228c3bd346e04939a336881b3`
- Qualifier log: `41d0a71a5f10c37a97d43325f2fb7b026f47e45dd35b826b5534de18390c9cae`
- Actual native test log: `28a9e22d34b9fa977f0c09fa4dc0aaebeb8e811b9c96ad313d8fddef643bfe62`
- Durable evidence index: `c0f3810054ee9b92b6ed874aeea29f34c3f4abbeaefcda1ea096dd45dae82245`
- Both `sentinelx` and `zbuild` independently verified all checksums, writable directory and every file, no execute bits or detached signature. No locks or old candidates changed.

This candidate uses **ordinary engine 726fc357**, not the later critical quarantine engine. It is an unsigned partial recovery package, not the final combined build and not ready for independent owner signature or activation.

## Remaining go-live gates

1. Actual independent quiescent signed source replica and five exact native lane destinations; complete scope, independently current witnesses and actual native restore/readback. The live native SSDB executable was recovered, but a consistent live-origin native backup has not been located. Existing 203 MB online application backup is not a substitute. Do not restart the original SSDB or infer empty data.
2. Critical fence-only source is now separately quarantined with strict current authority. Dedicated independently approved nonsecret proof-only readback is underway; a real separately authorized active Vault mount/credential authority is still missing. Neither ordinary route nor quarantined critical data authorizes credentials.
3. Final exact combined source package must include the required capture/recovery tooling, be built and independently verified, and be signed using the existing lab signing workflow before any live activation. No private keys in builder custody.
4. Existing live panels last independently returned authenticated HTTP 200 on 39443, 39444 and 39445 with original processes unchanged. The old system-inspection denial has a measured source correction/rate limit but no new live deployment evidence.
5. After a genuine consistent backup, signature and all gates, follow the owner's Stage 1 activation and rollback procedure; only then perform actual provider/CPU budget/logout gap checks and Stage 3. Production ANP stays closed; R2D2 out of scope.

No live services, production systems, main branch or protected owner keys modified.

## Qualification transcript correction (20:24 UTC)

The original ordinary qualifier transcript contains a `KeyError: ZH_OFFLINE_VALIDATOR` for its separate unsigned-plan test invocation. The shell wrapper incorrectly continued after that test failure. The actual native restart, 10 signed-stage tests, package-profile fixture and 23-member manifest checks passed in the original run, but the plan result was not from that invocation. The original transcript and candidate manifest are preserved unchanged.

The five exact source/test blobs were independently matched across the ordinary and latest combined commits, and the unchanged plan suite was rerun against the actual ordinary staged validator with the required environment. All 11 tests passed in 1.047s, exit 0. Corrected invocation log SHA-256 `47107dc8a1fda0aa755cd3284e125ff21281efcdf3ed5cae2b23dfb07e14eea4`; durable evidence index `d71794afb66461c0029cae6c46854f187d9281e8375da555133a0ac579d41104`. No source, old package, signature or live service changed. The subsequent critical-fence qualifier uses a separate fail-fast executable script and exports the validator environment before all tests.
