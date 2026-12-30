# Phase 8 — explicit CPU-only owner-panel acceptance profile

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The owner requested CPU local-LLM and the AMF endpoint with production ANP closed and R2D2 excluded. Earlier owner-panel browser modes represented all-unbound and mixed-provider cases; neither was evidence for the requested mixed binding state.

Exact source `23bc10e1bc8421310c33db436c4ef32d64e56baf`, tree `546f7df393655cd12e8f701413c821f2bbe6264b`, based on the verified Gateway checkpoint `66705fef5114cc52e5938a249f2a046e993e14e7`. Changes are limited to the existing native fixture selector, external startup test, browser harness and four offline assertion tests. Existing stock and mixed cases remain available. The new browser mode refuses any R2D2 control, checks ANP and remote-data-plane closure, independently compares runtime IPC status and exact revisions, checks stale-write rejection, and retests panel restart with CPU controls and unbound/unchanged R2D2. The runtime remains alive during that panel restart; this is not proof of a runtime restart or activation.

## Actual ERA evidence

- Exact isolated Git checkout SHA/tree/clean verified.
- `python3 -B tests/test_panel_owner_cpu.py`: 4 passed, 0 failures; shell syntax check exit 0.
- `cargo test --release --locked --offline --features platform-gateway,external-auth --test platform_gateway --no-run`: Rust1.89 optimized compile passed (2m56s), no R2D2 feature. This compiles the native test target; it does not execute its runtime/browser scenario.
- Browser execution and actual provider operation remain **not run**. No listeners, live service changes, new tokens or candidate changes.

Evidence at `/data/zeromium-build/phase8-cpu-owner-browser.jxtRN9dI`, checksum index `7bdd00338796a3bfebddf73b9c49c05d38398a307c32484481e9eb711b3957d0`; Python log `feabb4add9e2ca3374e538560634d1ec97dc4f4ce89aab12f3d726e36ea9b2f6`; compile log `9eabbe2172c707b9c56831f4e99db2a11d481623dabe10c0326ad8bcd65cfeac`; compiled fixture `9b35beb81c46c77b5a835d67b992cfd916d1f7efde1c1cf04ec546fdf07b1e88`. Verified compiled fixture and logs preserved. Own temporary build target cleaned (326.5 MiB); root 77%, /data 83%.

Run the new mode only in the permitted existing native CPU fixture, with `AMF_PLATFORM_PANEL_BROWSER=cpu-only`, `AMF_PLATFORM_EXTERNAL_STARTUP=1`, `AMF_PLATFORM_EXTERNAL_CPU=1`, `AMF_PLATFORM_OWNER_TRUST=1` and exact pinned CPU/native artifacts, with metric/R2D2 disabled. A successful synthetic browser run is separate from real live Stage 1/3 proof and configured provider effect/closure. Do not activate or sign an older candidate. Current consistent native backup and independent active DROID provider proof remain required.
