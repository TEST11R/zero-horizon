# Phase 8 native legacy ordinary-route build-only profile

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

The explicit `platform-owned-native-witnessed-legacy-grid` staging profile
selects the canonical SSDB ordinary legacy route and adoption CLI at:

- Revision: `726fc3574f07c7b256f01f90c49b3c397281012f`
- Tree: `c98cc6b9d880321a67cf9dc9f597590d023084c2`
- Engine SHA-256: `2ebffc785cae8ed440236faf74904cc4ca1e0faf06f2c97f86dc784c74473b1e`
- Adoption CLI SHA-256: `108c08a7a2d62c2a315bce4ad656a4f47bd9683c26b836b399b258469a1acba1`
- Exact build evidence SHA-256: `60efc05c8ede669c3720f66f448ba28d60f67df7e631149d534fe7dd0ec9de07`

ERA ARM64 full release suite: 395 tests passed, 0 failed, 30 ignored across
91 suites. Strict all-target Clippy and optimized binaries passed. The
actual synthetic native fixture exercises signed source adoption, the
current independent Registry release fence and Recorder witness, independent
target witness, exact row/schema and generation, canonical scoped
enrollment, Unix read/write, rejection paths and restart. The actual
cross-language exporter test suite passed 10 tests against the exact
selected optimized adoption CLI. See the independently preserved log hashes
in the exact build evidence. The predecessor startup-fixed engine's separate
full-scale proof is retained; the selected ordinary-route engine does not
claim its own full-size run.

The build-only recipe selects the exact locked native Terminal descriptor validator
and actual ordinary readback probe, plus the source verifier, unsigned
source and destination plan preparation and signed offline config staging.
It assembles an inert, unsigned build-only candidate with exact
artifact and launcher sets. The independent lab signature is still
required. The existing signed-package verification gate remains unchanged;
there is no automatic activation path.

**This is not live recovery.** The ordinary fixture proves the mechanism,
not the actual five live legacy lanes. The critical Vault fence-only
source remains a separate authority. Missing real independently current
route, table, source manifest, destination plan, critical Vault custody or
rollback evidence keeps activation closed. The build receipt explicitly
records `ordinary_route_fixture_only: true`,
`actual_live_legacy_replica_adopted: false`,
`critical_vault_qualified: false`, `activation_authorized: false` and
`anp_production_ready: false`. No production ANP or R2D2 is enabled.

## Build-only invocation

Use a clean exact checkout, the existing authorized offline Rust cache and
a new outside-source stage. The engine, CLI and evidence paths are the
independently pinned selected artifacts; do not derive the expected pins
from an untrusted candidate.

```sh
bash install.sh --repo-dir CLEAN_SOURCE \
  --terminal-host-variant platform-owned-native-witnessed-legacy-grid \
  --stage-terminal-host NEW_STAGE --terminal-build-target TARGET_DIR \
  --native-ssdb ENGINE --native-ssdb-sha256 2ebffc785cae8ed440236faf74904cc4ca1e0faf06f2c97f86dc784c74473b1e \
  --native-ssdb-evidence EVIDENCE --native-ssdb-evidence-sha256 60efc05c8ede669c3720f66f448ba28d60f67df7e631149d534fe7dd0ec9de07 \
  --native-legacy-stage ADOPTION_CLI --native-legacy-stage-sha256 108c08a7a2d62c2a315bce4ad656a4f47bd9683c26b836b399b258469a1acba1
```

For independent unsigned package assembly select
`--profile native-witnessed-legacy-grid` in
`scripts/lab/prepare-native-lab-package.py`; exact stage status, build
receipt and log digest pins are mandatory. A separately supplied
independent lab signature and manifest digest can then be checked via
`verify-phase8-lab.py --era-witnessed-legacy-lab-pinned`, without installing
or starting anything. Never treat a successful offline package check as
authority to serve a restored database.

## Profile verification on ERA

The exact native readback and destination-plan source is published at
`da7c115fcdb433b3fd6a609a1b659e344207994a`, tree
`5e84af9823ab3bd35d8d15a2a7139ca030163862`. The actual selected native
engine was exercised across a restart; independently expected witness and
five negative scope/schema/epoch cases were checked, along with 13 normal
Rust tests, strict Clippy, and 21 Python signed/unsigned plan tests. The
probe and validator were built under the exact locked native integration
manifest. No live credentials or source replica were used.

The new and existing startup profile tests passed in an isolated ERA
package fixture with actual selected engine, adoption CLI, native
validator and readback probe binaries, the exact evidence pins and a
synthetic Ed25519 fixture key. The wrong engine/source/lock/profile and
altered custody inputs were rejected. Python compilation and shell syntax
checks passed. This is package-profile regression evidence, not a signed
owner release or an installed build. Run the clean-source build-only stage
and verify the resulting exact build receipt before obtaining any real lab
signature.
