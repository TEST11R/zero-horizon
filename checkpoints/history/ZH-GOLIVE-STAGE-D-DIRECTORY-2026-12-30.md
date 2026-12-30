# ZH go-live Stage D: native current Pilot directory qualification

AI work, NOT RELEASE, not independently reviewed by a human specialist.

## Exact tested source and evidence

- Zero Horizon source `925ad737e827b9e19bec110ac1403e113ca75784`, tree `c255a968cebaf6e0ef85c336633455b6749517e5`, branch `work/stage-d-master-invitation-management`.
- Native Rust 1.89 lock/offline optimized profile, canonical client `a1bad442dc705457b856f17a1f7124bac0dcef78` and engine `4529e4f618468b5bec02406d74128338e5d9983f`, binary SHA-256 `22916efce528cf509b45944eb475ff00b6e39b8878465a4de3517f33f484208e`. Native manifest/lock profile selected only in the isolated disposable checkout. Original lock SHA-256 `104eb48b0d944e3e7d33869253f9b961367a2266c02154f61a1a95d3d4168427`.
- Actual `native_human_invitation_cas_and_restart` canonical two-RACK test: **1 passed, 0 failed, 0 ignored, 8 filtered out**, elapsed 23.90s, compile 43.18s. Includes current Pilot/pending invite metadata, Master/Crew and cross-Ship rejection, expiry, revocation, replay, native CAS and restart checks as implemented in that test.
- Actual optimized native `cargo check -p arcum-control --features native-grid` exit 0, 12.45s.
- Earlier exact source `822267d1635600690fb68e5765287e5c435bba21` independently passed two AI readback predicate tests and optimized native arcum-control check. No active AI enrollment or new session issuance is claimed.
- Four preserved log/status files, all checksums passed, confidential ERA directory `/data/zeromium-build/stage-a-guard.LlMGmoUs/verified-stage-d-directory-20261230`, manifest SHA-256 `afe5e4b551761984c4e24e24c77a00d83f5cfcee6d29cbcec9f98cc9cfce00f0`.

## Scope

The Bridge now has a real read-only current Pilot directory/pending invitation metadata path behind existing authenticated Master authority. This build and store test **do not** establish actual browser acceptance. The separate route for one-time bearer issuance was not published pending the owner's separate decision. Independent recipient identity/session issuer, new Ship authorization, actual issuing/redeeming UI, AI provisioning and full browser/backend integration remain open. No source change to main, no live deployment, no new ports or production ANP. Stage D remains partial.
