# CPU-native Phase 8 stage — exact consolidated repository

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Actual ERA ARM64 staging through install.sh, unprivileged, offline locked Rust builds, no GitHub Actions. Source was a clean exact checkout of `ad9a0e268886e408de90a5b24957e938cd82780a`, tree `5650d5786a0d20017b3c917f389e07deae3e047e`. Build ended STAGE_EXIT=0. Later commit 85f5372 adds the qualified normal-runtime test/checkpoint only.

- Canonical GRID engine 2e42809b6bc81d92618fc3add7f74e2e6f01724f; 148 tests, prior strict Clippy/release build. Terminal native history client a1bad442dc705457b856f17a1f7124bac0dcef78; no new database.
- 10 real executables, 4 launchers, one build receipt, one unsigned checksum manifest. Independent receipt verification and sha256sum verified all 15 entries.
- Receipt SHA256: c713845e3c69c30ff27314d93e2d7b3ad55d5869c3a5608bc85088b001af42df
- Manifest SHA256: 84bffe3c3b8a3d9f9638e83fa5ac3c3a12464cc8c7edc42cfaa3a178720b8b0d
- Executed independent actual staged-binary regressions: replica_host_report PASS 9.05s; native_host_preflight_after_sigkill PASS 3.59s (ordinary recovery, stale/critical Vault refusal; no serving); actual_segmented_runtime_normal_amf_startup_no_new_tcp PASS 69.19s (existing Unix listener, signed lab catalogue, no external login/effect/new TCP). Exact normal-runtime test binary SHA256 8f6fbd4e2a9c6f200580cb1e799dcacc0e9053e5d7ce38961cb402f6b1513eb3. Exact Terminal test binary SHA256 b77e45178e651bc39e15dc7c1ab399f5b47bfc872f9e01819e5845078e0c4fa0. Native library 10 passed, 15 ignored (native-only fixtures require separately pinned executable scopes); strict native Clippy and nonnative external-auth release check passed. Stage pin tests 2 passed.
- Staged mini-horizon-runtime-amf SHA256 bc443ede36014d4b17f07d457452eb7d622d534aa901379d361bb07c1fd56ddb.
- Staged arcum-zh-host SHA256 10ec8a8dabbb181b7be320a87f20ab3a1d6e38b1a7bdc9efa99adcca51c1ef0b.
- Staged ssdb SHA256 620bd4c17423913d6cc933406ac5708e512b6a244ba16ad539442000d1435993.
- Staged zh-segmented-import SHA256 37a1a2003e319ddd06df9eaf93ee51edf66379d4a6da5f048ca09db749415dfb.
- Staged zh-module-worker SHA256 6a7545bdcba528d735d4e9a5caaeeebe26475ff1009878e8178ab6fc5ca5f404.
- Staged zh-t4-worker SHA256 36fd3ed6cbbf5bb1723baa4bbc5737e4e830019d44f64dabd18490dae348168a.

No sign/activation receipt, no live replacement or production ANP opening. Critical Vault, actual live SSDB data recovery/backup and full-size acceptance remain independent gates. This is a verified source/build checkpoint, not a go-live claim.
