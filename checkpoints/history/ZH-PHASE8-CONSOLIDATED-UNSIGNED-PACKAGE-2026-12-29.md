# Consolidated 0e7c8da CPU-native unsigned package

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Actual ARM64 ERA clean checkout source `0e7c8da658afc096ed2e9a836288167b3a0078ff`, tree `e2762d657605319fa7531c33b5d657e78507a8ae`. Includes the Terminal canonical paging/test profile, offline rotation operator and stricter native verifier. Existing explicit CPU-only install.sh stage ran unprivileged with locked/offline Rust1.89; STAGE_EXIT=0. Existing flat package builder and native receipt verifier passed; all sixteen checksum members verified in the preserved inert unsigned package. No execute bits in the flat package, no signature, no live replacements, no production ANP.

- Build receipt SHA256: 326152439606ee62551d1683eacf7d655134ebfa7bd2e5cfc3967fc7dba5cfe0.
- Build log SHA256: 28c387dcf3f71e3a3452ffed2eee3c8d8c5e825ab02118f1b6488b8885d24299.
- Flat manifest SHA256: e72c2ca75d77995a54fb54e08d02403051c131a1334312ea2f7853f4d95673a5.
- Staged engine SHA256 620bd4c17423913d6cc933406ac5708e512b6a244ba16ad539442000d1435993 (canonical 2e42809); Terminal host c88753bc95800437dfd1b76e7f424bf4a5ab5f6282de9fbbb9f3a741a863503f; AMF runtime 5813f2c958c7107ca13bf7808d052eabf6153be9166035eea8cf8d5a59288b02; worker 055a8918e7f8868f05c45cee5c3487f6b6cd6581a2ebbb6cd1e040c922de28ea; segmented operator 8ec4b0ea49d64c68c181b9dfa1a1e714853da001f49442e3de41484ef80c8232.
- Executed exact staged binary tests: Terminal replica report PASS8.70s; actual native forced restart preflight PASS3.63s, stale and critical Vault refused; real native normal AMF Unix IPC PASS70.41s; exact staged offline rotation operator stage/resume/publication/new journal and old scope refusal PASS396.23s. All original authority and page limits preserved.
- Later source `fd48953` adds the sticky safe failure diagnostics and full-size reproducer; this package is explicitly the earlier qualified 0e7c8da source, not the later diagnostic binary.
- Live HTTPS baseline independently verified earlier 39443, 39444 and 39445 HTTP200, including signed-in Terminal User and Admin; this is old service health, not deployment evidence for the package.

Full-size synthetic diagnostic repeat, current live native database recovery/consistent backup and critical Vault independent release authority are still open; no release or activation authorization.
