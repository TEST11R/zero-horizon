# Stage E — build-only CPU-native receipt provenance qualification

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Exact source cbcab40f53ebae29c3325961634a92491e3b0987, tree 184b1aeec0b950c05b386ce273ae47bf6ef9c521, parent of this documentation-only record.
New package preparation requires compiler provenance and actual Cargo-resolved
artifact-feature evidence; historical exact signed/proof receipts remain
readable. The shipped AMF profile is external-auth,native-durable with
platform-gateway resolved and no default features; no native-auth or R2D2
graph admitted. Terminal remains native-grid. The separate optional
native-Auth budget fixture uses Rust 1.95 and is not the shipped binary.

Actual ERA qualification on this isolated source:
- Five focused synthetic provenance tests passed.
- Five pre-existing unsigned and witnessed/startup/legacy/critical-fence
  profile scripts passed, using exact inert engine/CLI pins and temporary
  synthetic signatures. Missing provenance, wrong profiles and tampering
  remain rejected. No owner key or final package was used.
- Native Terminal build script syntax passed.
- Actual installed ARM64 stable Cargo/Rustc 1.89 selected: Cargo commit
  c24e1064277fe51ab72011e2612e556ac56addf7, SHA-256
  6d7f1228848c0aaab8e73e8440037347217bbbe1c48099170285904d7473a40f;
  Rustc commit 29483883eed69d5fb4db01964cdf2af4d86e9cb2, SHA-256
  93c98482c1bdedf3789c2bd0a86ff82a7075a58528abbca2990066f4e8faedb7.
  Actual private Rust 1.95 rejected for this shipped package profile.
- 14 evidence files manifest SHA-256
  7b8bc83e04c31c3fbc22dda5802eccd4099b5c812dd53e13689c12444af95db1.

Tests qualify the receipt and profile admission logic only. No actual shipped
runtime build, actual resolved compiler-artifact events from the final package,
external-auth CPU/logout boundary or final activation were performed. The
previous optional native-Auth E5 test binary is not a shipped runtime digest.
Require exact final package receipt and external-boundary verification before
requesting the lab signature. Stages B/C/D remain gated.
