# CP129 evidence — proof-gated recovery-completion call order

- **Date:** 2026-12-22
- **Status:** VALIDATED — source-custody checker and Zero Core portable tests pass.
- **API:** completion argument named owner_proof_verified; documented as caller assertion, not crypto verification performed by journal.
- **Production order:** one call site only, within production_arm_after_owner_lease().
- **Prerequisites enforced:** authenticated channel proof marker; current supervisor lease check against authority/subject/generation; exact recovery-generation match; fresh-owner-proof-required branch.
- **Next transition order:** RECOVERED completion precedes next-generation PREPARING/ARMING.
- **Dynamic complement:** CP125/126 exercise actual signed lease generation replay denial and fresh higher-generation acceptance.
- **Boundary:** structural guard/API contract, not formal verification or arbitrary native-caller protection.

See source-custody.log, portable-test.log, source-sha256.txt and SHA256SUMS.
