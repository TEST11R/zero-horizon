# Stage E5 — native Auth wake-budget gap checks (2026-12-30)

AI work, NOT RELEASE, not independently reviewed by a human specialist.

## Scope

The original E5 instruction is to run CPU job and logout after the budget
runs out. This isolated qualification checks the existing **logical Auth
principal wake budget** (30 logical wakes / 60 seconds), not a provider
billing budget or physical SSDB wake limit. No principal policy, budget,
clock, session lifetime, canonical source or production listener was changed.

Test source:
`8c32fc211f7aa175e5b236fc3424f973cae09ba5`,
tree `3bdfb07471d6032ce2671bca4beb81de148f87d3`, exact parent
`ac2c5d2fc037e83fb162158cde8fdc829c823fa1`.

Actual ERA canonical dependencies were restored and checked against original
Git blob/checksum custody. Exact Arcum Auth
`3e6a50db93b90d0cf4be65fd185073a313152e52` requires stable Rust 1.95.0
for this optional in-process fixture. The guarded native build completed
with official private Rust 1.95.0; no Auth source changes or global toolchain
activation. The optional toolchain-preflight branch remains independent.

## Actual initial results

| Check | Actual result |
| --- | --- |
| Canonical native fixture build, Rust 1.95.0 | PASS |
| CPU budget gap | PASS: exact `wake budget exhausted` refusal; current signed CPU submission withheld, no independent effect-policy entry, no result disclosed, replay denied; 27.31 seconds |
| Logout gap initial run | FAIL during fixture setup at `platform_gateway.rs:407` because `AMF_PLATFORM_OWNER_TRUST=1` was omitted. Logout after exhaustion was not executed in this run. |

The CPU test proves an exhausted identity cannot cause a local CPU effect
under the isolated existing signed job path. It does not qualify the live
configured provider or final Stage E5 after activation.

The existing fixture's owner publisher trust is a disposable synthetic
signing fixture at lines 305–365, not an installed owner key or production
ceremony. The selector now refuses budget-logout without the already
required `AMF_PLATFORM_OWNER_TRUST=1`. No authorization logic changed.

## Independent invocation

Run only in a guarded isolated build checkout with verified exact dependency
bytes, qualified engine and module worker and already installed private
stable Rust/Cargo 1.95.0. Existing script:

`integrations/amf-upstream/scripts/test-platform-native.sh`

Common environment variables:

```
AMF_PLATFORM_NATIVE_AUTH=1
AMF_PLATFORM_AUTH_RACK=1
AMF_PLATFORM_OWNER_TRUST=1
AMF_PLATFORM_TEST_PROFILE=release
AMF_PLATFORM_R2D2=0
AMF_PLATFORM_EXTERNAL_STARTUP=0
AMF_PLATFORM_PANEL_BROWSER=0
```

The script additionally requires exact `SSDB_BIN`, `SSDB_SHA256`,
`ZH_PLATFORM_LAB_WORKER`, and `ZH_PLATFORM_LAB_WORKER_SHA` inputs.
Use the existing independently verified disposable engine/worker copies;
never execute or mutate a preserved inert package. CPU mode additionally
requires the already qualified pinned `LLM_LAB_BIN` and `LLM_LAB_MODEL`.
Reference artifact digests are documented in
`integrations/ai-workload/README.md`.

CPU gap in its own fresh fixture:

```
AMF_PLATFORM_TEST_CASE=local_cpu
AMF_PLATFORM_ASYNC=1
AMF_PLATFORM_CPU_BUDGET_GAP=1
```

Logout gap in a **separate** fresh fixture:

```
AMF_PLATFORM_TEST_CASE=mixed
AMF_PLATFORM_TEST_FAMILY=ai
AMF_PLATFORM_TEST_PHASE=budget-logout
AMF_PLATFORM_CPU_BUDGET_GAP=0
```

The logout test must observe an exact budget refusal, one attempted canonical
revocation, local pin removal and refused subsequent Gateway access; never
retry an ambiguous revocation or claim confirmed remote logout. The
corrected invocation is pending actual result at publication.

Native fixture uses existing Unix sockets and in-process canonical Auth;
no external HTTP login or browser test, new TCP listener, R2D2, live
activation or release qualification. Stage E5 remains partial; no final
candidate or signature was requested here.
