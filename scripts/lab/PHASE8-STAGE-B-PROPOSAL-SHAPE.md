# Stage B exact proposal-shape regression candidate

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The existing final unsigned plan implementation already uses
`L.exact(ordinary_mounts, ORDINARY)`, exact witness/readback lane sets,
separate descriptor pins, source scope and table identity comparisons, and
the independent owner plan boundary. The previously qualified 11 proposal
fixture tests covered crossed readback scope, old epoch, wrong schema/table
ID, stale witnessed generations, missing Vault, wrong fence and document
pin. Earlier evidence is retained in PHASE8-LEGACY-NATIVE-PROBE.md.

This source-only test extension does not replace or weaken those checks.
It adds six synthetic fixture test methods with multiple negative subcases:
every missing ordinary lane in each independent input, unexpected Vault or
unknown ordinary lane, crossed complete matching documents, mismatched
scope with distinct paths, incomplete/duplicate/wrong-name table witnesses,
wrong enrollment generation, and serving/Vault-session flags. Positive
full shape must not create the destination or issue authority. No actual
migration or signer, native authority, live data or source changes are made
by this extension.

Separately, the dedicated critical fence-only unsigned source wire helper
at exact source `718ac184f453949fd4371ee052dacd57d2059684`, tree
`a9b2b83d667004a2495ff3a59fb5c05903795357`, passed 3/3 synthetic Python
tests on ERA (0.207 seconds, command exit 0). This is only source wire
preparation, not an active Vault route or proof.

New six ordinary proposal tests have **not** yet been run. Pending isolated
execution using the existing exact authorized offline validator:

```sh
ZH_OFFLINE_VALIDATOR=PRIVATE_QUALIFIED_VALIDATOR \
  python3 -IB scripts/lab/test-prepare-phase8-legacy-native-plan.py
```

The exact fresh signed origin, ordinary native witness, distinct active
critical descriptor and separately independent owner plan approval remain
required before actual migration. A signed fixture is never actual
production custody.
