# CP130–CP137 — authenticated recovery capability and secret-memory custody

## Scope

This implementation replaces the caller-asserted integer proof argument on
`arcum_seal_recovery_complete()` with a 96-byte process-MAC-authenticated
supervisor-lease capability. The recovery journal validates the capability
against the current authority, exact subject PID/TGID, generation, lease
expiry and signed lease digest before it writes RECOVERED. The broker mints
the capability only after the current signed supervisor lease and exact
next-generation conditions are met, and clears the temporary copy after use.

The capability MAC key is generated into a reserved slot in the broker's
`memfd_secret` mapping before the listener is created. Ordinary LOCK/expiry
wipes preserve only the active authenticated channel and this process key;
full teardown erases the whole secret mapping. Guardian fork children unmap
the inherited secret and identity mappings before exec so they do not retain
the broker's key material.

The supervisor authority's public fields are protected by a process MAC.
Generation-floor restoration validates the existing authority state and
cannot lower the floor. The secret-memory range helper validates both
preserved ranges, rejects overlap/out-of-bounds before wiping, and preserves
only the explicitly selected bytes.

## Incremental checkpoint outcomes

- **CP130:** recovery completion requires a MAC-checked capability derived
  from the live signed supervisor lease; the MAC key is bound to broker
  `memfd_secret` before listener creation.
- **CP131:** authority field tampering is detected; generation restoration
  is authenticated and monotonic.
- **CP132:** ordinary LOCK/expiry teardown preserves the capability MAC key,
  while full secret-memory teardown erases it.
- **CP133:** two-range secret-memory wipe validates all bounds/overlap before
  writing and preserves only channel state plus the capability key.
- **CP134:** a capability remains valid across the actual ordinary secret
  memory wipe and is still tied to the live lease.
- **CP135:** Guardian fork child unmaps inherited broker secret-memory and
  identity pages before exec; parent key pages remain intact.
- **CP136:** compile-time layout checks keep channel/key slots within the
  4096-byte secret-memory page.
- **CP137:** tampered public generation-floor state and attempted floor
  rollback are rejected.

## Verification on era

On the connected AArch64 Oracle Linux 7.0.0-1017 host:

- `make -j2 all` — PASS.
- `make test-portable` — PASS.
- `python3 scripts/check-bpf-command-custody.py` — PASS through CP137.
- Focused ASan+UBSan logs — PASS for supervisor lease, seal recovery,
  recovery fault handling, lease handshake and secret-memory layout.
- The recorded regression bundle also retains successful broker/owner
  authentication, nonce crash-recovery, native lifecycle, recovered-client
  process and Mini Horizon CI logs.

Evidence root:
`zero-core/tests/results/cp130-lease-proof-capability-20261222/`.
The final source-custody and portable logs are in
`regressions-cp137-final/`; focused sanitizer logs are in
`sanitizers-cp137/`.

## Security boundary

The capability prevents callers from satisfying recovery with an arbitrary
integer and detects forged/tampered capability bytes, mismatched subjects or
generations, stale/expired/revoked leases, and public authority-field
mutation under the process-MAC key. It is not a C-language unforgeable
object against arbitrary malicious code already executing in the broker
address space. The trust boundary still depends on keeping the MAC key in
secret memory, controlling the minting call path, and validating the live
lease. It does not establish protection from a compromised kernel, privileged
host-root memory inspection outside the qualified boundary, provider
snapshots, physical power-loss, or rollback of the cloud VM image.

## Project verdict

CP130–CP137 are VALIDATED for the listed software, native test, build and
source-custody scope. They do not close ZH-015 or mark Arcum Zero / Zero
Horizon production-complete. Native KVM/Firecracker/jailer, TPM-backed
anti-rollback, physical power/controller-cache tests, provider snapshot
rollback, independent kernel/LSM/BPF review, canonical production Auth/AMF/
SSDB/ANP integration, protected Mini Horizon production composition,
Terminal V4 end-to-end pilot, and signed release/update/rollback/operations
remain separate acceptance gates.


## CP138–CP140 follow-on hardening

- **CP138 — fork-child secret custody:** the shared broker child-cleanup helper now removes the inherited secretmem mapping and private broker/auth identity mappings in both the Guardian exec child and the protected-workload test child. It only unmaps in the child; it never zeroes the shared secretmem backing that the parent still uses.
- **CP139 — one mint site and startup order:** source custody requires exactly one production recovery-capability mint call site, inside the guarded owner-lease arm transition. The secretmem key/state binding must precede authority initialization, and both must precede listener creation.
- **CP140 — authority snapshot replay resistance:** authority state MAC now includes the authority object's address and is checked against a separate current MAC stored beside the process key in secretmem. This rejects a byte-identical authority copied to another address and restoration of an earlier authority snapshot at the canonical address after the current authority has advanced. Tests exercise both capability issuance and capability validation denial for both stale-copy forms.

### Additional verification

- CP140 full build, Zero Core portable suite and BPF/source-custody checker passed.
- Focused AddressSanitizer + UndefinedBehaviorSanitizer passed for the expanded supervisor-lease negative-control test.
- Focused sanitizer builds also passed for lease handshake and seal recovery in the CP140 run.
- Final evidence is in `tests/results/cp130-lease-proof-capability-20261222/regressions-cp140-final/` and `sanitizers-cp140-final/`.

**Boundary:** these are software-level broker process and authority-state protections. They do not prove arbitrary malicious in-process code resistance, compromised-kernel/host-root resistance, physical power-loss durability, native KVM/Firecracker/jailer, TPM anti-rollback or provider snapshot rollback. CP138–CP140 do not close ZH-015 or overall production readiness.



## CP141 — recovery-capability lifecycle across rotation and revocation

The supervisor-lease test now retains an issued generation-1 capability while
the authority rotates to generation 2. It requires the generation-1
capability to fail against generation 2, issues and validates a fresh
generation-2 capability, then revokes generation 2 and requires that
outstanding capability to fail. Regranting generation 2 after revocation is
rejected with EALREADY; the generation floor remains monotonic.

The source-custody checker requires these exact negative controls and reports
CP141 separately. On era, the final full build, portable suite and source
checker passed, and the focused supervisor-lease test passed under
AddressSanitizer and UndefinedBehaviorSanitizer.

Evidence:
- `tests/results/cp130-lease-proof-capability-20261222/regressions-cp141-final/`
- `tests/results/cp130-lease-proof-capability-20261222/sanitizers-cp141-final/`

**Boundary:** this verifies generation rotation and explicit lease revocation
within the current process authority model. It does not add a hardware
monotonic counter, make local recovery state immune to provider snapshot
rollback, or prove resilience against arbitrary malicious code inside the
broker. ZH-015 and overall Zero Horizon remain PARTIAL.



## CP142 — recovery capability field-tampering and caller-context negative matrix

The supervisor-lease unit test now verifies an otherwise valid capability
fails when the caller supplies a different subject PID/TGID or generation.
It mutates each encoded capability component independently and requires
rejection: domain magic, subject, generation, expiry, signed lease proof
digest and the MAC/tag. The test snapshots the canonical authority before
the negative controls and requires byte-identical authority state afterwards,
so failed checks are observationally read-only. The source-custody checker
requires the complete named negative-control set.

### Adjacent component validation

The same validation run also executed the complete Mini Horizon V2 offline
CI driver: Rust formatting, offline locked Clippy, offline all-target tests,
Python client-app template tests, Python↔Rust pilot interop, SSDB restart-check
tests and optimized release build all passed. The Zero protected-process
lifecycle prototype's 13-scenario suite passed normally and under
ASan+UBSan. That prototype is still not a production security mechanism:
its enrollment/arm callbacks are test stubs and are not wired to production
BPF LSM or Zero arming.

A current external dependency audit is recorded in
`docs/DEPENDENCY-STATUS-AUDIT-2026-12-23.md`. It refreshes the SSDB, Auth and
Arcum Horizon pins and explains why their current repository tests do not
close installed-service production integration.

**Boundary:** CP142 is software capability-input validation plus adjacent
local component test evidence. It does not qualify the prototype as a
production protected process group, accept ADR-0001, qualify canonical
installed SSDB/Auth services, deploy AMF/ANP, launch Horizon services, or
close any hardware/provider/independent-review release gate. ZH-015 and
overall Zero Horizon remain PARTIAL.



## CP143 — recovery-journal entrypoint refuses tampered capabilities without writes

The shared signed-lease recovery fixture now exercises
`arcum_seal_recovery_complete()` directly rather than relying only on the
capability checker unit test. It reads the journal status before the attack
matrix, independently flips the domain, subject, generation, expiry, signed
lease-proof digest and MAC bytes, and attempts RECOVERED completion for each
mutated capability. Every attempt must return EACCES; after each attempt the
journal state, generation and sequence must remain byte-for-byte equivalent
at the semantic field level to the pre-attempt status.

The fixture also supplies a mismatched authenticated subject and a mismatched
recovery generation. Those attempts must be denied with EACCES and leave the
journal status unchanged. Finally, the restored genuine capability completes
the current generation. The source-custody checker requires the exact
mutation offsets, caller mismatch controls and no-journal-advance assertions.

Verification on era:
- `make -j2 all`: PASS.
- `make test-portable`: PASS.
- `python3 scripts/check-bpf-command-custody.py`: PASS through CP143.
- Focused ASan+UBSan seal-recovery, seal-recovery-fault and supervisor-lease
  binaries: PASS.

Evidence:
- `tests/results/cp130-lease-proof-capability-20261222/regressions-cp143-final/`
- `tests/results/cp130-lease-proof-capability-20261222/sanitizers-cp143-final/`

**Boundary:** this validates that the local recovery API refuses the tested
tampering/context cases without changing its journal. It is not a proof
against arbitrary malicious code inside the broker, compromised kernel or
provider, physical power loss/controller cache loss, or provider snapshot
rollback. ZH-015 and overall Zero Horizon remain PARTIAL.



## CP144 — secret-memory capability-key binding is one-time and idempotent

The supervisor-lease test now verifies the secret-memory binding API rejects
a null capability-state pointer with EINVAL before initializing state. The
first valid 64-byte state slot is bound. Rebinding that exact same slot
returns success and does not rotate/reset the key or current-authority MAC.
Attempting to bind a different 64-byte region returns EALREADY, and every
byte of that rejected alternate region remains unchanged. The previously
issued capability is then still checked against the original authority after
the ordinary LOCK/expiry wipe, proving failed rebinding did not redirect or
replace the process key/current-MAC backing.

The source-custody checker requires these exact API and test invariants.

Verification on era:
- `make -j2 all`: PASS.
- `make test-portable`: PASS.
- `python3 scripts/check-bpf-command-custody.py`: PASS through CP144.
- Focused ASan+UBSan supervisor-lease binary: PASS.

Evidence:
- `tests/results/cp130-lease-proof-capability-20261222/regressions-cp144-final/`
- `tests/results/cp130-lease-proof-capability-20261222/sanitizers-cp144-final/`

**Boundary:** this qualifies one-time process-memory binding behavior in the
current software broker. It is not proof against arbitrary malicious code
inside the broker, kernel compromise, physical power loss, provider snapshot
rollback or a hardware-backed monotonic root. ZH-015 and overall Zero Horizon
remain PARTIAL.



## CP145 — complete broker fork-site inventory and secret inheritance guard

The source-custody checker now enumerates process-creation calls in the
production broker. Exactly three `fork()` sites are accepted. The daemon
supervision fork is required to remain inside `daemon_main()` before the
`memfd_secret` syscall creates the broker mapping. The Guardian launch fork
and protected-workload test fork both occur after secretmem exists and are
required to call `broker_drop_inherited_secret_mappings()` in their child
branches. Any added fork site, a `vfork`/ `clone`/ `clone3` call, an
incorrect daemon ordering, or a missing child unmap fails source custody.

Verification on era:
- `make -j2 all`: PASS.
- `make test-portable`: PASS.
- `python3 scripts/check-bpf-command-custody.py`: PASS through CP145.
- The complete BPF/source-custody ledger continues to require the previously
  validated CP138/CP139 child cleanup and sole capability-mint ordering.

Evidence:
- `tests/results/cp130-lease-proof-capability-20261222/regressions-cp145-final/`

**Boundary:** CP145 is a static broker fork-inventory and source-ownership
guard plus build/portable-suite validation. It does not prove kernel-side
secretmem confidentiality against a compromised kernel, arbitrary malicious
in-process code, provider snapshots, physical power-loss, or hardware/TPM
anti-rollback. ZH-015 and overall Zero Horizon remain PARTIAL.
