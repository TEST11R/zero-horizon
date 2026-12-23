# Zero Horizon — Remaining Production Work and Acceptance Gates

## Current verified software checkpoint — 2026-12-23

The integrated Zero Horizon branch is at CP146. CP130–CP141 replace
the caller-asserted recovery-proof integer with a signed-lease capability,
protect the process MAC key and authority integrity state in secret memory,
reject copied/restored authority snapshots, and invalidate capabilities
after lease generation rotation or revocation. CP142 validates capability
field/caller-context tampering. CP143 tests the public recovery-journal API
and proves those failures cannot append RECOVERED. CP144 verifies that
secret-memory capability-key binding is non-null, idempotent only for the
same region, and refuses alternate-region rebinding without altering it.
CP145 adds a source-custody inventory of every broker fork path: the sole
pre-secretmem daemon fork stays before mapping setup; both post-secretmem
children must unmap inherited secret/identity pages. CP146 then cross-builds
the complete Zero Core `all` target for x86-64 and passes 18 fresh x86-64
QEMU TCG boots across six full-seal, Guardian owner-death, task-free,
capacity, concurrent-reaper and primary/standby-failover lanes. The reusable
x86 runner defaults to Guardian-backed ARM and rejects the obsolete
Guardian-less arm-success fixture. See
`docs/X86-64-QEMU-RUNTIME-QUALIFICATION.md`,
`zero-core/docs/CP130-LEASE-PROOF-CAPABILITY.md`, the CP130–CP146 evidence
bundle and `docs/DEPENDENCY-STATUS-AUDIT-2026-12-23.md`.

CP146 adds x86-64 guest-emulation coverage, not native x86 hardware sign-off.
CP146 is still a software/emulated-test checkpoint, not a production release gate.
ZH-015 and overall Zero Horizon remain PARTIAL.

## Remaining acceptance work (not documentation-only)

### A. Host and hardware trust
1. Qualify on native KVM and Firecracker/jailer, including the intended
   Ubuntu/Debian host matrix and guest kernel configuration.
2. Validate TPM-backed measured boot and monotonic anti-rollback on real
   hardware; test owner-key and generation continuity across TPM reset,
   firmware changes and recovery.
3. Perform controlled physical power removal and controller-cache-loss tests
   against persistent journal and encrypted-volume durability claims.
4. Test hostile provider snapshot/restore and full-disk rollback. A QEMU
   process kill/restart or same-VM guest reboot is not equivalent.
5. Re-test the provider isolation boundary with the actual Bubblewrap/jailer
   dependencies; the era host previously lacked /dev/kvm, TPM devices,
   Firecracker and bwrap, so this host cannot close these items.

### B. Independent security assurance
1. Commission and close an independent review of the kernel LSM, BPF hooks,
   Guardian/reaper, task identity lifecycle, root-host threat model,
   memfd_secret and lease-capability design.
2. Review capability-key lifetime, fork/exec unmapping, secretmem teardown,
   authority integrity sealing and broker call-path custody against the
   actual compiled release binary.
3. Turn review findings into tracked fixes and re-run adversarial tests;
   source-custody tests do not substitute for independent review.

### C. Canonical production service integration
1. Pin and qualify the canonical SSDB GRID release and its backup/restore,
   migration and schema custody; prior review-worktree test success is not an
   installed canonical service.
2. Integrate Arcum Auth with real enrolled identities, signature/key
   rotation, authorization and revocation—not fixture-only authentication.
3. Deploy AMF/ANP routing and capability/transport services with observed
   service discovery, policy enforcement, tenant isolation and failure
   handling.
4. Complete Arcum Horizon H01–H11 acceptance against live dependencies.
5. Complete Mini Horizon V2 production orchestration with real provider
   registrations, authorization, local/remote worker ownership and isolation.

### D. Terminal V4 first-customer pilot
1. Perform actual Terminal V4 install/enrollment on disposable and then
   approved pilot nodes using the production Zero image and Horizon service.
2. Verify auth separation for Operations and Administration, scoped
   capability acquisition, worker assignment, remote task execution,
   audit trail, disconnect/reconnect, revocation and recovery.
3. Qualify upgrades and failure recovery through the actual Terminal V4
   deployment pipeline. A compile-only SDK or a mocked provider is not an
   end-to-end pilot.

### E. Release engineering and operations
1. Produce reproducible signed Zero OS images and signed application bundles,
   verify signatures on install, and publish SBOM/provenance.
2. Implement installer, configuration/enrollment, upgrade, downgrade policy,
   fail-closed rollback, backup/restore and recovery runbooks.
3. Exercise key rotation, revocation, lost-owner recovery and backup
   restoration under fault injection.
4. Add production telemetry, health checks, audit retention, alert routing,
   incident response, disaster recovery and support procedures.
5. Run a staged release with rollback criteria and acceptance sign-off.

### F. Final release gate
Production-ready may be claimed only after A–E have objective evidence,
critical findings are closed, actual integrations are exercised end to end,
recovery has been independently reviewed, and release artifacts are signed
and reproducible. QEMU TCG/native unit tests alone cannot close this gate.

## Work ordering

The next software-only work should be to finish the remaining broker
capability-lifecycle audit and cross-path race/teardown tests, then run the
actual Mini Horizon + Zero Core integration against canonical SSDB/Auth
interfaces. In parallel, schedule the independent kernel/LSM/BPF review and
reserve real hardware/provider test environments. Terminal V4 should remain
the first end-to-end customer pilot after these dependencies are deployed.
