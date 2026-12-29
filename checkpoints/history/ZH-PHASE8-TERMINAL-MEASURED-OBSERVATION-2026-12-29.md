# Phase 8 Terminal measured observation integrity

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Failure-first on actual current Terminal native host source: `observation_requires_complete_measured_data` compiled and failed with “signed incomplete result” when an empty worker result was given to the signer (baseline log SHA256 `d95e284567f6518b3a56a98c3293440a4008e8ccaaad1e36e6abec73dd97319b`). The worker additionally fabricated defaults when required procfs reads/parses failed.

The host now signs only the existing successful system-result envelope, requires all measured fields, checks CPU-count conversion and uses the existing observation validity and signature contract. The worker returns errors on missing or invalid required kernel measurements; no fabricated counters, memory, CPU count, load or kernel identity. Legitimate measured zeros remain valid. Guest CPU ticks already included in user/nice are not double-counted. No authority, policy, enrollment, logging cadence, storage ceiling or transport change.

Actual ARM64 native-grid release binary tests: 13 passed (1 ignored), zero failures. Opt-in exact compiled worker-to-host observation test separately passed: actual proc values and real worker result were preserved and signed using test identity; a denied workspace result was rejected without a fabricated observation. Strict selected native host Clippy for bins/tests and optimized build passed. Test-only existing producer wire source was copied exactly into the disposable native test layout; product build recipe and all canonical dependencies stayed unchanged.

- Fixed native host SHA256 `020b2f403876998e038c66907ac3e0b2b9fc63e7adc906b3a6d1fcd69cc66d03`
- Fixed native worker SHA256 `f58a25bfea1c34a85574f81c49123bd7b871f3d735e7ad1ad4ce08c24385876e`
- Release tests `ba5fb597a393cd060f9e28892ae50d45486c1e92bc4ae27813a71a9414453490`
- Strict selected Clippy `a14f4adcabab0e02ad8fa54d8d3e4de3b50975ab2326882bb388091825fd3514`
- Optimized build `fad94234aaccebadd3fbfd43ac29fffc470af009e1b66ab486c041acf86a69f9`
- Actual worker-to-host test `e1eedfa1963d432d8d479121c2d98d50e4b2440f60374163d4cc467a1235e5ec`, final strict selected Clippy `6120a926855990774a1a32f35a93ddcdb505722ed4345fd007f3cf7b617d9a3c`

This proves measurement integrity, not that the old live host's IPC policy denial has been solved. The live installation and previous unsigned integrated candidate remain unchanged; rebuild and qualify the new full source before requesting owner signing or activation. No production ANP.
