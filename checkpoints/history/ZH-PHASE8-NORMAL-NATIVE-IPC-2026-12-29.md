# Phase 8: normal recovered native runtime and AMF listener

AI work, NOT RELEASE, not independently reviewed by a human specialist.

- Native recovery baseline: 64ab3d8; consolidated Terminal branch ad9a0e268886e408de90a5b24957e938cd82780a.
- Exact canonical GRID: 2e42809b6bc81d92618fc3add7f74e2e6f01724f; optimized ssdb SHA256 620bd4c17423913d6cc933406ac5708e512b6a244ba16ad539442000d1435993.
- Actual optimized mini-horizon-runtime-amf SHA256 e7d1f2e3d7614b478b77be4616789867b580c7cef88e013db1aac97d206029ba.
- Actual test: actual_segmented_runtime_normal_amf_startup_no_new_tcp, Rust 1.89 ARM64 release, strict Clippy, 1 passed, 0 failed, 69.33 seconds. Exact source blob 667d12aae0228205d8ca988e564a557cadde7ee4.
- Reproduced initial AMF single atomic insert refusal with default row scope; canonical deployment defaults to rows 1..1,000,000, whereas the established disposable AMF fixture explicitly supports AMF's random u64 row IDs. Test now provisions only its new independent AMF table using the existing fixture's row scope. Wake maximum 100, records 64, original payload/output limits and all other scopes remain unchanged; no live policy modified.
- Real native historical HostRuntime state, independent signed synthetic AMF metadata in separate Rack of the same GRID, actual existing Unix listener and owner local_amf_status, host OS mode bound without claiming Zero OS protection. No new TCP, external login, operation grant, or fallback local durable state. Source bytes remain unchanged.
- Not proven: actual installed live database recovery, independent critical Vault release, real production authority, full-scale recovery, or service activation. Production ANP remains closed.
