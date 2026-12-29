# Offline native segmented rotation operator

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The existing `zh-segmented-import` binary now has `rotate-stage` and `rotate-finish` modes. The owner-pinned rotation plan names the existing private native recovery config and its SHA256, expected current record revision/sequence/digest and local public-key pin, explicitly pre-enrolled disjoint destination publication/segment/journal descriptors, bounded step/window settings and finalize permission. No implicit enrollment, new listener, key publication, service stop or activation. The old operator instance is poisoned locally by its existing runtime rotation primitive; this is not proof another running service was stopped. Independent owner custody must establish actual offline conditions before use.

- Same canonical GRID 2e42809b6bc81d92618fc3add7f74e2e6f01724f, original wake100 and page limits unchanged.
- ARM64 optimized actual operator SHA256 7045d96c3ef6ca9770ecef7d2a50716de47f738352ca241fe3b0b1cb0157067a; exact test binary SHA256 41ac4968f8e472205358e568d696d3eca02cff8caed51091170ea13e30e603d4. Strict native release Clippy across library, binaries and tests passed.
- Executed true CLI stage, resume, finish on seven disposable real enrolled Racks, exact owner pin/finalize denial, current native witness, new journal empty before/after publication, exact new journal write and old-scope rejection. Detached finite test exit 0, 1 passed, 395.99 seconds. Previous SSH transport cutoff produced no result and is not claimed.
- Existing source and old Rack bytes retained; no service or live data touched.
- Full-size separate synthetic test (20,635,145 bytes, five Racks, original wake100, four steps/61s) independently failed with sticky WriteUnknown after completing two Racks, 3930.19 seconds, exit 101, disk guard did not fire; no full-size success, no automatic retry or authority changes. This remains an open qualification gate, along with actual installed consistent data recovery and independent critical Vault custody.
