# Latest Zero Horizon checkpoint

**ZH-T078 — 2026-12-26**

[Open checkpoint](ZH-T078-2026-12-26.md)

Status: PARTIAL / NOT RELEASE. The separate x86_64 21C network-enabled kernel candidate passed 3/3 disposable QEMU TCG DHCP/gateway/DNS boots. Combined Zeromium+BPF LSM CP167/Guardian matrices now pass 21/21 on x86_64 and 21/21 on AArch64 (seven modes × three fresh boots each); procfs owner/non-owner policy E2E passed on both architectures. The disposable test rootfs still has no readable zcored measurement, so Zeromium policy binding is disabled and no protected identity is granted; this is not a measured production boot. The original four-disk image remains unchanged. Zero-native broker runtime, authenticated UEFI/D4 integration, production app/SSDB dependencies, tracefs/debugfs hardening, native hardware/TPM, independent security review and release gates remain open.
