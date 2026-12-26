ZH-T077 fresh boot of the existing Arcum Zero + Zeromium 21C x86_64 lab image
Date: 2026-12-26 IST
Source: /data/zeromium-build/21c-os-image-grok/out (read-only; not a Zero Horizon artifact)
Boot method: direct UEFI disk boot through OVMF 4M; no -kernel/-initrd bypass.
QEMU: qemu-system-x86_64 on the AArch64 era host (TCG emulation; /dev/kvm absent).
Boot: QEMU exit 0, approximately 38 seconds. Serial output retained compressed.

Passed markers: ZAE_B1R2_POLICY_ACCEPTED, ZCORED_STORE_VERIFY=PASS,
ZAE_B3_C06_PERSISTENT_ROOT_MANIFEST=PASS, ZCBOOTX1_BOOT_CONFIRM=PASS,
ZCORED_LIVE_DISPATCH=READY, ZERO_OS_TIER1_SMOKE=PASS and
ZERO_OS_LIVE_BOOT_COMPLETE=PASS. Measurement, policy, boot-confirm, query,
root-invisibility and protected-path denial checks appeared in the log.

Important limitations observed in the same boot:
- This is a Milestone 2 LAB image signed with the lab key only; not release.
- It requires four virtual disks (vda OS, vdb runner, vdc protected root,
  vdd protected ZC state). It is not a one-disk image.
- Networking is disabled in the verified lab kernel.
- zero-app status reports overall=degraded; SSDB is not configured, Mini Horizon
  and zero-ai are not installed. `zero-app ai evaluate` exits 2 with HTTP 422
  `unknown field "actor"`; `ai mode` returns CODE_ONLY. The tier-1 smoke marker
  therefore does not mean the full app stack is ready.
- Owner release keys were not used or modified; no signing or image rebuild
  was performed.

Integrity finding: the actual raw OS disk hash is c41061d5bd55c3c9611d049ab427732e390ae49a5225122b98a9ca7075bc9d64, matching
source-SHA256SUMS.txt. The separate source-IMG.sha256.txt claims
 a4ff369288320ee774a8817f530633d3a4ddc6377dfad18be601f2316af08684,
which does NOT match the actual disk. Treat IMG.sha256 as stale; do not use it
as the trust anchor. The other four disk/command/README entries in
source-SHA256SUMS.txt matched the computed inputs during this check.
