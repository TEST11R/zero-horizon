ZH-T078 — x86_64 21C network kernel smoke
Date: 2026-12-26 IST
Scope: disposable QEMU TCG kernel/initramfs test only. This does not replace the four-disk UEFI/D4 image and does not qualify the Zeromium policy, BPF LSM, Zero Workload, or app stack.

Inputs:
- Kernel source: /data/zeromium-build/21c-b5-grok/kernel
- Source commit: 4c7fe8a6e42d1f4d25ef3f551c3cbc76c70131fb (clean worktree)
- Kernel config SHA-256: c592ef2927530fea75a745205594725bcd058734472cb6426d8ed85fb62521cc
- Network candidate bzImage SHA-256: f93d285dedb731fb7b1b1dc420815c403318e18dd0ccc1eec881ba0f34bea810
- Original image SHA-256: c41061d5bd55c3c9611d049ab427732e390ae49a5225122b98a9ca7075bc9d64
- Original pre-network bzImage SHA-256: ecb59d0ec8e9ecea23ff71e41dab9242c1a953cf51e704c855b3a4722b538bac
- The original image and original kernel were not overwritten. The image's IMG.sha256 manifest was corrected and now verifies against the original raw image.

Effective candidate config includes CONFIG_INET=y, CONFIG_NETDEVICES=y, CONFIG_VIRTIO_NET=y, CONFIG_VIRTIO_PCI=y. QEMU used q35 + TCG, virtio-net-pci, and user-mode networking. The test extracted the original image's static x86_64 BusyBox and built a disposable initramfs with DHCP, route, ping and DNS checks.

Result: 3/3 fresh boots passed all required markers:
- ZH078_NET_DEVICE=PASS
- ZH078_DHCP=PASS (lease 10.0.2.15 from 10.0.2.2)
- ZH078_GATEWAY_PING=PASS
- ZH078_DNS=PASS (QEMU DNS 10.0.2.3)
- ZH078_NETWORK_SMOKE=PASS

Important limitations:
- The test command line used lsm=capability to isolate networking; it did not load the measured Zeromium policy. The kernel logged that no zcored measurement policy was present and policy binding was disabled. This is expected in this disposable initramfs.
- This is not an authenticated boot through OVMF/GRUB/D4, not a public-network test, not native hardware qualification, and not an app enrollment or provider integration.
- A separate x86_64 CP167 guest test binary was cross-compiled successfully (SHA-256 039e5246047b8b463ea34b9a3670be81b89be0b06c33acc4b536cda1644a76f4); BPF LSM/BTF kernel qualification is a separate build/test.
- The x86_64 arcum-broker binary cross-compiles, but the static build is not runtime-usable because crypto.c dlopens libcrypto.so.3 and glibc rejects dlopen from this statically linked binary. No broker binary was staged into the image.
