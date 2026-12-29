# Phase 8 startup-fixed native integrated candidate — 2026-12-29

AI work, NOT RELEASE, not independently reviewed by a human specialist.

## Exact build and custody

- Zero Horizon source `1c726e186b18beefd0d3bec5b8207705bd744e79`, tree `e7b277166d503782e752c28c28f9cd272bdc41f5`. The later diagnostic commit `4d1a287e46c88efb318c1b5e40ebfca0e1c3cf02` is not in this package.
- Real build-only `install.sh --terminal-host-variant platform-owned-native-witnessed-startup-grid`, stage/prepare/qualify exit 0 on ERA; canonical GRID source `ab1925a85b49875a483ed7ce6bad7902a4dd3336`, tree `83416fef4ab36bbeab89fb8189ef4e14915a83ca`; pinned Terminal native client `a1bad442dc705457b856f17a1f7124bac0dcef78`.
- Stable unsigned package: `/data/zeromium-build/candidates/phase8-cpu-startup-1c726e1-unsigned-package`. Exact 16 checksum members plus manifest, no signature, all regular inert files; checksum verification succeeded before and after copy. Both sentinelx and zbuild individually verified file read/write, no file execute, directory traverse/write and all checksum entries. No lock or prior candidate replacement.

SHA-256:

| Evidence | Digest |
|---|---|
| SHA256SUMS | `b584fbb9086aa9460ff92b0b00604b6ef9ef83b8a37b0f124aefe53320f93acb` |
| Build receipt | `bdc278d8f069b6247c890ff0e48111403e622cace86813131ddbfd0983ebd11b` |
| Build log | `fd1b80ad28405c1868e9139a4d097a83f3334f98216c3a593da434746e420a59` |
| Prepare log | `a52467b7171f73de4d380df79e360fd08abcadb54f10569aadb5107b9524b695` |
| Qualification log | `7540565054208eb98b685c662247b9c3b869fd486cc8f65323bbafc5a1e1ba7f` |
| Rotation log | `12c398b72be10a6aad1b54c489ddf798d7fe9017e35184ce121d61a673d42280` |
| Engine | `bcd44602ba17585b8d8965798c130304b325c24643c60215cbe56c8a7260df85` |
| Terminal host | `f90c6485bf410133b6009b29ba0cdbc5ba0e91e376c91134e612c0137378b4da` |
| Terminal worker | `6608147a46630aad4b91d212cb2b3aa1d45e912949719d3ea57e7c1023e24bdf` |
| AMF runtime | `fa88539af5161dd53a9971889c5bbf6fda693607a04843840f039c46532575eb` |
| Module worker | `a4585c73eff2b4a3b1fd49a8f0c638ba3714118b85405a73c46bacecc40e3220` |
| Segmented operator | `7ce3b617f9a1a84b01923a0dcb02167afb8530a9ac76caf4e6989d424db5a40c` |

## Actual isolated runtime tests

| Test | Actual result |
|---|---|
| Native Terminal replica | PASS 8.56s |
| Native ordinary recovery after SIGKILL | PASS 3.31s, four exact ordinary records, stale and critical authority refused, no listener/local fallback |
| Recovered normal AMF runtime | PASS 68.76s, real existing Unix IPC with signed catalogue, no new TCP |
| Exact measured worker envelope | PASS 0.01s, valid signed result, denied result refused |
| Exact staged rotation operator | PASS 392.78s, stage/resume/publication, old instance closed, exact new-journal mutation and old-scope refusal |

All five actual tests had zero failures. Logs retained in `/var/tmp/zh-phase8-startup-package.q7p1Zo2N/`. The engine's actual startup regression suite and small 65,555-byte migration evidence are separately recorded by the previous profile checkpoint. The older-engine 20,635,145-byte full-size test had ten witnessed real migrations by 16:03 UTC and was still running; it is not evidence of full-size success or of latest engine full-scale qualification. No policy limits were increased.

## Outstanding acceptance

Critical Vault remains fail-closed and requires separately qualified independent human quorum, scoped DROID, verified reseal and independent RECORDER custody. The live native data origin and consistent restart-capable backup are not verified. The new candidate is unsigned; no signing, activation, service restart, R2D2 or production ANP activation occurred. Codex's separate ordinary signer-isolation change is not in this build and still requires actual integrated qualification.
