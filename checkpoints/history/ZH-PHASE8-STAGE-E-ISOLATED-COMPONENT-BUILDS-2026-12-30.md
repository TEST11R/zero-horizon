# Phase 8 Stage E — eleven isolated actual component builds

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Exact source e5cc24a61905ea2e74cdaeb85aee356e12754dfe, tree d8ddfc46435ca0da0e3463e788948b504f39630e. This is independent build/provenance
qualification, not the final candidate or a deployment. Actual Rust/Cargo
1.89.0 ARM64 locked and offline; exact compiler digests in prior provenance
checkpoint. Existing private source cache with corrected canonical Auth source
was reused. No product process was run.

| Component group | Actual build | Artifact events | Actual resolved profile |
|---|---|---:|---|
| AMF runtime/import | PASS 2m39s | 123 | external-auth,native-durable,platform-gateway |
| Native Terminal host/worker | PASS 2m20s | 115 | native-grid |
| Five local Mini Horizon tools | PASS 37.63s | 48 | empty feature set |
| Native recovery validator/readback | PASS 10.66s | 54 | empty feature set |

Actual Cargo events were parsed with the new provenance verifier; canonical
runtime exactly external-auth, no native-Auth/R2D2 graph. Terminal native
staging manifests and lock compared byte-for-byte to source, exact client
a1bad442dc705457b856f17a1f7124bac0dcef78. Recovery lock/manifest and same client
verified. AMF direct client pin 2e42809. No release/activation authority.

| Actual artifact | SHA-256 |
|---|---|
| mini-horizon-runtime-amf | 84e1af32733e94e161e08cba5d4bc3f3d8692dcbfe55b901b21cba4e9a5f9164 |
| zh-segmented-import | ed569140c7f8661a1a2a7440d04eabb43537926847ceb5cd4c5213733f089645 |
| arcum-zh-host | 710dd38b1a725206f174c688e718c9c8a2c0cd898e720cf373728ed26ac393a9 |
| zh-t4-worker | 2eea2568f86873adffc0deccee7e2cbd504cbfb5584431df9081d632b9499198 |
| mini-horizon-local-pair | 41317bce69faa38d64939dd752eacd62f60691a75693a982f164e67080b79a93 |
| zh-module-worker | 92163cccb77609c74991c8c183cf7207e2558c15b00d8d7faa7c313f46478 |
| mini-horizon-host | 56cee11d099417a7ed5651a5b8b1f3bbf23b5cd87242349f910b007dc30365c2 |
| mini-horizon-app-install | ced8178a091a5a6136167f10fc6c66495af9bb5a1048ff1514f58e2216f90b4a |
| mini-horizon-mcp | d03064e0b3bf9a4339908d3bde95b5464f61d5b552738c83a7cd526ac1504099 |
| validate_staged_configuration | c940645a921f4c1466c6a558187646f44b81c0e5a2a591a75759bf33da392a02 |
| probe_ordinary_recovery | 3627b351c8b1675fa0b2aeb0b30e84b0020d9589513f0554c968a10c01f47ffa |

Actual private component receipt SHA-256:
- AMF: 9ce66fcf65d40158c0bac79b73d5359dcb8dc3e9a441aaa51a48433883083f09
- Terminal and local: aefd94e48532b058b2b9b854264a6540d9751c9f6ce902e514a362b0035137c5
- Recovery: 017b3344f9ed57772d2ced93d7243099d8ca4f9c214d73295c841d107563a23d

Verified durable evidence manifests, including logs, actual event streams,
receipts and actual executable bytes:
- AMF 7 files d76ea7e850d93a7339471d5128e11960502f7184eb91296da19daf1b1c6aeda7
- Terminal/local 14 files 5d5014205f9e23db5486b34523d221941bc749cefbacc4c356cf8946a46abbc3
- Recovery 6 files 262fe10459ea7a731e333e2844c6c2c75b629b20f5f4b35b158be3f4ef1bf28e

The component builds are not a qualified final integrated source after
Stages B–D, not native SSDB engine qualification, not externally authenticated
CPU/logout runtime proof, and not the final package receipt. No final candidate
was prepared, signed or activated. Actual source/adoption and active Vault
authority, invitation/identity and Chromium acceptance, and final packaged
external-auth boundary remain gated.
