# Platform-owned AMF build-only staging

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The existing Terminal staging selector now supports a separate explicit
`platform-owned-amf` build-only mode for the actual architecture: one native
Zero Horizon runtime composes canonical AMF and external Auth with the
embedded R2D2 provider; Terminal V4 remains the standard application client.
The old optional discovery-only AMF host mode is unchanged and is not used for
this composition.

```sh
bash install.sh --repo-dir "$CLEAN_SOURCE" \
  --terminal-host-variant platform-owned-amf \
  --terminal-build-target "$PRIVATE_TARGET" \
  --stage-terminal-host "$NEW_PRIVATE_STAGE"
```

Run as an unprivileged development user with the exact locked dependency
cache. This is a build/stage operation only. It requires a clean exact commit,
a new output directory, and a distinct target variant marker. The existing
installer rejects the new mode on the normal install path before dependency,
privilege, configuration, enrollment or systemd actions.

The candidate binds seven exact optimized ELF executables (native AMF runtime,
standard Terminal host, local owner CLI, module worker, Mini Horizon host,
app installer, native MCP) and the existing Terminal, TLS proxy and panel
scripts to one commit/tree, exact manifest/lock digests and SHA-256 receipt.
It does not provide any secret, application authority, live configuration,
install signature, deployment, production ANP or native Zero OS qualification.
Receipt fields explicitly deny release signing, activation and production ANP
readiness. Existing output and cross-variant target reuse are refused.

The integration test `tests/platform_owned_stage.sh CLEAN_SOURCE PRIVATE_TARGET NEW_PRIVATE_STAGE`
uses the existing installer, denies privilege/systemd/package actions, exercises
negative selections and existing-output refusal, and independently reads back
the exact per-artifact checksums and source revision. Actual qualification
evidence is recorded separately after a clean exact build.

## Actual ERA build-only staging — 2026-12-28

Source commit `3eca22392edae424fe24511325372b2818c0f302`, tree `d15642cb219bf4b72d249168d20e063fb633c83d`.
Job `job_37ea1d87e2b7`: a clean exact Git checkout passed actual installer mode
selection, normal-install refusal, missing target, wrong variant, all seven
locked optimized executable builds, independent artifact/manifest/lock/script
readback, and occupied-prefix refusal. Marker
`PLATFORM-OWNED-AMF-BUILD-ONLY-PASS`, inner exit 0. The prior verified Rust
1.89 target cache was reused. Stage size approximately 22 MiB; no live
configuration directory, service, enrollment or privileged command was used.

Actual private build receipt SHA-256
`5d45fca739e7f8948d1383b8f6f4a4c749d74c47a087cb43fae486fd8ead3d16`.
The full private receipt is retained with the staged binaries; this public
ledger omits machine-local paths.

| Exact artifact | SHA-256 |
|---|---|
| arcum-zh-host | `852306c64e270fc83ef82d380ccebcec4a73ff7e43b0f33986433f17c17dab1e` |
| mini-horizon-app-install | `b63156298438799a6255250e744bb4050bf7cfa62e4cd58c15cc583d31ec2305` |
| mini-horizon-host | `309439ad5e332cf2ff85ec96039adcd6aeed2184c408863073a8189dec6050d3` |
| mini-horizon-local-pair | `cddd63aaa9f526e6e3228ee7afd3390d94f8f332a8ded28c8cd6d004d937489c` |
| mini-horizon-mcp | `0fd27c72be6c2d7bae00ea569af2b3f3b4b1a5b57268ed7bc5eab1b8a5300361` |
| mini-horizon-runtime-amf | `bc5950f6e8b03049744d726e0a03e593c5cea131244063f124578247369ac6fe` |
| zh-module-worker | `e1bad3e69c6538bb81f058dab40dcbff57d544a270b2cf6d48b922baecff4abc` |
| zero-horizon-panel | `5a11e8a5f6be4cf1c1491d827d6506acd7505eb2d9f9cf350aa5e133e5d32e85` |
| zero-horizon-terminal-v4 | `038cc06d202e672c25bc206cf0b9f1952a58c7e6b9a51cecf844f6440f7867ad` |
| zero-horizon-tls-proxy | `f51d23c719e873c9be7e3519081c421e0cc2224913eb964d2a069061ae8e9001` |

Native runtime features: external-auth,r2d2-provider. Terminal host is the
standard application client; its hash matches the independently optimized
Gateway expiry build. The receipt has release_signed=false,
activation_authorized=false, anp_production_ready=false. This is an unsigned
candidate, not a production install, protected Zero OS proof or launch
authorization.

AI work, NOT RELEASE, not independently reviewed by a human specialist.
