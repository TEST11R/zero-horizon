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
