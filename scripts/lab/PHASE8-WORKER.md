# ERA worker supplement for 91e7818

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The parent manifest SHA-256 is `496f5450cc87c2e70d9056e110915ec34380540e013dda2f7950d087562a59d1`.
The separate `phase8-worker-supplement-91e7818/SHA256SUMS` digest is
`71367ba36c253a8e373ea36156ebbb13e02f1bdd8cdafa8a3779e5675043f572`.
It covers exactly ROLE.json and zh-t4-worker. ROLE.json binds the parent
manifest and wrapper digest. Neither file grants activation. Keep the signed
76c52a1 baseline intact. For lab review use distinct detached Ed25519
signatures over each manifest's exact bytes in its own directory. The
existing verifier pins still cover the old candidate only. Independent
verification and a reviewed pin update are required before any use.

## Build and rehearsal

The Terminal subtree at both 91e7818d2a1341b933656f29955b5bda5efb6bc1 and
ff2c51572cf854ab9a8c5ed9f9bcdfa7846251a9 is 4e024e7a404698affdf77f80e5c6119947ac163e.
From apps/arcum-terminal-v4 on ERA ARM64, Rust 1.95.0:

    cargo build --locked --offline --release -p arcum-zh-host --bin zh-t4-worker
    cargo test --locked --offline --release -p arcum-zh-host --bin zh-t4-worker --test files
    cargo clippy --locked --offline --release -p arcum-zh-host --bin zh-t4-worker --test files --no-deps -- -D warnings

Use test-phase8-worker.py as an unprivileged user with two private copies
of the verified wrapper and helper as positional arguments. This runs only
the disposable status pairing checks. test-phase8-supplement.py compares
the staged pair in a private fixture. These checks do not attest live traffic.

## Separate retained evidence

* Map mini-horizon-runtime-amf to /usr/local/bin/mini-horizon-runtime as
  identical bytes. Require trusted AMF config, explicit platform enablement,
  and /usr/local/bin/zh-module-worker with its exact sibling zh-t4-worker.
* Keep the panel and proxy script hashes distinct from Python's image hash.
  The Terminal launcher uses Bash and execs the proxy supervisor, which
  launches arcum-zh-host and the proxy. Require trusted systemd units and
  drop-ins, environment/PATH resolution, and the exact /usr/bin/env,
  python3, bash and /bin/bash resolution chain. The helper also needs
  /lib/ld-linux-aarch64.so.1, libc.so.6 and libgcc_s.so.1.
* Require an independent approved system image or authenticated distro
  package provenance plus exact artifact digests and effective paths.
  Do not populate retention pins by reading the running host. Other
  installer members (zero-horizon CLI, arcum-admin, arcum-operations,
  arcum-schema) are outside both packages. Do not copy or replace them.
  If needed in the deployed configuration, attest them independently.
* Require an independent launch observer to bind the exact images, scripts,
  sibling execution and authenticated HTTP observations. The artifact
  comparison alone does not prove the serving processes or SSDB recovery.
