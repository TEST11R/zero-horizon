# Zero Workload private signed file-read transport adapter

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Codex commit 444b5b629f824dd1533be9c5596b958fc5a50e40: exact three source
blobs verified on ERA. The native adapter refuses unbound channels and
requires current enrollment, signed exact lease and dispatch, one-use
custody and independent closure before output. It permits only the typed
bounded FileRead operation, not arbitrary shell or write. Actual ERA
job_c0f00ab3fe6a passed five Rust Unix-socket-pair tests, strict Clippy
and optimized build with offline generated lockfile. Tests use disposable
keys and test custody, not an enrolled remote VPS. Runtime wiring, durable
custody and actual cross-node authenticated stream remain separate gates.


## Authenticated owner handoff

Codex public commit dd1075f1109f9e79b26c44d4a4406746c0a1e86e: five exact
published source blobs verified on ERA. Actual job_da6c2ea5542d passed ten
Unix-socket tests, strict Clippy and offline locked optimized build with
rustix pinned to 1.1.6. Linux peer credentials and socket cookie must
match the owner-provisioned provenance, current signed enrollment,
resource/tool/policy and canonical dispatch digest. The pinned owner
revalidates on consumption and independent closure. No listener, arbitrary
stream lookup, unauthenticated peer, or automatic reconnect; no production
owner provisioning or cross-node execution verified. The independently
tested but unpublished private durable custody patch is not included.
