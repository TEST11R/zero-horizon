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
