# Explicit owner provider selection and actual Terminal client

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This combines the verified Terminal client 34882cbe841c3c2a81f6d9a588e79ad30339ba1f and
Codex's owner provider mode implementation c4a847beba028fabe5db743d2b2f4d6c10accee6
without rewriting either history. Source still uses one existing Mini Horizon V2
platform Node/IPC and the existing Terminal V4 Gateway. Owner-only private
configuration can explicitly select local_llm disabled or local_zero_workload
with context_tokens 512 and threads 1, and R2D2 disabled or embedded with actual
pre-existing governance configuration. Disabled binding inputs are discarded
before artifact/key/connection access. Omitted modes preserve old config;
invalid/missing/unknown modes refuse.

Actual ARM64 Rust 1.89 release and strict feature checks independently
qualified Codex's source on ERA using the existing exact pinned native
dependencies (cloud HTTP 401 was not a source failure). Ten adapter tests
passed, four opt-in ignored. In addition:

- Both explicit disabled modes: real normal startup, positive signed catalogue,
  owner login/logout, intentionally nonexistent dormant model/governance files
  never opened; owner diagnostics confirmed CPU=false and R2D2=false (28.68s).
- Explicit R2D2 embedded, CPU disabled: the actual compiled Terminal V4 host
  factory test connected over its real authenticated ZHIP protocol to the
  running existing Zero Horizon startup executable. Real native R2D2 mean 4,
  exact typed result, durable native version 3 and replay refusal. CPU dormant
  config not accessed. Whole test 79.77s; actual host client 28.13s.
- Both explicit enabled: same running signed platform, actual Terminal host
  factory submitted R2D2, received its current verified result mean 4,
  native version 3, replay refused; actual pinned CPU model then generated
  8 tokens/27 bytes with verified HostManaged receipt. Owner login/logout
  and bound CPU=true/R2D2=true passed; whole test 106.52s, actual host client
  25.21s. This is actual cross-process product host transport, not a synthetic
  replacement for the runtime or its independent effect authority.

The cross-binary test is opt-in through test-platform-native.sh
AMF_PLATFORM_REAL_TERMINAL_CLIENT=1 with AMF_PLATFORM_EXTERNAL_METRIC=1.
The exact real host test executable is compiled and hash-verified, and
only the disposable fixture root/identity/private synthetic request is
accepted. No raw tokens printed. This is not a real live browser or
installed production Arcum Auth authority test. No live deployment,
production signing, ZeroProtected/hardware anti-rollback or ANP readiness
is claimed.
