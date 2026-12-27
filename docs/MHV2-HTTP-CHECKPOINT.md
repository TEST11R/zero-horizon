# Terminal HTTP and host identity checkpoint

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Zero Horizon branch work/mhv2-panel-intent-55bda9b starts this batch at 413463bda959dd56c36f961fbde466f032d589f2.

- 4f282a2bea99ee8bc3c75f258c26780e06ab5567 adds serve_native_with_amf. The trusted factory receives an in-process resolver that rereads the protected account session and reselects current Ship membership on every check. Missing, expired, revoked or wrong active Ship sessions are rejected.
- 74c3939289e6213e21e318b7f175077156ef688d adds terminal_factory. A trusted host binds the enrolled canonical port, configured tenant, router and expected Ship. The resolver supplies the pilot and current expiry. No RPC field can set identity. Discovery expires no later than the Terminal session.
- The HTTP fixture through 106a75ea61d976b98b9213b34f679cca76fffcf4 exercises this composition on the actual native listener. Its disposable launch directory, local Terminal store, in-memory canonical Guard, one-use inventory lookup and read-only echo destination are test resources only. No production destination was supplied. Never install the lab as a service.
- Mini Horizon V2 fc233b1694bd8093802473a895d412a05be5fe9b adds stage_intelligence_provider for local LLM and R2D2. The only binding operation is ai.infer. Both start unqualified. No provider was launched. The HTTP consumer remains pinned to 3874c91da70006b5d0b74a404f74b95457330626 and AMF a71d5aa57d01c752aba6074050e9cb1c13415643.

## Reproduce in an isolated development checkout

Use a private working directory whose ancestors satisfy Terminal's existing ownership checks. Keep loopback 18792 free. From the Zero Horizon repository root run the following commands.

```sh
cargo build --locked --manifest-path integrations/amf-upstream/http-lab/Cargo.toml
python3 tests/terminal_amf_http.py integrations/amf-upstream/http-lab/target/debug/amf-http-lab
```

The locked build was verified with Rust 1.89 and local Cargo source replacement for the GitHub connector copies of both pinned private repositories. Native HTTP checks passed for unauthenticated, wrong Ship, wrong pilot, mismatched active Ship, revoked and expired sessions, spoofed parameters, expired call, one exact call and replay. Terminal arcum-control library tests had 74 passes and two ignored tests. Both consumer tests passed with strict Clippy. The separate available V2 source subset passed 89 tests and strict Clippy.

## Panel review pending

The panel script on this branch is unchanged by this batch. Automatic approval review denied the whole-file replacement due to unrelated privileged paths. The six hunks at docs/review/panel-catalogue-observation.diff (faffcbab52e73ada496c3fd44308d8c114bdd10d) are unapplied review material. The edited development copy passed the same HTTP test with --panel --browser, which also needs free loopback ports 39443 and 39444, OpenSSL, Playwright and Chromium. A disposable TLS proxy forwarded only discovery to the real native route. The panel required a valid panel session and the same-host Terminal cookie. A missing session or revocation removed access. The browser displayed the matching catalogue digest. The reviewed design requires a trusted ZH_PANEL_TERMINAL_CA for the loopback certificate and does not accept editable readiness data.

No production Arcum Shield or Arcum Zero destination, live SSDB connection or signed host release was exercised. Local connector policy alone does not establish AMF destination rights. Standard launchers still default to no upstream. ANP remains closed.
