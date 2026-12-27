# Mini Horizon and AI Runtime development checkpoint

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Zero Horizon orchestrates Mini Horizon V2, whose amf-adapter wraps canonical AMF. Each node's AMF communicates with peer AMFs through its own routing, relay, discovery and ANP components. Arcum Horizon is the separate master AMF for federation. This is the intended topology. No transport was activated by these changes.

## Reproduction and evidence

- Panel change 774ca272f368439a4c453323469348adc1b77afe and test 99ff3208e023de6709cd847fe6255b5af4f09899 on Zero Horizon base 55bda9bd264c3e1ae516241207ddd02931a29325.
- Run `python3 tests/panel_runtime_intent.py` in an isolated machine with loopback 39443 free. The HTTPS test passed with an ephemeral test certificate, temporary data directory and generated test token. It checks authentication, JSON request headers, seven malformed updates, saved state, mode 0600 and no activation. A separate headless Chromium run saved and reloaded master hostname and thread count at /#fabric and /#ai.
- V2 ac5d4d0f7f1484b3c5dd36c00ecb121778a3b241 on 5df3e9c71a4a3b7f10878def1a1074c459b72456. An authenticated tenant's provisioning code can opt into `Catalogues::register_r2d2_slot`. This adds ai.r2d2 for ai.distributed-intelligence. Adapter contract version 1.0.0 is independent of the 0.1.0 R2D2 workspace at TEST11R/r2d2 981fe34a3fe81630c48b5fa1f619e8ec7d84eb46.
- Rust 1.85.0 offline locked workspace tests passed in an isolated partial source checkout. 88 passed across library, amf_adapter, bootstrap, local_runtime, native_host, provider_package, provider_wire and recovery. Strict all-target Clippy passed on the same checkout. This excludes other integration targets and canonical-runtime.

## Boundaries and remaining work

The panel writes two independent versioned preferences files in the configured data directory. No daemon consumes them yet. No installer, process manager or live service was changed. Verify catalogue and Guard telemetry, local model health and effective settings from authenticated runtime observations before displaying them as active. ANP stays closed until qualified.

Terminal V4 /v4/mcp remains Ship-local. Its upstream slot still needs a verified Arcum Auth principal bound to Ship and member, current catalogue pin and canonical Guard revalidation immediately before dispatch, followed by destination effect authorization. Never convert discovery, local approval, registration or planning into permission. Neither local inference nor R2D2 receives direct storage or root access. Canonical service revision coordination, restart and revocation tests, provider launch, remote transport qualification and signed deployment remain open.
