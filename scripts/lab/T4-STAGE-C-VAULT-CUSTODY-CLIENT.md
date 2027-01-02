# Stage C shared Vault custody client

AI work, NOT RELEASE, not independently reviewed by a human specialist.

arcum_domain::vault_custody::VaultCustodyClient is a shared Unix-socket client.
NativeBridge::with_lab_vault_custody installs it explicitly at startup.
When installed, authenticated requests through /v4/gateway/invoke and /v4/gateway/providers/{id}/test send only the validated Ship, Pilot, provider and credential references, operation, nonce and approved payload to a private broker socket.
The broker protocol accepts only a matching response that reports witnessed closure and a numeric provider status. It does not retry.
Current Ship membership and provider binding are checked before dispatch and before returning a result.

The client is disabled by default, and the live runtime does not install it.
The ssdb-grid laboratory worker is in 3c606a01e4844c8bc65aedb2280b39938f19ba4c (docs/T4-LAB-CREDENTIAL-WORKER.md).
ssdb-grid lab broker admission layer: 9f4197e; confirmed-closure binding: b2c6828. Client payload limit is 16384 bytes (MAX_CUSTODY_PAYLOAD), matching the broker.
## Connected laboratory integration (2027-01-02)

Gateway requests now use compact 32-character hexadecimal identifiers and millisecond expiry, as required by the ssdb-grid broker.
The native runtime enables the client only when its private configuration contains the optional lab_vault_broker_socket.
It refuses live data directories and sockets that are not private and owned by the same user.
When enabled, the Gateway tab prepares a request, displays the exact request for approval, submits that same request once,
and displays the result only after confirmed Vault closure.

scripts/lab/start-stage-c-vault-lab.py starts the separate ssdb-lab-vault-broker recorder and broker processes and then the
native Gateway. It reads both startup configurations as one JSON object from stdin. Approvals must already exist.

Cross-repository rehearsal, after building both ssdb-grid binaries and the arcum-control test binary:
    T4_GATEWAY_TEST_BINARY=<arcum-control test binary> cargo test --locked --offline -p ssdb-authority --lib broker_process_end_to_end -- --ignored --nocapture

This rehearsal sends requests through the actual Gateway router in process, then through the separate broker, recorder and
worker processes to a loopback stand-in provider. Live runtime remains disabled by default. A real provider is not configured.

## Browser account acceptance (5.4)

From apps/arcum-terminal-v4, run:
    cargo test --locked --offline -p arcum-control --lib browser_account_signin_isolated_loopback -- --ignored --nocapture

This creates fresh isolated racks and serves the native runtime on loopback 127.0.0.1:39446.
Node, Playwright and Chromium are read from T4_BROWSER_TOOLS (default /data/zeromium-build/grok-hourly/tools/).
Chromium requests for the HTTPS test origin are forwarded to that loopback runtime. Account API calls are made from a
test-only document; the operator token is submitted through the real sign-in form. The runtime is restarted to check persistence.
