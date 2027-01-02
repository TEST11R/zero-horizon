# Stage C shared Vault custody client

AI work, NOT RELEASE, not independently reviewed by a human specialist.

arcum_domain::vault_custody::VaultCustodyClient is a shared Unix-socket client.
NativeBridge::with_lab_vault_custody installs it explicitly at startup.
When installed, authenticated requests through /v4/gateway/invoke and /v4/gateway/providers/{id}/test send only the validated Ship, Pilot, provider and credential references, operation, nonce and approved payload to a private broker socket.
The broker protocol accepts only a matching response that reports witnessed closure and a numeric provider status. It does not retry.
Current Ship membership and provider binding are checked before dispatch and before returning a result.

The client is disabled by default, and the live runtime does not install it.
The ssdb-grid laboratory worker is in 3c606a01e4844c8bc65aedb2280b39938f19ba4c (docs/T4-LAB-CREDENTIAL-WORKER.md).
Still required: a broker service connecting this socket protocol to that worker, connection of the Gateway tab, and a real provider if the owner configures one.
Stage C 4.1/4.2 therefore remains partial.
