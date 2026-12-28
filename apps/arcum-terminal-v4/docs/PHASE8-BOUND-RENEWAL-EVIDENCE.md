# Bound Phase 8 credential renewal

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The permanent resource, device key and connector are preserved. A current
Master issues a new short-lived one-use token bound to the exact existing
active generation and public key. Redemption verifies the signed existing
device, retires the prior generation, records the next read-only credential,
updates the exact identity rows and emits the renewal event atomically
under the native fence. An expired active credential can receive a fresh
explicit Master authorization; a revoked identity, wrong key/resource,
stale generation, replay or legacy broad-permission token cannot renew.
Exact status readback does not mint another credential.

Actual ERA job_07bbdb878c55: durable renewal fixture passed in 6.31s plus
91 native control/connector tests (6 opt-in ignored). The current Servers
identity UI can mint a bound renewal token, separate token from command
and exact current ship/generation; actual Chromium intercepted fixture
job_311ab1fdb911 passed renewal and revoke workflows. Actual optimized
connector and bridge test example built in job_473a79d9daa5. Real isolated
HTTPS job_caef94ebc252 passed existing device installation and fresh
renewal through the same actual connector, stable resource/key/connector,
generation increment and exact lookup, one renewal event, stale generation
refusal, revoked renewal denial, heartbeat revocation and Gateway Vault
proof. Test namespace and disposable data only. No live activation,
canonical GRID or remote worker transport claim.
