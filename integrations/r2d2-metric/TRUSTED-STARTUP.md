# Trusted startup and application boundary

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The embedded deterministic metric provider is optional. It uses the existing Mini Horizon V2 AMF Node and Zero Horizon owned-effect receipt; Terminal V4 consumes the existing authenticated ZHIP gateway. No second listener, router, AMF Guard, identity issuer, workload engine or exposed SSDB connection is introduced. The application does not receive the governance key, grant record, native connection descriptor or raw SSDB interface.

## Provisioning prerequisites

The independent operator must establish a current signed connector and publisher record in the canonical AMF table, a separately enrolled native SSDB governance table, and an independently issued current R2D2 metric grant. The current runtime does not issue these grants. The existing R2D2 canonical governance checkpoint must be authenticated with its separately held private governance key. For first provisioning, the operator supplies a fresh authority with no prior Cargo history to R2D2's initial_metric_state and inserts its result once via NativeMetricStore::provision. Do not replace an existing state or retry an ambiguous mutation. There is no production owner signing or anti-rollback qualification in this candidate.

The dedicated store has an 8192-byte maximum record; actual lab enrollment with request_bytes=16384 and output_bytes=16384 passed native read/write/restart and revocation. A smaller existing policy may refuse an operation before or after mutation. Such refusal is fail-closed and requires independent inspection, never automatic replay or a policy bypass. Any future owner-approved production budget must be qualified against the actual storage protocol, and no live production policy is changed by startup.

## Optional trusted startup configuration

Build the existing mini-horizon-runtime-amf with external-auth and r2d2-provider features. On the owner-controlled private configuration, add this object, while retaining the existing AMF/Arcum Auth fields:

```json
{
  "r2d2": {
    "connection_file": "/absolute/owner-private/r2d2.connection",
    "table": "r2d2-governance",
    "governance_key_file": "/absolute/owner-private/r2d2.key",
    "grant_id": "<independently provisioned current grant reference>",
    "ship": "<authorized Ship>",
    "pilot": "<authorized Pilot>"
  }
}
```

Paths must be canonical absolute regular files with mode 0600, one link, matching runtime UID and owner-private 0700 parent. The key is raw 32–128 bytes, not a command-line argument or repository file. The table must differ from the AMF catalogue table. The app cannot supply or alter this binding. Startup rejects absent/expired/revoked governance, invalid owner scope or missing signed current connector; the provider is absent if no config is supplied. The configured owner scope is narrow: the current integration is the Terminal V4 first-client binding, not general multi-app authentication.

The provider calls the same existing AMF status catalogue, canonical Guard and destination authorization. Use the existing amf/submit then amf/result flow with exact service ai.distributed-intelligence, operation metric.calc and canonical bounded JSON samples, signed current digest/revision, expiry and unique nonce. Direct synchronous external execution is refused. The durable state reserves before the deterministic effect and returns only after exact native compare-and-swap readback; any uncertainty is withheld. At actual disclosure, current identity, signed catalogue/publisher, independent destination grant and original native R2D2 grant are rechecked.

The panel's durable_governance flag describes an explicitly bound adapter, not live health, grant issuance or production anti-rollback. ANP remains unqualified; no production remote execution or full Alpha/Omega/Nano Droid capability generalization is asserted.
