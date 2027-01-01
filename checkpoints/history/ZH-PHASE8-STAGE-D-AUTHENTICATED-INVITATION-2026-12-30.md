# Phase 8 Stage D — isolated authenticated Human invitation qualification

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Owner explicitly approved the isolated authenticated one-time Human invitation
source contract. Exact qualified source:
`f57e068f500b2053c9b0482409564b400f8440b8`, tree
`b3bcaf8c92814d9528ad0bc3159bf943bf61e547`, parent
`6b4e57a86f0c111898e2dbda69a3c65678135b53`.

The existing native control router now exposes authenticated POST issue and
revoke. It requires exact current Human Master, Ship, policy and active
operator-session fence, expected same origin, bounded request and TTL, and
native atomic invitation/intent/Activity mutation. The OS CSPRNG generates 32
bytes; only the scoped digest is persisted. A duplicate issuance request
cannot recover or replace the secret; post-commit loss of authority withholds
the response. Issuance does not authenticate the recipient, add a membership,
create an account, mint a session, or enable production transport.

## Actual ERA evidence

Rust and Cargo 1.89.0 ARM64, locked and offline; tracked native profile manifests
copied only into an isolated checkout, lock SHA-256
`104eb48b0d944e3e7d33869253f9b961367a2266c02154f61a1a95d3d4168427`.
Canonical client `a1bad442dc705457b856f17a1f7124bac0dcef78`; exact existing
native fixture engine SHA-256
`22916efce528cf509b45944eb475ff00b6e39b8878465a4de3517f33f484208e`.
All nine files under the selected vendor checksum manifests verified. Private
dependency cache used no credentials and remained offline.

- Optimized native-grid build: PASS (1m51s); test selector without live feature
  selected **zero** tests and provides no test qualification.
- Optimized native-grid,live library test binary: compiled PASS 53.68s;
  SHA-256 `00ba1e4168809ebffa5f0955e43b8ad15d8d34625a3ac5e53256d34699cfa75b`.
- Actual `actual_native_master_issues_once_and_revokes_invitation`: **1 passed,
  0 failed**, 86 filtered, 10.10s. Real operator login, crossed Ship/origin,
  invalid TTL, stale revision, Crew denials, exact Master issuance, duplicate
  refusal, no session cookie, private no-store response, metadata-only native
  directory, revoke and no roster expansion.
- Existing `actual_native_operator_directory_router`: **1 passed, 0 failed**,
  86 filtered, 4.93s on the same executable.
- `cargo test --offline --locked --release -p arcum-domain --lib ship_invitation`:
  **7 passed, 0 failed**, 56 filtered (21.38s optimized build). Includes hash-only
  durable representation, expiry, revocation, wrong recipient/secret and
  crossed/revised authority refusal.
- Strict release Clippy native-grid,live library: exit 101, 11 existing
  arcum-domain errors (unchanged source). Nonfatal scan exit 0, zero primary
  lint locations overlapping the three changed source files' added lines.
  No strict pass is claimed.

The first offline test attempt lacked the canonical vendor replacement and
failed before compilation (preserved). First selected test failed at Master
login because the disposable session path had a world-writable /var/tmp
ancestor. The exact same compiled binary was rerun under an independently
guarded private fixture root owned by UID 993, mode 0700, with root-owned
0755 /, /var and /var/lib and no delegated write ACLs. It passed without any
product authorization changes. Both native route tests used real in-process
HTTP routing and isolated canonical Unix sockets, never TCP or a browser.

Durable ERA evidence: 18 checksummed files in the guarded
`verified-stage-d-authenticated-invite-20261230` evidence directory,
manifest SHA-256
`febe8737b5e61de857b1d7c76cec548991e05c28cbcf9ddebcc3458c8e8269f3`.
After rechecking evidence the isolated private Cargo cache, target and
empty fixture directory were removed; source preserved. Root usage 82%,
data 84%. No live deployment, signature, production credentials, new TCP
listener, browser-policy retry or production ANP/R2D2.

## Remaining boundaries

This is a qualified source contract, **not Stage D completion**. Independent
recipient identity and actual operator session provisioning remain external
authority boundaries; no bearer-only redeem/login or automatic account
activation has been implemented. Browser acceptance and live release remain
unqualified; the isolated native tests are not substitutes for those gates.
