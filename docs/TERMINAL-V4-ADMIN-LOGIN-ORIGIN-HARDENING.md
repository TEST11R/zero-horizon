# Terminal V4 Administration browser-origin validation

**Date:** 2026-12-27 IST  
**Scope:** `apps/arcum-terminal-v4/crates/arcum-control/src/native_admin.rs`  
**Status:** source/test qualification only; not deployed; signed-in browser E2E remains open.

## Behavior

The Administration login and sign-out POST handlers call one shared origin gate before processing the operator token or clearing the session. The gate now:

- accepts one exact configured `Origin` header, using the existing exact-origin comparator;
- rejects duplicate or non-text Origin, Fetch Metadata and Referer headers rather than selecting one value;
- when Origin is absent or `null`, requires browser Fetch Metadata `Sec-Fetch-Site: same-origin` or an exact configured-origin Referer with a path boundary;
- rejects `same-site` and `cross-site`, missing evidence, suffix/port-confusion Referers and contradictory Referer data when Fetch Metadata claims same-origin;
- uses `Referrer-Policy: same-origin` on the Admin page/assets so a same-origin form submission can provide the bounded Referer fallback when browsers omit Origin.

The check is a CSRF boundary, not operator authentication. The existing exact operator token validation and read-grant authorization remain mandatory. Cookies remain `Secure`, `HttpOnly`, `SameSite=Strict`, host-only and bounded by the operator session TTL.

## Tests

Inline `admin_origin_tests` cover exact Origin, Origin-null + same-origin Fetch Metadata, case-insensitive Fetch Metadata, exact Referer fallback, missing evidence, blank/null Origin without secondary proof, cross-site/same-site, hostile origin/Referer suffixes, port mismatch, duplicate headers, contradictory Referer and the page Referrer-Policy.

- Rust 1.89 `rustfmt --edition 2021 --check crates/arcum-control/src/native_admin.rs`: PASS.
- `cargo test --locked --offline -p arcum-control admin_origin_tests`: **3/3 PASS**.
- `cargo test --locked --offline -p arcum-control`: **68 passed / 0 failed / 2 ignored** (two existing tests require a non-root connector socket setup).
- `cargo test --locked --offline --workspace` — **180 passed / 0 failed / 5 ignored across 27 harnesses** under Rust 1.89.0.
- Non-strict `cargo clippy --locked --offline -p arcum-control --all-targets --all-features` exits 0; warnings remain in existing domain/store/other control code but not in `native_admin.rs`. Strict Clippy `-D warnings` remains blocked by 11 pre-existing `arcum-domain` warnings.
- Evidence: `/data/zeromium-build/live-apps-grok/ZH-051-053-EXECUTION-EVIDENCE-20261226/T084-ADMIN-ORIGIN-VERIFICATION.RECEIPT.txt`.

## Boundaries

This change does not mint, broaden or alter operator permissions and does not create an Admin token. No token was read or copied into chat. No live Admin service binary was rebuilt, installed or restarted. The browser acceptance check still requires the account owner to use a valid short-lived Admin operator token in the browser and complete the signed-in E2E. Do not mark ZH-051.08 DONE from unit tests alone.


## Live binary staging (ZH-T088, 2026-12-27 IST)

The Rust 1.89 release `arcum-zh-host` binary built successfully and was installed at `/usr/local/bin/arcum-zh-host` with rollback copy `/usr/local/bin/arcum-zh-host.pre-zh-t084-admin-origin-20261226T202231Z`. The live `zero-horizon-terminal-v4.service` was not restarted, so the running host process still maps the prior binary; the updated Admin origin handler takes effect on the next service start. Ports 39444 and 39445 remained HTTP 200. Signed-in Admin browser E2E and owner-issued short-lived operator credentials are still required; ZH-051.08 remains IN PROGRESS.
