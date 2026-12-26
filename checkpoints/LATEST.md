# Latest Zero Horizon checkpoint

**ZH-T086 — 2026-12-27**

[Open checkpoint](ZH-T086-2026-12-27.md)

Status: PARTIAL / NOT RELEASE. T086 fixes the recovery boot-order gap: systemd `zero-horizon.service` now runs the Panel's `--recover-only` preflight before Mini Horizon starts, even when the HTTPS Panel is disabled. Invalid journals fail the pre-start command; the runtime guard remains a second boundary. The startup status token is now `zero_native_owner_proxy_verified`; legacy `zero_native_broker_reachable` is treated as unknown, and Auto stays Host OS while the production owner proxy is absent. Installer and Panel recovery helper retain executable Git modes. Panel tests 28/28, broader integration 33/33, full component CI 269/0/1 ignored across 47 Rust harnesses, strict Clippy, builds and Python CI pass. No live unit was installed/restarted, so `era` still requires an approved maintenance install to pick up the new preflight. Power-loss/provider rollback, crypto review, browser E2E, owner proxy, signed measured boot, canonical services and hardware remain open.
