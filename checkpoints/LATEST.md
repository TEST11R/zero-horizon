# Latest Zero Horizon checkpoint

**ZH-T087 — 2026-12-27**

[Open checkpoint](ZH-T087-2026-12-27.md)

Status: PARTIAL / NOT RELEASE. T086's recovery pre-start hook, runtime binary, Panel helper and rendered CLI were installed on `era` with rollback copies; systemd was reloaded without restarting any service. `zero-horizon.service` now has `ExecStartPre=zero-horizon-panel --recover-only` before Mini Horizon starts. The recovery-only command was manually run as the service user and succeeded without TLS/listener startup. All three HTTPS endpoints returned 200; runtime, Panel and Terminal services remain active with their original PIDs. The runtime process itself has not been restarted, so the new pre-start hook has not yet been exercised by a real service start/reboot. Power-loss/provider rollback, full-platform/off-host recovery, crypto/security review, owner proxy, signed measured boot, browser E2E and canonical services remain open.
