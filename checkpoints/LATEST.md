# Latest Zero Horizon checkpoint

**ZH-T089 — 2026-12-27**

[Open checkpoint](ZH-T089-2026-12-27.md)

Status: PARTIAL / NOT RELEASE. T089 fixes an adopted-child test fixture race with atomic marker publication and re-runs the full Mini Horizon CI (Rust 269/0/1 ignored across 47 harnesses; Python groups 12/8/2/33; release build) plus Terminal V4 default workspace tests (180/0/5 ignored across 27 harnesses). Focused Panel recovery tests pass 28/28. Runtime/Panel/Terminal services remain active; recovery ExecStartPre returned 0. Physical power-loss/provider/off-host recovery, independent specialist crypto/kernel review, production CP167 owner proxy, signed D4 boot, canonical SSDB/Auth/AMF/ANP integration, Terminal browser E2E and native hardware remain open. Local commit only; not published to GitHub.

## Previous checkpoint

**ZH-T088 — 2026-12-27**

[Open checkpoint](ZH-T088-2026-12-27.md)

Status: PARTIAL / NOT RELEASE. T088 performed a real `zero-horizon.service` restart and verified systemd ran the new `ExecStartPre --recover-only` successfully before Mini Horizon started; journal shows recovery complete and the new runtime reports Host OS mode, no raw CP167 socket and no Zero-native claim. Panel service was restarted to load T086 code. The Terminal V4 Admin-hardening release binary built and was installed with rollback copy, but Terminal was not restarted so current Admin/User sessions remain untouched and the new Admin code will load on next Terminal start. Ports 39443/39444/39445 all return 200. Power-loss/provider/off-host/full-platform recovery, independent crypto/security review, browser E2E, expired mutation grants, production owner proxy/signed boot, canonical SSDB/Auth/ANP/AMF and hardware remain open.
