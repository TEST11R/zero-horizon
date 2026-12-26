# Latest Zero Horizon checkpoint

**ZH-T088 — 2026-12-27**

[Open checkpoint](ZH-T088-2026-12-27.md)

Status: PARTIAL / NOT RELEASE. T088 performed a real `zero-horizon.service` restart and verified systemd ran the new `ExecStartPre --recover-only` successfully before Mini Horizon started; journal shows recovery complete and the new runtime reports Host OS mode, no raw CP167 socket and no Zero-native claim. Panel service was restarted to load T086 code. The Terminal V4 Admin-hardening release binary built and was installed with rollback copy, but Terminal was not restarted so current Admin/User sessions remain untouched and the new Admin code will load on next Terminal start. Ports 39443/39444/39445 all return 200. Power-loss/provider/off-host/full-platform recovery, independent crypto/security review, browser E2E, expired mutation grants, production owner proxy/signed boot, canonical SSDB/Auth/ANP/AMF and hardware remain open.
