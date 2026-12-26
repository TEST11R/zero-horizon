# Latest Zero Horizon checkpoint

**ZH-T084 — 2026-12-27**

[Open checkpoint](ZH-T084-2026-12-27.md)

Status: PARTIAL / NOT RELEASE. Terminal V4 Admin login/sign-out now accepts a strict exact-origin or verified same-origin Fetch Metadata/Referer fallback and rejects duplicate, contradictory and cross-site evidence. Admin-origin tests pass 3/3; `arcum-control` tests 68/0/2 ignored; full Terminal V4 workspace tests 180/0/5 ignored across 27 harnesses. Rustfmt and non-strict Clippy pass for the changed Admin file, while strict Clippy remains blocked by pre-existing `arcum-domain` warnings. This is not signed-in Admin browser E2E; the live service was not deployed/restarted and an owner-issued temporary operator token is still required. ZH-051/052/053 acceptance gates remain open.
