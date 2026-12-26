# Latest Zero Horizon checkpoint

**ZH-T082 — 2026-12-27**

[Open checkpoint](ZH-T082-2026-12-27.md)

Status: PARTIAL / NOT RELEASE. Full-runtime `.zhbak` restore now uses a durable transaction journal and startup guard. The Panel recovers prepared transactions after process death or fails closed on invalid recovery state; Mini Horizon refuses to open its durable store while the guard is active. Panel recovery tests pass 21/21, including real subprocess SIGKILL at three restore cutpoints; Rust runtime startup guard test and full release suite pass under non-root Rust 1.85 (230 passed, 0 failed, 1 ignored across 41 harnesses); strict Clippy with `-D warnings` and full component `ci/check.sh` pass. This is process-crash qualification only, not physical power-loss/provider snapshot rollback, off-host backup, or independent cryptographic review. No live service was restarted or live bundle restored. ZH-051/052/053 acceptance gates remain open.
