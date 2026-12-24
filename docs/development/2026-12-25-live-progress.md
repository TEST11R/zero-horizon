# Zero Horizon live development progress — 2026-12-25

> **AI work, NOT RELEASE, not independently reviewed by a human specialist.**

## Target and boundaries

- Repository: `TEST11R/zero-horizon`
- Development branch: `work/project-status-sync`
- This record is a development-session handoff, not a release or deployment claim.
- No changes were made to `main`, `TEST11R/arcum-terminal-v4`, `TEST11R/zero-app`, or `/data/gpt-zero`.
- No production service was restarted or reconfigured; no production token or credential was created or changed.

## Work completed and committed before this record

The following Rustup discovery hardening is present in the active branch history at commit
`0c1ab3a33b8cffdda64237167fb9336beacbca27`:

- Distinguish the Rustup toolchain home from a distro-provided Cargo installation.
- Prefer the discovered Rustup proxy and retain the discovered Cargo proxy ahead of fallback paths.
- Handle the root-user case where inherited `CARGO_HOME` points at an unsuitable path while `RUSTUP_HOME` is available.

## Tests directly run and observed for that revision

These results were run against the branch at `0c1ab3a33b8cffdda64237167fb9336beacbca27`, before the subsequent commits listed below. They are not represented as a fresh test run against the current tip.

- Disposable installer integration: 2/2 passed.
- Mini Horizon install CLI: 1/1 passed.
- `arcum-store --lib`: 26/26 passed.
- `arcum-zh-host --bin arcum-zh-host` HostFacts integration filter: 2/2 passed.
- Root-user Rustup simulation with inherited invalid `CARGO_HOME`: passed; selected the available managed Cargo/Rustup homes.

Formatting checks were not clean across the concurrently modified workspace; no claim of full-workspace formatting success is made.

## Read-only host smoke checks

On host `era`, read-only probes observed HTTP 200 for the panel and the Terminal V4 user/admin roots, and HTTP 302 routing from the panel to the user/admin services. Existing services were active during inspection. This was not authenticated browser E2E and did not verify PTY, File Manager, Admin grants, or receipt acceptance.

The expected panel/user/admin token files were not present at the inspected paths. No credentials were generated or written. No browser automation runtime was installed on that host at inspection time.

## Subsequent active-branch development reviewed

The active branch subsequently advanced through these implementation commits:

- `4a0e6b965d07` — prefer discovered Rustup proxy before fallback home.
- `e75377b8f35c` — keep discovered Cargo proxy ahead of fallback path.
- `0c1ab3a33b8c` — distinguish Rustup home from distro Cargo.
- `b8c500902307` — pin Terminal File Manager directories and deny linked targets/workspace-root mutation.
- `24e45dd8fdc0` — reap Console PTY child before acknowledgement and reject false closure.
- `47679ed7af08` — keep Console claims pending independent closure on disconnect and expiry.
- `2b9ce2f06224` — persist owned Zero Workload exits and retain uncertain host reservations across restart.

The later File Manager and owned-exit changes were reviewed at source/queue level in this session; the new qualification suites were not run by this session. The latest bulk test queue continues to mark `ZH-OWNED-EXIT`, `ZH-CONSOLE-PERSISTENCE`, `ZH-PTY-LIFECYCLE`, `ZH-FILE-WORKSPACE`, `ZH-HOST-FACTS-UPGRADE`, and `ZH-HOST-FACTS` as pending. Its scope notes explicitly limit the current local tests and do not claim signed supervisor closure delivered to Terminal, genuine signed-in browser qualification, or live HostFacts authority.

## Next qualification gates

1. Run the exact pending `ZH-OWNED-EXIT` and `ZH-FILE-WORKSPACE` commands on the current branch tip in an isolated disposable Linux environment; record exact source SHA and logs.
2. Complete signed-in browser E2E for Terminal V4, including independent closure, slot recovery, restart, and durable receipt correlation.
3. Qualify live HostFacts grant/upgrade against the actual authority loader, not only synthetic grants.
4. Continue native SSDB, independent attestor, cross-host AMF/ANP, and Zero OS hardware/rollback gates only with their required isolated fixtures and evidence.

Do not mark a queue item passed from a compile-only result, a fixed-helper test, a scripted browser fixture, or a smoke probe. Preserve the explicit pending/blocked statuses until their stated acceptance evidence exists.
