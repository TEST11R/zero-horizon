# ERA state paths

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Place this file beside zero-ssdb.service in /etc/systemd/system during the
coordinated unit change. This source copy does not install or restart anything.

* /var/lib/zero-ssdb/bin/ssdb is the permanent executable. Its SHA-256 must be
  a6022f6aa1dec2b64c8fa2ba5ff75d61dceccf89d420fc0408cd5c33aded9ef4.
* Intended WorkingDirectory=/var/lib/zero-ssdb and
  ReadWritePaths=/var/lib/zero-ssdb/state/store/ssdb. Deployment is
  /var/lib/zero-ssdb/state/store/ssdb/deploy and private enrollment is
  /var/lib/zero-ssdb/state/store/ssdb/enrolled. Preserve the scoped zbuild
  ACL on home, bin and state. The nested store stays 0700 sentinelx.
  This layout does not attest a service restart.
* /var/lib/zero-horizon holds separate panel and Terminal data. Preserve it,
  /var/backups, the original executable copies, candidates and evidence.
* The old production-state/ssdb under the deleted target was lost on
  2026-12-28. Fresh zero, notes and sellxbuy enrollments start empty.
  They cannot recover those records or stand in for Terminal data.

## Build and cleanup

Serialize with service changes. From trusted source, immediately before each
build, cleanup or cargo clean run
`/usr/bin/python3 -IB scripts/lab/guard-unit-paths.py ABSOLUTE_TARGET ...`
with every exact affected root including the actual Cargo target directory.
Only proceed on exit zero with independently owned disposable paths. Pin the
same explicit target-dir for Cargo. Never sweep target directories by name.
Abort on incomplete inspection, concurrent changes, mount aliases, mutable
symlinks, unverified indirect references or other protected material.
The guard checks system service metadata and permanent exclusions at a point
in time. It cannot interpose on arbitrary shell commands or prevent later
unit/path changes. Inspect other unit types and user managers independently.
The ERA build-only installer invokes it before staging. Ordinary ERA install
remains blocked.

## Historical CLI handoff

Source reference ssdb-grid 91f94d0aa63cd92cf0b6e2785e0f71d60f36b6bf,
crates/ssdb-reception/src/bin/ssdb.rs and src/deploy.rs. Check the executable
digest separately. See scripts/lab/HISTORICAL-SEEDED-RESTORE.md for prior
synthetic evidence.

1. For a fresh absent DIR only, the historical grammar is `init DIR`,
   `enroll DIR NAME public|private|vault [KEY=VALUE...]` and
   `table DIR NAME create TABLE SPEC...`. Reuse the approved provisioning
   script's exact profiles, schemas, limits and descriptor handling for all
   three names. Stop if those inputs are absent. Never infer them from the
   synthetic probe. The serving command is `serve DIR`.
2. Under independently verified quiescence and exclusive custody, preserve a
   consistent confidential deployment and enrollment copy and export each
   application with `backup DIR NAME FILE` to a new file. Record origin,
   generation, epoch, schema, identities, authenticated counts and content
   digests. Verify checksum lists. Do not assume online snapshot support.
3. Use a separate writable private clone of that same frozen deployment,
   isolated from live sockets and descriptors. Check source scope and generation.
   Use `restore COPY NAME FILE DEST` with an absent lowercase label, then
   `reconnect COPY DEST NEWNAME` with an absent application name. Quarantine
   failed slots. Never reconnect a failed restore. A standalone export lacks
   the source Rack and engine custody needed for this operation.
4. Verify the expected identity mapping and epoch transition, policy,
   table counts and canonical content digests using authenticated reads
   on the isolated engine before and after restart. Preserve original backup
   bytes and verify their hashes again. A successful reconnect alone is
   insufficient. Never run the synthetic seed probe against live state.

## Stage A6 isolated verification

The historical backup CLI reads the current Rack generation and exports one
application at a time. It provides no coordinated three-application online
snapshot guarantee. Require independently confirmed quiescence throughout
capture and a consistent confidential copy of deploy and enrolled. Prefer the
pre-serve capture. Never point this fixture at the installed tree. Keep the
original enrollment and frozen deployment under separate backup custody.

From the frozen deployment root, under pipefail, independently retain the
first field of `find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum`.
This pins relative names and file bytes. Require a complete verified copy,
no links, mounts, sockets or concurrent writers. This pin alone cannot
establish origin or quiescence.

    python3 -IB scripts/lab/test-stage-a6.py
    cargo build --locked --offline --release --manifest-path integrations/amf-upstream/Cargo.toml --example stage_a6_read

As the original enrollment UID/GID prepare a fresh private 0700 short path
/var/tmp/a6-XXXXXX containing ONLY frozen/ (a disposable exact deployment
copy), ssdb and probe (private executable copies of the approved historical
engine and stage_a6_read). Independently verify and retain both binary hashes.
Allow disk for a working clone and three new native exports. Run from source:

    python3 -IB scripts/lab/verify-stage-a6.py "$FIXTURE" "$DEPLOYMENT_SHA256" "$PROBE_SHA256"

Only the new db clone is served, over its own Unix sockets. Reconnect publishes
clone-local descriptors before the first read. Original frozen descriptors
are parsed only for identity comparison. The engine preserves flat identity
and issues distinct principals at epoch 2. The verifier requires exact table
IDs, generations and revisions, empty authenticated projections with no
continuation and SHA-256 of canonical JSON [] across two starts. Include
the engine's default records table in each app. This checks fresh empty
state only. Persist verified.json and native exports confidentially alongside
the matching original backup and verify their checksum list before cleanup.
Never promote the modified clone or its descriptors. On refusal quarantine
the fixture and investigate before any further action.
