#!/usr/bin/env bash
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
# Compile only. Never opens a store. Exit zero means API shape only.
set -euo pipefail
cd -- "$(dirname -- "$0")"
umask 077
scratch=$(mktemp -d)
trap 'rm -f -- "$scratch/build.json" "$scratch/page.rmeta"; rmdir -- "$scratch"' EXIT
cargo build --offline --message-format=json >"$scratch/build.json"
rlib=$(python3 - "$scratch/build.json" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    paths = {p for r in map(json.loads, stream)
             if r["reason"] == "compiler-artifact" and r["target"]["name"] == "libssdb"
             for p in r["filenames"] if p.endswith(".rlib")}
if len(paths) != 1:
    sys.exit("expected exactly one canonical libssdb library")
print(paths.pop())
PY
)
rustc --edition 2021 --crate-type lib --emit metadata -o "$scratch/page.rmeta" \
  -L "dependency=$(dirname -- "$rlib")" --extern "libssdb=$rlib" - <<'RS'
use libssdb::client::{Error, Filter, MatchRow, Operation, Outcome, Session};
pub fn page(session: &Session, request: [u8;16], columns: &[u8], filter: Filter<'_>,
            after: Option<u64>, max_rows: u8) -> Result<(Vec<MatchRow>, Option<u64>), Error> {
    let page = session.match_page(request, columns, filter, after, max_rows)?;
    Ok((page.rows, page.next_after))
}
pub fn submit(session: &Session, request: [u8;16], op: &Operation<'_>) -> Result<Outcome, Error> {
    session.submit_paginated(request, op)
}
RS
