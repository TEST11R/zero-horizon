#!/bin/sh
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
# Only synthetic data in a new, private directory. Never supply a live DB.
set -eu
[ "$#" -eq 0 ] || { echo "usage: SSDB_BIN=... SSDB_SHA256=... $0" >&2; exit 2; }
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
bin=$(realpath "${SSDB_BIN:?set a qualified SSDB CLI path}")
expected=${SSDB_SHA256:?set the verified CLI SHA-256}
case "$expected" in *[!0-9a-f]*) exit 2 ;; esac
[ "${#expected}" -eq 64 ] && [ -x "$bin" ] && [ -f "$bin" ] || exit 2
umask 077
dir=$(mktemp -d "${TMPDIR:-/tmp}/zh-ai-archive-native.XXXXXXXX")
db="$dir/db"
cli="$dir/ssdb-cli"
pid=
cleanup() {
    if [ -n "$pid" ]; then
        timeout 15 "$cli" stop "$db" >/dev/null 2>&1 || kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf -- "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cp -- "$bin" "$cli"
chmod 700 "$cli"
[ "$(sha256sum < "$cli" | cut -d ' ' -f 1)" = "$expected" ] || { echo "SSDB binary digest mismatch" >&2; exit 2; }
printf '%s\n' AI_JOURNAL_DISPOSABLE_V1 > "$dir/fixture-marker"
# Build on the pinned dependency graph before starting a database.
cd "$root"
timeout 240 cargo test --locked --offline --lib --no-run
timeout 30 "$cli" init "$db" >/dev/null
connection=$(timeout 30 "$cli" enroll "$db" aijournallab private wake_maximum=100 records=64 first_row=1 last_row=18446744073709551615)
timeout 30 "$cli" table "$db" aijournallab create ai-journal-lab "!text" bytes >/dev/null
case "$(realpath "$connection")" in "$db"/*) ;; *) echo "enrollment escaped disposable DB" >&2; exit 1;; esac
start() {
    "$cli" serve "$db" > "$dir/engine.log" 2>&1 &
    pid=$!
    i=0
    until [ -S "$db/apps/aijournallab/nsoe.sock" ]; do
        kill -0 "$pid" 2>/dev/null && [ "$i" -lt 150 ] || { echo "disposable SSDB failed to start" >&2; return 1; }
        i=$((i+1))
        sleep 0.1
    done
}
stop() {
    timeout 20 "$cli" stop "$db" >/dev/null
    wait "$pid"
    pid=
    test ! -S "$db/apps/aijournallab/nsoe.sock"
}
phase() {
    AI_JOURNAL_LAB_ROOT="$dir" AI_JOURNAL_LAB_CONNECTION="$connection" AI_JOURNAL_LAB_PHASE="$1" \
        timeout 90 cargo test --locked --offline --lib tests::native_ai_launch_journal_restart -- --ignored --exact
}
# Save the actual authentic canonical archive before the first launch.
timeout 30 "$cli" backup "$db" aijournallab "$dir/before.ssdb" >/dev/null
archive_sha=$(sha256sum < "$dir/before.ssdb" | cut -d ' ' -f 1)
# Restore and reconnect while this authentic archive is current, before
# the launch. The retained archival enrollment becomes stale only after
# the original advances. Never replace the original current descriptor.
timeout 30 "$cli" restore "$db" aijournallab "$dir/before.ssdb" archived >/dev/null
restored=$(timeout 30 "$cli" reconnect "$db" archived archivedapp)
case "$(realpath "$restored")" in "$db"/*) ;; *) exit 1 ;; esac
test "$(realpath "$connection")" != "$(realpath "$restored")"
start
phase seed
stop
test "$(sha256sum < "$dir/before.ssdb" | cut -d ' ' -f 1)" = "$archive_sha"
# Native SSDB already refuses this previously valid archive after the
# current journal advances. Treat that refusal as evidence, never work
# around it: the safe stale-view test uses the earlier valid enrollment.
if timeout 30 "$cli" restore "$db" aijournallab "$dir/before.ssdb" latearchive > "$dir/stale-restore.log" 2>&1; then
    echo "unexpected acceptance of previously observed stale restore" >&2; exit 1
fi
grep -F 'backup manifest or ciphertext failed verification' "$dir/stale-restore.log" >/dev/null
echo "AI-JOURNAL-LATE-ARCHIVE-REFUSED"
start
phase check
AI_JOURNAL_LAB_ROOT="$dir" AI_JOURNAL_LAB_CONNECTION="$connection" \
    AI_JOURNAL_ARCHIVE_CONNECTION="$restored" \
    timeout 90 cargo test --locked --offline --lib tests::native_ai_stale_archive_recovery -- --ignored --exact
stop
test "$(sha256sum < "$dir/before.ssdb" | cut -d ' ' -f 1)" = "$archive_sha"
echo "AI-JOURNAL-DISPOSABLE-NATIVE-ARCHIVE-PASS"
