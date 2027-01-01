#!/bin/sh
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
# Source-copy only: no native migration, authority creation, signing or activation.
# Historical receiver SHA256 99843fffbd41924e6d584de9f9c6f97544bb835a55b895a17e964c5d267acbe6
set -eu
umask 077
test "$#" = 5 || { echo 'Usage: receive CAPTURE_ROOT MANIFEST SIGNATURE FULL_MANIFEST_SHA256 PRIVATE_RECEIVER_ROOT'; exit 2; }
capture=$1
manifest=$2
signature=$3
pin=$4
receiver=$5
case "$capture" in /data/zeromium-build/candidates/*/replica) ;; *) echo 'Unexpected capture location'; exit 2;; esac
case "$manifest" in /data/zeromium-build/candidates/*/manifest/*) ;; *) echo 'Unexpected manifest location'; exit 2;; esac
case "$signature" in /data/zeromium-build/candidates/*/manifest/*) ;; *) echo 'Unexpected signature location'; exit 2;; esac
case "$receiver" in /data/zeromium-build/*) ;; *) echo 'Unexpected receiver location'; exit 2;; esac
self=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
test "$(id -u)" = 0
test -d "$receiver" && test ! -L "$receiver"
test "$(stat -c '%u:%a' "$receiver")" = '0:700'
test -z "$(ls -A "$receiver")"
test "$(sha256sum "$manifest" | cut -d' ' -f1)" = "$pin"
export TMPDIR="$receiver"
python3 -IB "$self/guard-unit-paths.py" "$receiver"
# Verify current exact membership, all five lane contents and Account bounds before copying.
preview=$(python3 -IB "$self/preflight-phase8-stage-b.py" preview --replica "$capture/zero-horizon/terminal-v4" --manifest "$manifest" --manifest-sha256 "$pin" --signature "$signature")
printf '%s\n' "$preview" > "$receiver/source-preview.json"
python3 -IB "$self/copy-phase8-legacy-replica.py" --capture "$capture" --manifest "$manifest" --manifest-sha256 "$pin" --signature "$signature" --destination "$receiver/replica" --receipt "$receiver/category-receipt.json"
python3 -IB "$self/verify-phase8-legacy-replica.py" --replica "$receiver/replica" --manifest "$manifest" --signature "$signature" --output "$receiver/verified-export.json"
test "$preview" = "$(python3 -IB "$self/preflight-phase8-stage-b.py" preview --replica "$receiver/replica" --manifest "$manifest" --manifest-sha256 "$pin" --signature "$signature")"
# Preserve exact current supplied documents, and recheck the copied bytes.
install -m 0600 "$manifest" "$receiver/origin-manifest.json"
install -m 0600 "$signature" "$receiver/origin-manifest.json.lab-ed25519.sig"
test "$(sha256sum "$receiver/origin-manifest.json" | cut -d' ' -f1)" = "$pin"
test "$preview" = "$(python3 -IB "$self/preflight-phase8-stage-b.py" preview --replica "$receiver/replica" --manifest "$receiver/origin-manifest.json" --manifest-sha256 "$pin" --signature "$receiver/origin-manifest.json.lab-ed25519.sig")"
sha256sum "$receiver/source-preview.json" "$receiver/category-receipt.json" "$receiver/verified-export.json" "$receiver/origin-manifest.json" "$receiver/origin-manifest.json.lab-ed25519.sig"
echo 'SIGNED_ORIGIN_COPY_AND_ACCOUNT_PROJECTION_VERIFIED; DESTINATION_AUTHORITY_NONE; NATIVE_MUTATION_NONE'
