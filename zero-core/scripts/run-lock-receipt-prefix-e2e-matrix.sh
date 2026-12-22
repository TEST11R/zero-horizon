#!/bin/sh
set -eu
[ "$#" -eq 3 ] || { echo "usage: $0 KERNEL ROOTFS OUTPUT" >&2; exit 2; }
kernel=$(realpath "$1")
rootfs=$(realpath "$2")
out=$(realpath -m "$3")
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
start=${CP096_PREFIX_START:-1}
end=${CP096_PREFIX_END:-43}
case "$start:$end" in *[!0-9:]*) echo "invalid CP096 prefix range $start:$end" >&2; exit 2 ;; esac
[ "$start" -ge 1 ] && [ "$end" -le 43 ] && [ "$start" -le "$end" ] || {
  echo "CP096 prefix range must satisfy 1 <= start <= end <= 43" >&2; exit 2;
}
mkdir -p "$out"
printf '# CP096 production broker/owner receipt-prefix matrix\n' > "$out/README.md"
printf 'This invocation covers prefixes %s..%s; each is a separate fresh AArch64 QEMU TCG guest boot.\n' "$start" "$end" >> "$out/README.md"
for bytes in $(seq "$start" "$end"); do
  echo "CP096 starting fresh broker/owner guest for prefix $bytes/43"
  E2E_LOCK_PARTIAL_RECEIPT=1 \
  E2E_LOCK_PARTIAL_RECEIPT_BYTES="$bytes" \
  E2E_RUNS=1 \
    "$here/run-broker-owner-e2e-guest.sh" "$kernel" "$rootfs" "$out/prefix-$bytes"
  echo "CP096_PASS prefix=$bytes/43"
  printf '%02d PASS bytes=%s\n' "$bytes" "$bytes" >> "$out/README.md"
done
printf '\n' >> "$out/README.md"
printf 'Production broker/owner teardown passed for every prefix in this invocation.\n' >> "$out/README.md"
find "$out" -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > "$out/SHA256SUMS"
if [ "$start" = "1" ] && [ "$end" = "43" ]; then
  echo 'CP096_ALL_43_RECEIPT_PREFIXES_PASS'
else
  echo "CP096_RECEIPT_PREFIX_RANGE_PASS start=$start end=$end"
fi
