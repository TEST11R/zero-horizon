#!/bin/sh
set -eu
[ "$#" -eq 3 ] || { echo "usage: $0 KERNEL ROOTFS OUTPUT" >&2; exit 2; }
kernel=$(realpath "$1")
template=$(realpath "$2")
out=$(realpath -m "$3")
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
zero=$(CDPATH= cd -- "$here/.." && pwd)
qemu=qemu-system-aarch64
runs=3
recovery_seed=fresh
guardian_loss=none
lock_after_roundtrip=0
lock_drop_receipt=0
lock_reset_receipt=0
lock_half_close=0
lock_partial_receipt=0
lock_partial_receipt_bytes=24
lock_pipeline=0
preauth_stall=0
preauth_trickle=0
reboot_cycle=0
qemu_power_cut_cycle=0
[ -n "$(printenv E2E_REBOOT_CYCLE 2>/dev/null || true)" ] && reboot_cycle=$(printenv E2E_REBOOT_CYCLE)
[ -n "$(printenv E2E_QEMU_POWER_CUT_CYCLE 2>/dev/null || true)" ] && qemu_power_cut_cycle=$(printenv E2E_QEMU_POWER_CUT_CYCLE)
[ -n "$(printenv E2E_RECOVERY_SEED 2>/dev/null || true)" ] && recovery_seed=$(printenv E2E_RECOVERY_SEED)
[ -n "$(printenv E2E_GUARDIAN_LOSS 2>/dev/null || true)" ] && guardian_loss=$(printenv E2E_GUARDIAN_LOSS)
[ -n "$(printenv E2E_LOCK_AFTER_ROUNDTRIP 2>/dev/null || true)" ] && lock_after_roundtrip=$(printenv E2E_LOCK_AFTER_ROUNDTRIP)
[ -n "$(printenv E2E_LOCK_DROP_RECEIPT 2>/dev/null || true)" ] && lock_drop_receipt=$(printenv E2E_LOCK_DROP_RECEIPT)
[ -n "$(printenv E2E_LOCK_RESET_RECEIPT 2>/dev/null || true)" ] && lock_reset_receipt=$(printenv E2E_LOCK_RESET_RECEIPT)
[ -n "$(printenv E2E_LOCK_HALF_CLOSE 2>/dev/null || true)" ] && lock_half_close=$(printenv E2E_LOCK_HALF_CLOSE)
[ -n "$(printenv E2E_LOCK_PARTIAL_RECEIPT 2>/dev/null || true)" ] && lock_partial_receipt=$(printenv E2E_LOCK_PARTIAL_RECEIPT)
[ -n "$(printenv E2E_LOCK_PARTIAL_RECEIPT_BYTES 2>/dev/null || true)" ] && lock_partial_receipt_bytes=$(printenv E2E_LOCK_PARTIAL_RECEIPT_BYTES)
[ -n "$(printenv E2E_LOCK_PIPELINE 2>/dev/null || true)" ] && lock_pipeline=$(printenv E2E_LOCK_PIPELINE)
[ -n "$(printenv E2E_PREAUTH_STALL 2>/dev/null || true)" ] && preauth_stall=$(printenv E2E_PREAUTH_STALL)
[ -n "$(printenv E2E_PREAUTH_TRICKLE 2>/dev/null || true)" ] && preauth_trickle=$(printenv E2E_PREAUTH_TRICKLE)
case "$preauth_stall" in 0|1) ;; *) echo "invalid E2E_PREAUTH_STALL=$preauth_stall" >&2; exit 2 ;; esac
case "$preauth_trickle" in 0|1) ;; *) echo "invalid E2E_PREAUTH_TRICKLE=$preauth_trickle" >&2; exit 2 ;; esac
if [ "$preauth_stall" = "1" ] && [ "$preauth_trickle" = "1" ]; then echo 'CP105 and CP106 pre-auth modes are mutually exclusive' >&2; exit 2; fi
case "$recovery_seed" in fresh|armed|guardian_lost|corrupt) ;; *) echo "invalid E2E_RECOVERY_SEED=$recovery_seed" >&2; exit 2 ;; esac
case "$guardian_loss" in none|both) ;; *) echo "invalid E2E_GUARDIAN_LOSS=$guardian_loss" >&2; exit 2 ;; esac
case "$lock_after_roundtrip" in 0|1) ;; *) echo "invalid E2E_LOCK_AFTER_ROUNDTRIP=$lock_after_roundtrip" >&2; exit 2 ;; esac
case "$lock_drop_receipt" in 0|1) ;; *) echo "invalid E2E_LOCK_DROP_RECEIPT=$lock_drop_receipt" >&2; exit 2 ;; esac
case "$lock_reset_receipt" in 0|1) ;; *) echo "invalid E2E_LOCK_RESET_RECEIPT=$lock_reset_receipt" >&2; exit 2 ;; esac
case "$lock_half_close" in 0|1) ;; *) echo "invalid E2E_LOCK_HALF_CLOSE=$lock_half_close" >&2; exit 2 ;; esac
case "$lock_partial_receipt" in 0|1) ;; *) echo "invalid E2E_LOCK_PARTIAL_RECEIPT=$lock_partial_receipt" >&2; exit 2 ;; esac
case "$lock_partial_receipt_bytes" in ''|*[!0-9]*) echo "invalid E2E_LOCK_PARTIAL_RECEIPT_BYTES=$lock_partial_receipt_bytes" >&2; exit 2 ;; esac
if [ "$lock_partial_receipt_bytes" -lt 1 ] || [ "$lock_partial_receipt_bytes" -gt 43 ]; then echo "E2E_LOCK_PARTIAL_RECEIPT_BYTES must be 1..43" >&2; exit 2; fi
case "$lock_pipeline" in 0|1) ;; *) echo "invalid E2E_LOCK_PIPELINE=$lock_pipeline" >&2; exit 2 ;; esac
case "$reboot_cycle" in 0|1) ;; *) echo "invalid E2E_REBOOT_CYCLE=$reboot_cycle" >&2; exit 2 ;; esac
case "$qemu_power_cut_cycle" in 0|1) ;; *) echo "invalid E2E_QEMU_POWER_CUT_CYCLE=$qemu_power_cut_cycle" >&2; exit 2 ;; esac
[ "$reboot_cycle" = "0" ] || [ "$qemu_power_cut_cycle" = "0" ] || { echo "guest reboot and host QEMU kill modes are mutually exclusive" >&2; exit 2; }
persistent_cycle=$((reboot_cycle + qemu_power_cut_cycle))
lock_modes=$((lock_after_roundtrip + lock_drop_receipt + lock_reset_receipt + lock_half_close + lock_partial_receipt + lock_pipeline))
if [ "$lock_modes" -gt 1 ]; then
  echo "LOCK receipt delivery, FIN/RST, abandonment, truncation and pipeline checks are separate e2e modes" >&2
  exit 2
fi
if [ "$lock_modes" -gt 0 ] && { [ "$preauth_stall" = "1" ] || [ "$preauth_trickle" = "1" ]; }; then
  echo "LOCK receipt and pre-auth handshake deadline scenarios are separate e2e modes" >&2
  exit 2
fi
if { [ "$lock_after_roundtrip" = "1" ] || [ "$lock_drop_receipt" = "1" ] || [ "$lock_reset_receipt" = "1" ] || [ "$lock_half_close" = "1" ] || [ "$lock_partial_receipt" = "1" ] || [ "$lock_pipeline" = "1" ] || [ "$preauth_stall" = "1" ] || [ "$preauth_trickle" = "1" ]; } &&
   { [ "$recovery_seed" != "fresh" ] || [ "$guardian_loss" != "none" ]; }; then
  echo "LOCK e2e scenarios require fresh recovery and no Guardian loss" >&2
  exit 2
fi
[ "$guardian_loss" != "both" ] || [ "$recovery_seed" = "fresh" ] || {
  echo "Guardian-loss scenario requires a fresh recovery journal" >&2; exit 2;
}
if [ "$persistent_cycle" = "1" ]; then
  if [ "$recovery_seed" != "fresh" ] || [ "$guardian_loss" != "none" ] || [ "$lock_modes" -ne 0 ] || [ "$preauth_stall" = "1" ] || [ "$preauth_trickle" = "1" ]; then
    echo "persistent reboot cycle manages its own fresh->Guardian-loss phases and cannot combine with other modes" >&2
    exit 2
  fi
  command -v mke2fs >/dev/null 2>&1
  command -v truncate >/dev/null 2>&1
fi
[ -n "$(printenv QEMU_SYSTEM_AARCH64 2>/dev/null || true)" ] && qemu=$(printenv QEMU_SYSTEM_AARCH64)
[ -n "$(printenv E2E_RUNS 2>/dev/null || true)" ] && runs=$(printenv E2E_RUNS)
command -v "$qemu" >/dev/null 2>&1
command -v cpio >/dev/null 2>&1
command -v gzip >/dev/null 2>&1
test -x "$template/bin/busybox"
make -C "$zero" bin/arcum-broker-test bin/arcum-owner-e2e-test
parser=/usr/sbin/apparmor_parser
test -x "$parser"
mkdir -p "$out"
sha256sum "$kernel" "$zero/bin/arcum-broker-test" "$zero/bin/arcum-owner-e2e-test" "$parser" > "$out/input-sha256.txt"
for run in $(seq 1 "$runs"); do
  work="$out/run-$run"
  rm -rf "$work"
  mkdir -p "$work/root"
  cp -a "$template/." "$work/root/"
  root="$work/root"
  mkdir -p "$root/arcum/owner" "$root/arcum/apparmor" "$root/vol" "$root/run/arcum" "$root/usr/bin" "$root/var/cache/apparmor" "$root/etc/apparmor"
  chmod 0700 "$root/arcum/owner" "$root/run/arcum"
  if [ "$persistent_cycle" = "1" ]; then
    truncate -s 128M "$work/persistent.ext4"
    mke2fs -q -t ext4 -F "$work/persistent.ext4"
    : > "$root/e2e-reboot-cycle"
    if [ "$qemu_power_cut_cycle" = "1" ]; then
      : > "$root/e2e-qemu-power-cut"
    fi
  fi
  if [ "$recovery_seed" = "armed" ] || [ "$recovery_seed" = "guardian_lost" ] || [ "$recovery_seed" = "corrupt" ]; then
    python3 - "$root/run/arcum" "$recovery_seed" <<'PYSEED'
import pathlib, struct, sys, zlib
runtime = pathlib.Path(sys.argv[1])
mode = sys.argv[2]
journal = runtime / "seal-recovery.log"
if mode == "corrupt":
    journal.write_bytes(b"AZSR-corrupt-journal")
    (runtime / "recovery-corrupt-marker").write_text("1")
else:
    records = []
    states = ((1, 1), (2, 2), (3, 3), (5, 4)) if mode == "guardian_lost" else ((1, 1), (2, 2), (3, 3))
    for state, sequence in states:
        record = bytearray(32)
        record[0:4] = b"AZSR"
        struct.pack_into("<H", record, 4, 1)
        struct.pack_into("<H", record, 6, state)
        struct.pack_into("<Q", record, 8, 1)
        struct.pack_into("<Q", record, 16, sequence)
        struct.pack_into("<I", record, 24, zlib.crc32(record[:24]) & 0xffffffff)
        records.append(record)
    journal.write_bytes(b"".join(records))
journal.chmod(0o600)
PYSEED
  fi
  cp /etc/apparmor/parser.conf "$root/etc/apparmor/parser.conf"
  cp "$zero/bin/arcum-broker-test" "$root/arcum/arcum-broker-test"
  cp "$zero/bin/arcum-owner-e2e-test" "$root/arcum/arcum-owner-e2e-test"
  cp "$zero/enforcement/policy.manifest" "$root/arcum/policy.manifest"
  cp "$zero/enforcement/apparmor/arcum-broker" "$root/arcum/apparmor/arcum-broker"
  cp "$parser" "$root/usr/bin/apparmor_parser"
  if [ "$lock_after_roundtrip" = "1" ]; then
    : > "$root/e2e-lock-after-roundtrip"
  fi
  if [ "$lock_drop_receipt" = "1" ]; then
    : > "$root/e2e-lock-drop-receipt"
  fi
  if [ "$lock_reset_receipt" = "1" ]; then
    : > "$root/e2e-lock-reset-receipt"
  fi
  if [ "$lock_half_close" = "1" ]; then
    : > "$root/e2e-lock-half-close"
  fi
  if [ "$lock_partial_receipt" = "1" ]; then
    : > "$root/e2e-lock-partial-receipt"
    printf '%s\n' "$lock_partial_receipt_bytes" > "$root/e2e-lock-partial-receipt-bytes"
  fi
  if [ "$lock_pipeline" = "1" ]; then
    : > "$root/e2e-lock-pipeline"
  fi
  if [ "$preauth_stall" = "1" ]; then
    : > "$root/e2e-preauth-stall"
  fi
  if [ "$preauth_trickle" = "1" ]; then
    : > "$root/e2e-preauth-trickle"
  fi
  # crypto.c loads OpenSSL with dlopen(), so ldd cannot discover this runtime dependency.
  mkdir -p "$root/usr/lib/aarch64-linux-gnu"
  cp /usr/lib/aarch64-linux-gnu/libcrypto.so.3 "$root/usr/lib/aarch64-linux-gnu/libcrypto.so.3"
  for bin in "$zero/bin/arcum-broker-test" "$zero/bin/arcum-owner-e2e-test" "$parser"; do
    ldd "$bin" | awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' |
    while read -r lib; do
      [ -f "$lib" ] || continue
      mkdir -p "$root/$(dirname "$lib" | sed 's#^/##')"
      cp -L "$lib" "$root/$lib"
    done
  done
  cat > "$root/init" <<'INIT'
#!/bin/sh
recovery_seed=fresh
guardian_loss=none
reboot_cycle=0
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/busybox mount -t securityfs securityfs /sys/kernel/security
/bin/busybox mkdir -p /run/arcum /vol /arcum/owner /arcum/apparmor /var/cache/apparmor
/bin/busybox chmod 0700 /run/arcum
REBOOT_COUNT=0
if [ -f /e2e-reboot-cycle ]; then
  reboot_cycle=1
  [ ! -f /e2e-qemu-power-cut ] || qemu_power_cut_cycle=1
  /bin/busybox mkdir -p /persist
  /bin/busybox mount -t ext4 /dev/vda /persist || { echo 'FAIL CP095 mount persistent journal disk'; poweroff -f; }
  /bin/busybox mkdir -p /persist/runtime /persist/owner /persist/vol
  /bin/busybox chmod 0700 /persist/runtime /persist/owner /persist/vol
  /bin/busybox mount -o bind /persist/runtime /run/arcum || { echo 'FAIL CP095 bind persistent recovery runtime'; poweroff -f; }
  /bin/busybox mount -o bind /persist/owner /arcum/owner || { echo 'FAIL CP095 bind persistent owner keys'; poweroff -f; }
  /bin/busybox mount -o bind /persist/vol /vol || { echo 'FAIL CP095 bind persistent volume'; poweroff -f; }
  # Keep only the journal. Sockets, identity material, PID/state files, and
  # Guardian handoff artifacts are volatile and must be reconstructed anew.
  for entry in /run/arcum/*; do
    [ -e "$entry" ] || continue
    [ "$entry" = "/run/arcum/seal-recovery.log" ] && continue
    /bin/busybox rm -rf "$entry"
  done
  if [ -f /persist/boot-count ]; then
    REBOOT_COUNT=$(/bin/busybox cat /persist/boot-count)
  fi
  REBOOT_COUNT=$((REBOOT_COUNT + 1))
  echo "$REBOOT_COUNT" > /persist/boot-count
  /bin/busybox sync
  echo "CP095_PERSISTENT_GUEST_BOOT=$REBOOT_COUNT"
  if [ "$qemu_power_cut_cycle" = "1" ]; then
    echo "CP099_PERSISTENT_GUEST_BOOT=$REBOOT_COUNT"
  fi
  if [ "$REBOOT_COUNT" = "1" ]; then
    guardian_loss=both
    recovery_seed=fresh
    echo CP095_PHASE1_INITIAL_OWNER_ARM_AND_DUAL_GUARDIAN_LOSS
  elif [ "$REBOOT_COUNT" = "2" ]; then
    guardian_loss=none
    recovery_seed=guardian_lost
    echo CP095_PHASE2_FRESH_KERNEL_RECOVERING_PERSISTED_GUARDIAN_LOSS
  else
    echo "FAIL CP095 unexpected persistent guest boot count=$REBOOT_COUNT"
    poweroff -f
  fi
fi
echo '[ZH038] actual production broker/owner recovery e2e start'
echo "[ZH037] lsm=$(/bin/busybox cat /sys/kernel/security/lsm 2>/dev/null)"
echo "[ZH037] apparmor=$(/bin/busybox test -d /sys/kernel/security/apparmor && echo present || echo absent)"
if [ ! -s /arcum/owner/ed25519.pub ] || [ ! -s /arcum/owner/x25519.pub ]; then
  /arcum/arcum-owner-e2e-test keygen --out /arcum/owner || { echo 'FAIL keygen'; poweroff -f; }
elif [ -f /e2e-reboot-cycle ]; then
  echo CP095_REUSING_PERSISTED_OWNER_KEYS
fi
ED=$(/bin/busybox tr -d '\\n' </arcum/owner/ed25519.pub)
XPUB=$(/bin/busybox tr -d '\\n' </arcum/owner/x25519.pub)
if [ ! -s /vol/arcum.vol ]; then
  /arcum/arcum-broker-test --runtime /run/arcum --volume /vol/arcum.vol init --ed-pub "$ED" --x-pub "$XPUB" || { echo 'FAIL volume init'; poweroff -f; }
elif [ -f /e2e-reboot-cycle ]; then
  echo CP095_REUSING_PERSISTED_ENCRYPTED_VOLUME
fi
if [ "$reboot_cycle" = "1" ] && [ "$REBOOT_COUNT" = "2" ]; then
    (cd /arcum/owner && /bin/busybox sha256sum -c /persist/owner-key-digests) || {
      echo 'FAIL CP095 owner-key bytes changed across guest reboot'
      poweroff -f
    }
    /bin/busybox sha256sum -c /persist/volume-digest || {
      echo 'FAIL CP095 encrypted-volume bytes changed across guest reboot'
      poweroff -f
    }
    echo CP095_OWNER_KEYS_BYTE_IDENTICAL_AFTER_REBOOT
    echo CP095_ENCRYPTED_VOLUME_BYTE_IDENTICAL_AFTER_REBOOT
fi
if [ "$guardian_loss" = "both" ]; then
  ARCUM_E2E_DUAL_GUARDIAN_LOSS=1 /arcum/arcum-broker-test --runtime /run/arcum --volume /vol/arcum.vol --policy /arcum/policy.manifest --profile production --e2e-production-test daemon >/run/arcum/daemon.log 2>&1 &
elif [ -f /e2e-lock-drop-receipt ] || [ -f /e2e-lock-reset-receipt ]; then
  /bin/busybox mkfifo /run/arcum/lock-receipt-gate || { echo 'FAIL CP084 create receipt FIFO'; poweroff -f; }
  /bin/busybox chmod 0600 /run/arcum/lock-receipt-gate
  ARCUM_E2E_LOCK_RECEIPT_GATE=/run/arcum/lock-receipt-gate /arcum/arcum-broker-test --runtime /run/arcum --volume /vol/arcum.vol --policy /arcum/policy.manifest --profile production --e2e-production-test daemon >/run/arcum/daemon.log 2>&1 &
elif [ -f /e2e-lock-partial-receipt ]; then
  PARTIAL_BYTES=$(/bin/busybox cat /e2e-lock-partial-receipt-bytes)
  echo "CP096_RECEIPT_PREFIX_BYTES=$PARTIAL_BYTES"
  ARCUM_E2E_LOCK_RECEIPT_PARTIAL_BYTES="$PARTIAL_BYTES" /arcum/arcum-broker-test --runtime /run/arcum --volume /vol/arcum.vol --policy /arcum/policy.manifest --profile production --e2e-production-test daemon >/run/arcum/daemon.log 2>&1 &
elif [ -f /e2e-lock-pipeline ]; then
  /bin/busybox mkfifo /run/arcum/lock-pipeline-gate || { echo 'FAIL CP086 create pipeline FIFO'; poweroff -f; }
  /bin/busybox chmod 0600 /run/arcum/lock-pipeline-gate
  ARCUM_E2E_LOCK_PIPELINE_GATE=/run/arcum/lock-pipeline-gate /arcum/arcum-broker-test --runtime /run/arcum --volume /vol/arcum.vol --policy /arcum/policy.manifest --profile production --e2e-production-test daemon >/run/arcum/daemon.log 2>&1 &
else
  /arcum/arcum-broker-test --runtime /run/arcum --volume /vol/arcum.vol --policy /arcum/policy.manifest --profile production --e2e-production-test daemon >/run/arcum/daemon.log 2>&1 &
fi
BPID=$!
if [ -f /run/arcum/recovery-corrupt-marker ]; then
  i=0
  while /bin/busybox kill -0 "$BPID" 2>/dev/null && [ "$i" -lt 20 ]; do
    i=$((i+1))
    /bin/busybox sleep 1
  done
  if /bin/busybox kill -0 "$BPID" 2>/dev/null; then
    echo 'FAIL corrupt recovery journal did not stop broker'
    poweroff -f
  fi
  /bin/busybox grep -q 'recovery journal invalid or unsafe' /run/arcum/daemon.log || {
    echo 'FAIL corrupt journal refusal missing'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  [ ! -S /run/arcum/broker.sock ] || {
    echo 'FAIL broker socket exposed for corrupt recovery state'
    poweroff -f
  }
  /bin/busybox cat /run/arcum/daemon.log
  echo 'ZH038_RECOVERY_CORRUPT_FAIL_CLOSED_PASS'
  /bin/busybox sync
  /bin/busybox poweroff -f
fi
i=0
# The socket and enrollment files are created before AppArmor/BPF setup.
# They are NOT a readiness signal. Wait until all 18 owned links are loaded
# and the broker emits its post-seal-init listening line before the owner
# attempts the authenticated handshake.
while [ ! -S /run/arcum/broker.sock ] ||
      [ ! -f /run/arcum/broker-identity.pub ] ||
      [ ! -f /run/arcum/broker-measurement.hex ] ||
      ! /bin/busybox grep -q 'BPF hooks loaded and pinned (18 links)' /run/arcum/daemon.log 2>/dev/null ||
      ! /bin/busybox grep -q 'listening .*profile=production seal=unsealed' /run/arcum/daemon.log 2>/dev/null; do
  if ! /bin/busybox kill -0 "$BPID" 2>/dev/null; then echo 'FAIL daemon exited before ready'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; fi
  i=$((i+1))
  if [ "$i" -ge 45 ]; then echo 'FAIL daemon post-BPF readiness timeout'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; fi
  /bin/busybox sleep 1
done
echo 'CP096_BROKER_POST_BPF_READINESS_CONFIRMED'
PIN=$(/bin/busybox cat /run/arcum/broker-identity.pub)
MEAS=$(/bin/busybox cat /run/arcum/broker-measurement.hex)
if [ "$guardian_loss" = "both" ]; then
  if [ "$reboot_cycle" = "1" ]; then
    echo "CP095_OWNER_MATERIAL ed=$(/bin/busybox wc -c </arcum/owner/ed25519.priv) x=$(/bin/busybox wc -c </arcum/owner/x25519.priv) edpub=$(/bin/busybox wc -c </arcum/owner/ed25519.pub) vol=$(/bin/busybox wc -c </vol/arcum.vol)"
    /bin/busybox ls -l /arcum/owner /vol /run/arcum
  fi
  echo '[ZH075] holding authenticated owner channel while broker runs a protected child'
  /arcum/arcum-owner-e2e-test --e2e-roundtrip \
    --e2e-hold-after-roundtrip-ms 20000 \
    --runtime /run/arcum --owner /arcum/owner --volume /vol/arcum.vol \
    --broker-pin "$PIN" --expect "$MEAS" auth-unlock \
    >/run/arcum/owner.log 2>&1 &
  OPID=$!
  i=0
  # kill -0 is intentionally unavailable to blindfolded tasks, so it is not
  # a valid owner-client readiness/liveness probe here. The explicit marker
  # is authoritative; absence after the bounded window is the only failure.
  while ! /bin/busybox grep -Fq 'ZH075_OWNER_CHANNEL_HELD' /run/arcum/owner.log 2>/dev/null; do
    i=$((i+1))
    if [ "$i" -ge 25 ]; then
      echo 'FAIL owner channel hold timeout'
      /bin/busybox cat /run/arcum/owner.log
      /bin/busybox cat /run/arcum/daemon.log
      poweroff -f
    fi
    /bin/busybox sleep 1
  done
  WORKLOAD_PID=$(/bin/busybox sed -n 's/^ZH075_PROTECTED_WORKLOAD_PID=\([0-9][0-9]*\)$/\1/p' /run/arcum/daemon.log)
  [ -n "$WORKLOAD_PID" ] || {
    echo 'FAIL owner did not publish protected workload pid'
    /bin/busybox cat /run/arcum/owner.log
    poweroff -f
  }
  echo "[ZH075] owner_client=$OPID protected_workload=$WORKLOAD_PID"
  i=0
  while ! /bin/busybox grep -q '^state=HALTED$' /run/arcum/state 2>/dev/null; do
    i=$((i+1))
    if [ "$i" -ge 20 ]; then
      echo 'FAIL broker did not halt after both Guardians exited'
      /bin/busybox cat /run/arcum/owner.log
      /bin/busybox cat /run/arcum/daemon.log
      /bin/busybox cat /run/arcum/state 2>/dev/null
      poweroff -f
    fi
    /bin/busybox sleep 1
  done
  OWNER_STATUS=0
  if wait "$OPID"; then OWNER_STATUS=0; else OWNER_STATUS=$?; fi
  [ "$OWNER_STATUS" -eq 0 ] || {
    echo 'FAIL owner client did not finish after broker channel closure'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox cat /run/arcum/owner.log
  /bin/busybox cat /run/arcum/state
  /bin/busybox grep -q 'both Guardian pidfds exited; activating broker owner-thread emergency reaper' /run/arcum/daemon.log || {
    echo 'FAIL broker did not detect simultaneous Guardian loss'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q 'durable Guardian-loss journal state=5 generation=1 sequence=4 readback=verified' /run/arcum/daemon.log || {
    echo 'FAIL broker did not persist/read back terminal Guardian-loss journal state'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q 'protected-group revoke reason=both-guardians-lost matched=1 signaled=1 failed=0 self=1' /run/arcum/daemon.log || {
    echo 'FAIL emergency reaper did not terminate both protected members'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q 'dual-Guardian emergency revoke complete; halting broker' /run/arcum/daemon.log || {
    echo 'FAIL broker did not retire after emergency reaper'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q '^key_held=0$' /run/arcum/state || {
    echo 'FAIL broker did not wipe held key after emergency reaper'
    /bin/busybox cat /run/arcum/state
    poweroff -f
  }
  if [ -r "/proc/$WORKLOAD_PID/stat" ]; then
    WORKLOAD_STATE=$(/bin/busybox awk '{print $3}' "/proc/$WORKLOAD_PID/stat")
    [ "$WORKLOAD_STATE" = "Z" ] || {
      echo 'FAIL protected child remains executable after emergency reaper'
      /bin/busybox cat "/proc/$WORKLOAD_PID/status"
      poweroff -f
    }
  fi
  echo 'ZH075_BROKER_EMERGENCY_REAPER_PASS'
  /bin/busybox cat /run/arcum/daemon.log
  /bin/busybox sync
  echo "CP095_REBOOT_GATE reboot_cycle=$reboot_cycle count=$REBOOT_COUNT"
  if [ "$reboot_cycle" = "1" ] && [ "$REBOOT_COUNT" -eq 1 ]; then
    /bin/busybox grep -q 'durable Guardian-loss journal state=5 generation=1 sequence=4 readback=verified' /run/arcum/daemon.log || {
      echo 'FAIL CP095 terminal Guardian-loss record missing before reboot'
      /bin/busybox cat /run/arcum/daemon.log
      poweroff -f
    }
    (cd /arcum/owner && /bin/busybox sha256sum ed25519.priv x25519.priv > /persist/owner-key-digests) || {
      echo 'FAIL CP095 could not persist owner-key fingerprints before reboot'
      poweroff -f
    }
    /bin/busybox sha256sum /vol/arcum.vol > /persist/volume-digest || {
      echo 'FAIL CP095 could not persist encrypted-volume fingerprint before reboot'
      poweroff -f
    }
    /bin/busybox sync
    echo CP095_FIRST_BOOT_OWNER_AND_VOLUME_DIGESTS_PERSISTED
    /bin/busybox sync
    if [ "$qemu_power_cut_cycle" = "1" ]; then
      echo CP099_DURABLE_CUT_POINT_READY
      # Keep the guest alive without further writes. The host kills the QEMU
      # process after observing this marker, then starts a new QEMU process on
      # the same virtio disk. This is VM-process crash evidence, not host power loss.
      while :; do /bin/busybox sleep 1; done
    fi
    echo CP095_REBOOTING_AFTER_DURABLE_GUARDIAN_LOSS
    /bin/busybox reboot -f
    /bin/busybox sleep 5
    echo 'FAIL CP095 reboot syscall returned on first boot'
    poweroff -f
  fi
  /bin/busybox poweroff -f
fi

echo '[ZH037] running real owner auth-unlock'
if [ -f /e2e-lock-pipeline ]; then
  /arcum/arcum-owner-e2e-test --e2e-roundtrip --e2e-lock-pipeline --runtime /run/arcum --owner /arcum/owner --volume /vol/arcum.vol --broker-pin "$PIN" --expect "$MEAS" auth-unlock || {
    echo 'FAIL owner pipelined commands after LOCK or accepted extra response'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox cat /run/arcum/state 2>/dev/null; poweroff -f;
  }
  echo 'ZH038_OWNER_AUTH_UNLOCK_AND_SAME_CHANNEL_PUT_GET_PASS'
  echo 'ZH086_LOCK_PIPELINED_COMMANDS_CLOSED_PASS'
  /bin/busybox grep -q 'CP086 LOCK accepted; waiting with queued follow-up frames unread' /run/arcum/daemon.log || {
    echo 'FAIL broker did not reach CP086 pipeline barrier after LOCK'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q 'CP086 pipeline barrier released; sending sole GATED receipt' /run/arcum/daemon.log || {
    echo 'FAIL broker did not release CP086 pipeline barrier'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q 'LOCK GATED receipt delivered; channel closing' /run/arcum/daemon.log || {
    echo 'FAIL broker did not deliver sole GATED receipt after pipeline'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q 'retiring self after LOCK group revoke' /run/arcum/daemon.log || {
    echo 'FAIL broker did not self-retire after pipeline test'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q '^state=GATED$' /run/arcum/state || {
    echo 'FAIL broker did not persist GATED after pipeline'
    /bin/busybox cat /run/arcum/state
    poweroff -f
  }
  /bin/busybox grep -q '^key_held=0$' /run/arcum/state || {
    echo 'FAIL broker retained key after pipeline'
    /bin/busybox cat /run/arcum/state
    poweroff -f
  }
  BROKER_STATUS=0
  if wait "$BPID"; then BROKER_STATUS=0; else BROKER_STATUS=$?; fi
  [ "$BROKER_STATUS" -eq 0 ] || {
    echo "FAIL broker did not exit cleanly after pipeline test (status=$BROKER_STATUS)"
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
elif [ -f /e2e-lock-partial-receipt ]; then
  /arcum/arcum-owner-e2e-test --e2e-roundtrip --e2e-lock-partial-receipt --runtime /run/arcum --owner /arcum/owner --volume /vol/arcum.vol --broker-pin "$PIN" --expect "$MEAS" auth-unlock || {
    echo 'FAIL owner did not reject partial encrypted GATED receipt'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox cat /run/arcum/state 2>/dev/null; poweroff -f;
  }
  echo 'ZH038_OWNER_AUTH_UNLOCK_AND_SAME_CHANNEL_PUT_GET_PASS'
  echo 'ZH085_LOCK_RECEIPT_PARTIAL_PASS'
  /bin/busybox grep -q "CP085 transmitted partial GATED receipt bytes=$PARTIAL_BYTES total=" /run/arcum/daemon.log || {
    echo 'FAIL broker did not emit the requested partial GATED frame'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q 'LOCK GATED receipt delivery failed after partial frame; continuing revoke' /run/arcum/daemon.log || {
    echo 'FAIL broker did not continue revoke after partial GATED frame'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q 'owner session lease revoked on channel close' /run/arcum/daemon.log || {
    echo 'FAIL broker did not revoke owner session after partial receipt'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q 'retiring self after LOCK group revoke' /run/arcum/daemon.log || {
    echo 'FAIL broker did not self-retire after partial receipt'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q '^state=GATED$' /run/arcum/state || {
    echo 'FAIL broker did not persist GATED after partial receipt'
    /bin/busybox cat /run/arcum/state
    poweroff -f
  }
  /bin/busybox grep -q '^key_held=0$' /run/arcum/state || {
    echo 'FAIL broker retained key after partial receipt'
    /bin/busybox cat /run/arcum/state
    poweroff -f
  }
  BROKER_STATUS=0
  if wait "$BPID"; then BROKER_STATUS=0; else BROKER_STATUS=$?; fi
  [ "$BROKER_STATUS" -eq 0 ] || {
    echo "FAIL broker did not exit cleanly after partial receipt (status=$BROKER_STATUS)"
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  echo 'ZH096_LOCK_RECEIPT_PREFIX_TEARDOWN_PASS'
elif [ -f /e2e-lock-reset-receipt ]; then
  /arcum/arcum-owner-e2e-test --e2e-roundtrip --e2e-lock-reset-receipt --runtime /run/arcum --owner /arcum/owner --volume /vol/arcum.vol --broker-pin "$PIN" --expect "$MEAS" auth-unlock || {
    echo 'FAIL owner did not abortively reset the LOCK socket before the GATED receipt'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox cat /run/arcum/state 2>/dev/null; poweroff -f;
  }
  echo 'ZH038_OWNER_AUTH_UNLOCK_AND_SAME_CHANNEL_PUT_GET_PASS'
  echo 'ZH104_LOCK_RECEIPT_PEER_RST_PASS'
  /bin/busybox grep -q 'CP104 owner abortively closed the LOCK channel before GATED receipt attempt' /run/arcum/daemon.log || {
    echo 'FAIL CP103 broker did not reach the post-LOCK RST barrier'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f;
  }
  /bin/busybox grep -Eq 'LOCK GATED receipt delivery failed after peer reset; continuing revoke errno=[1-9][0-9]*' /run/arcum/daemon.log || {
    echo 'FAIL CP103 broker did not observe send failure after peer RST'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f;
  }
  /bin/busybox grep -q 'owner session lease revoked on channel close' /run/arcum/daemon.log || { echo 'FAIL CP103 owner session revoke missing'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
  /bin/busybox grep -q 'retiring self after LOCK group revoke' /run/arcum/daemon.log || { echo 'FAIL CP103 broker self-retirement missing'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
  /bin/busybox grep -q '^state=GATED$' /run/arcum/state || { echo 'FAIL CP103 GATED state missing'; /bin/busybox cat /run/arcum/state; poweroff -f; }
  /bin/busybox grep -q '^key_held=0$' /run/arcum/state || { echo 'FAIL CP103 key wipe missing'; /bin/busybox cat /run/arcum/state; poweroff -f; }
  BROKER_STATUS=0
  if wait "$BPID"; then BROKER_STATUS=0; else BROKER_STATUS=$?; fi
  [ "$BROKER_STATUS" -eq 0 ] || { echo "FAIL CP103 broker exit after RST status=$BROKER_STATUS"; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
elif [ -f /e2e-lock-half-close ]; then
  /arcum/arcum-owner-e2e-test --e2e-roundtrip --e2e-lock-half-close --runtime /run/arcum --owner /arcum/owner --volume /vol/arcum.vol --broker-pin "$PIN" --expect "$MEAS" auth-unlock || {
    echo 'FAIL owner FIN half-close did not preserve final GATED receipt'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox cat /run/arcum/state 2>/dev/null; poweroff -f;
  }
  echo 'ZH038_OWNER_AUTH_UNLOCK_AND_SAME_CHANNEL_PUT_GET_PASS'
  echo 'ZH103_LOCK_WRITE_HALF_CLOSE_PASS'
  /bin/busybox grep -q 'LOCK GATED receipt delivered; channel closing' /run/arcum/daemon.log || { echo 'FAIL CP103 final GATED receipt delivery missing'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
  /bin/busybox grep -q 'retiring self after LOCK group revoke' /run/arcum/daemon.log || { echo 'FAIL CP103 broker self-retirement missing after half-close'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
  /bin/busybox grep -q '^state=GATED$' /run/arcum/state || { echo 'FAIL CP103 GATED state missing after half-close'; /bin/busybox cat /run/arcum/state; poweroff -f; }
  /bin/busybox grep -q '^key_held=0$' /run/arcum/state || { echo 'FAIL CP103 key wipe missing after half-close'; /bin/busybox cat /run/arcum/state; poweroff -f; }
  BROKER_STATUS=0
  if wait "$BPID"; then BROKER_STATUS=0; else BROKER_STATUS=$?; fi
  [ "$BROKER_STATUS" -eq 0 ] || { echo "FAIL CP103 broker exit after half-close status=$BROKER_STATUS"; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
elif [ -f /e2e-lock-drop-receipt ]; then
  /arcum/arcum-owner-e2e-test --e2e-roundtrip --e2e-lock-drop-receipt --runtime /run/arcum --owner /arcum/owner --volume /vol/arcum.vol --broker-pin "$PIN" --expect "$MEAS" auth-unlock || {
    echo 'FAIL owner did not send LOCK and abandon GATED receipt'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox cat /run/arcum/state 2>/dev/null; poweroff -f;
  }
  echo 'ZH038_OWNER_AUTH_UNLOCK_AND_SAME_CHANNEL_PUT_GET_PASS'
  echo 'ZH084_LOCK_RECEIPT_ABANDONED_PASS'
  /bin/busybox grep -q 'CP084 owner disconnected before GATED receipt attempt' /run/arcum/daemon.log || {
    echo 'FAIL broker did not reach post-LOCK receipt barrier'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q 'LOCK GATED receipt delivery failed after peer disconnect; continuing revoke' /run/arcum/daemon.log || {
    echo 'FAIL broker did not record GATED receipt send failure'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q 'owner session lease revoked on channel close' /run/arcum/daemon.log || {
    echo 'FAIL broker did not revoke owner session after abandoned receipt'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q 'retiring self after LOCK group revoke' /run/arcum/daemon.log || {
    echo 'FAIL broker did not self-retire after receipt delivery failure'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q '^state=GATED$' /run/arcum/state || {
    echo 'FAIL broker did not persist GATED after abandoned receipt'
    /bin/busybox cat /run/arcum/state
    poweroff -f
  }
  /bin/busybox grep -q '^key_held=0$' /run/arcum/state || {
    echo 'FAIL broker retained key after abandoned receipt'
    /bin/busybox cat /run/arcum/state
    poweroff -f
  }
  BROKER_STATUS=0
  if wait "$BPID"; then BROKER_STATUS=0; else BROKER_STATUS=$?; fi
  [ "$BROKER_STATUS" -eq 0 ] || {
    echo "FAIL broker did not exit cleanly after receipt loss (status=$BROKER_STATUS)"
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
elif [ -f /e2e-lock-after-roundtrip ]; then
  /arcum/arcum-owner-e2e-test --e2e-roundtrip --e2e-lock-after-roundtrip --runtime /run/arcum --owner /arcum/owner --volume /vol/arcum.vol --broker-pin "$PIN" --expect "$MEAS" auth-unlock || {
    echo 'FAIL real auth-unlock plus LOCK negative matrix'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox cat /run/arcum/state 2>/dev/null; poweroff -f;
  }
  echo 'ZH038_OWNER_AUTH_UNLOCK_AND_SAME_CHANNEL_PUT_GET_PASS'
  echo 'ZH083_LOCK_CHANNEL_NEGATIVE_MATRIX_PASS'
  /bin/busybox grep -q 'owner-authenticated LOCK revoked the held data key' /run/arcum/daemon.log || {
    echo 'FAIL broker did not process owner-authenticated LOCK'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q 'retiring self after LOCK group revoke' /run/arcum/daemon.log || {
    echo 'FAIL broker did not retire after LOCK group revoke'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q '^state=GATED$' /run/arcum/state || {
    echo 'FAIL broker did not persist GATED state after LOCK'
    /bin/busybox cat /run/arcum/state
    poweroff -f
  }
  /bin/busybox grep -q '^key_held=0$' /run/arcum/state || {
    echo 'FAIL broker retained the key after LOCK'
    /bin/busybox cat /run/arcum/state
    poweroff -f
  }
  BROKER_STATUS=0
  if wait "$BPID"; then BROKER_STATUS=0; else BROKER_STATUS=$?; fi
  [ "$BROKER_STATUS" -eq 0 ] || {
    echo "FAIL broker did not exit cleanly after LOCK retirement (status=$BROKER_STATUS)"
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  if /bin/busybox kill -0 "$BPID" 2>/dev/null; then
    echo 'FAIL broker PID remained live after successful wait following LOCK'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  fi
else
  if [ -f /e2e-preauth-stall ]; then
    /arcum/arcum-owner-e2e-test --e2e-roundtrip --e2e-preauth-stall --runtime /run/arcum --owner /arcum/owner --volume /vol/arcum.vol --broker-pin "$PIN" --expect "$MEAS" auth-unlock || {
      echo 'FAIL CP105 stalled pre-auth client prevented subsequent valid auth-unlock'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox cat /run/arcum/state 2>/dev/null; poweroff -f;
    }
    echo 'ZH105_PREAUTH_HANDSHAKE_TIMEOUT_PASS'
    /bin/busybox grep -q 'pre-auth owner handshake failed errno=110' /run/arcum/daemon.log || {
      echo 'FAIL CP105 broker did not reject the incomplete handshake on its idle receive deadline'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f;
    }
    /bin/busybox grep -q 'owner lease accepted' /run/arcum/daemon.log || {
      echo 'FAIL CP105 listener did not accept the subsequent valid owner connection'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f;
    }
  elif [ -f /e2e-preauth-trickle ]; then
    /arcum/arcum-owner-e2e-test --e2e-roundtrip --e2e-preauth-trickle --runtime /run/arcum --owner /arcum/owner --volume /vol/arcum.vol --broker-pin "$PIN" --expect "$MEAS" auth-unlock || {
      echo 'FAIL CP106 slow-trickle pre-auth client prevented subsequent valid auth-unlock'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox cat /run/arcum/state 2>/dev/null; poweroff -f;
    }
    echo 'ZH106_PREAUTH_ABSOLUTE_DEADLINE_PASS'
    /bin/busybox grep -q 'pre-auth owner handshake failed errno=110' /run/arcum/daemon.log || {
      echo 'FAIL CP106 broker did not enforce the absolute handshake deadline (ETIMEDOUT)'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f;
    }
    /bin/busybox grep -q 'owner lease accepted' /run/arcum/daemon.log || {
      echo 'FAIL CP106 listener did not accept the subsequent valid owner connection'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f;
    }
  else
    /arcum/arcum-owner-e2e-test --e2e-roundtrip --runtime /run/arcum --owner /arcum/owner --volume /vol/arcum.vol --broker-pin "$PIN" --expect "$MEAS" auth-unlock || {
      echo 'FAIL real auth-unlock'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox cat /run/arcum/state 2>/dev/null; poweroff -f;
    }
  fi
  echo 'ZH038_OWNER_AUTH_UNLOCK_AND_SAME_CHANNEL_PUT_GET_PASS'
  /bin/busybox grep -q 'halt supervisor-channel-closed' /run/arcum/daemon.log || {
    echo 'FAIL broker did not halt after supervisor channel close'
    /bin/busybox cat /run/arcum/daemon.log
    poweroff -f
  }
  /bin/busybox grep -q '^state=HALTED$' /run/arcum/state || {
    echo 'FAIL broker did not enter HALTED state after channel close'
    /bin/busybox cat /run/arcum/state
    poweroff -f
  }
  /bin/busybox grep -q '^key_held=0$' /run/arcum/state || {
    echo 'FAIL broker retained the released key after channel close'
    /bin/busybox cat /run/arcum/state
    poweroff -f
  }
fi
echo '[ZH037] owner auth-unlock returned'
/bin/busybox cat /run/arcum/state
/bin/busybox grep -q 'owner session lease revoked on channel close' /run/arcum/daemon.log || {
  echo 'FAIL authenticated-channel close did not revoke the owner session'
  /bin/busybox cat /run/arcum/daemon.log
  poweroff -f
}
/bin/busybox grep -q 'profile loaded via apparmor_parser' /run/arcum/daemon.log || { echo 'FAIL AppArmor policy load'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
/bin/busybox grep -q 'BPF hooks loaded and pinned (18 links)' /run/arcum/daemon.log || { echo 'FAIL 18 BPF LSM links'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
/bin/busybox grep -q 'owner lease authorized supervisor' /run/arcum/daemon.log || { echo 'FAIL TASK_STORAGE supervisor promotion'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
/bin/busybox grep -q 'SEALED' /run/arcum/daemon.log || { echo 'FAIL BPF arm'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
/bin/busybox grep -q 'owner lease accepted' /run/arcum/daemon.log || { echo 'FAIL lease acceptance'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
/bin/busybox grep -q 'enforcing profile verified' /run/arcum/daemon.log || { echo 'FAIL AppArmor enforcement label'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
/bin/busybox grep -q 'filesystem restricted' /run/arcum/daemon.log || { echo 'FAIL Landlock confinement'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
if [ "$recovery_seed" = "armed" ]; then
  /bin/busybox grep -q 'interrupted recovery state=3 generation=1' /run/arcum/daemon.log || { echo 'FAIL prior ARMED recovery not detected'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
  /bin/busybox grep -q 'owner proof accepted; interrupted generation 1 closed, next generation 2 prepared' /run/arcum/daemon.log || { echo 'FAIL owner proof did not close prior generation'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
  /bin/busybox grep -q 'recovery journal ARMED generation=2 sequence=7 readback=verified' /run/arcum/daemon.log || { echo 'FAIL new journal generation not durably verified as ARMED'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
  /bin/busybox grep -q 'owner lease accepted .*generation=2' /run/arcum/daemon.log || { echo 'FAIL owner lease generation not advanced'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
elif [ "$recovery_seed" = "guardian_lost" ]; then
  /bin/busybox grep -q 'interrupted recovery state=5 generation=1' /run/arcum/daemon.log || { echo 'FAIL terminal Guardian-loss recovery not detected'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
  /bin/busybox grep -q 'owner proof accepted; interrupted generation 1 closed, next generation 2 prepared' /run/arcum/daemon.log || { echo 'FAIL fresh owner proof did not close terminal Guardian-loss generation'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
  /bin/busybox grep -q 'recovery journal ARMED generation=2 sequence=8 readback=verified' /run/arcum/daemon.log || { echo 'FAIL higher generation after Guardian loss not durably verified as ARMED'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
  /bin/busybox grep -q 'owner lease accepted .*generation=2' /run/arcum/daemon.log || { echo 'FAIL owner lease generation did not advance after Guardian loss'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
else
  /bin/busybox grep -q 'recovery journal state=0 generation=0' /run/arcum/daemon.log || { echo 'FAIL clean-start journal state missing'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
  /bin/busybox grep -q 'recovery journal ARMED generation=1 sequence=3 readback=verified' /run/arcum/daemon.log || { echo 'FAIL initial journal generation not durably verified as ARMED'; /bin/busybox cat /run/arcum/daemon.log; poweroff -f; }
fi
/bin/busybox cat /run/arcum/daemon.log
echo 'ZH038_OWNER_BROKER_RECOVERY_E2E_PASS'
if [ "$reboot_cycle" = "1" ]; then
  [ "$REBOOT_COUNT" = "2" ] || { echo "FAIL CP095 recovered without a second kernel boot count=$REBOOT_COUNT"; poweroff -f; }
  /bin/busybox grep -q 'interrupted recovery state=5 generation=1' /run/arcum/daemon.log || { echo 'FAIL CP095 second boot did not consume persisted Guardian-loss journal'; poweroff -f; }
  /bin/busybox grep -q 'owner proof accepted; interrupted generation 1 closed, next generation 2 prepared' /run/arcum/daemon.log || { echo 'FAIL CP095 same owner key did not prove generation rollover'; poweroff -f; }
  /bin/busybox grep -q 'recovery journal ARMED generation=2 sequence=8 readback=verified' /run/arcum/daemon.log || { echo 'FAIL CP095 second kernel did not durably arm generation 2'; poweroff -f; }
  echo CP095_PERSISTED_JOURNAL_RECOVERED_AFTER_KERNEL_REBOOT
  if [ "$qemu_power_cut_cycle" = "1" ]; then
    echo CP099_PERSISTED_JOURNAL_RECOVERED_AFTER_QEMU_PROCESS_CRASH
  fi
fi
/bin/busybox sync
/bin/busybox poweroff -f
INIT
  sed -e "s/^recovery_seed=fresh$/recovery_seed=$recovery_seed/" \
      -e "s/^guardian_loss=none$/guardian_loss=$guardian_loss/" \
      "$root/init" > "$root/init.tmp"
  mv "$root/init.tmp" "$root/init"
  chmod 755 "$root/init"
  (cd "$root" && find . -print0 | sort -z | cpio --owner=0:0 --null -o -H newc 2>/dev/null | gzip -n -9 > "$work/initramfs.cpio.gz")
  if [ "$qemu_power_cut_cycle" = "1" ]; then
    "$qemu" -machine virt,gic-version=3 -cpu cortex-a72 -smp 2 -m 1024 -nographic -monitor none \
      -drive "file=$work/persistent.ext4,if=none,format=raw,id=persist" \
      -device virtio-blk-device,drive=persist -kernel "$kernel" -initrd "$work/initramfs.cpio.gz" \
      -append 'console=ttyAMA0 earlycon=pl011,0x9000000 rdinit=/init panic=-1' > "$work/serial.boot1.log" 2>&1 &
    qpid=$!
    ready=0
    for tick in $(seq 1 3600); do
      if grep -q 'CP099_DURABLE_CUT_POINT_READY' "$work/serial.boot1.log" 2>/dev/null; then
        ready=1
        break
      fi
      if ! kill -0 "$qpid" 2>/dev/null; then
        echo "FAIL CP099 first QEMU process exited before durable cut point run $run" >&2
        tail -180 "$work/serial.boot1.log" >&2
        exit 1
      fi
      sleep 0.1
    done
    [ "$ready" = "1" ] || {
      echo "FAIL CP099 durable cut point timeout run $run" >&2
      kill -KILL "$qpid" 2>/dev/null || true
      wait "$qpid" 2>/dev/null || true
      tail -180 "$work/serial.boot1.log" >&2
      exit 1
    }
    kill -KILL "$qpid"
    set +e
    wait "$qpid"
    qemu_kill_rc=$?
    set -e
    [ "$qemu_kill_rc" -ne 0 ] || { echo "FAIL CP099 QEMU kill unexpectedly exited zero" >&2; exit 1; }
    echo "CP099_HOST_KILLED_QEMU_PROCESS exit=$qemu_kill_rc" > "$work/host-crash.marker"
    timeout 420 "$qemu" -machine virt,gic-version=3 -cpu cortex-a72 -smp 2 -m 1024 -nographic -monitor none \
      -drive file="$work/persistent.ext4",if=none,format=raw,id=persist \
      -device virtio-blk-device,drive=persist -kernel "$kernel" -initrd "$work/initramfs.cpio.gz" \
      -append 'console=ttyAMA0 earlycon=pl011,0x9000000 rdinit=/init panic=-1' > "$work/serial.boot2.log" 2>&1 || {
      echo "FAIL CP099 restarted QEMU recovery boot run $run" >&2
      tail -180 "$work/serial.boot2.log" >&2
      exit 1
    }
    cat "$work/serial.boot1.log" "$work/host-crash.marker" "$work/serial.boot2.log" > "$work/serial.log"
  elif [ "$reboot_cycle" = "1" ]; then
    timeout 420 "$qemu" -machine virt,gic-version=3 -cpu cortex-a72 -smp 2 -m 1024 -nographic -monitor none \
      -drive file="$work/persistent.ext4",if=none,format=raw,id=persist \
      -device virtio-blk-device,drive=persist \
      -kernel "$kernel" -initrd "$work/initramfs.cpio.gz" \
      -append 'console=ttyAMA0 earlycon=pl011,0x9000000 rdinit=/init panic=-1' > "$work/serial.log" 2>&1 || {
        echo "FAIL persistent-reboot QEMU exit run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1;
      }
  else
    timeout 240 "$qemu" -machine virt,gic-version=3 -cpu cortex-a72 -smp 2 -m 1024 -nographic -monitor none -no-reboot \
      -kernel "$kernel" -initrd "$work/initramfs.cpio.gz" \
      -append 'console=ttyAMA0 earlycon=pl011,0x9000000 rdinit=/init panic=-1' > "$work/serial.log" 2>&1 || {
        echo "FAIL QEMU exit run $run" >&2; tail -140 "$work/serial.log" >&2; exit 1;
      }
  fi
  check_log="$work/serial.log"
  if [ "$persistent_cycle" = "1" ]; then
    sed 's/\r$//' "$work/serial.log" > "$work/serial.normalized.log"
    check_log="$work/serial.normalized.log"
  fi
  marker=ZH038_OWNER_BROKER_RECOVERY_E2E_PASS
  if [ "$preauth_stall" = "1" ]; then
    marker=ZH105_PREAUTH_HANDSHAKE_TIMEOUT_PASS
    grep -q 'PASS owner opened a pre-auth connection and sent only one handshake magic byte' "$work/serial.log" || { echo "FAIL CP105 slow peer did not send exactly the first handshake byte run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
    grep -q 'PASS stalled pre-auth peer closed after the broker deadline window' "$work/serial.log" || { echo "FAIL CP105 stalled pre-auth peer did not close after the deadline run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
    grep -q 'pre-auth owner handshake failed errno=110' "$work/serial.log" || { echo "FAIL CP105 broker did not time out the incomplete handshake run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
    grep -q 'owner lease accepted' "$work/serial.log" || { echo "FAIL CP105 valid owner could not authenticate after the slow peer run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
  fi
  if [ "$preauth_trickle" = "1" ]; then
    marker=ZH106_PREAUTH_ABSOLUTE_DEADLINE_PASS
    grep -q 'PASS CP106 slow-trickle peer sent first HELLO byte' "$work/serial.log" || { echo "FAIL CP106 first trickle byte missing run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
    grep -q 'PASS CP106 slow-trickle peer sent second HELLO byte at four seconds' "$work/serial.log" || { echo "FAIL CP106 second trickle byte missing run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
    grep -q 'PASS CP106 slow-trickle peer closed after absolute deadline window' "$work/serial.log" || { echo "FAIL CP106 trickle peer close missing run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
    grep -q 'pre-auth owner handshake failed errno=110' "$work/serial.log" || { echo "FAIL CP106 broker absolute deadline ETIMEDOUT missing run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
    grep -q 'owner lease accepted' "$work/serial.log" || { echo "FAIL CP106 subsequent valid owner lease missing run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
  fi
  if [ "$recovery_seed" = "corrupt" ]; then marker=ZH038_RECOVERY_CORRUPT_FAIL_CLOSED_PASS; fi
  if [ "$guardian_loss" = "both" ]; then marker=ZH075_BROKER_EMERGENCY_REAPER_PASS; fi
  if [ "$persistent_cycle" = "1" ]; then
    marker=CP095_PERSISTED_JOURNAL_RECOVERED_AFTER_KERNEL_REBOOT
    if [ "$qemu_power_cut_cycle" = "1" ]; then
      marker=CP099_PERSISTED_JOURNAL_RECOVERED_AFTER_QEMU_PROCESS_CRASH
      grep -q 'CP099_HOST_KILLED_QEMU_PROCESS exit=' "$check_log" || {
        echo "FAIL CP099 host did not record forced QEMU process termination run $run" >&2; exit 1;
      }
      grep -q 'CP099_DURABLE_CUT_POINT_READY' "$check_log" || {
        echo "FAIL CP099 first VM did not reach fsync/readback cut point run $run" >&2; exit 1;
      }
      ! grep -q 'Restarting system' "$check_log" || {
        echo "FAIL CP099 guest performed a graceful kernel reboot instead of host QEMU kill run $run" >&2; exit 1;
      }
      [ "$(grep -c '^CP099_PERSISTENT_GUEST_BOOT=1$' "$check_log")" -eq 1 ] || { echo "FAIL CP099 first boot counter missing run $run" >&2; exit 1; }
      [ "$(grep -c '^CP099_PERSISTENT_GUEST_BOOT=2$' "$check_log")" -eq 1 ] || { echo "FAIL CP099 recovery boot counter missing run $run" >&2; exit 1; }
    fi
    [ "$(grep -c '^CP095_PERSISTENT_GUEST_BOOT=1$' "$check_log")" -eq 1 ] || {
      echo "FAIL CP095 first persistent kernel boot missing run $run" >&2; tail -180 "$check_log" >&2; exit 1;
    }
    [ "$(grep -c '^CP095_PERSISTENT_GUEST_BOOT=2$' "$check_log")" -eq 1 ] || {
      echo "FAIL CP095 second persistent kernel boot missing run $run" >&2; tail -180 "$check_log" >&2; exit 1;
    }
    if [ "$qemu_power_cut_cycle" = "1" ]; then
      grep -q 'CP099_DURABLE_CUT_POINT_READY' "$check_log" || {
        echo "FAIL CP099 first VM did not reach durable Guardian-loss state run $run" >&2; tail -180 "$check_log" >&2; exit 1;
      }
    else
      grep -q 'CP095_REBOOTING_AFTER_DURABLE_GUARDIAN_LOSS' "$check_log" || {
        echo "FAIL CP095 first boot did not persist Guardian-loss state before reboot run $run" >&2; tail -180 "$check_log" >&2; exit 1;
      }
    fi
    grep -q 'CP095_REUSING_PERSISTED_OWNER_KEYS' "$check_log" || {
      echo "FAIL CP095 owner keys were not reused after reboot run $run" >&2; tail -180 "$check_log" >&2; exit 1;
    }
    grep -q 'CP095_REUSING_PERSISTED_ENCRYPTED_VOLUME' "$check_log" || {
      echo "FAIL CP095 encrypted volume was not reused after reboot run $run" >&2; tail -180 "$check_log" >&2; exit 1;
    }
    grep -q 'CP095_FIRST_BOOT_OWNER_AND_VOLUME_DIGESTS_PERSISTED' "$check_log" || {
      echo "FAIL CP095 first boot did not persist owner/volume byte fingerprints run $run" >&2; tail -180 "$check_log" >&2; exit 1;
    }
    grep -q 'CP095_OWNER_KEYS_BYTE_IDENTICAL_AFTER_REBOOT' "$check_log" || {
      echo "FAIL CP095 owner key bytes differ after reboot run $run" >&2; tail -180 "$check_log" >&2; exit 1;
    }
    grep -q 'CP095_ENCRYPTED_VOLUME_BYTE_IDENTICAL_AFTER_REBOOT' "$check_log" || {
      echo "FAIL CP095 encrypted volume bytes differ after reboot run $run" >&2; tail -180 "$check_log" >&2; exit 1;
    }
    grep -q 'interrupted recovery state=5 generation=1; fresh owner proof required for generation=2' "$check_log" || {
      echo "FAIL CP095 second boot did not detect persisted terminal journal run $run" >&2; tail -180 "$check_log" >&2; exit 1;
    }
    grep -q 'owner proof accepted; interrupted generation 1 closed, next generation 2 prepared' "$check_log" || {
      echo "FAIL CP095 fresh owner proof did not close generation 1 run $run" >&2; tail -180 "$check_log" >&2; exit 1;
    }
    grep -q 'recovery journal ARMED generation=2 sequence=8 readback=verified' "$check_log" || {
      echo "FAIL CP095 new generation 2 was not fsync/readback verified run $run" >&2; tail -180 "$check_log" >&2; exit 1;
    }
    [ "$(grep -c 'registered Guardian slot=1' "$check_log")" -eq 2 ] || {
      echo "FAIL CP095 expected fresh primary Guardian registration on both boots run $run" >&2; tail -180 "$check_log" >&2; exit 1;
    }
    [ "$(grep -c 'registered Guardian slot=2' "$check_log")" -eq 2 ] || {
      echo "FAIL CP095 expected fresh standby Guardian registration on both boots run $run" >&2; tail -180 "$check_log" >&2; exit 1;
    }
    [ "$(grep -c 'BPF hooks loaded and pinned (18 links)' "$check_log")" -eq 2 ] || {
      echo "FAIL CP095 BPF hooks did not initialize freshly on both kernel boots run $run" >&2; tail -180 "$check_log" >&2; exit 1;
    }
    if [ "$qemu_power_cut_cycle" = "1" ]; then
      grep -q 'CP099_PERSISTED_JOURNAL_RECOVERED_AFTER_QEMU_PROCESS_CRASH' "$check_log" || {
        echo "FAIL CP099 new QEMU process did not recover persisted journal run $run" >&2; tail -180 "$check_log" >&2; exit 1;
      }
    else
      grep -q 'CP095_PERSISTED_JOURNAL_RECOVERED_AFTER_KERNEL_REBOOT' "$check_log" || {
        echo "FAIL CP095 guest did not emit persistent journal recovery marker run $run" >&2; tail -180 "$check_log" >&2; exit 1;
      }
    fi
    sha256sum "$work/persistent.ext4" >> "$out/input-sha256.txt"
  fi
  if [ "$lock_pipeline" = "1" ]; then
    marker=ZH086_LOCK_PIPELINED_COMMANDS_CLOSED_PASS
    grep -q 'CP086 LOCK accepted; waiting with queued follow-up frames unread' "$work/serial.log" || {
      echo "FAIL CP086 broker queued-command barrier missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q 'CP086 pipeline barrier released; sending sole GATED receipt' "$work/serial.log" || {
      echo "FAIL CP086 sole GATED receipt release missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q 'LOCK GATED receipt delivered; channel closing' "$work/serial.log" || {
      echo "FAIL CP086 broker did not stop command loop after LOCK run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q 'retiring self after LOCK group revoke' "$work/serial.log" || {
      echo "FAIL CP086 broker self-retirement missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q '^state=GATED' "$work/serial.log" || {
      echo "FAIL CP086 GATED state missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q '^key_held=0' "$work/serial.log" || {
      echo "FAIL CP086 key wipe missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
  fi
  if [ "$lock_half_close" = "1" ]; then
    marker=ZH103_LOCK_WRITE_HALF_CLOSE_PASS
    grep -q 'PASS owner sent LOCK and FIN-half-closed its write side' "$work/serial.log" || { echo "FAIL CP103 FIN marker missing run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
    grep -q 'PASS owner received final GATED receipt after write-side FIN' "$work/serial.log" || { echo "FAIL CP103 final receipt missing after FIN run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
    grep -q 'PASS broker closed channel after one GATED receipt; owner observed EOF' "$work/serial.log" || { echo "FAIL CP103 broker EOF after GATED missing run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
    grep -q 'LOCK GATED receipt delivered; channel closing' "$work/serial.log" || { echo "FAIL CP103 broker final-frame audit missing run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
  fi
  if [ "$lock_reset_receipt" = "1" ]; then
    marker=ZH104_LOCK_RECEIPT_PEER_RST_PASS
    grep -q 'PASS owner sent LOCK then abortively reset the socket before GATED receipt attempt' "$work/serial.log" || { echo "FAIL CP104 owner RST marker missing run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
    grep -q 'CP104 owner abortively closed the LOCK channel before GATED receipt attempt' "$work/serial.log" || { echo "FAIL CP104 broker RST barrier missing run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
    grep -Eq 'LOCK GATED receipt delivery failed after peer reset; continuing revoke errno=[1-9][0-9]*' "$work/serial.log" || { echo "FAIL CP104 peer-reset send failure missing run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
    grep -q 'retiring self after LOCK group revoke' "$work/serial.log" || { echo "FAIL CP104 broker self-retirement missing run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1; }
  fi
  if [ "$lock_partial_receipt" = "1" ]; then
    marker=ZH096_LOCK_RECEIPT_PREFIX_TEARDOWN_PASS
    grep -q "CP096_RECEIPT_PREFIX_BYTES=$lock_partial_receipt_bytes" "$work/serial.log" || {
      echo "FAIL CP096 requested partial receipt prefix missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q "CP085 transmitted partial GATED receipt bytes=$lock_partial_receipt_bytes total=" "$work/serial.log" || {
      echo "FAIL CP096 partial encrypted receipt write missing run $run (bytes=$lock_partial_receipt_bytes)" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q 'LOCK GATED receipt delivery failed after partial frame; continuing revoke' "$work/serial.log" || {
      echo "FAIL CP096 partial-frame failure did not continue revoke run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q 'retiring self after LOCK group revoke' "$work/serial.log" || {
      echo "FAIL CP085 broker self-retirement audit missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q '^state=GATED' "$work/serial.log" || {
      echo "FAIL CP085 GATED state missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q '^key_held=0' "$work/serial.log" || {
      echo "FAIL CP085 key wipe missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
  fi
  if [ "$lock_drop_receipt" = "1" ]; then
    marker=ZH084_LOCK_RECEIPT_ABANDONED_PASS
    grep -q 'CP084 owner disconnected before GATED receipt attempt' "$work/serial.log" || {
      echo "FAIL CP084 receipt-disconnect barrier audit missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q 'LOCK GATED receipt delivery failed after peer disconnect; continuing revoke' "$work/serial.log" || {
      echo "FAIL CP084 receipt-send failure audit missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q 'retiring self after LOCK group revoke' "$work/serial.log" || {
      echo "FAIL CP084 broker self-retirement audit missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q '^state=GATED' "$work/serial.log" || {
      echo "FAIL CP084 GATED state missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q '^key_held=0' "$work/serial.log" || {
      echo "FAIL CP084 key wipe missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
  fi
  if [ "$lock_after_roundtrip" = "1" ]; then
    marker=ZH083_LOCK_CHANNEL_NEGATIVE_MATRIX_PASS
    grep -q 'owner-authenticated LOCK revoked the held data key' "$work/serial.log" || {
      echo "FAIL LOCK key-revoke audit missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q 'retiring self after LOCK group revoke' "$work/serial.log" || {
      echo "FAIL LOCK group self-retirement audit missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q '^state=GATED' "$work/serial.log" || {
      echo "FAIL LOCK did not persist GATED state run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q '^key_held=0' "$work/serial.log" || {
      echo "FAIL LOCK did not wipe held key run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
  fi
  if [ "$recovery_seed" != "corrupt" ] && [ "$guardian_loss" = "none" ]; then
    grep -q 'ZH038_OWNER_AUTH_UNLOCK_AND_SAME_CHANNEL_PUT_GET_PASS' "$work/serial.log" || {
      echo "FAIL owner did not complete authenticated unlock and same-channel I/O run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
    grep -q 'owner session lease revoked on channel close' "$work/serial.log" || {
      echo "FAIL owner-channel close revocation missing run $run" >&2
      tail -180 "$work/serial.log" >&2
      exit 1
    }
  fi
  grep -q "$marker" "$check_log" || {
    echo "FAIL broker/owner e2e run $run" >&2; tail -180 "$work/serial.log" >&2; exit 1;
  }
  if grep -aEq 'Kernel panic|BUG:|WARNING:.*workqueue' "$work/serial.log"; then echo 'FAIL kernel fault signature'; exit 1; fi
  gzip -n -9 -c "$work/serial.log" > "$work/serial.log.gz"
  sha256sum "$work/initramfs.cpio.gz" "$work/serial.log" "$work/serial.log.gz" >> "$out/input-sha256.txt"
  echo "PASS broker/owner e2e run $run"
done
