#!/bin/sh
set -eu
[ "$#" -eq 3 ] || { echo "usage: $0 KERNEL_IMAGE ROOTFS_TEMPLATE_DIR OUTPUT_DIR" >&2; exit 2; }
kernel=$(realpath "$1")
template=$(realpath "$2")
out=$(realpath -m "$3")
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
zero=$(CDPATH= cd -- "$here/.." && pwd)
qemu=qemu-system-aarch64
runs=3
[ -n "$(printenv QEMU_SYSTEM_AARCH64 2>/dev/null || true)" ] && qemu=$(printenv QEMU_SYSTEM_AARCH64)
[ -n "$(printenv E2E_RUNS 2>/dev/null || true)" ] && runs=$(printenv E2E_RUNS)
case "$runs" in ''|*[!0-9]*) echo "invalid E2E_RUNS=$runs" >&2; exit 2 ;; esac
[ "$runs" -gt 0 ] || { echo "E2E_RUNS must be positive" >&2; exit 2; }
command -v "$qemu" >/dev/null 2>&1
command -v cpio >/dev/null 2>&1
command -v gzip >/dev/null 2>&1
command -v mkfs.ext4 >/dev/null 2>&1
command -v truncate >/dev/null 2>&1
test -f "$kernel"
test -x "$template/bin/busybox"
test -x /usr/sbin/apparmor_parser
make -C "$zero" bin/arcum-broker-test bin/arcum-owner-e2e-test broker-manifest-guest-tools
mkdir -p "$out"
sha256sum "$kernel" "$zero/bin/arcum-broker-test" "$zero/bin/arcum-owner-e2e-test" \
    "$zero/bin/arcum-enable-fsverity" "$zero/bin/exec-verity-target" \
    "$zero/bin/exec-supervisor-provider-target" \
    /usr/sbin/apparmor_parser /usr/lib/aarch64-linux-gnu/libcrypto.so.3 > "$out/input-sha256.txt"
for run in $(seq 1 "$runs"); do
    work="$out/run-$run"
    rm -rf "$work"
    mkdir -p "$work/root" "$work/ext4-root"
    cp -a "$template/." "$work/root/"
    root="$work/root"
    mkdir -p "$root/arcum/owner" "$root/arcum/apparmor" "$root/vol" \
        "$root/mnt/verity" "$root/arcum/apps" "$root/run/arcum" "$root/usr/bin" \
        "$root/var/cache/apparmor" "$root/etc/apparmor"
    chmod 0700 "$root/arcum/owner" "$root/run/arcum"
    cp /etc/apparmor/parser.conf "$root/etc/apparmor/parser.conf"
    cp "$zero/bin/arcum-broker-test" "$root/arcum/arcum-broker-test"
    cp "$zero/bin/arcum-owner-e2e-test" "$root/arcum/arcum-owner-e2e-test"
    cp "$zero/bin/arcum-enable-fsverity" "$root/arcum/arcum-enable-fsverity"
    cp "$zero/enforcement/policy.manifest" "$root/arcum/policy.manifest"
    cp "$zero/enforcement/apparmor/arcum-broker" "$root/arcum/apparmor/arcum-broker"
    cp /usr/sbin/apparmor_parser "$root/usr/bin/apparmor_parser"
    mkdir -p "$root/usr/lib/aarch64-linux-gnu"
    cp /usr/lib/aarch64-linux-gnu/libcrypto.so.3 "$root/usr/lib/aarch64-linux-gnu/libcrypto.so.3"
    for bin in "$zero/bin/arcum-broker-test" "$zero/bin/arcum-owner-e2e-test" \
               "$zero/bin/arcum-enable-fsverity" /usr/sbin/apparmor_parser; do
        ldd "$bin" | awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' |
        while read -r lib; do
            [ -f "$lib" ] || continue
            mkdir -p "$root/$(dirname "$lib" | sed 's#^/##')"
            cp -L "$lib" "$root/$lib"
        done
    done
    cp "$zero/bin/exec-supervisor-provider-target" "$work/ext4-root/approved"
    cp "$zero/bin/arcum-broker-test" "$work/ext4-root/supervisor"
    chmod 0755 "$work/ext4-root/approved" "$work/ext4-root/supervisor"
    truncate -s 64M "$work/verity.ext4"
    mkfs.ext4 -F -O verity -b 4096 -q -d "$work/ext4-root" "$work/verity.ext4"
    cat > "$root/init" <<'INIT'
#!/bin/sh
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/busybox mount -t securityfs securityfs /sys/kernel/security
/bin/busybox mkdir -p /run/arcum /vol /arcum/owner /arcum/apparmor /var/cache/apparmor /mnt/verity
/bin/busybox chmod 0700 /run/arcum
echo '[ZH042] production broker + owner signed-manifest + dedicated supervisor e2e start'
echo "[ZH042] lsm=$(/bin/busybox cat /sys/kernel/security/lsm 2>/dev/null)"
/bin/busybox mount -t ext4 /dev/vda /mnt/verity || { echo 'FAIL mount verity disk'; /bin/busybox poweroff -f; }
/arcum/arcum-enable-fsverity /mnt/verity/approved || { echo 'FAIL enable workload fs-verity'; /bin/busybox poweroff -f; }
/arcum/arcum-enable-fsverity /mnt/verity/supervisor || { echo 'FAIL enable supervisor fs-verity'; /bin/busybox poweroff -f; }
/bin/busybox mount --bind /mnt/verity /arcum/apps || { echo 'FAIL bind measured application bundle'; /bin/busybox poweroff -f; }
/bin/busybox mount --bind /mnt/verity/supervisor /arcum/arcum-broker-test || { echo 'FAIL bind measured supervisor inode to broker executable path'; /bin/busybox poweroff -f; }
/arcum/arcum-owner-e2e-test keygen --out /arcum/owner || { echo 'FAIL owner keygen'; /bin/busybox poweroff -f; }
ED=$(/bin/busybox tr -d '\n' </arcum/owner/ed25519.pub)
XPUB=$(/bin/busybox tr -d '\n' </arcum/owner/x25519.pub)
/arcum/arcum-broker-test --runtime /run/arcum --volume /vol/arcum.vol init --ed-pub "$ED" --x-pub "$XPUB" || { echo 'FAIL volume init'; /bin/busybox poweroff -f; }
/arcum/arcum-owner-e2e-test manifest-create --owner /arcum/owner --output /arcum/exec.manifest --exec /arcum/arcum-broker-test --exec /arcum/apps/approved || { echo 'FAIL owner-signed manifest creation'; /bin/busybox poweroff -f; }
echo '[ZH042] owner-signed FS-verity manifest includes workload and dedicated supervisor image'
/arcum/arcum-broker-test --runtime /run/arcum --volume /vol/arcum.vol --policy /arcum/policy.manifest --profile production --exec-manifest /arcum/exec.manifest --supervisor-image /arcum/arcum-broker-test --e2e-production-test daemon >/run/arcum/daemon.log 2>&1 &
BPID=$!
i=0
while [ ! -S /run/arcum/broker.sock ] || [ ! -f /run/arcum/broker-identity.pub ] || [ ! -f /run/arcum/broker-measurement.hex ]; do
    if ! /bin/busybox kill -0 "$BPID" 2>/dev/null; then echo 'FAIL daemon exited'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox poweroff -f; fi
    i=$((i+1))
    if [ "$i" -ge 30 ]; then echo 'FAIL daemon startup timeout'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox poweroff -f; fi
    /bin/busybox sleep 1
done
i=0
while ! /bin/busybox grep -q 'owner-signed measured-exec manifest accepted entries=2' /run/arcum/daemon.log; do
    if ! /bin/busybox kill -0 "$BPID" 2>/dev/null; then
        echo 'FAIL daemon exited before signed-manifest enrollment'
        /bin/busybox cat /run/arcum/daemon.log
        /bin/busybox poweroff -f
    fi
    i=$((i+1))
    if [ "$i" -ge 30 ]; then
        echo 'FAIL signed-manifest enrollment timeout'
        /bin/busybox cat /run/arcum/daemon.log
        /bin/busybox poweroff -f
    fi
    /bin/busybox sleep 1
done
PIN=$(/bin/busybox cat /run/arcum/broker-identity.pub)
MEAS=$(/bin/busybox cat /run/arcum/broker-measurement.hex)
echo '[ZH050] owner unlock, same-channel PUT/GET, authenticated LOCK, and post-LOCK channel denial'
/arcum/arcum-owner-e2e-test --e2e-app-dispatch --e2e-roundtrip --e2e-lock-after-roundtrip --runtime /run/arcum --owner /arcum/owner --volume /vol/arcum.vol --broker-pin "$PIN" --expect "$MEAS" auth-unlock || { echo 'FAIL owner auth-unlock + same-session LOCK'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox poweroff -f; }
echo 'ZH050_SAME_CHANNEL_AFTER_LOCK_DENIED_PASS'
/bin/busybox grep -q '^state=GATED$' /run/arcum/state || { echo 'FAIL explicit LOCK did not gate broker'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox poweroff -f; }
/bin/busybox grep -q '^key_held=0$' /run/arcum/state || { echo 'FAIL explicit LOCK retained data key'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox poweroff -f; }
/bin/busybox grep -q '^seal=sealed$' /run/arcum/state || { echo 'FAIL explicit LOCK unexpectedly unsealed BPF'; /bin/busybox poweroff -f; }
echo '[ZH047] verified post-lock broker state'
/bin/busybox cat /run/arcum/state
/bin/busybox grep -q 'owner-authenticated LOCK revoked the held data key' /run/arcum/daemon.log || { echo 'FAIL lock revocation audit event missing'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox poweroff -f; }
/bin/busybox grep -q 'owner session lease revoked on channel close' /run/arcum/daemon.log || { echo 'FAIL channel revocation audit event missing'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox poweroff -f; }
/bin/busybox grep -q 'protected-group revoke reason=owner-lock matched=1 signaled=1 failed=0 self=0' /run/arcum/daemon.log || { echo 'FAIL dedicated supervisor was not revoked/reaped by protected-group LOCK teardown'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox poweroff -f; }
/bin/busybox grep -q 'revoked group scan matched=1 sent-SIGKILL=1 failed=0' /run/arcum/daemon.log || { echo 'FAIL kernel task-reaper did not confirm supervisor SIGKILL'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox poweroff -f; }
/bin/busybox grep -q 'owner lease authorized supervisor' /run/arcum/daemon.log || { echo 'FAIL supervisor lease promotion'; /bin/busybox poweroff -f; }
/bin/busybox grep -q 'secret-free measured supervisor verified by owner RPC' /run/arcum/daemon.log || { echo 'FAIL owner-thread supervisor verification bridge'; /bin/busybox cat /run/arcum/daemon.log; /bin/busybox poweroff -f; }
/bin/busybox grep -q 'enforcing profile verified' /run/arcum/daemon.log || { echo 'FAIL AppArmor enforcement'; /bin/busybox poweroff -f; }
/bin/busybox grep -q 'filesystem restricted' /run/arcum/daemon.log || { echo 'FAIL Landlock enforcement'; /bin/busybox poweroff -f; }
echo '[ZH042] owner channel PUT/GET passed after production manifest enrollment'
/bin/busybox cat /run/arcum/daemon.log
echo 'ZH042_PRODUCTION_BROKER_SIGNED_MANIFEST_SUPERVISOR_E2E_PASS'
/bin/busybox sync
/bin/busybox poweroff -f
INIT
    chmod 0755 "$root/init"
    (cd "$root" && find . -print0 | sort -z | cpio --owner=0:0 --null -o -H newc 2>/dev/null | gzip -n -9 > "$work/initramfs.cpio.gz")
    timeout 240 "$qemu" -machine virt,gic-version=3 -cpu cortex-a72 -smp 2 -m 1024 \
        -nographic -monitor none -no-reboot -kernel "$kernel" -initrd "$work/initramfs.cpio.gz" \
        -drive if=none,id=verity,file="$work/verity.ext4",format=raw \
        -device virtio-blk-device,drive=verity \
        -append 'console=ttyAMA0 earlycon=pl011,0x9000000 rdinit=/init panic=-1' \
        > "$work/serial.log" 2>&1 || { echo "FAIL broker-owner manifest QEMU run $run" >&2; tail -220 "$work/serial.log" >&2; exit 1; }
    grep -q 'ZH042_PRODUCTION_BROKER_SIGNED_MANIFEST_SUPERVISOR_E2E_PASS' "$work/serial.log" || { echo "FAIL signed-manifest marker run $run" >&2; tail -220 "$work/serial.log" >&2; exit 1; }
    grep -q 'ZH050_SAME_CHANNEL_AFTER_LOCK_DENIED_PASS' "$work/serial.log" || { echo "FAIL same-channel-after-LOCK denial marker run $run" >&2; tail -220 "$work/serial.log" >&2; exit 1; }
    for marker in ZH167_APP_SPAWN_RUNNING_PASS ZH167_APP_QUERY_LIVE_PASS \
                  ZH167_APP_STOP_PIDFD_PASS ZH167_APP_QUERY_STOPPED_PASS \
                  ZH167_SUPERVISOR_NOT_DISPATCHABLE_PASS; do
        grep -q "$marker" "$work/serial.log" || { echo "FAIL CP167 marker $marker run $run" >&2; tail -220 "$work/serial.log" >&2; exit 1; }
    done
    if grep -aEq 'Kernel panic|BUG:|WARNING:.*workqueue' "$work/serial.log"; then echo "FAIL kernel fault signature run $run" >&2; exit 1; fi
    gzip -n -9 -c "$work/serial.log" > "$work/serial.log.gz"
    sha256sum "$work/verity.ext4" "$work/initramfs.cpio.gz" "$work/serial.log" "$work/serial.log.gz" >> "$out/input-sha256.txt"
    echo "PASS production broker signed-manifest e2e run $run"
done
