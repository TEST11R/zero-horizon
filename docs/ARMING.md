# Arming

## Order

1. `arcum-owner keygen --out OWNER_DIR`
2. `arcum-broker init --runtime RT --volume VOLUME --ed-pub HEX --x-pub HEX`
3. `arcum-broker arm --runtime RT --profile production` or `lab`
4. Production: stop here unless the probe is capable. Do not start the daemon.
5. Lab only, for tests: `arcum-broker daemon --runtime RT --volume VOLUME --policy enforcement/policy.manifest --profile lab`
   Optional `--supervise` starts a watcher that `SIGKILL`s the broker if a tracer attaches. Root who stops the watcher first can still trace. It does not change the lab claim and it is not used for production.
6. Read `measurement=` from `arcum-broker client --runtime RT measure`.
7. `arcum-owner unlock --runtime RT --owner OWNER_DIR --volume VOLUME --expect MEASUREMENT`

`--expect` is required for a real deployment. Without it the owner signs whatever measurement the broker presents, which is exactly what a substituted broker would want.

## States

`UNARMED` — production probe failed. No socket.
`GATED` — daemon is up, DEK is not in memory, seal is `unsealed` on a lab profile.
`KEY_HELD` — unlock verified and the DEK is in secret memory.
`HALTED` — integrity failure or `ZERO` or `SIGTERM`. Secret page wiped. Process exited.

## Building

```sh
make
make test
```

The broker dlopens `libcrypto.so.3`. Debian 12 and Ubuntu 22.04/24.04 ship it in `libssl3`. Development headers are not required.

On a host that will actually seal, install AppArmor userspace, clang, libbpf, and a kernel with `CONFIG_BPF_LSM`, BTF, and Landlock. This tree's profiles are not loaded until those exist. `arcum-broker arm --profile production` is the gate. A Debian 6.1 cloud guest with `secretmem.enable=1` denied `PTRACE_ATTACH`, `/proc/pid/mem`, and `process_vm_readv` of a holder that had a secret-page canary (T-024). That boot was `arcum-seal-try` as pid 1, not `arm --profile production`. The cloud kernel needs the `secretmem.enable=1` parameter or `memfd_secret` returns `ENOSYS`.

Firecracker is optional and external. `scripts/launch-firecracker.sh` exits 2 unless `firecracker`, `jailer`, `/dev/kvm`, `ARCUM_KERNEL`, and `ARCUM_ROOTFS` are all present. Jailer is mandatory. A direct Firecracker start is not the supported path.
