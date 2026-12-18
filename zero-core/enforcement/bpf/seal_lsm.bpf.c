/* SPDX-License-Identifier: GPL-2.0 */
/*
 * BPF LSM seal sketch for kernels built with CONFIG_BPF_LSM=y and BTF.
 * This sandbox's kernel rejects BPF_PROG_TYPE_LSM (EPERM) and has no
 * /sys/kernel/btf/vmlinux, so the loader must fail closed and this file
 * is source, not a loaded program.
 *
 * Intended hooks after arming (sealed map bit = 1):
 *   lsm/ptrace_access_check  -> -EPERM if target pid is in protected_pids
 *   lsm/file_open            -> -EPERM if path is an Arcum volume and
 *                               current task is not the broker
 *   lsm/bpf                  -> -EPERM for BPF_PROG_DETACH / map freeze changes
 *                               once sealed
 *   lsm/sb_mount             -> -EPERM over the broker runtime and bpffs
 *   lsm/kernel_read_file / kernel_module_request -> -EPERM
 *
 * The sealed map is an array of one u32. Userspace sets it once. A sealed
 * program must reject further updates from any task except the pinned
 * broker uid, which itself is then blocked by seccomp from bpf(2).
 * That combination is the software seal. It does not survive a kernel bug.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <errno.h>

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} sealed SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u8);
} protected_pids SEC(".maps");

static __always_inline int is_sealed(void) {
    __u32 k = 0;
    __u32 *v = bpf_map_lookup_elem(&sealed, &k);
    return v && *v == 1;
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(arcum_deny_ptrace, struct task_struct *child, unsigned int mode) {
    (void)mode;
    if (!is_sealed())
        return 0;
    __u32 pid = 0;
    bpf_probe_read_kernel(&pid, sizeof(pid), &child->pid);
    __u8 *hit = bpf_map_lookup_elem(&protected_pids, &pid);
    if (hit)
        return -EPERM;
    return 0;
}
