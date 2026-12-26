/*
 * seal.c — BPF LSM seal for Arcum Zero
 *
 * Loads BPF LSM programs that deny ptrace and signals to protected PIDs.
 * Uses raw bpf(2) syscalls and inline bytecode. No libbpf dependency.
 * Requires: CONFIG_BPF_LSM=y, /sys/kernel/btf/vmlinux.
 *
 * Not loaded on kernels without these. Production arming fail-closes.
 * This module restricts other processes in the SAME guest kernel.
 * Links are pinned and, once armed, unlink/rename/rmdir/mount/umount and
 * link detach/update are denied by further LSM hooks. bpffs metadata
 * lookups are denied to every task except the process that called
 * arcum_seal_init. That does not restrict the outer hypervisor, a
 * guest reboot, or a kernel exploit.
 * BPF map freeze is not link immutability.
 * pidfd_open has no LSM hook on 6.1. At arm the sealing task installs a
 * seccomp filter that returns ESRCH for pidfd_open, pidfd_getfd, and
 * signal-0 probes (kill/tkill/tgkill/pidfd_send_signal). Children forked
 * after that inherit it. A task that already existed does not.
 * getpgid and sched_getscheduler of a protected or owner pid return
 * ESRCH. task_kill must keep returning EPERM: kill_pid_info retries
 * forever if the LSM says ESRCH while the pid still exists.
 * ptrace stays EPERM. BPF link fds held by other tasks are closed at arm
 * because their S_PRIVATE inode never calls security_inode_getattr.
 */
#include "arcum.h"
#include "measured_exec.h"

#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/magic.h>
#include <linux/sched.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/user.h>
#if defined(__aarch64__)
#include <asm/ptrace.h>
#include <elf.h>
#include <sys/uio.h>
#endif
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Inline <linux/bpf.h> constants we need beyond what probe.c uses. */
#ifndef __NR_bpf
#define __NR_bpf 321
#endif
#ifndef BPF_PROG_TYPE_LSM
#define BPF_PROG_TYPE_LSM 29
#endif
#ifndef BPF_PROG_TYPE_TRACING
#define BPF_PROG_TYPE_TRACING 26
#endif
#ifndef BPF_PROG_TYPE_RAW_TRACEPOINT
#define BPF_PROG_TYPE_RAW_TRACEPOINT 17
#endif
#ifndef BPF_TRACE_FENTRY
#define BPF_TRACE_FENTRY 24
#endif
#ifndef BPF_TRACE_ITER
#define BPF_TRACE_ITER 28
#endif
#ifndef BPF_RAW_TRACEPOINT_OPEN
#define BPF_RAW_TRACEPOINT_OPEN 17
#endif
#ifndef BPF_ITER_CREATE
#define BPF_ITER_CREATE 33
#endif
#define BPF_PSEUDO_KFUNC_CALL 2

/* Namespace creation is never an admitted Zero workload operation. The
 * task_alloc LSM hook receives clone_flags as argument 1, so reject all
 * namespace-producing clone/clone3 variants before consulting spawn quota. */
#define ARCUM_CLONE_NAMESPACE_FLAGS \
    (CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | \
     CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWTIME)

#ifndef BPF_LSM_MAC
/* uapi enum value. 10 is BPF_CGROUP_INET4_CONNECT; that made the 6.1
 * verifier return EINVAL with "processed 0 insns" and no other text. */
#define BPF_LSM_MAC 27
#endif
#ifndef BPF_MAP_TYPE_HASH
#define BPF_MAP_TYPE_HASH 1
#endif
#ifndef BPF_MAP_TYPE_ARRAY
#define BPF_MAP_TYPE_ARRAY 2
#endif
#ifndef BPF_MAP_TYPE_TASK_STORAGE
#define BPF_MAP_TYPE_TASK_STORAGE 29
#endif
#ifndef BPF_F_NO_PREALLOC
#define BPF_F_NO_PREALLOC (1U << 0)
#endif
#ifndef BPF_F_SLEEPABLE
#define BPF_F_SLEEPABLE (1U << 4)
#endif
#ifndef BPF_LOCAL_STORAGE_GET_F_CREATE
#define BPF_LOCAL_STORAGE_GET_F_CREATE 1
#endif
#ifndef BPF_FUNC_ktime_get_ns
#define BPF_FUNC_ktime_get_ns 5
#endif
#ifndef BPF_FUNC_task_storage_get
#define BPF_FUNC_task_storage_get 156
#endif
#ifndef BPF_FUNC_get_current_task_btf
#define BPF_FUNC_get_current_task_btf 158
#endif
#ifndef BPF_BTF_LOAD
#define BPF_BTF_LOAD 18
#endif
#ifndef BPF_MAP_DELETE_ELEM
#define BPF_MAP_DELETE_ELEM 3
#endif
#ifndef BPF_MAP_CREATE
#define BPF_MAP_CREATE 0
#endif
#ifndef BPF_MAP_UPDATE_ELEM
#define BPF_MAP_UPDATE_ELEM 2
#endif
#ifndef BPF_MAP_LOOKUP_ELEM
#define BPF_MAP_LOOKUP_ELEM 1
#endif
#ifndef BPF_MAP_GET_NEXT_KEY
#define BPF_MAP_GET_NEXT_KEY 4
#endif
#ifndef BPF_MAP_FREEZE
#define BPF_MAP_FREEZE 22
#endif
#ifndef BPF_F_RDONLY_PROG
#define BPF_F_RDONLY_PROG (1U << 7)
#endif
#ifndef BPF_PROG_LOAD
#define BPF_PROG_LOAD 5
#endif
#ifndef BPF_LINK_CREATE
#define BPF_LINK_CREATE 28
#endif
#ifndef BPF_OBJ_PIN
#define BPF_OBJ_PIN 6
#endif
#ifndef BPF_PSEUDO_MAP_FD
#define BPF_PSEUDO_MAP_FD 1
#endif
#ifndef BPF_FUNC_map_lookup_elem
#define BPF_FUNC_map_lookup_elem 1
#endif
#ifndef BPF_FUNC_map_update_elem
#define BPF_FUNC_map_update_elem 2
#endif
#ifndef BPF_FUNC_map_delete_elem
#define BPF_FUNC_map_delete_elem 3
#endif
#ifndef BPF_FUNC_get_current_pid_tgid
#define BPF_FUNC_get_current_pid_tgid 14
#endif
/* BTF constants. */
#define BTF_MAGIC  0xEB9F
#define BTF_KIND_STRUCT 4
#define BTF_KIND_FUNC   12

struct btf_header {
    uint16_t magic;
    uint8_t  version;
    uint8_t  flags;
    uint32_t hdr_len;
    uint32_t type_off;
    uint32_t type_len;
    uint32_t str_off;
    uint32_t str_len;
};

struct btf_type_s {
    uint32_t name_off;
    uint32_t info;
    union { uint32_t size; uint32_t type; };
};

struct btf_member_s {
    uint32_t name_off;
    uint32_t type;
    uint32_t offset;
};

#define BTF_INFO_KIND(i)  (((i) >> 24) & 0x1f)
#ifndef BTF_KIND_UNION
#define BTF_KIND_UNION 5
#endif
#define BTF_INFO_VLEN(i)  ((i) & 0xffff)
#define BTF_INFO_KFLAG(i) ((i) >> 31)

/* BPF instruction encoding. Each instruction is 8 bytes. */
struct bpf_raw_insn {
    uint8_t  code;
    uint8_t  regs;   /* dst_reg:4 | src_reg:4 */
    int16_t  off;
    int32_t  imm;
};

#define INSN(c, d, s, o, i) \
    (struct bpf_raw_insn){.code=(c), .regs=(uint8_t)(((s)<<4)|(d)), .off=(o), .imm=(i)}

/* BPF opcodes. */
#define BPF_LD   0x00
#define BPF_LDX  0x61
#define BPF_STX  0x63
#define BPF_ST   0x62
#define BPF_ALU  0x04
#define BPF_ALU64 0x07
#define BPF_JMP  0x05
#define BPF_RET  0x00

#define BPF_DW   0x18  /* double word load */
#define BPF_W    0x00  /* word (32-bit) */

#define BPF_MOV  0xb0
#define BPF_ADD  0x00
#define BPF_JEQ  0x10
#define BPF_JNE  0x50
#define BPF_EXIT 0x90
#define BPF_CALL 0x80

#define R0  0
#define R1  1
#define R2  2
#define R3  3
#define R4  4
#define R5  5
#define R6  6
#define R7  7
#define R8  8
#define R9  9
#define R10 10

/* Construct BPF instructions. */
/* MOV64 reg, imm */
#define I_MOV64_IMM(d, i)  INSN(0xb7, (d), 0, 0, (i))
/* MOV64 dst, src */
#define I_MOV64_REG(d, s)  INSN(0xbf, (d), (s), 0, 0)
/* MOV32 reg, imm */
#define I_MOV32_IMM(d, i)  INSN(0xb4, (d), 0, 0, (i))
/* ALU64 dst += imm */
#define I_ADD64_IMM(d, i)  INSN(0x07, (d), 0, 0, (i))
/* STX *(u32*)(dst + off) = src */
#define I_STX_W(d, s, o)   INSN(0x63, (d), (s), (o), 0)
#define I_STX_DW(d, s, o)  INSN(0x7b, (d), (s), (o), 0)
#define I_ST_W(d, o, i)    INSN(0x62, (d), 0, (o), (i))
#define I_STX_ATOMIC_CMPXCHG_W(d, s, o) INSN(0xc3, (d), (s), (o), 0xf1)
#define I_STX_ATOMIC_CMPXCHG_DW(d, s, o) INSN(0xdb, (d), (s), (o), 0xf1)
#define I_STX_ATOMIC_OR_DW(d, s, o) INSN(0xdb, (d), (s), (o), 0x40)
/* LDX r = *(u32*)(src + off) */
#define I_LDX_W(d, s, o)   INSN(0x61, (d), (s), (o), 0)
#define I_LDX_H(d, s, o)   INSN(0x69, (d), (s), (o), 0)
#define I_AND64_IMM(d, i)  INSN(0x57, (d), 0, 0, (i))
/* LDX r = *(u64*)(src + off). LSM/tracing passes a ctx pointer in r1;
 * argument 0 is an 8-byte slot at offset 0, not the pointer itself. */
#define I_LDX_DW(d, s, o)  INSN(0x79, (d), (s), (o), 0)
/* JEQ reg, imm, +off */
#define I_JEQ_IMM(r, i, o) INSN(0x15, (r), 0, (o), (i))
/* JNE reg, imm, +off */
#define I_JNE_IMM(r, i, o) INSN(0x55, (r), 0, (o), (i))
/* JMP32 keeps the immediate as 32 bits. BPF_FS_MAGIC has the high bit
 * set, so a 64-bit compare would sign-extend it and never match. */
#define I_JEQ32_IMM(r, i, o) INSN(0x16, (r), 0, (o), (i))
#define I_JNE32_IMM(r, i, o) INSN(0x56, (r), 0, (o), (i))
#define I_JEQ_REG(d, s, o) INSN(0x1d, (d), (s), (o), 0)
#define I_JNE_REG(d, s, o) INSN(0x5d, (d), (s), (o), 0)
#define I_JGE_REG(d, s, o) INSN(0x3d, (d), (s), (o), 0)
#define I_RSH64_IMM(d, i)  INSN(0x77, (d), 0, 0, (i))
#define I_LSH64_IMM(d, i)  INSN(0x67, (d), 0, 0, (i))
#define I_OR64_REG(d, s)   INSN(0x4f, (d), (s), 0, 0)
#define I_JA(o)            INSN(0x05, 0, 0, (o), 0)
/* CALL helper */
#define I_CALL(h)           INSN(0x85, 0, 0, 0, (h))
/* Linux BPF_FUNC_copy_from_user helper ID (sleepable programs only). */
#define ARCUM_BPF_FUNC_COPY_FROM_USER 148
#define I_CALL_KFUNC(id)    INSN(0x85, 0, BPF_PSEUDO_KFUNC_CALL, 0, (id))
#define I_STX_ATOMIC_ADD_DW(d, s, o) INSN(0xdb, (d), (s), (o), 0)
#define I_STX_ATOMIC_XCHG_W(d, s, o) INSN(0xc3, (d), (s), (o), 0xe1)
/* EXIT */
#define I_EXIT()            INSN(0x95, 0, 0, 0, 0)
/* LD_MAP_FD — 2-instruction pseudo: BPF_LD | BPF_DW | BPF_IMM with src=PSEUDO_MAP_FD */
#define I_LD_MAP_FD_LO(d, fd) INSN(0x18, (d), 1, 0, (fd))
#define I_LD_MAP_FD_HI()      INSN(0x00, 0, 0, 0, 0)

/* Seal state. */
static int g_sealed_fd = -1;    /* BPF_MAP_TYPE_ARRAY, 1 entry: sealed flag */
static int g_pids_fd   = -1;    /* BPF_MAP_TYPE_HASH: protected pid -> 1 */
static int g_owner_fd  = -1;    /* BPF_MAP_TYPE_ARRAY, 1 entry: owner tgid */
static int g_owner_tid_fd = -1; /* BPF_MAP_TYPE_ARRAY, 1 entry: exact owner pid_tgid for bpf(2) */
#define SEAL_GUARDIAN_MAX 2U
static int g_guardian_pidfds[SEAL_GUARDIAN_MAX] = {-1, -1};
static pid_t g_guardian_pids[SEAL_GUARDIAN_MAX] = {-1, -1};
static uint64_t g_guardian_pid_tgids[SEAL_GUARDIAN_MAX];
static size_t g_guardian_count;
static uint64_t g_guardian_local_pid_tgid;
static int g_task_storage_fd = -1; /* typed BPF_MAP_TYPE_TASK_STORAGE for enrolled tasks and descendants */
static int g_task_reap_stats_fd = -1; /* BPF-written, userspace-read reaper counters */
static int g_task_reap_progress_fd = -1; /* fixed 128-slot BPF-written signal progress */
static int g_task_reap_iter_link_fd = -1; /* pinned BPF task iterator kill pass */
static int g_task_reap_revoke_link_fd = -1; /* pinned BPF task iterator admission-revoke pass */
static int g_task_admission_state_fd = -1; /* closed bit + in-flight fork count */
static int g_task_admission_pending_fd = -1; /* task_struct pointer -> pending slot */
static int g_task_inventory_fd = -1; /* fixed 128-slot (64 supervisors + 64 workloads) group index */
static int g_task_inventory_identity_fd = -1; /* exact (PID,start_time) -> slot for task_free */
/* Test-only userspace fault gate. Production never creates this map. */
static int g_task_admission_usercopy_fd = -1;
static int g_task_admission_usercopy_before_progress_reset;
static int g_task_free_link = -1;
static int g_task_fork_link = -1;
static int g_task_exit_link = -1;
static int g_group_budget_fd = -1; /* HASH map: group ID -> generation/policy/remaining spawn budget */
static int g_exec_allow_fd = -1; /* HASH map: fs-verity device/inode -> measured executable record */
static int g_exec_diag_fd = -1; /* one-element denial-stage map for guest diagnostics */
static int g_bprm_link = -1;
static int g_exec_file_fd[64];
static size_t g_exec_file_count;
static int g_task_alloc_link = -1;
static uint64_t g_task_group_id;
static uint64_t g_task_group_generation = 1;
static uint64_t g_task_group_lease_expires_ns;
static uint32_t g_task_policy_id = 1;
static uint64_t g_owner_pid_tgid; /* initialized once; arm must run on the same thread */
static int g_ptrace_link = -1;  /* BPF link fd for ptrace hook */
static int g_kill_link   = -1;  /* BPF link fd for task_kill hook */
/* Every LSM link this process created. Closing the fd drops the hook
 * unless that same link is pinned; T-098 showed that. Pins are removable
 * unless a sealed hook denies unlink; T-099 showed that. Both are held. */
#define SEAL_LINK_MAX 24
#define SEAL_LINK_COUNT 18
static int g_owned_links[SEAL_LINK_MAX];
static const char *g_owned_pin[SEAL_LINK_MAX];
static int g_nowned = 0;
static int g_tgid_offset = -1;  /* offset of tgid in struct task_struct (bytes) */
static int g_pid_offset = -1;   /* offset of pid in struct task_struct (bytes) */
static int g_start_time_offset = -1; /* offset of start_time in struct task_struct (bytes) */
static int g_task_flags_offset = -1; /* task_struct.flags for PF_EXITING retry classification */
static int g_task_state_offset = -1; /* task_struct.__state for TASK_DEAD retry classification */
static int g_task_exit_state_offset = -1; /* task_struct.exit_state for zombie/dead retry classification */
static int g_ptrace_btf = -1;    /* BTF id of bpf_lsm_ptrace_access_check */
#define SEAL_GROUP_MAX 64
#define SEAL_TASK_INVENTORY_CAPACITY (SEAL_GROUP_MAX * 2)
#define SEAL_REAP_PROGRESS_UNTOUCHED 0U
#define SEAL_REAP_PROGRESS_INFLIGHT 1U
#define SEAL_REAP_PROGRESS_ACCEPTED 2U
#define SEAL_REAP_PROGRESS_TEST_HOLD 4U
#define SEAL_TASK_DEAD 0x00000080U
#define SEAL_PF_EXITING 0x00000004U
static pid_t g_protected_pids[SEAL_GROUP_MAX];
static int g_protected_pidfds[SEAL_GROUP_MAX];
static size_t g_protected_count;
static size_t g_supervisor_authorized_count;
static uint64_t g_supervisor_authorized_slots;

#define SEAL_TASK_ROLE_SUPERVISOR 1U
#define SEAL_TASK_ROLE_WORKLOAD 2U
#define SEAL_TASK_ROLE_PENDING 3U
#define SEAL_TASK_ROLE_GUARDIAN 4U
#define SEAL_TASK_LIFECYCLE_ACTIVE 1U
#define SEAL_TASK_LIFECYCLE_REVOKED 2U
#define SEAL_TASK_GROUP_DEFAULT_BUDGET 64U
struct seal_task_record {
    uint64_t group_id;
    uint64_t generation;
    uint32_t role;
    uint32_t lifecycle_state;
    uint32_t spawn_permit;
    uint32_t policy_id;
    uint64_t lease_cookie;
    uint64_t lease_expires_ns;
    uint32_t inventory_slot;
    uint32_t reserved;
};
struct seal_task_inventory_record {
    uint32_t pid;
    uint32_t role;
    uint64_t start_time;
};
struct seal_task_inventory_identity_key {
    uint32_t pid;
    uint32_t reserved;
    uint64_t start_time;
};
struct seal_group_budget_record {
    uint64_t generation;
    uint32_t policy_id;
    uint32_t remaining;
};
struct seal_reap_stats {
    uint64_t iterated;
    uint64_t storage_found;
    uint64_t group_match;
    uint64_t role_match;
    uint64_t lifecycle_match;
    uint64_t supervisor_revoked;
    uint64_t identity_match;
    uint64_t reserved;
    uint64_t matched;
    uint64_t signaled;
    uint64_t failed;
};
struct seal_exec_key {
    uint64_t device;
    uint64_t inode;
};
struct seal_exec_diag_record {
    uint32_t stage;
    uint32_t reserved;
    uint64_t actual;
    uint64_t expected;
};
_Static_assert(sizeof(struct seal_exec_key) == 16, "measured exec key ABI");
_Static_assert(sizeof(struct seal_exec_diag_record) == 24, "measured exec diagnostic ABI");
_Static_assert(sizeof(struct arcum_exec_measurement) == 72, "measured exec value ABI");
_Static_assert(offsetof(struct arcum_exec_measurement, size) == 24,
               "measured exec size offset");
_Static_assert(offsetof(struct arcum_exec_measurement, mode) == 32,
               "measured exec mode offset");
_Static_assert(offsetof(struct arcum_exec_measurement, uid) == 36,
               "measured exec uid offset");
#define SEAL_EXEC_MAX 64

_Static_assert(sizeof(struct seal_task_record) == 56, "task storage record ABI");
_Static_assert(offsetof(struct seal_task_record, inventory_slot) == 48, "inventory slot BTF offset");
_Static_assert(sizeof(struct seal_task_inventory_record) == 16, "task inventory record ABI");
_Static_assert(sizeof(struct seal_task_inventory_identity_key) == 16, "task inventory identity key ABI");
_Static_assert(offsetof(struct seal_task_record, spawn_permit) == 24, "spawn permit BTF offset");
_Static_assert(offsetof(struct seal_task_record, lease_cookie) == 32, "lease cookie BTF offset");
_Static_assert(offsetof(struct seal_task_record, lease_expires_ns) == 40, "lease expiry BTF offset");
_Static_assert(sizeof(struct seal_group_budget_record) == 16, "group budget ABI");
_Static_assert(SEAL_GROUP_MAX == 64, "group inventory supervisor/workload partition ABI");
_Static_assert(sizeof(struct seal_reap_stats) == 88, "task reaper statistics ABI");
static int protected_pid_index(pid_t pid) {
    for (size_t i = 0; i < g_protected_count; i++)
        if (g_protected_pids[i] == pid) return (int)i;
    return -1;
}
static int pidfd_alive(int pidfd);
static int is_protected_pid(pid_t pid) {
    for (size_t i = 0; i < g_guardian_count; i++) {
        if (pid == g_guardian_pids[i] && g_guardian_pidfds[i] >= 0) {
            if (pidfd_alive(g_guardian_pidfds[i]) == 0) return 1;
            if (errno != ESRCH) return 1;
        }
    }
    int index = protected_pid_index(pid);
    if (index < 0) return 0;
    /* A dead pidfd must not exempt a newly reused numeric PID from revocation. */
    if (pidfd_alive(g_protected_pidfds[index]) == 0) return 1;
    /* Only ESRCH proves the retained identity exited. On EPERM, EINTR or
     * another indeterminate result, fail closed and keep it excluded. */
    return errno != ESRCH;
}
static int pidfd_read_target(int pidfd, pid_t *pid_out) {
    if (pidfd < 0 || !pid_out || fcntl(pidfd, F_GETFD) < 0) return -1;
    char path[96], buf[4096];
    int n = snprintf(path, sizeof path, "/proc/self/fdinfo/%d", pidfd);
    if (n <= 0 || (size_t)n >= sizeof path) { errno = EINVAL; return -1; }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    ssize_t got;
    do { got = read(fd, buf, sizeof buf - 1); } while (got < 0 && errno == EINTR);
    int saved = errno;
    if (close(fd) != 0) return -1;
    if (got <= 0) { errno = got == 0 ? EINVAL : saved; return -1; }
    buf[got] = 0;
    char *line = buf;
    while (line < buf + got) {
        char *endline = strchr(line, '\n');
        if (!endline) endline = buf + got;
        if ((size_t)(endline - line) >= 4 && memcmp(line, "Pid:", 4) == 0) {
            char *q = line + 4;
            while (q < endline && (*q == ' ' || *q == '\t')) q++;
            errno = 0;
            char *end = NULL;
            long value = strtol(q, &end, 10);
            while (end && end < endline && (*end == ' ' || *end == '\t')) end++;
            if (errno || !end || end != endline || value <= 0 || value > INT_MAX) {
                errno = EINVAL;
                return -1;
            }
            *pid_out = (pid_t)value;
            return 0;
        }
        line = endline + (endline < buf + got);
    }
    errno = EINVAL;
    return -1;
}
/* A pidfd is directly pollable. Do not use pidfd_send_signal(0) here:
 * liveness checks must not depend on AppArmor signal permissions and must
 * continue to work after the Guardian's signal-0 seccomp blindfold. */
static int pidfd_alive(int pidfd) {
    if (pidfd < 0) {
        errno = EBADF;
        return -1;
    }
    struct pollfd descriptor = {
        .fd = pidfd,
        .events = POLLIN,
        .revents = 0,
    };
    int rc;
    do {
        rc = poll(&descriptor, 1, 0);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0)
        return -1;
    if (rc == 0)
        return 0;
    if (descriptor.revents & POLLNVAL) {
        errno = EBADF;
        return -1;
    }
    if (descriptor.revents & POLLIN) {
        errno = ESRCH;
        return -1;
    }
    /* HUP/ERR or unknown readiness is not proof that the referenced task exited. */
    errno = EIO;
    return -1;
}
#ifdef ARCUM_LINK_TESTING
int arcum_seal_test_pidfd_alive(int pidfd) {
    return pidfd_alive(pidfd);
}
#endif

static int pidfd_open_target(pid_t pid) {
#if defined(SYS_pidfd_open)
    return (int)syscall(SYS_pidfd_open, pid, 0);
#elif defined(__NR_pidfd_open)
    return (int)syscall(__NR_pidfd_open, pid, 0);
#else
    (void)pid; errno = ENOSYS; return -1;
#endif
}

/* ---- bpf(2) wrappers ---- */

static long sys_bpf(int cmd, void *attr, unsigned int size) {
    return syscall(__NR_bpf, cmd, attr, size);
}

static int bpf_map_create(int type, int key_sz, int val_sz, int max, uint32_t flags) {
    struct {
        uint32_t map_type;
        uint32_t key_size;
        uint32_t value_size;
        uint32_t max_entries;
        uint32_t map_flags;
        uint32_t inner_map_fd;
        uint32_t numa_node;
        char     map_name[16];
        uint32_t map_ifindex;
        uint32_t btf_fd;
        uint32_t btf_key_type_id;
        uint32_t btf_value_type_id;
        uint32_t btf_vmlinux_value_type_id;
        uint64_t map_extra;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.map_type = (uint32_t)type;
    attr.key_size = (uint32_t)key_sz;
    attr.value_size = (uint32_t)val_sz;
    attr.max_entries = (uint32_t)max;
    attr.map_flags = flags;
    int fd = (int)sys_bpf(BPF_MAP_CREATE, &attr, sizeof attr);
    return fd;
}

static int bpf_map_update(int fd, const void *key, const void *val, uint64_t flags);
static int bpf_map_delete(int fd, const void *key);
static int bpf_map_lookup(int fd, const void *key, void *val);

static int load_seal_task_record_btf(void) {
    static const char strings[] =
        "\0u32\0u64\0seal_task_record\0group_id\0generation\0"
        "role\0lifecycle_state\0spawn_permit\0policy_id\0lease_cookie\0lease_expires_ns\0"
        "inventory_slot\0reserved\0";
    enum { N_U32=1, N_U64=5, N_RECORD=9, N_GROUP=26,
           N_GENERATION=35, N_ROLE=46, N_STATE=51, N_PERMIT=67,
           N_POLICY=80, N_LEASE=90, N_EXPIRES=103,
           N_INVENTORY_SLOT=120, N_RESERVED=135 };
    struct {
        struct btf_header header;
        struct btf_type_s u32_type;
        uint32_t u32_data;
        struct btf_type_s u64_type;
        uint32_t u64_data;
        struct btf_type_s record_type;
        struct btf_member_s members[10];
        char strings[sizeof(strings)];
    } __attribute__((packed)) btf = {
        .header = {
            .magic=BTF_MAGIC, .version=1, .hdr_len=sizeof(struct btf_header),
            .type_off=0,
            .type_len=3*sizeof(struct btf_type_s)+2*sizeof(uint32_t)+10*sizeof(struct btf_member_s),
            .str_off=3*sizeof(struct btf_type_s)+2*sizeof(uint32_t)+10*sizeof(struct btf_member_s),
            .str_len=sizeof(strings),
        },
        .u32_type={.name_off=N_U32,.info=(1U<<24),.size=4},
        .u32_data=(1U<<24)|32U,
        .u64_type={.name_off=N_U64,.info=(1U<<24),.size=8},
        .u64_data=64U,
        .record_type={.name_off=N_RECORD,.info=(4U<<24)|10U,.size=sizeof(struct seal_task_record)},
        .members={
            {N_GROUP,2U,0},{N_GENERATION,2U,64},
            {N_ROLE,1U,128},{N_STATE,1U,160},
            {N_PERMIT,1U,192},{N_POLICY,1U,224},
            {N_LEASE,2U,256},{N_EXPIRES,2U,320},
            {N_INVENTORY_SLOT,1U,384},{N_RESERVED,1U,416},
        },
        .strings="\0u32\0u64\0seal_task_record\0group_id\0generation\0"
                 "role\0lifecycle_state\0spawn_permit\0policy_id\0lease_cookie\0lease_expires_ns\0"
                 "inventory_slot\0reserved\0",
    };
    static char log[65536];
    struct {
        uint64_t btf;
        uint64_t btf_log_buf;
        uint32_t btf_size;
        uint32_t btf_log_size;
        uint32_t btf_log_level;
        uint32_t btf_log_true_size;
    } attr;
    memset(&attr,0,sizeof attr);
    attr.btf=(uint64_t)(uintptr_t)&btf;
    attr.btf_log_buf=(uint64_t)(uintptr_t)log;
    attr.btf_size=sizeof(btf);
    attr.btf_log_size=sizeof(log);
    attr.btf_log_level=1;
    int fd=(int)sys_bpf(BPF_BTF_LOAD,&attr,sizeof attr);
    if(fd<0) fprintf(stderr,"arcum-seal: task record BTF load: %s\n%s\n",strerror(errno),log);
    return fd;
}

static int create_seal_task_storage_map(int btf_fd) {
    struct {
        uint32_t map_type,key_size,value_size,max_entries,map_flags,inner_map_fd,numa_node;
        char map_name[16];
        uint32_t map_ifindex,btf_fd,btf_key_type_id,btf_value_type_id,btf_vmlinux_value_type_id;
        uint64_t map_extra;
    } attr;
    memset(&attr,0,sizeof attr);
    attr.map_type=BPF_MAP_TYPE_TASK_STORAGE;
    attr.key_size=sizeof(int);
    attr.value_size=sizeof(struct seal_task_record);
    attr.max_entries=0;
    attr.map_flags=BPF_F_NO_PREALLOC;
    memcpy(attr.map_name,"arcum_taskstore",sizeof("arcum_taskstore"));
    attr.btf_fd=(uint32_t)btf_fd;
    attr.btf_key_type_id=1;  /* u32, same 4-byte pidfd key ABI */
    attr.btf_value_type_id=3; /* seal_task_record */
    return (int)sys_bpf(BPF_MAP_CREATE,&attr,sizeof attr);
}

static int create_seal_group_budget_map(void) {
    return bpf_map_create(BPF_MAP_TYPE_HASH,8,sizeof(struct seal_group_budget_record),16,0);
}

static int create_task_admission_state_map(void) {
    /* state = CLOSED(bit 0) | in_flight_count * 2 */
    return bpf_map_create(BPF_MAP_TYPE_ARRAY, sizeof(uint32_t),
                          sizeof(uint64_t), 1, 0);
}

static int create_task_admission_pending_map(void) {
    /* A task pointer remains pending only until fork publication or task_free. */
    return bpf_map_create(BPF_MAP_TYPE_HASH, sizeof(uint64_t),
                          sizeof(uint32_t), SEAL_GROUP_MAX, 0);
}

static int create_task_inventory_map(void) {
    /* Bounded index: slots 0..63 are workload admissions, 64..127 are
     * pre-enrolled supervisor identities. Empty/stale slots are harmless. */
    return bpf_map_create(BPF_MAP_TYPE_ARRAY, sizeof(uint32_t),
                          sizeof(struct seal_task_inventory_record),
                          SEAL_GROUP_MAX * 2, 0);
}

static int create_task_inventory_identity_map(void) {
    /* TASK_STORAGE can be unavailable by task_free. Keep a separate exact
     * identity index so the final-free hook never relies on its lifetime. */
    return bpf_map_create(BPF_MAP_TYPE_HASH,
                          sizeof(struct seal_task_inventory_identity_key),
                          sizeof(uint32_t), SEAL_GROUP_MAX * 2, 0);
}

static int create_seal_exec_allow_map(void) {
    return bpf_map_create(BPF_MAP_TYPE_HASH,
                          sizeof(struct seal_exec_key),
                          sizeof(struct arcum_exec_measurement),
                          SEAL_EXEC_MAX, BPF_F_RDONLY_PROG);
}

static int create_seal_exec_diag_map(void) {
    return bpf_map_create(BPF_MAP_TYPE_ARRAY, sizeof(uint32_t),
                          sizeof(struct seal_exec_diag_record), 1, 0);
}

static int initialize_seal_group_budget(void) {
    if (arcum_random(&g_task_group_id,sizeof g_task_group_id)!=0) return -1;
    if (g_task_group_id==0) g_task_group_id=1;
    struct seal_group_budget_record budget={
        .generation=g_task_group_generation,
        .policy_id=g_task_policy_id,
        .remaining=SEAL_TASK_GROUP_DEFAULT_BUDGET,
    };
    return bpf_map_update(g_group_budget_fd,&g_task_group_id,&budget,0);
}

static int bpf_map_update(int fd, const void *key, const void *val, uint64_t flags) {
    struct {
        uint32_t map_fd;
        uint32_t pad0;
        uint64_t key;
        uint64_t value;
        uint64_t flags;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.map_fd = (uint32_t)fd;
    attr.key = (uint64_t)(uintptr_t)key;
    attr.value = (uint64_t)(uintptr_t)val;
    attr.flags = flags;
    return (int)sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof attr);
}

/* BPF_MAP_FREEZE blocks later user-space updates on this map object,
 * even if another privileged process obtains its fd. It does NOT stop
 * BPF program writes, link detachment, pin removal, or kernel compromise.
 * Freeze is mandatory before the production broker can release a key. */
#ifdef ARCUM_LINK_TESTING
static int seal_test_progress_mutation_allowed(void) {
    if (g_sealed_fd < 0 || g_task_reap_progress_fd < 0 ||
        g_task_inventory_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    uint32_t zero = 0, sealed = 0;
    if (bpf_map_lookup(g_sealed_fd, &zero, &sealed) != 0)
        return -1;
    if (sealed != 0) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

int arcum_seal_test_find_inventory_slot(uint32_t pid, uint32_t *slot) {
    if (pid == 0 || !slot) {
        errno = EINVAL;
        return -1;
    }
    if (g_task_inventory_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    for (uint32_t i = 0; i < SEAL_TASK_INVENTORY_CAPACITY; i++) {
        struct seal_task_inventory_record record;
        if (bpf_map_lookup(g_task_inventory_fd, &i, &record) != 0)
            return -1;
        if (record.pid == pid && record.role != 0) {
            *slot = i;
            return 0;
        }
    }
    errno = ENOENT;
    return -1;
}

int arcum_seal_test_inventory_snapshot(uint32_t *pids, uint32_t *roles,
                                       size_t capacity) {
    if (!pids || !roles || capacity < SEAL_TASK_INVENTORY_CAPACITY ||
        g_task_inventory_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    for (uint32_t i = 0; i < SEAL_TASK_INVENTORY_CAPACITY; i++) {
        struct seal_task_inventory_record record;
        if (bpf_map_lookup(g_task_inventory_fd, &i, &record) != 0)
            return -1;
        pids[i] = record.pid;
        roles[i] = record.role;
    }
    return (int)SEAL_TASK_INVENTORY_CAPACITY;
}

int arcum_seal_test_inventory_identity_count(size_t *count) {
    if (!count || g_task_inventory_identity_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    struct {
        uint32_t map_fd;
        uint32_t pad;
        uint64_t key;
        uint64_t next_key;
    } attr;
    struct seal_task_inventory_identity_key key, next_key;
    int have_key = 0;
    size_t entries = 0;
    memset(&key, 0, sizeof key);
    memset(&next_key, 0, sizeof next_key);
    for (;;) {
        memset(&attr, 0, sizeof attr);
        attr.map_fd = (uint32_t)g_task_inventory_identity_fd;
        attr.key = have_key ? (uint64_t)(uintptr_t)&key : 0;
        attr.next_key = (uint64_t)(uintptr_t)&next_key;
        if (sys_bpf(BPF_MAP_GET_NEXT_KEY, &attr, sizeof attr) != 0) {
            if (errno == ENOENT) break;
            return -1;
        }
        key = next_key;
        have_key = 1;
        if (++entries > SEAL_TASK_INVENTORY_CAPACITY) {
            errno = EOVERFLOW;
            return -1;
        }
    }
    *count = entries;
    return 0;
}
int arcum_seal_test_set_reaper_progress(uint32_t slot, uint32_t state) {
    if (slot >= SEAL_TASK_INVENTORY_CAPACITY ||
        (state != SEAL_REAP_PROGRESS_UNTOUCHED &&
         state != SEAL_REAP_PROGRESS_INFLIGHT &&
         state != SEAL_REAP_PROGRESS_ACCEPTED &&
         state != (SEAL_REAP_PROGRESS_INFLIGHT | SEAL_REAP_PROGRESS_TEST_HOLD))) {
        errno = EINVAL;
        return -1;
    }
    if (seal_test_progress_mutation_allowed() != 0)
        return -1;
    return bpf_map_update(g_task_reap_progress_fd, &slot, &state, 0);
}

int arcum_seal_test_get_reaper_progress(uint32_t slot, uint32_t *state) {
    if (slot >= SEAL_TASK_INVENTORY_CAPACITY || !state ||
        g_task_reap_progress_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    return bpf_map_lookup(g_task_reap_progress_fd, &slot, state);
}

int arcum_seal_test_guardian_reenrollment_denied(
    uint32_t slot, uint64_t replacement_pid_tgid) {
    if (slot == 0 || slot > SEAL_GUARDIAN_MAX ||
        replacement_pid_tgid == 0 || g_owner_tid_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    uint64_t existing_pid_tgid = 0;
    if (bpf_map_lookup(g_owner_tid_fd, &slot, &existing_pid_tgid) != 0)
        return -1;
    if (existing_pid_tgid == 0) {
        errno = ENOENT;
        return -1;
    }
    errno = 0;
    if (bpf_map_update(g_owner_tid_fd, &slot, &replacement_pid_tgid, 0) == 0) {
        /* Restore the original identity before reporting a broken freeze. */
        if (bpf_map_update(g_owner_tid_fd, &slot, &existing_pid_tgid, 0) != 0)
            errno = EIO;
        else
            errno = EACCES;
        return -1;
    }
    if (errno != EPERM)
        return -1;
    return 0;
}

int arcum_seal_test_guardian_slot_empty(uint32_t slot) {
    if (slot == 0 || slot > SEAL_GUARDIAN_MAX || g_owner_tid_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    uint64_t identity = UINT64_MAX;
    if (bpf_map_lookup(g_owner_tid_fd, &slot, &identity) != 0)
        return -1;
    if (identity != 0) {
        errno = EBUSY;
        return -1;
    }
    return 0;
}
#endif

#ifdef ARCUM_LINK_TESTING
static int g_test_fail_task_storage_update_errno;
static unsigned int g_test_task_storage_updates_before_failure;
static int g_test_fail_task_inventory_update_errno;

int arcum_seal_test_fail_next_supervisor_task_storage_update(int error_number) {
    if (error_number <= 0 || g_test_fail_task_storage_update_errno != 0) {
        errno = EINVAL;
        return -1;
    }
    g_test_fail_task_storage_update_errno = error_number;
    g_test_task_storage_updates_before_failure = 0;
    return 0;
}

int arcum_seal_test_fail_supervisor_task_storage_update_after(
    unsigned int successful_updates, int error_number) {
    if (error_number <= 0 || g_test_fail_task_storage_update_errno != 0) {
        errno = EINVAL;
        return -1;
    }
    g_test_fail_task_storage_update_errno = error_number;
    g_test_task_storage_updates_before_failure = successful_updates;
    return 0;
}

int arcum_seal_test_fail_next_supervisor_inventory_update(int error_number) {
    if (error_number <= 0 || g_test_fail_task_inventory_update_errno != 0) {
        errno = EINVAL;
        return -1;
    }
    g_test_fail_task_inventory_update_errno = error_number;
    return 0;
}

int arcum_seal_test_read_supervisor_publication(int pidfd, uint32_t slot,
                                                 uint32_t *storage_role,
                                                 uint32_t *indexed_pid,
                                                 uint32_t *indexed_role) {
    if (pidfd < 0 || slot < SEAL_GROUP_MAX ||
        slot >= SEAL_GROUP_MAX * 2 || !storage_role ||
        !indexed_pid || !indexed_role || g_task_storage_fd < 0 ||
        g_task_inventory_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    struct seal_task_record task;
    struct seal_task_inventory_record indexed;
    if (bpf_map_lookup(g_task_storage_fd, &pidfd, &task) != 0 ||
        bpf_map_lookup(g_task_inventory_fd, &slot, &indexed) != 0)
        return -1;
    *storage_role = task.role;
    *indexed_pid = indexed.pid;
    *indexed_role = indexed.role;
    return 0;
}

int arcum_seal_test_prepare_held_fork(uint64_t user_address) {
    const uint32_t key = 0;
    if (user_address == 0 || g_task_admission_usercopy_fd >= 0 ||
        g_task_admission_state_fd >= 0) {
        errno = EINVAL;
        return -1;
    }
    g_task_admission_usercopy_fd = bpf_map_create(
        BPF_MAP_TYPE_ARRAY, sizeof key, sizeof user_address, 1, 0);
    if (g_task_admission_usercopy_fd < 0)
        return -1;
    if (bpf_map_update(g_task_admission_usercopy_fd, &key, &user_address, 0) != 0) {
        int saved = errno;
        close(g_task_admission_usercopy_fd);
        g_task_admission_usercopy_fd = -1;
        errno = saved;
        return -1;
    }
    return 0;
}

int arcum_seal_test_prepare_held_progress_reset(uint64_t user_address) {
    if (arcum_seal_test_prepare_held_fork(user_address) != 0)
        return -1;
    g_task_admission_usercopy_before_progress_reset = 1;
    return 0;
}

int arcum_seal_test_read_admission_state(uint64_t *state) {
    const uint32_t key = 0;
    if (!state || g_task_admission_state_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    return bpf_map_lookup(g_task_admission_state_fd, &key, state);
}
#endif

static int bpf_map_freeze(int fd) {
    struct { uint32_t map_fd; } attr = {.map_fd = (uint32_t)fd};
    return (int)sys_bpf(BPF_MAP_FREEZE, &attr, sizeof attr);
}

static int current_pid_tgid(uint64_t *out) {
    long tid;
    pid_t tgid;
    if (!out) { errno = EINVAL; return -1; }
    tgid = getpid();
    tid = syscall(SYS_gettid);
    if (tgid <= 0 || tid <= 0) {
        if (tid >= 0) errno = EINVAL;
        return -1;
    }
    *out = ((uint64_t)(uint32_t)tgid << 32) | (uint32_t)tid;
    return 0;
}

static int bpf_map_lookup(int fd, const void *key, void *val) {
    struct {
        uint32_t map_fd;
        uint32_t pad0;
        uint64_t key;
        uint64_t value;
        uint64_t flags;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.map_fd = (uint32_t)fd;
    attr.key = (uint64_t)(uintptr_t)key;
    attr.value = (uint64_t)(uintptr_t)val;
    return (int)sys_bpf(BPF_MAP_LOOKUP_ELEM, &attr, sizeof attr);
}

static int seed_seal_task_storage(int pidfd) {
    if (g_task_storage_fd < 0 || pidfd < 0 || g_task_group_id == 0) {
        errno = EINVAL;
        return -1;
    }
    struct seal_task_record record = {
        .group_id = g_task_group_id,
        .generation = g_task_group_generation,
        .role = SEAL_TASK_ROLE_PENDING,
        .lifecycle_state = SEAL_TASK_LIFECYCLE_ACTIVE,
        .spawn_permit = 0,
        .policy_id = g_task_policy_id,
        .lease_cookie = 0,
        .lease_expires_ns = 0,
        .inventory_slot = UINT32_MAX,
        .reserved = 0,
    };
    return bpf_map_update(g_task_storage_fd, &pidfd, &record, 0);
}

static int bpf_map_delete(int fd, const void *key) {
    struct {
        uint32_t map_fd;
        uint32_t pad0;
        uint64_t key;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.map_fd = (uint32_t)fd;
    attr.key = (uint64_t)(uintptr_t)key;
    return (int)sys_bpf(BPF_MAP_DELETE_ELEM, &attr, sizeof attr);
}

static int bpf_prog_load_lsm_flags(struct bpf_raw_insn *insns, int insn_cnt,
                                    int btf_id, const char *name, int complain,
                                    uint32_t prog_flags) {
    char license[] = "GPL";
    char log[65536];
    memset(log, 0, sizeof log);
    /* bpf_attr for BPF_PROG_LOAD. We fill fields by offset because the
       kernel struct grows over time and we avoid pulling in the full header. */
    struct {
        uint32_t prog_type;
        uint32_t insn_cnt;
        uint64_t insns;
        uint64_t license;
        uint32_t log_level;
        uint32_t log_size;
        uint64_t log_buf;
        uint32_t kern_version;
        uint32_t prog_flags;
        char     prog_name[16];
        uint32_t prog_ifindex;
        uint32_t expected_attach_type;
        uint32_t prog_btf_fd;
        uint32_t func_info_rec_size;
        uint64_t func_info;
        uint32_t func_info_cnt;
        uint32_t line_info_rec_size;
        uint64_t line_info;
        uint32_t line_info_cnt;
        uint32_t attach_btf_id;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.prog_type = BPF_PROG_TYPE_LSM;
    attr.insn_cnt = (uint32_t)insn_cnt;
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.log_level = 1;
    attr.log_size = sizeof log;
    attr.log_buf = (uint64_t)(uintptr_t)log;
    attr.expected_attach_type = BPF_LSM_MAC;
    attr.prog_flags = prog_flags;
    attr.attach_btf_id = (uint32_t)btf_id;
    if (name) {
        size_t nl = strlen(name);
        if (nl > 15) nl = 15;
        memcpy(attr.prog_name, name, nl);
    }
    int fd = (int)sys_bpf(BPF_PROG_LOAD, &attr, sizeof attr);
    if (fd < 0 && complain) {
        fprintf(stderr, "arcum-seal: prog_load %s failed: %s\nverifier: %s\n",
                name ? name : "?", strerror(errno), log);
    }
    return fd;
}

static int bpf_prog_load_lsm(struct bpf_raw_insn *insns, int insn_cnt,
                              int btf_id, const char *name, int complain) {
    return bpf_prog_load_lsm_flags(insns, insn_cnt, btf_id, name, complain, 0);
}

/* BPF task iterators use a tracing program attached to the BTF FUNC
 * bpf_iter_task. The context is { meta, task } and its task pointer is
 * marked safe-trusted by kernel BTF. */
static int bpf_prog_load_task_iter(struct bpf_raw_insn *insns, int insn_cnt,
                                   int btf_id, const char *name) {
    char license[] = "GPL";
    char log[65536];
    memset(log, 0, sizeof log);
    struct {
        uint32_t prog_type;
        uint32_t insn_cnt;
        uint64_t insns;
        uint64_t license;
        uint32_t log_level;
        uint32_t log_size;
        uint64_t log_buf;
        uint32_t kern_version;
        uint32_t prog_flags;
        char prog_name[16];
        uint32_t prog_ifindex;
        uint32_t expected_attach_type;
        uint32_t prog_btf_fd;
        uint32_t func_info_rec_size;
        uint64_t func_info;
        uint32_t func_info_cnt;
        uint32_t line_info_rec_size;
        uint64_t line_info;
        uint32_t line_info_cnt;
        uint32_t attach_btf_id;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.prog_type = BPF_PROG_TYPE_TRACING;
    attr.insn_cnt = (uint32_t)insn_cnt;
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.log_level = 1;
    attr.log_size = sizeof log;
    attr.log_buf = (uint64_t)(uintptr_t)log;
    attr.expected_attach_type = BPF_TRACE_ITER;
    attr.attach_btf_id = (uint32_t)btf_id;
    if (name) {
        size_t nl = strlen(name);
        if (nl > 15) nl = 15;
        memcpy(attr.prog_name, name, nl);
    }
    int fd = (int)sys_bpf(BPF_PROG_LOAD, &attr, sizeof attr);
    if (fd < 0)
        fprintf(stderr, "arcum-seal: task iterator prog_load failed: %s\\nverifier: %s\\n",
                strerror(errno), log);
    return fd;
}

static int bpf_link_create_map_iter(int prog_fd, int map_fd) {
    struct {
        uint32_t prog_fd;
        uint32_t target_fd;
        uint32_t attach_type;
        uint32_t flags;
        union {
            uint32_t target_btf_id;
            struct {
                uint64_t iter_info;
                uint32_t iter_info_len;
            };
        };
    } attr;
    struct { uint32_t map_fd; } iter_info = {.map_fd = (uint32_t)map_fd};
    memset(&attr, 0, sizeof attr);
    attr.prog_fd = (uint32_t)prog_fd;
    attr.attach_type = BPF_TRACE_ITER;
    attr.iter_info = (uint64_t)(uintptr_t)&iter_info;
    attr.iter_info_len = sizeof iter_info;
    return (int)sys_bpf(BPF_LINK_CREATE, &attr, sizeof attr);
}

static int bpf_prog_load_fentry(struct bpf_raw_insn *insns, int insn_cnt,
                                 int btf_id, const char *name) {
    char license[] = "GPL";
    char log[65536];
    memset(log, 0, sizeof log);
    struct {
        uint32_t prog_type;
        uint32_t insn_cnt;
        uint64_t insns;
        uint64_t license;
        uint32_t log_level;
        uint32_t log_size;
        uint64_t log_buf;
        uint32_t kern_version;
        uint32_t prog_flags;
        char prog_name[16];
        uint32_t prog_ifindex;
        uint32_t expected_attach_type;
        uint32_t prog_btf_fd;
        uint32_t func_info_rec_size;
        uint64_t func_info;
        uint32_t func_info_cnt;
        uint32_t line_info_rec_size;
        uint64_t line_info;
        uint32_t line_info_cnt;
        uint32_t attach_btf_id;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.prog_type = BPF_PROG_TYPE_TRACING;
    attr.insn_cnt = (uint32_t)insn_cnt;
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.log_level = 1;
    attr.log_size = sizeof log;
    attr.log_buf = (uint64_t)(uintptr_t)log;
    attr.expected_attach_type = BPF_TRACE_FENTRY;
    attr.attach_btf_id = (uint32_t)btf_id;
    if (name) {
        size_t nl = strlen(name);
        if (nl > 15) nl = 15;
        memcpy(attr.prog_name, name, nl);
    }
    int fd = (int)sys_bpf(BPF_PROG_LOAD, &attr, sizeof attr);
    if (fd < 0)
        fprintf(stderr, "arcum-seal: fentry prog_load %s failed: %s\\nverifier: %s\\n",
                name ? name : "?", strerror(errno), log);
    return fd;
}

static int bpf_link_create_tracing(int prog_fd, int attach_type) {
    struct {
        uint32_t prog_fd;
        uint32_t target_fd;
        uint32_t attach_type;
        uint32_t flags;
        uint32_t target_btf_id;
    } attr;
    /* Kernel-function BTF ID is bound at BPF_PROG_LOAD. BPF_LINK_CREATE
     * uses target_fd=0 and target_btf_id=0 for a vmlinux fentry link. */
    memset(&attr, 0, sizeof attr);
    attr.prog_fd = (uint32_t)prog_fd;
    attr.attach_type = (uint32_t)attach_type;
    return (int)sys_bpf(BPF_LINK_CREATE, &attr, sizeof attr);
}

static int bpf_prog_load_raw_tracepoint(struct bpf_raw_insn *insns,
                                        int insn_cnt, const char *name) {
    char license[] = "GPL";
    char log[65536];
    memset(log, 0, sizeof log);
    struct {
        uint32_t prog_type;
        uint32_t insn_cnt;
        uint64_t insns;
        uint64_t license;
        uint32_t log_level;
        uint32_t log_size;
        uint64_t log_buf;
        uint32_t kern_version;
        uint32_t prog_flags;
        char prog_name[16];
        uint32_t prog_ifindex;
        uint32_t expected_attach_type;
        uint32_t prog_btf_fd;
        uint32_t func_info_rec_size;
        uint64_t func_info;
        uint32_t func_info_cnt;
        uint32_t line_info_rec_size;
        uint64_t line_info;
        uint32_t line_info_cnt;
        uint32_t attach_btf_id;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.prog_type = BPF_PROG_TYPE_RAW_TRACEPOINT;
    attr.insn_cnt = (uint32_t)insn_cnt;
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.log_level = 1;
    attr.log_size = sizeof log;
    attr.log_buf = (uint64_t)(uintptr_t)log;
    if (name) {
        size_t nl = strlen(name);
        if (nl > 15) nl = 15;
        memcpy(attr.prog_name, name, nl);
    }
    int fd = (int)sys_bpf(BPF_PROG_LOAD, &attr, sizeof attr);
    if (fd < 0)
        fprintf(stderr, "arcum-seal: raw tracepoint prog_load %s failed: %s\nverifier: %s\n",
                name ? name : "?", strerror(errno), log);
    return fd;
}

static int bpf_raw_tracepoint_open(const char *name, int prog_fd) {
    struct {
        uint64_t name;
        uint32_t prog_fd;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.name = (uint64_t)(uintptr_t)name;
    attr.prog_fd = (uint32_t)prog_fd;
    return (int)sys_bpf(BPF_RAW_TRACEPOINT_OPEN, &attr, sizeof attr);
}

static int bpf_iter_create(int link_fd) {
    struct { uint32_t link_fd; uint32_t flags; } attr = {
        .link_fd = (uint32_t)link_fd, .flags = 0
    };
    return (int)sys_bpf(BPF_ITER_CREATE, &attr, sizeof attr);
}

static int bpf_link_create(int prog_fd, int target_fd, int attach_type) {
    /* Must match the kernel's BPF_LINK_CREATE prefix. A pad word here
     * shifts attach_type into flags and the link is not the one we asked for. */
    struct {
        uint32_t prog_fd;
        union {
            uint32_t target_fd;
            uint32_t target_ifindex;
        };
        uint32_t attach_type;
        uint32_t flags;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.prog_fd = (uint32_t)prog_fd;
    attr.target_fd = (uint32_t)target_fd;
    attr.attach_type = (uint32_t)attach_type;
    return (int)sys_bpf(BPF_LINK_CREATE, &attr, sizeof attr);
}

static int bpf_obj_pin(int fd, const char *path) {
    struct {
        uint64_t pathname;
        uint32_t bpf_fd;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.pathname = (uint64_t)(uintptr_t)path;
    attr.bpf_fd = (uint32_t)fd;
    return (int)sys_bpf(BPF_OBJ_PIN, &attr, sizeof attr);
}

/* ---- BTF parsing ---- */

/* Read /sys/kernel/btf/vmlinux and find:
 *  - the BTF type ID of a named FUNC
 *  - the byte offset of a named member in a named STRUCT
 * Minimal parser: no validation beyond magic/version. */

struct btf_blob {
    uint8_t *data;
    size_t   len;
    const struct btf_header *hdr;
    const uint8_t *type_sec;
    const char    *str_sec;
};

static int btf_open_buf(struct btf_blob *b, uint8_t *data, size_t len) {
    memset(b, 0, sizeof *b);
    b->data = data;
    b->len = len;
    if (b->len < sizeof(struct btf_header)) return -1;
    b->hdr = (const struct btf_header *)b->data;
    if (b->hdr->magic != BTF_MAGIC || b->hdr->version != 1) return -1;
    uint32_t off = b->hdr->hdr_len;
    if ((size_t)off + b->hdr->type_off + b->hdr->type_len > b->len) return -1;
    if ((size_t)off + b->hdr->str_off + b->hdr->str_len > b->len) return -1;
    b->type_sec = b->data + off + b->hdr->type_off;
    b->str_sec  = (const char *)b->data + off + b->hdr->str_off;
    return 0;
}

static int btf_load(struct btf_blob *b) {
    uint8_t *data = NULL;
    size_t len = 0;
    if (arcum_read_file("/sys/kernel/btf/vmlinux", &data, &len, 64 * 1024 * 1024) != 0)
        return -1;
    if (btf_open_buf(b, data, len) != 0) {
        free(data);
        return -1;
    }
    return 0;
}

static const char *btf_str(const struct btf_blob *b, uint32_t off) {
    if (off >= b->hdr->str_len) return "";
    return b->str_sec + off;
}

/* Bytes that follow struct btf_type for this kind. Getting this wrong
 * desynchronizes every later type id, so a real vmlinux blob would not
 * resolve task_struct.tgid or the LSM hook funcs. */
static size_t btf_extra_len(int kind, int vlen) {
    switch (kind) {
    case 1: return 4;                              /* INT */
    case 3: return 12;                             /* ARRAY */
    case 4: case 5: return (size_t)vlen * 12;      /* STRUCT / UNION */
    case 6: return (size_t)vlen * 8;               /* ENUM */
    case 13: return (size_t)vlen * 8;              /* FUNC_PROTO */
    case 14: return 4;                             /* VAR */
    case 15: return (size_t)vlen * 12;             /* DATASEC */
    case 17: return 4;                             /* DECL_TAG */
    case 19: return (size_t)vlen * 12;             /* ENUM64 */
    default: return 0;                             /* PTR, FWD, TYPEDEF, CONST, FUNC, ... */
    }
}

static const uint8_t *btf_step(const uint8_t *p, const uint8_t *end,
                               const struct btf_type_s **t_out, int *kind_out, int *vlen_out) {
    if (p + sizeof(struct btf_type_s) > end) return NULL;
    const struct btf_type_s *t = (const struct btf_type_s *)p;
    int kind = BTF_INFO_KIND(t->info);
    int vlen = BTF_INFO_VLEN(t->info);
    size_t extra = btf_extra_len(kind, vlen);
    const uint8_t *next = p + sizeof(struct btf_type_s) + extra;
    if (next > end) return NULL;
    if (t_out) *t_out = t;
    if (kind_out) *kind_out = kind;
    if (vlen_out) *vlen_out = vlen;
    return next;
}

/* Iterate BTF types. type_id is 1-based. */
static int btf_find_func(const struct btf_blob *b, const char *name) {
    const uint8_t *p = b->type_sec;
    const uint8_t *end = p + b->hdr->type_len;
    int id = 1;
    while (p < end) {
        const struct btf_type_s *t = NULL;
        int kind = 0;
        const uint8_t *next = btf_step(p, end, &t, &kind, NULL);
        if (!next) break;
        if (kind == BTF_KIND_FUNC && strcmp(btf_str(b, t->name_off), name) == 0)
            return id;
        p = next;
        id++;
    }
    return -1;
}

static int btf_member_offset_in_type(const struct btf_blob *b, uint32_t type_id,
                                     const char *member_name, int depth) {
    if (type_id == 0 || depth > 8) return -1;
    const uint8_t *p = b->type_sec;
    const uint8_t *end = p + b->hdr->type_len;
    uint32_t id = 1;
    while (p < end) {
        const struct btf_type_s *t = NULL;
        int kind = 0, vlen = 0;
        const uint8_t *next = btf_step(p, end, &t, &kind, &vlen);
        if (!next) return -1;
        if (id == type_id) {
            if (kind == 8 || kind == 9 || kind == 10 || kind == 11 || kind == 18)
                return btf_member_offset_in_type(b, t->type, member_name, depth + 1);
            if (kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION) return -1;
            const struct btf_member_s *members =
                (const struct btf_member_s *)(p + sizeof(struct btf_type_s));
            int kflag = BTF_INFO_KFLAG(t->info);
            for (int i = 0; i < vlen; i++) {
                uint32_t bit_off = members[i].offset;
                if (kflag) bit_off &= 0x00FFFFFFu;
                const char *name = btf_str(b, members[i].name_off);
                if (strcmp(name, member_name) == 0) return (int)(bit_off / 8);
                /* Anonymous struct/union members carry the nested layout
                 * without a name. Resolve their members recursively. */
                if (name[0] == '\0') {
                    int nested = btf_member_offset_in_type(b, members[i].type,
                                                           member_name, depth + 1);
                    if (nested >= 0) return (int)(bit_off / 8) + nested;
                }
            }
            return -1;
        }
        p = next;
        id++;
    }
    return -1;
}

static int btf_struct_member_offset(const struct btf_blob *b,
                                    const char *sname, const char *mname) {
    const uint8_t *p = b->type_sec;
    const uint8_t *end = p + b->hdr->type_len;
    uint32_t id = 1;
    while (p < end) {
        const struct btf_type_s *t = NULL;
        int kind = 0;
        const uint8_t *next = btf_step(p, end, &t, &kind, NULL);
        if (!next) break;
        if (kind == BTF_KIND_STRUCT && strcmp(btf_str(b, t->name_off), sname) == 0) {
            int offset = btf_member_offset_in_type(b, id, mname, 0);
            if (offset >= 0) return offset;
            /* BTF may contain incomplete declarations before full layouts. */
        }
        p = next;
        id++;
    }
    return -1;
}

static void btf_free(struct btf_blob *b) {
    free(b->data);
    memset(b, 0, sizeof *b);
}


#ifdef ARCUM_LINK_TESTING
/* Disposable CP059 probe: prove that a BPF map-element iterator can acquire
 * and release a task reference by PID. This is verifier feasibility evidence,
 * not the production group inventory implementation. */
int arcum_seal_test_probe_bounded_map_iterator(void) {
    struct btf_blob btf;
    int map_iter_btf = -1, task_from_pid_btf = -1, task_release_btf = -1;
    int input_map = -1, stats_map = -1, prog = -1, link = -1, iter = -1;
    int rc = -1;
    const uint32_t key = 0;
    uint32_t pid = (uint32_t)getpid();
    uint64_t zero = 0, observed = 0;

    if (pid == 0 || btf_load(&btf) != 0)
        return -1;
    map_iter_btf = btf_find_func(&btf, "bpf_iter_bpf_map_elem");
    task_from_pid_btf = btf_find_func(&btf, "bpf_task_from_pid");
    task_release_btf = btf_find_func(&btf, "bpf_task_release");
    if (map_iter_btf < 0 || task_from_pid_btf < 0 || task_release_btf < 0) {
        fprintf(stderr, "CP059 missing map iterator/task reference kfunc BTF IDs\\n");
        goto done;
    }

    input_map = bpf_map_create(BPF_MAP_TYPE_ARRAY, sizeof key,
                               sizeof pid, 1, 0);
    stats_map = bpf_map_create(BPF_MAP_TYPE_ARRAY, sizeof key,
                               sizeof zero, 1, 0);
    if (input_map < 0 || stats_map < 0 ||
        bpf_map_update(input_map, &key, &pid, 0) != 0 ||
        bpf_map_update(stats_map, &key, &zero, 0) != 0) {
        perror("CP059 iterator probe map setup");
        goto done;
    }

    struct bpf_raw_insn ins[32];
    int n = 0, value_null_jump = -1, task_null_jump = -1, stats_null_jump = -1;
#define CP059_E(...) do { if (n >= (int)(sizeof ins / sizeof ins[0])) { errno=E2BIG; goto done; } ins[n++] = __VA_ARGS__; } while (0)
    CP059_E(I_MOV64_REG(R8, R1));                    /* iterator context */
    CP059_E(I_LDX_DW(R7, R8, 24));                  /* ctx->value */
    value_null_jump = n;
    CP059_E(I_JEQ_IMM(R7, 0, 0));
    CP059_E(I_LDX_W(R1, R7, 0));                    /* value.pid */
    CP059_E(I_CALL_KFUNC(task_from_pid_btf));       /* referenced task or NULL */
    CP059_E(I_MOV64_REG(R6, R0));
    task_null_jump = n;
    CP059_E(I_JEQ_IMM(R6, 0, 0));
    CP059_E(I_MOV64_REG(R1, R6));
    CP059_E(I_CALL_KFUNC(task_release_btf));        /* balance KF_ACQUIRE ref */
    CP059_E(I_MOV32_IMM(R0, 0));
    CP059_E(I_ST_W(R10, -4, 0));
    CP059_E(I_LD_MAP_FD_LO(R1, stats_map));
    CP059_E(I_LD_MAP_FD_HI());
    CP059_E(I_MOV64_REG(R2, R10));
    CP059_E(I_ADD64_IMM(R2, -4));
    CP059_E(I_CALL(BPF_FUNC_map_lookup_elem));
    stats_null_jump = n;
    CP059_E(I_JEQ_IMM(R0, 0, 0));
    CP059_E(I_MOV64_IMM(R1, 1));
    CP059_E(I_STX_ATOMIC_ADD_DW(R0, R1, 0));
    int done_label = n;
    CP059_E(I_MOV64_IMM(R0, 0));
    CP059_E(I_EXIT());
    ins[value_null_jump].off = (int16_t)(done_label - value_null_jump - 1);
    ins[task_null_jump].off = (int16_t)(done_label - task_null_jump - 1);
    ins[stats_null_jump].off = (int16_t)(done_label - stats_null_jump - 1);
#undef CP059_E

    prog = bpf_prog_load_task_iter(ins, n, map_iter_btf, "zh059_index");
    if (prog < 0)
        goto done;
    {
        struct {
            uint32_t prog_fd;
            uint32_t target_fd;
            uint32_t attach_type;
            uint32_t flags;
            union {
                uint32_t target_btf_id;
                struct {
                    uint64_t iter_info;
                    uint32_t iter_info_len;
                };
            };
        } attr;
        struct { uint32_t map_fd; } iter_info = {
            .map_fd = (uint32_t)input_map
        };
        memset(&attr, 0, sizeof attr);
        attr.prog_fd = (uint32_t)prog;
        attr.attach_type = BPF_TRACE_ITER;
        attr.iter_info = (uint64_t)(uintptr_t)&iter_info;
        attr.iter_info_len = sizeof iter_info;
        link = (int)sys_bpf(BPF_LINK_CREATE, &attr, sizeof attr);
    }
    if (link < 0) {
        fprintf(stderr, "CP059 map-element iterator link create: %s\\n", strerror(errno));
        goto done;
    }
    iter = bpf_iter_create(link);
    if (iter < 0) {
        fprintf(stderr, "CP059 BPF_ITER_CREATE: %s\\n", strerror(errno));
        goto done;
    }
    {
        char output[256];
        ssize_t got;
        do { got = read(iter, output, sizeof output); } while (got < 0 && errno == EINTR);
        if (got < 0) {
            fprintf(stderr, "CP059 map iterator read: %s\\n", strerror(errno));
            goto done;
        }
        /* A map iterator may emit no text; read still runs its BPF callback. */
    }
    if (bpf_map_lookup(stats_map, &key, &observed) != 0 || observed != 1) {
        fprintf(stderr, "CP059 iterator callback count=%llu errno=%d\\n",
                (unsigned long long)observed, errno);
        goto done;
    }
    puts("PASS BPF map-element iterator acquired/released task reference by PID");
    puts("ZH059_BOUNDED_MAP_ITERATOR_KFUNC_PASS");
    rc = 0;

done:
    if (iter >= 0) close(iter);
    if (link >= 0) close(link);
    if (prog >= 0) close(prog);
    if (stats_map >= 0) close(stats_map);
    if (input_map >= 0) close(input_map);
    btf_free(&btf);
    return rc;
}
#endif

/* ---- BPF program construction ---- */

/*
 * Shared task hook. Arg0 is the target task_struct.
 * Once sealed, a task may still act on itself. Every other task is
 * denied when the target is the seal owner or a protected worker.
 * deny_errno is -EPERM for ptrace and -ESRCH for the pid-existence
 * queries (kill, getpgid, getscheduler). The first two immediate jumps
 * land on allow. The owner-map miss may land on the deny mov.
 */
static int build_task_alloc_prog(struct bpf_raw_insn *out, int max,
                                 int task_map_fd, int group_map_fd,
                                 int admission_state_fd, int admission_pending_fd,
                                 int progress_fd, int admission_usercopy_fd,
                                 int admission_usercopy_before_progress_reset) {
    int n = 0;
    int deny_jumps[48], deny_n = 0;
    int zero_jumps[8], zero_n = 0;
    int child_jumps[8], child_n = 0;
    int admission_jumps[8], admission_n = 0;
    int no_record_jump = -1, retry_jump = -1, admission_retry_jump = -1;
    int alloc_fail_jump = -1, pending_fail_jump = -1;
    int usercopy_skip[2], usercopy_skip_n = 0, usercopy_fail_jump = -1;
    int usercopy_cleanup_jump = -1, usercopy_cleanup_delete_fail_jump = -1;
    int usercopy_fail_label = -1;
    int progress_reset_fail_jump = -1;
    int progress_usercopy_skip[2], progress_usercopy_skip_n = 0;
    int progress_usercopy_fail_jump = -1, progress_usercopy_done_label = -1;
#define EMIT(...) do { if (n >= max) { errno=E2BIG; return -1; } out[n++]=__VA_ARGS__; } while (0)
#define DENY_JUMP(x) do { if (deny_n >= 48) { errno=E2BIG; return -1; } deny_jumps[deny_n++]=n; EMIT(x); } while (0)
#define ZERO_JUMP(x) do { if (zero_n >= 8) { errno=E2BIG; return -1; } zero_jumps[zero_n++]=n; EMIT(x); } while (0)
#define CHILD_JUMP(x) do { if (child_n >= 8) { errno=E2BIG; return -1; } child_jumps[child_n++]=n; EMIT(x); } while (0)
#define ADMISSION_JUMP(x) do { if (admission_n >= 8) { errno=E2BIG; return -1; } admission_jumps[admission_n++]=n; EMIT(x); } while (0)
    EMIT(I_MOV64_REG(R8, R1));                         /* LSM ctx */
    EMIT(I_LDX_DW(R7, R8, 0));                        /* child task */
    /* task_alloc(task, clone_flags): namespace flags are forbidden even
     * while a supervisor still has spawn permits. This covers clone(2) and
     * clone3(2); unshare/setns are separately denied by seccomp blindfold. */
    EMIT(I_LDX_DW(R0, R8, 8));                        /* clone_flags */
    EMIT(I_AND64_IMM(R0, ARCUM_CLONE_NAMESPACE_FLAGS));
    DENY_JUMP(I_JNE_IMM(R0, 0, 0));                   /* no new namespaces */
    EMIT(I_CALL(BPF_FUNC_get_current_task_btf));       /* current parent */
    EMIT(I_MOV64_REG(R2, R0));
    EMIT(I_LD_MAP_FD_LO(R1, task_map_fd));
    EMIT(I_LD_MAP_FD_HI());
    EMIT(I_MOV64_IMM(R3, 0));
    EMIT(I_MOV64_IMM(R4, 0));
    EMIT(I_CALL(BPF_FUNC_task_storage_get));
    no_record_jump = n;
    EMIT(I_JEQ_IMM(R0, 0, 0));                         /* untracked parent */
    EMIT(I_MOV64_REG(R6, R0));                         /* first parent record */
    EMIT(I_LDX_DW(R9, R6, 40));
    DENY_JUMP(I_JEQ_IMM(R9, 0, 0));                    /* finite lease deadline */
    EMIT(I_CALL(BPF_FUNC_ktime_get_ns));
    DENY_JUMP(I_JGE_REG(R0, R9, 0));                   /* expired supervisor lease */

    /* Helpers invalidate map-value pointers. Re-fetch the parent record after
     * the clock helper before inspecting fields or spending shared capacity. */
    EMIT(I_CALL(BPF_FUNC_get_current_task_btf));
    EMIT(I_MOV64_REG(R2, R0));
    EMIT(I_LD_MAP_FD_LO(R1, task_map_fd));
    EMIT(I_LD_MAP_FD_HI());
    EMIT(I_MOV64_IMM(R3, 0));
    EMIT(I_MOV64_IMM(R4, 0));
    EMIT(I_CALL(BPF_FUNC_task_storage_get));
    DENY_JUMP(I_JEQ_IMM(R0, 0, 0));                    /* record disappeared */
    EMIT(I_MOV64_REG(R6, R0));                         /* refreshed parent record */
    EMIT(I_LDX_DW(R0, R6, 0));
    DENY_JUMP(I_JEQ_IMM(R0, 0, 0));                    /* nonzero group id */
    EMIT(I_LDX_DW(R0, R6, 8));
    DENY_JUMP(I_JEQ_IMM(R0, 0, 0));                    /* nonzero generation */
    EMIT(I_LDX_W(R0, R6, 28));
    DENY_JUMP(I_JEQ_IMM(R0, 0, 0));                    /* nonzero policy */
    EMIT(I_LDX_W(R0, R6, 16));
    DENY_JUMP(I_JNE_IMM(R0, SEAL_TASK_ROLE_SUPERVISOR, 0));
    EMIT(I_LDX_W(R0, R6, 20));
    DENY_JUMP(I_JNE_IMM(R0, SEAL_TASK_LIFECYCLE_ACTIVE, 0));

    EMIT(I_LDX_DW(R0, R6, 0));
    EMIT(I_STX_DW(R10, R0, -48));                      /* group map key */
    EMIT(I_LD_MAP_FD_LO(R1, group_map_fd));
    EMIT(I_LD_MAP_FD_HI());
    EMIT(I_MOV64_REG(R2, R10));
    EMIT(I_ADD64_IMM(R2, -48));
    EMIT(I_CALL(BPF_FUNC_map_lookup_elem));
    DENY_JUMP(I_JEQ_IMM(R0, 0, 0));
    EMIT(I_MOV64_REG(R5, R0));                         /* group budget value */
    EMIT(I_LDX_DW(R0, R6, 8));
    EMIT(I_LDX_DW(R1, R5, 0));
    DENY_JUMP(I_JNE_REG(R0, R1, 0));                   /* generation match */
    EMIT(I_LDX_W(R0, R6, 28));
    EMIT(I_LDX_W(R1, R5, 8));
    DENY_JUMP(I_JNE_REG(R0, R1, 0));                   /* policy match */
    EMIT(I_LDX_DW(R0, R6, 32));
    DENY_JUMP(I_JEQ_IMM(R0, 0, 0));                    /* verified owner lease */
    EMIT(I_LDX_DW(R0, R6, 40));
    DENY_JUMP(I_JNE_REG(R0, R9, 0));                   /* exact deadline survived helper refresh */

    /* Materialize the child record while the parent TASK_STORAGE pointer is
     * valid. The admission CAS below is the linearization point against close. */
    EMIT(I_LDX_DW(R0, R6, 0));
    EMIT(I_STX_DW(R10, R0, -56));                     /* group_id */
    EMIT(I_LDX_DW(R0, R6, 8));
    EMIT(I_STX_DW(R10, R0, -48));                     /* generation */
    EMIT(I_ST_W(R10, -40, SEAL_TASK_ROLE_WORKLOAD));
    EMIT(I_ST_W(R10, -36, SEAL_TASK_LIFECYCLE_ACTIVE));
    EMIT(I_ST_W(R10, -32, 0));                        /* descendants cannot spawn */
    EMIT(I_LDX_W(R0, R6, 28));
    EMIT(I_STX_W(R10, R0, -28));                      /* policy_id */
    EMIT(I_LDX_DW(R0, R6, 32));
    EMIT(I_STX_DW(R10, R0, -24));                     /* inherited owner lease */
    EMIT(I_LDX_DW(R0, R6, 40));
    EMIT(I_STX_DW(R10, R0, -16));                     /* inherited expiry */
    EMIT(I_MOV64_IMM(R0, 0));
    EMIT(I_STX_DW(R10, R0, -8));                      /* inventory slot/reserved */
    EMIT(I_ST_W(R10, -4, 0));

    /* Spend one shared permit using bounded compare/exchange retries. */
    for (int attempt = 0; attempt < 8; attempt++) {
        EMIT(I_LDX_W(R0, R5, 12));
        ZERO_JUMP(I_JEQ_IMM(R0, 0, 0));
        EMIT(I_MOV64_REG(R2, R0));                     /* expected */
        EMIT(I_MOV64_REG(R1, R0));
        EMIT(I_ADD64_IMM(R1, -1));                     /* desired */
        EMIT(I_STX_ATOMIC_CMPXCHG_W(R5, R1, 12));
        CHILD_JUMP(I_JEQ_REG(R0, R2, 0));              /* CAS succeeded */
    }
    retry_jump = n;
    EMIT(I_JA(0));                                     /* retry exhaustion -> deny */
    int budget_ok_label = n;
    /* The successful budget CAS returns the previous remaining count in R2.
     * Convert it to a unique zero-based workload inventory slot. */
    EMIT(I_MOV64_REG(R0, R2));
    EMIT(I_ADD64_IMM(R0, -1));
    EMIT(I_STX_W(R10, R0, -76));                    /* inventory slot 0..63 */

    /* Atomically reserve an in-flight admission unless CLOSED is already set.
     * Bit 0 is CLOSED; each pending fork contributes 2 to the same 64-bit word. */
    EMIT(I_MOV32_IMM(R0, 0));
    EMIT(I_STX_W(R10, R0, -4));
    EMIT(I_LD_MAP_FD_LO(R1, admission_state_fd));
    EMIT(I_LD_MAP_FD_HI());
    EMIT(I_MOV64_REG(R2, R10));
    EMIT(I_ADD64_IMM(R2, -4));
    EMIT(I_CALL(BPF_FUNC_map_lookup_elem));
    DENY_JUMP(I_JEQ_IMM(R0, 0, 0));
    EMIT(I_MOV64_REG(R5, R0));                         /* admission-state value */
    for (int attempt = 0; attempt < 8; attempt++) {
        EMIT(I_LDX_DW(R0, R5, 0));
        EMIT(I_MOV64_REG(R1, R0));
        EMIT(I_AND64_IMM(R1, 1));
        DENY_JUMP(I_JNE_IMM(R1, 0, 0));                /* close won the race */
        EMIT(I_MOV64_REG(R2, R0));                     /* expected state */
        EMIT(I_MOV64_REG(R1, R0));
        EMIT(I_ADD64_IMM(R1, 2));                      /* one in-flight fork */
        EMIT(I_STX_ATOMIC_CMPXCHG_DW(R5, R1, 0));
        ADMISSION_JUMP(I_JEQ_REG(R0, R2, 0));          /* reservation acquired */
    }
    admission_retry_jump = n;
    EMIT(I_JA(0));                                     /* bounded contention -> deny */
    int admission_ok_label = n;

    /* CP094 test-only fault point: fault the current supervisor's user page
     * after its in-flight ticket is acquired but before slot progress reset.
     * A Guardian revoke can now close admission while the ticket remains
     * visible; the production progress reset must wait for this copy to finish. */
    if (admission_usercopy_fd >= 0 && admission_usercopy_before_progress_reset) {
        EMIT(I_MOV32_IMM(R0, 0));
        EMIT(I_ST_W(R10, -4, 0));
        EMIT(I_LD_MAP_FD_LO(R1, admission_usercopy_fd));
        EMIT(I_LD_MAP_FD_HI());
        EMIT(I_MOV64_REG(R2, R10));
        EMIT(I_ADD64_IMM(R2, -4));
        EMIT(I_CALL(BPF_FUNC_map_lookup_elem));
        progress_usercopy_skip[progress_usercopy_skip_n++] = n;
        EMIT(I_JEQ_IMM(R0, 0, 0));
        EMIT(I_LDX_DW(R3, R0, 0));
        progress_usercopy_skip[progress_usercopy_skip_n++] = n;
        EMIT(I_JEQ_IMM(R3, 0, 0));
        EMIT(I_MOV64_REG(R1, R10));
        EMIT(I_ADD64_IMM(R1, -72));
        EMIT(I_MOV64_IMM(R2, 1));
        EMIT(I_CALL(ARCUM_BPF_FUNC_COPY_FROM_USER));
        progress_usercopy_fail_jump = n;
        EMIT(I_JNE_IMM(R0, 0, 0));
        progress_usercopy_done_label = n;
    }

    /* Reaper progress is slot-scoped. Reset it only after the in-flight
     * admission CAS succeeds. The Guardian drain waits on this ticket, so it
     * cannot run the kill pass concurrently with this map update. */
    EMIT(I_LD_MAP_FD_LO(R1, progress_fd));
    EMIT(I_LD_MAP_FD_HI());
    EMIT(I_MOV64_REG(R2, R10));
    EMIT(I_ADD64_IMM(R2, -76));                     /* exact reserved slot */
    EMIT(I_CALL(BPF_FUNC_map_lookup_elem));
    progress_reset_fail_jump = n;
    EMIT(I_JEQ_IMM(R0, 0, 0));                      /* ticket released on failure */
    EMIT(I_MOV32_IMM(R1, 0));
    EMIT(I_STX_W(R0, R1, 0));                       /* UNTOUCHED */

    /* The count remains held until sched_process_fork publishes the child or
     * task_free handles a failed fork. This makes teardown wait out the gap. */
    EMIT(I_LD_MAP_FD_LO(R1, task_map_fd));
    EMIT(I_LD_MAP_FD_HI());
    EMIT(I_MOV64_REG(R2, R7));
    EMIT(I_MOV64_REG(R3, R10));
    EMIT(I_ADD64_IMM(R3, -56));
    EMIT(I_MOV64_IMM(R4, BPF_LOCAL_STORAGE_GET_F_CREATE));
    EMIT(I_CALL(BPF_FUNC_task_storage_get));
    alloc_fail_jump = n;
    EMIT(I_JEQ_IMM(R0, 0, 0));
    EMIT(I_LDX_W(R1, R10, -76));
    EMIT(I_STX_W(R0, R1, 48));                     /* TASK_STORAGE inventory slot */

    /* Keep a separate pending key because task_alloc runs before PID/TGID
     * assignment. Its value carries the fixed inventory slot until completion. */
    EMIT(I_MOV64_REG(R0, R7));
    EMIT(I_STX_DW(R10, R0, -64));
    EMIT(I_LDX_W(R0, R10, -76));
    EMIT(I_STX_W(R10, R0, -68));
    EMIT(I_LD_MAP_FD_LO(R1, admission_pending_fd));
    EMIT(I_LD_MAP_FD_HI());
    EMIT(I_MOV64_REG(R2, R10));
    EMIT(I_ADD64_IMM(R2, -64));
    EMIT(I_MOV64_REG(R3, R10));
    EMIT(I_ADD64_IMM(R3, -68));
    EMIT(I_MOV64_IMM(R4, 1));                          /* BPF_NOEXIST */
    EMIT(I_CALL(BPF_FUNC_map_update_elem));
    pending_fail_jump = n;
    EMIT(I_JNE_IMM(R0, 0, 0));
    /* In the disposable held-fork regression only, perform a sleepable
     * user copy after admission reservation. A userfaultfd page lets the
     * owner hold this real task_alloc hook across the concurrent revoke. */
    if (admission_usercopy_fd >= 0 && !admission_usercopy_before_progress_reset) {
        EMIT(I_MOV32_IMM(R0, 0));
        EMIT(I_ST_W(R10, -4, 0));
        EMIT(I_LD_MAP_FD_LO(R1, admission_usercopy_fd));
        EMIT(I_LD_MAP_FD_HI());
        EMIT(I_MOV64_REG(R2, R10));
        EMIT(I_ADD64_IMM(R2, -4));
        EMIT(I_CALL(BPF_FUNC_map_lookup_elem));
        usercopy_skip[usercopy_skip_n++] = n;
        EMIT(I_JEQ_IMM(R0, 0, 0));
        EMIT(I_LDX_DW(R3, R0, 0));
        usercopy_skip[usercopy_skip_n++] = n;
        EMIT(I_JEQ_IMM(R3, 0, 0));
        EMIT(I_MOV64_REG(R1, R10));
        EMIT(I_ADD64_IMM(R1, -72));
        EMIT(I_MOV64_IMM(R2, 1));
        EMIT(I_CALL(ARCUM_BPF_FUNC_COPY_FROM_USER));
        usercopy_fail_jump = n;
        EMIT(I_JNE_IMM(R0, 0, 0));
    }
    int usercopy_done_label = n;
    EMIT(I_MOV64_IMM(R0, 0));
    EMIT(I_EXIT());

    usercopy_fail_label = n;
    if (admission_usercopy_fd >= 0 && !admission_usercopy_before_progress_reset) {
        /* Roll back the pending key before releasing the ticket. Otherwise
         * a later task_free hook could consume the same admission twice. */
        EMIT(I_LD_MAP_FD_LO(R1, admission_pending_fd));
        EMIT(I_LD_MAP_FD_HI());
        EMIT(I_MOV64_REG(R2, R10));
        EMIT(I_ADD64_IMM(R2, -64));
        EMIT(I_CALL(BPF_FUNC_map_delete_elem));
        usercopy_cleanup_delete_fail_jump = n;
        EMIT(I_JNE_IMM(R0, 0, 0));
        usercopy_cleanup_jump = n;
        EMIT(I_JA(0));
    }

    int alloc_release_label = n;
    EMIT(I_MOV32_IMM(R0, 0));
    EMIT(I_ST_W(R10, -4, 0));
    EMIT(I_LD_MAP_FD_LO(R1, admission_state_fd));
    EMIT(I_LD_MAP_FD_HI());
    EMIT(I_MOV64_REG(R2, R10));
    EMIT(I_ADD64_IMM(R2, -4));
    EMIT(I_CALL(BPF_FUNC_map_lookup_elem));
    int release_map_missing_jump = n;
    EMIT(I_JEQ_IMM(R0, 0, 0));
    EMIT(I_MOV64_IMM(R1, -2));
    EMIT(I_STX_ATOMIC_ADD_DW(R0, R1, 0));
    EMIT(I_MOV64_IMM(R0, -ENOMEM));
    EMIT(I_EXIT());
    int release_map_missing_label = n;
    EMIT(I_MOV64_IMM(R0, -EFAULT));
    EMIT(I_EXIT());

    int deny_label = n;
    EMIT(I_MOV64_IMM(R0, -EPERM));
    EMIT(I_EXIT());
    int untracked_label = n;
    EMIT(I_MOV64_IMM(R0, 0));
    EMIT(I_EXIT());
#undef ADMISSION_JUMP
#undef CHILD_JUMP
#undef ZERO_JUMP
#undef DENY_JUMP
#undef EMIT

    out[no_record_jump].off = (int16_t)(untracked_label - no_record_jump - 1);
    for (int i = 0; i < deny_n; i++)
        out[deny_jumps[i]].off = (int16_t)(deny_label - deny_jumps[i] - 1);
    for (int i = 0; i < zero_n; i++)
        out[zero_jumps[i]].off = (int16_t)(deny_label - zero_jumps[i] - 1);
    for (int i = 0; i < child_n; i++)
        out[child_jumps[i]].off = (int16_t)(budget_ok_label - child_jumps[i] - 1);
    for (int i = 0; i < admission_n; i++)
        out[admission_jumps[i]].off = (int16_t)(admission_ok_label - admission_jumps[i] - 1);
    out[retry_jump].off = (int16_t)(deny_label - retry_jump - 1);
    out[admission_retry_jump].off = (int16_t)(deny_label - admission_retry_jump - 1);
    out[alloc_fail_jump].off = (int16_t)(alloc_release_label - alloc_fail_jump - 1);
    out[pending_fail_jump].off = (int16_t)(alloc_release_label - pending_fail_jump - 1);
    if (usercopy_fail_jump >= 0)
        out[usercopy_fail_jump].off = (int16_t)(usercopy_fail_label - usercopy_fail_jump - 1);
    if (usercopy_cleanup_jump >= 0)
        out[usercopy_cleanup_jump].off = (int16_t)(alloc_release_label - usercopy_cleanup_jump - 1);
    if (usercopy_cleanup_delete_fail_jump >= 0)
        out[usercopy_cleanup_delete_fail_jump].off =
            (int16_t)(release_map_missing_label - usercopy_cleanup_delete_fail_jump - 1);
    for (int i = 0; i < usercopy_skip_n; i++)
        out[usercopy_skip[i]].off = (int16_t)(usercopy_done_label - usercopy_skip[i] - 1);
    out[release_map_missing_jump].off =
        (int16_t)(release_map_missing_label - release_map_missing_jump - 1);
    if (progress_reset_fail_jump >= 0)
        out[progress_reset_fail_jump].off =
            (int16_t)(alloc_release_label - progress_reset_fail_jump - 1);
    if (progress_usercopy_fail_jump >= 0)
        out[progress_usercopy_fail_jump].off =
            (int16_t)(alloc_release_label - progress_usercopy_fail_jump - 1);
    for (int i = 0; i < progress_usercopy_skip_n; i++)
        out[progress_usercopy_skip[i]].off =
            (int16_t)(progress_usercopy_done_label - progress_usercopy_skip[i] - 1);
    return n;
}

/* Bounded protected-group discovery. The iterator visits the fixed 128-entry
 * inventory (64 possible supervisors + 64 workload admissions), not the global
 * task list. PID lookup returns a referenced task; start_time rejects PID reuse
 * for workload slots, then TASK_STORAGE revalidates group/generation/policy. */
static int build_task_reap_map_iter_prog(struct bpf_raw_insn *out, int max,
                                         int task_storage_fd, int owner_tid_fd,
                                         int tgid_off, int start_time_off,
                                         int stats_fd, int admission_state_fd,
                                         int progress_fd, int task_flags_off,
                                         int task_state_off, int task_exit_state_off,
                                         uint64_t group_id, uint64_t generation,
                                         uint32_t policy_id, int revoke_only,
                                         int task_from_pid_btf,
                                         int send_signal_task_btf,
                                         int task_release_btf) {
    int n = 0, early_skip[12], early_n = 0, release_skip[32], release_n = 0;
    int role_super_jump = -1, role_workload_jump = -1;
    int lifecycle_active_jump = -1, lifecycle_revoked_jump = -1;
    int role_accept_label = -1, after_start_time_label = -1;
    int start_zero_jump = -1, start_read_fail_jump = -1, start_mismatch_jump = -1;
    int owner_read_fail_jump = -1, owner_equal_jump = -1, storage_null_jump = -1;
    int role_match_jump = -1, release_label = -1, exit_label = -1;
    int signal_not_attempted_jump = -1, signal_failed_jump = -1, signal_skip_success_jump = -1;
    int progress_lookup_null_jump = -1, progress_already_jump = -1;
    int progress_preserve_hold_jump = -1, progress_after_seed_label = -1;
    int progress_hold_jump = -1, progress_hold_done_jump = -1;
    int progress_after_signal_label = -1;
    int signal_result_error_jump = -1, signal_error_label = -1, signal_success_jump = -1;
    int signal_not_eperm_jump = -1, signal_not_esrch_jump = -1;
    int signal_not_eagain_jump = -1, signal_eperm_to_flags_jump = -1;
    int signal_esrch_to_flags_jump = -1, signal_eagain_to_flags_jump = -1;
    int flags_probe_label = -1, flags_read_fail_jump = -1, flags_not_exiting_jump = -1;
    int exit_state_read_fail_jump = -1, exit_state_nonzero_jump = -1;
    int state_read_fail_jump = -1, state_not_dead_jump = -1, state_dead_jump = -1;
    int pre_signal_not_exiting_jump = -1, pre_signal_exit_accept_jump = -1;
    int pre_flags_read_fail_jump = -1;
    int signal_call_label = -1;
    int progress_store_null_jump = -1, progress_already_label = -1;
    int progress_accept_done_jump = -1, progress_already_done_jump = -1;
    int progress_store_failed_label = -1;
    int progress_accept_label = -1, progress_failure_label = -1;
#define E(...) do { if (n >= max) { errno = E2BIG; return -1; } out[n++] = __VA_ARGS__; } while (0)
#define EARLY(x) do { if (early_n >= 12) { errno = E2BIG; return -1; } early_skip[early_n++] = n; E(x); } while (0)
#define REL(x) do { if (release_n >= 32) { errno = E2BIG; return -1; } release_skip[release_n++] = n; E(x); } while (0)
#define STAT_INC(off) do { \
    E(I_LD_MAP_FD_LO(R1, stats_fd)); \
    E(I_LD_MAP_FD_HI()); \
    E(I_MOV32_IMM(R0, 0)); \
    E(I_ST_W(R10, -4, 0)); \
    E(I_MOV64_REG(R2, R10)); \
    E(I_ADD64_IMM(R2, -4)); \
    E(I_CALL(BPF_FUNC_map_lookup_elem)); \
    E(I_JEQ_IMM(R0, 0, 2)); \
    E(I_MOV64_IMM(R1, 1)); \
    E(I_STX_ATOMIC_ADD_DW(R0, R1, (off))); \
} while (0)
    E(I_MOV64_REG(R8, R1));                    /* bpf_iter__bpf_map_elem */
    if (revoke_only) {
        /* Close admission before processing any bounded inventory slot. */
        E(I_MOV32_IMM(R0, 0));
        E(I_ST_W(R10, -4, 0));
        E(I_LD_MAP_FD_LO(R1, admission_state_fd));
        E(I_LD_MAP_FD_HI());
        E(I_MOV64_REG(R2, R10));
        E(I_ADD64_IMM(R2, -4));
        E(I_CALL(BPF_FUNC_map_lookup_elem));
        EARLY(I_JEQ_IMM(R0, 0, 0));
        E(I_MOV64_IMM(R1, 1));
        E(I_STX_ATOMIC_OR_DW(R0, R1, 0));       /* CLOSED */
    }
    STAT_INC(0);                               /* bounded inventory slot visited */
    E(I_LDX_DW(R7, R8, 24));                  /* ctx->value */
    EARLY(I_JEQ_IMM(R7, 0, 0));               /* iterator end */
    E(I_LDX_W(R0, R7, 0));                    /* inventory.pid */
    EARLY(I_JEQ_IMM(R0, 0, 0));               /* unused slot */
    E(I_STX_W(R10, R0, -16));
    E(I_LDX_W(R0, R7, 4));                    /* inventory.role */
    E(I_STX_W(R10, R0, -32));
    E(I_LDX_DW(R0, R7, 8));                   /* expected start_time */
    E(I_STX_DW(R10, R0, -24));
    E(I_LDX_W(R0, R10, -32));
    role_super_jump = n;
    E(I_JEQ_IMM(R0, SEAL_TASK_ROLE_SUPERVISOR, 0));
    if (!revoke_only) {
        role_workload_jump = n;
        E(I_JEQ_IMM(R0, SEAL_TASK_ROLE_WORKLOAD, 0));
    }
    EARLY(I_JA(0));                           /* unsupported inventory role */
    role_accept_label = n;

    E(I_LDX_W(R1, R10, -16));
    E(I_CALL_KFUNC(task_from_pid_btf));        /* referenced task or NULL */
    E(I_MOV64_REG(R6, R0));
    EARLY(I_JEQ_IMM(R6, 0, 0));               /* PID no longer exists */
    E(I_MOV32_IMM(R0, 0));
    E(I_ST_W(R10, -52, 0));                  /* no signal attempted yet */
    E(I_LDX_DW(R9, R10, -24));                /* expected start_time */
    start_zero_jump = n;
    E(I_JEQ_IMM(R9, 0, 0));                   /* supervisor relies on TASK_STORAGE */
    E(I_LDX_DW(R0, R6, start_time_off));
    E(I_STX_DW(R10, R0, -40));
    start_mismatch_jump = n;
    E(I_JNE_REG(R0, R9, 0));
    after_start_time_label = n;

    if (!revoke_only) {
        /* Do not signal the broker even when it is a protected supervisor. */
        E(I_LDX_W(R0, R6, tgid_off));
        E(I_STX_W(R10, R0, -44));
        E(I_MOV32_IMM(R0, 0));
        E(I_ST_W(R10, -4, 0));
        E(I_LD_MAP_FD_LO(R1, owner_tid_fd));
        E(I_LD_MAP_FD_HI());
        E(I_MOV64_REG(R2, R10));
        E(I_ADD64_IMM(R2, -4));
        E(I_CALL(BPF_FUNC_map_lookup_elem));
        REL(I_JEQ_IMM(R0, 0, 0));
        E(I_LDX_DW(R0, R0, 0));
        E(I_RSH64_IMM(R0, 32));
        E(I_LDX_W(R1, R10, -44));
        owner_equal_jump = n;
        E(I_JEQ_REG(R0, R1, 0));              /* owner TGID */
    }

    /* The iterator context key is the fixed array slot. Carry it through
     * the TASK_STORAGE identity checks; no pointer survives a helper. */
    E(I_LDX_DW(R0, R8, 16));                  /* ctx->key pointer */
    REL(I_JEQ_IMM(R0, 0, 0));
    E(I_LDX_W(R0, R0, 0));                    /* key is slot index */
    E(I_STX_W(R10, R0, -28));
    E(I_LD_MAP_FD_LO(R1, task_storage_fd));
    E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2, R6));
    E(I_MOV64_IMM(R3, 0));
    E(I_MOV64_IMM(R4, 0));
    E(I_CALL(BPF_FUNC_task_storage_get));
    storage_null_jump = n;
    E(I_JEQ_IMM(R0, 0, 0));
    E(I_MOV64_REG(R5, R0));                   /* no helper until all fields checked */
    E(I_LDX_DW(R0, R5, 0));                  /* exact 64-bit group identity */
    E(I_MOV32_IMM(R1, (int32_t)(uint32_t)group_id));
    E(I_MOV32_IMM(R2, (int32_t)(uint32_t)(group_id >> 32)));
    E(I_LSH64_IMM(R2, 32));
    E(I_OR64_REG(R1, R2));
    REL(I_JNE_REG(R0, R1, 0));
    E(I_LDX_DW(R0, R5, 8));                  /* exact 64-bit generation */
    E(I_MOV32_IMM(R1, (int32_t)(uint32_t)generation));
    E(I_MOV32_IMM(R2, (int32_t)(uint32_t)(generation >> 32)));
    E(I_LSH64_IMM(R2, 32));
    E(I_OR64_REG(R1, R2));
    REL(I_JNE_REG(R0, R1, 0));
    E(I_LDX_W(R0, R5, 28));
    REL(I_JNE32_IMM(R0, (int32_t)policy_id, 0));
    E(I_LDX_W(R0, R5, 48));                  /* TASK_STORAGE inventory slot */
    E(I_LDX_W(R1, R10, -28));                /* actual array key */
    role_match_jump = n;
    E(I_JNE_REG(R0, R1, 0));
    E(I_LDX_W(R0, R5, 16));                  /* TASK_STORAGE role */
    E(I_LDX_W(R1, R10, -32));                /* inventory role, non-overlapping slot */
    REL(I_JNE_REG(R0, R1, 0));
    E(I_LDX_W(R0, R5, 20));
    lifecycle_active_jump = n;
    E(I_JEQ_IMM(R0, SEAL_TASK_LIFECYCLE_ACTIVE, 0));
    if (!revoke_only) {
        lifecycle_revoked_jump = n;
        E(I_JEQ_IMM(R0, SEAL_TASK_LIFECYCLE_REVOKED, 0));
    }
    REL(I_JA(0));                             /* non-live lifecycle */
    int live_label = n;

    if (revoke_only) {
        E(I_MOV32_IMM(R0, SEAL_TASK_LIFECYCLE_REVOKED));
        E(I_STX_W(R5, R0, 20));               /* no map-value access after this */
        E(I_ST_W(R10, -52, 1));               /* exact live member */
    } else {
        E(I_ST_W(R10, -52, 1));               /* exact live member */
        E(I_MOV64_IMM(R0, -EIO));
        E(I_STX_W(R10, R0, -48));             /* fail closed until accepted */

        /* Inventory slot is the stable idempotency key; PID reuse cannot
         * inherit progress from another slot or group generation. */
        E(I_LDX_W(R0, R10, -28));
        E(I_STX_W(R10, R0, -8));
        E(I_LD_MAP_FD_LO(R1, progress_fd));
        E(I_LD_MAP_FD_HI());
        E(I_MOV64_REG(R2, R10));
        E(I_ADD64_IMM(R2, -8));
        E(I_CALL(BPF_FUNC_map_lookup_elem));
        progress_lookup_null_jump = n;
        E(I_JEQ_IMM(R0, 0, 0));
        E(I_MOV64_REG(R9, R0));               /* progress map value pointer */
        E(I_LDX_W(R0, R9, 0));
        progress_already_jump = n;
        E(I_JEQ_IMM(R0, SEAL_REAP_PROGRESS_ACCEPTED, 0));
        E(I_AND64_IMM(R0, SEAL_REAP_PROGRESS_TEST_HOLD));
        progress_preserve_hold_jump = n;
        E(I_JNE_IMM(R0, 0, 0));               /* test hold survives until helper returns */
        E(I_MOV32_IMM(R0, SEAL_REAP_PROGRESS_INFLIGHT));
        E(I_STX_W(R9, R0, 0));                /* persist INFLIGHT before signal */
        progress_after_seed_label = n;

        /* Snapshot target flags immediately before helper entry. The helper
         * itself rejects PF_KTHREAD/PF_EXITING before it attempts delivery. */
        E(I_LDX_W(R0, R6, task_flags_off));
        E(I_STX_W(R10, R0, -56));
        E(I_STX_W(R10, R0, -60));             /* preserve pre-signal flags */
        E(I_AND64_IMM(R0, SEAL_PF_EXITING));
        pre_signal_not_exiting_jump = n;
        E(I_JEQ_IMM(R0, 0, 0));
        pre_signal_exit_accept_jump = n;
        E(I_JA(0));                            /* already exiting: no new signal needed */
        signal_call_label = n;

        E(I_MOV64_REG(R1, R6));
        E(I_MOV64_IMM(R2, 9));                /* SIGKILL */
        E(I_MOV64_IMM(R3, 0));                /* PIDTYPE_PID */
        E(I_MOV64_IMM(R4, 0));
        E(I_CALL_KFUNC(send_signal_task_btf));
        E(I_STX_W(R10, R0, -48));             /* signal result */
        signal_result_error_jump = n;
        E(I_JNE_IMM(R0, 0, 0));
        signal_success_jump = n;
        E(I_JA(0));                            /* helper success -> persist ACCEPTED */
        signal_error_label = n;

        /* A retry may race the target entering PF_EXITING after the primary
         * successfully queued SIGKILL but before it persisted ACCEPTED.
         * -EPERM, -ESRCH and -EAGAIN enter the terminal-state probe below;
         * no errno is accepted without a verified terminal task state. */
        E(I_LDX_W(R0, R10, -48));
        signal_not_eperm_jump = n;
        E(I_JNE_IMM(R0, -EPERM, 0));
        signal_eperm_to_flags_jump = n;
        E(I_JA(0));
        signal_not_esrch_jump = n;
        E(I_JNE_IMM(R0, -ESRCH, 0));
        signal_esrch_to_flags_jump = n;
        E(I_JA(0));
        signal_not_eagain_jump = n;
        E(I_JNE_IMM(R0, -EAGAIN, 0));
        signal_eagain_to_flags_jump = n;
        E(I_JA(0));
        flags_probe_label = n;
        E(I_LDX_W(R0, R6, task_flags_off));
        E(I_STX_W(R10, R0, -56));
        E(I_AND64_IMM(R0, SEAL_PF_EXITING));
        flags_not_exiting_jump = n;
        E(I_JNE_IMM(R0, 0, 0));               /* post-call PF_EXITING -> accepted */

        /* Some kernels clear PF_EXITING before the zombie/dead task is
         * finally removed. exit_state independently covers that terminal
         * state; neither error code alone is enough to mark a slot accepted. */
        E(I_LDX_W(R0, R6, task_exit_state_off));
        E(I_STX_W(R10, R0, -56));
        exit_state_nonzero_jump = n;
        E(I_JNE_IMM(R0, 0, 0));

        /* A final TASK_DEAD check covers kernels where exit_state and
         * PF_EXITING are cleared/transitioned before the task is unlinked. */
        E(I_LDX_W(R0, R6, task_state_off));
        E(I_STX_W(R10, R0, -56));
        E(I_AND64_IMM(R0, SEAL_TASK_DEAD));
        state_not_dead_jump = n;
        E(I_JEQ_IMM(R0, 0, 0));
        state_dead_jump = n;
        E(I_JA(0));

        /* Test-only interruption point: the helper has accepted SIGKILL,
         * but the primary exits before writing ACCEPTED. Consume the hold
         * bit while retaining INFLIGHT so the standby must resume this slot. */
        progress_after_signal_label = n;
        E(I_LDX_W(R0, R9, 0));
        E(I_AND64_IMM(R0, SEAL_REAP_PROGRESS_TEST_HOLD));
        progress_hold_jump = n;
        E(I_JEQ_IMM(R0, 0, 0));
        E(I_MOV32_IMM(R0, SEAL_REAP_PROGRESS_INFLIGHT));
        E(I_STX_W(R9, R0, 0));
        E(I_MOV64_IMM(R0, -EINTR));
        E(I_STX_W(R10, R0, -48));
        progress_hold_done_jump = n;
        E(I_JA(0));

        progress_accept_label = n;
        E(I_LDX_W(R0, R10, -28));
        E(I_STX_W(R10, R0, -8));
        E(I_LD_MAP_FD_LO(R1, progress_fd));
        E(I_LD_MAP_FD_HI());
        E(I_MOV64_REG(R2, R10));
        E(I_ADD64_IMM(R2, -8));
        E(I_CALL(BPF_FUNC_map_lookup_elem));
        progress_store_null_jump = n;
        E(I_JEQ_IMM(R0, 0, 0));
        E(I_MOV32_IMM(R1, SEAL_REAP_PROGRESS_ACCEPTED));
        E(I_STX_W(R0, R1, 0));
        E(I_MOV64_IMM(R0, 0));
        E(I_STX_W(R10, R0, -48));
        progress_accept_done_jump = n;
        E(I_JA(0));

        progress_already_label = n;
        E(I_MOV64_IMM(R0, 0));
        E(I_STX_W(R10, R0, -48));
        progress_already_done_jump = n;
        E(I_JA(0));

        progress_store_failed_label = n;
        E(I_MOV64_IMM(R0, -EIO));
        E(I_STX_W(R10, R0, -48));
        E(I_JA(0));
        progress_failure_label = n;
        /* Preserve the helper error; initial map lookup was preloaded with EIO. */
        E(I_JA(0));
    }

    release_label = n;
    if (!revoke_only) {
        if (progress_lookup_null_jump >= 0)
            out[progress_lookup_null_jump].off =
                (int16_t)(progress_failure_label - progress_lookup_null_jump - 1);
        if (progress_already_jump >= 0)
            out[progress_already_jump].off =
                (int16_t)(progress_already_label - progress_already_jump - 1);
        if (signal_result_error_jump >= 0)
            out[signal_result_error_jump].off =
                (int16_t)(signal_error_label - signal_result_error_jump - 1);
        if (signal_success_jump >= 0)
            out[signal_success_jump].off =
                (int16_t)(progress_after_signal_label - signal_success_jump - 1);
        if (progress_preserve_hold_jump >= 0)
            out[progress_preserve_hold_jump].off =
                (int16_t)(progress_after_seed_label - progress_preserve_hold_jump - 1);
        if (pre_signal_not_exiting_jump >= 0)
            out[pre_signal_not_exiting_jump].off =
                (int16_t)(signal_call_label - pre_signal_not_exiting_jump - 1);
        if (pre_signal_exit_accept_jump >= 0)
            out[pre_signal_exit_accept_jump].off =
                (int16_t)(progress_accept_label - pre_signal_exit_accept_jump - 1);
        if (pre_flags_read_fail_jump >= 0)
            out[pre_flags_read_fail_jump].off =
                (int16_t)(progress_failure_label - pre_flags_read_fail_jump - 1);
        if (progress_hold_jump >= 0)
            out[progress_hold_jump].off =
                (int16_t)(progress_accept_label - progress_hold_jump - 1);
        if (progress_hold_done_jump >= 0)
            out[progress_hold_done_jump].off =
                (int16_t)(progress_failure_label - progress_hold_done_jump - 1);
        if (signal_not_eperm_jump >= 0)
            out[signal_not_eperm_jump].off =
                (int16_t)(signal_not_esrch_jump - signal_not_eperm_jump - 1);
        if (signal_eperm_to_flags_jump >= 0)
            out[signal_eperm_to_flags_jump].off =
                (int16_t)(flags_probe_label - signal_eperm_to_flags_jump - 1);
        if (signal_not_esrch_jump >= 0)
            out[signal_not_esrch_jump].off =
                (int16_t)(signal_not_eagain_jump - signal_not_esrch_jump - 1);
        if (signal_esrch_to_flags_jump >= 0)
            out[signal_esrch_to_flags_jump].off =
                (int16_t)(flags_probe_label - signal_esrch_to_flags_jump - 1);
        if (signal_not_eagain_jump >= 0)
            out[signal_not_eagain_jump].off =
                (int16_t)(progress_failure_label - signal_not_eagain_jump - 1);
        if (signal_eagain_to_flags_jump >= 0)
            out[signal_eagain_to_flags_jump].off =
                (int16_t)(flags_probe_label - signal_eagain_to_flags_jump - 1);
        if (flags_read_fail_jump >= 0)
            out[flags_read_fail_jump].off =
                (int16_t)(progress_failure_label - flags_read_fail_jump - 1);
        if (flags_not_exiting_jump >= 0)
            out[flags_not_exiting_jump].off =
                (int16_t)(progress_accept_label - flags_not_exiting_jump - 1);
        if (exit_state_read_fail_jump >= 0)
            out[exit_state_read_fail_jump].off =
                (int16_t)(progress_failure_label - exit_state_read_fail_jump - 1);
        if (exit_state_nonzero_jump >= 0)
            out[exit_state_nonzero_jump].off =
                (int16_t)(progress_accept_label - exit_state_nonzero_jump - 1);
        if (state_read_fail_jump >= 0)
            out[state_read_fail_jump].off =
                (int16_t)(progress_failure_label - state_read_fail_jump - 1);
        if (state_not_dead_jump >= 0)
            out[state_not_dead_jump].off =
                (int16_t)(progress_failure_label - state_not_dead_jump - 1);
        if (state_dead_jump >= 0)
            out[state_dead_jump].off =
                (int16_t)(progress_accept_label - state_dead_jump - 1);
        if (progress_store_null_jump >= 0)
            out[progress_store_null_jump].off =
                (int16_t)(progress_store_failed_label - progress_store_null_jump - 1);
        if (progress_accept_done_jump >= 0)
            out[progress_accept_done_jump].off =
                (int16_t)(release_label - progress_accept_done_jump - 1);
        if (progress_already_done_jump >= 0)
            out[progress_already_done_jump].off =
                (int16_t)(release_label - progress_already_done_jump - 1);
    }
    E(I_MOV64_REG(R1, R6));
    E(I_CALL_KFUNC(task_release_btf));        /* all map values are dead now */
    E(I_LDX_W(R0, R10, -52));
    signal_not_attempted_jump = n;
    E(I_JEQ_IMM(R0, 0, 0));                   /* not an exact inventory member */
    if (revoke_only) {
        STAT_INC(8);
        STAT_INC(16);
        STAT_INC(24);
        STAT_INC(32);
        STAT_INC(40);
        STAT_INC(48);
    } else {
        STAT_INC(8);
        STAT_INC(16);
        STAT_INC(24);
        STAT_INC(32);
        STAT_INC(48);
        STAT_INC(64);                         /* matched */
        E(I_LDX_W(R0, R10, -48));
        signal_failed_jump = n;
        E(I_JNE_IMM(R0, 0, 0));
        STAT_INC(72);                         /* SIGKILL accepted */
        signal_skip_success_jump = n;
        E(I_JA(0));
        int signal_failed_label = n;
        STAT_INC(80);                         /* signal failed */
        int signal_stats_done_label = n;
        out[signal_failed_jump].off =
            (int16_t)(signal_failed_label - signal_failed_jump - 1);
        out[signal_skip_success_jump].off =
            (int16_t)(signal_stats_done_label - signal_skip_success_jump - 1);
    }
    int signal_stats_done_label = n;
    out[signal_not_attempted_jump].off =
        (int16_t)(signal_stats_done_label - signal_not_attempted_jump - 1);
    exit_label = n;
    E(I_MOV64_IMM(R0, 0));
    E(I_EXIT());

#undef STAT_INC
#undef REL
#undef EARLY
#undef E

    for (int i = 0; i < early_n; i++)
        out[early_skip[i]].off = (int16_t)(exit_label - early_skip[i] - 1);
    for (int i = 0; i < release_n; i++)
        out[release_skip[i]].off = (int16_t)(release_label - release_skip[i] - 1);
    if (start_zero_jump >= 0)
        out[start_zero_jump].off = (int16_t)(after_start_time_label - start_zero_jump - 1);
    if (start_read_fail_jump >= 0)
        out[start_read_fail_jump].off = (int16_t)(release_label - start_read_fail_jump - 1);
    if (start_mismatch_jump >= 0)
        out[start_mismatch_jump].off = (int16_t)(release_label - start_mismatch_jump - 1);
    if (owner_read_fail_jump >= 0)
        out[owner_read_fail_jump].off = (int16_t)(release_label - owner_read_fail_jump - 1);
    if (owner_equal_jump >= 0)
        out[owner_equal_jump].off = (int16_t)(release_label - owner_equal_jump - 1);
    if (storage_null_jump >= 0)
        out[storage_null_jump].off = (int16_t)(release_label - storage_null_jump - 1);
    if (role_match_jump >= 0)
        out[role_match_jump].off = (int16_t)(release_label - role_match_jump - 1);
    out[role_super_jump].off = (int16_t)(role_accept_label - role_super_jump - 1);
    if (role_workload_jump >= 0)
        out[role_workload_jump].off = (int16_t)(role_accept_label - role_workload_jump - 1);
    out[lifecycle_active_jump].off = (int16_t)(live_label - lifecycle_active_jump - 1);
    if (lifecycle_revoked_jump >= 0)
        out[lifecycle_revoked_jump].off =
            (int16_t)(live_label - lifecycle_revoked_jump - 1);
    return n;
}

/* sched_process_exit runs while the exiting supervisor's TASK_STORAGE is
 * still attached. Publish the exact PID/start_time identity here so the later
 * task_free hook can retire its fixed supervisor slot without relying on
 * TASK_STORAGE at final release. Workload identities are already published
 * by sched_process_fork and are intentionally ignored here. */
static int build_task_exit_identity_prog(struct bpf_raw_insn *out, int max,
                                         int task_storage_fd, int inventory_fd,
                                         int identity_fd, int pid_off,
                                         int start_time_off, uint64_t group_id,
                                         uint64_t generation, uint32_t policy_id) {
    int n = 0, skip[24], skip_n = 0;
    int active_jump = -1, revoked_jump = -1, lifecycle_label = -1;
    int slot_lower_jump = -1, slot_lower_label = -1;
    int exit_label = -1;
#define E(...) do { if (n >= max) { errno = E2BIG; return -1; } out[n++] = __VA_ARGS__; } while (0)
#define SKIP(x) do { if (skip_n >= 24) { errno = E2BIG; return -1; } skip[skip_n++] = n; E(x); } while (0)
    (void)R8;                                  /* the tracepoint's current task is authoritative */
    E(I_CALL(BPF_FUNC_get_current_task_btf));
    E(I_MOV64_REG(R7, R0));                    /* verifier-trusted current task_struct */
    SKIP(I_JEQ_IMM(R7, 0, 0));
    E(I_LD_MAP_FD_LO(R1, task_storage_fd));
    E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2, R7));
    E(I_MOV64_IMM(R3, 0));
    E(I_MOV64_IMM(R4, 0));
    E(I_CALL(BPF_FUNC_task_storage_get));
    SKIP(I_JEQ_IMM(R0, 0, 0));
    E(I_MOV64_REG(R5, R0));                    /* TASK_STORAGE value */
    E(I_LDX_DW(R0, R5, 0));
    E(I_MOV32_IMM(R1, (int32_t)(uint32_t)group_id));
    E(I_MOV32_IMM(R2, (int32_t)(uint32_t)(group_id >> 32)));
    E(I_LSH64_IMM(R2, 32));
    E(I_OR64_REG(R1, R2));
    SKIP(I_JNE_REG(R0, R1, 0));
    E(I_LDX_DW(R0, R5, 8));
    E(I_MOV32_IMM(R1, (int32_t)(uint32_t)generation));
    E(I_MOV32_IMM(R2, (int32_t)(uint32_t)(generation >> 32)));
    E(I_LSH64_IMM(R2, 32));
    E(I_OR64_REG(R1, R2));
    SKIP(I_JNE_REG(R0, R1, 0));
    E(I_LDX_W(R0, R5, 28));
    SKIP(I_JNE32_IMM(R0, (int32_t)policy_id, 0));
    E(I_LDX_W(R0, R5, 16));
    E(I_MOV32_IMM(R1, SEAL_TASK_ROLE_SUPERVISOR));
    SKIP(I_JNE_REG(R0, R1, 0));                /* only supervisor leaders */
    E(I_LDX_W(R0, R5, 20));
    active_jump = n;
    E(I_JEQ32_IMM(R0, SEAL_TASK_LIFECYCLE_ACTIVE, 0));
    revoked_jump = n;
    E(I_JEQ32_IMM(R0, SEAL_TASK_LIFECYCLE_REVOKED, 0));
    SKIP(I_JA(0));                             /* not live */
    lifecycle_label = n;

    E(I_LDX_W(R0, R5, 48));                    /* immutable supervisor slot */
    E(I_STX_W(R10, R0, -12));
    E(I_MOV64_IMM(R1, SEAL_GROUP_MAX));
    slot_lower_jump = n;
    E(I_JGE_REG(R0, R1, 0));
    SKIP(I_JA(0));                             /* not in supervisor partition */
    slot_lower_label = n;
    out[slot_lower_jump].off =
        (int16_t)(slot_lower_label - slot_lower_jump - 1);
    E(I_MOV64_IMM(R1, SEAL_TASK_INVENTORY_CAPACITY));
    SKIP(I_JGE_REG(R0, R1, 0));                /* outside 64..127 */

    /* Capture exact kernel identity before any further helper call. */
    E(I_LDX_W(R0, R7, pid_off));
    E(I_STX_W(R10, R0, -16));
    E(I_LDX_DW(R0, R7, start_time_off));
    E(I_STX_DW(R10, R0, -24));

    /* Revalidate that the fixed slot still belongs to this supervisor. */
    E(I_MOV32_IMM(R0, 0));
    E(I_ST_W(R10, -4, 0));
    E(I_LD_MAP_FD_LO(R1, inventory_fd));
    E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2, R10));
    E(I_ADD64_IMM(R2, -12));
    E(I_CALL(BPF_FUNC_map_lookup_elem));
    SKIP(I_JEQ_IMM(R0, 0, 0));
    E(I_MOV64_REG(R6, R0));
    E(I_LDX_W(R0, R6, 0));
    E(I_LDX_W(R1, R10, -16));
    SKIP(I_JNE_REG(R0, R1, 0));
    E(I_LDX_W(R0, R6, 4));
    E(I_MOV32_IMM(R1, SEAL_TASK_ROLE_SUPERVISOR));
    SKIP(I_JNE_REG(R0, R1, 0));
    E(I_LDX_DW(R0, R6, 8));
    SKIP(I_JNE_IMM(R0, 0, 0));                 /* first exit publication only */

    /* Inventory record = exact { PID, SUPERVISOR, start_time }. */
    E(I_LDX_W(R0, R10, -16));
    E(I_STX_W(R10, R0, -56));
    E(I_ST_W(R10, -52, SEAL_TASK_ROLE_SUPERVISOR));
    E(I_LDX_DW(R0, R10, -24));
    E(I_STX_DW(R10, R0, -48));
    E(I_MOV32_IMM(R0, 0));
    E(I_ST_W(R10, -4, 0));
    E(I_LD_MAP_FD_LO(R1, inventory_fd));
    E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2, R10));
    E(I_ADD64_IMM(R2, -12));
    E(I_MOV64_REG(R3, R10));
    E(I_ADD64_IMM(R3, -56));
    E(I_MOV64_IMM(R4, 0));
    E(I_CALL(BPF_FUNC_map_update_elem));
    SKIP(I_JNE_IMM(R0, 0, 0));

    /* Publish exact (PID,start_time)->slot for the later task_free hook. */
    E(I_LDX_W(R0, R10, -16));
    E(I_STX_W(R10, R0, -40));
    E(I_ST_W(R10, -36, 0));
    E(I_LDX_DW(R0, R10, -24));
    E(I_STX_DW(R10, R0, -32));
    E(I_MOV32_IMM(R0, 0));
    E(I_ST_W(R10, -4, 0));
    E(I_LD_MAP_FD_LO(R1, identity_fd));
    E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2, R10));
    E(I_ADD64_IMM(R2, -40));
    E(I_MOV64_REG(R3, R10));
    E(I_ADD64_IMM(R3, -12));
    E(I_MOV64_IMM(R4, 0));                     /* BPF_ANY; exit hook is one-shot */
    E(I_CALL(BPF_FUNC_map_update_elem));

    exit_label = n;
    E(I_MOV64_IMM(R0, 0));
    E(I_EXIT());
#undef SKIP
#undef E
    out[active_jump].off = (int16_t)(lifecycle_label - active_jump - 1);
    out[revoked_jump].off = (int16_t)(lifecycle_label - revoked_jump - 1);
    for (int i = 0; i < skip_n; i++)
        out[skip[i]].off = (int16_t)(exit_label - skip[i] - 1);
    return n;
}

/* Complete one pending task admission, publish a stable task identity for
 * the fentry on wake_up_new_task, and retire only the exact inventory record
 * on final task exit. Both fentry and task_free receive a verifier-typed
 * task_struct pointer; pending-map keys remain opaque identities only. */
static int build_task_admission_complete_prog(struct bpf_raw_insn *out, int max,
                                              int pending_fd, int admission_state_fd,
                                              int inventory_fd, int identity_fd,
                                              int progress_fd, int pid_off,
                                              int start_time_off, int task_arg_off,
                                              int task_free_mode) {
    int n = 0, skip[24], skip_n = 0;
    int cleanup_skip[32], cleanup_skip_n = 0;
    int identity_missing_jump = -1;
    int progress_untouched_jump = -1;
    int cleanup_done_label = -1;
    int pending_label = -1;
    int exit_label = -1;
#define E(...) do { if (n >= max) { errno = E2BIG; return -1; } out[n++] = __VA_ARGS__; } while (0)
#define SKIP(x) do { if (skip_n >= 24) { errno = E2BIG; return -1; } skip[skip_n++] = n; E(x); } while (0)
#define CLEANUP_SKIP(x) do { if (cleanup_skip_n >= 32) { errno = E2BIG; return -1; } cleanup_skip[cleanup_skip_n++] = n; E(x); } while (0)
    E(I_MOV64_REG(R8, R1));
    E(I_LDX_DW(R7, R8, task_arg_off));          /* child/task_struct */
    SKIP(I_JEQ_IMM(R7, 0, 0));
    E(I_STX_DW(R10, R7, -8));                   /* opaque pending-map key */

    if (task_free_mode) {
        /* BPF LSM programs cannot call probe_read_kernel. task_free's
         * argument is a verifier-typed task_struct pointer, so read the
         * BTF-resolved fields directly. The offsets are validated before
         * this program is built; a bad offset aborts seal initialization. */
        E(I_LDX_W(R0, R7, pid_off));
        E(I_STX_W(R10, R0, -16));
        E(I_LDX_W(R0, R10, -16));
        E(I_STX_W(R10, R0, -40));               /* key.pid */
        E(I_ST_W(R10, -36, 0));                 /* key.reserved */
        E(I_LDX_DW(R7, R10, -8));
        E(I_LDX_DW(R0, R7, start_time_off));
        E(I_STX_DW(R10, R0, -24));
        E(I_LDX_DW(R0, R10, -24));
        E(I_STX_DW(R10, R0, -32));              /* key.start_time */
        E(I_LD_MAP_FD_LO(R1, identity_fd));
        E(I_LD_MAP_FD_HI());
        E(I_MOV64_REG(R2, R10));
        E(I_ADD64_IMM(R2, -40));
        E(I_CALL(BPF_FUNC_map_lookup_elem));
        identity_missing_jump = n;
        E(I_JEQ_IMM(R0, 0, 0));                 /* no published identity -> failed-fork path */
        E(I_LDX_W(R9, R0, 0));                  /* exact inventory slot */
        E(I_STX_W(R10, R9, -12));

        /* Exact PID, role and start_time must still own the selected slot. */
        E(I_MOV32_IMM(R0, 0));
        E(I_ST_W(R10, -4, 0));
        E(I_LD_MAP_FD_LO(R1, inventory_fd));
        E(I_LD_MAP_FD_HI());
        E(I_MOV64_REG(R2, R10));
        E(I_ADD64_IMM(R2, -12));
        E(I_CALL(BPF_FUNC_map_lookup_elem));
        CLEANUP_SKIP(I_JEQ_IMM(R0, 0, 0));
        E(I_MOV64_REG(R6, R0));
        E(I_LDX_W(R0, R6, 0));
        E(I_LDX_W(R1, R10, -16));
        CLEANUP_SKIP(I_JNE_REG(R0, R1, 0));
        E(I_LDX_W(R0, R6, 4));
        E(I_MOV32_IMM(R1, SEAL_TASK_ROLE_WORKLOAD));
        int workload_role_jump = n;
        E(I_JEQ_REG(R0, R1, 0));
        E(I_MOV32_IMM(R1, SEAL_TASK_ROLE_SUPERVISOR));
        CLEANUP_SKIP(I_JNE_REG(R0, R1, 0));
        int valid_role_label = n;
        E(I_LDX_DW(R0, R6, 8));
        E(I_LDX_DW(R1, R10, -24));
        CLEANUP_SKIP(I_JNE_REG(R0, R1, 0));

        /* Preserve a reaper's in-flight/held progress. Only untouched or
         * already-accepted records may be retired by this final-free hook. */
        E(I_MOV32_IMM(R0, 0));
        E(I_ST_W(R10, -4, 0));
        E(I_LD_MAP_FD_LO(R1, progress_fd));
        E(I_LD_MAP_FD_HI());
        E(I_MOV64_REG(R2, R10));
        E(I_ADD64_IMM(R2, -12));
        E(I_CALL(BPF_FUNC_map_lookup_elem));
        CLEANUP_SKIP(I_JEQ_IMM(R0, 0, 0));
        E(I_LDX_W(R0, R0, 0));
        progress_untouched_jump = n;
        E(I_JEQ32_IMM(R0, SEAL_REAP_PROGRESS_UNTOUCHED, 0));
        CLEANUP_SKIP(I_JNE32_IMM(R0, SEAL_REAP_PROGRESS_ACCEPTED, 0));

        /* Reset progress before freeing the slot. If this write fails, the
         * inventory stays occupied and the reaper's prior state is preserved. */
        int progress_valid_label = n;
        E(I_MOV32_IMM(R0, 0));
        E(I_ST_W(R10, -4, 0));
        E(I_LD_MAP_FD_LO(R1, progress_fd));
        E(I_LD_MAP_FD_HI());
        E(I_MOV64_REG(R2, R10));
        E(I_ADD64_IMM(R2, -12));
        E(I_MOV64_REG(R3, R10));
        E(I_ADD64_IMM(R3, -4));
        E(I_MOV64_IMM(R4, 0));
        E(I_CALL(BPF_FUNC_map_update_elem));
        CLEANUP_SKIP(I_JNE_IMM(R0, 0, 0));

        E(I_MOV64_IMM(R0, 0));
        E(I_STX_DW(R10, R0, -64));
        E(I_STX_DW(R10, R0, -56));
        E(I_MOV32_IMM(R0, 0));
        E(I_ST_W(R10, -4, 0));
        E(I_LD_MAP_FD_LO(R1, inventory_fd));
        E(I_LD_MAP_FD_HI());
        E(I_MOV64_REG(R2, R10));
        E(I_ADD64_IMM(R2, -12));
        E(I_MOV64_REG(R3, R10));
        E(I_ADD64_IMM(R3, -64));
        E(I_MOV64_IMM(R4, 0));
        E(I_CALL(BPF_FUNC_map_update_elem));
        CLEANUP_SKIP(I_JNE_IMM(R0, 0, 0));

        E(I_LD_MAP_FD_LO(R1, identity_fd));
        E(I_LD_MAP_FD_HI());
        E(I_MOV64_REG(R2, R10));
        E(I_ADD64_IMM(R2, -40));
        E(I_CALL(BPF_FUNC_map_delete_elem));
        cleanup_done_label = n;
        E(I_MOV64_IMM(R0, 0));
        E(I_EXIT());

        pending_label = n;
        out[identity_missing_jump].off =
            (int16_t)(pending_label - identity_missing_jump - 1);
        out[progress_untouched_jump].off =
            (int16_t)(progress_valid_label - progress_untouched_jump - 1);
        out[workload_role_jump].off =
            (int16_t)(valid_role_label - workload_role_jump - 1);
        for (int i = 0; i < cleanup_skip_n; i++)
            out[cleanup_skip[i]].off =
                (int16_t)(cleanup_done_label - cleanup_skip[i] - 1);
    }

    /* No published identity means a failed fork: consume its pending slot and
     * release exactly one in-flight admission. */
    E(I_LD_MAP_FD_LO(R1, pending_fd));
    E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2, R10));
    E(I_ADD64_IMM(R2, -8));
    E(I_CALL(BPF_FUNC_map_lookup_elem));
    SKIP(I_JEQ_IMM(R0, 0, 0));
    E(I_LDX_W(R9, R0, 0));
    E(I_STX_W(R10, R9, -12));
    E(I_LD_MAP_FD_LO(R1, pending_fd));
    E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2, R10));
    E(I_ADD64_IMM(R2, -8));
    E(I_CALL(BPF_FUNC_map_delete_elem));
    SKIP(I_JNE_IMM(R0, 0, 0));                 /* only one completion wins */

    if (!task_free_mode) {
        /* wake_up_new_task fentry provides a verifier-typed task_struct
         * argument. Publish exact identity before the child is enqueued. */
        E(I_LDX_DW(R7, R10, -8));
        E(I_LDX_W(R0, R7, pid_off));
        E(I_STX_W(R10, R0, -16));
        E(I_LDX_W(R0, R10, -16));
        E(I_STX_W(R10, R0, -56));
        E(I_ST_W(R10, -52, SEAL_TASK_ROLE_WORKLOAD));
        E(I_LDX_DW(R7, R10, -8));
        E(I_LDX_DW(R0, R7, start_time_off));
        E(I_STX_DW(R10, R0, -24));
        E(I_LDX_DW(R0, R10, -24));
        E(I_STX_DW(R10, R0, -48));
        E(I_LDX_W(R0, R10, -12));
        E(I_STX_W(R10, R0, -60));
        E(I_LD_MAP_FD_LO(R1, inventory_fd));
        E(I_LD_MAP_FD_HI());
        E(I_MOV64_REG(R2, R10));
        E(I_ADD64_IMM(R2, -60));
        E(I_MOV64_REG(R3, R10));
        E(I_ADD64_IMM(R3, -56));
        E(I_MOV64_IMM(R4, 0));
        E(I_CALL(BPF_FUNC_map_update_elem));
        SKIP(I_JNE_IMM(R0, 0, 0));

        /* Publish exact PID/start_time -> inventory slot before releasing the
         * admission ticket or allowing the child to run. */
        E(I_LDX_W(R0, R10, -16));
        E(I_STX_W(R10, R0, -40));
        E(I_ST_W(R10, -36, 0));
        E(I_LDX_DW(R0, R10, -24));
        E(I_STX_DW(R10, R0, -32));
        E(I_LD_MAP_FD_LO(R1, identity_fd));
        E(I_LD_MAP_FD_HI());
        E(I_MOV64_REG(R2, R10));
        E(I_ADD64_IMM(R2, -40));
        E(I_MOV64_REG(R3, R10));
        E(I_ADD64_IMM(R3, -12));
        E(I_MOV64_IMM(R4, 0));
        E(I_CALL(BPF_FUNC_map_update_elem));
        SKIP(I_JNE_IMM(R0, 0, 0));               /* identity failure keeps admission closed */
    }

    E(I_MOV32_IMM(R0, 0));
    E(I_ST_W(R10, -4, 0));
    E(I_LD_MAP_FD_LO(R1, admission_state_fd));
    E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2, R10));
    E(I_ADD64_IMM(R2, -4));
    E(I_CALL(BPF_FUNC_map_lookup_elem));
    SKIP(I_JEQ_IMM(R0, 0, 0));
    E(I_MOV64_IMM(R1, -2));
    E(I_STX_ATOMIC_ADD_DW(R0, R1, 0));

    exit_label = n;
    E(I_MOV64_IMM(R0, 0));
    E(I_EXIT());
#undef CLEANUP_SKIP
#undef SKIP
#undef E
    for (int i = 0; i < skip_n; i++)
        out[skip[i]].off = (int16_t)(exit_label - skip[i] - 1);
    return n;
}
/* Enforce fs-verity-measured executables for tasks that carry Zero
 * TASK_STORAGE. The allow map is populated only by measured read-only FDs,
 * retains those FDs in userspace, and is frozen before sealed=1. At exec time
 * BPF additionally requires the kernel S_VERITY inode flag and exact
 * superblock device, inode, size, mode and uid metadata. */
static int build_bprm_exec_deny(struct bpf_raw_insn *out, int max,
                                int sealed_fd, int task_storage_fd,
                                int group_budget_fd, int exec_allow_fd, int exec_diag_fd,
                                int bprm_file_off, int file_inode_off,
                                int inode_sb_off, int sb_dev_off,
                                int inode_ino_off, int inode_size_off,
                                int inode_mode_off, int inode_uid_off,
                                int inode_flags_off) {
    int n = 0;
    int allow_jumps[8], allow_n = 0;
    int deny_jumps[24], deny_n = 0;
    int deny_stage = 1;
#define EMIT(...) do { if (n >= max) { errno=E2BIG; return -1; } out[n++]=__VA_ARGS__; } while (0)
#define ALLOW_JUMP(x) do { if (allow_n >= 8) { errno=E2BIG; return -1; } allow_jumps[allow_n++]=n; EMIT(x); } while (0)
#define DENY_JUMP(x) do { if (deny_n >= 24) { errno=E2BIG; return -1; } EMIT(I_ST_W(R10, -104, deny_stage++)); deny_jumps[deny_n++]=n; EMIT(x); } while (0)
    EMIT(I_MOV64_IMM(R0, 0));
    EMIT(I_ST_W(R10, -100, 0));                  /* diagnostic reserved */
    EMIT(I_STX_DW(R10, R0, -96));                 /* diagnostic actual */
    EMIT(I_STX_DW(R10, R0, -88));                 /* diagnostic expected */
    EMIT(I_MOV64_REG(R8, R1));                         /* LSM ctx */
    EMIT(I_LDX_DW(R6, R8, 0));                        /* linux_binprm */
    DENY_JUMP(I_JEQ_IMM(R6, 0, 0));

    /* Before the global seal is published, preserve ordinary startup execs. */
    EMIT(I_MOV32_IMM(R0, 0));
    EMIT(I_STX_W(R10, R0, -4));
    EMIT(I_LD_MAP_FD_LO(R1, sealed_fd));
    EMIT(I_LD_MAP_FD_HI());
    EMIT(I_MOV64_REG(R2, R10));
    EMIT(I_ADD64_IMM(R2, -4));
    EMIT(I_CALL(BPF_FUNC_map_lookup_elem));
    ALLOW_JUMP(I_JEQ_IMM(R0, 0, 0));
    EMIT(I_LDX_W(R0, R0, 0));
    ALLOW_JUMP(I_JNE_IMM(R0, 1, 0));

    /* Only tasks already enrolled in the protected TASK_STORAGE domain are
     * subject to measured-executable admission. */
    EMIT(I_CALL(BPF_FUNC_get_current_task_btf));
    EMIT(I_MOV64_REG(R2, R0));
    EMIT(I_LD_MAP_FD_LO(R1, task_storage_fd));
    EMIT(I_LD_MAP_FD_HI());
    EMIT(I_MOV64_IMM(R3, 0));
    EMIT(I_MOV64_IMM(R4, 0));
    EMIT(I_CALL(BPF_FUNC_task_storage_get));
    ALLOW_JUMP(I_JEQ_IMM(R0, 0, 0));                   /* untracked task */
    EMIT(I_MOV64_REG(R9, R0));                         /* task record */

    /* A protected supervisor/workload record must be fully live and bound
     * to the current group budget and verified lease cookie. */
    DENY_JUMP(I_JEQ_IMM(R9, 0, 0));
    EMIT(I_LDX_DW(R0, R9, 0));
    DENY_JUMP(I_JEQ_IMM(R0, 0, 0));                    /* group id */
    EMIT(I_STX_DW(R10, R0, -48));
    EMIT(I_LD_MAP_FD_LO(R1, group_budget_fd));
    EMIT(I_LD_MAP_FD_HI());
    EMIT(I_MOV64_REG(R2, R10));
    EMIT(I_ADD64_IMM(R2, -48));
    EMIT(I_CALL(BPF_FUNC_map_lookup_elem));
    DENY_JUMP(I_JEQ_IMM(R0, 0, 0));
    EMIT(I_MOV64_REG(R5, R0));                         /* group budget */
    EMIT(I_LDX_DW(R0, R9, 8));
    DENY_JUMP(I_JEQ_IMM(R0, 0, 0));                    /* generation */
    EMIT(I_LDX_DW(R1, R5, 0));
    DENY_JUMP(I_JNE_REG(R0, R1, 0));
    EMIT(I_LDX_W(R0, R9, 28));
    DENY_JUMP(I_JEQ_IMM(R0, 0, 0));                    /* policy */
    EMIT(I_LDX_W(R1, R5, 8));
    DENY_JUMP(I_JNE_REG(R0, R1, 0));
    EMIT(I_LDX_W(R0, R9, 16));
    EMIT(I_JEQ_IMM(R0, SEAL_TASK_ROLE_SUPERVISOR, 2));
    DENY_JUMP(I_JNE_IMM(R0, SEAL_TASK_ROLE_WORKLOAD, 0));
    EMIT(I_LDX_W(R0, R9, 20));
    DENY_JUMP(I_JNE_IMM(R0, SEAL_TASK_LIFECYCLE_ACTIVE, 0));
    EMIT(I_LDX_DW(R0, R9, 32));
    DENY_JUMP(I_JEQ_IMM(R0, 0, 0));                    /* owner lease cookie */

    /* Resolve bprm->file->f_inode and require a live fs-verity inode. */
    EMIT(I_LDX_DW(R7, R6, bprm_file_off));
    DENY_JUMP(I_JEQ_IMM(R7, 0, 0));
    EMIT(I_LDX_DW(R7, R7, file_inode_off));
    DENY_JUMP(I_JEQ_IMM(R7, 0, 0));                    /* inode */
    EMIT(I_LDX_W(R0, R7, inode_flags_off));
    EMIT(I_AND64_IMM(R0, 1 << 16));                     /* S_VERITY */
    DENY_JUMP(I_JEQ_IMM(R0, 0, 0));
    EMIT(I_LDX_DW(R8, R7, inode_sb_off));
    DENY_JUMP(I_JEQ_IMM(R8, 0, 0));                    /* super_block */
    EMIT(I_LDX_W(R0, R8, sb_dev_off));              /* kernel dev_t: major<<20 | minor */
    EMIT(I_MOV64_REG(R1, R0));                        /* userspace new_encode_dev() */
    EMIT(I_AND64_IMM(R1, 0xff));                       /* minor[7:0] */
    EMIT(I_MOV64_REG(R2, R0));
    EMIT(I_AND64_IMM(R2, 0x000fff00));                 /* minor[19:8] */
    EMIT(I_LSH64_IMM(R2, 12));                        /* minor[19:8] -> [31:20] */
    EMIT(I_OR64_REG(R1, R2));
    EMIT(I_RSH64_IMM(R0, 20));                         /* major */
    EMIT(I_LSH64_IMM(R0, 8));                         /* major -> [19:8] */
    EMIT(I_OR64_REG(R0, R1));                         /* new_encode_dev */
    EMIT(I_STX_DW(R10, R0, -32));                     /* userspace u64 device key */
    EMIT(I_STX_DW(R10, R0, -96));                     /* diagnostic encoded device */
    EMIT(I_LDX_DW(R0, R7, inode_ino_off));
    EMIT(I_STX_DW(R10, R0, -24));                      /* u64 inode key */
    EMIT(I_STX_DW(R10, R0, -88));                      /* diagnostic inode ino */
    EMIT(I_LD_MAP_FD_LO(R1, exec_allow_fd));
    EMIT(I_LD_MAP_FD_HI());
    EMIT(I_MOV64_REG(R2, R10));
    EMIT(I_ADD64_IMM(R2, -32));
    EMIT(I_CALL(BPF_FUNC_map_lookup_elem));
    DENY_JUMP(I_JEQ_IMM(R0, 0, 0));                    /* not enrolled */
    /* Keep the map-value pointer in a callee-saved register. The frozen
     * measurement ABI is: size@24, mode@32, uid@36. i_uid is kuid_t, whose
     * first field is its 32-bit val. These checks bind the BPF decision to
     * the same stat identity that was measured from the retained read-only
     * descriptor; fs-verity keeps the file contents immutable. */
    EMIT(I_MOV64_REG(R5, R0));                     /* measured value */
    EMIT(I_LDX_DW(R0, R7, inode_size_off));
    EMIT(I_LDX_DW(R1, R5, 24));
    EMIT(I_STX_DW(R10, R0, -96));
    EMIT(I_STX_DW(R10, R1, -88));
    DENY_JUMP(I_JNE_REG(R0, R1, 0));               /* size */
    EMIT(I_LDX_H(R0, R7, inode_mode_off));
    EMIT(I_LDX_W(R1, R5, 32));
    EMIT(I_STX_DW(R10, R0, -96));
    EMIT(I_STX_DW(R10, R1, -88));
    DENY_JUMP(I_JNE_REG(R0, R1, 0));               /* mode */
    EMIT(I_LDX_W(R0, R7, inode_uid_off));
    EMIT(I_LDX_W(R1, R5, 36));
    EMIT(I_STX_DW(R10, R0, -96));
    EMIT(I_STX_DW(R10, R1, -88));
    DENY_JUMP(I_JNE_REG(R0, R1, 0));               /* uid */
    int allow_label = n;
    EMIT(I_MOV64_IMM(R0, 0));
    EMIT(I_EXIT());
    int deny_label = n;
    /* Record the last failing condition for disposable-guest diagnosis. */
    EMIT(I_MOV32_IMM(R0, 0));
    EMIT(I_STX_W(R10, R0, -4));
    EMIT(I_LD_MAP_FD_LO(R1, exec_diag_fd));
    EMIT(I_LD_MAP_FD_HI());
    EMIT(I_MOV64_REG(R2, R10));
    EMIT(I_ADD64_IMM(R2, -4));
    EMIT(I_MOV64_REG(R3, R10));
    EMIT(I_ADD64_IMM(R3, -104));
    EMIT(I_MOV64_IMM(R4, 0));
    EMIT(I_CALL(2)); /* BPF_FUNC_map_update_elem */
    EMIT(I_MOV64_IMM(R0, -EPERM));
    EMIT(I_EXIT());
#undef DENY_JUMP
#undef ALLOW_JUMP
#undef EMIT
    for (int i = 0; i < allow_n; i++)
        out[allow_jumps[i]].off = (int16_t)(allow_label - allow_jumps[i] - 1);
    for (int i = 0; i < deny_n; i++)
        out[deny_jumps[i]].off = (int16_t)(deny_label - deny_jumps[i] - 1);
    return n;
}

static int build_task_guard(struct bpf_raw_insn *out, int max,
                            int sealed_fd, int pids_fd, int owner_fd,
                            int task_storage_fd, int tgid_off, int deny_errno) {
    int n=0;
    if(max<48 || task_storage_fd<0) return -1;
    int sealed_null,sealed_off,self_jump,storage_null,storage_protected;
    int owner_null,owner_target,pid_null;
#define E(...) do { if(n>=max){errno=E2BIG;return -1;} out[n++]=__VA_ARGS__; } while(0)
    E(I_LDX_DW(R6,R1,0));
    E(I_MOV32_IMM(R0,0)); E(I_STX_W(R10,R0,-4));
    E(I_LD_MAP_FD_LO(R1,sealed_fd)); E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2,R10)); E(I_ADD64_IMM(R2,-4));
    E(I_CALL(BPF_FUNC_map_lookup_elem));
    sealed_null=n; E(I_JEQ_IMM(R0,0,0));
    E(I_LDX_W(R0,R0,0));
    sealed_off=n; E(I_JNE_IMM(R0,1,0));
    E(I_LDX_W(R7,R6,(int16_t)tgid_off));
    E(I_CALL(BPF_FUNC_get_current_pid_tgid));
    E(I_RSH64_IMM(R0,32)); E(I_MOV64_REG(R8,R0));
    self_jump=n; E(I_JEQ_REG(R8,R7,0));

    E(I_LD_MAP_FD_LO(R1,task_storage_fd)); E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2,R6)); E(I_MOV64_IMM(R3,0)); E(I_MOV64_IMM(R4,0));
    E(I_CALL(BPF_FUNC_task_storage_get));
    storage_null=n; E(I_JEQ_IMM(R0,0,0));
    storage_protected=n; E(I_JA(0));

    int owner_check=n;
    E(I_MOV32_IMM(R0,0)); E(I_STX_W(R10,R0,-4));
    E(I_LD_MAP_FD_LO(R1,owner_fd)); E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2,R10)); E(I_ADD64_IMM(R2,-4));
    E(I_CALL(BPF_FUNC_map_lookup_elem));
    owner_null=n; E(I_JEQ_IMM(R0,0,0));
    E(I_LDX_W(R0,R0,0));
    owner_target=n; E(I_JEQ_REG(R0,R7,0));
    E(I_STX_W(R10,R7,-8));
    E(I_LD_MAP_FD_LO(R1,pids_fd)); E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2,R10)); E(I_ADD64_IMM(R2,-8));
    E(I_CALL(BPF_FUNC_map_lookup_elem));
    pid_null=n; E(I_JEQ_IMM(R0,0,0));
    int deny=n; E(I_MOV64_IMM(R0,deny_errno)); E(I_EXIT());
    int allow=n; E(I_MOV64_IMM(R0,0)); E(I_EXIT());
#undef E
    out[sealed_null].off=(int16_t)(allow-sealed_null-1);
    out[sealed_off].off=(int16_t)(allow-sealed_off-1);
    out[self_jump].off=(int16_t)(allow-self_jump-1);
    out[storage_null].off=(int16_t)(owner_check-storage_null-1);
    out[storage_protected].off=(int16_t)(deny-storage_protected-1);
    out[owner_null].off=(int16_t)(deny-owner_null-1);
    out[owner_target].off=(int16_t)(deny-owner_target-1);
    out[pid_null].off=(int16_t)(allow-pid_null-1);
    return n;
}

static int build_ptrace_prog(struct bpf_raw_insn *out, int max,
                              int sealed_fd, int pids_fd, int owner_fd,
                              int task_storage_fd, int tgid_off) {
    return build_task_guard(out, max, sealed_fd, pids_fd, owner_fd,
                            task_storage_fd, tgid_off, -EPERM);
}

/* task_kill is stricter than ordinary task inspection. The original owner
 * and the separately enrolled Guardian may send SIGTERM/SIGKILL to a
 * protected target. Guardian authority is task-bound and reaper-only: its
 * current TASK_STORAGE record must carry the GUARDIAN role, active lifecycle,
 * zero spawn permit and no inventory slot. */
static int build_kill_prog(struct bpf_raw_insn *out, int max,
                           int sealed_fd, int pids_fd, int owner_fd,
                           int task_storage_fd, int owner_tid_fd, int tgid_off) {
    int n = 0;
    int sealed_null, sealed_off, self_jump, owner_null, owner_target;
    int pids_null, storage_lookup, storage_null, owner_tid_null, owner_match;
    int guardian_target_jump, guardian_storage_null, guardian_role, guardian_lifecycle;
    int guardian_spawn, guardian_inventory, guardian_signal_jump;
    int guardian_group_match, guardian_group_deny;
    int guardian_generation_match, guardian_generation_deny;
    int guardian_policy_match, guardian_policy_deny;
    int sigkill, sigterm, deny_label, signal_label, allow_label;
#define E(...) do { if (n >= max) { errno = E2BIG; return -1; } out[n++] = __VA_ARGS__; } while (0)
    if (max < 80 || task_storage_fd < 0) { errno = E2BIG; return -1; }
    E(I_LDX_DW(R6,R1,0));                    /* target task_struct */
    E(I_LDX_W(R9,R1,16));                    /* signal */
    E(I_MOV32_IMM(R0,0)); E(I_STX_W(R10,R0,-4));
    E(I_LD_MAP_FD_LO(R1,sealed_fd)); E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2,R10)); E(I_ADD64_IMM(R2,-4));
    E(I_CALL(BPF_FUNC_map_lookup_elem));
    sealed_null=n; E(I_JEQ_IMM(R0,0,0));
    E(I_LDX_W(R0,R0,0));
    sealed_off=n; E(I_JNE_IMM(R0,1,0));
    E(I_LDX_W(R7,R6,(int16_t)tgid_off));
    E(I_CALL(BPF_FUNC_get_current_pid_tgid));
    E(I_RSH64_IMM(R0,32)); E(I_MOV64_REG(R8,R0));
    self_jump=n; E(I_JEQ_REG(R8,R7,0));

    E(I_MOV32_IMM(R0,0)); E(I_STX_W(R10,R0,-4));
    E(I_LD_MAP_FD_LO(R1,owner_fd)); E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2,R10)); E(I_ADD64_IMM(R2,-4));
    E(I_CALL(BPF_FUNC_map_lookup_elem));
    owner_null=n; E(I_JEQ_IMM(R0,0,0));
    E(I_LDX_W(R0,R0,0));
    owner_target=n; E(I_JEQ_REG(R0,R7,0));

    E(I_STX_W(R10,R7,-8));
    E(I_LD_MAP_FD_LO(R1,pids_fd)); E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2,R10)); E(I_ADD64_IMM(R2,-8));
    E(I_CALL(BPF_FUNC_map_lookup_elem));
    /* Direct protected PIDs (supervisors/Guardians) and dynamically
     * admitted descendants share this signal boundary. Descendant workloads
     * are TASK_STORAGE-enrolled but are deliberately absent from pids_fd;
     * a pids-map miss must therefore continue into the private task record,
     * not bypass the owner/Guardian signal policy. */
    pids_null=n; E(I_JEQ_IMM(R0,0,0));
    storage_lookup=n;
    E(I_LD_MAP_FD_LO(R1,task_storage_fd)); E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2,R6)); E(I_MOV64_IMM(R3,0)); E(I_MOV64_IMM(R4,0));
    E(I_CALL(BPF_FUNC_task_storage_get));
    storage_null=n; E(I_JEQ_IMM(R0,0,0));
    /* A Guardian is a non-terminable system component after ARM. Even the
     * broker owner cannot signal it; guardian failover must be peer-driven. */
    E(I_MOV64_REG(R5,R0));
    E(I_LDX_W(R0,R5,16));                   /* target TASK_STORAGE role */
    guardian_target_jump=n; E(I_JEQ_IMM(R0,SEAL_TASK_ROLE_GUARDIAN,0));

    E(I_CALL(BPF_FUNC_get_current_pid_tgid));
    E(I_MOV64_REG(R8,R0));                  /* exact owner pid_tgid */
    E(I_MOV32_IMM(R0,0)); E(I_STX_W(R10,R0,-4));
    E(I_LD_MAP_FD_LO(R1,owner_tid_fd)); E(I_LD_MAP_FD_HI());
    E(I_MOV64_REG(R2,R10)); E(I_ADD64_IMM(R2,-4));
    E(I_CALL(BPF_FUNC_map_lookup_elem));
    owner_tid_null=n; E(I_JEQ_IMM(R0,0,0));
    E(I_LDX_DW(R0,R0,0));
    owner_match=n; E(I_JEQ_REG(R0,R8,0));

    /* Non-owner path: prove the caller is the registered Guardian task. */
    E(I_CALL(BPF_FUNC_get_current_task_btf));
    E(I_MOV64_REG(R2,R0));
    E(I_LD_MAP_FD_LO(R1,task_storage_fd)); E(I_LD_MAP_FD_HI());
    E(I_MOV64_IMM(R3,0)); E(I_MOV64_IMM(R4,0));
    E(I_CALL(BPF_FUNC_task_storage_get));
    guardian_storage_null=n; E(I_JEQ_IMM(R0,0,0));
    E(I_MOV64_REG(R8,R0));
    E(I_LDX_W(R0,R8,16));                   /* task role */
    guardian_role=n; E(I_JNE_IMM(R0,SEAL_TASK_ROLE_GUARDIAN,0));
    E(I_LDX_W(R0,R8,20));                   /* lifecycle */
    guardian_lifecycle=n; E(I_JNE_IMM(R0,SEAL_TASK_LIFECYCLE_ACTIVE,0));
    E(I_LDX_W(R0,R8,24));                   /* spawn permit */
    guardian_spawn=n; E(I_JNE_IMM(R0,0,0));
    E(I_LDX_W(R0,R8,48));                   /* not in kill inventory */
    guardian_inventory=n; E(I_JNE_IMM(R0,-1,0));
    E(I_LDX_DW(R0,R5,0));                   /* target group ID */
    E(I_LDX_DW(R1,R8,0));                   /* Guardian group ID */
    guardian_group_match=n; E(I_JEQ_REG(R0,R1,0));
    guardian_group_deny=n; E(I_JA(0));
    E(I_LDX_DW(R0,R5,8));                   /* target generation */
    E(I_LDX_DW(R1,R8,8));                   /* Guardian generation */
    guardian_generation_match=n; E(I_JEQ_REG(R0,R1,0));
    guardian_generation_deny=n; E(I_JA(0));
    E(I_LDX_W(R0,R5,28));                   /* target policy */
    E(I_LDX_W(R1,R8,28));                   /* Guardian policy */
    guardian_policy_match=n; E(I_JEQ_REG(R0,R1,0));
    guardian_policy_deny=n; E(I_JA(0));
    guardian_signal_jump=n; E(I_JA(0));

    deny_label=n;
    E(I_MOV64_IMM(R0,-EPERM)); E(I_EXIT());
    signal_label=n;
    sigkill=n; E(I_JEQ_IMM(R9,9,0));
    sigterm=n; E(I_JEQ_IMM(R9,15,0));
    E(I_JA(0));                             /* unsupported signal -> deny */
    allow_label=n;
    E(I_MOV64_IMM(R0,0)); E(I_EXIT());
#undef E

    out[sealed_null].off=(int16_t)(allow_label-sealed_null-1);
    out[sealed_off].off=(int16_t)(allow_label-sealed_off-1);
    out[self_jump].off=(int16_t)(allow_label-self_jump-1);
    out[owner_null].off=(int16_t)(deny_label-owner_null-1);
    out[owner_target].off=(int16_t)(deny_label-owner_target-1);
    out[pids_null].off=(int16_t)(storage_lookup-pids_null-1);
    out[storage_null].off=(int16_t)(allow_label-storage_null-1);
    out[guardian_target_jump].off=(int16_t)(deny_label-guardian_target_jump-1);
    out[owner_tid_null].off=(int16_t)(deny_label-owner_tid_null-1);
    out[owner_match].off=(int16_t)(signal_label-owner_match-1);
    out[guardian_storage_null].off=(int16_t)(deny_label-guardian_storage_null-1);
    out[guardian_role].off=(int16_t)(deny_label-guardian_role-1);
    out[guardian_lifecycle].off=(int16_t)(deny_label-guardian_lifecycle-1);
    out[guardian_spawn].off=(int16_t)(deny_label-guardian_spawn-1);
    out[guardian_inventory].off=(int16_t)(deny_label-guardian_inventory-1);
    out[guardian_group_match].off=1; /* equal => skip mismatch deny jump */
    out[guardian_group_deny].off=(int16_t)(deny_label-guardian_group_deny-1);
    out[guardian_generation_match].off=1;
    out[guardian_generation_deny].off=(int16_t)(deny_label-guardian_generation_deny-1);
    out[guardian_policy_match].off=1;
    out[guardian_policy_deny].off=(int16_t)(deny_label-guardian_policy_deny-1);
    out[guardian_signal_jump].off=(int16_t)(signal_label-guardian_signal_jump-1);
    out[sigkill].off=(int16_t)(allow_label-sigkill-1);
    out[sigterm].off=(int16_t)(allow_label-sigterm-1);
    /* SIGKILL/SIGTERM are the only admitted signals for protected targets. */
    out[signal_label+2].off=(int16_t)(deny_label-(signal_label+2)-1);
    return n;
}

/* Return -EPERM once the sealed flag is 1, else 0.
 * Insn 7 jumps to 12, insn 9 jumps to 12. Do not insert between them. */
static int build_sealed_deny(struct bpf_raw_insn *out, int max, int sealed_fd) {
    int n = 0;
    if (max < 14) return -1;
    out[n++] = I_MOV32_IMM(R0, 0);
    out[n++] = I_STX_W(R10, R0, -4);
    out[n++] = I_LD_MAP_FD_LO(R1, sealed_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -4);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 4);  /* NULL map value → allow at 12 */
    out[n++] = I_LDX_W(R0, R0, 0);
    out[n++] = I_JNE_IMM(R0, 1, 2);  /* not sealed → allow at 12 */
    out[n++] = I_MOV64_IMM(R0, -1);
    out[n++] = I_EXIT();
    out[n++] = I_MOV64_IMM(R0, 0);
    out[n++] = I_EXIT();
    return n;
}

/* Mutation/link commands stay denied. Ordinary read-only BPF commands
 * remain exact-owner-only. The single-thread Guardian may use only MAP_LOOKUP
 * and ITER_CREATE, and only when key 1 in the frozen owner-identity map
 * matches the complete current pid_tgid. A second slot is reserved for failover. */
static int build_bpf_cmd_deny(struct bpf_raw_insn *out, int max,
                              int sealed_fd, int owner_tid_fd,
                              int task_storage_fd) {
    int n = 0;
    int owner_missing_jump, owner_match_jump;
    int guardian_lookup_jump, guardian_iter_jump, guardian_deny_jump;
    int guardian_missing_jump, guardian_match_jump;
    int guardian2_missing_jump, guardian2_match_jump;
    int deny_label, unsealed_allow_label, owner_check_label;
    int guardian_check_label, guardian2_check_label, allow_label;
    (void)task_storage_fd; /* the companion task_kill hook checks Guardian TASK_STORAGE */
    if (!out || max < 64) { errno = E2BIG; return -1; }
#define C(x) do { if (n >= max) { errno = E2BIG; return -1; } out[n++] = (x); } while (0)
    C(I_LDX_W(R6, R1, 0));                     /* command */
    C(I_MOV32_IMM(R0, 0));
    C(I_STX_W(R10, R0, -4));
    C(I_LD_MAP_FD_LO(R1, sealed_fd));
    C(I_LD_MAP_FD_HI());
    C(I_MOV64_REG(R2, R10));
    C(I_ADD64_IMM(R2, -4));
    C(I_CALL(BPF_FUNC_map_lookup_elem));
    C(I_JEQ_IMM(R0, 0, 0));
    C(I_LDX_W(R0, R0, 0));
    C(I_JNE_IMM(R0, 1, 0));
    C(I_JEQ_IMM(R6, 34, 0));                   /* BPF_LINK_DETACH */
    C(I_JEQ_IMM(R6, 29, 0));                   /* BPF_LINK_UPDATE */
    C(I_JEQ_IMM(R6, 28, 0));                   /* BPF_LINK_CREATE */
    C(I_JEQ_IMM(R6, 9, 0));                    /* BPF_PROG_DETACH */
    C(I_JEQ_IMM(R6, 5, 0));                    /* BPF_PROG_LOAD */
    C(I_JEQ_IMM(R6, 2, 0));                    /* BPF_MAP_UPDATE_ELEM */
    C(I_JEQ_IMM(R6, 3, 0));                    /* BPF_MAP_DELETE_ELEM */
    C(I_JEQ_IMM(R6, 8, 0));                    /* BPF_PROG_ATTACH */
    C(I_JEQ_IMM(R6, 1, 0));                    /* MAP_LOOKUP -> owner/Guardian */
    C(I_JEQ_IMM(R6, 4, 0));                    /* MAP_GET_NEXT_KEY -> owner */
    C(I_JEQ_IMM(R6, 7, 0));                    /* OBJ_GET -> owner */
    C(I_JEQ_IMM(R6, 11, 0));                   /* PROG_GET_NEXT_ID -> owner */
    C(I_JEQ_IMM(R6, 12, 0));                   /* MAP_GET_NEXT_ID -> owner */
    C(I_JEQ_IMM(R6, 13, 0));                   /* PROG_GET_FD_BY_ID -> owner */
    C(I_JEQ_IMM(R6, 14, 0));                   /* MAP_GET_FD_BY_ID -> owner */
    C(I_JEQ_IMM(R6, 15, 0));                   /* OBJ_GET_INFO -> owner */
    C(I_JEQ_IMM(R6, 19, 0));                   /* BTF_GET_FD_BY_ID -> owner */
    C(I_JEQ_IMM(R6, 23, 0));                   /* BTF_GET_NEXT_ID -> owner */
    C(I_JEQ_IMM(R6, 30, 0));                   /* LINK_GET_FD_BY_ID -> owner */
    C(I_JEQ_IMM(R6, 31, 0));                   /* LINK_GET_NEXT_ID -> owner */
    C(I_JA(0));                                /* ITER_CREATE/default -> owner */

    unsealed_allow_label = n;
    C(I_MOV64_IMM(R0, 0));
    C(I_EXIT());

    owner_check_label = n;
    C(I_CALL(BPF_FUNC_get_current_pid_tgid));
    C(I_MOV64_REG(R7, R0));
    C(I_MOV32_IMM(R0, 0));
    C(I_STX_W(R10, R0, -4));                   /* key 0: broker owner */
    C(I_LD_MAP_FD_LO(R1, owner_tid_fd));
    C(I_LD_MAP_FD_HI());
    C(I_MOV64_REG(R2, R10));
    C(I_ADD64_IMM(R2, -4));
    C(I_CALL(BPF_FUNC_map_lookup_elem));
    owner_missing_jump = n;
    C(I_JEQ_IMM(R0, 0, 0));
    C(I_LDX_DW(R0, R0, 0));
    owner_match_jump = n;
    C(I_JEQ_REG(R0, R7, 0));

    guardian_lookup_jump = n;
    C(I_JEQ_IMM(R6, 1, 0));                   /* only MAP_LOOKUP */
    guardian_iter_jump = n;
    C(I_JEQ_IMM(R6, 33, 0));                  /* or ITER_CREATE */
    guardian_deny_jump = n;
    C(I_JA(0));                               /* no Guardian authority for other commands */

    guardian_check_label = n;
    C(I_MOV32_IMM(R0, 1));
    C(I_STX_W(R10, R0, -4));                  /* key 1: Guardian exact pid_tgid */
    C(I_LD_MAP_FD_LO(R1, owner_tid_fd));
    C(I_LD_MAP_FD_HI());
    C(I_MOV64_REG(R2, R10));
    C(I_ADD64_IMM(R2, -4));
    C(I_CALL(BPF_FUNC_map_lookup_elem));
    guardian_missing_jump = n;
    C(I_JEQ_IMM(R0, 0, 0));
    C(I_LDX_DW(R0, R0, 0));
    guardian_match_jump = n;
    C(I_JEQ_REG(R0, R7, 0));

    guardian2_check_label = n;
    C(I_MOV32_IMM(R0, 2));
    C(I_STX_W(R10, R0, -4));                  /* key 2: standby Guardian */
    C(I_LD_MAP_FD_LO(R1, owner_tid_fd));
    C(I_LD_MAP_FD_HI());
    C(I_MOV64_REG(R2, R10));
    C(I_ADD64_IMM(R2, -4));
    C(I_CALL(BPF_FUNC_map_lookup_elem));
    guardian2_missing_jump = n;
    C(I_JEQ_IMM(R0, 0, 0));
    C(I_LDX_DW(R0, R0, 0));
    guardian2_match_jump = n;
    C(I_JEQ_REG(R0, R7, 0));

    deny_label = n;
    C(I_MOV64_IMM(R0, -1));
    C(I_EXIT());
    allow_label = n;
    C(I_MOV64_IMM(R0, 0));
    C(I_EXIT());

    /* Rewrite only actual branch instructions. */
    out[8].off = (int16_t)(unsealed_allow_label - 8 - 1);
    out[10].off = (int16_t)(unsealed_allow_label - 10 - 1);
    for (int i = 11; i <= 18; i++)
        out[i].off = (int16_t)(deny_label - i - 1);
    for (int i = 19; i <= 30; i++)
        out[i].off = (int16_t)(owner_check_label - i - 1);
    out[31].off = (int16_t)(owner_check_label - 31 - 1);
    out[owner_missing_jump].off = (int16_t)(guardian_lookup_jump - owner_missing_jump - 1);
    out[owner_match_jump].off = (int16_t)(allow_label - owner_match_jump - 1);
    out[guardian_lookup_jump].off = (int16_t)(guardian_check_label - guardian_lookup_jump - 1);
    out[guardian_iter_jump].off = (int16_t)(guardian_check_label - guardian_iter_jump - 1);
    out[guardian_deny_jump].off = (int16_t)(deny_label - guardian_deny_jump - 1);
    out[guardian_missing_jump].off = (int16_t)(guardian2_check_label - guardian_missing_jump - 1);
    out[guardian_match_jump].off = (int16_t)(allow_label - guardian_match_jump - 1);
    out[guardian2_missing_jump].off = (int16_t)(deny_label - guardian2_missing_jump - 1);
    out[guardian2_match_jump].off = (int16_t)(allow_label - guardian2_match_jump - 1);
    for (int i = 0; i < n; i++) {
        uint8_t code = out[i].code;
        if (code == 0x05 || code == 0x15 || code == 0x1d ||
            code == 0x55 || code == 0x5d) {
            int target = i + 1 + out[i].off;
            if (target < 0 || target >= n) { errno = EINVAL; return -1; }
        }
    }
    (void)owner_check_label;
#undef C
    return n;
}
/* Once sealed, only the owner tgid may walk bpffs. Other filesystems
 * are untouched, so a fresh root process can still exec and can still
 * be measured. Allow is insn 29. Deny is insn 27. */
static int build_bpffs_hide(struct bpf_raw_insn *out, int max,
                            int sealed_fd, int owner_fd,
                            int sb_off, int magic_off) {
    int n = 0;
    if (max < 31 || sb_off < 0 || sb_off > 32767 || magic_off < 0 || magic_off > 32767)
        return -1;
    out[n++] = I_LDX_DW(R6, R1, 0);
    out[n++] = I_MOV32_IMM(R0, 0);
    out[n++] = I_STX_W(R10, R0, -4);
    out[n++] = I_LD_MAP_FD_LO(R1, sealed_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -4);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 20);             /* 8 → 29 */
    out[n++] = I_LDX_W(R0, R0, 0);
    out[n++] = I_JNE_IMM(R0, 1, 18);             /* 10 → 29 */
    out[n++] = I_LDX_DW(R7, R6, (int16_t)sb_off);
    out[n++] = I_LDX_W(R7, R7, (int16_t)magic_off);
    out[n++] = I_JNE32_IMM(R7, BPF_FS_MAGIC, 15); /* 13 → 29 */
    out[n++] = I_CALL(BPF_FUNC_get_current_pid_tgid);
    out[n++] = I_RSH64_IMM(R0, 32);
    out[n++] = I_MOV64_REG(R6, R0);
    out[n++] = I_MOV32_IMM(R0, 0);
    out[n++] = I_STX_W(R10, R0, -4);
    out[n++] = I_LD_MAP_FD_LO(R1, owner_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -4);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 2);              /* 24 → 27 */
    out[n++] = I_LDX_W(R0, R0, 0);
    out[n++] = I_JEQ_REG(R0, R6, 2);             /* 26 → 29 */
    out[n++] = I_MOV64_IMM(R0, -1);              /* 27 */
    out[n++] = I_EXIT();
    out[n++] = I_MOV64_IMM(R0, 0);               /* 29 */
    out[n++] = I_EXIT();
    return n;
}

/* Read and getdents of an already-open proc or bpffs file.
 * /proc/cmdline stays readable so a post-seal observer can still see
 * the disposable-boot flag. Every other proc file and all of bpffs is
 * owner-only. Pipes stay usable. */
static int build_file_revoke(struct bpf_raw_insn *out, int max,
                             int sealed_fd, int owner_fd,
                             int inode_off, int sb_off, int magic_off,
                             int inode_ino_off, uint64_t proc_cmdline_ino) {
    int n = 0;
    if (max < 44 || inode_off < 0 || sb_off < 0 || magic_off < 0 ||
        inode_ino_off < 0 || inode_off > 32767 || sb_off > 32767 ||
        magic_off > 32767 || inode_ino_off > 32767 || proc_cmdline_ino == 0)
        return -1;
    out[n++] = I_LDX_DW(R6, R1, 0);                     /* 0 file */
    out[n++] = I_MOV32_IMM(R0, 0);                      /* 1 */
    out[n++] = I_STX_W(R10, R0, -4);                    /* 2 */
    out[n++] = I_LD_MAP_FD_LO(R1, sealed_fd);           /* 3 */
    out[n++] = I_LD_MAP_FD_HI();                        /* 4 */
    out[n++] = I_MOV64_REG(R2, R10);                    /* 5 */
    out[n++] = I_ADD64_IMM(R2, -4);                     /* 6 */
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);        /* 7 */
    out[n++] = I_JEQ_IMM(R0, 0, 30);                    /* 8 -> allow 39 */
    out[n++] = I_LDX_W(R0, R0, 0);                      /* 9 */
    out[n++] = I_JNE_IMM(R0, 1, 28);                    /* 10 -> allow 39 */
    out[n++] = I_LDX_DW(R7, R6, (int16_t)inode_off);    /* 11 inode */
    out[n++] = I_MOV64_REG(R9, R7);                     /* 12 retain trusted inode */
    out[n++] = I_LDX_DW(R7, R7, (int16_t)sb_off);       /* 13 superblock */
    out[n++] = I_LDX_W(R7, R7, (int16_t)magic_off);     /* 14 magic */
    out[n++] = I_JEQ32_IMM(R7, 0x9fa0, 2);              /* 15 proc -> 18 */
    out[n++] = I_JEQ32_IMM(R7, BPF_FS_MAGIC, 7);        /* 16 bpffs -> 24 */
    out[n++] = I_JA(21);                                /* 17 other fs -> allow 39 */
    out[n++] = I_LDX_DW(R0, R9, (int16_t)inode_ino_off);/* 18 proc inode */
    out[n++] = I_MOV32_IMM(R1, (int32_t)(uint32_t)proc_cmdline_ino); /* 19 low */
    out[n++] = I_MOV32_IMM(R2, (int32_t)(uint32_t)(proc_cmdline_ino >> 32)); /* 20 high */
    out[n++] = I_LSH64_IMM(R2, 32);                     /* 21 */
    out[n++] = I_OR64_REG(R1, R2);                      /* 22 */
    out[n++] = I_JEQ_REG(R0, R1, 15);                   /* 23 cmdline -> allow 39 */
    out[n++] = I_CALL(BPF_FUNC_get_current_pid_tgid);   /* 24 */
    out[n++] = I_RSH64_IMM(R0, 32);                     /* 25 */
    out[n++] = I_MOV64_REG(R6, R0);                     /* 26 */
    out[n++] = I_MOV32_IMM(R0, 0);                      /* 27 */
    out[n++] = I_STX_W(R10, R0, -4);                    /* 28 */
    out[n++] = I_LD_MAP_FD_LO(R1, owner_fd);            /* 29 */
    out[n++] = I_LD_MAP_FD_HI();                        /* 30 */
    out[n++] = I_MOV64_REG(R2, R10);                    /* 31 */
    out[n++] = I_ADD64_IMM(R2, -4);                     /* 32 */
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);        /* 33 */
    out[n++] = I_JEQ_IMM(R0, 0, 2);                     /* 34 -> deny 37 */
    out[n++] = I_LDX_W(R0, R0, 0);                      /* 35 */
    out[n++] = I_JEQ_REG(R0, R6, 2);                    /* 36 -> allow 39 */
    out[n++] = I_MOV64_IMM(R0, -1);                     /* 37 */
    out[n++] = I_EXIT();                                /* 38 */
    out[n++] = I_MOV64_IMM(R0, 0);                      /* 39 */
    out[n++] = I_EXIT();                                /* 40 */
    return n;
}

/* inode_getattr receives a struct path. Keep BPF filesystem metadata hidden
 * from non-owner tasks, but do not suppress ordinary filesystem fstat: the
 * measured FS-verity workload launcher must stat its already-open app inode.
 * A missing path/dentry/inode/superblock fails closed. */
static int build_getattr_deny(struct bpf_raw_insn *out, int max,
                              int sealed_fd, int owner_fd,
                              int path_dentry_off, int dentry_inode_off,
                              int inode_sb_off, int magic_off) {
    int n = 0;
    if (max < 48 || path_dentry_off < 0 || dentry_inode_off < 0 ||
        inode_sb_off < 0 || magic_off < 0 || path_dentry_off > 32767 ||
        dentry_inode_off > 32767 || inode_sb_off > 32767 || magic_off > 32767)
        return -1;
    out[n++] = I_LDX_DW(R6, R1, 0);                       /* 0 path arg */
    out[n++] = I_LDX_DW(R7, R6, (int16_t)path_dentry_off);/* 1 dentry */
    out[n++] = I_JEQ_IMM(R7, 0, 29);                      /* 2 -> deny 32 */
    out[n++] = I_LDX_DW(R7, R7, (int16_t)dentry_inode_off);/* 3 inode */
    out[n++] = I_JEQ_IMM(R7, 0, 27);                      /* 4 -> deny 32 */
    out[n++] = I_LDX_DW(R8, R7, (int16_t)inode_sb_off);   /* 5 superblock */
    out[n++] = I_JEQ_IMM(R8, 0, 25);                      /* 6 -> deny 32 */
    out[n++] = I_LDX_W(R8, R8, (int16_t)magic_off);       /* 7 magic */
    out[n++] = I_JNE32_IMM(R8, BPF_FS_MAGIC, 25);         /* 8 other fs -> allow 34 */
    out[n++] = I_MOV32_IMM(R0, 0);                        /* 9 */
    out[n++] = I_STX_W(R10, R0, -4);                      /* 10 */
    out[n++] = I_LD_MAP_FD_LO(R1, sealed_fd);             /* 11 */
    out[n++] = I_LD_MAP_FD_HI();                          /* 12 */
    out[n++] = I_MOV64_REG(R2, R10);                      /* 13 */
    out[n++] = I_ADD64_IMM(R2, -4);                       /* 14 */
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);          /* 15 */
    out[n++] = I_JEQ_IMM(R0, 0, 17);                      /* 16 -> allow 34 */
    out[n++] = I_LDX_W(R0, R0, 0);                        /* 17 */
    out[n++] = I_JNE_IMM(R0, 1, 15);                      /* 18 -> allow 34 */
    out[n++] = I_CALL(BPF_FUNC_get_current_pid_tgid);     /* 19 */
    out[n++] = I_RSH64_IMM(R0, 32);                       /* 20 tgid */
    out[n++] = I_MOV64_REG(R9, R0);                       /* 21 */
    out[n++] = I_MOV32_IMM(R0, 0);                        /* 22 */
    out[n++] = I_STX_W(R10, R0, -4);                      /* 23 */
    out[n++] = I_LD_MAP_FD_LO(R1, owner_fd);              /* 24 */
    out[n++] = I_LD_MAP_FD_HI();                          /* 25 */
    out[n++] = I_MOV64_REG(R2, R10);                      /* 26 */
    out[n++] = I_ADD64_IMM(R2, -4);                       /* 27 */
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);          /* 28 */
    out[n++] = I_JEQ_IMM(R0, 0, 2);                       /* 29 -> deny 32 */
    out[n++] = I_LDX_W(R0, R0, 0);                        /* 30 */
    out[n++] = I_JEQ_REG(R0, R9, 2);                       /* 31 -> allow 34 */
    out[n++] = I_MOV64_IMM(R0, -1);                       /* 32 deny */
    out[n++] = I_EXIT();                                  /* 33 */
    out[n++] = I_MOV64_IMM(R0, 0);                        /* 34 allow */
    out[n++] = I_EXIT();                                  /* 35 */
    return n;
}

/* ---- Public API ---- */

int arcum_seal_available(void) {
    return access("/sys/kernel/btf/vmlinux", R_OK) == 0;
}

/* Capability check only. Load a two-instruction LSM program against a real
 * hook and close it. Do not link it. A load with attach type 0 and no BTF
 * id is rejected on every kernel that has BPF LSM, so it cannot be the probe. */
static int remember_link(int fd, const char *pin_name) {
    if (fd < 0 || g_nowned >= SEAL_LINK_MAX) {
        errno = EINVAL;
        return -1;
    }
    g_owned_links[g_nowned] = fd;
    g_owned_pin[g_nowned] = pin_name;
    g_nowned++;
    return 0;
}

static int attach_sealed_hook(int btf_id, const char *name, const char *pin, int bpf_cmd) {
    struct bpf_raw_insn ins[96];
    int n = bpf_cmd ? build_bpf_cmd_deny(ins, 96, g_sealed_fd, g_owner_tid_fd,
                                          g_task_storage_fd)
                    : build_sealed_deny(ins, 64, g_sealed_fd);
    if (n < 0) return -1;
    int prog = bpf_prog_load_lsm(ins, n, btf_id, name, 1);
    if (prog < 0) return -1;
    int link = bpf_link_create(prog, 0, BPF_LSM_MAC);
    int err = errno;
    close(prog);
    if (link < 0) {
        errno = err;
        fprintf(stderr, "arcum-seal: link %s: %s\n", name, strerror(errno));
        return -1;
    }
    if (remember_link(link, pin) != 0) {
        close(link);
        return -1;
    }
    return 0;
}

static int ensure_bpffs(void) {
    struct statfs fs;
    if (statfs("/sys/fs/bpf", &fs) == 0 && fs.f_type == (long)BPF_FS_MAGIC)
        return 0;
    if (mkdir("/sys", 0755) != 0 && errno != EEXIST) return -1;
    if (mkdir("/sys/fs", 0755) != 0 && errno != EEXIST) return -1;
    if (mkdir("/sys/fs/bpf", 0755) != 0 && errno != EEXIST) return -1;
    if (mount("bpf", "/sys/fs/bpf", "bpf", 0, NULL) != 0 && errno != EBUSY) {
        fprintf(stderr, "arcum-seal: mount bpffs: %s\n", strerror(errno));
        return -1;
    }
    if (statfs("/sys/fs/bpf", &fs) != 0 || fs.f_type != (long)BPF_FS_MAGIC) {
        fprintf(stderr, "arcum-seal: bpffs not mounted\n");
        errno = ENODEV;
        return -1;
    }
    return 0;
}


/* A fresh seal owns a fresh bpffs namespace. Never adopt, unlink, replace or
 * infer ownership of an object left by an earlier broker generation. The
 * exclusive mkdir is also the process-race barrier: exactly one initializer
 * can own this namespace in a boot. A pre-existing directory (even empty),
 * stale pin, symlink or concurrent initializer is a hard failure. */
static int prepare_bpf_pin_namespace(void) {
    static const char path[] = "/sys/fs/bpf/arcum";
    if (ensure_bpffs() != 0) return -1;

    if (mkdir(path, 0700) != 0) {
        int saved = errno;
        if (saved == EEXIST) {
            fprintf(stderr,
                    "arcum-seal: refusing pre-existing BPF pin namespace "
                    "(stale pins or concurrent initializer)\n");
        } else {
            fprintf(stderr, "arcum-seal: create exclusive BPF pin namespace: %s\n",
                    strerror(saved));
        }
        errno = saved;
        return -1;
    }

    int dirfd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirfd < 0) return -1;

    struct stat st;
    struct statfs fs;
    if (fstat(dirfd, &st) != 0 || fstatfs(dirfd, &fs) != 0) {
        int saved = errno;
        close(dirfd);
        errno = saved;
        return -1;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0077) != 0 || fs.f_type != (long)BPF_FS_MAGIC) {
        close(dirfd);
        errno = EPERM;
        fprintf(stderr, "arcum-seal: BPF pin namespace ownership/mount check failed\n");
        return -1;
    }

    int scanfd = fcntl(dirfd, F_DUPFD_CLOEXEC, 3);
    if (scanfd < 0) {
        int saved = errno;
        close(dirfd);
        errno = saved;
        return -1;
    }
    DIR *directory = fdopendir(scanfd);
    if (!directory) {
        int saved = errno;
        close(scanfd);
        close(dirfd);
        errno = saved;
        return -1;
    }

    int unexpected_entry = 0;
    int scan_error = 0;
    errno = 0;
    struct dirent *entry;
    while ((entry = readdir(directory)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;
        unexpected_entry = 1;
        break;
    }
    if (!unexpected_entry && errno != 0) scan_error = errno;
    (void)closedir(directory);
    (void)close(dirfd);

    if (unexpected_entry) {
        errno = EEXIST;
        fprintf(stderr, "arcum-seal: unexpected entry in new BPF pin namespace\n");
        return -1;
    }
    if (scan_error) {
        errno = scan_error;
        return -1;
    }
    return 0;
}

int arcum_seal_probe(int *err_out) {
    struct btf_blob btf;
    if (btf_load(&btf) != 0) {
        if (err_out) *err_out = errno ? errno : ENOENT;
        return -1;
    }
    int id = btf_find_func(&btf, "bpf_lsm_ptrace_access_check");
    btf_free(&btf);
    if (id < 0) {
        if (err_out) *err_out = ENOENT;
        return -1;
    }
    struct bpf_raw_insn tiny[2];
    tiny[0] = I_MOV64_IMM(R0, 0);
    tiny[1] = I_EXIT();
    int fd = bpf_prog_load_lsm(tiny, 2, id, "arcum_probe", 0);
    if (fd < 0) {
        if (err_out) *err_out = errno;
        return -1;
    }
    close(fd);
    if (err_out) *err_out = 0;
    return 0;
}

int arcum_seal_init(void) {
    /* Refuse all stale or concurrent pin namespaces before loading hooks or
     * creating maps. Recovery is a reboot/new-bpffs operation, not adoption. */
    if (prepare_bpf_pin_namespace() != 0) return -1;


    struct btf_blob btf;
    if (btf_load(&btf) != 0) {
        fprintf(stderr, "arcum-seal: cannot read /sys/kernel/btf/vmlinux\n");
        return -1;
    }

    /* Find tgid offset in task_struct. */
    g_tgid_offset = btf_struct_member_offset(&btf, "task_struct", "tgid");
    g_pid_offset = btf_struct_member_offset(&btf, "task_struct", "pid");
    g_start_time_offset = btf_struct_member_offset(&btf, "task_struct", "start_time");
    g_task_flags_offset = btf_struct_member_offset(&btf, "task_struct", "flags");
    g_task_state_offset = btf_struct_member_offset(&btf, "task_struct", "__state");
    g_task_exit_state_offset = btf_struct_member_offset(&btf, "task_struct", "exit_state");
    if (g_tgid_offset < 0 || g_pid_offset < 0 || g_start_time_offset < 0 ||
        g_task_flags_offset < 0 || g_task_state_offset < 0 ||
        g_task_exit_state_offset < 0 ||
        g_pid_offset > 32767 || g_start_time_offset > 32767 ||
        g_task_flags_offset > 32767 || g_task_state_offset > 32767 ||
        g_task_exit_state_offset > 32767) {
        fprintf(stderr, "arcum-seal: cannot find bounded-index task identity fields in BTF\n");
        btf_free(&btf);
        return -1;
    }
    fprintf(stderr, "arcum-seal: task_struct identity offsets pid=%d tgid=%d start_time=%d bytes\n",
            g_pid_offset, g_tgid_offset, g_start_time_offset);

    /* Find hook BTF IDs. */
    int ptrace_btf = btf_find_func(&btf, "bpf_lsm_ptrace_access_check");
    g_ptrace_btf = ptrace_btf;
    if (ptrace_btf < 0) {
        fprintf(stderr, "arcum-seal: cannot find bpf_lsm_ptrace_access_check in BTF\n");
        btf_free(&btf);
        return -1;
    }

    int kill_btf = btf_find_func(&btf, "bpf_lsm_task_kill");
    int task_alloc_btf = btf_find_func(&btf, "bpf_lsm_task_alloc");
    int task_free_btf = btf_find_func(&btf, "bpf_lsm_task_free");
    int wake_up_new_task_btf = btf_find_func(&btf, "wake_up_new_task");
    int map_iter_btf = btf_find_func(&btf, "bpf_iter_bpf_map_elem");
    int task_from_pid_btf = btf_find_func(&btf, "bpf_task_from_pid");
    int send_signal_task_btf = btf_find_func(&btf, "bpf_send_signal_task");
    int task_release_btf = btf_find_func(&btf, "bpf_task_release");
    if (kill_btf < 0) {
        fprintf(stderr, "arcum-seal: cannot find bpf_lsm_task_kill in BTF\n");
        btf_free(&btf);
        return -1;
    }
    fprintf(stderr, "arcum-seal: btf ptrace=%d kill=%d attach_type=%d\n",
            ptrace_btf, kill_btf, BPF_LSM_MAC);

    struct {
        const char *hook;
        const char *name;
        const char *pin;
        int bpf_cmd;
    } denies[] = {
        {"bpf_lsm_inode_unlink", "arcum_unlink", "deny-unlink", 0},
        {"bpf_lsm_inode_rmdir", "arcum_rmdir", "deny-rmdir", 0},
        {"bpf_lsm_inode_rename", "arcum_rename", "deny-rename", 0},
        {"bpf_lsm_sb_mount", "arcum_mount", "deny-mount", 0},
        {"bpf_lsm_sb_umount", "arcum_umount", "deny-umount", 0},
        {"bpf_lsm_bpf", "arcum_bpf", "deny-bpf", 1},
    };
    int deny_btf[6];
    for (int i = 0; i < 6; i++) {
        deny_btf[i] = btf_find_func(&btf, denies[i].hook);
        if (deny_btf[i] < 0) {
            fprintf(stderr, "arcum-seal: cannot find %s in BTF\n", denies[i].hook);
            btf_free(&btf);
            errno = ENOENT;
            return -1;
        }
    }
    int inode_btf = btf_find_func(&btf, "bpf_lsm_inode_permission");
    int file_btf = btf_find_func(&btf, "bpf_lsm_file_permission");
    int getattr_btf = btf_find_func(&btf, "bpf_lsm_inode_getattr");
    int getpgid_btf = btf_find_func(&btf, "bpf_lsm_task_getpgid");
    int getsched_btf = btf_find_func(&btf, "bpf_lsm_task_getscheduler");
    int bprm_btf = btf_find_func(&btf, "bpf_lsm_bprm_check_security");
    int bprm_file_off = btf_struct_member_offset(&btf, "linux_binprm", "file");
    int inode_flags_off = btf_struct_member_offset(&btf, "inode", "i_flags");
    int inode_ino_off = btf_struct_member_offset(&btf, "inode", "i_ino");
    int inode_size_off = btf_struct_member_offset(&btf, "inode", "i_size");
    int inode_mode_off = btf_struct_member_offset(&btf, "inode", "i_mode");
    int inode_uid_off = btf_struct_member_offset(&btf, "inode", "i_uid");
    int sb_dev_off = btf_struct_member_offset(&btf, "super_block", "s_dev");
    int sb_off = btf_struct_member_offset(&btf, "inode", "i_sb");
    int magic_off = btf_struct_member_offset(&btf, "super_block", "s_magic");
    int file_inode_off = btf_struct_member_offset(&btf, "file", "f_inode");
    int path_dentry_off = btf_struct_member_offset(&btf, "path", "dentry");
    int dentry_inode_off = btf_struct_member_offset(&btf, "dentry", "d_inode");
    if (task_alloc_btf < 0 || task_free_btf < 0 || wake_up_new_task_btf < 0 ||
        map_iter_btf < 0 ||
        task_from_pid_btf < 0 || send_signal_task_btf < 0 || task_release_btf < 0 ||
        inode_btf < 0 || file_btf < 0 || getattr_btf < 0 || getpgid_btf < 0 ||
        getsched_btf < 0 || bprm_btf < 0 || bprm_file_off < 0 ||
        inode_flags_off < 0 || inode_ino_off < 0 || inode_size_off < 0 ||
        inode_mode_off < 0 || inode_uid_off < 0 || sb_dev_off < 0 ||
        sb_off < 0 || magic_off < 0 || file_inode_off < 0 ||
        path_dentry_off < 0 || dentry_inode_off < 0 ||
        path_dentry_off > 32767 || dentry_inode_off > 32767 ||
        bprm_file_off > 32767 || inode_flags_off > 32767 || inode_ino_off > 32767 ||
        inode_size_off > 32767 || inode_mode_off > 32767 || inode_uid_off > 32767 ||
        sb_dev_off > 32767) {
        fprintf(stderr,
                "arcum-seal: required BTF inventory missing: inode_permission=%d file_permission=%d "
                "inode_getattr=%d task_getpgid=%d task_getscheduler=%d inode.i_sb=%d "
                "super_block.s_magic=%d file.f_inode=%d path.dentry=%d dentry.d_inode=%d "
                "bprm=%d bprm.file=%d inode.flags=%d ino=%d size=%d mode=%d uid=%d sb.dev=%d\n",
                inode_btf, file_btf, getattr_btf, getpgid_btf, getsched_btf,
                sb_off, magic_off, file_inode_off, path_dentry_off, dentry_inode_off,
                bprm_btf, bprm_file_off, inode_flags_off, inode_ino_off, inode_size_off,
                inode_mode_off, inode_uid_off, sb_dev_off);
        btf_free(&btf);
        errno = ENOENT;
        return -1;
    }
    btf_free(&btf);

    int task_record_btf = load_seal_task_record_btf();
    if (task_record_btf < 0) return -1;
    g_task_storage_fd = create_seal_task_storage_map(task_record_btf);
    int record_btf_errno = errno;
    close(task_record_btf);
    errno = record_btf_errno;
    if (g_task_storage_fd < 0) {
        fprintf(stderr, "arcum-seal: TASK_STORAGE map create: %s\\n", strerror(errno));
        return -1;
    }
    g_group_budget_fd = create_seal_group_budget_map();
    if (g_group_budget_fd < 0 || initialize_seal_group_budget() != 0) {
        fprintf(stderr, "arcum-seal: group budget initialization: %s\\n", strerror(errno));
        return -1;
    }
    g_task_admission_state_fd = create_task_admission_state_map();
    g_task_admission_pending_fd = create_task_admission_pending_map();
    g_task_inventory_fd = create_task_inventory_map();
    g_task_inventory_identity_fd = create_task_inventory_identity_map();
    if (g_task_admission_state_fd < 0 || g_task_admission_pending_fd < 0 ||
        g_task_inventory_fd < 0 || g_task_inventory_identity_fd < 0) {
        fprintf(stderr, "arcum-seal: task admission/inventory maps: %s\\n", strerror(errno));
        return -1;
    }
    /* Program-writable, syscall-frozen counters make the reaper result
     * auditable without exposing or mutating frozen TASK_STORAGE inventory. */
    g_task_reap_stats_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4,
                                           sizeof(struct seal_reap_stats), 1, 0);
    if (g_task_reap_stats_fd < 0) {
        fprintf(stderr, "arcum-seal: task reaper stats map: %s\\n", strerror(errno));
        return -1;
    }
    g_task_reap_progress_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 4,
                                              SEAL_TASK_INVENTORY_CAPACITY, 0);
    if (g_task_reap_progress_fd < 0) {
        fprintf(stderr, "arcum-seal: task reaper progress map creation failed: %s\n",
                strerror(errno));
        return -1;
    }
    g_exec_allow_fd = create_seal_exec_allow_map();
    if (g_exec_allow_fd < 0) {
        fprintf(stderr, "arcum-seal: measured-exec allow map create: %s\\n",
                strerror(errno));
        return -1;
    }
    g_exec_diag_fd = create_seal_exec_diag_map();
    if (g_exec_diag_fd < 0) {
        fprintf(stderr, "arcum-seal: measured-exec diagnostic map create: %s\\n",
                strerror(errno));
        return -1;
    }
    for (size_t i = 0; i < SEAL_EXEC_MAX; i++) g_exec_file_fd[i] = -1;

    /* BPF_F_RDONLY_PROG prevents any eBPF program (including a malicious
     * BPF program loaded by host root) from writing map state. The broker
     * initializes via bpf(2); arcum_seal_arm() then freezes that syscall
     * path too. Neither protects against detaching the LSM links. */
    /* Create maps. */
    g_sealed_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 4, 1, BPF_F_RDONLY_PROG);
    if (g_sealed_fd < 0) {
        fprintf(stderr, "arcum-seal: sealed map create: %s\n", strerror(errno));
        return -1;
    }

    g_pids_fd = bpf_map_create(BPF_MAP_TYPE_HASH, 4, 1, SEAL_GROUP_MAX + SEAL_GUARDIAN_MAX, BPF_F_RDONLY_PROG);
    if (g_pids_fd < 0) {
        fprintf(stderr, "arcum-seal: pids map create: %s\n", strerror(errno));
        return -1;
    }
    g_owner_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 4, 1, BPF_F_RDONLY_PROG);
    if (g_owner_fd < 0) {
        fprintf(stderr, "arcum-seal: owner map create: %s\n", strerror(errno));
        return -1;
    }
    {
        const uint32_t key = 0;
        uint32_t owner = (uint32_t)getpid();
        if (owner == 0 || bpf_map_update(g_owner_fd, &key, &owner, 0) != 0) {
            fprintf(stderr, "arcum-seal: owner tgid: %s\n", strerror(errno));
            return -1;
        }
    }
    g_owner_tid_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 3, BPF_F_RDONLY_PROG);
    if (g_owner_tid_fd < 0) {
        fprintf(stderr, "arcum-seal: owner pid_tgid map create: %s\n", strerror(errno));
        return -1;
    }
    {
        const uint32_t key = 0;
        uint64_t owner;
        if (current_pid_tgid(&owner) != 0) {
            fprintf(stderr, "arcum-seal: cannot identify owner thread: %s\n", strerror(errno));
            return -1;
        }
        if ((uint32_t)(owner >> 32) != (uint32_t)owner ||
            (pid_t)(uint32_t)(owner >> 32) != getpid()) {
            errno = EPERM;
            fprintf(stderr, "arcum-seal: owner must be the process-leader thread for pidfd monitoring\n");
            return -1;
        }
        g_owner_pid_tgid = owner;
        if (bpf_map_update(g_owner_tid_fd, &key, &owner, 0) != 0) {
            fprintf(stderr, "arcum-seal: owner pid_tgid: %s\n", strerror(errno));
            return -1;
        }
    }

    /* Failed fork cleanup releases the same admission ticket through the
     * untrusted task_free LSM hook. It uses the task pointer only as a hash key. */
    {
        struct bpf_raw_insn completion_insns[256];
        int completion_n = build_task_admission_complete_prog(
            completion_insns, 256, g_task_admission_pending_fd,
            g_task_admission_state_fd, g_task_inventory_fd,
            g_task_inventory_identity_fd, g_task_reap_progress_fd,
            g_pid_offset, g_start_time_offset, 0, 1);
        if (completion_n < 0) return -1;
        int completion_prog = bpf_prog_load_lsm(
            completion_insns, completion_n, task_free_btf, "arcum_tfree", 1);
        if (completion_prog < 0) return -1;
        g_task_free_link = bpf_link_create(completion_prog, 0, BPF_LSM_MAC);
        int completion_errno = errno;
        close(completion_prog);
        if (g_task_free_link < 0) {
            errno = completion_errno;
            fprintf(stderr, "arcum-seal: task_free completion link: %s\n", strerror(errno));
            return -1;
        }
        if (remember_link(g_task_free_link, "task-admission-free-link") != 0)
            return -1;
    }

    /* Publish the child identity at wake_up_new_task entry. This is after
     * PID assignment and before the child is enqueued or allowed to run. The
     * fentry BTF argument is a trusted task_struct pointer, so no unrestricted
     * probe_read_kernel helper is needed under Zeromium lockdown. */
    {
        struct bpf_raw_insn completion_insns[256];
        int completion_n = build_task_admission_complete_prog(
            completion_insns, 256, g_task_admission_pending_fd,
            g_task_admission_state_fd, g_task_inventory_fd,
            g_task_inventory_identity_fd, g_task_reap_progress_fd,
            g_pid_offset, g_start_time_offset, 0, 0);
        if (completion_n < 0) return -1;
        int completion_prog = bpf_prog_load_fentry(
            completion_insns, completion_n, wake_up_new_task_btf, "arcum_forkdone");
        if (completion_prog < 0) return -1;
        g_task_fork_link = bpf_link_create_tracing(
            completion_prog, BPF_TRACE_FENTRY);
        int completion_errno = errno;
        close(completion_prog);
        if (g_task_fork_link < 0) {
            errno = completion_errno;
            fprintf(stderr, "arcum-seal: wake_up_new_task completion link: %s\n",
                    strerror(errno));
            return -1;
        }
        if (remember_link(g_task_fork_link, "task-admission-fork-link") != 0)
            return -1;
    }

    /* A supervisor is pre-existing when enrolled, so sched_process_fork did
     * not publish its exact task identity. Publish it on sched_process_exit,
     * while its TASK_STORAGE is still attached; task_free then retires it. */
    {
        struct bpf_raw_insn exit_insns[160];
        int exit_n = build_task_exit_identity_prog(
            exit_insns, 160, g_task_storage_fd, g_task_inventory_fd,
            g_task_inventory_identity_fd, g_pid_offset, g_start_time_offset,
            g_task_group_id, g_task_group_generation, g_task_policy_id);
        if (exit_n < 0) return -1;
        int exit_prog = bpf_prog_load_raw_tracepoint(exit_insns, exit_n,
                                                    "arcum_exitid");
        if (exit_prog < 0) return -1;
        g_task_exit_link = bpf_raw_tracepoint_open("sched_process_exit",
                                                   exit_prog);
        int exit_errno = errno;
        close(exit_prog);
        if (g_task_exit_link < 0) {
            errno = exit_errno;
            fprintf(stderr, "arcum-seal: sched_process_exit identity link: %s\\n",
                    strerror(errno));
            return -1;
        }
        if (remember_link(g_task_exit_link, "task-exit-identity-link") != 0)
            return -1;
    }

    /* Sleepable task_alloc hook atomically consumes shared group capacity and
     * records a pending task_struct until a completion hook releases it. */
    {
        struct bpf_raw_insn task_alloc_insns[384];
        int task_alloc_n = build_task_alloc_prog(task_alloc_insns, 384,
                                                  g_task_storage_fd,
                                                  g_group_budget_fd,
                                                  g_task_admission_state_fd,
                                                  g_task_admission_pending_fd,
                                                  g_task_reap_progress_fd,
                                                  g_task_admission_usercopy_fd,
                                                  g_task_admission_usercopy_before_progress_reset);
        if (task_alloc_n < 0) return -1;
        int task_alloc_prog = bpf_prog_load_lsm_flags(task_alloc_insns,
            task_alloc_n, task_alloc_btf, "arcum_taskalloc", 1, BPF_F_SLEEPABLE);
        if (task_alloc_prog < 0) return -1;
        g_task_alloc_link = bpf_link_create(task_alloc_prog, 0, BPF_LSM_MAC);
        int task_alloc_errno = errno;
        close(task_alloc_prog);
        if (g_task_alloc_link < 0) {
            errno = task_alloc_errno;
            fprintf(stderr, "arcum-seal: task_alloc link: %s\\n", strerror(errno));
            return -1;
        }
        if (remember_link(g_task_alloc_link, "task-alloc-link") != 0) return -1;
    }

    /* Enforce the fs-verity measured-executable map for protected tasks. */
    {
        struct bpf_raw_insn bprm_insns[192];
        int bprm_n = build_bprm_exec_deny(
            bprm_insns, 192, g_sealed_fd, g_task_storage_fd,
            g_group_budget_fd, g_exec_allow_fd, g_exec_diag_fd, bprm_file_off,
            file_inode_off, sb_off, sb_dev_off, inode_ino_off,
            inode_size_off, inode_mode_off, inode_uid_off, inode_flags_off);
        if (bprm_n < 0) return -1;
        int bprm_prog = bpf_prog_load_lsm(bprm_insns, bprm_n,
                                          bprm_btf, "arcum_bprm", 1);
        if (bprm_prog < 0) return -1;
        g_bprm_link = bpf_link_create(bprm_prog, 0, BPF_LSM_MAC);
        int bprm_errno = errno;
        close(bprm_prog);
        if (g_bprm_link < 0) {
            errno = bprm_errno;
            fprintf(stderr, "arcum-seal: bprm measured-exec link: %s\\n",
                    strerror(errno));
            return -1;
        }
        if (remember_link(g_bprm_link, "bprm-measured-exec-link") != 0)
            return -1;
    }

    /* Build and load ptrace hook. */
    struct bpf_raw_insn ptrace_insns[48];
    int ptrace_n = build_ptrace_prog(ptrace_insns, 48,
                                      g_sealed_fd, g_pids_fd, g_owner_fd,
                                      g_task_storage_fd, g_tgid_offset);
    if (ptrace_n < 0) return -1;

    int ptrace_prog = bpf_prog_load_lsm(ptrace_insns, ptrace_n,
                                          ptrace_btf, "arcum_ptrace", 1);
    if (ptrace_prog < 0) return -1;

    g_ptrace_link = bpf_link_create(ptrace_prog, 0, BPF_LSM_MAC);
    close(ptrace_prog);
    if (g_ptrace_link < 0) {
        fprintf(stderr, "arcum-seal: ptrace link create: %s\n", strerror(errno));
        return -1;
    }
    if (remember_link(g_ptrace_link, "ptrace-link") != 0) return -1;

    /* Build and load task_kill hook. */
    struct bpf_raw_insn kill_insns[96];
    int kill_n = build_kill_prog(kill_insns, 96,
                                  g_sealed_fd, g_pids_fd, g_owner_fd,
                                  g_task_storage_fd, g_owner_tid_fd, g_tgid_offset);
    if (kill_n < 0) return -1;

    int kill_prog = bpf_prog_load_lsm(kill_insns, kill_n,
                                        kill_btf, "arcum_kill", 1);
    if (kill_prog < 0) return -1;

    g_kill_link = bpf_link_create(kill_prog, 0, BPF_LSM_MAC);
    close(kill_prog);
    if (g_kill_link < 0) {
        fprintf(stderr, "arcum-seal: kill link create: %s\n", strerror(errno));
        return -1;
    }
    if (remember_link(g_kill_link, "kill-link") != 0) return -1;

    for (int i = 0; i < 6; i++) {
        if (attach_sealed_hook(deny_btf[i], denies[i].name, denies[i].pin,
                               denies[i].bpf_cmd) != 0)
            return -1;
    }
    {
        struct bpf_raw_insn ins[40];
        int n = build_bpffs_hide(ins, 40, g_sealed_fd, g_owner_fd, sb_off, magic_off);
        if (n < 0) return -1;
        int prog = bpf_prog_load_lsm(ins, n, inode_btf, "arcum_inode", 1);
        if (prog < 0) return -1;
        int link = bpf_link_create(prog, 0, BPF_LSM_MAC);
        int err = errno;
        close(prog);
        if (link < 0) {
            errno = err;
            fprintf(stderr, "arcum-seal: link inode: %s\n", strerror(errno));
            return -1;
        }
        if (remember_link(link, "deny-inode") != 0) {
            close(link);
            return -1;
        }
    }
    {
        struct stat proc_cmdline_stat;
        struct statfs proc_fs;
        if (statfs("/proc", &proc_fs) != 0)
            return -1;
        if ((unsigned long)proc_fs.f_type != 0x9fa0UL) {
            errno = ENODEV;
            return -1;
        }
        if (stat("/proc/cmdline", &proc_cmdline_stat) != 0)
            return -1;
        if (proc_cmdline_stat.st_ino == 0) {
            errno = ERANGE;
            return -1;
        }
        uint64_t proc_cmdline_ino = (uint64_t)proc_cmdline_stat.st_ino;
        struct bpf_raw_insn ins[48];
        int n = build_file_revoke(ins, 48, g_sealed_fd, g_owner_fd,
                                  file_inode_off, sb_off, magic_off,
                                  inode_ino_off, proc_cmdline_ino);
        if (n < 0) return -1;
        int prog = bpf_prog_load_lsm(ins, n, file_btf, "arcum_file", 1);
        if (prog < 0) return -1;
        int link = bpf_link_create(prog, 0, BPF_LSM_MAC);
        int err = errno;
        close(prog);
        if (link < 0) {
            errno = err;
            fprintf(stderr, "arcum-seal: link file: %s\n", strerror(errno));
            return -1;
        }
        if (remember_link(link, "deny-file") != 0) {
            close(link);
            return -1;
        }
        n = build_getattr_deny(ins, 48, g_sealed_fd, g_owner_fd,
                               path_dentry_off, dentry_inode_off,
                               sb_off, magic_off);
        prog = bpf_prog_load_lsm(ins, n, getattr_btf, "arcum_getattr", 1);
        if (prog < 0) return -1;
        link = bpf_link_create(prog, 0, BPF_LSM_MAC);
        err = errno;
        close(prog);
        if (link < 0) {
            errno = err;
            fprintf(stderr, "arcum-seal: link getattr: %s\n", strerror(errno));
            return -1;
        }
        if (remember_link(link, "deny-getattr") != 0) {
            close(link);
            return -1;
        }
        struct { int id; const char *name; const char *pin; } tasks[] = {
            {getpgid_btf, "arcum_getpgid", "deny-getpgid"},
            {getsched_btf, "arcum_getsched", "deny-getsched"},
        };
        for (int i = 0; i < 2; i++) {
            n = build_task_guard(ins, 48, g_sealed_fd, g_pids_fd, g_owner_fd,
                                 g_task_storage_fd, g_tgid_offset, -ESRCH);
            prog = bpf_prog_load_lsm(ins, n, tasks[i].id, tasks[i].name, 1);
            if (prog < 0) return -1;
            link = bpf_link_create(prog, 0, BPF_LSM_MAC);
            err = errno;
            close(prog);
            if (link < 0) {
                errno = err;
                fprintf(stderr, "arcum-seal: link %s: %s\n", tasks[i].name, strerror(errno));
                return -1;
            }
            if (remember_link(link, tasks[i].pin) != 0) {
                close(link);
                return -1;
            }
        }
    }
    if (g_nowned != SEAL_LINK_COUNT) {
        fprintf(stderr, "arcum-seal: expected %d links, have %d\n",
                SEAL_LINK_COUNT, g_nowned);
        return -1;
    }

    /* Pins are part of the seal. The exclusive, empty namespace was claimed
     * at the start of arcum_seal_init, before any BPF object was created.
     * T-098/T-099: an unpinned link dies on fd close; a pin can be removed
     * unless the sealed hooks deny unlink. */
    {
        struct bpf_raw_insn iter_insns[512];
        int iter_n = build_task_reap_map_iter_prog(iter_insns, 512,
            g_task_storage_fd, g_owner_tid_fd,
            g_tgid_offset, g_start_time_offset,
            g_task_reap_stats_fd, g_task_admission_state_fd,
            g_task_reap_progress_fd, g_task_flags_offset,
            g_task_state_offset, g_task_exit_state_offset,
            g_task_group_id, g_task_group_generation,
            g_task_policy_id, 1, task_from_pid_btf,
            send_signal_task_btf, task_release_btf);
        if (iter_n < 0) {
            fprintf(stderr, "arcum-seal: bounded reaper revoke bytecode: %s\n", strerror(errno));
            return -1;
        }
        int iter_prog = bpf_prog_load_task_iter(iter_insns, iter_n,
                                                map_iter_btf, "arcum_idx_rev");
        if (iter_prog < 0) return -1;
        g_task_reap_revoke_link_fd = bpf_link_create_map_iter(iter_prog, g_task_inventory_fd);
        int iter_errno = errno;
        close(iter_prog);
        if (g_task_reap_revoke_link_fd < 0) {
            errno = iter_errno;
            fprintf(stderr, "arcum-seal: bounded reaper revoke link: %s\n", strerror(errno));
            return -1;
        }
        if (bpf_obj_pin(g_task_reap_revoke_link_fd,
                        "/sys/fs/bpf/arcum/task-reaper-revoke-link") != 0) {
            fprintf(stderr, "arcum-seal: pin bounded task reaper revoke link: %s\n", strerror(errno));
            return -1;
        }

        iter_n = build_task_reap_map_iter_prog(iter_insns, 512,
            g_task_storage_fd, g_owner_tid_fd,
            g_tgid_offset, g_start_time_offset,
            g_task_reap_stats_fd, g_task_admission_state_fd,
            g_task_reap_progress_fd, g_task_flags_offset,
            g_task_state_offset, g_task_exit_state_offset,
            g_task_group_id, g_task_group_generation,
            g_task_policy_id, 0, task_from_pid_btf,
            send_signal_task_btf, task_release_btf);
        if (iter_n < 0) {
            fprintf(stderr, "arcum-seal: bounded reaper kill bytecode: %s\n", strerror(errno));
            return -1;
        }
        iter_prog = bpf_prog_load_task_iter(iter_insns, iter_n,
                                            map_iter_btf, "arcum_idx_kill");
        if (iter_prog < 0) return -1;
        g_task_reap_iter_link_fd = bpf_link_create_map_iter(iter_prog, g_task_inventory_fd);
        iter_errno = errno;
        close(iter_prog);
        if (g_task_reap_iter_link_fd < 0) {
            errno = iter_errno;
            fprintf(stderr, "arcum-seal: bounded reaper kill link: %s\n", strerror(errno));
            return -1;
        }
        if (bpf_obj_pin(g_task_reap_iter_link_fd,
                        "/sys/fs/bpf/arcum/task-reaper-kill-link") != 0) {
            fprintf(stderr, "arcum-seal: pin bounded task reaper kill link: %s\n", strerror(errno));
            return -1;
        }
        if (bpf_obj_pin(g_task_inventory_fd, "/sys/fs/bpf/arcum/task-inventory") != 0 ||
            bpf_obj_pin(g_task_inventory_identity_fd,
                        "/sys/fs/bpf/arcum/task-inventory-identities") != 0 ||
            bpf_obj_pin(g_task_reap_progress_fd, "/sys/fs/bpf/arcum/task-reap-progress") != 0) {
            fprintf(stderr, "arcum-seal: pin bounded task inventory: %s\n", strerror(errno));
            return -1;
        }

    }
    for (int i = 0; i < g_nowned; i++) {
        char path[80];
        snprintf(path, sizeof path, "/sys/fs/bpf/arcum/%s", g_owned_pin[i]);
        if (bpf_obj_pin(g_owned_links[i], path) != 0) {
            fprintf(stderr, "arcum-seal: pin %s: %s\n", path, strerror(errno));
            return -1;
        }
    }
    if (bpf_obj_pin(g_sealed_fd, "/sys/fs/bpf/arcum/sealed") != 0 ||
        bpf_obj_pin(g_pids_fd, "/sys/fs/bpf/arcum/pids") != 0 ||
        bpf_obj_pin(g_task_storage_fd, "/sys/fs/bpf/arcum/task-storage") != 0 ||
        bpf_obj_pin(g_group_budget_fd, "/sys/fs/bpf/arcum/group-budget") != 0 ||
        bpf_obj_pin(g_task_admission_state_fd, "/sys/fs/bpf/arcum/task-admission-state") != 0 ||
        bpf_obj_pin(g_task_admission_pending_fd, "/sys/fs/bpf/arcum/task-admission-pending") != 0 ||
        bpf_obj_pin(g_exec_allow_fd, "/sys/fs/bpf/arcum/measured-exec") != 0) {
        fprintf(stderr, "arcum-seal: pin maps: %s\n", strerror(errno));
        return -1;
    }

    fprintf(stderr, "arcum-seal: BPF hooks loaded and pinned (%d links)\n",
            g_nowned);
    return 0;
}

int arcum_seal_set_group_generation(uint64_t generation) {
    uint64_t caller = 0;
    if (generation == 0 || current_pid_tgid(&caller) != 0 ||
        caller != g_owner_pid_tgid) {
        errno = EPERM;
        return -1;
    }
    if (g_sealed_fd < 0 || g_group_budget_fd < 0 ||
        g_protected_count != 0 || g_supervisor_authorized_count != 0) {
        errno = EBUSY;
        return -1;
    }
    uint32_t sealed = 0;
    if (bpf_map_lookup(g_sealed_fd, &(uint32_t){0}, &sealed) != 0 ||
        sealed != 0) {
        errno = EPERM;
        return -1;
    }
    struct seal_group_budget_record budget;
    if (bpf_map_lookup(g_group_budget_fd, &g_task_group_id, &budget) != 0)
        return -1;
    if (budget.generation != g_task_group_generation ||
        budget.policy_id != g_task_policy_id ||
        generation < g_task_group_generation) {
        errno = EKEYREJECTED;
        return -1;
    }
    budget.generation = generation;
    if (bpf_map_update(g_group_budget_fd, &g_task_group_id, &budget, 0) != 0)
        return -1;
    g_task_group_generation = generation;
    fprintf(stderr,
            "arcum-seal: group generation synchronized before enrollment: %llu\n",
            (unsigned long long)generation);
    return 0;
}

int arcum_seal_add_measured_exec_fd(int fd) {
    uint64_t caller = 0;
    struct arcum_exec_measurement measurement;
    struct seal_exec_key key;
    struct stat st;
    int retained = -1;
    if (fd < 0 || current_pid_tgid(&caller) != 0 ||
        caller != g_owner_pid_tgid) {
        errno = EPERM;
        return -1;
    }
    if (g_exec_allow_fd < 0 || g_sealed_fd < 0 ||
        g_exec_file_count >= SEAL_EXEC_MAX ||
        g_protected_count != 0 || g_supervisor_authorized_count != 0) {
        errno = EBUSY;
        return -1;
    }
    uint32_t sealed = 0;
    if (bpf_map_lookup(g_sealed_fd, &(uint32_t){0}, &sealed) != 0 ||
        sealed != 0) {
        errno = EPERM;
        return -1;
    }
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return -1;
    if ((flags & O_ACCMODE) != O_RDONLY) {
        errno = EACCES;
        return -1;
    }
    memset(&measurement, 0, sizeof measurement);
    if (arcum_exec_measure_fd(fd, &measurement) != 0)
        return -1;
    if (measurement.version != 1 ||
        measurement.algorithm != ARCUM_EXEC_MEASURE_SHA256 ||
        !S_ISREG((mode_t)measurement.mode) ||
        !(measurement.mode & 0111) ||
        (measurement.mode & (S_ISUID | S_ISGID)) != 0) {
        memset(&measurement, 0, sizeof measurement);
        errno = EKEYREJECTED;
        return -1;
    }
    retained = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    if (retained < 0) {
        memset(&measurement, 0, sizeof measurement);
        return -1;
    }
    if (fstat(retained, &st) != 0 ||
        (uint64_t)st.st_dev != measurement.device ||
        (uint64_t)st.st_ino != measurement.inode ||
        (uint64_t)st.st_size != measurement.size ||
        (uint32_t)st.st_mode != measurement.mode ||
        (uint32_t)st.st_uid != measurement.uid ||
        !S_ISREG(st.st_mode) || !(st.st_mode & 0111) ||
        (st.st_mode & (S_ISUID | S_ISGID)) != 0) {
        int saved = errno ? errno : EKEYREJECTED;
        close(retained);
        memset(&measurement, 0, sizeof measurement);
        errno = saved;
        return -1;
    }
    key.device = measurement.device;
    key.inode = measurement.inode;
    struct arcum_exec_measurement existing;
    if (bpf_map_lookup(g_exec_allow_fd, &key, &existing) == 0) {
        int same = memcmp(&existing, &measurement, sizeof measurement) == 0;
        memset(&existing, 0, sizeof existing);
        memset(&measurement, 0, sizeof measurement);
        close(retained);
        if (same) return 0;
        errno = EEXIST;
        return -1;
    }
    if (errno != ENOENT) {
        int saved = errno;
        close(retained);
        memset(&measurement, 0, sizeof measurement);
        errno = saved;
        return -1;
    }
    if (bpf_map_update(g_exec_allow_fd, &key, &measurement, 1 /* BPF_NOEXIST */) != 0) {
        int saved = errno;
        close(retained);
        memset(&measurement, 0, sizeof measurement);
        errno = saved;
        return -1;
    }
    g_exec_file_fd[g_exec_file_count++] = retained;
    struct arcum_exec_measurement verify_value;
    memset(&verify_value, 0, sizeof verify_value);
    if (bpf_map_lookup(g_exec_allow_fd, &key, &verify_value) != 0 ||
        verify_value.version != measurement.version ||
        verify_value.algorithm != measurement.algorithm) {
        fprintf(stderr, "arcum-seal: measured-exec map roundtrip mismatch errno=%d version=%u/%u algorithm=%u/%u\\n",
                errno, verify_value.version, measurement.version,
                verify_value.algorithm, measurement.algorithm);
        memset(&verify_value, 0, sizeof verify_value);
        memset(&measurement, 0, sizeof measurement);
        errno = EIO;
        return -1;
    }
    fprintf(stderr,
            "arcum-seal: fs-verity executable enrolled device=%llu inode=%llu size=%llu version=%u algorithm=%u mapoff(version=0,algorithm=4)\\n",
            (unsigned long long)measurement.device,
            (unsigned long long)measurement.inode,
            (unsigned long long)measurement.size,
            measurement.version, measurement.algorithm);
    memset(&verify_value, 0, sizeof verify_value);
    memset(&measurement, 0, sizeof measurement);
    return 0;
}

int arcum_seal_add_pidfd(int pidfd) {
    uint64_t caller = 0;
    if (g_owner_pid_tgid == 0 || current_pid_tgid(&caller) != 0 ||
        caller != g_owner_pid_tgid) {
        errno = EPERM;
        return -1;
    }
    uint32_t sealed = 0;
    if (g_sealed_fd < 0 || bpf_map_lookup(g_sealed_fd, &(uint32_t){0}, &sealed) != 0 ||
        sealed != 0) {
        errno = EPERM;
        return -1;
    }
    if (g_pids_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    pid_t pid = -1;
    if (pidfd_read_target(pidfd, &pid) != 0 || pidfd_alive(pidfd) != 0)
        return -1;
    int existing = protected_pid_index(pid);
    if (existing < 0 && g_protected_count >= SEAL_GROUP_MAX) {
        errno = E2BIG;
        return -1;
    }
    if (existing >= 0) {
        if (pidfd_alive(g_protected_pidfds[existing]) == 0)
            return 0; /* same live identity; PID reuse is not possible */
        if (errno != ESRCH) return -1;
    }
    int retained = fcntl(pidfd, F_DUPFD_CLOEXEC, 3);
    if (retained < 0) return -1;
    uint32_t key = (uint32_t)pid;
    uint8_t value = 1;
    if (bpf_map_update(g_pids_fd, &key, &value, 0) != 0) {
        int saved = errno;
        (void)close(retained);
        errno = saved;
        fprintf(stderr, "arcum-seal: add pidfd target %d: %s\\n",
                (int)pid, strerror(errno));
        return -1;
    }
    if (seed_seal_task_storage(pidfd) != 0) {
        int saved = errno;
        (void)bpf_map_delete(g_pids_fd, &key);
        (void)close(retained);
        if (existing >= 0) {
            (void)close(g_protected_pidfds[existing]);
            size_t last = --g_protected_count;
            if ((size_t)existing != last) {
                g_protected_pids[existing] = g_protected_pids[last];
                g_protected_pidfds[existing] = g_protected_pidfds[last];
            }
        }
        errno = saved;
        fprintf(stderr, "arcum-seal: seed TASK_STORAGE for pid %d: %s\\n",
                (int)pid, strerror(errno));
        return -1;
    }
    if (existing >= 0) {
        (void)close(g_protected_pidfds[existing]);
        g_protected_pidfds[existing] = retained;
    } else {
        g_protected_pids[g_protected_count] = pid;
        g_protected_pidfds[g_protected_count] = retained;
        g_protected_count++;
    }
    fprintf(stderr, "arcum-seal: protected group member pid=%d members=%zu\n",
            (int)pid, g_protected_count);
    return 0;
}
int arcum_seal_register_guardian_pidfd_slot(int pidfd,
                                               uint64_t guardian_pid_tgid,
                                               uint32_t slot) {
    uint64_t caller = 0;
    pid_t pid = -1;
    if (g_owner_pid_tgid == 0 || current_pid_tgid(&caller) != 0 ||
        caller != g_owner_pid_tgid) {
        errno = EPERM;
        return -1;
    }
    if (slot == 0 || slot > SEAL_GUARDIAN_MAX ||
        slot != (uint32_t)(g_guardian_count + 1) ||
        g_guardian_pidfds[slot - 1] >= 0 || g_sealed_fd < 0 ||
        g_task_storage_fd < 0 || g_pids_fd < 0 ||
        g_task_group_id == 0 || g_task_group_generation == 0 ||
        g_task_group_lease_expires_ns == 0) {
        errno = EINVAL;
        return -1;
    }
    if (pidfd_read_target(pidfd, &pid) != 0 || pidfd_alive(pidfd) != 0)
        return -1;
    if (guardian_pid_tgid == 0 ||
        (pid_t)(uint32_t)(guardian_pid_tgid >> 32) != pid ||
        (pid_t)(uint32_t)guardian_pid_tgid != pid ||
        pid == getpid() || protected_pid_index(pid) >= 0) {
        errno = EINVAL;
        return -1;
    }
    for (size_t i = 0; i < g_guardian_count; i++) {
        if (g_guardian_pids[i] == pid ||
            g_guardian_pid_tgids[i] == guardian_pid_tgid) {
            errno = EEXIST;
            return -1;
        }
    }
    uint32_t pid_key = (uint32_t)pid;
    uint8_t present = 0;
    if (bpf_map_lookup(g_pids_fd, &pid_key, &present) == 0) {
        errno = EEXIST;
        return -1;
    }
    if (errno != ENOENT)
        return -1;

    int retained = fcntl(pidfd, F_DUPFD_CLOEXEC, 3);
    if (retained < 0)
        return -1;
    uint8_t yes = 1;
    if (bpf_map_update(g_pids_fd, &pid_key, &yes, 0) != 0) {
        int saved = errno;
        close(retained);
        errno = saved;
        return -1;
    }
    const uint32_t guardian_key = slot;
    if (bpf_map_update(g_owner_tid_fd, &guardian_key,
                       &guardian_pid_tgid, 0) != 0) {
        int saved = errno;
        (void)bpf_map_delete(g_pids_fd, &pid_key);
        close(retained);
        errno = saved;
        return -1;
    }
    struct seal_task_record record = {
        .group_id = g_task_group_id,
        .generation = g_task_group_generation,
        .role = SEAL_TASK_ROLE_GUARDIAN,
        .lifecycle_state = SEAL_TASK_LIFECYCLE_ACTIVE,
        .spawn_permit = 0,
        .policy_id = g_task_policy_id,
        .lease_cookie = 0,
        .lease_expires_ns = g_task_group_lease_expires_ns,
        .inventory_slot = UINT32_MAX,
        .reserved = 0,
    };
    if (bpf_map_update(g_task_storage_fd, &pidfd, &record, 0) != 0) {
        int saved = errno;
        (void)bpf_map_delete(g_pids_fd, &pid_key);
        uint64_t zero_identity = 0;
        (void)bpf_map_update(g_owner_tid_fd, &guardian_key, &zero_identity, 0);
        close(retained);
        errno = saved;
        return -1;
    }
    size_t index = slot - 1;
    g_guardian_pids[index] = pid;
    g_guardian_pidfds[index] = retained;
    g_guardian_pid_tgids[index] = guardian_pid_tgid;
    g_guardian_count++;
    fprintf(stderr,
            "arcum-seal: registered Guardian slot=%u pid=%d generation=%llu\n",
            slot, (int)pid, (unsigned long long)g_task_group_generation);
    return 0;
}

int arcum_seal_register_guardian_pidfd(int pidfd, uint64_t guardian_pid_tgid) {
    return arcum_seal_register_guardian_pidfd_slot(pidfd,
                                                   guardian_pid_tgid, 1);
}

/*
 * Remove only the last registered Guardian, and only before ARM, after its
 * pidfd proves the process is dead. This is a bounded pre-ARM replacement
 * operation; it cannot revoke a live Guardian or mutate frozen identity maps.
 * Map cleanup is retryable: ENOENT from an earlier partial attempt is benign,
 * and the in-memory slot is cleared only after every map transition succeeds.
 */
int arcum_seal_unregister_guardian_pidfd_slot(uint32_t slot) {
    uint64_t caller = 0;
    if (g_owner_pid_tgid == 0 || current_pid_tgid(&caller) != 0 ||
        caller != g_owner_pid_tgid) {
        errno = EPERM;
        return -1;
    }
    if (slot == 0 || slot > SEAL_GUARDIAN_MAX ||
        slot != g_guardian_count || g_guardian_pidfds[slot - 1] < 0 ||
        g_guardian_pids[slot - 1] <= 0 ||
        g_guardian_pid_tgids[slot - 1] == 0 ||
        g_sealed_fd < 0 || g_owner_tid_fd < 0 || g_pids_fd < 0 ||
        g_task_storage_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    uint32_t sealed_key = 0;
    uint32_t sealed = 0;
    if (bpf_map_lookup(g_sealed_fd, &sealed_key, &sealed) != 0)
        return -1;
    if (sealed != 0) {
        errno = EPERM;
        return -1;
    }

    uint64_t current_identity = 0;
    if (bpf_map_lookup(g_owner_tid_fd, &slot, &current_identity) != 0)
        return -1;
    if (current_identity != 0 &&
        current_identity != g_guardian_pid_tgids[slot - 1]) {
        errno = ESTALE;
        return -1;
    }
    int retained_pidfd = g_guardian_pidfds[slot - 1];
    struct pollfd guardian_exit = {
        .fd = retained_pidfd,
        .events = POLLIN,
    };
    int ready;
    do { ready = poll(&guardian_exit, 1, 0); }
    while (ready < 0 && errno == EINTR);
    if (ready == 0) {
        errno = EBUSY;
        return -1;
    }
    if (ready < 0)
        return -1;
    if ((guardian_exit.revents & POLLIN) == 0) {
        errno = EIO;
        return -1;
    }

    pid_t guardian_pid = g_guardian_pids[slot - 1];
    if (guardian_pid <= 0) {
        errno = EINVAL;
        return -1;
    }
    uint32_t pid_key = (uint32_t)guardian_pid;
    uint64_t zero_identity = 0;
    /* Revoke the identity first; later cleanup is idempotent and retryable. */
    if (bpf_map_update(g_owner_tid_fd, &slot, &zero_identity, 0) != 0)
        return -1;
    if (bpf_map_delete(g_task_storage_fd, &retained_pidfd) != 0 &&
        errno != ENOENT)
        return -1;
    if (bpf_map_delete(g_pids_fd, &pid_key) != 0 && errno != ENOENT)
        return -1;

    g_guardian_pids[slot - 1] = 0;
    g_guardian_pid_tgids[slot - 1] = 0;
    g_guardian_pidfds[slot - 1] = -1;
    g_guardian_count--;
    close(retained_pidfd);
    fprintf(stderr,
            "arcum-seal: removed dead pre-ARM Guardian slot=%u pid=%d; replacement allowed before ARM only\n",
            slot, (int)guardian_pid);
    return 0;
}

int arcum_seal_add_pid(pid_t pid) {
    if (pid <= 0) { errno = EINVAL; return -1; }
    int pidfd = pidfd_open_target(pid);
    if (pidfd < 0) return -1;
    int rc = arcum_seal_add_pidfd(pidfd);
    int saved = errno;
    if (close(pidfd) != 0 && rc == 0) return -1;
    errno = saved;
    return rc;
}

static int update_supervisor_task_storage(int pidfd_key,
                                            const struct seal_task_record *record) {
#ifdef ARCUM_LINK_TESTING
    if (g_test_fail_task_storage_update_errno != 0 &&
        g_test_task_storage_updates_before_failure == 0) {
        int saved = g_test_fail_task_storage_update_errno;
        g_test_fail_task_storage_update_errno = 0;
        errno = saved;
        return -1;
    }
    if (g_test_fail_task_storage_update_errno != 0)
        g_test_task_storage_updates_before_failure--;
#endif
    return bpf_map_update(g_task_storage_fd, &pidfd_key, record, 0);
}

static int update_supervisor_inventory(uint32_t slot,
                                       const struct seal_task_inventory_record *record) {
#ifdef ARCUM_LINK_TESTING
    if (g_test_fail_task_inventory_update_errno != 0) {
        int saved = g_test_fail_task_inventory_update_errno;
        g_test_fail_task_inventory_update_errno = 0;
        errno = saved;
        return -1;
    }
#endif
    return bpf_map_update(g_task_inventory_fd, &slot, record, 0);
}

int arcum_seal_authorize_supervisor(uint64_t subject_pid_tgid,
                                    uint64_t generation,
                                    uint64_t lease_expires_ns,
                                    const uint8_t proof_digest[32]) {
    uint64_t caller = 0;
    if (!proof_digest || current_pid_tgid(&caller) != 0 ||
        caller != g_owner_pid_tgid) {
        errno = EPERM;
        return -1;
    }
    pid_t pid = (pid_t)(uint32_t)(subject_pid_tgid >> 32);
    pid_t tid = (pid_t)(uint32_t)subject_pid_tgid;
    struct timespec now_ts;
    if (clock_gettime(CLOCK_MONOTONIC, &now_ts) != 0 ||
        now_ts.tv_sec < 0 || now_ts.tv_nsec < 0 ||
        now_ts.tv_nsec >= 1000000000L ||
        (uint64_t)now_ts.tv_sec >
            (UINT64_MAX - (uint64_t)now_ts.tv_nsec) / UINT64_C(1000000000)) {
        errno = EOVERFLOW;
        return -1;
    }
    uint64_t now_ns = (uint64_t)now_ts.tv_sec * UINT64_C(1000000000) +
                      (uint64_t)now_ts.tv_nsec;
    if (pid <= 0 || tid != pid || generation == 0 ||
        lease_expires_ns == 0 || lease_expires_ns <= now_ns ||
        generation != g_task_group_generation || g_sealed_fd < 0 ||
        g_task_storage_fd < 0 || g_group_budget_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    uint8_t nonzero = 0;
    for (size_t i = 0; i < 32; i++) nonzero |= proof_digest[i];
    if (nonzero == 0) {
        errno = EKEYREJECTED;
        return -1;
    }
    uint32_t sealed = 0;
    if (bpf_map_lookup(g_sealed_fd, &(uint32_t){0}, &sealed) != 0 || sealed != 0) {
        errno = EPERM;
        return -1;
    }
    int index = protected_pid_index(pid);
    if (index < 0 || pidfd_alive(g_protected_pidfds[index]) != 0) {
        errno = ESRCH;
        return -1;
    }
    if (g_task_inventory_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    int pidfd_key = g_protected_pidfds[index];
    uint32_t inventory_slot = SEAL_GROUP_MAX + (uint32_t)index;
    struct seal_task_record record;
    if (bpf_map_lookup(g_task_storage_fd, &pidfd_key, &record) != 0)
        return -1;
    uint64_t cookie = 0;
    memcpy(&cookie, proof_digest, sizeof cookie);
    if (cookie == 0) cookie = UINT64_C(1);
    if (record.group_id != g_task_group_id ||
        record.generation != g_task_group_generation ||
        record.policy_id != g_task_policy_id ||
        record.lifecycle_state != SEAL_TASK_LIFECYCLE_ACTIVE) {
        errno = EKEYREJECTED;
        return -1;
    }
    uint64_t slot_bit = UINT64_C(1) << (unsigned)index;
    if (record.role == SEAL_TASK_ROLE_SUPERVISOR) {
        if (record.lease_cookie != cookie ||
            record.lease_expires_ns != lease_expires_ns ||
            record.inventory_slot != inventory_slot) {
            errno = EALREADY;
            return -1;
        }
        struct seal_task_inventory_record indexed;
        if (bpf_map_lookup(g_task_inventory_fd, &inventory_slot, &indexed) != 0)
            return -1;
        if (indexed.pid == (uint32_t)pid &&
            indexed.role == SEAL_TASK_ROLE_SUPERVISOR &&
            indexed.start_time == 0) {
            if ((g_supervisor_authorized_slots & slot_bit) == 0) {
                g_supervisor_authorized_slots |= slot_bit;
                g_supervisor_authorized_count++;
            }
            return 0;
        }
        indexed.pid = (uint32_t)pid;
        indexed.role = SEAL_TASK_ROLE_SUPERVISOR;
        indexed.start_time = 0; /* TASK_STORAGE group/gen is the stronger identity fence. */
        if (update_supervisor_inventory(inventory_slot, &indexed) != 0)
            return -1;
        if ((g_supervisor_authorized_slots & slot_bit) == 0) {
            g_supervisor_authorized_slots |= slot_bit;
            g_supervisor_authorized_count++;
        }
        g_task_group_lease_expires_ns = lease_expires_ns;
        fprintf(stderr, "arcum-seal: repaired supervisor inventory publication pid=%d generation=%llu\\n",
                (int)pid, (unsigned long long)generation);
        return 0;
    }
    if (record.role != SEAL_TASK_ROLE_PENDING || record.spawn_permit != 0 ||
        record.lease_cookie != 0) {
        errno = EPERM;
        return -1;
    }
    struct seal_task_record pending_record = record;
    record.role = SEAL_TASK_ROLE_SUPERVISOR;
    record.spawn_permit = SEAL_TASK_GROUP_DEFAULT_BUDGET;
    record.lease_cookie = cookie;
    record.lease_expires_ns = lease_expires_ns;
    record.inventory_slot = inventory_slot;
    record.reserved = 0;

    /* Publish the task-side identity first. A visible inventory slot must
     * never point at a still-pending TASK_STORAGE record. If the bounded
     * inventory write fails, restore the exact pre-authorization record. */
    if (update_supervisor_task_storage(pidfd_key, &record) != 0)
        return -1;
    struct seal_task_inventory_record inventory = {
        .pid = (uint32_t)pid,
        .role = SEAL_TASK_ROLE_SUPERVISOR,
        .start_time = 0, /* exact TASK_STORAGE group/gen remains the identity fence */
    };
    if (update_supervisor_inventory(inventory_slot, &inventory) != 0) {
        int saved = errno;
        if (update_supervisor_task_storage(pidfd_key, &pending_record) != 0) {
            int rollback_error = errno;
            fprintf(stderr,
                    "arcum-seal: supervisor publication rollback failed pid=%d update_errno=%d rollback_errno=%d\\n",
                    (int)pid, saved, rollback_error);
            errno = EUCLEAN;
            return -1;
        }
        errno = saved;
        return -1;
    }
    if ((g_supervisor_authorized_slots & slot_bit) == 0) {
        g_supervisor_authorized_slots |= slot_bit;
        g_supervisor_authorized_count++;
    }
    g_task_group_lease_expires_ns = lease_expires_ns;
    fprintf(stderr, "arcum-seal: owner lease authorized supervisor pid=%d generation=%llu\n",
            (int)pid, (unsigned long long)generation);
    return 0;
}

int arcum_seal_get_task_policy_id(uint32_t *policy_id_out) {
    uint64_t caller = 0;
    if (!policy_id_out) { errno = EINVAL; return -1; }
    *policy_id_out = 0;
    if (g_owner_pid_tgid == 0 || current_pid_tgid(&caller) != 0 ||
        caller != g_owner_pid_tgid) {
        errno = EPERM;
        return -1;
    }
    if (g_sealed_fd < 0 || g_task_storage_fd < 0 ||
        g_task_group_id == 0 || g_task_group_generation == 0 ||
        g_task_policy_id == 0) {
        errno = EINVAL;
        return -1;
    }
    *policy_id_out = g_task_policy_id;
    return 0;
}

int arcum_seal_verify_measured_exec_identity(
    uint64_t device, uint64_t inode, uint64_t size,
    const uint8_t expected_sha256[32]) {
    uint64_t caller = 0;
    uint32_t sealed = 0;
    uint8_t nonzero = 0, digest_diff = 0;
    struct seal_exec_key key;
    struct arcum_exec_measurement measurement, after;
    int retained_fd = -1;

    if (!expected_sha256 || device == 0 || inode == 0 || size == 0) {
        errno = EINVAL;
        return -1;
    }
    for (size_t i = 0; i < 32; i++) nonzero |= expected_sha256[i];
    if (nonzero == 0) {
        errno = EKEYREJECTED;
        return -1;
    }
    if (g_owner_pid_tgid == 0 || current_pid_tgid(&caller) != 0 ||
        caller != g_owner_pid_tgid) {
        errno = EPERM;
        return -1;
    }
    if (g_exec_allow_fd < 0 || g_sealed_fd < 0 ||
        g_exec_file_count == 0 || g_exec_file_count > SEAL_EXEC_MAX) {
        errno = EINVAL;
        return -1;
    }
    if (bpf_map_lookup(g_sealed_fd, &(uint32_t){0}, &sealed) != 0)
        return -1;
    if (sealed != 1) {
        errno = EPERM;
        return -1;
    }

    memset(&measurement, 0, sizeof measurement);
    memset(&after, 0, sizeof after);
    key.device = device;
    key.inode = inode;
    if (bpf_map_lookup(g_exec_allow_fd, &key, &measurement) != 0)
        return -1;
    if (measurement.version != 1 ||
        measurement.algorithm != ARCUM_EXEC_MEASURE_SHA256 ||
        measurement.device != device || measurement.inode != inode ||
        measurement.size != size ||
        !S_ISREG((mode_t)measurement.mode) ||
        !(measurement.mode & 0111u) ||
        (measurement.mode & (S_ISUID | S_ISGID)) != 0) {
        errno = EKEYREJECTED;
        goto fail;
    }
    for (size_t i = 0; i < sizeof measurement.digest; i++)
        digest_diff |= (uint8_t)(measurement.digest[i] ^ expected_sha256[i]);
    if (digest_diff != 0) {
        errno = EKEYREJECTED;
        goto fail;
    }

    /* Require a retained, still-measurable descriptor backing this exact
     * frozen allow-map entry. The BPF allow map is the authorization source;
     * this descriptor confirms the owner still pins the immutable inode. */
    for (size_t i = 0; i < g_exec_file_count; i++) {
        struct stat st;
        if (g_exec_file_fd[i] < 0 ||
            fstat(g_exec_file_fd[i], &st) != 0)
            continue;
        if ((uint64_t)st.st_dev == device &&
            (uint64_t)st.st_ino == inode &&
            (uint64_t)st.st_size == size) {
            retained_fd = g_exec_file_fd[i];
            break;
        }
    }
    if (retained_fd < 0 ||
        arcum_exec_measure_matches_fd(retained_fd, &measurement) != 0) {
        if (errno == 0) errno = ESTALE;
        goto fail;
    }

    if (bpf_map_lookup(g_exec_allow_fd, &key, &after) != 0 ||
        memcmp(&after, &measurement, sizeof measurement) != 0) {
        errno = ESTALE;
        goto fail;
    }
    memset(&measurement, 0, sizeof measurement);
    memset(&after, 0, sizeof after);
    return 0;

fail:
    {
        int saved = errno ? errno : EKEYREJECTED;
        memset(&measurement, 0, sizeof measurement);
        memset(&after, 0, sizeof after);
        errno = saved;
    }
    return -1;
}

int arcum_seal_verify_supervisor_pidfd(
    int pidfd, uint64_t expected_generation, uint32_t expected_policy_id,
    uint64_t expected_lease_expires_ns, const uint8_t proof_digest[32],
    struct arcum_seal_supervisor_receipt *out) {
    uint64_t caller = 0;
    pid_t pid = -1, pid_after = -1;
    uint32_t sealed = 0;
    uint8_t nonzero = 0;
    uint64_t expected_cookie = 0, now_ns;
    struct seal_task_record task, task_after;
    struct seal_task_inventory_record inventory, inventory_after;
    struct seal_group_budget_record budget, budget_after;
    struct timespec now_ts;
    int index;

    if (!out || pidfd < 0 || expected_generation == 0 ||
        expected_policy_id == 0 || expected_lease_expires_ns == 0 ||
        !proof_digest) {
        errno = EINVAL;
        return -1;
    }
    memset(out, 0, sizeof *out);
    for (size_t i = 0; i < 32; i++) nonzero |= proof_digest[i];
    if (nonzero == 0) {
        errno = EKEYREJECTED;
        return -1;
    }
    memcpy(&expected_cookie, proof_digest, sizeof expected_cookie);
    if (expected_cookie == 0) expected_cookie = UINT64_C(1);

    if (g_owner_pid_tgid == 0 || current_pid_tgid(&caller) != 0 ||
        caller != g_owner_pid_tgid) {
        errno = EPERM;
        return -1;
    }
    if (g_sealed_fd < 0 || g_task_storage_fd < 0 ||
        g_task_inventory_fd < 0 || g_group_budget_fd < 0 ||
        g_task_group_id == 0 || g_task_alloc_link < 0 ||
        g_task_free_link < 0 || g_task_fork_link < 0) {
        errno = EINVAL;
        return -1;
    }
    if (expected_generation != g_task_group_generation) {
        errno = ESTALE;
        return -1;
    }
    if (expected_policy_id != g_task_policy_id) {
        errno = EKEYREJECTED;
        return -1;
    }
    if (bpf_map_lookup(g_sealed_fd, &(uint32_t){0}, &sealed) != 0)
        return -1;
    if (sealed > 1) {
        errno = EPROTO;
        return -1;
    }
    if (pidfd_alive(pidfd) != 0 || pidfd_read_target(pidfd, &pid) != 0 ||
        pidfd_alive(pidfd) != 0)
        return -1;

    index = protected_pid_index(pid);
    if (index < 0 || (size_t)index >= g_protected_count ||
        g_protected_pidfds[index] < 0 ||
        pidfd_alive(g_protected_pidfds[index]) != 0) {
        errno = ESRCH;
        return -1;
    }
    pid_t retained_pid = -1;
    if (pidfd_read_target(g_protected_pidfds[index], &retained_pid) != 0 ||
        retained_pid != pid) {
        errno = ESTALE;
        return -1;
    }

    int retained_pidfd_key = g_protected_pidfds[index];
    if (bpf_map_lookup(g_task_storage_fd, &retained_pidfd_key, &task) != 0)
        return -1;
    if (task.role != SEAL_TASK_ROLE_SUPERVISOR) {
        errno = EACCES;
        return -1;
    }
    if (task.group_id != g_task_group_id ||
        task.generation != expected_generation ||
        task.policy_id != expected_policy_id ||
        task.lifecycle_state != SEAL_TASK_LIFECYCLE_ACTIVE ||
        task.lease_cookie != expected_cookie ||
        task.lease_expires_ns != expected_lease_expires_ns ||
        task.spawn_permit > SEAL_TASK_GROUP_DEFAULT_BUDGET ||
        task.reserved != 0 ||
        task.inventory_slot != SEAL_GROUP_MAX + (uint32_t)index) {
        errno = EKEYREJECTED;
        return -1;
    }

    if (clock_gettime(CLOCK_MONOTONIC, &now_ts) != 0 ||
        now_ts.tv_sec < 0 || now_ts.tv_nsec < 0 ||
        now_ts.tv_nsec >= 1000000000L ||
        (uint64_t)now_ts.tv_sec >
            (UINT64_MAX - (uint64_t)now_ts.tv_nsec) / UINT64_C(1000000000)) {
        errno = EOVERFLOW;
        return -1;
    }
    now_ns = (uint64_t)now_ts.tv_sec * UINT64_C(1000000000) +
             (uint64_t)now_ts.tv_nsec;
    if (task.lease_expires_ns <= now_ns) {
        errno = ETIMEDOUT;
        return -1;
    }

    if (bpf_map_lookup(g_group_budget_fd, &task.group_id, &budget) != 0)
        return -1;
    if (budget.generation != task.generation ||
        budget.policy_id != task.policy_id ||
        budget.remaining > SEAL_TASK_GROUP_DEFAULT_BUDGET) {
        errno = EKEYREJECTED;
        return -1;
    }
    if (bpf_map_lookup(g_task_inventory_fd, &task.inventory_slot,
                       &inventory) != 0)
        return -1;
    if (inventory.pid != (uint32_t)pid ||
        inventory.role != SEAL_TASK_ROLE_SUPERVISOR ||
        inventory.start_time != 0) {
        errno = EKEYREJECTED;
        return -1;
    }

    /* Re-read the identity-bearing task, inventory and budget immediately
     * before returning. Revocation or lease rewrite cannot hide behind the
     * first map snapshot. */
    if (bpf_map_lookup(g_task_storage_fd, &retained_pidfd_key,
                       &task_after) != 0 ||
        memcmp(&task_after, &task, sizeof task) != 0 ||
        task_after.role != SEAL_TASK_ROLE_SUPERVISOR ||
        task_after.lifecycle_state != SEAL_TASK_LIFECYCLE_ACTIVE) {
        errno = ESTALE;
        return -1;
    }
    if (bpf_map_lookup(g_task_inventory_fd, &task.inventory_slot,
                       &inventory_after) != 0 ||
        memcmp(&inventory_after, &inventory, sizeof inventory) != 0) {
        errno = ESTALE;
        return -1;
    }
    if (bpf_map_lookup(g_group_budget_fd, &task.group_id,
                       &budget_after) != 0 ||
        budget_after.generation != task.generation ||
        budget_after.policy_id != task.policy_id ||
        budget_after.remaining > SEAL_TASK_GROUP_DEFAULT_BUDGET) {
        errno = ESTALE;
        return -1;
    }

    if (pidfd_read_target(pidfd, &pid_after) != 0 || pid_after != pid ||
        pidfd_alive(pidfd) != 0 ||
        pidfd_alive(g_protected_pidfds[index]) != 0) {
        errno = ESTALE;
        return -1;
    }

    out->group_id = task.group_id;
    out->generation = task.generation;
    out->lease_expires_ns = task.lease_expires_ns;
    out->lease_cookie = task.lease_cookie;
    out->pid = (uint32_t)pid;
    out->policy_id = task.policy_id;
    out->inventory_slot = task.inventory_slot;
    out->spawn_permit = task.spawn_permit;
    return 0;
}

int arcum_seal_verify_workload_pidfd(
    int pidfd, uint64_t expected_generation, uint32_t expected_policy_id,
    struct arcum_seal_workload_receipt *out) {
    uint64_t caller = 0;
    pid_t pid = -1, pid_after = -1;
    int pidfd_key = pidfd;
    uint32_t sealed = 0;
    struct seal_task_record task;
    struct seal_group_budget_record budget;
    struct seal_task_inventory_record inventory;
    struct seal_task_inventory_identity_key identity_key;
    uint32_t identity_slot = UINT32_MAX;
    struct timespec now_ts;
    uint64_t now_ns;

    if (!out || pidfd < 0 || expected_generation == 0 ||
        expected_policy_id == 0) {
        errno = EINVAL;
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (g_owner_pid_tgid == 0 || current_pid_tgid(&caller) != 0 ||
        caller != g_owner_pid_tgid) {
        errno = EPERM;
        return -1;
    }
    if (g_sealed_fd < 0 || g_task_storage_fd < 0 ||
        g_task_inventory_fd < 0 || g_task_inventory_identity_fd < 0 ||
        g_group_budget_fd < 0 || g_task_group_id == 0 ||
        g_task_alloc_link < 0 || g_task_free_link < 0 ||
        g_task_fork_link < 0) {
        errno = EINVAL;
        return -1;
    }
    if (expected_generation != g_task_group_generation) {
        errno = ESTALE;
        return -1;
    }
    if (expected_policy_id != g_task_policy_id) {
        errno = EKEYREJECTED;
        return -1;
    }
    if (bpf_map_lookup(g_sealed_fd, &(uint32_t){0}, &sealed) != 0)
        return -1;
    /* The verifier is valid both before ARM (while an authorized supervisor
     * is consuming task_alloc permits) and after ARM. What matters is that
     * the kernel allocation/publication hooks are attached; no userspace
     * writer or seeding path is used here. */
    if (sealed > 1) {
        errno = EPROTO;
        return -1;
    }

    /* The pidfd is the stable TASK_STORAGE key. Never translate it to a PID
     * and then re-open by number; PID reuse must not redirect this read. */
    if (pidfd_alive(pidfd) != 0 ||
        pidfd_read_target(pidfd, &pid) != 0 ||
        pidfd_alive(pidfd) != 0)
        return -1;
    if (bpf_map_lookup(g_task_storage_fd, &pidfd_key, &task) != 0)
        return -1;

    if (task.role != SEAL_TASK_ROLE_WORKLOAD) {
        errno = EACCES;
        return -1;
    }
    if (task.group_id != g_task_group_id ||
        task.generation != expected_generation ||
        task.policy_id != expected_policy_id ||
        task.lifecycle_state != SEAL_TASK_LIFECYCLE_ACTIVE ||
        task.spawn_permit != 0 || task.lease_cookie == 0 ||
        task.lease_expires_ns == 0 || task.reserved != 0 ||
        task.inventory_slot >= SEAL_GROUP_MAX) {
        errno = EKEYREJECTED;
        return -1;
    }

    if (bpf_map_lookup(g_group_budget_fd, &task.group_id, &budget) != 0)
        return -1;
    if (budget.generation != task.generation ||
        budget.policy_id != task.policy_id ||
        budget.remaining > SEAL_TASK_GROUP_DEFAULT_BUDGET) {
        errno = EKEYREJECTED;
        return -1;
    }

    if (clock_gettime(CLOCK_MONOTONIC, &now_ts) != 0 ||
        now_ts.tv_sec < 0 || now_ts.tv_nsec < 0 ||
        now_ts.tv_nsec >= 1000000000L ||
        (uint64_t)now_ts.tv_sec >
            (UINT64_MAX - (uint64_t)now_ts.tv_nsec) / UINT64_C(1000000000)) {
        errno = EOVERFLOW;
        return -1;
    }
    now_ns = (uint64_t)now_ts.tv_sec * UINT64_C(1000000000) +
             (uint64_t)now_ts.tv_nsec;
    if (task.lease_expires_ns <= now_ns) {
        errno = ETIMEDOUT;
        return -1;
    }

    if (bpf_map_lookup(g_task_inventory_fd, &task.inventory_slot,
                       &inventory) != 0)
        return -1;
    if (inventory.pid != (uint32_t)pid ||
        inventory.role != SEAL_TASK_ROLE_WORKLOAD ||
        inventory.start_time == 0) {
        errno = EKEYREJECTED;
        return -1;
    }

    /* Cross-check the kernel's exact (PID, task_struct.start_time) identity
     * index against the TASK_STORAGE slot. Do not derive start_time from
     * /proc/<pid>/stat: that ABI exposes clock ticks, not this raw BTF value. */
    memset(&identity_key, 0, sizeof identity_key);
    identity_key.pid = (uint32_t)pid;
    identity_key.start_time = inventory.start_time;
    if (bpf_map_lookup(g_task_inventory_identity_fd, &identity_key,
                       &identity_slot) != 0)
        return -1;
    if (identity_slot != task.inventory_slot) {
        errno = ESTALE;
        return -1;
    }

    /* Re-read all identity-bearing records at the end. A concurrent
     * Guardian revoke changes TASK_STORAGE lifecycle; task_free retires the
     * inventory/index. Neither race may be hidden by the first snapshot. */
    {
        struct seal_task_record task_after;
        struct seal_task_inventory_record inventory_after;
        struct seal_group_budget_record budget_after;
        uint32_t identity_slot_after = UINT32_MAX;

        if (bpf_map_lookup(g_task_storage_fd, &pidfd_key, &task_after) != 0 ||
            memcmp(&task_after, &task, sizeof task) != 0 ||
            task_after.role != SEAL_TASK_ROLE_WORKLOAD ||
            task_after.lifecycle_state != SEAL_TASK_LIFECYCLE_ACTIVE) {
            errno = ESTALE;
            return -1;
        }
        if (bpf_map_lookup(g_task_inventory_fd, &task.inventory_slot,
                           &inventory_after) != 0 ||
            memcmp(&inventory_after, &inventory, sizeof inventory) != 0) {
            errno = ESTALE;
            return -1;
        }
        if (bpf_map_lookup(g_task_inventory_identity_fd, &identity_key,
                           &identity_slot_after) != 0 ||
            identity_slot_after != task.inventory_slot) {
            errno = ESTALE;
            return -1;
        }
        if (bpf_map_lookup(g_group_budget_fd, &task.group_id,
                           &budget_after) != 0 ||
            budget_after.generation != task.generation ||
            budget_after.policy_id != task.policy_id ||
            budget_after.remaining > SEAL_TASK_GROUP_DEFAULT_BUDGET) {
            errno = ESTALE;
            return -1;
        }
    }

    /* Revalidate the descriptor and task liveness after all map reads. */
    if (pidfd_read_target(pidfd, &pid_after) != 0 ||
        pid_after != pid || pidfd_alive(pidfd) != 0)
        return -1;

    out->group_id = task.group_id;
    out->generation = task.generation;
    out->start_time = inventory.start_time;
    out->lease_expires_ns = task.lease_expires_ns;
    out->pid = (uint32_t)pid;
    out->policy_id = task.policy_id;
    out->inventory_slot = task.inventory_slot;
    out->reserved = 0;
    return 0;
}

/* Classic seccomp encodings. Do not use the eBPF BPF_* macros above.
 * Local layout matches struct sock_filter / sock_fprog.
 * kill(pid, 0) must be rejected here: the 6.1 kill_pid_info loop retries
 * forever when the LSM returns -ESRCH for a pid that still exists.
 * Signal 0 is the existence probe. A non-zero signal still enters the
 * kernel, where the LSM returns -EPERM. */
#if defined(__x86_64__)
static int install_pidfd_blindfold(void) {
    struct {
        uint16_t code;
        uint8_t jt;
        uint8_t jf;
        uint32_t k;
    } f[] = {
        {0x20, 0, 0, 4},            /* 0 A = arch */
        {0x15, 1, 0, 0xc000003eu},  /* 1 jeq x86_64 -> 3 else 2 */
        {0x06, 0, 0, 0x7fff0000u},  /* 2 ret ALLOW */
        {0x20, 0, 0, 0},            /* 3 A = nr */
        {0x15, 0, 1, 272},          /* 4 unshare -> 5 */
        {0x06, 0, 0, 0x00050001u},  /* 5 ret ERRNO EPERM */
        {0x15, 0, 1, 308},          /* 6 setns -> 7 */
        {0x06, 0, 0, 0x00050001u},  /* 7 ret ERRNO EPERM */
        {0x15, 12, 0, 434},         /* 8 pidfd_open -> 21 */
        {0x15, 11, 0, 438},         /* 9 pidfd_getfd -> 21 */
        {0x15, 4, 0, 62},           /* 10 kill -> 15 */
        {0x15, 3, 0, 200},          /* 11 tkill -> 15 */
        {0x15, 2, 0, 424},          /* 12 pidfd_send_signal -> 15 */
        {0x15, 4, 0, 234},          /* 13 tgkill -> 18 */
        {0x06, 0, 0, 0x7fff0000u},  /* 14 ret ALLOW */
        {0x20, 0, 0, 24},           /* 15 A = args[1] signal */
        {0x15, 4, 0, 0},            /* 16 jeq 0 -> 21 else 17 */
        {0x06, 0, 0, 0x7fff0000u},  /* 17 ret ALLOW */
        {0x20, 0, 0, 32},           /* 18 A = args[2] */
        {0x15, 1, 0, 0},            /* 19 jeq 0 -> 21 else 20 */
        {0x06, 0, 0, 0x7fff0000u},  /* 20 ret ALLOW */
        {0x06, 0, 0, 0x00050003u},  /* 21 ret ERRNO ESRCH */
    };
    struct {
        unsigned short len;
        void *filter;
    } prog = {
        .len = (unsigned short)(sizeof f / sizeof f[0]),
        .filter = f,
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        fprintf(stderr, "arcum-seal: no_new_privs: %s\n", strerror(errno));
        return -1;
    }
    if (prctl(PR_SET_SECCOMP, 2 /* SECCOMP_MODE_FILTER */, &prog) != 0) {
        fprintf(stderr, "arcum-seal: pidfd blindfold: %s\n", strerror(errno));
        return -1;
    }
    fprintf(stderr, "arcum-seal: pidfd and signal-0 blindfold installed\n");
    return 0;
}

static int peek_bytes(pid_t pid, unsigned long addr, unsigned char *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        errno = 0;
        unsigned long word = (unsigned long)ptrace(PTRACE_PEEKDATA, pid,
                                                    (void *)(addr + off), 0);
        if (errno != 0) return -1;
        size_t chunk = sizeof word;
        if (chunk > n - off) chunk = n - off;
        memcpy(buf + off, &word, chunk);
        off += chunk;
    }
    return 0;
}

static int poke_bytes(pid_t pid, unsigned long addr, const unsigned char *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        unsigned long word = 0;
        size_t chunk = sizeof word;
        if (chunk > n - off) chunk = n - off;
        if (chunk != sizeof word) {
            errno = 0;
            word = (unsigned long)ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + off), 0);
            if (errno != 0) return -1;
        }
        memcpy(&word, buf + off, chunk);
        if (ptrace(PTRACE_POKEDATA, pid, (void *)(addr + off), (void *)word) != 0)
            return -1;
        off += chunk;
    }
    return 0;
}

static int trace_stop(pid_t pid) {
    for (int spins = 0; spins < 2000; spins++) {
        int status = 0;
        pid_t got = waitpid(pid, &status, __WALL | WNOHANG);
        if (got < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (got == 0) {
            usleep(1000);
            continue;
        }
        if (WIFSTOPPED(status)) return 0;
        return -1;
    }
    return -1;
}

static int first_exec_addr(pid_t pid, unsigned long *addr) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/maps", (int)pid);
    FILE *file = fopen(path, "r");
    if (!file) return -1;
    char line[256];
    int found = 0;
    while (fgets(line, sizeof line, file)) {
        unsigned long start = 0, end = 0;
        char perms[8];
        if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) != 3) continue;
        if (perms[0] == 'r' && perms[2] == 'x' && end > start + 4096) {
            *addr = start + 256;
            found = 1;
            break;
        }
    }
    fclose(file);
    return found ? 0 : -1;
}

/* Run close(fd) on a stopped task by borrowing an executable page.
 * The caller restores registers and detaches. */
static int run_close_stub(pid_t pid, const struct user_regs_struct *saved,
                          unsigned long code, int fd, long *rax_out) {
    unsigned char backup[24];
    unsigned char stub[24];
    memset(stub, 0x90, sizeof stub);
    size_t n = 0;
    uint64_t nr = 3;
    uint64_t arg = (uint64_t)fd;
    stub[n++] = 0x48;
    stub[n++] = 0xb8;
    memcpy(stub + n, &nr, 8);
    n += 8;
    stub[n++] = 0x48;
    stub[n++] = 0xbf;
    memcpy(stub + n, &arg, 8);
    n += 8;
    stub[n++] = 0x0f;
    stub[n++] = 0x05;
    stub[n++] = 0xcc;
    if (peek_bytes(pid, code, backup, sizeof backup) != 0) return -1;
    if (poke_bytes(pid, code, stub, sizeof stub) != 0) return -1;
    struct user_regs_struct regs = *saved;
    regs.rip = code;
    regs.rax = nr;
    regs.rdi = arg;
    regs.orig_rax = (unsigned long)-1;
    int rc = -1;
    if (ptrace(PTRACE_SETREGS, pid, 0, &regs) == 0 &&
        ptrace(PTRACE_CONT, pid, 0, 0) == 0 &&
        trace_stop(pid) == 0) {
        struct user_regs_struct after;
        if (ptrace(PTRACE_GETREGS, pid, 0, &after) == 0) {
            *rax_out = (long)after.rax;
            rc = 0;
        }
    }
    if (poke_bytes(pid, code, backup, sizeof backup) != 0) rc = -1;
    return rc;
}

/* Push the same blindfold into a task that already exists. Seccomp is
 * inherited only across fork, so a sibling forked before arm would
 * otherwise keep pidfd_open. The protected worker is included: its
 * children must not be a gap. */
static int inject_blindfold(pid_t pid, const struct user_regs_struct *saved,
                            unsigned long code) {
    unsigned long data = saved->rsp & ~7UL;
    if (data < 2048) return -1;
    data -= 1024;
    struct { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; } filt[] = {
        {0x20, 0, 0, 4},
        {0x15, 1, 0, 0xc000003eu},
        {0x06, 0, 0, 0x7fff0000u},
        {0x20, 0, 0, 0},
        {0x15, 0, 1, 272}, /* unshare -> EPERM */
        {0x06, 0, 0, 0x00050001u},
        {0x15, 0, 1, 308}, /* setns -> EPERM */
        {0x06, 0, 0, 0x00050001u},
        {0x15, 12, 0, 434},
        {0x15, 11, 0, 438},
        {0x15, 4, 0, 62},
        {0x15, 3, 0, 200},
        {0x15, 2, 0, 424},
        {0x15, 4, 0, 234},
        {0x06, 0, 0, 0x7fff0000u},
        {0x20, 0, 0, 24},
        {0x15, 4, 0, 0},
        {0x06, 0, 0, 0x7fff0000u},
        {0x20, 0, 0, 32},
        {0x15, 1, 0, 0},
        {0x06, 0, 0, 0x7fff0000u},
        {0x06, 0, 0, 0x00050003u},
    };
    if (poke_bytes(pid, data, (const unsigned char *)filt, sizeof filt) != 0)
        return -1;
    unsigned char rawp[16];
    memset(rawp, 0, sizeof rawp);
    unsigned short len = (unsigned short)(sizeof filt / sizeof filt[0]);
    unsigned long filt_addr = data;
    memcpy(rawp, &len, sizeof len);
    memcpy(rawp + 8, &filt_addr, sizeof filt_addr);
    if (poke_bytes(pid, data + 256, rawp, sizeof rawp) != 0) return -1;

    unsigned char stub[128];
    unsigned char backup[128];
    memset(stub, 0x90, sizeof stub);
    size_t n = 0;
    uint64_t v;
    stub[n++] = 0x48; stub[n++] = 0xb8; v = 157; memcpy(stub + n, &v, 8); n += 8;
    stub[n++] = 0x48; stub[n++] = 0xbf; v = 38; memcpy(stub + n, &v, 8); n += 8;
    stub[n++] = 0x48; stub[n++] = 0x31; stub[n++] = 0xf6;
    stub[n++] = 0x48; stub[n++] = 0x31; stub[n++] = 0xd2;
    stub[n++] = 0x4d; stub[n++] = 0x31; stub[n++] = 0xd2;
    stub[n++] = 0x4d; stub[n++] = 0x31; stub[n++] = 0xc0;
    stub[n++] = 0x0f; stub[n++] = 0x05;
    stub[n++] = 0x48; stub[n++] = 0xb8; v = 157; memcpy(stub + n, &v, 8); n += 8;
    stub[n++] = 0x48; stub[n++] = 0xbf; v = 22; memcpy(stub + n, &v, 8); n += 8;
    stub[n++] = 0x48; stub[n++] = 0xbe; v = 2; memcpy(stub + n, &v, 8); n += 8;
    stub[n++] = 0x48; stub[n++] = 0xba; v = data + 256; memcpy(stub + n, &v, 8); n += 8;
    stub[n++] = 0x4d; stub[n++] = 0x31; stub[n++] = 0xd2;
    stub[n++] = 0x4d; stub[n++] = 0x31; stub[n++] = 0xc0;
    stub[n++] = 0x0f; stub[n++] = 0x05;
    stub[n++] = 0xcc;
    if (n > sizeof stub) return -1;
    if (peek_bytes(pid, code, backup, sizeof backup) != 0) return -1;
    if (poke_bytes(pid, code, stub, sizeof stub) != 0) return -1;
    struct user_regs_struct regs = *saved;
    regs.rip = code;
    regs.orig_rax = (unsigned long)-1;
    long rax = -1;
    int rc = -1;
    if (ptrace(PTRACE_SETREGS, pid, 0, &regs) == 0 &&
        ptrace(PTRACE_CONT, pid, 0, 0) == 0 &&
        trace_stop(pid) == 0) {
        struct user_regs_struct after;
        if (ptrace(PTRACE_GETREGS, pid, 0, &after) == 0) {
            rax = (long)after.rax;
            if (rax == 0) rc = 0;
        }
    }
    if (poke_bytes(pid, code, backup, sizeof backup) != 0) rc = -1;
    if (rc != 0)
        fprintf(stderr, "arcum-seal: blindfold inject pid %d rax %ld\n", (int)pid, rax);
    return rc;
}

static int blindfold_existing_tasks(void) {
    DIR *proc = opendir("/proc");
    if (!proc) {
        fprintf(stderr, "arcum-seal: blindfold /proc: %s\n", strerror(errno));
        return -1;
    }
    pid_t self = getpid();
    int nblind = 0;
    struct dirent *ent;
    while ((ent = readdir(proc)) != NULL) {
        char *end = NULL;
        long pidv = strtol(ent->d_name, &end, 10);
        if (!end || *end || pidv <= 0 || pidv > INT_MAX) continue;
        pid_t pid = (pid_t)pidv;
        int is_guardian = 0;
        for (size_t gi = 0; gi < g_guardian_count; gi++)
            if (pid == g_guardian_pids[gi]) is_guardian = 1;
        if (pid == self || is_guardian) continue;
        char exe[64];
        char tmp[4];
        snprintf(exe, sizeof exe, "/proc/%d/exe", (int)pid);
        if (readlink(exe, tmp, sizeof tmp) < 0) continue;
        if (ptrace(PTRACE_SEIZE, pid, 0, 0) != 0 ||
            ptrace(PTRACE_INTERRUPT, pid, 0, 0) != 0 ||
            trace_stop(pid) != 0) {
            fprintf(stderr, "arcum-seal: blindfold stop %d: %s\n", (int)pid, strerror(errno));
            ptrace(PTRACE_DETACH, pid, 0, 0);
            closedir(proc);
            return -1;
        }
        struct user_regs_struct saved;
        unsigned long site = 0;
        int rc = 0;
        if (ptrace(PTRACE_GETREGS, pid, 0, &saved) != 0 ||
            first_exec_addr(pid, &site) != 0 ||
            inject_blindfold(pid, &saved, site) != 0) {
            rc = -1;
        }
        if (rc == 0 && ptrace(PTRACE_SETREGS, pid, 0, &saved) != 0) rc = -1;
        if (ptrace(PTRACE_DETACH, pid, 0, 0) != 0) rc = -1;
        if (rc != 0) {
            closedir(proc);
            return -1;
        }
        nblind++;
    }
    closedir(proc);
    fprintf(stderr, "arcum-seal: blindfolded %d existing task(s)\n", nblind);
    return 0;
}

static int collect_bpf_fds(pid_t pid, int *fds, int max, int *out_n) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/fd", (int)pid);
    DIR *dir = opendir(path);
    if (!dir) return 0;
    int n = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        char *end = NULL;
        long fd = strtol(ent->d_name, &end, 10);
        if (!end || *end || fd < 0 || fd > INT_MAX) continue;
        char linkpath[80];
        snprintf(linkpath, sizeof linkpath, "/proc/%d/fd/%ld", (int)pid, fd);
        char target[80];
        ssize_t got = readlink(linkpath, target, sizeof target - 1);
        if (got < 0) continue;
        target[got] = 0;
        if (!strstr(target, "bpf-link") && !strstr(target, "bpf_link")) continue;
        if (n >= max) {
            closedir(dir);
            return -1;
        }
        fds[n++] = (int)fd;
    }
    closedir(dir);
    *out_n = n;
    return 0;
}

/* S_PRIVATE bpf-link inodes skip security_inode_getattr, so a descriptor
 * opened before arm still fstats. Close those descriptors in every other
 * userspace task. The protected worker is left stopped in its own read. */
static int revoke_foreign_bpf_links(void) {
    DIR *proc = opendir("/proc");
    if (!proc) {
        fprintf(stderr, "arcum-seal: open /proc: %s\n", strerror(errno));
        return -1;
    }
    pid_t self = getpid();
    int revoked = 0;
    struct dirent *ent;
    while ((ent = readdir(proc)) != NULL) {
        char *end = NULL;
        long pidv = strtol(ent->d_name, &end, 10);
        if (!end || *end || pidv <= 0 || pidv > INT_MAX) continue;
        pid_t pid = (pid_t)pidv;
        if (pid == self || is_protected_pid(pid)) continue;
        int fds[64];
        int n = 0;
        if (collect_bpf_fds(pid, fds, 64, &n) != 0) {
            fprintf(stderr, "arcum-seal: too many bpf-link fds in pid %d\n", (int)pid);
            closedir(proc);
            return -1;
        }
        if (n == 0) continue;
        if (ptrace(PTRACE_SEIZE, pid, 0, 0) != 0 ||
            ptrace(PTRACE_INTERRUPT, pid, 0, 0) != 0 ||
            trace_stop(pid) != 0) {
            fprintf(stderr, "arcum-seal: cannot stop pid %d: %s\n", (int)pid, strerror(errno));
            ptrace(PTRACE_DETACH, pid, 0, 0);
            closedir(proc);
            return -1;
        }
        struct user_regs_struct saved;
        unsigned long code = 0;
        int rc = 0;
        if (ptrace(PTRACE_GETREGS, pid, 0, &saved) != 0 ||
            first_exec_addr(pid, &code) != 0) {
            rc = -1;
        }
        for (int i = 0; rc == 0 && i < n; i++) {
            long rax = -1;
            if (run_close_stub(pid, &saved, code, fds[i], &rax) != 0 || rax != 0) {
                fprintf(stderr, "arcum-seal: remote close pid %d fd %d rax %ld\n",
                        (int)pid, fds[i], rax);
                rc = -1;
                break;
            }
            revoked++;
        }
        if (rc == 0 && ptrace(PTRACE_SETREGS, pid, 0, &saved) != 0) rc = -1;
        if (ptrace(PTRACE_DETACH, pid, 0, 0) != 0) rc = -1;
        if (rc != 0) {
            closedir(proc);
            return -1;
        }
    }
    closedir(proc);
    fprintf(stderr, "arcum-seal: revoked %d foreign bpf-link fd(s)\n", revoked);
    return 0;
}

#elif defined(__aarch64__)
/* AArch64 counterpart to the x86-64 ptrace blindfold. The remote syscall
 * trampoline is `svc #0; brk #0`; x8 carries the syscall number and x0-x5
 * carry arguments. All code/data writes are restored before detach. */
static int get_arm64_regs(pid_t pid, struct user_pt_regs *regs) {
    struct iovec iov = {.iov_base = regs, .iov_len = sizeof *regs};
    if (ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)NT_PRSTATUS, &iov) != 0)
        return -1;
    return iov.iov_len == sizeof *regs ? 0 : -1;
}

static int set_arm64_regs(pid_t pid, const struct user_pt_regs *regs) {
    struct iovec iov = {.iov_base = (void *)regs, .iov_len = sizeof *regs};
    return ptrace(PTRACE_SETREGSET, pid, (void *)(uintptr_t)NT_PRSTATUS, &iov) == 0 ? 0 : -1;
}

static int peek_bytes(pid_t pid, unsigned long addr, unsigned char *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        errno = 0;
        unsigned long word = (unsigned long)ptrace(PTRACE_PEEKDATA, pid,
                                                    (void *)(addr + off), 0);
        if (errno != 0) return -1;
        size_t chunk = sizeof word;
        if (chunk > n - off) chunk = n - off;
        memcpy(buf + off, &word, chunk);
        off += chunk;
    }
    return 0;
}

static int poke_bytes(pid_t pid, unsigned long addr, const unsigned char *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        unsigned long word = 0;
        size_t chunk = sizeof word;
        if (chunk > n - off) chunk = n - off;
        if (chunk != sizeof word) {
            errno = 0;
            word = (unsigned long)ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + off), 0);
            if (errno != 0) return -1;
        }
        memcpy(&word, buf + off, chunk);
        if (ptrace(PTRACE_POKEDATA, pid, (void *)(addr + off), (void *)word) != 0)
            return -1;
        off += chunk;
    }
    return 0;
}

static int trace_stop(pid_t pid) {
    for (int spins = 0; spins < 2000; spins++) {
        int status = 0;
        pid_t got = waitpid(pid, &status, __WALL | WNOHANG);
        if (got < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (got == 0) { usleep(1000); continue; }
        return WIFSTOPPED(status) ? 0 : -1;
    }
    errno = ETIMEDOUT;
    return -1;
}

static int first_exec_addr(pid_t pid, unsigned long *addr) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/maps", (int)pid);
    FILE *file = fopen(path, "r");
    if (!file) return -1;
    char line[256];
    int found = 0;
    while (fgets(line, sizeof line, file)) {
        unsigned long start = 0, end = 0;
        char perms[8];
        if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) != 3) continue;
        if (perms[0] == 'r' && perms[2] == 'x' && end > start + 4096) {
            *addr = start + 256;
            found = 1;
            break;
        }
    }
    fclose(file);
    return found ? 0 : -1;
}

static int run_close_stub(pid_t pid, const struct user_pt_regs *saved,
                          unsigned long code, int fd, long *rax_out) {
    static const unsigned char stub[8] = {
        0x01, 0x00, 0x00, 0xd4, /* svc #0 */
        0x00, 0x00, 0x20, 0xd4  /* brk #0 */
    };
    unsigned char backup[sizeof stub];
    if (peek_bytes(pid, code, backup, sizeof backup) != 0) return -1;
    if (poke_bytes(pid, code, stub, sizeof stub) != 0) return -1;
    struct user_pt_regs regs = *saved;
    regs.pc = code;
    regs.regs[8] = 57; /* __NR_close */
    regs.regs[0] = (uint64_t)(uint32_t)fd;
    int rc = -1;
    if (set_arm64_regs(pid, &regs) == 0 &&
        ptrace(PTRACE_CONT, pid, 0, 0) == 0 && trace_stop(pid) == 0) {
        struct user_pt_regs after;
        if (get_arm64_regs(pid, &after) == 0) {
            *rax_out = (long)after.regs[0];
            rc = 0;
        }
    }
    if (poke_bytes(pid, code, backup, sizeof backup) != 0) rc = -1;
    return rc;
}

static int run_arm64_syscall(pid_t pid, const struct user_pt_regs *saved,
                             unsigned long code, uint64_t nr,
                             uint64_t a0, uint64_t a1, uint64_t a2,
                             uint64_t a3, uint64_t a4, long *result) {
    struct user_pt_regs regs = *saved;
    regs.pc = code;
    regs.regs[8] = nr;
    regs.regs[0] = a0;
    regs.regs[1] = a1;
    regs.regs[2] = a2;
    regs.regs[3] = a3;
    regs.regs[4] = a4;
    if (set_arm64_regs(pid, &regs) != 0 ||
        ptrace(PTRACE_CONT, pid, 0, 0) != 0 || trace_stop(pid) != 0)
        return -1;
    struct user_pt_regs after;
    if (get_arm64_regs(pid, &after) != 0) return -1;
    *result = (long)after.regs[0];
    return 0;
}

static int inject_blindfold(pid_t pid, const struct user_pt_regs *saved,
                            unsigned long code) {
    unsigned long data = saved->sp & ~15UL;
    if (data < 2048) return -1;
    data -= 1024;
    struct { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; } filt[] = {
        {0x20, 0, 0, 4},
        {0x15, 1, 0, 0xc00000b7u}, /* AUDIT_ARCH_AARCH64 */
        {0x06, 0, 0, 0x7fff0000u},
        {0x20, 0, 0, 0},
        {0x15, 0, 1, 97},          /* unshare -> EPERM */
        {0x06, 0, 0, 0x00050001u},
        {0x15, 0, 1, 268},         /* setns -> EPERM */
        {0x06, 0, 0, 0x00050001u},
        {0x15, 12, 0, 434},        /* pidfd_open */
        {0x15, 11, 0, 438},        /* pidfd_getfd */
        {0x15, 4, 0, 129},         /* kill */
        {0x15, 3, 0, 130},         /* tkill */
        {0x15, 2, 0, 424},         /* pidfd_send_signal */
        {0x15, 4, 0, 131},         /* tgkill */
        {0x06, 0, 0, 0x7fff0000u},
        {0x20, 0, 0, 24},
        {0x15, 4, 0, 0},
        {0x06, 0, 0, 0x7fff0000u},
        {0x20, 0, 0, 32},
        {0x15, 1, 0, 0},
        {0x06, 0, 0, 0x7fff0000u},
        {0x06, 0, 0, 0x00050003u}, /* ERRNO(ESRCH) */
    };
    if (poke_bytes(pid, data, (const unsigned char *)filt, sizeof filt) != 0)
        return -1;
    unsigned char rawp[16];
    memset(rawp, 0, sizeof rawp);
    unsigned short len = (unsigned short)(sizeof filt / sizeof filt[0]);
    unsigned long filt_addr = data;
    memcpy(rawp, &len, sizeof len);
    memcpy(rawp + 8, &filt_addr, sizeof filt_addr);
    if (poke_bytes(pid, data + 256, rawp, sizeof rawp) != 0) return -1;

    static const unsigned char stub[8] = {
        0x01, 0x00, 0x00, 0xd4, /* svc #0 */
        0x00, 0x00, 0x20, 0xd4  /* brk #0 */
    };
    unsigned char backup[sizeof stub];
    if (peek_bytes(pid, code, backup, sizeof backup) != 0) return -1;
    if (poke_bytes(pid, code, stub, sizeof stub) != 0) return -1;
    long result = -1;
    int rc = -1;
    /* PR_SET_NO_NEW_PRIVS must succeed before PR_SET_SECCOMP. */
    if (run_arm64_syscall(pid, saved, code, 167, PR_SET_NO_NEW_PRIVS,
                          1, 0, 0, 0, &result) == 0 && result == 0 &&
        run_arm64_syscall(pid, saved, code, 167, PR_SET_SECCOMP,
                          2, data + 256, 0, 0, &result) == 0 && result == 0)
        rc = 0;
    if (poke_bytes(pid, code, backup, sizeof backup) != 0) rc = -1;
    if (rc != 0)
        fprintf(stderr, "arcum-seal: arm64 blindfold inject pid %d x0 %ld\n", (int)pid, result);
    return rc;
}

static int blindfold_existing_tasks(void) {
    DIR *proc = opendir("/proc");
    if (!proc) return -1;
    pid_t self = getpid();
    int nblind = 0;
    struct dirent *ent;
    while ((ent = readdir(proc)) != NULL) {
        char *end = NULL;
        long pidv = strtol(ent->d_name, &end, 10);
        if (!end || *end || pidv <= 0 || pidv > INT_MAX) continue;
        pid_t pid = (pid_t)pidv;
        int is_guardian = 0;
        for (size_t gi = 0; gi < g_guardian_count; gi++)
            if (pid == g_guardian_pids[gi]) is_guardian = 1;
        if (pid == self || is_guardian) continue;
        char exe[64], tmp[4];
        snprintf(exe, sizeof exe, "/proc/%d/exe", (int)pid);
        if (readlink(exe, tmp, sizeof tmp) < 0) continue;
        if (ptrace(PTRACE_SEIZE, pid, 0, 0) != 0 ||
            ptrace(PTRACE_INTERRUPT, pid, 0, 0) != 0 || trace_stop(pid) != 0) {
            fprintf(stderr, "arcum-seal: arm64 blindfold stop %d: %s\n", (int)pid, strerror(errno));
            ptrace(PTRACE_DETACH, pid, 0, 0);
            closedir(proc);
            return -1;
        }
        struct user_pt_regs saved;
        unsigned long site = 0;
        int rc = get_arm64_regs(pid, &saved) == 0 &&
                 first_exec_addr(pid, &site) == 0 && inject_blindfold(pid, &saved, site) == 0 ? 0 : -1;
        if (rc == 0 && set_arm64_regs(pid, &saved) != 0) rc = -1;
        if (ptrace(PTRACE_DETACH, pid, 0, 0) != 0) rc = -1;
        if (rc != 0) { closedir(proc); return -1; }
        nblind++;
    }
    closedir(proc);
    fprintf(stderr, "arcum-seal: arm64 blindfolded %d existing task(s)\n", nblind);
    return 0;
}

static int collect_bpf_fds(pid_t pid, int *fds, int max, int *out_n) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/fd", (int)pid);
    DIR *dir = opendir(path);
    if (!dir) return 0;
    int n = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        char *end = NULL;
        long fd = strtol(ent->d_name, &end, 10);
        if (!end || *end || fd < 0 || fd > INT_MAX) continue;
        char linkpath[80], target[80];
        snprintf(linkpath, sizeof linkpath, "/proc/%d/fd/%ld", (int)pid, fd);
        ssize_t got = readlink(linkpath, target, sizeof target - 1);
        if (got < 0) continue;
        target[got] = 0;
        if (!strstr(target, "bpf-link") && !strstr(target, "bpf_link")) continue;
        if (n >= max) { closedir(dir); return -1; }
        fds[n++] = (int)fd;
    }
    closedir(dir);
    *out_n = n;
    return 0;
}

static int revoke_foreign_bpf_links(void) {
    DIR *proc = opendir("/proc");
    if (!proc) return -1;
    pid_t self = getpid();
    int revoked = 0;
    struct dirent *ent;
    while ((ent = readdir(proc)) != NULL) {
        char *end = NULL;
        long pidv = strtol(ent->d_name, &end, 10);
        if (!end || *end || pidv <= 0 || pidv > INT_MAX) continue;
        pid_t pid = (pid_t)pidv;
        if (pid == self || is_protected_pid(pid)) continue;
        int fds[64], n = 0;
        if (collect_bpf_fds(pid, fds, 64, &n) != 0) { closedir(proc); return -1; }
        if (n == 0) continue;
        if (ptrace(PTRACE_SEIZE, pid, 0, 0) != 0 ||
            ptrace(PTRACE_INTERRUPT, pid, 0, 0) != 0 || trace_stop(pid) != 0) {
            fprintf(stderr, "arcum-seal: arm64 cannot stop pid %d: %s\n", (int)pid, strerror(errno));
            ptrace(PTRACE_DETACH, pid, 0, 0);
            closedir(proc);
            return -1;
        }
        struct user_pt_regs saved;
        unsigned long code = 0;
        int rc = get_arm64_regs(pid, &saved) == 0 && first_exec_addr(pid, &code) == 0 ? 0 : -1;
        for (int i = 0; rc == 0 && i < n; i++) {
            long result = -1;
            if (run_close_stub(pid, &saved, code, fds[i], &result) != 0 || result != 0) {
                fprintf(stderr, "arcum-seal: arm64 remote close pid %d fd %d x0 %ld\n",
                        (int)pid, fds[i], result);
                rc = -1;
            } else revoked++;
        }
        if (rc == 0 && set_arm64_regs(pid, &saved) != 0) rc = -1;
        if (ptrace(PTRACE_DETACH, pid, 0, 0) != 0) rc = -1;
        if (rc != 0) { closedir(proc); return -1; }
    }
    closedir(proc);
    fprintf(stderr, "arcum-seal: arm64 revoked %d foreign bpf-link fd(s)\n", revoked);
    return 0;
}

static int install_pidfd_blindfold(void) {
    struct { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; } f[] = {
        {0x20, 0, 0, 4},
        {0x15, 1, 0, 0xc00000b7u},
        {0x06, 0, 0, 0x7fff0000u},
        {0x20, 0, 0, 0},
        {0x15, 0, 1, 97}, /* unshare -> EPERM */
        {0x06, 0, 0, 0x00050001u},
        {0x15, 0, 1, 268}, /* setns -> EPERM */
        {0x06, 0, 0, 0x00050001u},
        {0x15, 12, 0, 434},
        {0x15, 11, 0, 438},
        {0x15, 4, 0, 129},
        {0x15, 3, 0, 130},
        {0x15, 2, 0, 424},
        {0x15, 4, 0, 131},
        {0x06, 0, 0, 0x7fff0000u},
        {0x20, 0, 0, 24},
        {0x15, 4, 0, 0},
        {0x06, 0, 0, 0x7fff0000u},
        {0x20, 0, 0, 32},
        {0x15, 1, 0, 0},
        {0x06, 0, 0, 0x7fff0000u},
        {0x06, 0, 0, 0x00050003u},
    };
    struct { unsigned short len; void *filter; } prog = {
        .len = (unsigned short)(sizeof f / sizeof f[0]), .filter = f
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        fprintf(stderr, "arcum-seal: arm64 no_new_privs: %s\n", strerror(errno));
        return -1;
    }
    if (prctl(PR_SET_SECCOMP, 2, &prog) != 0) {
        fprintf(stderr, "arcum-seal: arm64 pidfd blindfold: %s\n", strerror(errno));
        return -1;
    }
    fprintf(stderr, "arcum-seal: arm64 pidfd and signal-0 blindfold installed\n");
    return 0;
}

#else
/* Unsupported architectures must fail closed rather than skip blindfolding. */
static int install_pidfd_blindfold(void) { errno = ENOTSUP; return -1; }
static int blindfold_existing_tasks(void) { errno = ENOTSUP; return -1; }
static int revoke_foreign_bpf_links(void) { errno = ENOTSUP; return -1; }
#endif

static int wait_task_admission_drained(void) {
    const uint32_t key = 0;
    struct timespec start, now, pause = {.tv_sec = 0, .tv_nsec = 1000000};
    if (g_task_admission_state_fd < 0 ||
        clock_gettime(CLOCK_MONOTONIC, &start) != 0)
        return -1;
    const uint64_t start_ns = (uint64_t)start.tv_sec * UINT64_C(1000000000) +
                              (uint64_t)start.tv_nsec;
    for (;;) {
        uint64_t state = 0;
        if (bpf_map_lookup(g_task_admission_state_fd, &key, &state) != 0)
            return -1;
        if ((state & 1U) == 0) {
            errno = EPROTO; /* revoke pass did not close the gate */
            return -1;
        }
        if ((state >> 1) == 0) {
            fprintf(stderr, "arcum-seal: task-admission-drain closed=1 in_flight=0\n");
            return 0;
        }
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
            return -1;
        uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                          (uint64_t)now.tv_nsec;
        if (now_ns - start_ns >= UINT64_C(5000000000)) {
            errno = ETIMEDOUT;
            fprintf(stderr, "arcum-seal: task admission drain timeout state=%llu\n",
                    (unsigned long long)state);
            return -1; /* fail closed: never start the kill pass with pending forks */
        }
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
        pause.tv_sec = 0;
        pause.tv_nsec = 1000000;
    }
}

static int run_group_reaper(uint64_t generation,
                            struct arcum_seal_reap_result *out) {
    uint64_t caller = 0;
    struct seal_reap_stats before, after;
    const uint32_t key = 0;
    if (!out || generation == 0 || current_pid_tgid(&caller) != 0 ||
        (caller != g_owner_pid_tgid && caller != g_guardian_local_pid_tgid)) {
        fprintf(stderr, "guardian-debug: caller gate caller=%llu owner=%llu guardian=%llu\n",
                (unsigned long long)caller,
                (unsigned long long)g_owner_pid_tgid,
                (unsigned long long)g_guardian_local_pid_tgid);
        errno = EPERM;
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (g_task_reap_iter_link_fd < 0 || g_task_reap_revoke_link_fd < 0 ||
        g_task_reap_stats_fd < 0 || g_task_admission_state_fd < 0 ||
        g_sealed_fd < 0 || g_task_group_generation != generation) {
        fprintf(stderr, "guardian-debug: descriptor/generation gate iter=%d revoke=%d stats=%d admission=%d sealed=%d generation=%llu requested=%llu\n",
                g_task_reap_iter_link_fd, g_task_reap_revoke_link_fd,
                g_task_reap_stats_fd, g_task_admission_state_fd, g_sealed_fd,
                (unsigned long long)g_task_group_generation,
                (unsigned long long)generation);
        errno = EINVAL;
        return -1;
    }
    uint32_t sealed = 0;
    if (bpf_map_lookup(g_sealed_fd, &key, &sealed) != 0 || sealed != 1) {
        fprintf(stderr, "guardian-debug: sealed lookup failed value=%u errno=%d caller=%llu\n",
                sealed, errno, (unsigned long long)caller);
        errno = EPERM;
        return -1;
    }
    if (bpf_map_lookup(g_task_reap_stats_fd, &key, &before) != 0) {
        fprintf(stderr, "arcum-seal: group reaper stats-before failed: %s\\n", strerror(errno)); return -1;
    }
    int links[2] = {g_task_reap_revoke_link_fd, g_task_reap_iter_link_fd};
    for (size_t pass = 0; pass < 2; pass++) {
        int iter_fd = bpf_iter_create(links[pass]);
        if (iter_fd < 0) {
            fprintf(stderr, "arcum-seal: create task-reaper pass %zu: %s\n",
                    pass, strerror(errno));
            return -1;
        }
        uint8_t buffer[4096];
        ssize_t n;
        do {
            n = read(iter_fd, buffer, sizeof buffer);
        } while (n < 0 && errno == EINTR);
        int read_errno = errno;
        fprintf(stderr, "arcum-seal: task-reaper pass=%zu read=%zd errno=%d\n",
                pass, n, read_errno);
        if (close(iter_fd) != 0 && n >= 0) {
            n = -1;
            read_errno = errno;
        }
        if (n < 0) {
            errno = read_errno;
            fprintf(stderr, "arcum-seal: task-reaper pass %zu read: %s\n",
                    pass, strerror(errno));
            return -1;
        }
        if (pass == 0 && wait_task_admission_drained() != 0) {
            fprintf(stderr, "arcum-seal: task admission drain failed: %s\n",
                    strerror(errno));
            return -1;
        }
    }
    if (bpf_map_lookup(g_task_reap_stats_fd, &key, &after) != 0) {
        fprintf(stderr, "arcum-seal: group reaper stats-after failed: %s\\n", strerror(errno)); return -1;
    }
    if (after.matched < before.matched || after.signaled < before.signaled ||
        after.failed < before.failed) {
        errno = EOVERFLOW;
        return -1;
    }
    fprintf(stderr,
            "arcum-seal: bounded task index scanned=%llu storage=%llu group=%llu role=%llu lifecycle=%llu revoked=%llu identity=%llu matched=%llu signaled=%llu failed=%llu\\n",
            (unsigned long long)(after.iterated - before.iterated),
            (unsigned long long)(after.storage_found - before.storage_found),
            (unsigned long long)(after.group_match - before.group_match),
            (unsigned long long)(after.role_match - before.role_match),
            (unsigned long long)(after.lifecycle_match - before.lifecycle_match),
            (unsigned long long)(after.supervisor_revoked - before.supervisor_revoked),
            (unsigned long long)(after.identity_match - before.identity_match),
            (unsigned long long)(after.matched - before.matched),
            (unsigned long long)(after.signaled - before.signaled),
            (unsigned long long)(after.failed - before.failed));
    out->matched = after.matched - before.matched;
    out->signaled = after.signaled - before.signaled;
    out->failed = after.failed - before.failed;
    if (out->failed != 0 || out->matched != out->signaled) {
        errno = EAGAIN;
        fprintf(stderr,
                "arcum-seal: group reaper incomplete matched=%llu signaled=%llu failed=%llu\\n",
                (unsigned long long)out->matched,
                (unsigned long long)out->signaled,
                (unsigned long long)out->failed);
        return -1;
    }
    fprintf(stderr,
            "arcum-seal: revoked group scan matched=%llu sent-SIGKILL=%llu failed=%llu\\n",
            (unsigned long long)out->matched,
            (unsigned long long)out->signaled,
            (unsigned long long)out->failed);
    return 0;
}

static uint64_t group_contains_owner_process(void) {
    pid_t owner_pid = (pid_t)(uint32_t)(g_owner_pid_tgid >> 32);
    if (owner_pid <= 0 || owner_pid != getpid()) return 0;
    for (size_t i = 0; i < g_protected_count; i++)
        if (g_protected_pids[i] == owner_pid) return 1;
    return 0;
}

int arcum_seal_guardian_export_fds(int out_fds[5]) {
    uint64_t caller = 0;
    if (current_pid_tgid(&caller) != 0 || caller != g_owner_pid_tgid) {
        errno = EPERM;
        return -1;
    }
    if (!out_fds || g_task_reap_revoke_link_fd < 0 ||
        g_task_reap_iter_link_fd < 0 || g_task_reap_stats_fd < 0 ||
        g_task_admission_state_fd < 0 || g_sealed_fd < 0 ||
        g_task_group_generation == 0 ||
        g_task_group_lease_expires_ns == 0) {
        errno = EINVAL;
        return -1;
    }
    const int source[5] = {
        g_task_reap_revoke_link_fd,
        g_task_reap_iter_link_fd,
        g_task_reap_stats_fd,
        g_task_admission_state_fd,
        g_sealed_fd,
    };
    for (size_t i = 0; i < 5; i++)
        out_fds[i] = -1;
    for (size_t i = 0; i < 5; i++) {
        out_fds[i] = fcntl(source[i], F_DUPFD_CLOEXEC, 3);
        if (out_fds[i] < 0) {
            int saved = errno;
            for (size_t j = 0; j < i; j++)
                close(out_fds[j]);
            for (size_t j = 0; j < 5; j++)
                out_fds[j] = -1;
            errno = saved;
            return -1;
        }
    }
    return 0;
}

int arcum_seal_guardian_export_owner_pidfd(void) {
    uint64_t caller = 0;
    if (g_owner_pid_tgid == 0 || current_pid_tgid(&caller) != 0 ||
        caller != g_owner_pid_tgid ||
        (uint32_t)(g_owner_pid_tgid >> 32) != (uint32_t)g_owner_pid_tgid) {
        errno = EPERM;
        return -1;
    }
    pid_t owner_tgid = (pid_t)(uint32_t)(g_owner_pid_tgid >> 32);
    if (owner_tgid <= 0 || owner_tgid != getpid()) {
        errno = EKEYREJECTED;
        return -1;
    }
    return pidfd_open_target(owner_tgid);
}

int arcum_seal_guardian_prepare(void) {
    uint64_t identity = 0;
    if (current_pid_tgid(&identity) != 0 ||
        (uint32_t)(identity >> 32) != (uint32_t)getpid() ||
        (uint32_t)identity != (uint32_t)getpid()) {
        errno = EPERM;
        return -1;
    }
    /* The Guardian installs its own pidfd/signal-zero blindfold before it
     * announces readiness. ARM deliberately skips ptrace injection for it. */
    if (install_pidfd_blindfold() != 0)
        return -1;
    g_guardian_local_pid_tgid = identity;
    return 0;
}

int arcum_seal_guardian_attach(int revoke_link_fd, int kill_link_fd,
                               int stats_fd, int admission_state_fd,
                               int sealed_fd, uint64_t generation,
                               uint64_t lease_expires_ns) {
    uint64_t identity = 0;
    if (revoke_link_fd < 0 || kill_link_fd < 0 || stats_fd < 0 ||
        admission_state_fd < 0 || sealed_fd < 0 || generation == 0 ||
        lease_expires_ns == 0 || current_pid_tgid(&identity) != 0 ||
        identity == 0 || identity != g_guardian_local_pid_tgid) {
        errno = EINVAL;
        return -1;
    }
    g_task_reap_revoke_link_fd = revoke_link_fd;
    g_task_reap_iter_link_fd = kill_link_fd;
    g_task_reap_stats_fd = stats_fd;
    g_task_admission_state_fd = admission_state_fd;
    g_sealed_fd = sealed_fd;
    g_task_group_generation = generation;
    g_task_group_lease_expires_ns = lease_expires_ns;
    return 0;
}

int arcum_seal_guardian_monitor(int owner_pidfd,
                                struct arcum_seal_reap_result *out) {
    if (owner_pidfd < 0 || out == NULL ||
        g_guardian_local_pid_tgid == 0) {
        errno = EINVAL;
        return -1;
    }
    for (;;) {
        struct timespec now;
        int clock_ok = clock_gettime(CLOCK_MONOTONIC, &now) == 0;
        uint64_t now_ns = clock_ok
            ? (uint64_t)now.tv_sec * UINT64_C(1000000000) +
              (uint64_t)now.tv_nsec : 0;
        int expired = clock_ok && now_ns >= g_task_group_lease_expires_ns;
        int owner_dead = !clock_ok;
        if (!clock_ok)
            fprintf(stderr, "arcum-guardian: monotonic clock failure; forcing immediate revoke\n");
        if (!expired && !owner_dead) {
            uint64_t remaining = g_task_group_lease_expires_ns - now_ns;
            int timeout_ms = remaining / UINT64_C(1000000) > INT_MAX
                ? INT_MAX : (int)((remaining + UINT64_C(999999)) /
                                  UINT64_C(1000000));
            struct pollfd owner = {.fd = owner_pidfd, .events = POLLIN};
            int ready;
            do { ready = poll(&owner, 1, timeout_ms); }
            while (ready < 0 && errno == EINTR);
            if (ready < 0) {
                owner_dead = 1;
                fprintf(stderr, "arcum-guardian: owner pidfd poll failed errno=%d; forcing immediate revoke\n",
                        errno);
            } else if (ready > 0) {
                /* Any unexpected pidfd poll event is treated as owner loss;
                 * it must never leave live members after monitor uncertainty. */
                owner_dead = 1;
                fprintf(stderr, "arcum-guardian: owner pidfd event revents=0x%x\n", owner.revents);
            } else if (ready == 0) {
                expired = 1;
                fprintf(stderr, "arcum-guardian: lease deadline reached without owner pidfd readiness\n");
            }
        }
        if (!owner_dead && !expired)
            continue;

        int rc = expired
            ? arcum_seal_reap_expired_group(g_task_group_generation,
                                             g_task_group_lease_expires_ns,
                                             out)
            : arcum_seal_revoke_group_now(g_task_group_generation, out);
        if (rc != 0 && expired && errno == EAGAIN) {
            struct timespec short_pause = {.tv_sec = 0, .tv_nsec = 5000000};
            while (nanosleep(&short_pause, &short_pause) != 0 && errno == EINTR) {}
            continue;
        }
        if (rc == 0 && out->failed == 0 && out->matched == out->signaled) {
            fprintf(stderr,
                    "arcum-guardian: revoke complete reason=%s matched=%llu signaled=%llu failed=%llu\\n",
                    expired ? "lease-expired" : "owner-dead",
                    (unsigned long long)out->matched,
                    (unsigned long long)out->signaled,
                    (unsigned long long)out->failed);
            return 0;
        }
        int saved = (rc == 0) ? EIO : errno;
        fprintf(stderr,
                "arcum-guardian: revoke attempt failed reason=%s errno=%d; retrying while admission remains fail-closed\\n",
                expired ? "lease-expired" : "owner-dead", saved);
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 50000000};
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
        /* Owner death/expiry is latched: never return to passive monitoring. */
        owner_dead = 1;
        expired = 0;
    }
}

int arcum_seal_guardian_monitor_standby(int primary_pidfd, int completion_fd,
                                        struct arcum_seal_reap_result *out) {
    if (primary_pidfd < 0 || completion_fd < 0 || out == NULL ||
        g_guardian_local_pid_tgid == 0) {
        errno = EINVAL;
        return -1;
    }
    /* Standby waits for either an explicit completed-reaper token or primary
     * Guardian death. Completion means the first peer already reaped the
     * group; pidfd death without a token means takeover is required. */
    for (;;) {
        struct pollfd watched[2] = {
            {.fd = primary_pidfd, .events = POLLIN},
            {.fd = completion_fd, .events = POLLIN},
        };
        int ready;
        do { ready = poll(watched, 2, -1); }
        while (ready < 0 && errno == EINTR);
        if (ready > 0 && (watched[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            char completion = 0;
            ssize_t n;
            do { n = read(completion_fd, &completion, 1); }
            while (n < 0 && errno == EINTR);
            if (n == 1 && completion == 'D') {
                memset(out, 0, sizeof *out);
                fprintf(stderr,
                        "arcum-guardian-standby: primary completed reaper; clean standby exit\n");
                return 0;
            }
        }
        fprintf(stderr,
                "arcum-guardian-standby: primary pidfd event ready=%d pidfd=0x%x completion=0x%x errno=%d; takeover\n",
                ready, watched[0].revents, watched[1].revents, errno);
        int rc = arcum_seal_revoke_group_now(g_task_group_generation, out);
        if (rc == 0 && out->failed == 0 &&
            out->matched == out->signaled) {
            fprintf(stderr,
                    "arcum-guardian-standby: failover revoke complete matched=%llu signaled=%llu failed=%llu\n",
                    (unsigned long long)out->matched,
                    (unsigned long long)out->signaled,
                    (unsigned long long)out->failed);
            return 0;
        }
        int saved = rc == 0 ? EIO : errno;
        fprintf(stderr,
                "arcum-guardian-standby: failover revoke incomplete errno=%d matched=%llu signaled=%llu failed=%llu; retrying\n",
                saved, (unsigned long long)out->matched,
                (unsigned long long)out->signaled,
                (unsigned long long)out->failed);
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 50000000};
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
        /* Primary death is latched; no path returns to standby monitoring. */
    }
}

int arcum_seal_reap_expired_group(uint64_t generation,
                                   uint64_t lease_expires_ns,
                                   struct arcum_seal_reap_result *out) {
    struct timespec now;
    if (lease_expires_ns == 0 || lease_expires_ns != g_task_group_lease_expires_ns) {
        errno = EKEYREJECTED;
        return -1;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                      (uint64_t)now.tv_nsec;
    if (now_ns < lease_expires_ns) {
        errno = EAGAIN;
        return -1;
    }
    if (run_group_reaper(generation, out) != 0) return -1;
    out->self_member = group_contains_owner_process();
    return 0;
}

int arcum_seal_revoke_group_now(uint64_t generation,
                                struct arcum_seal_reap_result *out) {
    if (run_group_reaper(generation, out) != 0) return -1;
    out->self_member = group_contains_owner_process();
    return 0;
}

int arcum_seal_arm(void) {
    uint64_t current_owner;
    if (g_sealed_fd < 0 || g_pids_fd < 0 || g_owner_fd < 0 || g_owner_tid_fd < 0 ||
        g_task_reap_stats_fd < 0 || g_task_reap_progress_fd < 0 || g_task_reap_iter_link_fd < 0 || g_task_reap_revoke_link_fd < 0 ||
        g_task_admission_state_fd < 0 || g_task_admission_pending_fd < 0 ||
        g_task_inventory_fd < 0 || g_task_inventory_identity_fd < 0 ||
        g_task_free_link < 0 || g_task_fork_link < 0 || g_nowned != SEAL_LINK_COUNT ||
        g_ptrace_link < 0 || g_kill_link < 0 || g_protected_count == 0 ||
        g_supervisor_authorized_count != g_protected_count) {
        fprintf(stderr, "arcum-seal: arm refused: links/maps missing\n");
        return -1;
    }
    if (current_pid_tgid(&current_owner) != 0 || current_owner != g_owner_pid_tgid) {
        errno = EPERM;
        fprintf(stderr, "arcum-seal: arm must run on the original owner thread\n");
        return -1;
    }
    const uint32_t sealed_key = 0, one = 1;
    uint8_t pid_val = 0;
    uint32_t sealed_val = 0;
#ifndef ARCUM_LINK_TESTING
    if (g_guardian_count != SEAL_GUARDIAN_MAX) {
        errno = EKEYREJECTED;
        fprintf(stderr, "arcum-seal: ARM requires both active Guardian slots\n");
        return -1;
    }
#else
    if (g_guardian_count == 0) {
        errno = EKEYREJECTED;
        fprintf(stderr, "arcum-seal: ARM requires an active Guardian\n");
        return -1;
    }
#endif
    for (size_t guardian_index = 0;
         guardian_index < g_guardian_count; guardian_index++) {
        struct seal_task_record guardian_record;
        uint32_t guardian_pid_key = (uint32_t)g_guardian_pids[guardian_index];
        uint8_t guardian_pid_value = 0;
        if (g_guardian_pidfds[guardian_index] < 0 ||
            pidfd_alive(g_guardian_pidfds[guardian_index]) != 0 ||
            bpf_map_lookup(g_pids_fd, &guardian_pid_key,
                           &guardian_pid_value) != 0 ||
            guardian_pid_value != 1 ||
            bpf_map_lookup(g_task_storage_fd,
                           &g_guardian_pidfds[guardian_index],
                           &guardian_record) != 0 ||
            guardian_record.role != SEAL_TASK_ROLE_GUARDIAN ||
            guardian_record.lifecycle_state != SEAL_TASK_LIFECYCLE_ACTIVE ||
            guardian_record.spawn_permit != 0 ||
            guardian_record.inventory_slot != UINT32_MAX ||
            guardian_record.generation != g_task_group_generation ||
            guardian_record.group_id != g_task_group_id) {
            errno = EKEYREJECTED;
            fprintf(stderr,
                    "arcum-seal: Guardian slot %zu preflight failed; refusing ARM\n",
                    guardian_index + 1);
            return -1;
        }
    }
    /* Verify every enrolled member before installing seccomp blindfolds.
     * pidfd_alive uses poll readiness, not a signal-0 permission check. */
    for (size_t i = 0; i < g_protected_count; i++) {
        uint32_t pid_key = (uint32_t)g_protected_pids[i];
        pid_val = 0;
        if (pidfd_alive(g_protected_pidfds[i]) != 0 ||
            bpf_map_lookup(g_pids_fd, &pid_key, &pid_val) != 0 || pid_val != 1) {
            fprintf(stderr, "arcum-seal: group member %zu failed pidfd/map preflight\n", i);
            return -1;
        }
    }
    /* Revoke pre-held link fds and blind pidfd_open before sealed=1.
     * A failure here leaves the flag at 0. */
    if (revoke_foreign_bpf_links() != 0) return -1;
    if (blindfold_existing_tasks() != 0) return -1;
    for (size_t i = 0; i < g_protected_count; i++) {
        if (pidfd_alive(g_protected_pidfds[i]) != 0) {
            fprintf(stderr, "arcum-seal: group member %zu exited during arm preflight\n", i);
            return -1;
        }
    }
    if (install_pidfd_blindfold() != 0) return -1;
    if (bpf_map_freeze(g_pids_fd) != 0) {
        fprintf(stderr, "arcum-seal: freeze pids map: %s\n", strerror(errno));
        return -1;
    }
    if (bpf_map_freeze(g_task_storage_fd) != 0 ||
        bpf_map_freeze(g_group_budget_fd) != 0 ||
        bpf_map_freeze(g_task_admission_state_fd) != 0 ||
        bpf_map_freeze(g_task_admission_pending_fd) != 0 ||
        bpf_map_freeze(g_task_inventory_fd) != 0 ||
        bpf_map_freeze(g_task_inventory_identity_fd) != 0 ||
        bpf_map_freeze(g_task_reap_progress_fd) != 0 ||
        bpf_map_freeze(g_exec_allow_fd) != 0 ||
        bpf_map_freeze(g_task_reap_stats_fd) != 0) {
        fprintf(stderr, "arcum-seal: freeze TASK_STORAGE/group budget: %s\\n",
                strerror(errno));
        return -1;
    }
    {
        uint32_t progress_probe_key = 0;
        uint32_t progress_probe_value = SEAL_REAP_PROGRESS_UNTOUCHED;
        if (bpf_map_update(g_task_reap_progress_fd, &progress_probe_key,
                           &progress_probe_value, 0) == 0 || errno != EPERM) {
            fprintf(stderr, "arcum-seal: reaper progress map was not frozen against userspace updates\n");
            return -1;
        }
    }
    {
        uint32_t probe_key = (uint32_t)g_protected_pids[0];
        uint8_t probe_value = 1;
        if (bpf_map_update(g_pids_fd, &probe_key, &probe_value, 0) == 0 ||
            errno != EPERM) {
            fprintf(stderr, "arcum-seal: pids map was not sealed against updates\n");
            return -1;
        }
    }

    {
        struct seal_exec_key forbidden_key = { .device = UINT64_MAX, .inode = UINT64_MAX };
        struct arcum_exec_measurement forbidden_measurement;
        memset(&forbidden_measurement, 0, sizeof forbidden_measurement);
        errno = 0;
        if (bpf_map_update(g_exec_allow_fd, &forbidden_key,
                           &forbidden_measurement, 0) == 0 || errno != EPERM) {
            fprintf(stderr, "arcum-seal: measured-exec map accepted user update after freeze\\n");
            return -1;
        }
    }

    {
        struct seal_task_record forbidden = {
            .group_id = g_task_group_id,
            .generation = g_task_group_generation,
            .role = SEAL_TASK_ROLE_SUPERVISOR,
            .lifecycle_state = SEAL_TASK_LIFECYCLE_ACTIVE,
            .spawn_permit = 1,
            .policy_id = g_task_policy_id,
            .lease_cookie = UINT64_C(1),
        };
        int pidfd_key = g_protected_pidfds[0];
        errno = 0;
        if (bpf_map_update(g_task_storage_fd, &pidfd_key, &forbidden, 0) == 0 ||
            errno != EPERM) {
            fprintf(stderr, "arcum-seal: frozen TASK_STORAGE accepted user update\\n");
            return -1;
        }
        struct seal_group_budget_record budget = {
            .generation = g_task_group_generation,
            .policy_id = g_task_policy_id,
            .remaining = SEAL_TASK_GROUP_DEFAULT_BUDGET,
        };
        errno = 0;
        if (bpf_map_update(g_group_budget_fd, &g_task_group_id, &budget, 0) == 0 ||
            errno != EPERM) {
            fprintf(stderr, "arcum-seal: frozen group budget accepted user update\\n");
            return -1;
        }
    }

    if (bpf_map_freeze(g_owner_fd) != 0) {
        fprintf(stderr, "arcum-seal: freeze owner map: %s\n", strerror(errno));
        return -1;
    }
    {
        const uint32_t key = 0;
        uint32_t owner = (uint32_t)getpid();
        if (bpf_map_update(g_owner_fd, &key, &owner, 0) == 0 || errno != EPERM) {
            fprintf(stderr, "arcum-seal: owner map was not sealed against updates\n");
            return -1;
        }
    }
    if (bpf_map_freeze(g_owner_tid_fd) != 0) {
        fprintf(stderr, "arcum-seal: freeze owner pid_tgid map: %s\n", strerror(errno));
        return -1;
    }
    {
        const uint32_t key = 0;
        uint64_t owner = current_owner;
        if (bpf_map_update(g_owner_tid_fd, &key, &owner, 0) == 0 || errno != EPERM) {
            fprintf(stderr, "arcum-seal: owner pid_tgid map was not sealed against updates\n");
            return -1;
        }
    }

    if (bpf_map_update(g_sealed_fd, &sealed_key, &one, 0) != 0) {
        fprintf(stderr, "arcum-seal: arm sealed flag: %s\n", strerror(errno));
        return -1;
    }
    if (bpf_map_freeze(g_sealed_fd) != 0) {
        fprintf(stderr, "arcum-seal: freeze sealed map: %s\n", strerror(errno));
        return -1;
    }
    if (bpf_map_lookup(g_sealed_fd, &sealed_key, &sealed_val) != 0 ||
        sealed_val != 1) {
        fprintf(stderr, "arcum-seal: sealed flag verification failed\n");
        return -1;
    }
    if (bpf_map_update(g_sealed_fd, &sealed_key, &one, 0) == 0 ||
        errno != EPERM) {
        fprintf(stderr, "arcum-seal: sealed flag is still writable\n");
        return -1;
    }

    fprintf(stderr, "arcum-seal: SEALED — LSM links active; map state frozen\n");
    return 0;
}

#ifdef ARCUM_LINK_TESTING
/* T-099: test-only bpffs pins of the EXACT links this harness created.
 * Pinning can survive FD closure; guest root can still unlink these pins.
 * Never enabled in the production broker. */
int arcum_seal_test_pin_owned_links(void) {
    if (g_ptrace_link < 0 || g_kill_link < 0) {
        errno = EINVAL;
        return -1;
    }
    if (arcum_mkdir_p("/sys/fs/bpf/arcum", 0700) != 0) return -1;
    if (bpf_obj_pin(g_ptrace_link, "/sys/fs/bpf/arcum/t099-ptrace-link") != 0)
        return -1;
    if (bpf_obj_pin(g_kill_link, "/sys/fs/bpf/arcum/t099-kill-link") != 0) {
        int saved = errno;
        (void)unlink("/sys/fs/bpf/arcum/t099-ptrace-link");
        errno = saved;
        return -1;
    }
    return 0;
}

/* DESTRUCTIVE, disposable guest only. Drop both link fds retained by this
 * exact seal instance. Do not build this helper into production binaries.
 * No BPF links are pinned by Arcum: losing all refs can remove the hooks.
 * The caller MUST demonstrate the pre-seal and sealed ptrace baselines. */
int arcum_seal_test_close_owned_links(void) {
    if (g_nowned != SEAL_LINK_COUNT || g_ptrace_link < 0 || g_kill_link < 0) {
        errno = EINVAL;
        return -1;
    }
    int failed = 0, err = 0;
    for (int i = 0; i < g_nowned; i++) {
        int fd = g_owned_links[i];
        g_owned_links[i] = -1;
        if (fd < 0) {
            failed = 1;
            err = EINVAL;
            continue;
        }
        if (close(fd) != 0) {
            failed = 1;
            err = errno ? errno : EIO;
        }
    }
    g_ptrace_link = -1;
    g_kill_link = -1;
    if (failed) {
        errno = err;
        return -1;
    }
    return 0;
}

/* Test-only: expose ONLY the link created by this harness.
 * Never compiled into the production broker binary. */
int arcum_seal_test_ptrace_link_id(uint32_t *out) {
    if (!out || g_ptrace_link < 0) { errno = EINVAL; return -1; }
    struct { uint32_t type, id, prog_id, tail[16]; } info;
    struct { uint32_t bpf_fd, info_len; uint64_t info; } attr;
    memset(&info, 0, sizeof info);
    memset(&attr, 0, sizeof attr);
    attr.bpf_fd = (uint32_t)g_ptrace_link;
    attr.info_len = sizeof info;
    attr.info = (uint64_t)(uintptr_t)&info;
    if (sys_bpf(15 /* BPF_OBJ_GET_INFO_BY_FD */, &attr, sizeof attr) != 0)
        return -1;
    if (!info.id) { errno = ENOENT; return -1; }
    *out = info.id;
    return 0;
}

/* T-109: query the kill-hook BPF link separately so another LSM
 * cannot conceal loss of Arcum's signal-protection attachment. */
int arcum_seal_test_kill_link_id(uint32_t *out) {
    if (!out || g_kill_link < 0) { errno = EINVAL; return -1; }
    struct { uint32_t type, id, prog_id, tail[16]; } info;
    struct { uint32_t bpf_fd, info_len; uint64_t info; } attr;
    memset(&info, 0, sizeof info);
    memset(&attr, 0, sizeof attr);
    attr.bpf_fd = (uint32_t)g_kill_link;
    attr.info_len = sizeof info;
    attr.info = (uint64_t)(uintptr_t)&info;
    if (sys_bpf(15 /* BPF_OBJ_GET_INFO_BY_FD */, &attr, sizeof attr) != 0)
        return -1;
    if (!info.id) { errno = ENOENT; return -1; }
    *out = info.id;
    return 0;
}


#ifndef BPF_LINK_UPDATE
#define BPF_LINK_UPDATE 29
#endif
/* Test-only: root already holds a duplicate of this link via
 * BPF_LINK_GET_FD_BY_ID. Ask the kernel to replace the ptrace program
 * with an allow-all LSM program. 0 means the link accepted a new program. */
int arcum_seal_test_replace_ptrace(void) {
    if (g_ptrace_link < 0 || g_ptrace_btf < 0) { errno = EINVAL; return -1; }
    struct bpf_raw_insn tiny[2];
    tiny[0] = I_MOV64_IMM(R0, 0);
    tiny[1] = I_EXIT();
    int prog = bpf_prog_load_lsm(tiny, 2, g_ptrace_btf, "arcum_allow", 1);
    if (prog < 0) return -1;
    struct {
        uint32_t link_fd;
        uint32_t new_prog_fd;
        uint32_t flags;
        uint32_t old_prog_fd;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.link_fd = (uint32_t)g_ptrace_link;
    attr.new_prog_fd = (uint32_t)prog;
    int rc = (int)sys_bpf(BPF_LINK_UPDATE, &attr, sizeof attr);
    int err = errno;
    close(prog);
    if (rc != 0) errno = err;
    return rc;
}
#endif

static int task_guard_jumps_valid(const struct bpf_raw_insn *ins, int n) {
    int allow=-1,deny=-1,storage_helper=0,exits=0;
    if(!ins || n<30 || n>48) return -1;
    for(int i=0;i<n;i++) {
        if(ins[i].code==0xb7 && (ins[i].regs&0x0f)==R0 && ins[i].imm==0) allow=i;
        if(ins[i].code==0xb7 && (ins[i].regs&0x0f)==R0 &&
           (ins[i].imm==-EPERM || ins[i].imm==-ESRCH)) deny=i;
        if(ins[i].code==0x85 && ins[i].imm==BPF_FUNC_task_storage_get) storage_helper++;
        if(ins[i].code==0x95) exits++;
        if(ins[i].code==0x15 || ins[i].code==0x55 ||
           ins[i].code==0x1d || ins[i].code==0x5d || ins[i].code==0x05) {
            int target=i+1+ins[i].off;
            if(target<0 || target>=n || ins[target].code==0) {
                fprintf(stderr,"taskguard invalid jump at=%d target=%d code=0x%x n=%d\\n",
                        i,target,target>=0&&target<n?ins[target].code:0,n);
                return -1;
            }
        }
    }
    if(allow<0 || deny<0 || allow+1>=n || deny+1>=n ||
       ins[allow+1].code!=0x95 || ins[deny+1].code!=0x95 ||
       storage_helper!=1 || exits!=2) {
        fprintf(stderr,"taskguard shape allow=%d deny=%d storage=%d exits=%d n=%d nextA=0x%x nextD=0x%x\\n",
                allow,deny,storage_helper,exits,n,
                allow+1<n?ins[allow+1].code:0,deny+1<n?ins[deny+1].code:0);
        return -1;
    }
    return 0;
}

static int kill_jumps_valid(const struct bpf_raw_insn *ins, int n) {
    int allow=-1,deny=-1,storage_helper=0,current_helper=0,map_lookup=0;
    int conditional=0,unconditional=0,exits=0;
    if(!ins || n<40 || n>96) return -1;
    for(int i=0;i<n;i++) {
        if(ins[i].code==0xb7 && (ins[i].regs&0x0f)==R0 && ins[i].imm==0)
            allow=i;
        if(ins[i].code==0xb7 && (ins[i].regs&0x0f)==R0 && ins[i].imm==-EPERM)
            deny=i;
        if(ins[i].code==0x85) {
            if(ins[i].imm==BPF_FUNC_task_storage_get) storage_helper++;
            if(ins[i].imm==BPF_FUNC_get_current_pid_tgid) current_helper++;
            if(ins[i].imm==BPF_FUNC_map_lookup_elem) map_lookup++;
        }
        if(ins[i].code==0x95) exits++;
        if(ins[i].code==0x15 || ins[i].code==0x55 ||
           ins[i].code==0x1d || ins[i].code==0x5d || ins[i].code==0x05) {
            int target=i+1+ins[i].off;
            if(target<0 || target>=n || ins[target].code==0) {
                fprintf(stderr,"kill-jumps invalid target at=%d target=%d code=0x%x\n",
                        i,target,target>=0&&target<n?ins[target].code:0);
                return -1;
            }
            if(ins[i].code==0x05) unconditional++;
            else conditional++;
        }
    }
    if(allow<0 || deny<0 || allow+1>=n || deny+1>=n ||
       ins[allow+1].code!=0x95 || ins[deny+1].code!=0x95 ||
       storage_helper!=2 || current_helper<2 || map_lookup<4 || exits!=2 ||
       conditional<8 || unconditional<2) {
        fprintf(stderr,"kill-jumps shape mismatch allow=%d deny=%d storage=%d current=%d map=%d conditional=%d unconditional=%d exits=%d n=%d\n",
                allow,deny,storage_helper,current_helper,map_lookup,conditional,unconditional,exits,n);
        return -1;
    }
    return 0;
}

static int bpf_cmd_jumps_valid(const struct bpf_raw_insn *ins, int n) {
    int map_lookup = 0, current_owner = 0, exits = 0;
    int pid_tgid_compares = 0;
    int owner_key_zero = 0, guardian_key_one = 0, guardian_key_two = 0;
    if (!ins || n < 55 || n > 96) return -1;
    for (int i = 0; i < n; i++) {
        if (ins[i].code == 0x85) {
            if (ins[i].imm == BPF_FUNC_map_lookup_elem) map_lookup++;
            if (ins[i].imm == BPF_FUNC_get_current_pid_tgid) current_owner++;
        }
        if (ins[i].code == 0x95) exits++;
        if (ins[i].code == 0x1d &&
            ins[i].regs == ((R7 << 4) | R0))
            pid_tgid_compares++;
        if (ins[i].code == 0xb4 && ins[i].regs == R0 && ins[i].imm == 0)
            owner_key_zero++;
        if (ins[i].code == 0xb4 && ins[i].regs == R0 && ins[i].imm == 1)
            guardian_key_one++;
        if (ins[i].code == 0xb4 && ins[i].regs == R0 && ins[i].imm == 2)
            guardian_key_two++;
        if (ins[i].code == 0x05 || ins[i].code == 0x15 ||
            ins[i].code == 0x1d || ins[i].code == 0x55 ||
            ins[i].code == 0x5d) {
            int target = i + 1 + ins[i].off;
            if (target < 0 || target >= n) return -1;
        }
    }
    if (map_lookup != 4 || current_owner != 1 || exits != 3 ||
        pid_tgid_compares != 3 ||
        owner_key_zero != 2 || guardian_key_one != 1 || guardian_key_two != 1)
        return -1;
    /* Command cases 19..30 and the default edge at 31 must enter the
     * owner/Guardian identity dispatcher (instruction 34). */
    for (int i = 19; i <= 31; i++) {
        int target = i + 1 + ins[i].off;
        if (target != 34) return -1;
    }
    return 0;
}

static void btf_put_u32(unsigned char *p, size_t *n, uint32_t v) {
    memcpy(p + *n, &v, 4);
    *n += 4;
}

static int selfcheck_btf(int *tgid_off, int *ptrace_id, int *kill_id, int *kflag_off) {
    char strs[160];
    memset(strs, 0, sizeof strs);
    int s = 1;
    int o_int = 0, o_arr = 0, o_decoy = 0, o_task = 0, o_tgid = 0, o_pt = 0, o_kill = 0, o_kf = 0, o_m = 0;
#define PUTS(var, lit)                                 \
    do {                                               \
        var = s;                                       \
        memcpy(strs + s, lit, sizeof(lit));           \
        s += (int)sizeof(lit);                         \
    } while (0)
    PUTS(o_int, "int");
    PUTS(o_arr, "arr");
    PUTS(o_decoy, "decoy_func");
    PUTS(o_task, "task_struct");
    PUTS(o_tgid, "tgid");
    PUTS(o_pt, "bpf_lsm_ptrace_access_check");
    PUTS(o_kill, "bpf_lsm_task_kill");
    PUTS(o_kf, "kflag_s");
    PUTS(o_m, "field");
#undef PUTS

    unsigned char types[256];
    size_t tp = 0;
    /* 1 INT */
    btf_put_u32(types, &tp, (uint32_t)o_int);
    btf_put_u32(types, &tp, (uint32_t)(1u << 24));
    btf_put_u32(types, &tp, 4);
    btf_put_u32(types, &tp, 0);
    /* 2 ARRAY, 12-byte trailer that a bad walker skips */
    btf_put_u32(types, &tp, (uint32_t)o_arr);
    btf_put_u32(types, &tp, (uint32_t)(3u << 24));
    btf_put_u32(types, &tp, 0);
    btf_put_u32(types, &tp, 1);
    btf_put_u32(types, &tp, 1);
    btf_put_u32(types, &tp, 4);
    /* 3 FUNC_PROTO vlen 2, 16-byte trailer */
    btf_put_u32(types, &tp, 0);
    btf_put_u32(types, &tp, (uint32_t)((13u << 24) | 2u));
    btf_put_u32(types, &tp, 1);
    btf_put_u32(types, &tp, 0);
    btf_put_u32(types, &tp, 1);
    btf_put_u32(types, &tp, 0);
    btf_put_u32(types, &tp, 1);
    /* 4 FUNC decoy */
    btf_put_u32(types, &tp, (uint32_t)o_decoy);
    btf_put_u32(types, &tp, (uint32_t)(12u << 24));
    btf_put_u32(types, &tp, 3);
    /* 5 STRUCT task_struct, tgid at bit offset 32 → byte 4 */
    btf_put_u32(types, &tp, (uint32_t)o_task);
    btf_put_u32(types, &tp, (uint32_t)((4u << 24) | 1u));
    btf_put_u32(types, &tp, 8);
    btf_put_u32(types, &tp, (uint32_t)o_tgid);
    btf_put_u32(types, &tp, 1);
    btf_put_u32(types, &tp, 32);
    /* 6 FUNC ptrace hook */
    btf_put_u32(types, &tp, (uint32_t)o_pt);
    btf_put_u32(types, &tp, (uint32_t)(12u << 24));
    btf_put_u32(types, &tp, 3);
    /* 7 FUNC task_kill hook */
    btf_put_u32(types, &tp, (uint32_t)o_kill);
    btf_put_u32(types, &tp, (uint32_t)(12u << 24));
    btf_put_u32(types, &tp, 3);
    /* 8 STRUCT kflag_s, bit offset 64 with a high size nibble that must be masked */
    btf_put_u32(types, &tp, (uint32_t)o_kf);
    btf_put_u32(types, &tp, (uint32_t)((4u << 24) | 1u | 0x80000000u));
    btf_put_u32(types, &tp, 16);
    btf_put_u32(types, &tp, (uint32_t)o_m);
    btf_put_u32(types, &tp, 1);
    btf_put_u32(types, &tp, (3u << 24) | 64u);

    unsigned char *raw = calloc(1, sizeof(struct btf_header) + tp + (size_t)s);
    if (!raw) return -1;
    struct btf_header *hdr = (struct btf_header *)raw;
    hdr->magic = BTF_MAGIC;
    hdr->version = 1;
    hdr->hdr_len = sizeof *hdr;
    hdr->type_off = 0;
    hdr->type_len = (uint32_t)tp;
    hdr->str_off = (uint32_t)tp;
    hdr->str_len = (uint32_t)s;
    memcpy(raw + sizeof *hdr, types, tp);
    memcpy(raw + sizeof *hdr + tp, strs, (size_t)s);

    struct btf_blob blob;
    if (btf_open_buf(&blob, raw, sizeof(struct btf_header) + tp + (size_t)s) != 0) {
        free(raw);
        return -1;
    }
    *tgid_off = btf_struct_member_offset(&blob, "task_struct", "tgid");
    *ptrace_id = btf_find_func(&blob, "bpf_lsm_ptrace_access_check");
    *kill_id = btf_find_func(&blob, "bpf_lsm_task_kill");
    *kflag_off = btf_struct_member_offset(&blob, "kflag_s", "field");
    int decoy = btf_find_func(&blob, "decoy_func");
    btf_free(&blob);
    if (*tgid_off != 4 || *ptrace_id != 6 || *kill_id != 7 || *kflag_off != 8 || decoy != 4)
        return -1;
    return 0;
}

#ifndef BPF_PROG_TYPE_SOCKET_FILTER
#define BPF_PROG_TYPE_SOCKET_FILTER 1
#endif
#ifndef BPF_PROG_TEST_RUN
#define BPF_PROG_TEST_RUN 10
#endif

static int load_socket_prog(struct bpf_raw_insn *insns, int insn_cnt, char *log, size_t log_sz) {
    char license[] = "GPL";
    memset(log, 0, log_sz);
    struct {
        uint32_t prog_type;
        uint32_t insn_cnt;
        uint64_t insns;
        uint64_t license;
        uint32_t log_level;
        uint32_t log_size;
        uint64_t log_buf;
        uint32_t kern_version;
        uint32_t prog_flags;
        char prog_name[16];
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
    attr.insn_cnt = (uint32_t)insn_cnt;
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.log_level = 1;
    attr.log_size = (uint32_t)log_sz;
    attr.log_buf = (uint64_t)(uintptr_t)log;
    memcpy(attr.prog_name, "arcum_sealchk", 13);
    return (int)sys_bpf(BPF_PROG_LOAD, &attr, sizeof attr);
}

static int test_run_retval(int prog, int *retval) {
    unsigned char pkt[16];
    memset(pkt, 0, sizeof pkt);
    unsigned char outb[16];
    memset(outb, 0, sizeof outb);
    struct {
        uint32_t prog_fd;
        uint32_t retval;
        uint32_t data_size_in;
        uint32_t data_size_out;
        uint64_t data_in;
        uint64_t data_out;
        uint32_t repeat;
        uint32_t duration;
        uint32_t ctx_size_in;
        uint32_t ctx_size_out;
        uint64_t ctx_in;
        uint64_t ctx_out;
        uint32_t flags;
        uint32_t cpu;
        uint32_t batch_size;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.prog_fd = (uint32_t)prog;
    attr.data_size_in = sizeof pkt;
    attr.data_size_out = sizeof outb;
    attr.data_in = (uint64_t)(uintptr_t)pkt;
    attr.data_out = (uint64_t)(uintptr_t)outb;
    attr.repeat = 1;
    if (sys_bpf(BPF_PROG_TEST_RUN, &attr, sizeof attr) != 0) return -1;
    *retval = (int)attr.retval;
    return 0;
}

/* Socket-filter twin of the sealed-flag check. Returns 7 when the map
 * value is 1, and 3 for NULL, 0, or any other value. The old jump offsets
 * returned the raw map value on the "not 1" path. */
static int build_sealed_socket(struct bpf_raw_insn *out, int map_fd) {
    int n = 0;
    out[n++] = I_MOV32_IMM(R0, 0);
    out[n++] = I_STX_W(R10, R0, -4);
    out[n++] = I_LD_MAP_FD_LO(R1, map_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -4);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 4); /* NULL → return 3 */
    out[n++] = I_LDX_W(R0, R0, 0);
    out[n++] = I_JNE_IMM(R0, 1, 2); /* not sealed → return 3 */
    out[n++] = I_MOV64_IMM(R0, 7);
    out[n++] = I_EXIT();
    out[n++] = I_MOV64_IMM(R0, 3);
    out[n++] = I_EXIT();
    return n;
}

static int bprm_exec_jumps_valid(const struct bpf_raw_insn *ins, int n) {
    int allow = -1, deny_entry = -1, deny_return = -1;
    int storage_helper = 0, current_helper = 0;
    int map_lookup = 0, conditional = 0, exits = 0, verity_mask = 0;
    int role_branch = 0;
    if (!ins || n < 40 || n > 192) return -1;

    /* First discover terminal return labels and helper inventory. */
    for (int i = 0; i < n; i++) {
        if (ins[i].code == 0xb7 && (ins[i].regs & 0x0f) == R0 &&
            ins[i].imm == 0) allow = i;
        if (ins[i].code == 0xb7 && (ins[i].regs & 0x0f) == R0 &&
            ins[i].imm == -EPERM) deny_return = i;
        if (ins[i].code == 0x85) {
            if (ins[i].imm == BPF_FUNC_task_storage_get) storage_helper++;
            if (ins[i].imm == BPF_FUNC_get_current_task_btf) current_helper++;
            if (ins[i].imm == BPF_FUNC_map_lookup_elem) map_lookup++;
        }
        if (ins[i].code == 0x95) exits++;
        if (ins[i].code == 0x57 && ins[i].imm == (1 << 16)) verity_mask++;
        if (ins[i].code == 0x15 || ins[i].code == 0x55 ||
            ins[i].code == 0x1d || ins[i].code == 0x5d)
            conditional++;
    }
    /* The deny edge lands at the beginning of the diagnostic block, not at
     * its final -EPERM return. Keep those two labels distinct: treating the
     * return instruction as the deny entry falsely rejected every correctly
     * patched DENY_JUMP after the diagnostic block was added. */
    deny_entry = allow >= 0 ? allow + 2 : -1;
    if (allow < 0 || deny_return < 0 || allow + 1 >= n ||
        deny_entry < 0 || deny_entry + 11 >= n ||
        deny_return != deny_entry + 10 ||
        ins[allow + 1].code != 0x95 ||
        ins[deny_entry].code != 0xb4 ||
        (ins[deny_entry].regs & 0x0f) != R0 ||
        ins[deny_entry].imm != 0 ||
        ins[deny_entry + 1].code != 0x63 ||
        ins[deny_entry + 9].code != 0x85 ||
        ins[deny_entry + 9].imm != 2 ||
        ins[deny_return].code != 0xb7 ||
        ins[deny_return].imm != -EPERM ||
        ins[deny_return + 1].code != 0x95 ||
        storage_helper != 1 || current_helper != 1 || map_lookup != 3 ||
        exits != 2 || verity_mask != 1 || conditional < 18) {
        fprintf(stderr,
                "bprm selfcheck shape allow=%d deny_entry=%d deny_return=%d storage=%d current=%d map=%d exits=%d verity=%d conditional=%d n=%d\n",
                allow, deny_entry, deny_return, storage_helper, current_helper,
                map_lookup, exits, verity_mask, conditional, n);
        if (deny_entry >= 0 && deny_entry + 11 < n)
            fprintf(stderr,
                "bprm deny block: e0=%02x/%d/%d e1=%02x e9=%02x/%d e10=%02x/%d e11=%02x allow_exit=%02x ret_exit=%02x\n",
                ins[deny_entry].code, ins[deny_entry].regs & 0x0f,
                ins[deny_entry].imm, ins[deny_entry+1].code,
                ins[deny_entry+9].code, ins[deny_entry+9].imm,
                ins[deny_entry+10].code, ins[deny_entry+10].imm,
                ins[deny_entry+11].code, ins[allow+1].code,
                ins[deny_return+1].code);
        return -1;
    }

    /* Then validate all conditional edges against the now-known labels. */
    for (int i = 0; i < n; i++) {
        if (ins[i].code != 0x15 && ins[i].code != 0x55 &&
            ins[i].code != 0x1d && ins[i].code != 0x5d)
            continue;
        int target = i + 1 + ins[i].off;
        if (target == allow || target == deny_entry) continue;
        if (ins[i].code == 0x15 &&
            ins[i].imm == SEAL_TASK_ROLE_SUPERVISOR &&
            target == i + 3) {
            role_branch++;
            continue;
        }
        fprintf(stderr,
                "bprm selfcheck unexpected branch i=%d code=0x%x dst=%d imm=%d off=%d target=%d allow=%d deny=%d\n",
                i, ins[i].code, ins[i].regs & 0x0f, ins[i].imm,
                ins[i].off, target, allow, deny_entry);
        return -1;
    }
    return role_branch == 1 ? 0 : -1;
}

int arcum_seal_selfcheck(void) {
    struct bpf_raw_insn ins[384];
    int np = build_ptrace_prog(ins, 48, 3, 4, 5, 7, 64);
    int jumps_ptrace = np > 0 && task_guard_jumps_valid(ins, np) == 0;
    int task_alloc_n = build_task_alloc_prog(ins, 384, 7, 8, 9, 10, 11, -1, 0);
    int task_alloc_ok = task_alloc_n > 0;
    struct bpf_raw_insn completion_ins[256];
    int task_free_n = build_task_admission_complete_prog(
        completion_ins, 256, 11, 12, 13, 14, 15, 1872, 2216, 0, 1);
    int task_fork_n = build_task_admission_complete_prog(
        completion_ins, 256, 11, 12, 13, 14, 15, 1872, 2216, 0, 0);
    int admission_completion_ok = task_free_n > 0 && task_fork_n > 0;
    int nk = build_kill_prog(ins, 96, 3, 4, 5, 7, 6, 64);
    int jumps_kill = nk > 0 && kill_jumps_valid(ins, nk) == 0;
    int ncmd = build_bpf_cmd_deny(ins, 96, 3, 4, 5);
    int jumps_cmd = ncmd > 0 && bpf_cmd_jumps_valid(ins, ncmd) == 0;
    int nb = build_bprm_exec_deny(ins, 192, 3, 7, 8, 9, 10,
                                  64, 32, 40, 16, 64, 80, 0, 24, 4);
    int jumps_bprm = nb > 0 && bprm_exec_jumps_valid(ins, nb) == 0;
    int jumps_ok = jumps_ptrace && jumps_kill && jumps_cmd && task_alloc_ok &&
                   admission_completion_ok && jumps_bprm;
    fprintf(stderr, "arcum-seal: flow selfcheck taskguard=%d n=%d taskalloc=%d n=%d admission-completion=%d free-n=%d fork-n=%d kill=%d n=%d bpf-cmd=%d n=%d bprm=%d n=%d\n",
            jumps_ptrace, np, task_alloc_ok, task_alloc_n,
            admission_completion_ok, task_free_n, task_fork_n,
            jumps_kill, nk, jumps_cmd, ncmd, jumps_bprm, nb);

    int tgid_off = -1, ptrace_id = -1, kill_id = -1, kflag_off = -1;
    int btf_ok = selfcheck_btf(&tgid_off, &ptrace_id, &kill_id, &kflag_off) == 0;

    int socket_ok = 0;
    int run_unsealed = -1, run_sealed = -1, run_other = -1, run_frozen = -1;
    int freeze_ok = 0;
    int run_errno = 0;
    int map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 4, 1, BPF_F_RDONLY_PROG);
    char log[2048];
    int prog = -1;
    if (map_fd >= 0) {
        struct bpf_raw_insn sock[16];
        int ns = build_sealed_socket(sock, map_fd);
        int allow = -1, jumps = 0, jump_bad = 0;
        for (int i = 0; i < ns; i++) {
            if (sock[i].code == 0xb7 && sock[i].imm == 3) allow = i;
        }
        for (int i = 0; i < ns; i++) {
            if (sock[i].code != 0x15 && sock[i].code != 0x55) continue;
            jumps++;
            if (i + 1 + sock[i].off != allow) jump_bad = 1;
        }
        prog = load_socket_prog(sock, ns, log, sizeof log);
        if (prog >= 0 && !jump_bad && jumps == 2) {
            socket_ok = 1;
            uint32_t key = 0, val = 0;
            if (bpf_map_update(map_fd, &key, &val, 0) != 0 || test_run_retval(prog, &run_unsealed) != 0)
                run_errno = errno;
            val = 1;
            if (run_errno == 0 &&
                (bpf_map_update(map_fd, &key, &val, 0) != 0 || test_run_retval(prog, &run_sealed) != 0))
                run_errno = errno;
            val = 2;
            if (run_errno == 0 &&
                (bpf_map_update(map_fd, &key, &val, 0) != 0 || test_run_retval(prog, &run_other) != 0))
                run_errno = errno;
            /* Both controls are required: BPF_F_RDONLY_PROG constrains
             * program writes; BPF_MAP_FREEZE constrains syscall writes. */
            val = 1;
            if (run_errno == 0 && bpf_map_update(map_fd, &key, &val, 0) == 0 &&
                bpf_map_freeze(map_fd) == 0) {
                uint32_t readback = 0;
                int refused = bpf_map_update(map_fd, &key, &val, 0);
                int denied = refused < 0 && errno == EPERM;
                freeze_ok = denied &&
                    bpf_map_lookup(map_fd, &key, &readback) == 0 && readback == 1 &&
                    test_run_retval(prog, &run_frozen) == 0 && run_frozen == 7;
            }
        }
    }
    int lsm_errno = 0;
    struct bpf_raw_insn tiny[2];
    tiny[0] = I_MOV64_IMM(R0, 0);
    tiny[1] = I_EXIT();
    int lsm = bpf_prog_load_lsm(tiny, 2, 0, "arcum_lsmprobe", 0);
    if (lsm < 0) lsm_errno = errno;
    else close(lsm);

    int ran = run_errno == 0 && run_unsealed == 3 && run_sealed == 7 && run_other == 3 && freeze_ok;
    fprintf(stderr,
            "seal-selfcheck jumps=%s btf=%s tgid_off=%d ptrace_id=%d kill_id=%d kflag_off=%d "
            "socket=%s run=%d/%d/%d frozen=%d freeze_ok=%d run_errno=%d lsm_errno=%d\n",
            jumps_ok ? "ok" : "BAD", btf_ok ? "ok" : "BAD", tgid_off, ptrace_id, kill_id, kflag_off,
            socket_ok ? "ok" : "BAD", run_unsealed, run_sealed, run_other, run_frozen, freeze_ok, run_errno, lsm_errno);
    if (prog >= 0 && !ran && log[0]) fprintf(stderr, "seal-selfcheck verifier: %s\n", log);

    if (prog >= 0) close(prog);
    if (map_fd >= 0) close(map_fd);
    if (!jumps_ok || !btf_ok || !socket_ok || !ran) return -1;
    return 0;
}


#ifdef ARCUM_LINK_TESTING
/* Disposable-guest-only setup for exercising the real production BPF
 * command hook in isolation. It does not attach the other Zero hooks and
 * must never be called on the ordinary host. */
int arcum_seal_test_init_command_guard(void) {
    struct btf_blob btf;
    uint64_t owner;
    if (g_sealed_fd >= 0 || g_owner_tid_fd >= 0) { errno = EALREADY; return -1; }
    if (ensure_bpffs() != 0) return -1;
    if (mkdir("/sys/fs/bpf/arcum", 0700) != 0 && errno != EEXIST) return -1;
    if (btf_load(&btf) != 0) return -1;
    int btf_id = btf_find_func(&btf, "bpf_lsm_bpf");
    btf_free(&btf);
    if (btf_id < 0) { errno = ENOENT; return -1; }
    g_sealed_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 4, 1, BPF_F_RDONLY_PROG);
    if (g_sealed_fd < 0) return -1;
    g_owner_tid_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 3, BPF_F_RDONLY_PROG);
    if (g_owner_tid_fd < 0) return -1;
    if (current_pid_tgid(&owner) != 0) return -1;
    g_owner_pid_tgid = owner;
    const uint32_t key = 0;
    if (bpf_map_update(g_owner_tid_fd, &key, &owner, 0) != 0) return -1;
    if (attach_sealed_hook(btf_id, "arcum_bpf_policy_test", "deny-bpf-policy-test", 1) != 0)
        return -1;
    return 0;
}

/* Disposable-guest-only activation for exercising the real production BPF
 * command hook. It deliberately does not perform existing-task blindfolding
 * or claim a complete Zero seal. Never call this on the ordinary host. */
int arcum_seal_test_copy_owned_link_fds(int *out, int max) {
    if (!out || max < g_nowned) { errno = EINVAL; return -1; }
    for (int i = 0; i < g_nowned; i++) out[i] = g_owned_links[i];
    return g_nowned;
}

int arcum_seal_test_exec_denial_stage(uint32_t *stage) {
    const uint32_t key = 0;
    struct seal_exec_diag_record diagnostic;
    if (!stage || g_exec_diag_fd < 0) { errno = EINVAL; return -1; }
    memset(&diagnostic, 0, sizeof diagnostic);
    if (bpf_map_lookup(g_exec_diag_fd, &key, &diagnostic) != 0)
        return -1;
    *stage = diagnostic.stage;
    fprintf(stderr,
            "arcum-seal: measured-exec deny diagnostic stage=%u actual=%llu expected=%llu\\n",
            diagnostic.stage, (unsigned long long)diagnostic.actual,
            (unsigned long long)diagnostic.expected);
    memset(&diagnostic, 0, sizeof diagnostic);
    return 0;
}

int arcum_seal_test_export_reaper_fds(int out_fds[2]) {
    if (!out_fds || g_sealed_fd < 0 || g_task_reap_iter_link_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    out_fds[0] = -1;
    out_fds[1] = -1;
    out_fds[0] = fcntl(g_sealed_fd, F_DUPFD_CLOEXEC, 3);
    if (out_fds[0] < 0)
        return -1;
    out_fds[1] = fcntl(g_task_reap_iter_link_fd, F_DUPFD_CLOEXEC, 3);
    if (out_fds[1] < 0) {
        int saved = errno;
        close(out_fds[0]);
        out_fds[0] = -1;
        errno = saved;
        return -1;
    }
    return 0;
}

int arcum_seal_test_read_sealed(uint32_t *value) {
    const uint32_t key = 0;
    if (!value || g_sealed_fd < 0) { errno = EINVAL; return -1; }
    return bpf_map_lookup(g_sealed_fd, &key, value);
}

int arcum_seal_test_activate_command_guard(void) {
    const uint32_t key = 0, one = 1;
    uint64_t owner;
    if (g_sealed_fd < 0 || g_owner_tid_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    if (current_pid_tgid(&owner) != 0 || owner != g_owner_pid_tgid) {
        errno = EPERM;
        return -1;
    }
    if (bpf_map_freeze(g_owner_tid_fd) != 0) return -1;
    if (g_owner_fd >= 0 && bpf_map_freeze(g_owner_fd) != 0) return -1;
    if (g_pids_fd >= 0 && bpf_map_freeze(g_pids_fd) != 0) return -1;
    if (bpf_map_update(g_owner_tid_fd, &key, &owner, 0) == 0 || errno != EPERM) {
        errno = EPROTO;
        return -1;
    }
    if (bpf_map_update(g_sealed_fd, &key, &one, 0) != 0) return -1;
    if (bpf_map_freeze(g_sealed_fd) != 0) return -1;
    return 0;
}
#endif
