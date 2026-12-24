#ifndef ZP_LIFECYCLE_H
#define ZP_LIFECYCLE_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define ZP_GROUP_MAX_MEMBERS 32u
#define ZP_EXEC_READY_TIMEOUT_MS 5000
#define ZP_EXEC_COMMIT_TIMEOUT_MS 10000
#define ZP_EXEC_INTEGRITY_SEALED_SNAPSHOT 1u
#define ZP_EXEC_INTEGRITY_FSVERITY_SHA256 2u

enum zp_group_state {
    ZP_GROUP_EMPTY = 0,
    ZP_GROUP_PREPARING,
    ZP_GROUP_FROZEN,
    ZP_GROUP_ACTIVE,
    ZP_GROUP_DRAINING,
    ZP_GROUP_STOPPED,
    ZP_GROUP_FAILED_CLOSED
};

enum zp_member_role {
    ZP_ROLE_SUPERVISOR = 1,
    ZP_ROLE_MINI_HORIZON = 2,
    ZP_ROLE_PROVIDER = 3
};

enum zp_member_state {
    ZP_MEMBER_EMPTY = 0,
    ZP_MEMBER_HELD,
    ZP_MEMBER_ENROLLED,
    ZP_MEMBER_EXECUTED
};

enum zp_gate_state {
    ZP_GATE_WAITING = 0,
    ZP_GATE_RELEASED = 1,
    ZP_GATE_ABORTED = 2
};

enum zp_identity_source {
    ZP_IDENTITY_SOURCE_PROCFS = 0,
    ZP_IDENTITY_SOURCE_KERNEL_PIDFD = 1
};

struct zp_gate_page {
    _Atomic uint32_t state;
};

struct zp_process_ref {
    uint64_t generation;
    uint64_t start_ticks;
    uint64_t pid_ns_device;
    uint64_t pid_ns_inode;
    uint64_t exec_device;
    uint64_t exec_inode;
    uint64_t exec_size;
    int64_t exec_mtime_ns;
    uint8_t exec_sha256[32];
    uint32_t exec_integrity;
    uint32_t identity_source;
    uint32_t slot;
    pid_t pid;
    enum zp_member_role role;
};

struct zp_member {
    struct zp_process_ref ref;
    int pidfd;
    int exec_status_fd;
    int reaped;
    int wait_status;
    enum zp_member_state state;
};

typedef int (*zp_enroll_fn)(const struct zp_process_ref *, void *);
typedef int (*zp_arm_fn)(uint64_t, size_t, void *);
/* Called before a kernel-admitted group is initialized. Must verify that the
 * current caller is the authorized, armed supervisor for this generation. */
typedef int (*zp_kernel_supervisor_verify_fn)(uint64_t generation, void *);
/* Called by pidfd after each fork and again before release. Must validate the
 * kernel-created WORKLOAD TASK_STORAGE/inventory record read-only. */
typedef int (*zp_kernel_workload_verify_fn)(
    int pidfd, const struct zp_process_ref *ref, void *context);
typedef int (*zp_kernel_workload_signal_fn)(
    int pidfd, const struct zp_process_ref *ref, int signal_number,
    void *context);

struct zp_group {
    uint64_t generation;
    pid_t owner_pid;
    enum zp_group_state state;
    size_t member_count;
    int gate_fd;
    size_t gate_size;
    struct zp_gate_page *gate;
    struct zp_member members[ZP_GROUP_MAX_MEMBERS];
    int kernel_admitted;
    zp_kernel_supervisor_verify_fn verify_kernel_supervisor;
    zp_kernel_workload_verify_fn verify_kernel_workload;
    zp_kernel_workload_signal_fn signal_kernel_workload;
    void *kernel_admission_context;
};

/* Creates a sealed-size shared gate page inherited by spawned children. */
int zp_group_init(struct zp_group *group, uint64_t generation);

/*
 * Kernel-first mode. The caller must already be the authorized supervisor
 * and Zero Core/Guardian enforcement must already be armed. The supervisor
 * callback is checked before the group is created and again before release.
 * Only the measured FS-verity spawn API is permitted. Each forked child is
 * checked through its pidfd using a read-only verifier before being admitted
 * to this userspace group. TERM/KILL are routed through an owner-thread signal
 * callback because the supervisor is deliberately denied direct task signals.
 * No enroll or arm callbacks are run in this mode.
 */
int zp_group_init_kernel_admitted(
    struct zp_group *group, uint64_t generation,
    zp_kernel_supervisor_verify_fn verify_supervisor,
    zp_kernel_workload_verify_fn verify_workload,
    zp_kernel_workload_signal_fn signal_workload,
    void *context);

/*
 * Snapshot a validated ELF executable into a sealed executable memfd and
 * start it behind the group gate. The source must be a regular, non-set-ID
 * ELF64 image for the host architecture and no larger than 128 MiB. The
 * copied image is sealed against writes, growth, shrinkage and executable-bit
 * changes before fork; the child later execveat()s that sealed descriptor.
 * Source stat metadata is still recorded as identity context, not as a
 * cryptographic approval or measured-exec digest.
 *
 * Child startup is performed by this module: it sets a parent-death signal,
 * PR_SET_NO_NEW_PRIVS, sanitizes stdio, closes every inherited descriptor
 * except the sealed image and child-status channel, applies bounded resource
 * limits and a fail-closed Landlock ABI-4+ filesystem/TCP policy, reports
 * READY, waits on the shared group gate, unmaps that shared page after
 * RELEASED is acquired, and only then execveat()s the sealed image. The
 * workload therefore does not retain the supervisor's commit-control map.
 * The prototype grants read/execute to runtime directories, read-only /etc,
 * read/execute on /proc/self for memfd exec compatibility, and limited
 * read/write/regular-file creation under /tmp; TCP bind/connect are denied.
 * /tmp is not a private app root and UDP is not restricted. Symlinks and
 * set-ID executables are rejected. argv/envp must remain valid after fork.
 *
 * Both vectors are mandatory and explicitly supplied; the parent
 * environment is never inherited. argv is capped at 128 entries / 64 KiB
 * total, with 4 KiB per entry. envp is capped at 128 entries / 32 KiB total,
 * with 4 KiB per entry. Environment names are restricted to PATH, LANG,
 * LC_ALL, TZ and APP_*; malformed, duplicate and unapproved
 * loader/runtime variables are rejected pre-fork. Before READY, the
 * bootstrap sets cwd to /, umask 0077, disables core dumps, caps RLIMIT_NOFILE
 * at 64 (or a lower inherited hard limit), and caps RLIMIT_FSIZE at 64 MiB
 * (or a lower inherited hard limit).
 *
 * The new process is a direct child of the group owner. No workload code
 * executes before zp_group_release_all() commits the complete group.
 */
int zp_group_spawn_exec_held(struct zp_group *group,
                             const char *absolute_elf_path,
                             char *const argv[],
                             char *const envp[],
                             enum zp_member_role role,
                             struct zp_process_ref *out_ref);

/*
 * FS-verity measured-source variant: open a read-only, executable file,
 * require a SHA-256 digest equal to the caller-supplied expected digest, and
 * execute that exact source descriptor with execveat(AT_EMPTY_PATH). No
 * copy-to-memfd path or unmeasured fallback is permitted. This function does
 * not verify the owner signature or enroll the file in Zero Core. The caller
 * must obtain the digest from the owner-signed manifest and enroll the exact
 * file through Zero Core before arming; the kernel BPF exec hook remains the
 * final authorization authority.
 */
int zp_group_spawn_measured_exec_held(
                             struct zp_group *group,
                             const char *absolute_elf_path,
                             const uint8_t expected_sha256[32],
                             char *const argv[],
                             char *const envp[],
                             enum zp_member_role role,
                             struct zp_process_ref *out_ref);

/* Prototype mode: enroll every held member, then invoke one group-arm callback. */
int zp_group_freeze(struct zp_group *group, zp_enroll_fn enroll_fn,
                    zp_arm_fn arm_fn, void *context);

/* Kernel-first mode: revalidate the armed supervisor and all kernel-created
 * workload records, then freeze without re-enrolling or re-arming. */
int zp_group_freeze_kernel_admitted(struct zp_group *group);

/*
 * Atomically publish RELEASED to the shared gate, wake every held child,
 * then verify that every child successfully crossed execveat().
 * Any partial exec failure or timeout aborts the entire group.
 */
int zp_group_release_all(struct zp_group *group);

int zp_group_validate_ref(struct zp_group *group,
                          const struct zp_process_ref *ref);
int zp_group_shutdown(struct zp_group *group, int grace_ms);
int zp_group_abort(struct zp_group *group);
int zp_group_destroy(struct zp_group *group);

#endif
