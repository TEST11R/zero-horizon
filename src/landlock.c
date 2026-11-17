/*
 * landlock.c — Landlock filesystem sandbox for Arcum Zero broker
 *
 * Restricts the broker daemon's filesystem access to only its runtime directory
 * and the encrypted volume file. All other host filesystem access is blocked.
 * Uses Linux Landlock syscalls (__NR_landlock_create_ruleset 444,
 * __NR_landlock_add_rule 445, __NR_landlock_restrict_self 446).
 */
#include "arcum.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <linux/prctl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif

#ifndef LANDLOCK_ACCESS_FS_EXECUTE
#define LANDLOCK_ACCESS_FS_EXECUTE (1ULL << 0)
#define LANDLOCK_ACCESS_FS_WRITE_FILE (1ULL << 1)
#define LANDLOCK_ACCESS_FS_READ_FILE (1ULL << 2)
#define LANDLOCK_ACCESS_FS_READ_DIR (1ULL << 3)
#define LANDLOCK_ACCESS_FS_REMOVE_DIR (1ULL << 4)
#define LANDLOCK_ACCESS_FS_REMOVE_FILE (1ULL << 5)
#define LANDLOCK_ACCESS_FS_MAKE_CHAR (1ULL << 6)
#define LANDLOCK_ACCESS_FS_MAKE_DIR (1ULL << 7)
#define LANDLOCK_ACCESS_FS_MAKE_REG (1ULL << 8)
#define LANDLOCK_ACCESS_FS_MAKE_SOCK (1ULL << 9)
#define LANDLOCK_ACCESS_FS_MAKE_FIFO (1ULL << 10)
#define LANDLOCK_ACCESS_FS_MAKE_BLOCK (1ULL << 11)
#define LANDLOCK_ACCESS_FS_MAKE_SYM (1ULL << 12)
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif

/* Installed uapi headers can define EXECUTE..REFER and still omit TRUNCATE
 * (ABI 3, bit 14). The kernel on a newer box reports that bit; the constant
 * has to exist or this file does not compile. */
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif

#ifndef LANDLOCK_RULE_PATH_BENEATH
#define LANDLOCK_RULE_PATH_BENEATH 1
#endif

int arcum_landlock_available(void) {
    long abi = syscall(__NR_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    return abi > 0 ? (int)abi : -1;
}

int arcum_landlock_restrict(const char *runtime_dir, const char *volume_path,
                             const char *policy_path) {
    int abi = arcum_landlock_available();
    if (abi < 0) {
        return -1;
    }

    uint64_t access_fs =
        LANDLOCK_ACCESS_FS_EXECUTE |
        LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_CHAR |
        LANDLOCK_ACCESS_FS_MAKE_DIR |
        LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_FIFO |
        LANDLOCK_ACCESS_FS_MAKE_BLOCK |
        LANDLOCK_ACCESS_FS_MAKE_SYM;

    if (abi >= 2) {
        access_fs |= LANDLOCK_ACCESS_FS_REFER;
    }
    if (abi >= 3) {
        access_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }

    struct landlock_ruleset_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs = access_fs;

    int ruleset_fd = (int)syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (ruleset_fd < 0) {
        fprintf(stderr, "arcum-landlock: create_ruleset failed: %s\n", strerror(errno));
        return -1;
    }

    /* 1. Allow full read/write access to runtime directory */
    int rt_fd = open(runtime_dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (rt_fd >= 0) {
        struct landlock_path_beneath_attr path_attr;
        memset(&path_attr, 0, sizeof(path_attr));
        path_attr.allowed_access = access_fs & ~LANDLOCK_ACCESS_FS_EXECUTE;
        path_attr.parent_fd = rt_fd;

        if (syscall(__NR_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &path_attr, 0) < 0) {
            fprintf(stderr, "arcum-landlock: add_rule runtime failed: %s\n", strerror(errno));
            close(rt_fd);
            close(ruleset_fd);
            return -1;
        }
        close(rt_fd);
    } else {
        close(ruleset_fd);
        return -1;
    }

    /* Permit READ/WRITE/TRUNCATE only on the actual encrypted volume
     * inode. All writes in volume_put() are in-place; no directory
     * creation/rename is needed by an armed broker. Do not grant the
     * entire parent directory (often /tmp) write privileges. */
    int vol_fd = open(volume_path, O_PATH | O_CLOEXEC | O_NOFOLLOW);
    if (vol_fd < 0) {
        fprintf(stderr, "arcum-landlock: cannot open encrypted volume: %s\n", strerror(errno));
        close(ruleset_fd);
        return -1;
    }
    struct stat vol_stat;
    if (fstat(vol_fd, &vol_stat) != 0 || !S_ISREG(vol_stat.st_mode)) {
        fprintf(stderr, "arcum-landlock: volume must be regular file\n");
        close(vol_fd);
        close(ruleset_fd);
        errno = EINVAL;
        return -1;
    }
    struct landlock_path_beneath_attr vol_rule;
    memset(&vol_rule, 0, sizeof vol_rule);
    vol_rule.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE |
                              LANDLOCK_ACCESS_FS_WRITE_FILE;
    if (abi >= 3) vol_rule.allowed_access |= LANDLOCK_ACCESS_FS_TRUNCATE;
    vol_rule.parent_fd = vol_fd;
    if (syscall(__NR_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH,
                &vol_rule, 0) != 0) {
        fprintf(stderr, "arcum-landlock: volume rule failed: %s\n", strerror(errno));
        close(vol_fd);
        close(ruleset_fd);
        return -1;
    }
    close(vol_fd);

    /* The broker re-hashes the policy on every command. Its path may be
     * outside the executable, runtime and volume directories. Grant READ
     * on the ONE policy inode, never on its directory or other policies.
     * A subsequent inode swap fails the integrity guard closed. */
    if (!policy_path || !*policy_path) {
        close(ruleset_fd);
        errno = EINVAL;
        return -1;
    }
    int policy_fd = open(policy_path, O_PATH | O_CLOEXEC | O_NOFOLLOW);
    if (policy_fd < 0) {
        fprintf(stderr, "arcum-landlock: cannot open policy: %s\n", strerror(errno));
        close(ruleset_fd);
        return -1;
    }
    struct stat policy_stat;
    if (fstat(policy_fd, &policy_stat) != 0 || !S_ISREG(policy_stat.st_mode)) {
        fprintf(stderr, "arcum-landlock: policy must be a regular file\n");
        close(policy_fd);
        close(ruleset_fd);
        errno = EINVAL;
        return -1;
    }
    /* Landlock path grants are additive. If either protected file lives
     * below the broadly writable runtime tree, the runtime rule would
     * silently override its exact-inode restrictions. Refuse that
     * layout rather than misrepresent policy or volume isolation.
     * Canonical paths also detect traversal through symlinked parents. */
    char runtime_real[PATH_MAX], policy_real[PATH_MAX], volume_real[PATH_MAX];
    if (!realpath(runtime_dir, runtime_real) ||
        !realpath(policy_path, policy_real) ||
        !realpath(volume_path, volume_real)) {
        fprintf(stderr, "arcum-landlock: cannot canonicalize isolation paths: %s\n",
                strerror(errno));
        close(policy_fd);
        close(ruleset_fd);
        return -1;
    }
    const size_t runtime_len = strlen(runtime_real);
    const int policy_under = strncmp(policy_real, runtime_real, runtime_len) == 0 &&
                             (policy_real[runtime_len] == '/' || policy_real[runtime_len] == 0);
    const int volume_under = strncmp(volume_real, runtime_real, runtime_len) == 0 &&
                             (volume_real[runtime_len] == '/' || volume_real[runtime_len] == 0);
    const int same_inode = vol_stat.st_dev == policy_stat.st_dev &&
                           vol_stat.st_ino == policy_stat.st_ino;
    if (policy_under || volume_under || same_inode) {
        fprintf(stderr, "arcum-landlock: policy/volume overlaps writable runtime or each other\n");
        close(policy_fd);
        close(ruleset_fd);
        errno = EINVAL;
        return -1;
    }
    struct landlock_path_beneath_attr policy_rule;
    memset(&policy_rule, 0, sizeof policy_rule);
    policy_rule.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE;
    policy_rule.parent_fd = policy_fd;
    if (syscall(__NR_landlock_add_rule, ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH, &policy_rule, 0) < 0) {
        fprintf(stderr, "arcum-landlock: policy read rule failed: %s\n", strerror(errno));
        close(policy_fd);
        close(ruleset_fd);
        return -1;
    }
    close(policy_fd);

    /* 3. Allow shared libraries and the broker binary's own directory.
     * Every request re-hashes the executable. A ruleset that cannot read
     * that file turns a healthy broker into an immediate halt. */
    const char *sys_dirs[] = {"/lib", "/usr/lib", "/lib64", "/usr/lib64", NULL};
    for (int i = 0; sys_dirs[i]; i++) {
        int sfd = open(sys_dirs[i], O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (sfd < 0) continue;
        struct landlock_path_beneath_attr path_attr;
        memset(&path_attr, 0, sizeof(path_attr));
        path_attr.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE;
        path_attr.parent_fd = sfd;
        if (syscall(__NR_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &path_attr, 0) < 0) {
            fprintf(stderr, "arcum-landlock: add_rule %s failed: %s\n", sys_dirs[i], strerror(errno));
            close(sfd);
            close(ruleset_fd);
            return -1;
        }
        close(sfd);
    }
    char exe[512];
    ssize_t en = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (en > 0) {
        exe[en] = 0;
        char *slash = strrchr(exe, '/');
        if (slash && slash != exe) {
            *slash = 0;
            int efd = open(exe, O_PATH | O_DIRECTORY | O_CLOEXEC);
            if (efd < 0) {
                fprintf(stderr, "arcum-landlock: open exe dir %s: %s\n", exe, strerror(errno));
                close(ruleset_fd);
                return -1;
            }
            struct landlock_path_beneath_attr path_attr;
            memset(&path_attr, 0, sizeof(path_attr));
            path_attr.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE;
            path_attr.parent_fd = efd;
            if (syscall(__NR_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &path_attr, 0) < 0) {
                fprintf(stderr, "arcum-landlock: add_rule exe dir failed: %s\n", strerror(errno));
                close(efd);
                close(ruleset_fd);
                return -1;
            }
            close(efd);
        }
    }

    /* 4. Enforce Landlock ruleset */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
        close(ruleset_fd);
        return -1;
    }

    if (syscall(__NR_landlock_restrict_self, ruleset_fd, 0) < 0) {
        fprintf(stderr, "arcum-landlock: restrict_self failed: %s\n", strerror(errno));
        close(ruleset_fd);
        return -1;
    }

    close(ruleset_fd);
    fprintf(stderr, "arcum-landlock: filesystem restricted to runtime, volume inode and read-only policy\n");
    return 0;
}
