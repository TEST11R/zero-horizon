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

/* Pure layout validation, independent of Landlock kernel availability.
 * A writable runtime subtree would override exact-file rules since Landlock
 * combines allows. Refuse symlinks and aliases/hardlinks before sandboxing. */
static int inside_tree(const char *root, const char *path) {
    size_t n = strlen(root);
    if (n == 1 && root[0] == '/') return path[0] == '/';
    return strncmp(root, path, n) == 0 &&
           (path[n] == '/' || path[n] == 0);
}
int arcum_landlock_layout_safe(const char *runtime_dir, const char *volume_path,
                               const char *policy_path) {
    if (!runtime_dir || !volume_path || !policy_path ||
        !*runtime_dir || !*volume_path || !*policy_path) {
        errno = EINVAL;
        return -1;
    }
    struct stat rt, vol, pol;
    if (lstat(runtime_dir, &rt) || lstat(volume_path, &vol) ||
        lstat(policy_path, &pol)) return -1;
    if (!S_ISDIR(rt.st_mode) || !S_ISREG(vol.st_mode) ||
        !S_ISREG(pol.st_mode) ||
        (vol.st_dev == pol.st_dev && vol.st_ino == pol.st_ino)) {
        errno = EINVAL;
        return -1;
    }
    char r[PATH_MAX], v[PATH_MAX], p[PATH_MAX];
    if (!realpath(runtime_dir, r) || !realpath(volume_path, v) ||
        !realpath(policy_path, p)) return -1;
    if (inside_tree(r, v) || inside_tree(r, p)) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

int arcum_landlock_available(void) {
    long abi = syscall(__NR_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    return abi > 0 ? (int)abi : -1;
}

static int arcum_landlock_restrict_internal(const char *runtime_dir,
                             const char *volume_path,
                             const char *policy_path,
                             const char *apps_directory,
                             int allow_pidfd_fdinfo) {
    if (arcum_landlock_layout_safe(runtime_dir, volume_path, policy_path) != 0)
        return -1;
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

    /* Permit lookup/read/execute beneath the immutable application bundle
     * root only. No mutation rights are granted. The BPF FS-verity allow-map
     * remains the final authority for every executable image. */
    if (apps_directory) {
        struct stat apps_stat;
        if (lstat(apps_directory, &apps_stat) != 0 ||
            !S_ISDIR(apps_stat.st_mode) || S_ISLNK(apps_stat.st_mode) ||
            (apps_stat.st_mode & 0022) != 0) {
            close(ruleset_fd);
            errno = EPERM;
            return -1;
        }
        int apps_fd = open(apps_directory,
                           O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (apps_fd < 0) {
            close(ruleset_fd);
            return -1;
        }
        struct landlock_path_beneath_attr apps_rule;
        memset(&apps_rule, 0, sizeof apps_rule);
        apps_rule.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE |
                                   LANDLOCK_ACCESS_FS_READ_DIR |
                                   LANDLOCK_ACCESS_FS_EXECUTE;
        apps_rule.parent_fd = apps_fd;
        if (syscall(__NR_landlock_add_rule, ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH, &apps_rule, 0) < 0) {
            int saved = errno;
            close(apps_fd);
            close(ruleset_fd);
            errno = saved;
            return -1;
        }
        close(apps_fd);

        /* Before the workload installs its own tighter ruleset it must
         * sanitize stdio via /dev/null and grant the exact measured executable
         * inode through /proc/self/fd/<n>. Permit only those bootstrap paths;
         * the child applies a second ruleset before it can execute code. */
        int null_fd = open("/dev/null", O_PATH | O_CLOEXEC | O_NOFOLLOW);
        int self_fd_dir = open("/proc/self/fd",
                               O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (null_fd < 0 || self_fd_dir < 0) {
            int saved = errno;
            if (null_fd >= 0) close(null_fd);
            if (self_fd_dir >= 0) close(self_fd_dir);
            close(ruleset_fd);
            errno = saved;
            return -1;
        }
        struct landlock_path_beneath_attr bootstrap_rule;
        memset(&bootstrap_rule, 0, sizeof bootstrap_rule);
        bootstrap_rule.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE |
                                        LANDLOCK_ACCESS_FS_WRITE_FILE;
        bootstrap_rule.parent_fd = null_fd;
        if (syscall(__NR_landlock_add_rule, ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH, &bootstrap_rule, 0) < 0) {
            int saved = errno;
            close(null_fd); close(self_fd_dir); close(ruleset_fd);
            errno = saved;
            return -1;
        }
        memset(&bootstrap_rule, 0, sizeof bootstrap_rule);
        bootstrap_rule.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE |
                                        LANDLOCK_ACCESS_FS_READ_DIR;
        bootstrap_rule.parent_fd = self_fd_dir;
        if (syscall(__NR_landlock_add_rule, ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH, &bootstrap_rule, 0) < 0) {
            int saved = errno;
            close(null_fd); close(self_fd_dir); close(ruleset_fd);
            errno = saved;
            return -1;
        }
        close(null_fd);
        close(self_fd_dir);
    }

    /* The owner-thread admission RPC validates every transferred pidfd by
     * reading only /proc/self/fdinfo/<descriptor>. This is required after
     * ARM as well as during startup. Grant that exact procfs subtree read-only;
     * never grant /proc, /proc/self, or arbitrary proc entries. */
    if (allow_pidfd_fdinfo) {
        int fdinfo_fd = open("/proc/self/fdinfo",
                             O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (fdinfo_fd < 0) {
            fprintf(stderr, "arcum-landlock: cannot pin proc fdinfo directory: %s\n",
                    strerror(errno));
            close(ruleset_fd);
            return -1;
        }
        struct landlock_path_beneath_attr fdinfo_rule;
        memset(&fdinfo_rule, 0, sizeof fdinfo_rule);
        fdinfo_rule.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE |
                                     LANDLOCK_ACCESS_FS_READ_DIR;
        fdinfo_rule.parent_fd = fdinfo_fd;
        if (syscall(__NR_landlock_add_rule, ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH, &fdinfo_rule, 0) < 0) {
            int saved = errno;
            close(fdinfo_fd);
            close(ruleset_fd);
            errno = saved;
            return -1;
        }
        close(fdinfo_fd);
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
    fprintf(stderr, "arcum-landlock: filesystem restricted to runtime, volume, policy%s\n",
            apps_directory ? " and read-only app bundle" : "");
    return 0;
}

int arcum_landlock_restrict(const char *runtime_dir, const char *volume_path,
                             const char *policy_path) {
    return arcum_landlock_restrict_internal(runtime_dir, volume_path,
                                             policy_path, NULL, 1);
}

int arcum_landlock_restrict_apps(const char *runtime_dir,
                                 const char *volume_path,
                                 const char *policy_path,
                                 const char *apps_directory) {
    if (!apps_directory || apps_directory[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    return arcum_landlock_restrict_internal(runtime_dir, volume_path,
                                             policy_path, apps_directory, 0);
}
