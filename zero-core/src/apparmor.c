/*
 * apparmor.c — AppArmor profile loading and confinement for Arcum Zero broker
 *
 * Implements tracee-side ptrace and memory inspection denials using AppArmor.
 * Checks for AppArmor presence, loads the profile via securityfs/.load or apparmor_parser,
 * and changes the process profile to "arcum-broker".
 */
#include "arcum.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* The kernel returns e.g. "arcum-broker (enforce)\n".
 * Prefix matching with strstr("(enforce)") is unsafe: a differently named
 * profile such as "arcum-broker-backup (enforce)" is NOT our confinement.
 * Reject label stacking and extra tokens until separately modeled/tested. */
int arcum_apparmor_label_enforcing(const char *label, size_t label_len,
                                   const char *profile) {
    static const char mode[] = "(enforce)";
    if (!label || !profile || !*profile || label_len == 0 ||
        label_len > 512) return 0;
    /* Linux procattr may count its single terminating NUL as one byte
     * (observed in the sandbox). Permit that exact terminator, not a
     * hidden NUL followed by further text. */
    if (label[label_len - 1] == 0) label_len--;
    size_t plen = strlen(profile);
    if (strpbrk(profile, " \t\r\n()") != NULL ||
        label_len < plen + 1 + sizeof mode - 1 ||
        memcmp(label, profile, plen) != 0 || label[plen] != ' ' ||
        memcmp(label + plen + 1, mode, sizeof mode - 1) != 0)
        return 0;
    /* Use the actual byte count from read(), not strlen(label), so a
     * hidden NUL plus attacker-controlled suffix is never ignored. */
    for (size_t i = plen + sizeof mode; i < label_len; ++i) {
        char c = label[i];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n')
            return 0;
    }
    return 1;
}
int arcum_apparmor_available(void) {
    if (access("/sys/kernel/security/apparmor", F_OK) == 0) return 1;
    fprintf(stderr, "arcum-apparmor: availability probe failed errno=%d (%s)\n",
            errno, strerror(errno));
    return 0;
}

int arcum_apparmor_load(const char *profile_path) {
    if (!profile_path) { errno = EINVAL; return -1; }
    if (access(profile_path, R_OK) != 0) {
        fprintf(stderr, "arcum-apparmor: cannot read profile %s: errno=%d (%s)\n",
                profile_path, errno, strerror(errno));
        return -1;
    }

    /* Try apparmor_parser first if available */
    pid_t pid = fork();
    if (pid == 0) {
        close(STDIN_FILENO);
        execlp("apparmor_parser", "apparmor_parser", "-r", profile_path, (char *)NULL);
        _exit(127);
    } else if (pid > 0) {
        int st = 0;
        pid_t waited;
        do { waited = waitpid(pid, &st, 0); } while (waited < 0 && errno == EINTR);
        if (waited == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0) {
            fprintf(stderr, "arcum-apparmor: profile loaded via apparmor_parser\n");
            return 0;
        }
        fprintf(stderr, "arcum-apparmor: parser failed waited=%d status=0x%x errno=%d (%s)\n",
                (int)waited, st, errno, strerror(errno));
    }

    /* The securityfs .load interface expects compiled policy, NOT the
     * plaintext parser source. Never mistake a successful raw write for
     * an installed profile. Production fails closed without a working
     * apparmor_parser and later verifies (enforce) through attr/current. */
    errno = EACCES;

    return -1;
}

int arcum_apparmor_current_is_enforcing(const char *profile_name) {
    char current[512];
    int fd;
    ssize_t n;

    if (!profile_name || !*profile_name) {
        errno = EINVAL;
        return -1;
    }
    fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    do { n = read(fd, current, sizeof current - 1u); }
    while (n < 0 && errno == EINTR);
    {
        int saved = errno;
        close(fd);
        errno = saved;
    }
    if (n <= 0) {
        if (n == 0) errno = EPROTO;
        return -1;
    }
    current[n] = '\0';
    return arcum_apparmor_label_enforcing(current, (size_t)n, profile_name);
}

int arcum_apparmor_apply(const char *profile_name) {
    if (!profile_name) {
        profile_name = "arcum-broker";
    }

    /* Transition via /proc/self/attr/current or /proc/thread-self/attr/current */
    const char *attr_paths[] = {
        "/proc/thread-self/attr/apparmor/current",
        "/proc/self/attr/apparmor/current",
        "/proc/thread-self/attr/current",
        "/proc/self/attr/current",
        NULL
    };

    char cmd[256];
    snprintf(cmd, sizeof(cmd), "changeprofile %s", profile_name);
    size_t cmd_len = strlen(cmd);

    for (int i = 0; attr_paths[i]; i++) {
        int fd = open(attr_paths[i], O_WRONLY | O_CLOEXEC);
        if (fd < 0) {
            fprintf(stderr, "arcum-apparmor: open %s: %s\n", attr_paths[i], strerror(errno));
            continue;
        }
        ssize_t w = write(fd, cmd, cmd_len);
        int werr = errno;
        close(fd);
        if (w != (ssize_t)cmd_len) {
            fprintf(stderr, "arcum-apparmor: write %s returned %zd errno=%d (%s)\n",
                    attr_paths[i], w, werr, strerror(werr));
            continue;
        }
        /* thread-self is a symlink. After the transition the new profile
         * may refuse that symlink even though the write succeeded. Read
         * the confinement label back through /proc/self, which the profile
         * allows explicitly. */
        const char *reads[] = {
            "/proc/self/attr/apparmor/current",
            "/proc/self/attr/current",
            attr_paths[i],
            NULL
        };
        int verified = 0;
        for (int r = 0; reads[r]; r++) {
            int rfd = open(reads[r], O_RDONLY | O_CLOEXEC);
            if (rfd < 0) {
                fprintf(stderr, "arcum-apparmor: readback open %s: %s\n",
                        reads[r], strerror(errno));
                continue;
            }
            char current[512];
            ssize_t n = read(rfd, current, sizeof current - 1);
            close(rfd);
            if (n <= 0) continue;
            current[n] = 0;
            if (arcum_apparmor_label_enforcing(current, (size_t)n, profile_name)) {
                fprintf(stderr, "arcum-apparmor: enforcing profile verified: %s\n", current);
                verified = 1;
                break;
            }
            fprintf(stderr, "arcum-apparmor: confinement via %s: %s\n", reads[r], current);
        }
        if (verified) return 0;
        return -1;
    }

    return -1;
}
