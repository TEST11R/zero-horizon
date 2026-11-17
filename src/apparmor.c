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

int arcum_apparmor_available(void) {
    if (access("/sys/kernel/security/apparmor", F_OK) == 0) {
        return 1;
    }
    return 0;
}

int arcum_apparmor_load(const char *profile_path) {
    if (!profile_path || access(profile_path, R_OK) != 0) {
        return -1;
    }

    /* Try apparmor_parser first if available */
    pid_t pid = fork();
    if (pid == 0) {
        close(STDIN_FILENO);
        execlp("apparmor_parser", "apparmor_parser", "-r", "-W", profile_path, (char *)NULL);
        _exit(127);
    } else if (pid > 0) {
        int st = 0;
        waitpid(pid, &st, 0);
        if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
            fprintf(stderr, "arcum-apparmor: profile loaded via apparmor_parser\n");
            return 0;
        }
    }

    /* Fallback: direct write to securityfs .load interface if available */
    int load_fd = open("/sys/kernel/security/apparmor/.load", O_WRONLY | O_CLOEXEC);
    if (load_fd >= 0) {
        uint8_t *data = NULL;
        size_t len = 0;
        if (arcum_read_file(profile_path, &data, &len, 1024 * 1024) == 0) {
            ssize_t w = write(load_fd, data, len);
            free(data);
            close(load_fd);
            if (w > 0) {
                fprintf(stderr, "arcum-apparmor: profile loaded via securityfs/.load\n");
                return 0;
            }
        } else {
            close(load_fd);
        }
    }

    return -1;
}

int arcum_apparmor_apply(const char *profile_name) {
    if (!profile_name) {
        profile_name = "arcum-broker";
    }

    /* Transition via /proc/self/attr/current or /proc/thread-self/attr/current */
    const char *attr_paths[] = {
        "/proc/thread-self/attr/current",
        "/proc/self/attr/current",
        NULL
    };

    char cmd[256];
    snprintf(cmd, sizeof(cmd), "changeprofile %s\n", profile_name);
    size_t cmd_len = strlen(cmd);

    for (int i = 0; attr_paths[i]; i++) {
        int fd = open(attr_paths[i], O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t w = write(fd, cmd, cmd_len);
            close(fd);
            if (w == (ssize_t)cmd_len) {
                /* A successful attr/current write alone is insufficient:
                 * read back kernel confinement and require enforce mode. */
                int rfd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
                if (rfd < 0) return -1;
                char current[512];
                ssize_t n = read(rfd, current, sizeof current - 1);
                close(rfd);
                if (n <= 0) return -1;
                current[n] = 0;
                size_t plen = strlen(profile_name);
                if (strncmp(current, profile_name, plen) == 0 &&
                    current[plen] == ' ' &&
                    strstr(current + plen, "(enforce)") != NULL) {
                    fprintf(stderr, "arcum-apparmor: enforcing profile verified: %s\n", current);
                    return 0;
                }
                fprintf(stderr, "arcum-apparmor: confinement not enforced: %s\n", current);
                return -1;
            }
        }
    }

    return -1;
}
