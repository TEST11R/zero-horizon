/* Landlock path granularity test; real child kernel enforcement.
 * 0 PASS; 1 FAIL; 77 BLOCKED when Landlock is unavailable.
 * Never applies a restriction to the test runner or calling shell.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int write_one(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    int ok = write(fd, "x", 1) == 1;
    close(fd);
    return ok ? 0 : -1;
}
static int read_allowed(const char *p) {
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}
static int write_allowed(const char *p) {
    int fd = open(p, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}
static int check_child(const char *runtime, const char *volume,
                       const char *policy, const char *other_policy,
                       const char *other_volume) {
    if (arcum_landlock_restrict(runtime, volume, policy) != 0) return 10;
    if (!read_allowed(policy)) return 11;
    if (write_allowed(policy)) return 12;
    if (read_allowed(other_policy)) return 13;
    if (!read_allowed(volume) || !write_allowed(volume)) return 14;
    if (read_allowed(other_volume) || write_allowed(other_volume)) return 15;
    return 0;
}
int main(void) {
    if (arcum_landlock_available() < 0) {
        puts("BLOCKED Landlock kernel/API unavailable");
        return 77;
    }
    char root[] = "/tmp/arcum-landlock-XXXXXX";
    if (!mkdtemp(root)) return 1;
    char runtime[512], vol_dir[512], policy_dir[512], volume[1024];
    char policy[1024], other_policy[1024], other_volume[1024], linkpath[1024];
    snprintf(runtime, sizeof runtime, "%s/runtime", root);
    snprintf(vol_dir, sizeof vol_dir, "%s/volume", root);
    snprintf(policy_dir, sizeof policy_dir, "%s/policies", root);
    if (mkdir(runtime, 0700) || mkdir(vol_dir, 0700) ||
        mkdir(policy_dir, 0700)) return 1;
    snprintf(volume, sizeof volume, "%s/secret.bin", vol_dir);
    snprintf(other_volume, sizeof other_volume, "%s/sibling.bin", vol_dir);
    snprintf(policy, sizeof policy, "%s/arcum.policy", policy_dir);
    snprintf(other_policy, sizeof other_policy, "%s/sibling.policy", policy_dir);
    snprintf(linkpath, sizeof linkpath, "%s/symlink.policy", policy_dir);
    if (write_one(volume) || write_one(other_volume) ||
        write_one(policy) || write_one(other_policy) ||
        symlink(policy, linkpath) != 0) return 1;

    /* Failure paths must not install a partial ruleset. */
    if (arcum_landlock_restrict(runtime, volume, linkpath) == 0) {
        fprintf(stderr, "FAIL symlink policy accepted\n");
        return 1;
    }
    if (arcum_landlock_restrict(runtime, "/nonexistent/arcum.bin", policy) == 0) {
        fprintf(stderr, "FAIL nonexistent volume accepted\n");
        return 1;
    }
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0)
        _exit(check_child(runtime, volume, policy, other_policy, other_volume));
    int status = 0;
    if (waitpid(child, &status, 0) < 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL Landlock inode test child status=%d\n", status);
        return 1;
    }
    unlink(linkpath);
    unlink(other_policy);
    unlink(policy);
    unlink(other_volume);
    unlink(volume);
    rmdir(runtime); rmdir(policy_dir); rmdir(vol_dir); rmdir(root);
    puts("PASS Landlock exact volume read/write, exact policy read-only, siblings denied");
    return 0;
}
