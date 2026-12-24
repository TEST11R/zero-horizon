#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"

#include <errno.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL pidfd liveness: %s errno=%d\n", message, errno); \
        return 1; \
    } \
} while (0)

int main(void) {
    int gate[2] = {-1, -1};
    CHECK(pipe(gate) == 0, "create child gate");

    pid_t child = fork();
    CHECK(child >= 0, "fork child");
    if (child == 0) {
        close(gate[1]);
        char byte = 0;
        ssize_t n;
        do { n = read(gate[0], &byte, 1); }
        while (n < 0 && errno == EINTR);
        _exit(n == 1 && byte == 'x' ? 0 : 1);
    }

    close(gate[0]);
    int pidfd = (int)syscall(SYS_pidfd_open, child, 0);
    CHECK(pidfd >= 0, "open child pidfd");
    errno = 0;
    CHECK(arcum_seal_test_pidfd_alive(pidfd) == 0,
          "live pidfd must report alive without sending a signal");

    char release = 'x';
    ssize_t n;
    do { n = write(gate[1], &release, 1); }
    while (n < 0 && errno == EINTR);
    close(gate[1]);
    CHECK(n == 1, "release child");

    int status = 0;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); }
    while (waited < 0 && errno == EINTR);
    CHECK(waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "child exits cleanly");

    errno = 0;
    CHECK(arcum_seal_test_pidfd_alive(pidfd) == -1 && errno == ESRCH,
          "exited pidfd must report ESRCH");
    close(pidfd);

    errno = 0;
    CHECK(arcum_seal_test_pidfd_alive(-1) == -1 && errno == EBADF,
          "invalid pidfd must report EBADF");

    puts("PASS pidfd liveness: poll detects live/exited tasks without signal-0 or AppArmor/seccomp signal permissions");
    return 0;
}
