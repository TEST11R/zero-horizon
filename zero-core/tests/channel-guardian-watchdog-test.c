#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"

#include <errno.h>
#include <linux/bpf.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL Guardian channel watchdog: %s line=%d errno=%d\n", \
                message, __LINE__, errno); \
        return 1; \
    } \
} while (0)

static uint64_t deadline_after_ms(uint64_t ms) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
           (uint64_t)ts.tv_nsec + ms * UINT64_C(1000000);
}

static int init_pair(struct arcum_channel *owner, struct arcum_channel *broker) {
    uint8_t shared[32];
    static const uint8_t transcript[] = "arcum-zero:guardian-watchdog:test";
    memset(shared, 0x73, sizeof shared);
    return arcum_channel_init(owner, shared, transcript,
                              sizeof transcript - 1, 0) ||
           arcum_channel_init(broker, shared, transcript,
                              sizeof transcript - 1, 1);
}

static pid_t gated_child(int gate_read) {
    char byte;
    ssize_t n;
    do { n = read(gate_read, &byte, 1); }
    while (n < 0 && errno == EINTR);
    _exit(n == 0 || (n == 1 && byte == 'x') ? 0 : 1);
}

static int wait_clean(pid_t pid) {
    int status = 0;
    pid_t got;
    do { got = waitpid(pid, &status, 0); }
    while (got < 0 && errno == EINTR);
    return got == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

int main(void) {
    int gate_primary[2] = {-1, -1};
    int gate_standby[2] = {-1, -1};
    int sockets[2] = {-1, -1};
    int primary_pidfd = -1, standby_pidfd = -1;
    struct arcum_channel owner, broker;
    memset(&owner, 0, sizeof owner);
    memset(&broker, 0, sizeof broker);
    pid_t primary = -1, standby = -1;
    size_t received = 0;
    uint8_t plain[128];

    CHECK(pipe(gate_primary) == 0 && pipe(gate_standby) == 0,
          "create guardian gates");
    primary = fork();
    CHECK(primary >= 0, "fork primary watcher");
    if (primary == 0) {
        close(gate_primary[1]);
        close(gate_standby[0]); close(gate_standby[1]);
        gated_child(gate_primary[0]);
    }
    standby = fork();
    CHECK(standby >= 0, "fork standby watcher");
    if (standby == 0) {
        close(gate_standby[1]);
        close(gate_primary[0]); close(gate_primary[1]);
        gated_child(gate_standby[0]);
    }
    close(gate_primary[0]); gate_primary[0] = -1;
    close(gate_standby[0]); gate_standby[0] = -1;

    primary_pidfd = (int)syscall(SYS_pidfd_open, primary, 0);
    standby_pidfd = (int)syscall(SYS_pidfd_open, standby, 0);
    CHECK(primary_pidfd >= 0 && standby_pidfd >= 0,
          "open two Guardian pidfds");
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0,
          "create authenticated channel socketpair");
    CHECK(init_pair(&owner, &broker) == 0, "initialize channel keys");

    /* A bad local descriptor is not evidence of peer death. Fail closed and
     * preserve the other Guardian descriptor for diagnosis/recovery. */
    close(primary_pidfd);
    errno = 0;
    CHECK(arcum_channel_socket_recv_until_guardians(
              sockets[1], &broker, plain, sizeof plain, &received,
              deadline_after_ms(1500), &primary_pidfd, &standby_pidfd) == -1 &&
          errno == EBADF,
          "invalid pidfd fails closed as EBADF");
    CHECK(standby_pidfd >= 0,
          "invalid primary descriptor does not retire standby");
    primary_pidfd = (int)syscall(SYS_pidfd_open, primary, 0);
    CHECK(primary_pidfd >= 0, "reopen primary pidfd");
    CHECK(init_pair(&owner, &broker) == 0,
          "reinitialize channel after invalid-descriptor failure");

    /* A live Guardian pair does not let a partial encrypted frame hold the
     * broker until the much later supervisor-lease expiry. The receive API
     * caps each frame at five seconds, even when its supplied lease deadline
     * is sixty seconds away. */
    int deadline_sockets[2] = {-1, -1};
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, deadline_sockets) == 0,
          "create Guardian-aware frame-deadline socketpair");
    CHECK(init_pair(&owner, &broker) == 0,
          "initialize Guardian-aware frame-deadline channel");
    const uint8_t partial_frame_byte = 0x01;
    CHECK(send(deadline_sockets[0], &partial_frame_byte, 1, 0) == 1,
          "send one byte of Guardian-aware partial frame");
    errno = 0;
    CHECK(arcum_channel_socket_recv_until_guardians(
              deadline_sockets[1], &broker, plain, sizeof plain, &received,
              deadline_after_ms(60000), &primary_pidfd, &standby_pidfd) == -1 &&
          errno == ETIMEDOUT && received == 0 && broker.initialized == 0,
          "Guardian-aware receive caps partial frame at five seconds, not lease expiry");
    CHECK(primary_pidfd >= 0 && standby_pidfd >= 0,
          "partial-frame timeout preserves both live Guardian pidfds");
    arcum_channel_clear(&owner);
    close(deadline_sockets[0]); close(deadline_sockets[1]);
    CHECK(init_pair(&owner, &broker) == 0,
          "reinitialize channel after Guardian-aware frame timeout");

    /* One peer dies first. The receive must retire only that pidfd and still
     * accept a complete authenticated frame while the standby remains live. */
    close(gate_primary[1]); gate_primary[1] = -1;
    CHECK(wait_clean(primary) == 0, "primary exits first");
    static const uint8_t request[] = "GET name=watchdog-test";
    CHECK(arcum_channel_socket_send(sockets[0], &owner, request,
                                    sizeof request - 1) == 0,
          "send authenticated request");
    CHECK(arcum_channel_socket_recv_until_guardians(
              sockets[1], &broker, plain, sizeof plain, &received,
              deadline_after_ms(1500), &primary_pidfd, &standby_pidfd) == 0 &&
          received == sizeof request - 1 &&
          memcmp(plain, request, received) == 0,
          "surviving standby permits authenticated receive");
    CHECK(primary_pidfd == -1 && standby_pidfd >= 0,
          "only exited primary pidfd is retired");

    /* Once the standby also exits, the same receive must fail before it can
     * accept any later command and must report the distinct owner-loss edge. */
    close(gate_standby[1]); gate_standby[1] = -1;
    CHECK(wait_clean(standby) == 0, "standby exits second");
    static const uint8_t queued[] = "PUT name=must-not-run pt=01";
    CHECK(arcum_channel_socket_send(sockets[0], &owner, queued,
                                    sizeof queued - 1) == 0,
          "queue authenticated command concurrent with dual Guardian loss");
    errno = 0;
    CHECK(arcum_channel_socket_recv_until_guardians(
              sockets[1], &broker, plain, sizeof plain, &received,
              deadline_after_ms(1500), &primary_pidfd, &standby_pidfd) == -1 &&
          errno == EOWNERDEAD,
          "both Guardian pidfds lost yields EOWNERDEAD");
    CHECK(received == 0,
          "queued application frame is not accepted after dual Guardian loss");
    CHECK(primary_pidfd == -1 && standby_pidfd == -1,
          "both dead Guardian pidfds retired");
    CHECK(broker.initialized == 0,
          "channel state cleared when both Guardians are lost");

    arcum_channel_clear(&owner);
    close(sockets[0]); close(sockets[1]);
    puts("PASS Guardian watchdog: invalid pidfd fails closed, partial frame capped by five-second deadline, one peer loss preserves channel, dual loss blocks queued command with EOWNERDEAD");
    return 0;
}
