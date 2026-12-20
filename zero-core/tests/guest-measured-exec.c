#include "arcum.h"
#include "measured_exec.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fsverity.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
int arcum_seal_test_exec_denial_stage(uint32_t *stage);

static int enable_verity(int fd) {
    struct fsverity_enable_arg arg;
    memset(&arg, 0, sizeof arg);
    arg.version = 1;
    arg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
    arg.block_size = 4096;
    return ioctl(fd, FS_IOC_ENABLE_VERITY, &arg);
}

static int run_expected_exec(const char *path, int expected_status,
                             int expect_denied, const char *label) {
    pid_t child = fork();
    if (child < 0) {
        perror("fork measured-exec test");
        return -1;
    }
    if (child == 0) {
        char *const argv[] = {(char *)path, NULL};
        execve(path, argv, environ);
        int e = errno;
        if (expect_denied && e == EPERM) _exit(0);
        fprintf(stderr, "FAIL exec %s returned errno=%d (%s)\n",
                label, e, strerror(e));
        _exit(90);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child) {
        perror("waitpid measured-exec test");
        return -1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != expected_status) {
        uint32_t diagnostic = 0;
        int diag_rc = arcum_seal_test_exec_denial_stage(&diagnostic);
        fprintf(stderr, "FAIL %s status=0x%x expected exit=%d denied=%d diag_rc=%d denial_stage=%u errno=%d\n",
                label, status, expected_status, expect_denied,
                diag_rc, diagnostic, errno);
        return -1;
    }
    printf("PASS measured-exec %s\n", label);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: guest-measured-exec APPROVED UNREGISTERED PLAIN\n");
        return 2;
    }
    int approved = -1, unregistered = -1, plain = -1;
    struct arcum_exec_measurement measurement;
    memset(&measurement, 0, sizeof measurement);

    if (arcum_seal_init() != 0) {
        perror("arcum_seal_init measured exec");
        return 1;
    }

    approved = open(argv[1], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    unregistered = open(argv[2], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    plain = open(argv[3], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (approved < 0 || unregistered < 0 || plain < 0) {
        perror("open measured-exec fixtures");
        return 1;
    }
    if (enable_verity(approved) != 0) {
        perror("FS_IOC_ENABLE_VERITY approved");
        return 1;
    }
    if (enable_verity(unregistered) != 0) {
        perror("FS_IOC_ENABLE_VERITY unregistered");
        return 1;
    }
    uint8_t digest_nonzero = 0;
    if (arcum_exec_measure_fd(approved, &measurement) == 0) {
        for (size_t i = 0; i < sizeof measurement.digest; i++)
            digest_nonzero |= measurement.digest[i];
    }
    if (measurement.version != 1 ||
        measurement.algorithm != ARCUM_EXEC_MEASURE_SHA256 ||
        digest_nonzero == 0) {
        perror("measure fs-verity approved executable");
        return 1;
    }
    printf("measured approved executable dev=%llu ino=%llu size=%llu\n",
           (unsigned long long)measurement.device,
           (unsigned long long)measurement.inode,
           (unsigned long long)measurement.size);

    /* Ordinary non-verity files must not be enrolable. */
    errno = 0;
    if (arcum_seal_add_measured_exec_fd(plain) == 0) {
        fprintf(stderr, "FAIL non-verity executable was enrolled\n");
        return 1;
    }
    puts("PASS measured-exec ordinary non-verity enrollment rejected");

    if (arcum_seal_add_measured_exec_fd(approved) != 0 ||
        arcum_seal_add_measured_exec_fd(approved) != 0) {
        perror("enrol measured SHA-256 executable");
        return 1;
    }
    /* The kernel allow map and retained duplicate FD must survive closing
     * the caller's original descriptor. */
    close(approved);
    approved = -1;

    /* The second verity-enabled inode is intentionally not in the allow map. */
    close(unregistered);
    unregistered = -1;
    close(plain);
    plain = -1;
    memset(&measurement, 0, sizeof measurement);

    if (arcum_seal_add_pid(getpid()) != 0) {
        perror("enrol measured-exec supervisor");
        return 1;
    }
    uint64_t subject = ((uint64_t)(uint32_t)getpid() << 32) |
                       (uint32_t)syscall(SYS_gettid);
    uint8_t proof[32];
    memset(proof, 0x39, sizeof proof);
    if (arcum_seal_authorize_supervisor(subject, 1, UINT64_MAX, proof) != 0) {
        perror("authorize measured-exec supervisor");
        return 1;
    }
    memset(proof, 0, sizeof proof);
    if (arcum_seal_arm() != 0) {
        perror("arm measured-exec seal");
        return 1;
    }

    if (run_expected_exec(argv[1], 42, 0, "registered SHA-256 fs-verity executable") != 0)
        return 1;
    if (run_expected_exec(argv[2], 0, 1, "unregistered but fs-verity executable") != 0)
        return 1;
    if (run_expected_exec(argv[3], 0, 1, "ordinary non-verity executable") != 0)
        return 1;

    puts("ZH039_MEASURED_EXEC_POSITIVE_NEGATIVE_PASS");
    return 0;
}
