#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include "exec_manifest.h"
#include "measured_exec.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fsverity.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

static int enroll_callback(int fd, void *context) {
    size_t *calls = context;
    if (arcum_seal_add_measured_exec_fd(fd) != 0) return -1;
    (*calls)++;
    return 0;
}

static int write_test_file(const char *path, const void *data, size_t len) {
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW,
                  0600);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, (const uint8_t *)data + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            int saved = n == 0 ? EIO : errno;
            close(fd);
            unlink(path);
            errno = saved;
            return -1;
        }
        off += (size_t)n;
    }
    int rc = fsync(fd);
    int saved = errno;
    if (close(fd) != 0 && rc == 0) { rc = -1; saved = errno; }
    if (rc != 0) unlink(path);
    errno = saved;
    return rc;
}

static int make_digest_mismatch_manifest(const char *manifest_path,
                                         const char *exec_path,
                                         const uint8_t wrong_digest[32],
                                         const uint8_t owner_priv[32]) {
    char digest_hex[65], path_hex[ARCUM_EXEC_PATH_MAX * 2u + 1u];
    char body[2048], signature_hex[129], document[2304];
    uint8_t signature[64];
    size_t path_len = strlen(exec_path);
    if (path_len > ARCUM_EXEC_PATH_MAX ||
        arcum_hex_encode(wrong_digest, 32, digest_hex, sizeof digest_hex) != 0 ||
        arcum_hex_encode((const uint8_t *)exec_path, path_len,
                         path_hex, sizeof path_hex) != 0)
        return -1;
    int n = snprintf(body, sizeof body,
        "arcum-zero-exec-manifest-v1\ncount=1\nentry=%s:%s\n",
        digest_hex, path_hex);
    if (n < 0 || (size_t)n >= sizeof body) return -1;
    size_t body_len = (size_t)n;
    if (arcum_ed25519_sign(owner_priv, (const uint8_t *)body, body_len,
                           signature) != 0 ||
        arcum_hex_encode(signature, sizeof signature,
                         signature_hex, sizeof signature_hex) != 0)
        return -1;
    n = snprintf(document, sizeof document, "%ssignature=%s\n",
                 body, signature_hex);
    arcum_cleanse(signature, sizeof signature);
    if (n < 0 || (size_t)n >= sizeof document) return -1;
    int rc = write_test_file(manifest_path, document, (size_t)n);
    arcum_cleanse(digest_hex, sizeof digest_hex);
    arcum_cleanse(path_hex, sizeof path_hex);
    arcum_cleanse(body, sizeof body);
    arcum_cleanse(signature_hex, sizeof signature_hex);
    arcum_cleanse(document, sizeof document);
    return rc;
}


static int run_expected_exec(const char *path, int expected_status,
                             int expect_denied, const char *label) {
    pid_t child = fork();
    if (child < 0) {
        perror("fork measured-exec manifest test");
        return -1;
    }
    if (child == 0) {
        char *const argv[] = {(char *)path, NULL};
        execve(path, argv, environ);
        int e = errno;
        if (expect_denied && e == EPERM) _exit(0);
        fprintf(stderr, "FAIL manifest exec %s returned errno=%d (%s)\n",
                label, e, strerror(e));
        _exit(90);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child) {
        perror("waitpid manifest exec test");
        return -1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != expected_status) {
        uint32_t diagnostic = 0;
        int diag_rc = arcum_seal_test_exec_denial_stage(&diagnostic);
        fprintf(stderr,
            "FAIL manifest %s status=0x%x expected=%d denied=%d diag=%d stage=%u errno=%d\n",
            label, status, expected_status, expect_denied,
            diag_rc, diagnostic, errno);
        return -1;
    }
    printf("PASS manifest measured-exec %s\n", label);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr,
            "usage: guest-measured-exec-manifest APPROVED UNREGISTERED PLAIN\n");
        return 2;
    }
    if (arcum_crypto_init() != 0) {
        perror("crypto init");
        return 1;
    }
    int approved = open(argv[1], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    int unregistered = open(argv[2], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    int plain = open(argv[3], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (approved < 0 || unregistered < 0 || plain < 0) {
        perror("open manifest exec fixtures");
        return 1;
    }
    if (enable_verity(approved) != 0 || enable_verity(unregistered) != 0) {
        perror("enable fs-verity on positive and negative fixtures");
        return 1;
    }

    struct arcum_exec_measurement approved_m, unregistered_m;
    memset(&approved_m, 0, sizeof approved_m);
    memset(&unregistered_m, 0, sizeof unregistered_m);
    if (arcum_exec_measure_fd(approved, &approved_m) != 0 ||
        arcum_exec_measure_fd(unregistered, &unregistered_m) != 0) {
        perror("measure fs-verity fixtures");
        return 1;
    }
    uint8_t owner_pub[32], owner_priv[32], wrong_pub[32], wrong_priv[32];
    memset(owner_pub, 0, sizeof owner_pub);
    memset(owner_priv, 0, sizeof owner_priv);
    memset(wrong_pub, 0, sizeof wrong_pub);
    memset(wrong_priv, 0, sizeof wrong_priv);
    if (arcum_ed25519_keygen(owner_pub, owner_priv) != 0 ||
        arcum_ed25519_keygen(wrong_pub, wrong_priv) != 0) {
        perror("owner test keygen");
        return 1;
    }
    char manifest[160], tampered[160], mismatch[160];
    snprintf(manifest, sizeof manifest, "/tmp/zh040-manifest-%ld", (long)getpid());
    snprintf(tampered, sizeof tampered, "/tmp/zh040-tampered-%ld", (long)getpid());
    snprintf(mismatch, sizeof mismatch, "/tmp/zh040-mismatch-%ld", (long)getpid());
    const char *approved_paths[] = {argv[1]};
    if (arcum_exec_manifest_create_file(manifest, approved_paths, 1u,
                                        owner_pub, owner_priv) != 0) {
        perror("create owner-signed fixture manifest");
        return 1;
    }
    errno = 0;
    if (arcum_exec_manifest_create_file(manifest, approved_paths, 1u,
                                        owner_pub, owner_priv) == 0 ||
        errno != EEXIST) {
        fprintf(stderr, "FAIL manifest creation overwrote an existing file\n");
        return 1;
    }

    /* A signed manifest cannot authorize itself under a substituted key. */
    size_t calls = 0, registered = 0;
    errno = 0;
    if (arcum_exec_manifest_enroll(manifest, wrong_pub, enroll_callback,
                                   &calls, &registered) == 0 ||
        calls != 0 || registered != 0) {
        fprintf(stderr, "FAIL wrong owner public key was accepted\n");
        return 1;
    }

    /* The digest is correctly signed but belongs to another inode. The
     * broker must compare the current executable measurement before invoking
     * the seal callback. */
    uint8_t wrong_digest[32];
    memcpy(wrong_digest, unregistered_m.digest, sizeof wrong_digest);
    if (memcmp(wrong_digest, approved_m.digest, sizeof wrong_digest) == 0) {
        fprintf(stderr, "FAIL negative fs-verity fixture must have a different digest\n");
        return 1;
    }
    /* Force a guaranteed digest mismatch even if an unexpected filesystem
     * normalization made the measured test digest equal. The signature is
     * still valid under the pinned owner key. */
    wrong_digest[0] ^= 0x80u;
    if (make_digest_mismatch_manifest(mismatch, argv[1],
                                      wrong_digest, owner_priv) != 0) {
        perror("create digest-mismatch manifest");
        return 1;
    }
    calls = registered = 0;
    errno = 0;
    if (arcum_exec_manifest_enroll(mismatch, owner_pub, enroll_callback,
                                   &calls, &registered) == 0 ||
        calls != 0 || registered != 0 || errno != EKEYREJECTED) {
        fprintf(stderr, "FAIL signed executable digest mismatch was accepted\n");
        return 1;
    }

    /* Flip one signature nibble and ensure the tampered document is rejected. */
    int mfd = open(manifest, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (mfd < 0) return 1;
    struct stat mst;
    if (fstat(mfd, &mst) != 0 || mst.st_size <= 0 || mst.st_size > 4096)
        return 1;
    size_t mlen = (size_t)mst.st_size;
    uint8_t bytes[4096];
    size_t have = 0;
    while (have < mlen) {
        ssize_t n = read(mfd, bytes + have, sizeof bytes - have);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 1;
        have += (size_t)n;
    }
    close(mfd);
    bytes[mlen - 2u] = bytes[mlen - 2u] == '0' ? '1' : '0';
    if (write_test_file(tampered, bytes, mlen) != 0) return 1;
    calls = registered = 0;
    errno = 0;
    if (arcum_exec_manifest_enroll(tampered, owner_pub, enroll_callback,
                                   &calls, &registered) == 0 ||
        calls != 0 || registered != 0) {
        fprintf(stderr, "FAIL tampered signature was accepted\n");
        return 1;
    }

    if (arcum_seal_init() != 0) {
        perror("arcum_seal_init measured exec manifest");
        return 1;
    }
    calls = registered = 0;
    if (arcum_exec_manifest_enroll(manifest, owner_pub, enroll_callback,
                                   &calls, &registered) != 0 ||
        calls != 1 || registered != 1) {
        perror("owner-signed manifest enrollment");
        return 1;
    }
    close(approved);
    approved = -1;
    close(unregistered);
    unregistered = -1;
    close(plain);
    plain = -1;

    if (arcum_seal_add_pid(getpid()) != 0) {
        perror("enrol manifest test supervisor");
        return 1;
    }
    uint64_t subject = ((uint64_t)(uint32_t)getpid() << 32) |
                       (uint32_t)syscall(SYS_gettid);
    uint8_t proof[32];
    memset(proof, 0x71, sizeof proof);
    if (arcum_seal_authorize_supervisor(subject, 1, UINT64_MAX, proof) != 0) {
        perror("authorize manifest test supervisor");
        return 1;
    }
    arcum_cleanse(proof, sizeof proof);
    if (arcum_seal_arm() != 0) {
        perror("arm measured exec manifest seal");
        return 1;
    }

    if (run_expected_exec(argv[1], 42, 0,
                          "owner-signed and registered fs-verity executable") != 0 ||
        run_expected_exec(argv[2], 0, 1,
                          "unregistered fs-verity executable") != 0 ||
        run_expected_exec(argv[3], 0, 1,
                          "ordinary non-verity executable") != 0)
        return 1;

    unlink(manifest);
    unlink(tampered);
    unlink(mismatch);
    arcum_cleanse(owner_pub, sizeof owner_pub);
    arcum_cleanse(owner_priv, sizeof owner_priv);
    arcum_cleanse(wrong_pub, sizeof wrong_pub);
    arcum_cleanse(wrong_priv, sizeof wrong_priv);
    arcum_cleanse(wrong_digest, sizeof wrong_digest);
    arcum_cleanse(&approved_m, sizeof approved_m);
    arcum_cleanse(&unregistered_m, sizeof unregistered_m);
    arcum_cleanse(bytes, sizeof bytes);
    puts("ZH040_SIGNED_MANIFEST_MEASURED_EXEC_PASS");
    return 0;
}
