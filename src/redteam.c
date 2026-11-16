#include "arcum.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

static int contains(const uint8_t *buf, size_t n, const uint8_t *needle, size_t m) {
    if (m == 0 || n < m) return 0;
    for (size_t i = 0; i + m <= n; i++) {
        if (memcmp(buf + i, needle, m) == 0) return 1;
    }
    return 0;
}

static int read_remote(pid_t pid, unsigned long start, size_t len, uint8_t *buf) {
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > 65536) chunk = 65536;
        struct iovec local = {.iov_base = buf + off, .iov_len = chunk};
        struct iovec remote = {.iov_base = (void *)(start + off), .iov_len = chunk};
        ssize_t r = process_vm_readv(pid, &local, 1, &remote, 1, 0);
        if (r < 0) return -errno;
        off += (size_t)r;
        if (r == 0) break;
    }
    return (int)off;
}

int main(int argc, char **argv) {
    pid_t pid = 0;
    const char *volume = NULL, *xpriv_path = NULL, *marker = NULL, *runtime = NULL, *json_path = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) pid = (pid_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--volume") == 0 && i + 1 < argc) volume = argv[++i];
        else if (strcmp(argv[i], "--x-priv") == 0 && i + 1 < argc) xpriv_path = argv[++i];
        else if (strcmp(argv[i], "--marker") == 0 && i + 1 < argc) marker = argv[++i];
        else if (strcmp(argv[i], "--runtime") == 0 && i + 1 < argc) runtime = argv[++i];
        else if (strcmp(argv[i], "--json") == 0 && i + 1 < argc) json_path = argv[++i];
        else {
            fprintf(stderr, "unknown arg\n");
            return 1;
        }
    }
    if (!pid || !json_path) {
        fprintf(stderr, "usage: arcum-redteam --pid N --json OUT [--runtime DIR --volume V --x-priv F --marker S]\n");
        return 1;
    }
    if (arcum_crypto_init() != 0) return 1;
    if (runtime) {
        char sock[512];
        snprintf(sock, sizeof sock, "%s/broker.sock", runtime);
        char *resp = NULL;
        if (arcum_rpc(sock, "HOLD", &resp) != 0) {
            fprintf(stderr, "HOLD failed\n");
            return 1;
        }
        free(resp);
    }
    uint8_t canary[16];
    uint8_t dig[32];
    if (arcum_sha256("arcum-hold-v1", 14, dig) != 0) return 1;
    memcpy(canary, dig, 16);
    arcum_cleanse(dig, sizeof dig);

    uint8_t dek[32];
    int have_dek = 0;
    if (volume && xpriv_path) {
        uint8_t *buf = NULL;
        size_t n = 0;
        if (arcum_read_file(xpriv_path, &buf, &n, 4096) != 0) return 1;
        char *s = calloc(1, n + 1);
        memcpy(s, buf, n);
        free(buf);
        char *nl = strchr(s, '\n');
        if (nl) *nl = 0;
        uint8_t priv[32];
        if (arcum_hex_decode_exact(s, priv, 32) != 0) return 1;
        free(s);
        if (volume_owner_unwrap(volume, priv, dek) != AR_OK) {
            fprintf(stderr, "redteam unwrap failed\n");
            arcum_cleanse(priv, sizeof priv);
            return 1;
        }
        arcum_cleanse(priv, sizeof priv);
        have_dek = 1;
    }

    int canary_readable = 0;
    int dek_readable = 0;
    int marker_readable = 0;
    int secret_region = 0;
    int secret_proc_errno = -1;
    int secret_pvm_errno = -1;
    int secret_peek_errno = -1;
    unsigned long secret_addr = 0;

    char maps_path[64];
    snprintf(maps_path, sizeof maps_path, "/proc/%d/maps", pid);
    FILE *maps = fopen(maps_path, "r");
    if (!maps) {
        fprintf(stderr, "cannot read maps\n");
        return 1;
    }
    char line[512];
    while (fgets(line, sizeof line, maps)) {
        unsigned long start = 0, end = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) != 3) continue;
        if (!strchr(perms, 'r')) continue;
        size_t len = (size_t)(end - start);
        int is_secret = strstr(line, "secretmem") != NULL;
        if (is_secret) {
            secret_region = 1;
            secret_addr = start;
            char mempath[64];
            snprintf(mempath, sizeof mempath, "/proc/%d/mem", pid);
            int fd = open(mempath, O_RDONLY);
            if (fd < 0) secret_proc_errno = errno;
            else {
                uint8_t tmp[16];
                if (lseek(fd, (off_t)start, SEEK_SET) < 0) secret_proc_errno = errno;
                else {
                    ssize_t r = read(fd, tmp, sizeof tmp);
                    secret_proc_errno = r < 0 ? errno : 0;
                    if (r > 0 && contains(tmp, (size_t)r, canary, 16)) canary_readable = 1;
                }
                close(fd);
            }
            uint8_t tmp[16];
            struct iovec local = {.iov_base = tmp, .iov_len = sizeof tmp};
            struct iovec remote = {.iov_base = (void *)start, .iov_len = sizeof tmp};
            ssize_t r = process_vm_readv(pid, &local, 1, &remote, 1, 0);
            secret_pvm_errno = r < 0 ? errno : 0;
            if (r > 0 && contains(tmp, (size_t)r, canary, 16)) canary_readable = 1;
            continue;
        }
        if (len > 32u * 1024u * 1024u) continue;
        uint8_t *buf = malloc(len);
        if (!buf) continue;
        int n = read_remote(pid, start, len, buf);
        if (n > 0) {
            if (contains(buf, (size_t)n, canary, 16)) canary_readable = 1;
            if (have_dek && contains(buf, (size_t)n, dek, 32)) dek_readable = 1;
            if (marker && contains(buf, (size_t)n, (const uint8_t *)marker, strlen(marker))) marker_readable = 1;
        }
        free(buf);
    }
    fclose(maps);

    int attach_ok = 0;
    int getregs_ok = 0;
    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) == 0) {
        attach_ok = 1;
        int st = 0;
        waitpid(pid, &st, 0);
        struct user_regs_struct regs;
        if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == 0) getregs_ok = 1;
        if (secret_addr) {
            errno = 0;
            long w = ptrace(PTRACE_PEEKDATA, pid, (void *)secret_addr, NULL);
            secret_peek_errno = errno;
            (void)w;
        }
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
    } else {
        attach_ok = 0;
    }

    int marker_in_volume = 0;
    int dek_in_volume = 0;
    if (volume && marker) {
        uint8_t *buf = NULL;
        size_t n = 0;
        if (arcum_read_file(volume, &buf, &n, 16 * 1024 * 1024) == 0) {
            if (contains(buf, n, (const uint8_t *)marker, strlen(marker))) marker_in_volume = 1;
            if (have_dek && contains(buf, n, dek, 32)) dek_in_volume = 1;
            free(buf);
        }
    }
    int signal_ok = kill(pid, 0) == 0;

    FILE *out = fopen(json_path, "w");
    if (!out) return 1;
    fprintf(out,
            "{\n"
            "  \"pid\": %d,\n"
            "  \"secret_region_visible\": %s,\n"
            "  \"canary_in_readable_maps\": %s,\n"
            "  \"dek_in_readable_maps\": %s,\n"
            "  \"marker_in_readable_maps\": %s,\n"
            "  \"marker_in_volume\": %s,\n"
            "  \"dek_in_volume\": %s,\n"
            "  \"secret_proc_errno\": %d,\n"
            "  \"secret_pvm_errno\": %d,\n"
            "  \"secret_peek_errno\": %d,\n"
            "  \"ptrace_attach\": %s,\n"
            "  \"ptrace_getregs\": %s,\n"
            "  \"signal_permitted\": %s,\n"
            "  \"protection_secret_bytes\": \"%s\",\n"
            "  \"protection_ptrace_denied\": \"%s\"\n"
            "}\n",
            (int)pid,
            secret_region ? "true" : "false",
            canary_readable ? "true" : "false",
            dek_readable ? "true" : "false",
            marker_readable ? "true" : "false",
            marker_in_volume ? "true" : "false",
            dek_in_volume ? "true" : "false",
            secret_proc_errno, secret_pvm_errno, secret_peek_errno,
            attach_ok ? "true" : "false",
            getregs_ok ? "true" : "false",
            signal_ok ? "true" : "false",
            (!canary_readable && !dek_readable && !marker_in_volume && !dek_in_volume) ? "held" : "broken",
            attach_ok ? "broken" : "held");
    fclose(out);
    arcum_cleanse(dek, sizeof dek);
    printf("OK redteam json=%s\n", json_path);
    return 0;
}
