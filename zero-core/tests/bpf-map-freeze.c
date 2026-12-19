/* Isolated Arcum Zero kernel regression: frozen BPF maps reject user-space updates.
 * Exit 0 PASS, 1 FAIL, 77 BLOCKED (insufficient privilege/unsupported BPF).
 * Does not mutate any existing kernel policy or Arcum process.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

#ifndef __NR_bpf
#define __NR_bpf 321
#endif

static int command(enum bpf_cmd cmd, union bpf_attr *a) {
    return (int)syscall(__NR_bpf, cmd, a, sizeof(*a));
}

static int create_map(enum bpf_map_type type, uint32_t value_size) {
    union bpf_attr a = {0};
    a.map_type = type;
    a.key_size = sizeof(uint32_t);
    a.value_size = value_size;
    a.max_entries = 4;
    return command(BPF_MAP_CREATE, &a);
}

static int update_map(int fd, uint32_t key, uint32_t value) {
    union bpf_attr a = {0};
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)&key;
    a.value = (uint64_t)(uintptr_t)&value;
    a.flags = BPF_ANY;
    return command(BPF_MAP_UPDATE_ELEM, &a);
}

static int freeze_map(int fd) {
    union bpf_attr a = {0};
    a.map_fd = (uint32_t)fd;
    return command(BPF_MAP_FREEZE, &a);
}

static int lookup_map(int fd, uint32_t key, uint32_t *value) {
    union bpf_attr a = {0};
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)&key;
    a.value = (uint64_t)(uintptr_t)value;
    return command(BPF_MAP_LOOKUP_ELEM, &a);
}

static int test_one(enum bpf_map_type type, const char *name) {
    int fd = create_map(type, sizeof(uint32_t));
    if (fd < 0) {
        printf("{\"map\":\"%s\",\"result\":\"BLOCKED\",\"create_errno\":%d}\n", name, errno);
        return 77;
    }
    uint32_t observed = 0;
    int before = update_map(fd, 0, 1);
    int froze = before == 0 ? freeze_map(fd) : -1;
    int after = froze == 0 ? update_map(fd, 0, 2) : -1;
    int after_errno = after < 0 ? errno : 0;
    int readback = lookup_map(fd, 0, &observed);
    int ok = before == 0 && froze == 0 && after == -1 &&
             after_errno == EPERM && readback == 0 && observed == 1;
    printf("{\"map\":\"%s\",\"result\":\"%s\",\"initial_update\":%d,"
           "\"freeze\":%d,\"post_freeze_update\":%d,\"post_freeze_errno\":%d,"
           "\"readback\":%d,\"readback_value\":%u}\n",
           name, ok ? "PASS" : "FAIL", before, froze, after,
           after_errno, readback, observed);
    close(fd);
    return ok ? 0 : 1;
}

int main(void) {
    struct utsname u;
    if (uname(&u) == 0)
        printf("{\"test\":\"bpf-map-freeze\",\"kernel\":\"%s\",\"uid\":%u}\n",
               u.release, (unsigned int)geteuid());
    int a = test_one(BPF_MAP_TYPE_ARRAY, "sealed-array");
    int b = test_one(BPF_MAP_TYPE_HASH, "pids-hash");
    if (a == 77 || b == 77) return 77;
    return (a || b) ? 1 : 0;
}
