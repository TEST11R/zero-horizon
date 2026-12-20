/* Arcum Zero adversarial regression using only disposable BPF objects.
 * 0 PASS, 1 FAIL, 77 BLOCKED. No production maps or links are modified.
 * Confirms MAP_FREEZE alone is bypassed by BPF helper writes, and
 * RDONLY_PROG plus freeze rejects both program-side and syscall writes.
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
#define I(c,d,s,o,i) (struct bpf_insn){.code=c,.dst_reg=d,.src_reg=s,.off=o,.imm=i}
static int bpf_call(enum bpf_cmd op, union bpf_attr *a) {
    return (int)syscall(__NR_bpf, op, a, sizeof(*a));
}
static int map_value(int fd, uint32_t *value, int set) {
    uint32_t key = 0;
    union bpf_attr a = {0};
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)&key;
    a.value = (uint64_t)(uintptr_t)value;
    return bpf_call(set ? BPF_MAP_UPDATE_ELEM : BPF_MAP_LOOKUP_ELEM, &a);
}
static int test(enum bpf_map_type type, int readonly_prog, int *blocked) {
    union bpf_attr a = {0};
    a.map_type = type;
    a.key_size = 4; a.value_size = 4; a.max_entries = 4;
    a.map_flags = readonly_prog ? BPF_F_RDONLY_PROG : 0;
    int fd = bpf_call(BPF_MAP_CREATE, &a);
    const char *type_name = type == BPF_MAP_TYPE_HASH ? "hash" : "array";
    if (fd < 0) {
        printf("map=%s readonly=%d result=BLOCKED create_errno=%d\n",
               type_name, readonly_prog, errno);
        *blocked = 1;
        return 0;
    }
    uint32_t val = 1;
    if (map_value(fd, &val, 1) < 0) { close(fd); return 1; }
    struct bpf_insn code[] = {
        I(0xb7,0,0,0,0), I(0x63,10,0,-4,0), I(0x63,10,0,-8,0),
        I(0x18,1,1,0,fd), I(0x00,0,0,0,0),
        I(0xbf,2,10,0,0), I(0x07,2,0,0,-4),
        I(0xbf,3,10,0,0), I(0x07,3,0,0,-8),
        I(0xb7,4,0,0,0), I(0x85,0,0,0,BPF_FUNC_map_update_elem),
        I(0xb7,0,0,0,0), I(0x95,0,0,0,0)
    };
    char license[] = "GPL", verifier[4096] = {0};
    memset(&a, 0, sizeof a);
    a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
    a.insn_cnt = sizeof(code) / sizeof(code[0]);
    a.insns = (uint64_t)(uintptr_t)code;
    a.license = (uint64_t)(uintptr_t)license;
    a.log_level = 1;
    a.log_size = sizeof verifier;
    a.log_buf = (uint64_t)(uintptr_t)verifier;
    int prog = bpf_call(BPF_PROG_LOAD, &a);
    int load_errno = prog < 0 ? errno : 0;
    memset(&a, 0, sizeof a);
    a.map_fd = (uint32_t)fd;
    int froze = bpf_call(BPF_MAP_FREEZE, &a);
    val = 2;
    int user_write = map_value(fd, &val, 1);
    int user_errno = user_write < 0 ? errno : 0;
    int ran = -1, run_errno = 0;
    if (prog >= 0) {
        uint8_t pkt[16] = {0}, out[16] = {0};
        memset(&a, 0, sizeof a);
        a.test.prog_fd = prog;
        a.test.data_in = (uint64_t)(uintptr_t)pkt;
        a.test.data_out = (uint64_t)(uintptr_t)out;
        a.test.data_size_in = sizeof pkt;
        a.test.data_size_out = sizeof out;
        a.test.repeat = 1;
        ran = bpf_call(BPF_PROG_TEST_RUN, &a);
        if (ran < 0) run_errno = errno;
    }
    val = 99;
    int looked_up = map_value(fd, &val, 0);
    int ok = froze == 0 && user_write < 0 && user_errno == EPERM && looked_up == 0;
    if (readonly_prog) {
        ok = ok && prog < 0 && strstr(verifier, "write into map forbidden") && val == 1;
    } else {
        ok = ok && prog >= 0 && ran == 0 && val == 0;
    }
    printf("map=%s readonly=%d result=%s freeze=%d user_errno=%d prog_fd=%d load_errno=%d run=%d run_errno=%d final=%u\n",
           type_name, readonly_prog, ok ? "PASS" : "FAIL", froze, user_errno,
           prog, load_errno, ran, run_errno, val);
    if (prog >= 0) close(prog);
    close(fd);
    return !ok;
}
int main(void) {
    struct utsname u;
    if (uname(&u) == 0) printf("kernel=%s uid=%u\n", u.release, (unsigned int)geteuid());
    int blocked = 0, failed = 0;
    failed |= test(BPF_MAP_TYPE_ARRAY, 0, &blocked);
    failed |= test(BPF_MAP_TYPE_ARRAY, 1, &blocked);
    failed |= test(BPF_MAP_TYPE_HASH, 0, &blocked);
    failed |= test(BPF_MAP_TYPE_HASH, 1, &blocked);
    return blocked ? 77 : failed ? 1 : 0;
}
