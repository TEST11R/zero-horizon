/*
 * seal.c — BPF LSM seal for Arcum Zero
 *
 * Loads BPF LSM programs that deny ptrace and signals to protected PIDs.
 * Uses raw bpf(2) syscalls and inline bytecode. No libbpf dependency.
 * Requires: CONFIG_BPF_LSM=y, /sys/kernel/btf/vmlinux.
 *
 * Not loaded on kernels without these. Production arming fail-closes.
 * This module restricts other processes in the SAME guest kernel.
 * Links are pinned and, once armed, unlink/rename/rmdir/mount/umount and
 * link detach/update are denied by further LSM hooks. bpffs metadata
 * lookups are denied to every task except the process that called
 * arcum_seal_init. That does not restrict the outer hypervisor, a
 * guest reboot, or a kernel exploit.
 * BPF map freeze is not link immutability.
 */
#include "arcum.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/magic.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Inline <linux/bpf.h> constants we need beyond what probe.c uses. */
#ifndef __NR_bpf
#define __NR_bpf 321
#endif
#ifndef BPF_PROG_TYPE_LSM
#define BPF_PROG_TYPE_LSM 29
#endif
#ifndef BPF_LSM_MAC
/* uapi enum value. 10 is BPF_CGROUP_INET4_CONNECT; that made the 6.1
 * verifier return EINVAL with "processed 0 insns" and no other text. */
#define BPF_LSM_MAC 27
#endif
#ifndef BPF_MAP_TYPE_HASH
#define BPF_MAP_TYPE_HASH 1
#endif
#ifndef BPF_MAP_TYPE_ARRAY
#define BPF_MAP_TYPE_ARRAY 2
#endif
#ifndef BPF_MAP_CREATE
#define BPF_MAP_CREATE 0
#endif
#ifndef BPF_MAP_UPDATE_ELEM
#define BPF_MAP_UPDATE_ELEM 2
#endif
#ifndef BPF_MAP_LOOKUP_ELEM
#define BPF_MAP_LOOKUP_ELEM 1
#endif
#ifndef BPF_MAP_FREEZE
#define BPF_MAP_FREEZE 22
#endif
#ifndef BPF_F_RDONLY_PROG
#define BPF_F_RDONLY_PROG (1U << 7)
#endif
#ifndef BPF_PROG_LOAD
#define BPF_PROG_LOAD 5
#endif
#ifndef BPF_LINK_CREATE
#define BPF_LINK_CREATE 28
#endif
#ifndef BPF_OBJ_PIN
#define BPF_OBJ_PIN 6
#endif
#ifndef BPF_PSEUDO_MAP_FD
#define BPF_PSEUDO_MAP_FD 1
#endif
#ifndef BPF_FUNC_map_lookup_elem
#define BPF_FUNC_map_lookup_elem 1
#endif
#ifndef BPF_FUNC_get_current_pid_tgid
#define BPF_FUNC_get_current_pid_tgid 14
#endif
#ifndef BPF_FUNC_probe_read_kernel
#define BPF_FUNC_probe_read_kernel 113
#endif

/* BTF constants. */
#define BTF_MAGIC  0xEB9F
#define BTF_KIND_STRUCT 4
#define BTF_KIND_FUNC   12

struct btf_header {
    uint16_t magic;
    uint8_t  version;
    uint8_t  flags;
    uint32_t hdr_len;
    uint32_t type_off;
    uint32_t type_len;
    uint32_t str_off;
    uint32_t str_len;
};

struct btf_type_s {
    uint32_t name_off;
    uint32_t info;
    union { uint32_t size; uint32_t type; };
};

struct btf_member_s {
    uint32_t name_off;
    uint32_t type;
    uint32_t offset;
};

#define BTF_INFO_KIND(i)  (((i) >> 24) & 0x1f)
#define BTF_INFO_VLEN(i)  ((i) & 0xffff)
#define BTF_INFO_KFLAG(i) ((i) >> 31)

/* BPF instruction encoding. Each instruction is 8 bytes. */
struct bpf_raw_insn {
    uint8_t  code;
    uint8_t  regs;   /* dst_reg:4 | src_reg:4 */
    int16_t  off;
    int32_t  imm;
};

#define INSN(c, d, s, o, i) \
    (struct bpf_raw_insn){.code=(c), .regs=(uint8_t)(((s)<<4)|(d)), .off=(o), .imm=(i)}

/* BPF opcodes. */
#define BPF_LD   0x00
#define BPF_LDX  0x61
#define BPF_STX  0x63
#define BPF_ST   0x62
#define BPF_ALU  0x04
#define BPF_ALU64 0x07
#define BPF_JMP  0x05
#define BPF_RET  0x00

#define BPF_DW   0x18  /* double word load */
#define BPF_W    0x00  /* word (32-bit) */

#define BPF_MOV  0xb0
#define BPF_ADD  0x00
#define BPF_JEQ  0x10
#define BPF_JNE  0x50
#define BPF_EXIT 0x90
#define BPF_CALL 0x80

#define R0  0
#define R1  1
#define R2  2
#define R3  3
#define R6  6
#define R7  7
#define R8  8
#define R9  9
#define R10 10

/* Construct BPF instructions. */
/* MOV64 reg, imm */
#define I_MOV64_IMM(d, i)  INSN(0xb7, (d), 0, 0, (i))
/* MOV64 dst, src */
#define I_MOV64_REG(d, s)  INSN(0xbf, (d), (s), 0, 0)
/* MOV32 reg, imm */
#define I_MOV32_IMM(d, i)  INSN(0xb4, (d), 0, 0, (i))
/* ALU64 dst += imm */
#define I_ADD64_IMM(d, i)  INSN(0x07, (d), 0, 0, (i))
/* STX *(u32*)(dst + off) = src */
#define I_STX_W(d, s, o)   INSN(0x63, (d), (s), (o), 0)
/* LDX r = *(u32*)(src + off) */
#define I_LDX_W(d, s, o)   INSN(0x61, (d), (s), (o), 0)
/* LDX r = *(u64*)(src + off). LSM/tracing passes a ctx pointer in r1;
 * argument 0 is an 8-byte slot at offset 0, not the pointer itself. */
#define I_LDX_DW(d, s, o)  INSN(0x79, (d), (s), (o), 0)
/* JEQ reg, imm, +off */
#define I_JEQ_IMM(r, i, o) INSN(0x15, (r), 0, (o), (i))
/* JNE reg, imm, +off */
#define I_JNE_IMM(r, i, o) INSN(0x55, (r), 0, (o), (i))
/* JMP32 keeps the immediate as 32 bits. BPF_FS_MAGIC has the high bit
 * set, so a 64-bit compare would sign-extend it and never match. */
#define I_JEQ32_IMM(r, i, o) INSN(0x16, (r), 0, (o), (i))
#define I_JNE32_IMM(r, i, o) INSN(0x56, (r), 0, (o), (i))
#define I_JEQ_REG(d, s, o) INSN(0x1d, (d), (s), (o), 0)
#define I_RSH64_IMM(d, i)  INSN(0x77, (d), 0, 0, (i))
#define I_JA(o)            INSN(0x05, 0, 0, (o), 0)
/* CALL helper */
#define I_CALL(h)           INSN(0x85, 0, 0, 0, (h))
/* EXIT */
#define I_EXIT()            INSN(0x95, 0, 0, 0, 0)
/* LD_MAP_FD — 2-instruction pseudo: BPF_LD | BPF_DW | BPF_IMM with src=PSEUDO_MAP_FD */
#define I_LD_MAP_FD_LO(d, fd) INSN(0x18, (d), 1, 0, (fd))
#define I_LD_MAP_FD_HI()      INSN(0x00, 0, 0, 0, 0)

/* Seal state. */
static int g_sealed_fd = -1;    /* BPF_MAP_TYPE_ARRAY, 1 entry: sealed flag */
static int g_pids_fd   = -1;    /* BPF_MAP_TYPE_HASH: protected pid -> 1 */
static int g_owner_fd  = -1;    /* BPF_MAP_TYPE_ARRAY, 1 entry: owner tgid */
static int g_ptrace_link = -1;  /* BPF link fd for ptrace hook */
static int g_kill_link   = -1;  /* BPF link fd for task_kill hook */
/* Every LSM link this process created. Closing the fd drops the hook
 * unless that same link is pinned; T-098 showed that. Pins are removable
 * unless a sealed hook denies unlink; T-099 showed that. Both are held. */
#define SEAL_LINK_MAX 16
#define SEAL_LINK_COUNT 13
static int g_owned_links[SEAL_LINK_MAX];
static const char *g_owned_pin[SEAL_LINK_MAX];
static int g_nowned = 0;
static int g_tgid_offset = -1;  /* offset of tgid in struct task_struct (bytes) */
static int g_ptrace_btf = -1;    /* BTF id of bpf_lsm_ptrace_access_check */
static pid_t g_last_protected_pid = -1;  /* also supports test harness protecting a child */

/* ---- bpf(2) wrappers ---- */

static long sys_bpf(int cmd, void *attr, unsigned int size) {
    return syscall(__NR_bpf, cmd, attr, size);
}

static int bpf_map_create(int type, int key_sz, int val_sz, int max, uint32_t flags) {
    struct {
        uint32_t map_type;
        uint32_t key_size;
        uint32_t value_size;
        uint32_t max_entries;
        uint32_t map_flags;
        uint32_t inner_map_fd;
        uint32_t numa_node;
        char     map_name[16];
        uint32_t map_ifindex;
        uint32_t btf_fd;
        uint32_t btf_key_type_id;
        uint32_t btf_value_type_id;
        uint32_t btf_vmlinux_value_type_id;
        uint64_t map_extra;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.map_type = (uint32_t)type;
    attr.key_size = (uint32_t)key_sz;
    attr.value_size = (uint32_t)val_sz;
    attr.max_entries = (uint32_t)max;
    attr.map_flags = flags;
    int fd = (int)sys_bpf(BPF_MAP_CREATE, &attr, sizeof attr);
    return fd;
}

static int bpf_map_update(int fd, const void *key, const void *val, uint64_t flags) {
    struct {
        uint32_t map_fd;
        uint32_t pad0;
        uint64_t key;
        uint64_t value;
        uint64_t flags;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.map_fd = (uint32_t)fd;
    attr.key = (uint64_t)(uintptr_t)key;
    attr.value = (uint64_t)(uintptr_t)val;
    attr.flags = flags;
    return (int)sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof attr);
}

/* BPF_MAP_FREEZE blocks later user-space updates on this map object,
 * even if another privileged process obtains its fd. It does NOT stop
 * BPF program writes, link detachment, pin removal, or kernel compromise.
 * Freeze is mandatory before the production broker can release a key. */
static int bpf_map_freeze(int fd) {
    struct { uint32_t map_fd; } attr = {.map_fd = (uint32_t)fd};
    return (int)sys_bpf(BPF_MAP_FREEZE, &attr, sizeof attr);
}

static int bpf_map_lookup(int fd, const void *key, void *val) {
    struct {
        uint32_t map_fd;
        uint32_t pad0;
        uint64_t key;
        uint64_t value;
        uint64_t flags;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.map_fd = (uint32_t)fd;
    attr.key = (uint64_t)(uintptr_t)key;
    attr.value = (uint64_t)(uintptr_t)val;
    return (int)sys_bpf(BPF_MAP_LOOKUP_ELEM, &attr, sizeof attr);
}

static int bpf_prog_load_lsm(struct bpf_raw_insn *insns, int insn_cnt,
                              int btf_id, const char *name, int complain) {
    char license[] = "GPL";
    char log[4096];
    memset(log, 0, sizeof log);
    /* bpf_attr for BPF_PROG_LOAD. We fill fields by offset because the
       kernel struct grows over time and we avoid pulling in the full header. */
    struct {
        uint32_t prog_type;
        uint32_t insn_cnt;
        uint64_t insns;
        uint64_t license;
        uint32_t log_level;
        uint32_t log_size;
        uint64_t log_buf;
        uint32_t kern_version;
        uint32_t prog_flags;
        char     prog_name[16];
        uint32_t prog_ifindex;
        uint32_t expected_attach_type;
        uint32_t prog_btf_fd;
        uint32_t func_info_rec_size;
        uint64_t func_info;
        uint32_t func_info_cnt;
        uint32_t line_info_rec_size;
        uint64_t line_info;
        uint32_t line_info_cnt;
        uint32_t attach_btf_id;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.prog_type = BPF_PROG_TYPE_LSM;
    attr.insn_cnt = (uint32_t)insn_cnt;
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.log_level = 1;
    attr.log_size = sizeof log;
    attr.log_buf = (uint64_t)(uintptr_t)log;
    attr.expected_attach_type = BPF_LSM_MAC;
    attr.attach_btf_id = (uint32_t)btf_id;
    if (name) {
        size_t nl = strlen(name);
        if (nl > 15) nl = 15;
        memcpy(attr.prog_name, name, nl);
    }
    int fd = (int)sys_bpf(BPF_PROG_LOAD, &attr, sizeof attr);
    if (fd < 0 && complain) {
        fprintf(stderr, "arcum-seal: prog_load %s failed: %s\nverifier: %s\n",
                name ? name : "?", strerror(errno), log);
    }
    return fd;
}

static int bpf_link_create(int prog_fd, int target_fd, int attach_type) {
    /* Must match the kernel's BPF_LINK_CREATE prefix. A pad word here
     * shifts attach_type into flags and the link is not the one we asked for. */
    struct {
        uint32_t prog_fd;
        union {
            uint32_t target_fd;
            uint32_t target_ifindex;
        };
        uint32_t attach_type;
        uint32_t flags;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.prog_fd = (uint32_t)prog_fd;
    attr.target_fd = (uint32_t)target_fd;
    attr.attach_type = (uint32_t)attach_type;
    return (int)sys_bpf(BPF_LINK_CREATE, &attr, sizeof attr);
}

static int bpf_obj_pin(int fd, const char *path) {
    struct {
        uint64_t pathname;
        uint32_t bpf_fd;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.pathname = (uint64_t)(uintptr_t)path;
    attr.bpf_fd = (uint32_t)fd;
    return (int)sys_bpf(BPF_OBJ_PIN, &attr, sizeof attr);
}

/* ---- BTF parsing ---- */

/* Read /sys/kernel/btf/vmlinux and find:
 *  - the BTF type ID of a named FUNC
 *  - the byte offset of a named member in a named STRUCT
 * Minimal parser: no validation beyond magic/version. */

struct btf_blob {
    uint8_t *data;
    size_t   len;
    const struct btf_header *hdr;
    const uint8_t *type_sec;
    const char    *str_sec;
};

static int btf_open_buf(struct btf_blob *b, uint8_t *data, size_t len) {
    memset(b, 0, sizeof *b);
    b->data = data;
    b->len = len;
    if (b->len < sizeof(struct btf_header)) return -1;
    b->hdr = (const struct btf_header *)b->data;
    if (b->hdr->magic != BTF_MAGIC || b->hdr->version != 1) return -1;
    uint32_t off = b->hdr->hdr_len;
    if ((size_t)off + b->hdr->type_off + b->hdr->type_len > b->len) return -1;
    if ((size_t)off + b->hdr->str_off + b->hdr->str_len > b->len) return -1;
    b->type_sec = b->data + off + b->hdr->type_off;
    b->str_sec  = (const char *)b->data + off + b->hdr->str_off;
    return 0;
}

static int btf_load(struct btf_blob *b) {
    uint8_t *data = NULL;
    size_t len = 0;
    if (arcum_read_file("/sys/kernel/btf/vmlinux", &data, &len, 64 * 1024 * 1024) != 0)
        return -1;
    if (btf_open_buf(b, data, len) != 0) {
        free(data);
        return -1;
    }
    return 0;
}

static const char *btf_str(const struct btf_blob *b, uint32_t off) {
    if (off >= b->hdr->str_len) return "";
    return b->str_sec + off;
}

/* Bytes that follow struct btf_type for this kind. Getting this wrong
 * desynchronizes every later type id, so a real vmlinux blob would not
 * resolve task_struct.tgid or the LSM hook funcs. */
static size_t btf_extra_len(int kind, int vlen) {
    switch (kind) {
    case 1: return 4;                              /* INT */
    case 3: return 12;                             /* ARRAY */
    case 4: case 5: return (size_t)vlen * 12;      /* STRUCT / UNION */
    case 6: return (size_t)vlen * 8;               /* ENUM */
    case 13: return (size_t)vlen * 8;              /* FUNC_PROTO */
    case 14: return 4;                             /* VAR */
    case 15: return (size_t)vlen * 12;             /* DATASEC */
    case 17: return 4;                             /* DECL_TAG */
    case 19: return (size_t)vlen * 12;             /* ENUM64 */
    default: return 0;                             /* PTR, FWD, TYPEDEF, CONST, FUNC, ... */
    }
}

static const uint8_t *btf_step(const uint8_t *p, const uint8_t *end,
                               const struct btf_type_s **t_out, int *kind_out, int *vlen_out) {
    if (p + sizeof(struct btf_type_s) > end) return NULL;
    const struct btf_type_s *t = (const struct btf_type_s *)p;
    int kind = BTF_INFO_KIND(t->info);
    int vlen = BTF_INFO_VLEN(t->info);
    size_t extra = btf_extra_len(kind, vlen);
    const uint8_t *next = p + sizeof(struct btf_type_s) + extra;
    if (next > end) return NULL;
    if (t_out) *t_out = t;
    if (kind_out) *kind_out = kind;
    if (vlen_out) *vlen_out = vlen;
    return next;
}

/* Iterate BTF types. type_id is 1-based. */
static int btf_find_func(const struct btf_blob *b, const char *name) {
    const uint8_t *p = b->type_sec;
    const uint8_t *end = p + b->hdr->type_len;
    int id = 1;
    while (p < end) {
        const struct btf_type_s *t = NULL;
        int kind = 0;
        const uint8_t *next = btf_step(p, end, &t, &kind, NULL);
        if (!next) break;
        if (kind == BTF_KIND_FUNC && strcmp(btf_str(b, t->name_off), name) == 0)
            return id;
        p = next;
        id++;
    }
    return -1;
}

static int btf_struct_member_offset(const struct btf_blob *b,
                                    const char *sname, const char *mname) {
    const uint8_t *p = b->type_sec;
    const uint8_t *end = p + b->hdr->type_len;
    while (p < end) {
        const struct btf_type_s *t = NULL;
        int kind = 0, vlen = 0;
        const uint8_t *next = btf_step(p, end, &t, &kind, &vlen);
        if (!next) break;
        if (kind == BTF_KIND_STRUCT && strcmp(btf_str(b, t->name_off), sname) == 0) {
            int kflag = BTF_INFO_KFLAG(t->info);
            const struct btf_member_s *m = (const struct btf_member_s *)(p + sizeof(struct btf_type_s));
            for (int i = 0; i < vlen; i++) {
                if (strcmp(btf_str(b, m[i].name_off), mname) != 0) continue;
                uint32_t off = m[i].offset;
                if (kflag) off &= 0x00FFFFFFu;
                return (int)(off / 8);
            }
            return -1;
        }
        p = next;
    }
    return -1;
}

static void btf_free(struct btf_blob *b) {
    free(b->data);
    memset(b, 0, sizeof *b);
}

/* ---- BPF program construction ---- */

/*
 * Shared task hook. Arg0 is the target task_struct.
 * Once sealed, a task may still act on itself. Every other task is
 * denied when the target is the seal owner or a protected worker.
 * The three immediate jumps land on the allow instruction. Register
 * compares cover self and owner so the selfcheck jump rule still holds.
 */
static int build_task_guard(struct bpf_raw_insn *out, int max,
                            int sealed_fd, int pids_fd, int owner_fd,
                            int tgid_off) {
    int n = 0;
    if (max < 40) return -1;
    out[n++] = I_LDX_DW(R6, R1, 0);                 /* 0 target */
    out[n++] = I_MOV32_IMM(R0, 0);                  /* 1 */
    out[n++] = I_STX_W(R10, R0, -4);                /* 2 */
    out[n++] = I_LD_MAP_FD_LO(R1, sealed_fd);       /* 3 */
    out[n++] = I_LD_MAP_FD_HI();                    /* 4 */
    out[n++] = I_MOV64_REG(R2, R10);                /* 5 */
    out[n++] = I_ADD64_IMM(R2, -4);                 /* 6 */
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);    /* 7 */
    out[n++] = I_JEQ_IMM(R0, 0, 26);                /* 8 → 35 */
    out[n++] = I_LDX_W(R0, R0, 0);                  /* 9 */
    out[n++] = I_JNE_IMM(R0, 1, 24);                /* 10 → 35 */
    out[n++] = I_LDX_W(R7, R6, (int16_t)tgid_off);  /* 11 target tgid */
    out[n++] = I_CALL(BPF_FUNC_get_current_pid_tgid); /* 12 */
    out[n++] = I_RSH64_IMM(R0, 32);                 /* 13 */
    out[n++] = I_MOV64_REG(R8, R0);                 /* 14 current */
    out[n++] = I_JEQ_REG(R8, R7, 19);               /* 15 self → 35 */
    out[n++] = I_MOV32_IMM(R0, 0);                  /* 16 */
    out[n++] = I_STX_W(R10, R0, -4);                /* 17 */
    out[n++] = I_LD_MAP_FD_LO(R1, owner_fd);        /* 18 */
    out[n++] = I_LD_MAP_FD_HI();                    /* 19 */
    out[n++] = I_MOV64_REG(R2, R10);                /* 20 */
    out[n++] = I_ADD64_IMM(R2, -4);                 /* 21 */
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);    /* 22 */
    out[n++] = I_JEQ_IMM(R0, 0, 9);                 /* 23 null owner → 33 */
    out[n++] = I_LDX_W(R0, R0, 0);                  /* 24 owner */
    out[n++] = I_JEQ_REG(R0, R7, 7);                /* 25 owner target → 33 */
    out[n++] = I_STX_W(R10, R7, -8);                /* 26 */
    out[n++] = I_LD_MAP_FD_LO(R1, pids_fd);         /* 27 */
    out[n++] = I_LD_MAP_FD_HI();                    /* 28 */
    out[n++] = I_MOV64_REG(R2, R10);                /* 29 */
    out[n++] = I_ADD64_IMM(R2, -8);                 /* 30 */
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);    /* 31 */
    out[n++] = I_JEQ_IMM(R0, 0, 2);                 /* 32 not protected → 35 */
    out[n++] = I_MOV64_IMM(R0, -1);                 /* 33 */
    out[n++] = I_EXIT();                            /* 34 */
    out[n++] = I_MOV64_IMM(R0, 0);                  /* 35 */
    out[n++] = I_EXIT();                            /* 36 */
    return n;
}

static int build_ptrace_prog(struct bpf_raw_insn *out, int max,
                              int sealed_fd, int pids_fd, int owner_fd,
                              int tgid_off) {
    return build_task_guard(out, max, sealed_fd, pids_fd, owner_fd, tgid_off);
}

static int build_kill_prog(struct bpf_raw_insn *out, int max,
                            int sealed_fd, int pids_fd, int owner_fd,
                            int tgid_off) {
    return build_task_guard(out, max, sealed_fd, pids_fd, owner_fd, tgid_off);
}

/* Return -EPERM once the sealed flag is 1, else 0.
 * Insn 7 jumps to 12, insn 9 jumps to 12. Do not insert between them. */
static int build_sealed_deny(struct bpf_raw_insn *out, int max, int sealed_fd) {
    int n = 0;
    if (max < 14) return -1;
    out[n++] = I_MOV32_IMM(R0, 0);
    out[n++] = I_STX_W(R10, R0, -4);
    out[n++] = I_LD_MAP_FD_LO(R1, sealed_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -4);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 4);  /* NULL map value → allow at 12 */
    out[n++] = I_LDX_W(R0, R0, 0);
    out[n++] = I_JNE_IMM(R0, 1, 2);  /* not sealed → allow at 12 */
    out[n++] = I_MOV64_IMM(R0, -1);
    out[n++] = I_EXIT();
    out[n++] = I_MOV64_IMM(R0, 0);
    out[n++] = I_EXIT();
    return n;
}

/* Mutation commands are denied for every task once sealed.
 * Discovery commands (object get, id walks, info) are denied for every
 * task except the tgid stored in the owner map. Other commands stay
 * allowed. Allow is insn 31. Owner check starts at insn 33. Deny is
 * insn 46. Do not insert instructions without recomputing the jumps. */
static int build_bpf_cmd_deny(struct bpf_raw_insn *out, int max,
                              int sealed_fd, int owner_fd) {
    int n = 0;
    if (max < 48) return -1;
    out[n++] = I_LDX_W(R6, R1, 0);
    out[n++] = I_MOV32_IMM(R0, 0);
    out[n++] = I_STX_W(R10, R0, -4);
    out[n++] = I_LD_MAP_FD_LO(R1, sealed_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -4);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 22);             /* 8 → 31 */
    out[n++] = I_LDX_W(R0, R0, 0);
    out[n++] = I_JNE_IMM(R0, 1, 20);             /* 10 → 31 */
    out[n++] = I_JEQ_IMM(R6, 34, 34);            /* BPF_LINK_DETACH → 46 */
    out[n++] = I_JEQ_IMM(R6, 29, 33);            /* BPF_LINK_UPDATE */
    out[n++] = I_JEQ_IMM(R6, 28, 32);            /* BPF_LINK_CREATE */
    out[n++] = I_JEQ_IMM(R6, 9, 31);             /* BPF_PROG_DETACH */
    out[n++] = I_JEQ_IMM(R6, 5, 30);             /* BPF_PROG_LOAD */
    out[n++] = I_JEQ_IMM(R6, 2, 29);             /* BPF_MAP_UPDATE_ELEM */
    out[n++] = I_JEQ_IMM(R6, 3, 28);             /* BPF_MAP_DELETE_ELEM */
    out[n++] = I_JEQ_IMM(R6, 8, 27);             /* BPF_PROG_ATTACH → 46 */
    out[n++] = I_JEQ_IMM(R6, 1, 13);             /* BPF_MAP_LOOKUP_ELEM → 33 */
    out[n++] = I_JEQ_IMM(R6, 4, 12);             /* BPF_MAP_GET_NEXT_KEY */
    out[n++] = I_JEQ_IMM(R6, 7, 11);             /* BPF_OBJ_GET */
    out[n++] = I_JEQ_IMM(R6, 11, 10);            /* BPF_PROG_GET_NEXT_ID */
    out[n++] = I_JEQ_IMM(R6, 12, 9);             /* BPF_MAP_GET_NEXT_ID */
    out[n++] = I_JEQ_IMM(R6, 13, 8);             /* BPF_PROG_GET_FD_BY_ID */
    out[n++] = I_JEQ_IMM(R6, 14, 7);             /* BPF_MAP_GET_FD_BY_ID */
    out[n++] = I_JEQ_IMM(R6, 15, 6);             /* BPF_OBJ_GET_INFO_BY_FD */
    out[n++] = I_JEQ_IMM(R6, 19, 5);             /* BPF_BTF_GET_FD_BY_ID */
    out[n++] = I_JEQ_IMM(R6, 23, 4);             /* BPF_BTF_GET_NEXT_ID */
    out[n++] = I_JEQ_IMM(R6, 30, 3);             /* BPF_LINK_GET_FD_BY_ID */
    out[n++] = I_JEQ_IMM(R6, 31, 2);             /* BPF_LINK_GET_NEXT_ID → 33 */
    out[n++] = I_MOV64_IMM(R0, 0);               /* 31 allow */
    out[n++] = I_EXIT();
    out[n++] = I_CALL(BPF_FUNC_get_current_pid_tgid); /* 33 */
    out[n++] = I_RSH64_IMM(R0, 32);
    out[n++] = I_MOV64_REG(R7, R0);
    out[n++] = I_MOV32_IMM(R0, 0);
    out[n++] = I_STX_W(R10, R0, -4);
    out[n++] = I_LD_MAP_FD_LO(R1, owner_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -4);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 2);              /* 43 → 46 */
    out[n++] = I_LDX_W(R0, R0, 0);
    out[n++] = I_JEQ_REG(R0, R7, -15);           /* 45 → 31 */
    out[n++] = I_MOV64_IMM(R0, -1);              /* 46 */
    out[n++] = I_EXIT();
    return n;
}

/* Once sealed, only the owner tgid may walk bpffs. Other filesystems
 * are untouched, so a fresh root process can still exec and can still
 * be measured. Allow is insn 29. Deny is insn 27. */
static int build_bpffs_hide(struct bpf_raw_insn *out, int max,
                            int sealed_fd, int owner_fd,
                            int sb_off, int magic_off) {
    int n = 0;
    if (max < 31 || sb_off < 0 || sb_off > 32767 || magic_off < 0 || magic_off > 32767)
        return -1;
    out[n++] = I_LDX_DW(R6, R1, 0);
    out[n++] = I_MOV32_IMM(R0, 0);
    out[n++] = I_STX_W(R10, R0, -4);
    out[n++] = I_LD_MAP_FD_LO(R1, sealed_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -4);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 20);             /* 8 → 29 */
    out[n++] = I_LDX_W(R0, R0, 0);
    out[n++] = I_JNE_IMM(R0, 1, 18);             /* 10 → 29 */
    out[n++] = I_LDX_DW(R7, R6, (int16_t)sb_off);
    out[n++] = I_LDX_W(R7, R7, (int16_t)magic_off);
    out[n++] = I_JNE32_IMM(R7, BPF_FS_MAGIC, 15); /* 13 → 29 */
    out[n++] = I_CALL(BPF_FUNC_get_current_pid_tgid);
    out[n++] = I_RSH64_IMM(R0, 32);
    out[n++] = I_MOV64_REG(R6, R0);
    out[n++] = I_MOV32_IMM(R0, 0);
    out[n++] = I_STX_W(R10, R0, -4);
    out[n++] = I_LD_MAP_FD_LO(R1, owner_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -4);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 2);              /* 24 → 27 */
    out[n++] = I_LDX_W(R0, R0, 0);
    out[n++] = I_JEQ_REG(R0, R6, 2);             /* 26 → 29 */
    out[n++] = I_MOV64_IMM(R0, -1);              /* 27 */
    out[n++] = I_EXIT();
    out[n++] = I_MOV64_IMM(R0, 0);               /* 29 */
    out[n++] = I_EXIT();
    return n;
}

/* Read and getdents of an already-open proc or bpffs file.
 * /proc/cmdline stays readable so a post-seal observer can still see
 * the disposable-boot flag. Every other proc file and all of bpffs is
 * owner-only. Pipes stay usable. */
static int build_file_revoke(struct bpf_raw_insn *out, int max,
                             int sealed_fd, int owner_fd,
                             int inode_off, int sb_off, int magic_off,
                             int dentry_off, int name_off) {
    int n = 0;
    if (max < 48) return -1;
    out[n++] = I_LDX_DW(R6, R1, 0);                   /* 0 file */
    out[n++] = I_MOV32_IMM(R0, 0);                    /* 1 */
    out[n++] = I_STX_W(R10, R0, -4);                  /* 2 */
    out[n++] = I_LD_MAP_FD_LO(R1, sealed_fd);         /* 3 */
    out[n++] = I_LD_MAP_FD_HI();                      /* 4 */
    out[n++] = I_MOV64_REG(R2, R10);                  /* 5 */
    out[n++] = I_ADD64_IMM(R2, -4);                   /* 6 */
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);      /* 7 */
    out[n++] = I_JEQ_IMM(R0, 0, 34);                  /* 8 → 43 */
    out[n++] = I_LDX_W(R0, R0, 0);                    /* 9 */
    out[n++] = I_JNE_IMM(R0, 1, 32);                  /* 10 → 43 */
    out[n++] = I_LDX_DW(R7, R6, (int16_t)inode_off);  /* 11 */
    out[n++] = I_LDX_DW(R7, R7, (int16_t)sb_off);     /* 12 */
    out[n++] = I_LDX_W(R7, R7, (int16_t)magic_off);   /* 13 */
    out[n++] = I_JEQ32_IMM(R7, 0x9fa0, 1);            /* 14 proc → 16 */
    out[n++] = I_JNE32_IMM(R7, BPF_FS_MAGIC, 27);     /* 15 other → 43 */
    out[n++] = I_LDX_DW(R8, R6, (int16_t)dentry_off); /* 16 dentry */
    out[n++] = I_LDX_DW(R8, R8, (int16_t)name_off);   /* 17 name */
    out[n++] = I_MOV64_REG(R1, R10);                  /* 18 */
    out[n++] = I_ADD64_IMM(R1, -16);                  /* 19 */
    out[n++] = I_MOV64_IMM(R2, 8);                    /* 20 */
    out[n++] = I_MOV64_REG(R3, R8);                   /* 21 */
    out[n++] = I_CALL(BPF_FUNC_probe_read_kernel);    /* 22 */
    out[n++] = I_LDX_W(R0, R10, -16);                 /* 23 "cmdl" */
    out[n++] = I_JNE32_IMM(R0, 0x6c646d63, 3);        /* 24 → 28 */
    out[n++] = I_LDX_W(R0, R10, -12);                 /* 25 "ine\0" */
    out[n++] = I_JNE32_IMM(R0, 0x00656e69, 1);        /* 26 → 28 */
    out[n++] = I_JA(15);                              /* 27 → 43 */
    out[n++] = I_CALL(BPF_FUNC_get_current_pid_tgid); /* 28 */
    out[n++] = I_RSH64_IMM(R0, 32);                   /* 29 */
    out[n++] = I_MOV64_REG(R6, R0);                   /* 30 */
    out[n++] = I_MOV32_IMM(R0, 0);                    /* 31 */
    out[n++] = I_STX_W(R10, R0, -4);                  /* 32 */
    out[n++] = I_LD_MAP_FD_LO(R1, owner_fd);          /* 33 */
    out[n++] = I_LD_MAP_FD_HI();                      /* 34 */
    out[n++] = I_MOV64_REG(R2, R10);                  /* 35 */
    out[n++] = I_ADD64_IMM(R2, -4);                   /* 36 */
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);      /* 37 */
    out[n++] = I_JEQ_IMM(R0, 0, 2);                   /* 38 → 41 */
    out[n++] = I_LDX_W(R0, R0, 0);                    /* 39 */
    out[n++] = I_JEQ_REG(R0, R6, 2);                  /* 40 → 43 */
    out[n++] = I_MOV64_IMM(R0, -1);                   /* 41 */
    out[n++] = I_EXIT();                              /* 42 */
    out[n++] = I_MOV64_IMM(R0, 0);                    /* 43 */
    out[n++] = I_EXIT();                              /* 44 */
    return n;
}

/* fstat of any file, including an already-open BPF link fd whose inode
 * is not on bpffs. The owner keeps getattr. Everyone else does not. */
static int build_getattr_deny(struct bpf_raw_insn *out, int max,
                              int sealed_fd, int owner_fd) {
    int n = 0;
    if (max < 32) return -1;
    out[n++] = I_MOV32_IMM(R0, 0);
    out[n++] = I_STX_W(R10, R0, -4);
    out[n++] = I_LD_MAP_FD_LO(R1, sealed_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -4);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 16);              /* 7 → 24 */
    out[n++] = I_LDX_W(R0, R0, 0);
    out[n++] = I_JNE_IMM(R0, 1, 14);              /* 9 → 24 */
    out[n++] = I_CALL(BPF_FUNC_get_current_pid_tgid);
    out[n++] = I_RSH64_IMM(R0, 32);
    out[n++] = I_MOV64_REG(R6, R0);
    out[n++] = I_MOV32_IMM(R0, 0);
    out[n++] = I_STX_W(R10, R0, -4);
    out[n++] = I_LD_MAP_FD_LO(R1, owner_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -4);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 2);               /* 19 → 22 */
    out[n++] = I_LDX_W(R0, R0, 0);
    out[n++] = I_JEQ_REG(R0, R6, 2);              /* 21 → 24 */
    out[n++] = I_MOV64_IMM(R0, -1);               /* 22 */
    out[n++] = I_EXIT();
    out[n++] = I_MOV64_IMM(R0, 0);                /* 24 */
    out[n++] = I_EXIT();
    return n;
}

/* ---- Public API ---- */

int arcum_seal_available(void) {
    return access("/sys/kernel/btf/vmlinux", R_OK) == 0;
}

/* Capability check only. Load a two-instruction LSM program against a real
 * hook and close it. Do not link it. A load with attach type 0 and no BTF
 * id is rejected on every kernel that has BPF LSM, so it cannot be the probe. */
static int remember_link(int fd, const char *pin_name) {
    if (fd < 0 || g_nowned >= SEAL_LINK_MAX) {
        errno = EINVAL;
        return -1;
    }
    g_owned_links[g_nowned] = fd;
    g_owned_pin[g_nowned] = pin_name;
    g_nowned++;
    return 0;
}

static int attach_sealed_hook(int btf_id, const char *name, const char *pin, int bpf_cmd) {
    struct bpf_raw_insn ins[64];
    int n = bpf_cmd ? build_bpf_cmd_deny(ins, 64, g_sealed_fd, g_owner_fd)
                    : build_sealed_deny(ins, 64, g_sealed_fd);
    if (n < 0) return -1;
    int prog = bpf_prog_load_lsm(ins, n, btf_id, name, 1);
    if (prog < 0) return -1;
    int link = bpf_link_create(prog, 0, BPF_LSM_MAC);
    int err = errno;
    close(prog);
    if (link < 0) {
        errno = err;
        fprintf(stderr, "arcum-seal: link %s: %s\n", name, strerror(errno));
        return -1;
    }
    if (remember_link(link, pin) != 0) {
        close(link);
        return -1;
    }
    return 0;
}

static int ensure_bpffs(void) {
    struct statfs fs;
    if (statfs("/sys/fs/bpf", &fs) == 0 && fs.f_type == (long)BPF_FS_MAGIC)
        return 0;
    if (mkdir("/sys", 0755) != 0 && errno != EEXIST) return -1;
    if (mkdir("/sys/fs", 0755) != 0 && errno != EEXIST) return -1;
    if (mkdir("/sys/fs/bpf", 0755) != 0 && errno != EEXIST) return -1;
    if (mount("bpf", "/sys/fs/bpf", "bpf", 0, NULL) != 0 && errno != EBUSY) {
        fprintf(stderr, "arcum-seal: mount bpffs: %s\n", strerror(errno));
        return -1;
    }
    if (statfs("/sys/fs/bpf", &fs) != 0 || fs.f_type != (long)BPF_FS_MAGIC) {
        fprintf(stderr, "arcum-seal: bpffs not mounted\n");
        errno = ENODEV;
        return -1;
    }
    return 0;
}

int arcum_seal_probe(int *err_out) {
    struct btf_blob btf;
    if (btf_load(&btf) != 0) {
        if (err_out) *err_out = errno ? errno : ENOENT;
        return -1;
    }
    int id = btf_find_func(&btf, "bpf_lsm_ptrace_access_check");
    btf_free(&btf);
    if (id < 0) {
        if (err_out) *err_out = ENOENT;
        return -1;
    }
    struct bpf_raw_insn tiny[2];
    tiny[0] = I_MOV64_IMM(R0, 0);
    tiny[1] = I_EXIT();
    int fd = bpf_prog_load_lsm(tiny, 2, id, "arcum_probe", 0);
    if (fd < 0) {
        if (err_out) *err_out = errno;
        return -1;
    }
    close(fd);
    if (err_out) *err_out = 0;
    return 0;
}

int arcum_seal_init(void) {
    struct btf_blob btf;
    if (btf_load(&btf) != 0) {
        fprintf(stderr, "arcum-seal: cannot read /sys/kernel/btf/vmlinux\n");
        return -1;
    }

    /* Find tgid offset in task_struct. */
    g_tgid_offset = btf_struct_member_offset(&btf, "task_struct", "tgid");
    if (g_tgid_offset < 0) {
        fprintf(stderr, "arcum-seal: cannot find task_struct.tgid in BTF\n");
        btf_free(&btf);
        return -1;
    }
    fprintf(stderr, "arcum-seal: task_struct.tgid offset = %d bytes\n", g_tgid_offset);

    /* Find hook BTF IDs. */
    int ptrace_btf = btf_find_func(&btf, "bpf_lsm_ptrace_access_check");
    g_ptrace_btf = ptrace_btf;
    if (ptrace_btf < 0) {
        fprintf(stderr, "arcum-seal: cannot find bpf_lsm_ptrace_access_check in BTF\n");
        btf_free(&btf);
        return -1;
    }

    int kill_btf = btf_find_func(&btf, "bpf_lsm_task_kill");
    if (kill_btf < 0) {
        fprintf(stderr, "arcum-seal: cannot find bpf_lsm_task_kill in BTF\n");
        btf_free(&btf);
        return -1;
    }
    fprintf(stderr, "arcum-seal: btf ptrace=%d kill=%d attach_type=%d\n",
            ptrace_btf, kill_btf, BPF_LSM_MAC);

    struct {
        const char *hook;
        const char *name;
        const char *pin;
        int bpf_cmd;
    } denies[] = {
        {"bpf_lsm_inode_unlink", "arcum_unlink", "deny-unlink", 0},
        {"bpf_lsm_inode_rmdir", "arcum_rmdir", "deny-rmdir", 0},
        {"bpf_lsm_inode_rename", "arcum_rename", "deny-rename", 0},
        {"bpf_lsm_sb_mount", "arcum_mount", "deny-mount", 0},
        {"bpf_lsm_sb_umount", "arcum_umount", "deny-umount", 0},
        {"bpf_lsm_bpf", "arcum_bpf", "deny-bpf", 1},
    };
    int deny_btf[6];
    for (int i = 0; i < 6; i++) {
        deny_btf[i] = btf_find_func(&btf, denies[i].hook);
        if (deny_btf[i] < 0) {
            fprintf(stderr, "arcum-seal: cannot find %s in BTF\n", denies[i].hook);
            btf_free(&btf);
            errno = ENOENT;
            return -1;
        }
    }
    int inode_btf = btf_find_func(&btf, "bpf_lsm_inode_permission");
    int file_btf = btf_find_func(&btf, "bpf_lsm_file_permission");
    int getattr_btf = btf_find_func(&btf, "bpf_lsm_inode_getattr");
    int getpgid_btf = btf_find_func(&btf, "bpf_lsm_task_getpgid");
    int getsched_btf = btf_find_func(&btf, "bpf_lsm_task_getscheduler");
    int sb_off = btf_struct_member_offset(&btf, "inode", "i_sb");
    int magic_off = btf_struct_member_offset(&btf, "super_block", "s_magic");
    int file_inode_off = btf_struct_member_offset(&btf, "file", "f_inode");
    int path_off = btf_struct_member_offset(&btf, "file", "f_path");
    int path_dentry_off = btf_struct_member_offset(&btf, "path", "dentry");
    int dname_off = btf_struct_member_offset(&btf, "dentry", "d_name");
    int qstr_name_off = btf_struct_member_offset(&btf, "qstr", "name");
    int dentry_off = path_off >= 0 && path_dentry_off >= 0 ? path_off + path_dentry_off : -1;
    int name_off = dname_off >= 0 && qstr_name_off >= 0 ? dname_off + qstr_name_off : -1;
    if (inode_btf < 0 || file_btf < 0 || getattr_btf < 0 || getpgid_btf < 0 ||
        getsched_btf < 0 || sb_off < 0 || magic_off < 0 || file_inode_off < 0 ||
        dentry_off < 0 || name_off < 0 || dentry_off > 32767 || name_off > 32767) {
        fprintf(stderr, "arcum-seal: cannot find inode permission BTF\n");
        btf_free(&btf);
        errno = ENOENT;
        return -1;
    }
    btf_free(&btf);

    /* BPF_F_RDONLY_PROG prevents any eBPF program (including a malicious
     * BPF program loaded by host root) from writing map state. The broker
     * initializes via bpf(2); arcum_seal_arm() then freezes that syscall
     * path too. Neither protects against detaching the LSM links. */
    /* Create maps. */
    g_sealed_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 4, 1, BPF_F_RDONLY_PROG);
    if (g_sealed_fd < 0) {
        fprintf(stderr, "arcum-seal: sealed map create: %s\n", strerror(errno));
        return -1;
    }

    g_pids_fd = bpf_map_create(BPF_MAP_TYPE_HASH, 4, 1, 64, BPF_F_RDONLY_PROG);
    if (g_pids_fd < 0) {
        fprintf(stderr, "arcum-seal: pids map create: %s\n", strerror(errno));
        return -1;
    }
    g_owner_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 4, 1, BPF_F_RDONLY_PROG);
    if (g_owner_fd < 0) {
        fprintf(stderr, "arcum-seal: owner map create: %s\n", strerror(errno));
        return -1;
    }
    {
        const uint32_t key = 0;
        uint32_t owner = (uint32_t)getpid();
        if (owner == 0 || bpf_map_update(g_owner_fd, &key, &owner, 0) != 0) {
            fprintf(stderr, "arcum-seal: owner tgid: %s\n", strerror(errno));
            return -1;
        }
    }

    /* Build and load ptrace hook. */
    struct bpf_raw_insn ptrace_insns[48];
    int ptrace_n = build_ptrace_prog(ptrace_insns, 48,
                                      g_sealed_fd, g_pids_fd, g_owner_fd,
                                      g_tgid_offset);
    if (ptrace_n < 0) return -1;

    int ptrace_prog = bpf_prog_load_lsm(ptrace_insns, ptrace_n,
                                          ptrace_btf, "arcum_ptrace", 1);
    if (ptrace_prog < 0) return -1;

    g_ptrace_link = bpf_link_create(ptrace_prog, 0, BPF_LSM_MAC);
    close(ptrace_prog);
    if (g_ptrace_link < 0) {
        fprintf(stderr, "arcum-seal: ptrace link create: %s\n", strerror(errno));
        return -1;
    }
    if (remember_link(g_ptrace_link, "ptrace-link") != 0) return -1;

    /* Build and load task_kill hook. */
    struct bpf_raw_insn kill_insns[48];
    int kill_n = build_kill_prog(kill_insns, 48,
                                  g_sealed_fd, g_pids_fd, g_owner_fd,
                                  g_tgid_offset);
    if (kill_n < 0) return -1;

    int kill_prog = bpf_prog_load_lsm(kill_insns, kill_n,
                                        kill_btf, "arcum_kill", 1);
    if (kill_prog < 0) return -1;

    g_kill_link = bpf_link_create(kill_prog, 0, BPF_LSM_MAC);
    close(kill_prog);
    if (g_kill_link < 0) {
        fprintf(stderr, "arcum-seal: kill link create: %s\n", strerror(errno));
        return -1;
    }
    if (remember_link(g_kill_link, "kill-link") != 0) return -1;

    for (int i = 0; i < 6; i++) {
        if (attach_sealed_hook(deny_btf[i], denies[i].name, denies[i].pin,
                               denies[i].bpf_cmd) != 0)
            return -1;
    }
    {
        struct bpf_raw_insn ins[40];
        int n = build_bpffs_hide(ins, 40, g_sealed_fd, g_owner_fd, sb_off, magic_off);
        if (n < 0) return -1;
        int prog = bpf_prog_load_lsm(ins, n, inode_btf, "arcum_inode", 1);
        if (prog < 0) return -1;
        int link = bpf_link_create(prog, 0, BPF_LSM_MAC);
        int err = errno;
        close(prog);
        if (link < 0) {
            errno = err;
            fprintf(stderr, "arcum-seal: link inode: %s\n", strerror(errno));
            return -1;
        }
        if (remember_link(link, "deny-inode") != 0) {
            close(link);
            return -1;
        }
    }
    {
        struct bpf_raw_insn ins[48];
        int n = build_file_revoke(ins, 48, g_sealed_fd, g_owner_fd,
                                  file_inode_off, sb_off, magic_off,
                                  dentry_off, name_off);
        if (n < 0) return -1;
        int prog = bpf_prog_load_lsm(ins, n, file_btf, "arcum_file", 1);
        if (prog < 0) return -1;
        int link = bpf_link_create(prog, 0, BPF_LSM_MAC);
        int err = errno;
        close(prog);
        if (link < 0) {
            errno = err;
            fprintf(stderr, "arcum-seal: link file: %s\n", strerror(errno));
            return -1;
        }
        if (remember_link(link, "deny-file") != 0) {
            close(link);
            return -1;
        }
        n = build_getattr_deny(ins, 48, g_sealed_fd, g_owner_fd);
        prog = bpf_prog_load_lsm(ins, n, getattr_btf, "arcum_getattr", 1);
        if (prog < 0) return -1;
        link = bpf_link_create(prog, 0, BPF_LSM_MAC);
        err = errno;
        close(prog);
        if (link < 0) {
            errno = err;
            fprintf(stderr, "arcum-seal: link getattr: %s\n", strerror(errno));
            return -1;
        }
        if (remember_link(link, "deny-getattr") != 0) {
            close(link);
            return -1;
        }
        struct { int id; const char *name; const char *pin; } tasks[] = {
            {getpgid_btf, "arcum_getpgid", "deny-getpgid"},
            {getsched_btf, "arcum_getsched", "deny-getsched"},
        };
        for (int i = 0; i < 2; i++) {
            n = build_task_guard(ins, 48, g_sealed_fd, g_pids_fd, g_owner_fd,
                                 g_tgid_offset);
            prog = bpf_prog_load_lsm(ins, n, tasks[i].id, tasks[i].name, 1);
            if (prog < 0) return -1;
            link = bpf_link_create(prog, 0, BPF_LSM_MAC);
            err = errno;
            close(prog);
            if (link < 0) {
                errno = err;
                fprintf(stderr, "arcum-seal: link %s: %s\n", tasks[i].name, strerror(errno));
                return -1;
            }
            if (remember_link(link, tasks[i].pin) != 0) {
                close(link);
                return -1;
            }
        }
    }
    if (g_nowned != SEAL_LINK_COUNT) {
        fprintf(stderr, "arcum-seal: expected %d links, have %d\n",
                SEAL_LINK_COUNT, g_nowned);
        return -1;
    }

    /* Pins are part of the seal. T-098: an unpinned link dies when its fd
     * closes. T-099: a pin guest-root can unlink dies too. Fail closed if
     * either the bpffs pin or the later unlink/mount denial cannot be
     * installed. The denial programs are inert until arcum_seal_arm. */
    if (ensure_bpffs() != 0) return -1;
    if (arcum_mkdir_p("/sys/fs/bpf/arcum", 0700) != 0) {
        fprintf(stderr, "arcum-seal: mkdir pin dir: %s\n", strerror(errno));
        return -1;
    }
    for (int i = 0; i < g_nowned; i++) {
        char path[80];
        snprintf(path, sizeof path, "/sys/fs/bpf/arcum/%s", g_owned_pin[i]);
        if (bpf_obj_pin(g_owned_links[i], path) != 0) {
            fprintf(stderr, "arcum-seal: pin %s: %s\n", path, strerror(errno));
            return -1;
        }
    }
    if (bpf_obj_pin(g_sealed_fd, "/sys/fs/bpf/arcum/sealed") != 0 ||
        bpf_obj_pin(g_pids_fd, "/sys/fs/bpf/arcum/pids") != 0) {
        fprintf(stderr, "arcum-seal: pin maps: %s\n", strerror(errno));
        return -1;
    }

    fprintf(stderr, "arcum-seal: BPF LSM hooks loaded and pinned (%d links)\n",
            g_nowned);
    return 0;
}

int arcum_seal_add_pid(pid_t pid) {
    if (g_pids_fd < 0) return -1;
    uint32_t k = (uint32_t)pid;
    uint8_t v = 1;
    if (bpf_map_update(g_pids_fd, &k, &v, 0) != 0) {
        fprintf(stderr, "arcum-seal: add pid %d: %s\n", (int)pid, strerror(errno));
        return -1;
    }
    g_last_protected_pid = pid;
    fprintf(stderr, "arcum-seal: protected pid %d\n", (int)pid);
    return 0;
}

int arcum_seal_arm(void) {
    if (g_sealed_fd < 0 || g_pids_fd < 0 || g_owner_fd < 0 || g_nowned != SEAL_LINK_COUNT ||
        g_ptrace_link < 0 || g_kill_link < 0 || g_last_protected_pid <= 0) {
        fprintf(stderr, "arcum-seal: arm refused: links/maps missing\n");
        return -1;
    }
    const uint32_t sealed_key = 0, one = 1;
    const uint32_t pid_key = (uint32_t)g_last_protected_pid;
    uint8_t pid_val = 0;
    uint32_t sealed_val = 0;

    /* The protected PID set is complete before publishing sealed=1.
     * User-space map updates must become impossible before key release. */
    if (bpf_map_lookup(g_pids_fd, &pid_key, &pid_val) != 0 ||
        pid_val != 1) {
        fprintf(stderr, "arcum-seal: missing protected target pid\n");
        return -1;
    }
    if (bpf_map_freeze(g_pids_fd) != 0) {
        fprintf(stderr, "arcum-seal: freeze pids map: %s\n", strerror(errno));
        return -1;
    }
    if (bpf_map_update(g_pids_fd, &pid_key, &pid_val, 0) == 0 ||
        errno != EPERM) {
        fprintf(stderr, "arcum-seal: pids map was not sealed against updates\n");
        return -1;
    }

    if (bpf_map_freeze(g_owner_fd) != 0) {
        fprintf(stderr, "arcum-seal: freeze owner map: %s\n", strerror(errno));
        return -1;
    }
    {
        const uint32_t key = 0;
        uint32_t owner = (uint32_t)getpid();
        if (bpf_map_update(g_owner_fd, &key, &owner, 0) == 0 || errno != EPERM) {
            fprintf(stderr, "arcum-seal: owner map was not sealed against updates\n");
            return -1;
        }
    }

    if (bpf_map_update(g_sealed_fd, &sealed_key, &one, 0) != 0) {
        fprintf(stderr, "arcum-seal: arm sealed flag: %s\n", strerror(errno));
        return -1;
    }
    if (bpf_map_freeze(g_sealed_fd) != 0) {
        fprintf(stderr, "arcum-seal: freeze sealed map: %s\n", strerror(errno));
        return -1;
    }
    if (bpf_map_lookup(g_sealed_fd, &sealed_key, &sealed_val) != 0 ||
        sealed_val != 1) {
        fprintf(stderr, "arcum-seal: sealed flag verification failed\n");
        return -1;
    }
    if (bpf_map_update(g_sealed_fd, &sealed_key, &one, 0) == 0 ||
        errno != EPERM) {
        fprintf(stderr, "arcum-seal: sealed flag is still writable\n");
        return -1;
    }

    fprintf(stderr, "arcum-seal: SEALED — LSM links active; map state frozen\n");
    return 0;
}

#ifdef ARCUM_LINK_TESTING
/* T-099: test-only bpffs pins of the EXACT links this harness created.
 * Pinning can survive FD closure; guest root can still unlink these pins.
 * Never enabled in the production broker. */
int arcum_seal_test_pin_owned_links(void) {
    if (g_ptrace_link < 0 || g_kill_link < 0) {
        errno = EINVAL;
        return -1;
    }
    if (arcum_mkdir_p("/sys/fs/bpf/arcum", 0700) != 0) return -1;
    if (bpf_obj_pin(g_ptrace_link, "/sys/fs/bpf/arcum/t099-ptrace-link") != 0)
        return -1;
    if (bpf_obj_pin(g_kill_link, "/sys/fs/bpf/arcum/t099-kill-link") != 0) {
        int saved = errno;
        (void)unlink("/sys/fs/bpf/arcum/t099-ptrace-link");
        errno = saved;
        return -1;
    }
    return 0;
}

/* DESTRUCTIVE, disposable guest only. Drop both link fds retained by this
 * exact seal instance. Do not build this helper into production binaries.
 * No BPF links are pinned by Arcum: losing all refs can remove the hooks.
 * The caller MUST demonstrate the pre-seal and sealed ptrace baselines. */
int arcum_seal_test_close_owned_links(void) {
    if (g_nowned != SEAL_LINK_COUNT || g_ptrace_link < 0 || g_kill_link < 0) {
        errno = EINVAL;
        return -1;
    }
    int failed = 0, err = 0;
    for (int i = 0; i < g_nowned; i++) {
        int fd = g_owned_links[i];
        g_owned_links[i] = -1;
        if (fd < 0) {
            failed = 1;
            err = EINVAL;
            continue;
        }
        if (close(fd) != 0) {
            failed = 1;
            err = errno ? errno : EIO;
        }
    }
    g_ptrace_link = -1;
    g_kill_link = -1;
    if (failed) {
        errno = err;
        return -1;
    }
    return 0;
}

/* Test-only: expose ONLY the link created by this harness.
 * Never compiled into the production broker binary. */
int arcum_seal_test_ptrace_link_id(uint32_t *out) {
    if (!out || g_ptrace_link < 0) { errno = EINVAL; return -1; }
    struct { uint32_t type, id, prog_id, tail[16]; } info;
    struct { uint32_t bpf_fd, info_len; uint64_t info; } attr;
    memset(&info, 0, sizeof info);
    memset(&attr, 0, sizeof attr);
    attr.bpf_fd = (uint32_t)g_ptrace_link;
    attr.info_len = sizeof info;
    attr.info = (uint64_t)(uintptr_t)&info;
    if (sys_bpf(15 /* BPF_OBJ_GET_INFO_BY_FD */, &attr, sizeof attr) != 0)
        return -1;
    if (!info.id) { errno = ENOENT; return -1; }
    *out = info.id;
    return 0;
}

/* T-109: query the kill-hook BPF link separately so another LSM
 * cannot conceal loss of Arcum's signal-protection attachment. */
int arcum_seal_test_kill_link_id(uint32_t *out) {
    if (!out || g_kill_link < 0) { errno = EINVAL; return -1; }
    struct { uint32_t type, id, prog_id, tail[16]; } info;
    struct { uint32_t bpf_fd, info_len; uint64_t info; } attr;
    memset(&info, 0, sizeof info);
    memset(&attr, 0, sizeof attr);
    attr.bpf_fd = (uint32_t)g_kill_link;
    attr.info_len = sizeof info;
    attr.info = (uint64_t)(uintptr_t)&info;
    if (sys_bpf(15 /* BPF_OBJ_GET_INFO_BY_FD */, &attr, sizeof attr) != 0)
        return -1;
    if (!info.id) { errno = ENOENT; return -1; }
    *out = info.id;
    return 0;
}


#ifndef BPF_LINK_UPDATE
#define BPF_LINK_UPDATE 29
#endif
/* Test-only: root already holds a duplicate of this link via
 * BPF_LINK_GET_FD_BY_ID. Ask the kernel to replace the ptrace program
 * with an allow-all LSM program. 0 means the link accepted a new program. */
int arcum_seal_test_replace_ptrace(void) {
    if (g_ptrace_link < 0 || g_ptrace_btf < 0) { errno = EINVAL; return -1; }
    struct bpf_raw_insn tiny[2];
    tiny[0] = I_MOV64_IMM(R0, 0);
    tiny[1] = I_EXIT();
    int prog = bpf_prog_load_lsm(tiny, 2, g_ptrace_btf, "arcum_allow", 1);
    if (prog < 0) return -1;
    struct {
        uint32_t link_fd;
        uint32_t new_prog_fd;
        uint32_t flags;
        uint32_t old_prog_fd;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.link_fd = (uint32_t)g_ptrace_link;
    attr.new_prog_fd = (uint32_t)prog;
    int rc = (int)sys_bpf(BPF_LINK_UPDATE, &attr, sizeof attr);
    int err = errno;
    close(prog);
    if (rc != 0) errno = err;
    return rc;
}
#endif

/* Sealed-flag misses must land on allow. A later null-map miss may
 * land on deny. Nothing else is a legal conditional target. */
static int jumps_land_on_allow(const struct bpf_raw_insn *ins, int n) {
    int allow = -1, deny = -1, jumps = 0, early = 0;
    for (int i = 0; i < n; i++) {
        if (ins[i].code == 0xb7 && (ins[i].regs & 0x0f) == R0 && ins[i].imm == 0)
            allow = i;
        if (ins[i].code == 0xb7 && (ins[i].regs & 0x0f) == R0 && ins[i].imm == -1)
            deny = i;
    }
    if (allow < 0 || deny < 0) return -1;
    if (allow + 1 >= n || ins[allow + 1].code != 0x95) return -1;
    if (deny + 1 >= n || ins[deny + 1].code != 0x95) return -1;
    for (int i = 0; i < n; i++) {
        if (ins[i].code != 0x15 && ins[i].code != 0x55) continue;
        int target = i + 1 + ins[i].off;
        if (target != allow && target != deny) return -1;
        if (jumps < 2 && target != allow) return -1;
        jumps++;
        if (jumps <= 2) early++;
    }
    return (jumps == 4 && early == 2) ? 0 : -1;
}

static void btf_put_u32(unsigned char *p, size_t *n, uint32_t v) {
    memcpy(p + *n, &v, 4);
    *n += 4;
}

static int selfcheck_btf(int *tgid_off, int *ptrace_id, int *kill_id, int *kflag_off) {
    char strs[160];
    memset(strs, 0, sizeof strs);
    int s = 1;
    int o_int = 0, o_arr = 0, o_decoy = 0, o_task = 0, o_tgid = 0, o_pt = 0, o_kill = 0, o_kf = 0, o_m = 0;
#define PUTS(var, lit)                                 \
    do {                                               \
        var = s;                                       \
        memcpy(strs + s, lit, sizeof(lit));           \
        s += (int)sizeof(lit);                         \
    } while (0)
    PUTS(o_int, "int");
    PUTS(o_arr, "arr");
    PUTS(o_decoy, "decoy_func");
    PUTS(o_task, "task_struct");
    PUTS(o_tgid, "tgid");
    PUTS(o_pt, "bpf_lsm_ptrace_access_check");
    PUTS(o_kill, "bpf_lsm_task_kill");
    PUTS(o_kf, "kflag_s");
    PUTS(o_m, "field");
#undef PUTS

    unsigned char types[256];
    size_t tp = 0;
    /* 1 INT */
    btf_put_u32(types, &tp, (uint32_t)o_int);
    btf_put_u32(types, &tp, (uint32_t)(1u << 24));
    btf_put_u32(types, &tp, 4);
    btf_put_u32(types, &tp, 0);
    /* 2 ARRAY, 12-byte trailer that a bad walker skips */
    btf_put_u32(types, &tp, (uint32_t)o_arr);
    btf_put_u32(types, &tp, (uint32_t)(3u << 24));
    btf_put_u32(types, &tp, 0);
    btf_put_u32(types, &tp, 1);
    btf_put_u32(types, &tp, 1);
    btf_put_u32(types, &tp, 4);
    /* 3 FUNC_PROTO vlen 2, 16-byte trailer */
    btf_put_u32(types, &tp, 0);
    btf_put_u32(types, &tp, (uint32_t)((13u << 24) | 2u));
    btf_put_u32(types, &tp, 1);
    btf_put_u32(types, &tp, 0);
    btf_put_u32(types, &tp, 1);
    btf_put_u32(types, &tp, 0);
    btf_put_u32(types, &tp, 1);
    /* 4 FUNC decoy */
    btf_put_u32(types, &tp, (uint32_t)o_decoy);
    btf_put_u32(types, &tp, (uint32_t)(12u << 24));
    btf_put_u32(types, &tp, 3);
    /* 5 STRUCT task_struct, tgid at bit offset 32 → byte 4 */
    btf_put_u32(types, &tp, (uint32_t)o_task);
    btf_put_u32(types, &tp, (uint32_t)((4u << 24) | 1u));
    btf_put_u32(types, &tp, 8);
    btf_put_u32(types, &tp, (uint32_t)o_tgid);
    btf_put_u32(types, &tp, 1);
    btf_put_u32(types, &tp, 32);
    /* 6 FUNC ptrace hook */
    btf_put_u32(types, &tp, (uint32_t)o_pt);
    btf_put_u32(types, &tp, (uint32_t)(12u << 24));
    btf_put_u32(types, &tp, 3);
    /* 7 FUNC task_kill hook */
    btf_put_u32(types, &tp, (uint32_t)o_kill);
    btf_put_u32(types, &tp, (uint32_t)(12u << 24));
    btf_put_u32(types, &tp, 3);
    /* 8 STRUCT kflag_s, bit offset 64 with a high size nibble that must be masked */
    btf_put_u32(types, &tp, (uint32_t)o_kf);
    btf_put_u32(types, &tp, (uint32_t)((4u << 24) | 1u | 0x80000000u));
    btf_put_u32(types, &tp, 16);
    btf_put_u32(types, &tp, (uint32_t)o_m);
    btf_put_u32(types, &tp, 1);
    btf_put_u32(types, &tp, (3u << 24) | 64u);

    unsigned char *raw = calloc(1, sizeof(struct btf_header) + tp + (size_t)s);
    if (!raw) return -1;
    struct btf_header *hdr = (struct btf_header *)raw;
    hdr->magic = BTF_MAGIC;
    hdr->version = 1;
    hdr->hdr_len = sizeof *hdr;
    hdr->type_off = 0;
    hdr->type_len = (uint32_t)tp;
    hdr->str_off = (uint32_t)tp;
    hdr->str_len = (uint32_t)s;
    memcpy(raw + sizeof *hdr, types, tp);
    memcpy(raw + sizeof *hdr + tp, strs, (size_t)s);

    struct btf_blob blob;
    if (btf_open_buf(&blob, raw, sizeof(struct btf_header) + tp + (size_t)s) != 0) {
        free(raw);
        return -1;
    }
    *tgid_off = btf_struct_member_offset(&blob, "task_struct", "tgid");
    *ptrace_id = btf_find_func(&blob, "bpf_lsm_ptrace_access_check");
    *kill_id = btf_find_func(&blob, "bpf_lsm_task_kill");
    *kflag_off = btf_struct_member_offset(&blob, "kflag_s", "field");
    int decoy = btf_find_func(&blob, "decoy_func");
    btf_free(&blob);
    if (*tgid_off != 4 || *ptrace_id != 6 || *kill_id != 7 || *kflag_off != 8 || decoy != 4)
        return -1;
    return 0;
}

#ifndef BPF_PROG_TYPE_SOCKET_FILTER
#define BPF_PROG_TYPE_SOCKET_FILTER 1
#endif
#ifndef BPF_PROG_TEST_RUN
#define BPF_PROG_TEST_RUN 10
#endif

static int load_socket_prog(struct bpf_raw_insn *insns, int insn_cnt, char *log, size_t log_sz) {
    char license[] = "GPL";
    memset(log, 0, log_sz);
    struct {
        uint32_t prog_type;
        uint32_t insn_cnt;
        uint64_t insns;
        uint64_t license;
        uint32_t log_level;
        uint32_t log_size;
        uint64_t log_buf;
        uint32_t kern_version;
        uint32_t prog_flags;
        char prog_name[16];
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
    attr.insn_cnt = (uint32_t)insn_cnt;
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.log_level = 1;
    attr.log_size = (uint32_t)log_sz;
    attr.log_buf = (uint64_t)(uintptr_t)log;
    memcpy(attr.prog_name, "arcum_sealchk", 13);
    return (int)sys_bpf(BPF_PROG_LOAD, &attr, sizeof attr);
}

static int test_run_retval(int prog, int *retval) {
    unsigned char pkt[16];
    memset(pkt, 0, sizeof pkt);
    unsigned char outb[16];
    memset(outb, 0, sizeof outb);
    struct {
        uint32_t prog_fd;
        uint32_t retval;
        uint32_t data_size_in;
        uint32_t data_size_out;
        uint64_t data_in;
        uint64_t data_out;
        uint32_t repeat;
        uint32_t duration;
        uint32_t ctx_size_in;
        uint32_t ctx_size_out;
        uint64_t ctx_in;
        uint64_t ctx_out;
        uint32_t flags;
        uint32_t cpu;
        uint32_t batch_size;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.prog_fd = (uint32_t)prog;
    attr.data_size_in = sizeof pkt;
    attr.data_size_out = sizeof outb;
    attr.data_in = (uint64_t)(uintptr_t)pkt;
    attr.data_out = (uint64_t)(uintptr_t)outb;
    attr.repeat = 1;
    if (sys_bpf(BPF_PROG_TEST_RUN, &attr, sizeof attr) != 0) return -1;
    *retval = (int)attr.retval;
    return 0;
}

/* Socket-filter twin of the sealed-flag check. Returns 7 when the map
 * value is 1, and 3 for NULL, 0, or any other value. The old jump offsets
 * returned the raw map value on the "not 1" path. */
static int build_sealed_socket(struct bpf_raw_insn *out, int map_fd) {
    int n = 0;
    out[n++] = I_MOV32_IMM(R0, 0);
    out[n++] = I_STX_W(R10, R0, -4);
    out[n++] = I_LD_MAP_FD_LO(R1, map_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -4);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 4); /* NULL → return 3 */
    out[n++] = I_LDX_W(R0, R0, 0);
    out[n++] = I_JNE_IMM(R0, 1, 2); /* not sealed → return 3 */
    out[n++] = I_MOV64_IMM(R0, 7);
    out[n++] = I_EXIT();
    out[n++] = I_MOV64_IMM(R0, 3);
    out[n++] = I_EXIT();
    return n;
}

int arcum_seal_selfcheck(void) {
    struct bpf_raw_insn ins[48];
    int n = build_ptrace_prog(ins, 48, 3, 4, 5, 64);
    int nk = build_kill_prog(ins, 48, 3, 4, 5, 64);
    int jumps_ok = n > 0 && nk == n && jumps_land_on_allow(ins, n) == 0;
    int np = build_ptrace_prog(ins, 48, 3, 4, 5, 64);
    int jumps_ptrace = np > 0 && jumps_land_on_allow(ins, np) == 0;
    jumps_ok = jumps_ok && jumps_ptrace;

    int tgid_off = -1, ptrace_id = -1, kill_id = -1, kflag_off = -1;
    int btf_ok = selfcheck_btf(&tgid_off, &ptrace_id, &kill_id, &kflag_off) == 0;

    int socket_ok = 0;
    int run_unsealed = -1, run_sealed = -1, run_other = -1, run_frozen = -1;
    int freeze_ok = 0;
    int run_errno = 0;
    int map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 4, 1, BPF_F_RDONLY_PROG);
    char log[2048];
    int prog = -1;
    if (map_fd >= 0) {
        struct bpf_raw_insn sock[16];
        int ns = build_sealed_socket(sock, map_fd);
        int allow = -1, jumps = 0, jump_bad = 0;
        for (int i = 0; i < ns; i++) {
            if (sock[i].code == 0xb7 && sock[i].imm == 3) allow = i;
        }
        for (int i = 0; i < ns; i++) {
            if (sock[i].code != 0x15 && sock[i].code != 0x55) continue;
            jumps++;
            if (i + 1 + sock[i].off != allow) jump_bad = 1;
        }
        prog = load_socket_prog(sock, ns, log, sizeof log);
        if (prog >= 0 && !jump_bad && jumps == 2) {
            socket_ok = 1;
            uint32_t key = 0, val = 0;
            if (bpf_map_update(map_fd, &key, &val, 0) != 0 || test_run_retval(prog, &run_unsealed) != 0)
                run_errno = errno;
            val = 1;
            if (run_errno == 0 &&
                (bpf_map_update(map_fd, &key, &val, 0) != 0 || test_run_retval(prog, &run_sealed) != 0))
                run_errno = errno;
            val = 2;
            if (run_errno == 0 &&
                (bpf_map_update(map_fd, &key, &val, 0) != 0 || test_run_retval(prog, &run_other) != 0))
                run_errno = errno;
            /* Both controls are required: BPF_F_RDONLY_PROG constrains
             * program writes; BPF_MAP_FREEZE constrains syscall writes. */
            val = 1;
            if (run_errno == 0 && bpf_map_update(map_fd, &key, &val, 0) == 0 &&
                bpf_map_freeze(map_fd) == 0) {
                uint32_t readback = 0;
                int refused = bpf_map_update(map_fd, &key, &val, 0);
                int denied = refused < 0 && errno == EPERM;
                freeze_ok = denied &&
                    bpf_map_lookup(map_fd, &key, &readback) == 0 && readback == 1 &&
                    test_run_retval(prog, &run_frozen) == 0 && run_frozen == 7;
            }
        }
    }
    int lsm_errno = 0;
    struct bpf_raw_insn tiny[2];
    tiny[0] = I_MOV64_IMM(R0, 0);
    tiny[1] = I_EXIT();
    int lsm = bpf_prog_load_lsm(tiny, 2, 0, "arcum_lsmprobe", 0);
    if (lsm < 0) lsm_errno = errno;
    else close(lsm);

    int ran = run_errno == 0 && run_unsealed == 3 && run_sealed == 7 && run_other == 3 && freeze_ok;
    fprintf(stderr,
            "seal-selfcheck jumps=%s btf=%s tgid_off=%d ptrace_id=%d kill_id=%d kflag_off=%d "
            "socket=%s run=%d/%d/%d frozen=%d freeze_ok=%d run_errno=%d lsm_errno=%d\n",
            jumps_ok ? "ok" : "BAD", btf_ok ? "ok" : "BAD", tgid_off, ptrace_id, kill_id, kflag_off,
            socket_ok ? "ok" : "BAD", run_unsealed, run_sealed, run_other, run_frozen, freeze_ok, run_errno, lsm_errno);
    if (prog >= 0 && !ran && log[0]) fprintf(stderr, "seal-selfcheck verifier: %s\n", log);

    if (prog >= 0) close(prog);
    if (map_fd >= 0) close(map_fd);
    if (!jumps_ok || !btf_ok || !socket_ok || !ran) return -1;
    return 0;
}
