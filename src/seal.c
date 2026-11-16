/*
 * seal.c — BPF LSM seal for Arcum Zero
 *
 * Loads BPF LSM programs that deny ptrace and signals to protected PIDs.
 * Uses raw bpf(2) syscalls and inline bytecode. No libbpf dependency.
 * Requires: CONFIG_BPF_LSM=y, /sys/kernel/btf/vmlinux.
 *
 * Not loaded on kernels without these. Production arming fail-closes.
 * This module is an outward control: it stops host root from inspecting
 * the broker. It does not survive a kernel exploit.
 */
#include "arcum.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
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
#define BPF_LSM_MAC 10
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
/* JEQ reg, imm, +off */
#define I_JEQ_IMM(r, i, o) INSN(0x15, (r), 0, (o), (i))
/* JNE reg, imm, +off */
#define I_JNE_IMM(r, i, o) INSN(0x55, (r), 0, (o), (i))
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
static int g_ptrace_link = -1;  /* BPF link fd for ptrace hook */
static int g_kill_link   = -1;  /* BPF link fd for task_kill hook */
static int g_tgid_offset = -1;  /* offset of tgid in struct task_struct (bytes) */

/* ---- bpf(2) wrappers ---- */

static long sys_bpf(int cmd, void *attr, unsigned int size) {
    return syscall(__NR_bpf, cmd, attr, size);
}

static int bpf_map_create(int type, int key_sz, int val_sz, int max) {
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

static int bpf_prog_load_lsm(struct bpf_raw_insn *insns, int insn_cnt,
                              int btf_id, const char *name) {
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
    if (fd < 0) {
        fprintf(stderr, "arcum-seal: prog_load %s failed: %s\nverifier: %s\n",
                name ? name : "?", strerror(errno), log);
    }
    return fd;
}

static int bpf_link_create(int prog_fd, int target_fd, int attach_type) {
    struct {
        uint32_t prog_fd;
        uint32_t pad0;
        union {
            uint32_t target_fd;
            uint32_t target_ifindex;
        };
        uint32_t attach_type;
        uint32_t flags;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.prog_fd = (uint32_t)prog_fd;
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

static int btf_load(struct btf_blob *b) {
    memset(b, 0, sizeof *b);
    if (arcum_read_file("/sys/kernel/btf/vmlinux", &b->data, &b->len,
                        64 * 1024 * 1024) != 0)
        return -1;
    if (b->len < sizeof(struct btf_header)) return -1;
    b->hdr = (const struct btf_header *)b->data;
    if (b->hdr->magic != BTF_MAGIC || b->hdr->version != 1) return -1;
    uint32_t off = b->hdr->hdr_len;
    if (off + b->hdr->type_off + b->hdr->type_len > b->len) return -1;
    if (off + b->hdr->str_off + b->hdr->str_len > b->len) return -1;
    b->type_sec = b->data + off + b->hdr->type_off;
    b->str_sec  = (const char *)b->data + off + b->hdr->str_off;
    return 0;
}

static const char *btf_str(const struct btf_blob *b, uint32_t off) {
    if (off >= b->hdr->str_len) return "";
    return b->str_sec + off;
}

/* Iterate BTF types. type_id is 1-based. */
static int btf_find_func(const struct btf_blob *b, const char *name) {
    const uint8_t *p = b->type_sec;
    const uint8_t *end = p + b->hdr->type_len;
    int id = 1;
    while (p < end) {
        if (p + sizeof(struct btf_type_s) > end) break;
        const struct btf_type_s *t = (const struct btf_type_s *)p;
        int kind = BTF_INFO_KIND(t->info);
        int vlen = BTF_INFO_VLEN(t->info);
        const char *tname = btf_str(b, t->name_off);
        if (kind == BTF_KIND_FUNC && strcmp(tname, name) == 0)
            return id;
        /* Advance past this type's variable-length data. */
        p += sizeof(struct btf_type_s);
        switch (kind) {
        case 1: /* INT */      p += 4; break;
        case 2: case 3: case 11: case 12: case 13: /* PTR/ARRAY/... */
            break;
        case 4: case 5: /* STRUCT/UNION */
            p += (size_t)vlen * sizeof(struct btf_member_s);
            break;
        case 6: /* ENUM */     p += (size_t)vlen * 8; break;
        case 8: /* FWD */      break;
        case 9: /* TYPEDEF */  break;
        case 10:/* VOLATILE/CONST/RESTRICT */ break;
        case 14:/* VAR */      p += 4; break;
        case 15:/* DATASEC */  p += (size_t)vlen * 12; break;
        case 16:/* FLOAT */    break;
        case 17:/* DECL_TAG */ p += 4; break;
        case 18:/* TYPE_TAG */ break;
        case 19:/* ENUM64 */   p += (size_t)vlen * 12; break;
        default: break;
        }
        id++;
    }
    return -1;
}

static int btf_struct_member_offset(const struct btf_blob *b,
                                    const char *sname, const char *mname) {
    const uint8_t *p = b->type_sec;
    const uint8_t *end = p + b->hdr->type_len;
    while (p < end) {
        if (p + sizeof(struct btf_type_s) > end) break;
        const struct btf_type_s *t = (const struct btf_type_s *)p;
        int kind = BTF_INFO_KIND(t->info);
        int vlen = BTF_INFO_VLEN(t->info);
        int kflag = BTF_INFO_KFLAG(t->info);
        const char *tname = btf_str(b, t->name_off);
        p += sizeof(struct btf_type_s);
        if (kind == BTF_KIND_STRUCT && strcmp(tname, sname) == 0) {
            const struct btf_member_s *m = (const struct btf_member_s *)p;
            for (int i = 0; i < vlen; i++) {
                const char *mn = btf_str(b, m[i].name_off);
                if (strcmp(mn, mname) == 0) {
                    uint32_t off = m[i].offset;
                    if (kflag) off = off & 0xFFFFFF; /* lower 24 bits */
                    return (int)(off / 8); /* bits → bytes */
                }
            }
            return -1;
        }
        /* Skip variable data (same switch as above). */
        switch (kind) {
        case 1: p += 4; break;
        case 4: case 5: p += (size_t)vlen * sizeof(struct btf_member_s); break;
        case 6: p += (size_t)vlen * 8; break;
        case 14: p += 4; break;
        case 15: p += (size_t)vlen * 12; break;
        case 17: p += 4; break;
        case 19: p += (size_t)vlen * 12; break;
        default: break;
        }
    }
    return -1;
}

static void btf_free(struct btf_blob *b) {
    free(b->data);
    memset(b, 0, sizeof *b);
}

/* ---- BPF program construction ---- */

/*
 * Build the ptrace_access_check LSM hook bytecode.
 *
 * Hook signature: int bpf_lsm_ptrace_access_check(struct task_struct *child,
 *                                                  unsigned int mode)
 * We deny if sealed && child->tgid is in protected_pids.
 *
 * BPF args: r1 = child, r2 = mode.
 */
static int build_ptrace_prog(struct bpf_raw_insn *out, int max,
                              int sealed_fd, int pids_fd, int tgid_off) {
    int n = 0;
    if (max < 24) return -1;

    /* r6 = child */
    out[n++] = I_MOV64_REG(R6, R1);

    /* Check sealed map: key=0 on stack */
    out[n++] = I_MOV32_IMM(R0, 0);
    out[n++] = I_STX_W(R10, R0, -4);
    out[n++] = I_LD_MAP_FD_LO(R1, sealed_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -4);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 11); /* if NULL → allow (skip 11 insns) */
    out[n++] = I_LDX_W(R0, R0, 0);   /* r0 = *sealed */
    out[n++] = I_JNE_IMM(R0, 1, 9);  /* if !=1 → allow (skip 9 insns) */

    /* Read child->tgid (direct access — BPF LSM with BTF allows this) */
    out[n++] = I_LDX_W(R7, R6, (int16_t)tgid_off);

    /* Lookup tgid in protected_pids */
    out[n++] = I_STX_W(R10, R7, -8);
    out[n++] = I_LD_MAP_FD_LO(R1, pids_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -8);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 2);  /* if NULL → allow */

    /* Deny: return -EPERM */
    out[n++] = I_MOV64_IMM(R0, -1);
    out[n++] = I_EXIT();

    /* Allow: return 0 */
    out[n++] = I_MOV64_IMM(R0, 0);
    out[n++] = I_EXIT();

    return n;
}

/*
 * Build the task_kill LSM hook bytecode.
 *
 * Hook signature: int bpf_lsm_task_kill(struct task_struct *p,
 *                                       struct kernel_siginfo *info,
 *                                       int sig, const struct cred *cred)
 * Deny signals to protected PIDs (SIGKILL/SIGSTOP are enforced by kernel
 * above the LSM and cannot be blocked — this is a residual).
 */
static int build_kill_prog(struct bpf_raw_insn *out, int max,
                            int sealed_fd, int pids_fd, int tgid_off) {
    /* Identical structure to ptrace prog: check sealed, read p->tgid, lookup. */
    int n = 0;
    if (max < 24) return -1;

    out[n++] = I_MOV64_REG(R6, R1);   /* r6 = target task */

    out[n++] = I_MOV32_IMM(R0, 0);
    out[n++] = I_STX_W(R10, R0, -4);
    out[n++] = I_LD_MAP_FD_LO(R1, sealed_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -4);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 11);
    out[n++] = I_LDX_W(R0, R0, 0);
    out[n++] = I_JNE_IMM(R0, 1, 9);

    out[n++] = I_LDX_W(R7, R6, (int16_t)tgid_off);

    out[n++] = I_STX_W(R10, R7, -8);
    out[n++] = I_LD_MAP_FD_LO(R1, pids_fd);
    out[n++] = I_LD_MAP_FD_HI();
    out[n++] = I_MOV64_REG(R2, R10);
    out[n++] = I_ADD64_IMM(R2, -8);
    out[n++] = I_CALL(BPF_FUNC_map_lookup_elem);
    out[n++] = I_JEQ_IMM(R0, 0, 2);

    out[n++] = I_MOV64_IMM(R0, -1);
    out[n++] = I_EXIT();

    out[n++] = I_MOV64_IMM(R0, 0);
    out[n++] = I_EXIT();

    return n;
}

/* ---- Public API ---- */

int arcum_seal_available(void) {
    return access("/sys/kernel/btf/vmlinux", R_OK) == 0;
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

    btf_free(&btf);

    /* Create maps. */
    g_sealed_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 4, 1);
    if (g_sealed_fd < 0) {
        fprintf(stderr, "arcum-seal: sealed map create: %s\n", strerror(errno));
        return -1;
    }

    g_pids_fd = bpf_map_create(BPF_MAP_TYPE_HASH, 4, 1, 64);
    if (g_pids_fd < 0) {
        fprintf(stderr, "arcum-seal: pids map create: %s\n", strerror(errno));
        return -1;
    }

    /* Build and load ptrace hook. */
    struct bpf_raw_insn ptrace_insns[32];
    int ptrace_n = build_ptrace_prog(ptrace_insns, 32,
                                      g_sealed_fd, g_pids_fd, g_tgid_offset);
    if (ptrace_n < 0) return -1;

    int ptrace_prog = bpf_prog_load_lsm(ptrace_insns, ptrace_n,
                                          ptrace_btf, "arcum_ptrace");
    if (ptrace_prog < 0) return -1;

    g_ptrace_link = bpf_link_create(ptrace_prog, 0, BPF_LSM_MAC);
    close(ptrace_prog);
    if (g_ptrace_link < 0) {
        fprintf(stderr, "arcum-seal: ptrace link create: %s\n", strerror(errno));
        return -1;
    }

    /* Build and load task_kill hook. */
    struct bpf_raw_insn kill_insns[32];
    int kill_n = build_kill_prog(kill_insns, 32,
                                  g_sealed_fd, g_pids_fd, g_tgid_offset);
    if (kill_n < 0) return -1;

    int kill_prog = bpf_prog_load_lsm(kill_insns, kill_n,
                                        kill_btf, "arcum_kill");
    if (kill_prog < 0) return -1;

    g_kill_link = bpf_link_create(kill_prog, 0, BPF_LSM_MAC);
    close(kill_prog);
    if (g_kill_link < 0) {
        fprintf(stderr, "arcum-seal: kill link create: %s\n", strerror(errno));
        return -1;
    }

    /* Pin maps for persistence and self-protection inspection.
       Ensure bpffs is mounted. */
    struct stat st;
    if (stat("/sys/fs/bpf", &st) != 0 || !S_ISDIR(st.st_mode)) {
        if (mount("bpf", "/sys/fs/bpf", "bpf", 0, NULL) != 0 &&
            errno != EBUSY) {
            fprintf(stderr, "arcum-seal: mount bpffs: %s\n", strerror(errno));
            /* Non-fatal: pinning is for inspection, not function. */
        }
    }
    arcum_mkdir_p("/sys/fs/bpf/arcum", 0700);
    bpf_obj_pin(g_sealed_fd, "/sys/fs/bpf/arcum/sealed");
    bpf_obj_pin(g_pids_fd,   "/sys/fs/bpf/arcum/pids");

    fprintf(stderr, "arcum-seal: BPF LSM hooks loaded (ptrace, kill)\n");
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
    fprintf(stderr, "arcum-seal: protected pid %d\n", (int)pid);
    return 0;
}

int arcum_seal_arm(void) {
    if (g_sealed_fd < 0) return -1;
    uint32_t k = 0, v = 1;
    if (bpf_map_update(g_sealed_fd, &k, &v, 0) != 0) {
        fprintf(stderr, "arcum-seal: arm sealed flag: %s\n", strerror(errno));
        return -1;
    }
    fprintf(stderr, "arcum-seal: SEALED — ptrace and signal denial active\n");
    return 0;
}
