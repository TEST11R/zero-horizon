#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/bpf_common.h>
#include <linux/sched.h>
#include <pthread.h>
#include <signal.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define ZH_MAGIC_CHILD 0x5a17
#define ZH_PERMIT_AVAILABLE 1
#define ZH_PERMIT_CONSUMED 0
#define ZH_ROLE_SUPERVISOR 1
#define ZH_ROLE_WORKLOAD 2
#define ZH_LIFECYCLE_ACTIVE 1
#define ZH_BPF_LOG_SIZE (256U * 1024U)

struct zh_btf_header {
    uint16_t magic;
    uint8_t version;
    uint8_t flags;
    uint32_t hdr_len;
    uint32_t type_off;
    uint32_t type_len;
    uint32_t str_off;
    uint32_t str_len;
};

struct zh_btf_type {
    uint32_t name_off;
    uint32_t info;
    uint32_t size_or_type;
};

struct zh_btf_blob {
    unsigned char *data;
    size_t size;
    const struct zh_btf_header *header;
    const unsigned char *types;
    const char *strings;
    uint32_t int_type_id;
    uint32_t task_alloc_type_id;
    uint32_t bpf_hook_type_id;
};

static int zh_bpf(enum bpf_cmd command, union bpf_attr *attr)
{
    return (int)syscall(SYS_bpf, command, attr, sizeof(*attr));
}

static const char *zh_btf_string(const struct zh_btf_blob *blob, uint32_t offset)
{
    if (offset >= blob->header->str_len)
        return NULL;
    return blob->strings + offset;
}

static size_t zh_btf_extra_size(uint32_t kind, uint32_t vlen)
{
    switch (kind) {
    case 1:  /* INT */
        return sizeof(uint32_t);
    case 3:  /* ARRAY */
        return 3U * sizeof(uint32_t);
    case 4:  /* STRUCT */
    case 5:  /* UNION */
    case 15: /* DATASEC */
    case 19: /* ENUM64 */
        return (size_t)vlen * 3U * sizeof(uint32_t);
    case 6:  /* ENUM */
    case 13: /* FUNC_PROTO */
        return (size_t)vlen * 2U * sizeof(uint32_t);
    case 14: /* VAR */
    case 17: /* DECL_TAG */
        return sizeof(uint32_t);
    case 2:  /* PTR */
    case 7:  /* FWD */
    case 8:  /* TYPEDEF */
    case 9:  /* VOLATILE */
    case 10: /* CONST */
    case 11: /* RESTRICT */
    case 12: /* FUNC */
    case 16: /* FLOAT */
    case 18: /* TYPE_TAG */
        return 0;
    default:
        return SIZE_MAX;
    }
}

static int zh_btf_open(struct zh_btf_blob *blob, const char *path)
{
    struct stat st;
    size_t offset;
    size_t type_end;

    memset(blob, 0, sizeof(*blob));
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(struct zh_btf_header)) {
        int saved = errno ? errno : EINVAL;
        close(fd);
        errno = saved;
        return -1;
    }

    blob->size = (size_t)st.st_size;
    blob->data = calloc(1, blob->size);
    if (!blob->data) {
        close(fd);
        return -1;
    }

    size_t done = 0;
    while (done < blob->size) {
        ssize_t n = read(fd, blob->data + done, blob->size - done);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            int saved = n == 0 ? EIO : errno;
            close(fd);
            errno = saved;
            return -1;
        }
        done += (size_t)n;
    }
    close(fd);

    blob->header = (const struct zh_btf_header *)blob->data;
    if (blob->header->magic != 0xeb9f ||
        blob->header->hdr_len > blob->size ||
        blob->header->type_off > blob->size - blob->header->hdr_len ||
        blob->header->type_len > blob->size - blob->header->hdr_len - blob->header->type_off ||
        blob->header->str_off > blob->size - blob->header->hdr_len ||
        blob->header->str_len > blob->size - blob->header->hdr_len - blob->header->str_off) {
        errno = EINVAL;
        return -1;
    }

    blob->types = blob->data + blob->header->hdr_len + blob->header->type_off;
    blob->strings = (const char *)(blob->data + blob->header->hdr_len +
                                   blob->header->str_off);
    type_end = blob->header->type_len;
    offset = 0;

    uint32_t type_id = 1;
    while (offset < type_end) {
        const struct zh_btf_type *type;
        uint32_t kind;
        uint32_t vlen;
        size_t extra;
        size_t record_size;
        const char *name;

        if (type_end - offset < sizeof(*type)) {
            errno = EINVAL;
            return -1;
        }
        type = (const struct zh_btf_type *)(blob->types + offset);
        kind = (type->info >> 24) & 0x1fU;
        vlen = type->info & 0xffffU;
        extra = zh_btf_extra_size(kind, vlen);
        if (extra == SIZE_MAX || extra > type_end - offset - sizeof(*type)) {
            errno = EINVAL;
            return -1;
        }
        record_size = sizeof(*type) + extra;
        name = zh_btf_string(blob, type->name_off);
        if (!name) {
            errno = EINVAL;
            return -1;
        }

        if (kind == 1 && type->size_or_type == sizeof(int) &&
            strcmp(name, "int") == 0 && !blob->int_type_id)
            blob->int_type_id = type_id;
        if (kind == 12 && strcmp(name, "bpf_lsm_task_alloc") == 0)
            blob->task_alloc_type_id = type_id;
        if (kind == 12 && strcmp(name, "bpf_lsm_bpf") == 0)
            blob->bpf_hook_type_id = type_id;

        offset += record_size;
        type_id++;
    }

    if (!blob->int_type_id || !blob->task_alloc_type_id || !blob->bpf_hook_type_id) {
        fprintf(stderr, "BTF parser did not find required int/LSM hooks (int=%u task_alloc=%u bpf=%u)\n",
                blob->int_type_id, blob->task_alloc_type_id, blob->bpf_hook_type_id);
        errno = ENOENT;
        return -1;
    }
    return 0;
}

static int zh_vmlinux_btf_fd(void)
{
    uint32_t start_id = 0;

    for (;;) {
        union bpf_attr next = {};
        next.start_id = start_id;
        if (zh_bpf(BPF_BTF_GET_NEXT_ID, &next) != 0) {
            if (errno == ENOENT)
                break;
            return -1;
        }

        uint32_t id = next.next_id;
        union bpf_attr get = {};
        get.btf_id = id;
        int fd = zh_bpf(BPF_BTF_GET_FD_BY_ID, &get);
        if (fd < 0) {
            start_id = id;
            continue;
        }

        char name[64] = {};
        struct bpf_btf_info info = {};
        info.name = (uint64_t)(uintptr_t)name;
        info.name_len = sizeof(name);

        union bpf_attr query = {};
        query.info.bpf_fd = (uint32_t)fd;
        query.info.info = (uint64_t)(uintptr_t)&info;
        query.info.info_len = sizeof(info);

        if (zh_bpf(BPF_OBJ_GET_INFO_BY_FD, &query) == 0 &&
            info.kernel_btf && strcmp(name, "vmlinux") == 0)
            return fd;

        close(fd);
        start_id = id;
    }

    errno = ENOENT;
    return -1;
}


static int zh_load_minimal_int_btf(void)
{
    struct {
        struct zh_btf_header header;
        struct zh_btf_type int_type;
        uint32_t int_data;
        char strings[5];
    } __attribute__((packed)) btf = {
        .header = {
            .magic = 0xeb9f,
            .version = 1,
            .flags = 0,
            .hdr_len = sizeof(struct zh_btf_header),
            .type_off = 0,
            .type_len = sizeof(struct zh_btf_type) + sizeof(uint32_t),
            .str_off = sizeof(struct zh_btf_type) + sizeof(uint32_t),
            .str_len = 5,
        },
        .int_type = {
            .name_off = 1,
            .info = (1U << 24), /* BTF_KIND_INT, vlen=0 */
            .size_or_type = sizeof(int),
        },
        .int_data = (1U << 24) | 32U, /* signed 32-bit integer */
        .strings = { '\0', 'i', 'n', 't', '\0' },
    };
    static char log[65536];
    union bpf_attr attr = {};
    attr.btf = (uint64_t)(uintptr_t)&btf;
    attr.btf_size = sizeof(btf);
    attr.btf_log_buf = (uint64_t)(uintptr_t)log;
    attr.btf_log_size = sizeof(log);
    attr.btf_log_level = 1;
    int fd = zh_bpf(BPF_BTF_LOAD, &attr);
    if (fd < 0)
        fprintf(stderr, "BPF_BTF_LOAD(minimal int BTF) failed: %s\nBTF log:\n%s\n",
                strerror(errno), log);
    return fd;
}

struct zh_task_record {
    uint64_t group_id;
    uint64_t generation;
    uint32_t role;
    uint32_t lifecycle_state;
    uint32_t spawn_permit;
    uint32_t policy_id;
};

_Static_assert(sizeof(struct zh_task_record) == 32, "task record ABI must be 32 bytes");
_Static_assert(offsetof(struct zh_task_record, spawn_permit) == 24,
               "spawn_permit BTF offset must remain 24 bytes");

struct zh_btf_member {
    uint32_t name_off;
    uint32_t type;
    uint32_t offset;
};

static int zh_load_task_record_btf(void)
{
    static const char strings[] =
        "\0u32\0u64\0zh_task_record\0group_id\0generation\0"
        "role\0lifecycle_state\0spawn_permit\0policy_id\0";
    enum { N_U32 = 1, N_U64 = 5, N_RECORD = 9, N_GROUP = 24,
           N_GENERATION = 33, N_ROLE = 44, N_STATE = 49,
           N_PERMIT = 65, N_POLICY = 78 };
    struct {
        struct zh_btf_header header;
        struct zh_btf_type u32_type;
        uint32_t u32_data;
        struct zh_btf_type u64_type;
        uint32_t u64_data;
        struct zh_btf_type record_type;
        struct zh_btf_member members[6];
        char strings[sizeof(strings)];
    } __attribute__((packed)) btf = {
        .header = {
            .magic = 0xeb9f, .version = 1,
            .hdr_len = sizeof(struct zh_btf_header), .type_off = 0,
            .type_len = 3 * sizeof(struct zh_btf_type) +
                        2 * sizeof(uint32_t) + sizeof(struct zh_btf_member) * 6,
            .str_off = 3 * sizeof(struct zh_btf_type) +
                       2 * sizeof(uint32_t) + sizeof(struct zh_btf_member) * 6,
            .str_len = sizeof(strings),
        },
        .u32_type = { .name_off = N_U32, .info = (1U << 24), .size_or_type = 4 },
        .u32_data = (1U << 24) | 32U,
        .u64_type = { .name_off = N_U64, .info = (1U << 24), .size_or_type = 8 },
        .u64_data = 64U,
        .record_type = { .name_off = N_RECORD, .info = (4U << 24) | 6U,
                         .size_or_type = sizeof(struct zh_task_record) },
        .members = {
            { N_GROUP, 2U, 0 },
            { N_GENERATION, 2U, 64 },
            { N_ROLE, 1U, 128 },
            { N_STATE, 1U, 160 },
            { N_PERMIT, 1U, 192 },
            { N_POLICY, 1U, 224 },
        },
        .strings = "\0u32\0u64\0zh_task_record\0group_id\0generation\0"
                   "role\0lifecycle_state\0spawn_permit\0policy_id\0",
    };
    static char log[65536];
    union bpf_attr attr = {};
    attr.btf = (uint64_t)(uintptr_t)&btf;
    attr.btf_size = sizeof(btf);
    attr.btf_log_buf = (uint64_t)(uintptr_t)log;
    attr.btf_log_size = sizeof(log);
    attr.btf_log_level = 1;
    int fd = zh_bpf(BPF_BTF_LOAD, &attr);
    if (fd < 0)
        fprintf(stderr, "BPF_BTF_LOAD(task record BTF) failed: %s\nBTF log:\n%s\n",
                strerror(errno), log);
    return fd;
}

static int zh_create_typed_task_storage_map_flags(int btf_fd, uint32_t flags)
{
    union bpf_attr attr = {};
    attr.map_type = BPF_MAP_TYPE_TASK_STORAGE;
    attr.key_size = sizeof(int);
    attr.value_size = sizeof(struct zh_task_record);
    attr.max_entries = 0;
    attr.map_flags = BPF_F_NO_PREALLOC | flags;
    memcpy(attr.map_name, "zh015_typed", sizeof("zh015_typed"));
    attr.btf_fd = (uint32_t)btf_fd;
    attr.btf_key_type_id = 1;
    attr.btf_value_type_id = 3;
    return zh_bpf(BPF_MAP_CREATE, &attr);
}

static int zh_create_typed_task_storage_map(int btf_fd)
{
    return zh_create_typed_task_storage_map_flags(btf_fd, 0);
}

static int zh_test_typed_task_record(int pidfd, int *map_fd_out)
{
    int btf_fd = zh_load_task_record_btf();
    if (btf_fd < 0)
        return -1;
    int map_fd = zh_create_typed_task_storage_map(btf_fd);
    close(btf_fd);
    if (map_fd < 0) {
        fprintf(stderr, "BPF_MAP_CREATE(typed TASK_STORAGE): %s\n", strerror(errno));
        return -1;
    }
    struct zh_task_record expected = {
        .group_id = UINT64_C(0x1122334455667788),
        .generation = 7,
        .role = 2,
        .lifecycle_state = 1,
        .spawn_permit = ZH_PERMIT_AVAILABLE,
        .policy_id = 9,
    };
    struct zh_task_record actual = {};
    union bpf_attr update = {};
    update.map_fd = (uint32_t)map_fd;
    update.key = (uint64_t)(uintptr_t)&pidfd;
    update.value = (uint64_t)(uintptr_t)&expected;
    update.flags = BPF_ANY;
    int rc = zh_bpf(BPF_MAP_UPDATE_ELEM, &update);
    if (rc == 0) {
        union bpf_attr lookup = {};
        lookup.map_fd = (uint32_t)map_fd;
        lookup.key = (uint64_t)(uintptr_t)&pidfd;
        lookup.value = (uint64_t)(uintptr_t)&actual;
        rc = zh_bpf(BPF_MAP_LOOKUP_ELEM, &lookup);
    }
    int saved = errno;
    if (rc != 0) {
        close(map_fd);
        errno = saved;
        fprintf(stderr, "typed TASK_STORAGE update/lookup: %s\n", strerror(errno));
        return -1;
    }
    if (memcmp(&expected, &actual, sizeof(expected)) != 0) {
        close(map_fd);
        fprintf(stderr, "typed TASK_STORAGE record round-trip mismatch\n");
        return -1;
    }
    *map_fd_out = map_fd;
    puts("PASS: BTF-typed 32-byte task record map create and pidfd update/lookup");
    return 0;
}

static int zh_create_plain_array_map(void)
{
    union bpf_attr attr = {};
    attr.map_type = BPF_MAP_TYPE_ARRAY;
    attr.key_size = sizeof(uint32_t);
    attr.value_size = sizeof(uint32_t);
    attr.max_entries = 1;
    memcpy(attr.map_name, "zh015_probe", sizeof("zh015_probe"));
    return zh_bpf(BPF_MAP_CREATE, &attr);
}

static int zh_create_task_storage_map(int btf_fd, uint32_t int_id)
{
    union bpf_attr attr = {};
    attr.map_type = BPF_MAP_TYPE_TASK_STORAGE;
    attr.key_size = sizeof(int);
    attr.value_size = sizeof(int);
    attr.max_entries = 0;
    attr.map_flags = BPF_F_NO_PREALLOC;
    memcpy(attr.map_name, "zh015_permit", sizeof("zh015_permit"));
    attr.btf_fd = (uint32_t)btf_fd;
    attr.btf_key_type_id = int_id;
    attr.btf_value_type_id = int_id;
    return zh_bpf(BPF_MAP_CREATE, &attr);
}

static int zh_update_pidfd(int map_fd, int pidfd, int value)
{
    union bpf_attr attr = {};
    attr.map_fd = (uint32_t)map_fd;
    attr.key = (uint64_t)(uintptr_t)&pidfd;
    attr.value = (uint64_t)(uintptr_t)&value;
    attr.flags = BPF_ANY;
    return zh_bpf(BPF_MAP_UPDATE_ELEM, &attr);
}

static int zh_lookup_pidfd(int map_fd, int pidfd, int *value)
{
    union bpf_attr attr = {};
    attr.map_fd = (uint32_t)map_fd;
    attr.key = (uint64_t)(uintptr_t)&pidfd;
    attr.value = (uint64_t)(uintptr_t)value;
    return zh_bpf(BPF_MAP_LOOKUP_ELEM, &attr);
}

static int zh_load_task_alloc_program(int map_fd, uint32_t hook_btf_id)
{

    struct bpf_insn insns[] = {
        /* Save LSM ctx in R8 and extract the new child task_struct * in R7. */
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_8,
          .src_reg = BPF_REG_1 },
        { .code = BPF_LDX | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_7,
          .src_reg = BPF_REG_8, .off = 0 },

        /* Only tasks already carrying a Zero task-storage record are mediated. */
        { .code = BPF_JMP | BPF_CALL, .imm = BPF_FUNC_get_current_task_btf },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_2,
          .src_reg = BPF_REG_0 },
        { .code = BPF_LD | BPF_DW | BPF_IMM, .dst_reg = BPF_REG_1,
          .src_reg = BPF_PSEUDO_MAP_FD, .imm = map_fd },
        { .code = 0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_3,
          .imm = 0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_4,
          .imm = 0 },
        { .code = BPF_JMP | BPF_CALL, .imm = BPF_FUNC_task_storage_get },
        { .code = BPF_JMP | BPF_JEQ | BPF_K, .dst_reg = BPF_REG_0,
          .off = 22, .imm = 0 },

        /* A tagged task may create a child only with an available permit. */
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_6,
          .src_reg = BPF_REG_0 },
        { .code = BPF_LDX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_6, .off = 0 },
        { .code = BPF_JMP | BPF_JNE | BPF_K, .dst_reg = BPF_REG_0,
          .off = 15, .imm = ZH_PERMIT_AVAILABLE },

        /* Atomically consume permit: cmpxchg(*permit, expected=1, new=0). */
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
          .imm = ZH_PERMIT_AVAILABLE },
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_1,
          .imm = ZH_PERMIT_CONSUMED },
        { .code = BPF_STX | BPF_ATOMIC | BPF_W, .dst_reg = BPF_REG_6,
          .src_reg = BPF_REG_1, .off = 0, .imm = BPF_CMPXCHG },
        { .code = BPF_JMP | BPF_JNE | BPF_K, .dst_reg = BPF_REG_0,
          .off = 11, .imm = ZH_PERMIT_AVAILABLE },

        /* Create the child's task-storage record before task_alloc returns. */
        { .code = BPF_LD | BPF_DW | BPF_IMM, .dst_reg = BPF_REG_1,
          .src_reg = BPF_PSEUDO_MAP_FD, .imm = map_fd },
        { .code = 0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_2,
          .src_reg = BPF_REG_7 },
        { .code = BPF_ST | BPF_MEM | BPF_W, .dst_reg = BPF_REG_10,
          .off = -4, .imm = ZH_MAGIC_CHILD },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_3,
          .src_reg = BPF_REG_10 },
        { .code = BPF_ALU64 | BPF_ADD | BPF_K, .dst_reg = BPF_REG_3,
          .imm = -4 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_4,
          .imm = BPF_LOCAL_STORAGE_GET_F_CREATE },
        { .code = BPF_JMP | BPF_CALL, .imm = BPF_FUNC_task_storage_get },
        { .code = BPF_JMP | BPF_JEQ | BPF_K, .dst_reg = BPF_REG_0,
          .off = 4, .imm = 0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
          .imm = 0 },
        { .code = BPF_JMP | BPF_EXIT },

        /* No permit or already consumed permit: deny tagged parent. */
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
          .imm = -EPERM },
        { .code = BPF_JMP | BPF_EXIT },

        /* Failed child storage allocation: fail closed. */
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
          .imm = -ENOMEM },
        { .code = BPF_JMP | BPF_EXIT },

        /* No task-storage record means the task is outside Zero policy. */
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
          .imm = 0 },
        { .code = BPF_JMP | BPF_EXIT },
    };

    static char log[ZH_BPF_LOG_SIZE];
    static const char license[] = "GPL";
    union bpf_attr attr = {};
    attr.prog_type = BPF_PROG_TYPE_LSM;
    attr.insn_cnt = (uint32_t)(sizeof(insns) / sizeof(insns[0]));
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.log_buf = (uint64_t)(uintptr_t)log;
    attr.log_size = sizeof(log);
    attr.log_level = 1;
    memcpy(attr.prog_name, "zh015_talloc", sizeof("zh015_talloc"));
    attr.expected_attach_type = BPF_LSM_MAC;
    attr.prog_flags = BPF_F_SLEEPABLE;
    attr.attach_btf_id = hook_btf_id;

    int fd = zh_bpf(BPF_PROG_LOAD, &attr);
    if (fd < 0)
        fprintf(stderr, "BPF_PROG_LOAD failed: %s\nVerifier log:\n%s\n",
                strerror(errno), log);
    else
        puts("PASS: sleepable task_alloc BPF program passed verifier");
    return fd;
}

static int zh_update_typed_pidfd(int map_fd, int pidfd,
                                 const struct zh_task_record *record)
{
    union bpf_attr attr = {};
    attr.map_fd = (uint32_t)map_fd;
    attr.key = (uint64_t)(uintptr_t)&pidfd;
    attr.value = (uint64_t)(uintptr_t)record;
    attr.flags = BPF_ANY;
    return zh_bpf(BPF_MAP_UPDATE_ELEM, &attr);
}

static int zh_lookup_typed_pidfd(int map_fd, int pidfd,
                                 struct zh_task_record *record)
{
    union bpf_attr attr = {};
    attr.map_fd = (uint32_t)map_fd;
    attr.key = (uint64_t)(uintptr_t)&pidfd;
    attr.value = (uint64_t)(uintptr_t)record;
    return zh_bpf(BPF_MAP_LOOKUP_ELEM, &attr);
}

struct zh_group_budget_record {
    uint64_t generation;
    uint32_t policy_id;
    uint32_t remaining;
};

_Static_assert(sizeof(struct zh_group_budget_record) == 16,
               "group budget record ABI must be 16 bytes");

static int zh_create_group_budget_map(void)
{
    union bpf_attr attr = {};
    attr.map_type = BPF_MAP_TYPE_HASH;
    attr.key_size = sizeof(uint64_t);
    attr.value_size = sizeof(struct zh_group_budget_record);
    attr.max_entries = 16;
    memcpy(attr.map_name, "zh015_gbudget", sizeof("zh015_gbudget"));
    return zh_bpf(BPF_MAP_CREATE, &attr);
}

static int zh_update_group_budget(int map_fd, uint64_t group_id,
                                  const struct zh_group_budget_record *record)
{
    union bpf_attr attr = {};
    attr.map_fd = (uint32_t)map_fd;
    attr.key = (uint64_t)(uintptr_t)&group_id;
    attr.value = (uint64_t)(uintptr_t)record;
    attr.flags = BPF_ANY;
    return zh_bpf(BPF_MAP_UPDATE_ELEM, &attr);
}

static int zh_lookup_group_budget(int map_fd, uint64_t group_id,
                                  struct zh_group_budget_record *record)
{
    union bpf_attr attr = {};
    attr.map_fd = (uint32_t)map_fd;
    attr.key = (uint64_t)(uintptr_t)&group_id;
    attr.value = (uint64_t)(uintptr_t)record;
    return zh_bpf(BPF_MAP_LOOKUP_ELEM, &attr);
}

static int zh_attach_lsm(int program_fd);
static int zh_read_exact(int fd, void *buffer, size_t length);

static int zh_create_owner_pid_tgid_map(void)
{
    union bpf_attr attr = {};
    attr.map_type = BPF_MAP_TYPE_ARRAY;
    attr.key_size = sizeof(uint32_t);
    attr.value_size = sizeof(uint64_t);
    attr.max_entries = 1;
    memcpy(attr.map_name, "zh015_owner_tid", sizeof("zh015_owner_tid"));
    return zh_bpf(BPF_MAP_CREATE, &attr);
}

static int zh_create_bpf_custody_data_map(void)
{
    union bpf_attr attr = {};
    attr.map_type = BPF_MAP_TYPE_HASH;
    attr.key_size = sizeof(uint32_t);
    attr.value_size = sizeof(uint32_t);
    attr.max_entries = 8;
    memcpy(attr.map_name, "zh015_custody", sizeof("zh015_custody"));
    return zh_bpf(BPF_MAP_CREATE, &attr);
}

static int zh_load_bpf_command_guard(int owner_map_fd, uint32_t hook_btf_id)
{
    struct bpf_insn insns[] = {
        { .code = BPF_LDX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_6,
          .src_reg = BPF_REG_1, .off = 0 }, /* requested BPF command */
        { .code = BPF_JMP | BPF_CALL, .imm = BPF_FUNC_get_current_pid_tgid },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_0 }, /* retain full pid_tgid, including TID */
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_7,
          .src_reg = BPF_REG_0 },
        { .code = BPF_ST | BPF_MEM | BPF_W, .dst_reg = BPF_REG_10,
          .off = -4, .imm = 0 },
        { .code = BPF_LD | BPF_DW | BPF_IMM, .dst_reg = BPF_REG_1,
          .src_reg = BPF_PSEUDO_MAP_FD, .imm = owner_map_fd },
        { .code = 0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_2,
          .src_reg = BPF_REG_10 },
        { .code = BPF_ALU64 | BPF_ADD | BPF_K, .dst_reg = BPF_REG_2,
          .imm = -4 },
        { .code = BPF_JMP | BPF_CALL, .imm = BPF_FUNC_map_lookup_elem },
        { .code = BPF_JMP | BPF_JEQ | BPF_K, .dst_reg = BPF_REG_0,
          .off = 3, .imm = 0 }, /* absent owner record -> deny */
        { .code = BPF_LDX | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_0, .off = 0 },
        { .code = BPF_JMP | BPF_JEQ | BPF_X, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_7, .off = 3 }, /* exact owner pid_tgid -> allow */
        { .code = BPF_JMP | BPF_JA, .off = 0 }, /* all non-owner commands deny */
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
          .imm = -EPERM },
        { .code = BPF_JMP | BPF_EXIT },
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
          .imm = 0 },
        { .code = BPF_JMP | BPF_EXIT },
    };
    static char log[ZH_BPF_LOG_SIZE];
    static const char license[] = "GPL";
    union bpf_attr attr = {};
    attr.prog_type = BPF_PROG_TYPE_LSM;
    attr.insn_cnt = (uint32_t)(sizeof(insns) / sizeof(insns[0]));
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.log_buf = (uint64_t)(uintptr_t)log;
    attr.log_size = sizeof(log);
    attr.log_level = 1;
    memcpy(attr.prog_name, "zh015_bpf_guard", sizeof("zh015_bpf_guard"));
    attr.expected_attach_type = BPF_LSM_MAC;
    attr.attach_btf_id = hook_btf_id;
    int fd = zh_bpf(BPF_PROG_LOAD, &attr);
    if (fd < 0)
        fprintf(stderr, "BPF command-guard program load failed: %s\\nVerifier log:\\n%s\\n",
                strerror(errno), log);
    else
        puts("PASS: exact-owner-pid_tgid BPF command guard passed verifier");
    return fd;
}

struct zh_bpf_custody_child_result {
    uint32_t command_matrix_passed;
    uint32_t command_matrix_failure_command;
    int command_matrix_failure_rc;
    int command_matrix_failure_errno;
    int lookup_rc;
    int lookup_errno;
    uint32_t lookup_value;
    int update_rc;
    int update_errno;
    int delete_rc;
    int delete_errno;
    int map_create_rc;
    int map_create_errno;
    int prog_load_rc;
    int prog_load_errno;
    int link_create_rc;
    int link_create_errno;
    int link_update_rc;
    int link_update_errno;
    int link_detach_rc;
    int link_detach_errno;
    int obj_pin_rc;
    int obj_pin_errno;
    int obj_get_rc;
    int obj_get_errno;
    int btf_load_rc;
    int btf_load_errno;
    int map_next_key_rc;
    int map_next_key_errno;
    int map_get_fd_by_id_rc;
    int map_get_fd_by_id_errno;
    int owner_pidfd_rc;
    int owner_pidfd_errno;
    int pidfd_getfd_map_rc;
    int pidfd_getfd_map_errno;
    int pidfd_getfd_link_rc;
    int pidfd_getfd_link_errno;
    int pidfd_getfd_prog_rc;
    int pidfd_getfd_prog_errno;
    int proc_link_readlink_rc;
    int proc_link_readlink_errno;
    int proc_link_open_rc;
    int proc_link_open_errno;
    char proc_link_target[80];
};

/* One entry for each distinct UAPI enum bpf_cmd value. BPF_PROG_RUN is an
 * alias of BPF_PROG_TEST_RUN and is therefore intentionally not duplicated. */
static const struct {
    enum bpf_cmd command;
    const char *name;
} zh_bpf_command_cases[] = {
    {BPF_MAP_CREATE, "BPF_MAP_CREATE"},
    {BPF_MAP_LOOKUP_ELEM, "BPF_MAP_LOOKUP_ELEM"},
    {BPF_MAP_UPDATE_ELEM, "BPF_MAP_UPDATE_ELEM"},
    {BPF_MAP_DELETE_ELEM, "BPF_MAP_DELETE_ELEM"},
    {BPF_MAP_GET_NEXT_KEY, "BPF_MAP_GET_NEXT_KEY"},
    {BPF_PROG_LOAD, "BPF_PROG_LOAD"},
    {BPF_OBJ_PIN, "BPF_OBJ_PIN"},
    {BPF_OBJ_GET, "BPF_OBJ_GET"},
    {BPF_PROG_ATTACH, "BPF_PROG_ATTACH"},
    {BPF_PROG_DETACH, "BPF_PROG_DETACH"},
    {BPF_PROG_TEST_RUN, "BPF_PROG_TEST_RUN"},
    {BPF_PROG_GET_NEXT_ID, "BPF_PROG_GET_NEXT_ID"},
    {BPF_MAP_GET_NEXT_ID, "BPF_MAP_GET_NEXT_ID"},
    {BPF_PROG_GET_FD_BY_ID, "BPF_PROG_GET_FD_BY_ID"},
    {BPF_MAP_GET_FD_BY_ID, "BPF_MAP_GET_FD_BY_ID"},
    {BPF_OBJ_GET_INFO_BY_FD, "BPF_OBJ_GET_INFO_BY_FD"},
    {BPF_PROG_QUERY, "BPF_PROG_QUERY"},
    {BPF_RAW_TRACEPOINT_OPEN, "BPF_RAW_TRACEPOINT_OPEN"},
    {BPF_BTF_LOAD, "BPF_BTF_LOAD"},
    {BPF_BTF_GET_FD_BY_ID, "BPF_BTF_GET_FD_BY_ID"},
    {BPF_TASK_FD_QUERY, "BPF_TASK_FD_QUERY"},
    {BPF_MAP_LOOKUP_AND_DELETE_ELEM, "BPF_MAP_LOOKUP_AND_DELETE_ELEM"},
    {BPF_MAP_FREEZE, "BPF_MAP_FREEZE"},
    {BPF_BTF_GET_NEXT_ID, "BPF_BTF_GET_NEXT_ID"},
    {BPF_MAP_LOOKUP_BATCH, "BPF_MAP_LOOKUP_BATCH"},
    {BPF_MAP_LOOKUP_AND_DELETE_BATCH, "BPF_MAP_LOOKUP_AND_DELETE_BATCH"},
    {BPF_MAP_UPDATE_BATCH, "BPF_MAP_UPDATE_BATCH"},
    {BPF_MAP_DELETE_BATCH, "BPF_MAP_DELETE_BATCH"},
    {BPF_LINK_CREATE, "BPF_LINK_CREATE"},
    {BPF_LINK_UPDATE, "BPF_LINK_UPDATE"},
    {BPF_LINK_GET_FD_BY_ID, "BPF_LINK_GET_FD_BY_ID"},
    {BPF_LINK_GET_NEXT_ID, "BPF_LINK_GET_NEXT_ID"},
    {BPF_ENABLE_STATS, "BPF_ENABLE_STATS"},
    {BPF_ITER_CREATE, "BPF_ITER_CREATE"},
    {BPF_LINK_DETACH, "BPF_LINK_DETACH"},
    {BPF_PROG_BIND_MAP, "BPF_PROG_BIND_MAP"},
};

static int zh_load_allow_bpf_lsm_program(uint32_t hook_btf_id)
{
    struct bpf_insn insns[] = {
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = 0 },
        { .code = BPF_JMP | BPF_EXIT },
    };
    static const char license[] = "GPL";
    union bpf_attr attr = {};
    attr.prog_type = BPF_PROG_TYPE_LSM;
    attr.insn_cnt = (uint32_t)(sizeof(insns) / sizeof(insns[0]));
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.expected_attach_type = BPF_LSM_MAC;
    attr.attach_btf_id = hook_btf_id;
    return zh_bpf(BPF_PROG_LOAD, &attr);
}

struct zh_bpf_fd_transfer {
    char token;
    pid_t owner_pid;
    int owner_link_fd;
    int owner_prog_fd;
    int owner_data_map_fd;
};

static int zh_send_bpf_custody_fds(int socket_fd, pid_t owner_pid,
                                   int link_fd, int prog_fd, int data_map_fd)
{
    struct zh_bpf_fd_transfer transfer = {
        .token = 'G', .owner_pid = owner_pid,
        .owner_link_fd = link_fd, .owner_prog_fd = prog_fd,
        .owner_data_map_fd = data_map_fd,
    };
    char control[CMSG_SPACE(2 * sizeof(int))] = {};
    struct iovec iov = {.iov_base = &transfer, .iov_len = sizeof(transfer)};
    struct msghdr msg = {
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control, .msg_controllen = sizeof(control),
    };
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg) { errno = EINVAL; return -1; }
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(2 * sizeof(int));
    int fds[2] = {link_fd, prog_fd};
    memcpy(CMSG_DATA(cmsg), fds, sizeof(fds));
    ssize_t n;
    do { n = sendmsg(socket_fd, &msg, MSG_NOSIGNAL); }
    while (n < 0 && errno == EINTR);
    return n == (ssize_t)sizeof(transfer) ? 0 : -1;
}

static int zh_recv_bpf_custody_fds(int socket_fd,
                                   struct zh_bpf_fd_transfer *transfer,
                                   int *link_fd, int *prog_fd)
{
    char control[CMSG_SPACE(2 * sizeof(int))] = {};
    struct iovec iov = {.iov_base = transfer, .iov_len = sizeof(*transfer)};
    struct msghdr msg = {
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control, .msg_controllen = sizeof(control),
    };
    ssize_t n;
    do { n = recvmsg(socket_fd, &msg, 0); }
    while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof(*transfer) || transfer->token != 'G' ||
        (msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC))) {
        errno = EPROTO;
        return -1;
    }
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg;
         cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
            cmsg->cmsg_len >= CMSG_LEN(2 * sizeof(int))) {
            int fds[2];
            memcpy(fds, CMSG_DATA(cmsg), sizeof(fds));
            *link_fd = fds[0];
            *prog_fd = fds[1];
            return 0;
        }
    }
    errno = ENOMSG;
    return -1;
}

struct zh_bpf_thread_attempt {
    int map_create_rc;
    int map_create_errno;
};

static void *zh_nonowner_thread_attempt(void *opaque)
{
    struct zh_bpf_thread_attempt *result = opaque;
    union bpf_attr create = {};
    create.map_type = BPF_MAP_TYPE_HASH;
    create.key_size = sizeof(uint32_t);
    create.value_size = sizeof(uint32_t);
    create.max_entries = 2;
    errno = 0;
    result->map_create_rc = zh_bpf(BPF_MAP_CREATE, &create);
    result->map_create_errno = errno;
    if (result->map_create_rc >= 0)
        close(result->map_create_rc);
    return NULL;
}

static int zh_test_bpf_command_custody(uint32_t bpf_hook_btf_id)
{
    int owner_map_fd = zh_create_owner_pid_tgid_map();
    int data_map_fd = zh_create_bpf_custody_data_map();
    if (owner_map_fd < 0 || data_map_fd < 0) {
        fprintf(stderr, "create BPF custody fixture maps: %s\\n", strerror(errno));
        if (owner_map_fd >= 0) close(owner_map_fd);
        if (data_map_fd >= 0) close(data_map_fd);
        return -1;
    }
    uint32_t key = 0;
    uint64_t owner_pid_tgid = ((uint64_t)(uint32_t)getpid() << 32) |
                              (uint32_t)syscall(SYS_gettid);
    uint32_t data_key = 7;
    uint32_t data_value = UINT32_C(0x51a7c0de);
    union bpf_attr update = {};
    update.map_fd = (uint32_t)owner_map_fd;
    update.key = (uint64_t)(uintptr_t)&key;
    update.value = (uint64_t)(uintptr_t)&owner_pid_tgid;
    update.flags = BPF_ANY;
    if (zh_bpf(BPF_MAP_UPDATE_ELEM, &update) != 0) {
        fprintf(stderr, "seed BPF custody owner pid_tgid: %s\\n", strerror(errno));
        close(owner_map_fd); close(data_map_fd); return -1;
    }
    update.map_fd = (uint32_t)data_map_fd;
    update.key = (uint64_t)(uintptr_t)&data_key;
    update.value = (uint64_t)(uintptr_t)&data_value;
    if (zh_bpf(BPF_MAP_UPDATE_ELEM, &update) != 0) {
        fprintf(stderr, "seed writable BPF custody data map: %s\\n", strerror(errno));
        close(owner_map_fd); close(data_map_fd); return -1;
    }
    if (zh_bpf(BPF_MAP_FREEZE, &(union bpf_attr){.map_fd = (uint32_t)owner_map_fd}) != 0) {
        fprintf(stderr, "freeze BPF custody owner map: %s\\n", strerror(errno));
        close(owner_map_fd); close(data_map_fd); return -1;
    }

    /* This holder exists before the BPF command guard is loaded/attached and
     * already owns the owner/data map FDs that will remain open after arm. */
    int sockets[2] = {-1, -1};
    int result_pipe[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) != 0 ||
        pipe(result_pipe) != 0) {
        fprintf(stderr, "create pre-existing BPF custody holder channels: %s\\n", strerror(errno));
        if (sockets[0] >= 0) close(sockets[0]);
        if (sockets[1] >= 0) close(sockets[1]);
        if (result_pipe[0] >= 0) close(result_pipe[0]);
        if (result_pipe[1] >= 0) close(result_pipe[1]);
        close(owner_map_fd); close(data_map_fd); return -1;
    }
    pid_t preexisting = fork();
    if (preexisting < 0) {
        fprintf(stderr, "fork pre-existing BPF FD holder: %s\\n", strerror(errno));
        close(sockets[0]); close(sockets[1]);
        close(result_pipe[0]); close(result_pipe[1]);
        close(owner_map_fd); close(data_map_fd); return -1;
    }
    if (preexisting == 0) {
        close(sockets[0]);
        close(result_pipe[0]);
        int inherited_link_fd = -1;
        int inherited_prog_fd = -1;
        int pidfd_map_copy = -1;
        int pidfd_link_copy = -1;
        int pidfd_prog_copy = -1;
        struct zh_bpf_fd_transfer transfer = {};
        struct zh_bpf_custody_child_result result = {};
        if (zh_recv_bpf_custody_fds(sockets[1], &transfer, &inherited_link_fd,
                                    &inherited_prog_fd) != 0) {
            result.lookup_rc = -1; result.lookup_errno = errno;
        } else {
            int owner_pidfd = (int)syscall(SYS_pidfd_open, transfer.owner_pid, 0);
            result.owner_pidfd_rc = owner_pidfd;
            result.owner_pidfd_errno = errno;
            if (owner_pidfd >= 0) {
                errno = 0;
                pidfd_map_copy = (int)syscall(SYS_pidfd_getfd, owner_pidfd,
                                              transfer.owner_data_map_fd, 0);
                result.pidfd_getfd_map_rc = pidfd_map_copy;
                result.pidfd_getfd_map_errno = errno;
                errno = 0;
                pidfd_link_copy = (int)syscall(SYS_pidfd_getfd, owner_pidfd,
                                               transfer.owner_link_fd, 0);
                result.pidfd_getfd_link_rc = pidfd_link_copy;
                result.pidfd_getfd_link_errno = errno;
                errno = 0;
                pidfd_prog_copy = (int)syscall(SYS_pidfd_getfd, owner_pidfd,
                                               transfer.owner_prog_fd, 0);
                result.pidfd_getfd_prog_rc = pidfd_prog_copy;
                result.pidfd_getfd_prog_errno = errno;
            }
            char proc_path[128];
            snprintf(proc_path, sizeof(proc_path), "/proc/%ld/fd/%d",
                     (long)transfer.owner_pid, transfer.owner_link_fd);
            errno = 0;
            ssize_t proc_read = readlink(proc_path, result.proc_link_target,
                                         sizeof(result.proc_link_target) - 1);
            result.proc_link_readlink_rc = (int)proc_read;
            result.proc_link_readlink_errno = errno;
            if (proc_read >= 0)
                result.proc_link_target[proc_read] = '\0';
            errno = 0;
            result.proc_link_open_rc = open(proc_path, O_RDONLY | O_CLOEXEC);
            result.proc_link_open_errno = errno;
            if (result.proc_link_open_rc >= 0) {
                close(result.proc_link_open_rc);
                result.proc_link_open_rc = 0;
            }
            if (owner_pidfd >= 0) close(owner_pidfd);

            uint32_t looked_up = 0;
            union bpf_attr lookup = {};
            lookup.map_fd = (uint32_t)(pidfd_map_copy >= 0 ? pidfd_map_copy : data_map_fd);
            lookup.key = (uint64_t)(uintptr_t)&data_key;
            lookup.value = (uint64_t)(uintptr_t)&looked_up;
            errno = 0;
            result.lookup_rc = zh_bpf(BPF_MAP_LOOKUP_ELEM, &lookup);
            result.lookup_errno = errno;
            result.lookup_value = looked_up;

            uint32_t forbidden_value = UINT32_C(0xdeadbeef);
            union bpf_attr child_update = {};
            child_update.map_fd = (uint32_t)(pidfd_map_copy >= 0 ? pidfd_map_copy : data_map_fd);
            child_update.key = (uint64_t)(uintptr_t)&data_key;
            child_update.value = (uint64_t)(uintptr_t)&forbidden_value;
            child_update.flags = BPF_ANY;
            errno = 0;
            result.update_rc = zh_bpf(BPF_MAP_UPDATE_ELEM, &child_update);
            result.update_errno = errno;

            union bpf_attr child_delete = {};
            child_delete.map_fd = (uint32_t)(pidfd_map_copy >= 0 ? pidfd_map_copy : data_map_fd);
            child_delete.key = (uint64_t)(uintptr_t)&data_key;
            errno = 0;
            result.delete_rc = zh_bpf(BPF_MAP_DELETE_ELEM, &child_delete);
            result.delete_errno = errno;

            union bpf_attr child_create = {};
            child_create.map_type = BPF_MAP_TYPE_HASH;
            child_create.key_size = sizeof(uint32_t);
            child_create.value_size = sizeof(uint32_t);
            child_create.max_entries = 2;
            errno = 0;
            result.map_create_rc = zh_bpf(BPF_MAP_CREATE, &child_create);
            result.map_create_errno = errno;
            if (result.map_create_rc >= 0) close(result.map_create_rc);

            struct bpf_insn child_prog[] = {
                { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = 0 },
                { .code = BPF_JMP | BPF_EXIT },
            };
            static const char child_license[] = "GPL";
            union bpf_attr child_load = {};
            child_load.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
            child_load.insn_cnt = (uint32_t)(sizeof(child_prog) / sizeof(child_prog[0]));
            child_load.insns = (uint64_t)(uintptr_t)child_prog;
            child_load.license = (uint64_t)(uintptr_t)child_license;
            errno = 0;
            result.prog_load_rc = zh_bpf(BPF_PROG_LOAD, &child_load);
            result.prog_load_errno = errno;
            if (result.prog_load_rc >= 0) close(result.prog_load_rc);

            union bpf_attr child_link_create = {};
            child_link_create.link_create.prog_fd = (uint32_t)(pidfd_prog_copy >= 0 ? pidfd_prog_copy : inherited_prog_fd);
            child_link_create.link_create.target_fd = 0;
            child_link_create.link_create.attach_type = BPF_LSM_MAC;
            child_link_create.link_create.target_btf_id = bpf_hook_btf_id;
            errno = 0;
            result.link_create_rc = zh_bpf(BPF_LINK_CREATE, &child_link_create);
            result.link_create_errno = errno;
            if (result.link_create_rc >= 0) close(result.link_create_rc);

            union bpf_attr child_link_update = {};
            child_link_update.link_update.link_fd = (uint32_t)(pidfd_link_copy >= 0 ? pidfd_link_copy : inherited_link_fd);
            child_link_update.link_update.new_prog_fd = (uint32_t)(pidfd_prog_copy >= 0 ? pidfd_prog_copy : inherited_prog_fd);
            errno = 0;
            result.link_update_rc = zh_bpf(BPF_LINK_UPDATE, &child_link_update);
            result.link_update_errno = errno;

            union bpf_attr child_link_detach = {};
            child_link_detach.link_detach.link_fd = (uint32_t)(pidfd_link_copy >= 0 ? pidfd_link_copy : inherited_link_fd);
            errno = 0;
            result.link_detach_rc = zh_bpf(BPF_LINK_DETACH, &child_link_detach);
            result.link_detach_errno = errno;

            static const char pin_path[] = "/sys/fs/bpf/zh015-nonowner-pin";
            union bpf_attr child_pin = {};
            child_pin.pathname = (uint64_t)(uintptr_t)pin_path;
            child_pin.bpf_fd = (uint32_t)data_map_fd;
            errno = 0;
            result.obj_pin_rc = zh_bpf(BPF_OBJ_PIN, &child_pin);
            result.obj_pin_errno = errno;

            static const char get_path[] = "/sys/kernel/btf/vmlinux";
            union bpf_attr child_get = {};
            child_get.pathname = (uint64_t)(uintptr_t)get_path;
            errno = 0;
            result.obj_get_rc = zh_bpf(BPF_OBJ_GET, &child_get);
            result.obj_get_errno = errno;
            if (result.obj_get_rc >= 0) close(result.obj_get_rc);

            union bpf_attr child_btf_load = {};
            errno = 0;
            result.btf_load_rc = zh_bpf(BPF_BTF_LOAD, &child_btf_load);
            result.btf_load_errno = errno;
            if (result.btf_load_rc >= 0) close(result.btf_load_rc);

            uint32_t next_key = 0;
            union bpf_attr child_next_key = {};
            child_next_key.map_fd = (uint32_t)data_map_fd;
            child_next_key.key = (uint64_t)(uintptr_t)&data_key;
            child_next_key.next_key = (uint64_t)(uintptr_t)&next_key;
            errno = 0;
            result.map_next_key_rc = zh_bpf(BPF_MAP_GET_NEXT_KEY, &child_next_key);
            result.map_next_key_errno = errno;

            union bpf_attr child_map_by_id = {};
            child_map_by_id.map_id = 1;
            errno = 0;
            result.map_get_fd_by_id_rc = zh_bpf(BPF_MAP_GET_FD_BY_ID, &child_map_by_id);
            result.map_get_fd_by_id_errno = errno;
            if (result.map_get_fd_by_id_rc >= 0) close(result.map_get_fd_by_id_rc);

            for (size_t i = 0;
                 i < sizeof(zh_bpf_command_cases) / sizeof(zh_bpf_command_cases[0]);
                 i++) {
                union bpf_attr empty_attr = {};
                errno = 0;
                int command_rc = zh_bpf(zh_bpf_command_cases[i].command,
                                        &empty_attr);
                int command_errno = errno;
                if (command_rc >= 0 || command_errno != EPERM) {
                    result.command_matrix_failure_command =
                        (uint32_t)zh_bpf_command_cases[i].command;
                    result.command_matrix_failure_rc = command_rc;
                    result.command_matrix_failure_errno = command_errno;
                    break;
                }
                result.command_matrix_passed++;
            }
        }
        if (inherited_link_fd >= 0) close(inherited_link_fd);
        if (inherited_prog_fd >= 0) close(inherited_prog_fd);
        if (pidfd_map_copy >= 0) close(pidfd_map_copy);
        if (pidfd_link_copy >= 0) close(pidfd_link_copy);
        if (pidfd_prog_copy >= 0) close(pidfd_prog_copy);
        ssize_t wrote = write(result_pipe[1], &result, sizeof(result));
        close(result_pipe[1]); close(sockets[1]);
        close(owner_map_fd); close(data_map_fd);
        _exit(wrote == (ssize_t)sizeof(result) ? 0 : 1);
    }

    close(sockets[1]);
    close(result_pipe[1]);
    int guard_prog_fd = zh_load_bpf_command_guard(owner_map_fd, bpf_hook_btf_id);
    if (guard_prog_fd < 0) {
        kill(preexisting, SIGKILL); waitpid(preexisting, NULL, 0);
        close(sockets[0]); close(result_pipe[0]); close(owner_map_fd); close(data_map_fd);
        return -1;
    }
    int guard_link_fd = zh_attach_lsm(guard_prog_fd);
    if (guard_link_fd < 0) {
        fprintf(stderr, "attach BPF command guard: %s\\n", strerror(errno));
        close(guard_prog_fd); kill(preexisting, SIGKILL); waitpid(preexisting, NULL, 0);
        close(sockets[0]); close(result_pipe[0]); close(owner_map_fd); close(data_map_fd);
        return -1;
    }

    /* Owner controls stay live after attach: create map, load a program,
     * update the test map and create a second link. */
    int owner_created_map = zh_create_plain_array_map();
    if (owner_created_map < 0) {
        fprintf(stderr, "owner BPF_MAP_CREATE denied unexpectedly: %s\\n", strerror(errno));
        goto fail;
    }
    close(owner_created_map);
    struct bpf_insn owner_prog[] = {
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = 0 },
        { .code = BPF_JMP | BPF_EXIT },
    };
    static const char owner_license[] = "GPL";
    union bpf_attr owner_load = {};
    owner_load.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
    owner_load.insn_cnt = (uint32_t)(sizeof(owner_prog) / sizeof(owner_prog[0]));
    owner_load.insns = (uint64_t)(uintptr_t)owner_prog;
    owner_load.license = (uint64_t)(uintptr_t)owner_license;
    int owner_loaded_prog = zh_bpf(BPF_PROG_LOAD, &owner_load);
    if (owner_loaded_prog < 0) {
        fprintf(stderr, "owner BPF_PROG_LOAD positive control failed: %s\\n", strerror(errno));
        goto fail;
    }
    close(owner_loaded_prog);
    uint32_t owner_update_value = UINT32_C(0x0a11ce55);
    update.map_fd = (uint32_t)data_map_fd;
    update.key = (uint64_t)(uintptr_t)&data_key;
    update.value = (uint64_t)(uintptr_t)&owner_update_value;
    if (zh_bpf(BPF_MAP_UPDATE_ELEM, &update) != 0) {
        fprintf(stderr, "owner BPF_MAP_UPDATE_ELEM positive control failed: %s\\n", strerror(errno));
        goto fail;
    }
    int owner_link_prog = zh_load_allow_bpf_lsm_program(bpf_hook_btf_id);
    int owner_link = owner_link_prog >= 0 ? zh_attach_lsm(owner_link_prog) : -1;
    if (owner_link_prog < 0 || owner_link < 0) {
        fprintf(stderr, "owner BPF_LINK_CREATE positive control failed: %s\\n", strerror(errno));
        if (owner_link >= 0) close(owner_link);
        if (owner_link_prog >= 0) close(owner_link_prog);
        goto fail;
    }
    puts("PASS: owner positive controls created a map, loaded a program, updated map state and created a link while guard was attached");
    close(owner_link); close(owner_link_prog);
    struct zh_bpf_thread_attempt thread_attempt = {};
    pthread_t nonowner_thread;
    int thread_rc = pthread_create(&nonowner_thread, NULL,
                                   zh_nonowner_thread_attempt, &thread_attempt);
    if (thread_rc != 0) {
        fprintf(stderr, "create sibling thread for BPF custody test: %s\n", strerror(thread_rc));
        goto fail;
    }
    int thread_join_rc = pthread_join(nonowner_thread, NULL);
    if (thread_join_rc != 0 || thread_attempt.map_create_rc >= 0 ||
        thread_attempt.map_create_errno != EPERM) {
        fprintf(stderr, "sibling thread did not have separate BPF authority: join=%d create=%d errno=%d\n",
                thread_join_rc, thread_attempt.map_create_rc,
                thread_attempt.map_create_errno);
        goto fail;
    }
    puts("PASS: sibling thread sharing owner TGID was denied BPF_MAP_CREATE by exact pid_tgid binding");

    if (zh_send_bpf_custody_fds(sockets[0], getpid(), guard_link_fd,
                                guard_prog_fd, data_map_fd) != 0) {
        fprintf(stderr, "transfer guard FDs to pre-existing holder: %s\\n", strerror(errno));
        goto fail;
    }
    struct zh_bpf_custody_child_result child_result = {};
    int read_rc = zh_read_exact(result_pipe[0], &child_result, sizeof(child_result));
    close(result_pipe[0]);
    result_pipe[0] = -1;
    int status = 0;
    while (waitpid(preexisting, &status, 0) < 0 && errno == EINTR) {}
    preexisting = -1;
    int ok = read_rc == 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
        child_result.owner_pidfd_rc >= 0 &&
        (child_result.pidfd_getfd_map_rc >= 0 || child_result.pidfd_getfd_map_errno == EPERM) &&
        (child_result.pidfd_getfd_link_rc >= 0 || child_result.pidfd_getfd_link_errno == EPERM) &&
        (child_result.pidfd_getfd_prog_rc >= 0 || child_result.pidfd_getfd_prog_errno == EPERM) &&
        child_result.proc_link_readlink_rc >= 0 &&
        child_result.lookup_rc < 0 && child_result.lookup_errno == EPERM &&
        child_result.update_rc < 0 && child_result.update_errno == EPERM &&
        child_result.delete_rc < 0 && child_result.delete_errno == EPERM &&
        child_result.map_create_rc < 0 && child_result.map_create_errno == EPERM &&
        child_result.prog_load_rc < 0 && child_result.prog_load_errno == EPERM &&
        child_result.link_create_rc < 0 && child_result.link_create_errno == EPERM &&
        child_result.link_update_rc < 0 && child_result.link_update_errno == EPERM &&
        child_result.link_detach_rc < 0 && child_result.link_detach_errno == EPERM &&
        child_result.obj_pin_rc < 0 && child_result.obj_pin_errno == EPERM &&
        child_result.obj_get_rc < 0 && child_result.obj_get_errno == EPERM &&
        child_result.btf_load_rc < 0 && child_result.btf_load_errno == EPERM &&
        child_result.map_next_key_rc < 0 && child_result.map_next_key_errno == EPERM &&
        child_result.map_get_fd_by_id_rc < 0 && child_result.map_get_fd_by_id_errno == EPERM &&
        child_result.command_matrix_passed ==
            sizeof(zh_bpf_command_cases) / sizeof(zh_bpf_command_cases[0]);
    if (!ok) {
        fprintf(stderr, "pre-existing BPF custody matrix failed: lookup=%d/%d update=%d/%d delete=%d/%d map_create=%d/%d prog_load=%d/%d link_create=%d/%d link_update=%d/%d link_detach=%d/%d status=%d\\n",
            child_result.lookup_rc, child_result.lookup_errno,
            child_result.update_rc, child_result.update_errno,
            child_result.delete_rc, child_result.delete_errno,
            child_result.map_create_rc, child_result.map_create_errno,
            child_result.prog_load_rc, child_result.prog_load_errno,
            child_result.link_create_rc, child_result.link_create_errno,
            child_result.link_update_rc, child_result.link_update_errno,
            child_result.link_detach_rc, child_result.link_detach_errno, status);
        fprintf(stderr, "remaining: pin=%d/%d get=%d/%d btf=%d/%d nextkey=%d/%d mapid=%d/%d\\n",
            child_result.obj_pin_rc, child_result.obj_pin_errno,
            child_result.obj_get_rc, child_result.obj_get_errno,
            child_result.btf_load_rc, child_result.btf_load_errno,
            child_result.map_next_key_rc, child_result.map_next_key_errno,
            child_result.map_get_fd_by_id_rc, child_result.map_get_fd_by_id_errno);
        fprintf(stderr, "all-command matrix: passed=%u expected=%zu failed_cmd=%u rc=%d errno=%d\\n",
            child_result.command_matrix_passed,
            sizeof(zh_bpf_command_cases) / sizeof(zh_bpf_command_cases[0]),
            child_result.command_matrix_failure_command,
            child_result.command_matrix_failure_rc,
            child_result.command_matrix_failure_errno);
        goto fail;
    }
    uint32_t final_value = 0;
    union bpf_attr final_lookup = {};
    final_lookup.map_fd = (uint32_t)data_map_fd;
    final_lookup.key = (uint64_t)(uintptr_t)&data_key;
    final_lookup.value = (uint64_t)(uintptr_t)&final_value;
    if (zh_bpf(BPF_MAP_LOOKUP_ELEM, &final_lookup) != 0 ||
        final_value != owner_update_value) {
        fprintf(stderr, "pre-existing non-owner changed owner-updated map despite guard\\n");
        goto fail;
    }
    printf("BPF FD discovery: pidfd_getfd(map/link/prog)=%d/%d/%d errno=%d/%d/%d; proc readlink=%d target=%s; proc open=%d errno=%d\n",
           child_result.pidfd_getfd_map_rc, child_result.pidfd_getfd_link_rc,
           child_result.pidfd_getfd_prog_rc, child_result.pidfd_getfd_map_errno,
           child_result.pidfd_getfd_link_errno, child_result.pidfd_getfd_prog_errno,
           child_result.proc_link_readlink_rc, child_result.proc_link_target,
           child_result.proc_link_open_rc, child_result.proc_link_open_errno);
    printf("PASS: candidate guard denied every one of %zu distinct UAPI enum bpf_cmd values to the pre-existing non-owner\\n",
           sizeof(zh_bpf_command_cases) / sizeof(zh_bpf_command_cases[0]));
    puts("PASS: process holding map FDs before guard attach remained denied after arm; guard link/program FDs transferred with SCM_RIGHTS were also denied");
    puts("PASS: pre-existing holder could not change the owner-updated map value");
    close(guard_link_fd); close(guard_prog_fd);
    close(sockets[0]); close(owner_map_fd); close(data_map_fd);
    return 0;

fail:
    if (preexisting > 0) { kill(preexisting, SIGKILL); waitpid(preexisting, NULL, 0); }
    close(sockets[0]); close(result_pipe[0]);
    close(guard_link_fd); close(guard_prog_fd);
    close(owner_map_fd); close(data_map_fd);
    return -1;
}

static int zh_load_group_typed_task_alloc_program(int task_map_fd,
                                                   int group_map_fd,
                                                   uint32_t hook_btf_id)
{
    struct bpf_insn insns[160] = {};
    int n = 0;
    int deny_jumps[12], deny_n = 0;
    int budget_zero_jumps[8], budget_zero_n = 0;
    int child_jumps[8], child_n = 0;
    int no_record_jump = -1;
    int alloc_fail_jump = -1;
#define EMIT_INSN(...) do { insns[n++] = __VA_ARGS__; } while (0)
#define EMIT_DENY_JUMP(...) do { deny_jumps[deny_n++] = n; EMIT_INSN(__VA_ARGS__); } while (0)
#define EMIT_ZERO_JUMP(...) do { budget_zero_jumps[budget_zero_n++] = n; EMIT_INSN(__VA_ARGS__); } while (0)
#define EMIT_CHILD_JUMP(...) do { child_jumps[child_n++] = n; EMIT_INSN(__VA_ARGS__); } while (0)
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_X,
        .dst_reg = BPF_REG_8, .src_reg = BPF_REG_1 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_DW,
        .dst_reg = BPF_REG_7, .src_reg = BPF_REG_8, .off = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_JMP | BPF_CALL,
        .imm = BPF_FUNC_get_current_task_btf });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_X,
        .dst_reg = BPF_REG_2, .src_reg = BPF_REG_0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_LD | BPF_DW | BPF_IMM,
        .dst_reg = BPF_REG_1, .src_reg = BPF_PSEUDO_MAP_FD, .imm = task_map_fd });
    EMIT_INSN((struct bpf_insn){ .code = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_K,
        .dst_reg = BPF_REG_3, .imm = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_K,
        .dst_reg = BPF_REG_4, .imm = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_JMP | BPF_CALL,
        .imm = BPF_FUNC_task_storage_get });
    no_record_jump = n;
    EMIT_INSN((struct bpf_insn){ .code = BPF_JMP | BPF_JEQ | BPF_K,
        .dst_reg = BPF_REG_0, .off = 0, .imm = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_X,
        .dst_reg = BPF_REG_6, .src_reg = BPF_REG_0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_DW,
        .dst_reg = BPF_REG_0, .src_reg = BPF_REG_6, .off = 0 });
    EMIT_DENY_JUMP((struct bpf_insn){ .code = BPF_JMP | BPF_JEQ | BPF_K,
        .dst_reg = BPF_REG_0, .off = 0, .imm = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_DW,
        .dst_reg = BPF_REG_0, .src_reg = BPF_REG_6, .off = 8 });
    EMIT_DENY_JUMP((struct bpf_insn){ .code = BPF_JMP | BPF_JEQ | BPF_K,
        .dst_reg = BPF_REG_0, .off = 0, .imm = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_W,
        .dst_reg = BPF_REG_0, .src_reg = BPF_REG_6, .off = 28 });
    EMIT_DENY_JUMP((struct bpf_insn){ .code = BPF_JMP | BPF_JEQ | BPF_K,
        .dst_reg = BPF_REG_0, .off = 0, .imm = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_W,
        .dst_reg = BPF_REG_0, .src_reg = BPF_REG_6, .off = 16 });
    EMIT_DENY_JUMP((struct bpf_insn){ .code = BPF_JMP | BPF_JNE | BPF_K,
        .dst_reg = BPF_REG_0, .off = 0, .imm = ZH_ROLE_SUPERVISOR });
    EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_W,
        .dst_reg = BPF_REG_0, .src_reg = BPF_REG_6, .off = 20 });
    EMIT_DENY_JUMP((struct bpf_insn){ .code = BPF_JMP | BPF_JNE | BPF_K,
        .dst_reg = BPF_REG_0, .off = 0, .imm = ZH_LIFECYCLE_ACTIVE });
    /* Use the group ID as the shared HASH-map key. */
    EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_DW,
        .dst_reg = BPF_REG_0, .src_reg = BPF_REG_6, .off = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_STX | BPF_MEM | BPF_DW,
        .dst_reg = BPF_REG_10, .src_reg = BPF_REG_0, .off = -48 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_LD | BPF_DW | BPF_IMM,
        .dst_reg = BPF_REG_1, .src_reg = BPF_PSEUDO_MAP_FD, .imm = group_map_fd });
    EMIT_INSN((struct bpf_insn){ .code = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_X,
        .dst_reg = BPF_REG_2, .src_reg = BPF_REG_10 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_ADD | BPF_K,
        .dst_reg = BPF_REG_2, .imm = -48 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_JMP | BPF_CALL,
        .imm = BPF_FUNC_map_lookup_elem });
    EMIT_DENY_JUMP((struct bpf_insn){ .code = BPF_JMP | BPF_JEQ | BPF_K,
        .dst_reg = BPF_REG_0, .off = 0, .imm = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_X,
        .dst_reg = BPF_REG_5, .src_reg = BPF_REG_0 });
    /* Bind task identity to the authoritative group record before spend. */
    EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_DW,
        .dst_reg = BPF_REG_0, .src_reg = BPF_REG_6, .off = 8 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_DW,
        .dst_reg = BPF_REG_1, .src_reg = BPF_REG_5, .off = 0 });
    EMIT_DENY_JUMP((struct bpf_insn){ .code = BPF_JMP | BPF_JNE | BPF_X,
        .dst_reg = BPF_REG_0, .src_reg = BPF_REG_1, .off = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_W,
        .dst_reg = BPF_REG_0, .src_reg = BPF_REG_6, .off = 28 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_W,
        .dst_reg = BPF_REG_1, .src_reg = BPF_REG_5, .off = 8 });
    EMIT_DENY_JUMP((struct bpf_insn){ .code = BPF_JMP | BPF_JNE | BPF_X,
        .dst_reg = BPF_REG_0, .src_reg = BPF_REG_1, .off = 0 });
    /* Shared counter: bounded compare/exchange retries. Eight unrolled
     * attempts reduce false denials under a modest supervisor fan-in while
     * preserving a strict verifier-bounded upper bound. */
    for (int attempt = 0; attempt < 8; attempt++) {
        EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_W,
            .dst_reg = BPF_REG_0, .src_reg = BPF_REG_5, .off = 12 });
        EMIT_ZERO_JUMP((struct bpf_insn){ .code = BPF_JMP | BPF_JEQ | BPF_K,
            .dst_reg = BPF_REG_0, .off = 0, .imm = 0 });
        EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_X,
            .dst_reg = BPF_REG_2, .src_reg = BPF_REG_0 });
        EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_X,
            .dst_reg = BPF_REG_1, .src_reg = BPF_REG_0 });
        EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_ADD | BPF_K,
            .dst_reg = BPF_REG_1, .imm = -1 });
        EMIT_INSN((struct bpf_insn){ .code = BPF_STX | BPF_ATOMIC | BPF_W,
            .dst_reg = BPF_REG_5, .src_reg = BPF_REG_1,
            .off = 12, .imm = BPF_CMPXCHG });
        EMIT_CHILD_JUMP((struct bpf_insn){ .code = BPF_JMP | BPF_JEQ | BPF_X,
            .dst_reg = BPF_REG_0, .src_reg = BPF_REG_2, .off = 0 });
    }
    int retry_exhausted_jump = n;
    EMIT_INSN((struct bpf_insn){ .code = BPF_JMP | BPF_JA, .off = 0 });
    int child_label = n;
    /* Write complete child task record before task_alloc returns. */
    EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_DW,
        .dst_reg = BPF_REG_0, .src_reg = BPF_REG_6, .off = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_STX | BPF_MEM | BPF_DW,
        .dst_reg = BPF_REG_10, .src_reg = BPF_REG_0, .off = -32 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_DW,
        .dst_reg = BPF_REG_0, .src_reg = BPF_REG_6, .off = 8 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_STX | BPF_MEM | BPF_DW,
        .dst_reg = BPF_REG_10, .src_reg = BPF_REG_0, .off = -24 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ST | BPF_MEM | BPF_W,
        .dst_reg = BPF_REG_10, .off = -16, .imm = ZH_ROLE_WORKLOAD });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ST | BPF_MEM | BPF_W,
        .dst_reg = BPF_REG_10, .off = -12, .imm = ZH_LIFECYCLE_ACTIVE });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ST | BPF_MEM | BPF_W,
        .dst_reg = BPF_REG_10, .off = -8, .imm = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_LDX | BPF_MEM | BPF_W,
        .dst_reg = BPF_REG_0, .src_reg = BPF_REG_6, .off = 28 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_STX | BPF_MEM | BPF_W,
        .dst_reg = BPF_REG_10, .src_reg = BPF_REG_0, .off = -4 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_LD | BPF_DW | BPF_IMM,
        .dst_reg = BPF_REG_1, .src_reg = BPF_PSEUDO_MAP_FD, .imm = task_map_fd });
    EMIT_INSN((struct bpf_insn){ .code = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_X,
        .dst_reg = BPF_REG_2, .src_reg = BPF_REG_7 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_X,
        .dst_reg = BPF_REG_3, .src_reg = BPF_REG_10 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_ADD | BPF_K,
        .dst_reg = BPF_REG_3, .imm = -32 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_K,
        .dst_reg = BPF_REG_4, .imm = BPF_LOCAL_STORAGE_GET_F_CREATE });
    EMIT_INSN((struct bpf_insn){ .code = BPF_JMP | BPF_CALL,
        .imm = BPF_FUNC_task_storage_get });
    alloc_fail_jump = n;
    EMIT_INSN((struct bpf_insn){ .code = BPF_JMP | BPF_JEQ | BPF_K,
        .dst_reg = BPF_REG_0, .off = 0, .imm = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_K,
        .dst_reg = BPF_REG_0, .imm = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_JMP | BPF_EXIT });
    int alloc_fail_label = n;
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_K,
        .dst_reg = BPF_REG_0, .imm = -ENOMEM });
    EMIT_INSN((struct bpf_insn){ .code = BPF_JMP | BPF_EXIT });
    int deny_label = n;
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_K,
        .dst_reg = BPF_REG_0, .imm = -EPERM });
    EMIT_INSN((struct bpf_insn){ .code = BPF_JMP | BPF_EXIT });
    int untracked_label = n;
    EMIT_INSN((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_K,
        .dst_reg = BPF_REG_0, .imm = 0 });
    EMIT_INSN((struct bpf_insn){ .code = BPF_JMP | BPF_EXIT });
#undef EMIT_CHILD_JUMP
#undef EMIT_ZERO_JUMP
#undef EMIT_DENY_JUMP
#undef EMIT_INSN
    insns[no_record_jump].off = (int16_t)(untracked_label - no_record_jump - 1);
    for (int i = 0; i < deny_n; i++)
        insns[deny_jumps[i]].off = (int16_t)(deny_label - deny_jumps[i] - 1);
    for (int i = 0; i < budget_zero_n; i++)
        insns[budget_zero_jumps[i]].off = (int16_t)(deny_label - budget_zero_jumps[i] - 1);
    for (int i = 0; i < child_n; i++)
        insns[child_jumps[i]].off = (int16_t)(child_label - child_jumps[i] - 1);
    insns[retry_exhausted_jump].off = (int16_t)(deny_label - retry_exhausted_jump - 1);
    insns[alloc_fail_jump].off = (int16_t)(alloc_fail_label - alloc_fail_jump - 1);
    if (n > (int)(sizeof(insns) / sizeof(insns[0]))) {
        errno = E2BIG;
        return -1;
    }
    static char log[ZH_BPF_LOG_SIZE];
    static const char license[] = "GPL";
    union bpf_attr attr = {};
    attr.prog_type = BPF_PROG_TYPE_LSM;
    attr.insn_cnt = (uint32_t)n;
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.log_buf = (uint64_t)(uintptr_t)log;
    attr.log_size = sizeof(log);
    attr.log_level = 1;
    memcpy(attr.prog_name, "zh015_grp_adm", sizeof("zh015_grp_adm"));
    attr.expected_attach_type = BPF_LSM_MAC;
    attr.prog_flags = BPF_F_SLEEPABLE;
    attr.attach_btf_id = hook_btf_id;
    int fd = zh_bpf(BPF_PROG_LOAD, &attr);
    if (fd < 0)
        fprintf(stderr, "group-budget BPF_PROG_LOAD failed: %s\\nVerifier log:\\n%s\\n",
                strerror(errno), log);
    else
        puts("PASS: shared-group-budget task_alloc program passed verifier");
    return fd;
}

static int zh_load_typed_task_alloc_program(int map_fd, uint32_t hook_btf_id)
{
    struct bpf_insn insns[] = {
        /* Save context and the new child task_struct pointer. */
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_8,
          .src_reg = BPF_REG_1 },
        { .code = BPF_LDX | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_7,
          .src_reg = BPF_REG_8, .off = 0 },
        /* Find the current task's typed record. */
        { .code = BPF_JMP | BPF_CALL, .imm = BPF_FUNC_get_current_task_btf },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_2,
          .src_reg = BPF_REG_0 },
        { .code = BPF_LD | BPF_DW | BPF_IMM, .dst_reg = BPF_REG_1,
          .src_reg = BPF_PSEUDO_MAP_FD, .imm = map_fd },
        { .code = 0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_3,
          .imm = 0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_4,
          .imm = 0 },
        { .code = BPF_JMP | BPF_CALL, .imm = BPF_FUNC_task_storage_get },
        { .code = BPF_JMP | BPF_JEQ | BPF_K, .dst_reg = BPF_REG_0,
          .off = 56, .imm = 0 }, /* no record -> allow */
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_6,
          .src_reg = BPF_REG_0 },
        /* Reject missing identity before interpreting role or permit. */
        { .code = BPF_LDX | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_6, .off = 0 },
        { .code = BPF_JMP | BPF_JEQ | BPF_K, .dst_reg = BPF_REG_0,
          .off = 51, .imm = 0 },
        { .code = BPF_LDX | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_6, .off = 8 },
        { .code = BPF_JMP | BPF_JEQ | BPF_K, .dst_reg = BPF_REG_0,
          .off = 49, .imm = 0 },
        { .code = BPF_LDX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_6, .off = 28 },
        { .code = BPF_JMP | BPF_JEQ | BPF_K, .dst_reg = BPF_REG_0,
          .off = 47, .imm = 0 },
        /* Only an active supervisor may consume a spawn budget. */
        { .code = BPF_LDX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_6, .off = 16 },
        { .code = BPF_JMP | BPF_JNE | BPF_K, .dst_reg = BPF_REG_0,
          .off = 45, .imm = ZH_ROLE_SUPERVISOR },
        { .code = BPF_LDX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_6, .off = 20 },
        { .code = BPF_JMP | BPF_JNE | BPF_K, .dst_reg = BPF_REG_0,
          .off = 43, .imm = ZH_LIFECYCLE_ACTIVE },
        /* spawn_permit is a bounded count. Three unrolled cmpxchg attempts
         * decrement one token; exhaustion or repeated contention denies. */
        { .code = BPF_LDX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_6, .off = 24 },
        { .code = BPF_JMP | BPF_JEQ | BPF_K, .dst_reg = BPF_REG_0,
          .off = 41, .imm = 0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_2,
          .src_reg = BPF_REG_0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_1,
          .src_reg = BPF_REG_0 },
        { .code = BPF_ALU64 | BPF_ADD | BPF_K, .dst_reg = BPF_REG_1,
          .imm = -1 },
        { .code = BPF_STX | BPF_ATOMIC | BPF_W, .dst_reg = BPF_REG_6,
          .src_reg = BPF_REG_1, .off = 24, .imm = BPF_CMPXCHG },
        { .code = BPF_JMP | BPF_JEQ | BPF_X, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_2, .off = 15 },
        { .code = BPF_LDX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_6, .off = 24 },
        { .code = BPF_JMP | BPF_JEQ | BPF_K, .dst_reg = BPF_REG_0,
          .off = 34, .imm = 0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_2,
          .src_reg = BPF_REG_0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_1,
          .src_reg = BPF_REG_0 },
        { .code = BPF_ALU64 | BPF_ADD | BPF_K, .dst_reg = BPF_REG_1,
          .imm = -1 },
        { .code = BPF_STX | BPF_ATOMIC | BPF_W, .dst_reg = BPF_REG_6,
          .src_reg = BPF_REG_1, .off = 24, .imm = BPF_CMPXCHG },
        { .code = BPF_JMP | BPF_JEQ | BPF_X, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_2, .off = 8 },
        { .code = BPF_LDX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_6, .off = 24 },
        { .code = BPF_JMP | BPF_JEQ | BPF_K, .dst_reg = BPF_REG_0,
          .off = 27, .imm = 0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_2,
          .src_reg = BPF_REG_0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_1,
          .src_reg = BPF_REG_0 },
        { .code = BPF_ALU64 | BPF_ADD | BPF_K, .dst_reg = BPF_REG_1,
          .imm = -1 },
        { .code = BPF_STX | BPF_ATOMIC | BPF_W, .dst_reg = BPF_REG_6,
          .src_reg = BPF_REG_1, .off = 24, .imm = BPF_CMPXCHG },
        { .code = BPF_JMP | BPF_JEQ | BPF_X, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_2, .off = 1 },
        { .code = BPF_JMP | BPF_JA, .off = 21 },
        /* Build child record on stack, inheriting immutable identity fields. */
        { .code = BPF_LDX | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_6, .off = 0 },
        { .code = BPF_STX | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_10,
          .src_reg = BPF_REG_0, .off = -32 },
        { .code = BPF_LDX | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_6, .off = 8 },
        { .code = BPF_STX | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_10,
          .src_reg = BPF_REG_0, .off = -24 },
        { .code = BPF_ST | BPF_MEM | BPF_W, .dst_reg = BPF_REG_10,
          .off = -16, .imm = ZH_ROLE_WORKLOAD },
        { .code = BPF_ST | BPF_MEM | BPF_W, .dst_reg = BPF_REG_10,
          .off = -12, .imm = ZH_LIFECYCLE_ACTIVE },
        { .code = BPF_ST | BPF_MEM | BPF_W, .dst_reg = BPF_REG_10,
          .off = -8, .imm = ZH_PERMIT_CONSUMED },
        { .code = BPF_LDX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_0,
          .src_reg = BPF_REG_6, .off = 28 },
        { .code = BPF_STX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_10,
          .src_reg = BPF_REG_0, .off = -4 },
        /* Attach the fully initialized record before task_alloc returns. */
        { .code = BPF_LD | BPF_DW | BPF_IMM, .dst_reg = BPF_REG_1,
          .src_reg = BPF_PSEUDO_MAP_FD, .imm = map_fd },
        { .code = 0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_2,
          .src_reg = BPF_REG_7 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_3,
          .src_reg = BPF_REG_10 },
        { .code = BPF_ALU64 | BPF_ADD | BPF_K, .dst_reg = BPF_REG_3,
          .imm = -32 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_4,
          .imm = BPF_LOCAL_STORAGE_GET_F_CREATE },
        { .code = BPF_JMP | BPF_CALL, .imm = BPF_FUNC_task_storage_get },
        { .code = BPF_JMP | BPF_JEQ | BPF_K, .dst_reg = BPF_REG_0,
          .off = 2, .imm = 0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
          .imm = 0 },
        { .code = BPF_JMP | BPF_EXIT },
        /* Storage allocation failure: fail closed. */
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
          .imm = -ENOMEM },
        { .code = BPF_JMP | BPF_EXIT },
        /* Not a supervisor, inactive, or no permit: deny. */
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
          .imm = -EPERM },
        { .code = BPF_JMP | BPF_EXIT },
        /* Untracked task: outside this isolated test policy. */
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
          .imm = 0 },
        { .code = BPF_JMP | BPF_EXIT },
    };
    static char log[ZH_BPF_LOG_SIZE];
    static const char license[] = "GPL";
    union bpf_attr attr = {};
    attr.prog_type = BPF_PROG_TYPE_LSM;
    attr.insn_cnt = (uint32_t)(sizeof(insns) / sizeof(insns[0]));
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.log_buf = (uint64_t)(uintptr_t)log;
    attr.log_size = sizeof(log);
    attr.log_level = 1;
    memcpy(attr.prog_name, "zh015_typed", sizeof("zh015_typed"));
    attr.expected_attach_type = BPF_LSM_MAC;
    attr.prog_flags = BPF_F_SLEEPABLE;
    attr.attach_btf_id = hook_btf_id;
    int fd = zh_bpf(BPF_PROG_LOAD, &attr);
    if (fd < 0)
        fprintf(stderr, "typed BPF_PROG_LOAD failed: %s\\nVerifier log:\\n%s\\n",
                strerror(errno), log);
    else
        puts("PASS: typed-record sleepable task_alloc program passed verifier");
    return fd;
}

static int zh_typed_spawn_child_and_verify(int map_fd, int self_pidfd,
                                           const struct zh_task_record *parent)
{
    int result_pipe[2];
    if (pipe(result_pipe) != 0)
        return -1;
    pid_t child = fork();
    if (child < 0) {
        close(result_pipe[0]); close(result_pipe[1]);
        return -1;
    }
    if (child == 0) {
        close(result_pipe[0]);
        errno = 0;
        pid_t nested = fork();
        int denied = nested < 0 && errno == EPERM;
        if (nested == 0) _exit(91);
        if (nested > 0) { kill(nested, SIGKILL); waitpid(nested, NULL, 0); }
        ssize_t wrote = write(result_pipe[1], &denied, sizeof(denied));
        close(result_pipe[1]);
        if (wrote != (ssize_t)sizeof(denied)) _exit(93);
        for (;;) pause();
    }
    close(result_pipe[1]);
    int denied = 0;
    ssize_t got;
    do { got = read(result_pipe[0], &denied, sizeof(denied)); }
    while (got < 0 && errno == EINTR);
    close(result_pipe[0]);
    int pidfd = (int)syscall(SYS_pidfd_open, child, 0);
    if (got != (ssize_t)sizeof(denied) || !denied || pidfd < 0) {
        kill(child, SIGKILL); waitpid(child, NULL, 0);
        if (pidfd >= 0) close(pidfd);
        fprintf(stderr, "typed child did not deny descendant creation\\n");
        return -1;
    }
    struct zh_task_record actual = {};
    if (zh_lookup_typed_pidfd(map_fd, pidfd, &actual) != 0 ||
        actual.group_id != parent->group_id ||
        actual.generation != parent->generation ||
        actual.role != ZH_ROLE_WORKLOAD ||
        actual.lifecycle_state != ZH_LIFECYCLE_ACTIVE ||
        actual.spawn_permit != ZH_PERMIT_CONSUMED ||
        actual.policy_id != parent->policy_id) {
        fprintf(stderr, "typed child record inheritance mismatch\\n");
        kill(child, SIGKILL); waitpid(child, NULL, 0); close(pidfd);
        return -1;
    }
    kill(child, SIGKILL);
    int status = 0;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    struct zh_task_record stale = {};
    errno = 0;
    int lookup_rc = zh_lookup_typed_pidfd(map_fd, pidfd, &stale);
    int lookup_errno = errno;
    close(pidfd);
    if (lookup_rc == 0 || lookup_errno != ENOENT) {
        fprintf(stderr, "typed child storage visible after reaping\\n");
        return -1;
    }
    printf("PASS: typed child inherited group=%llu generation=%llu policy=%u; workload role denied descendants; post-reap PIDFD lookup ENOENT\\n",
           (unsigned long long)actual.group_id,
           (unsigned long long)actual.generation, actual.policy_id);
    (void)self_pidfd;
    return 0;
}


static int zh_attach_lsm(int program_fd)
{
    union bpf_attr attr = {};
    attr.link_create.prog_fd = (uint32_t)program_fd;
    attr.link_create.target_fd = 0;
    attr.link_create.attach_type = BPF_LSM_MAC;
    return zh_bpf(BPF_LINK_CREATE, &attr);
}


static int zh_child_pidfd_with_value(int map_fd, pid_t child, int expected)
{
    int pidfd = (int)syscall(SYS_pidfd_open, child, 0);
    if (pidfd < 0) {
        fprintf(stderr, "pidfd_open(%ld): %s\n", (long)child, strerror(errno));
        return -1;
    }

    int value = -1;
    if (zh_lookup_pidfd(map_fd, pidfd, &value) != 0) {
        fprintf(stderr, "TASK_STORAGE lookup for child pidfd failed: %s\n",
                strerror(errno));
        close(pidfd);
        return -1;
    }

    if (value != expected) {
        fprintf(stderr, "child task-storage value mismatch: expected=0x%x actual=0x%x\n",
                expected, value);
        close(pidfd);
        return -1;
    }
    return pidfd;
}



struct zh_untracked_worker {
    pid_t pid;
    int command_fd;
    int result_fd;
};

static int zh_untracked_worker_prepare(struct zh_untracked_worker *worker)
{
    int command_pipe[2] = {-1, -1};
    int result_pipe[2] = {-1, -1};
    memset(worker, 0, sizeof(*worker));
    worker->pid = -1;
    worker->command_fd = -1;
    worker->result_fd = -1;

    if (pipe(command_pipe) != 0) {
        fprintf(stderr, "command pipe for untracked-task test: %s\n", strerror(errno));
        return -1;
    }
    if (pipe(result_pipe) != 0) {
        int saved = errno;
        close(command_pipe[0]);
        close(command_pipe[1]);
        errno = saved;
        fprintf(stderr, "result pipe for untracked-task test: %s\n", strerror(errno));
        return -1;
    }

    pid_t child = fork();
    if (child < 0) {
        fprintf(stderr, "fork untracked worker before hook attach: %s\n",
                strerror(errno));
        close(command_pipe[0]);
        close(command_pipe[1]);
        close(result_pipe[0]);
        close(result_pipe[1]);
        return -1;
    }
    if (child == 0) {
        close(command_pipe[1]);
        close(result_pipe[0]);
        char token = 0;
        ssize_t got;
        do {
            got = read(command_pipe[0], &token, sizeof(token));
        } while (got < 0 && errno == EINTR);
        close(command_pipe[0]);
        if (got != (ssize_t)sizeof(token) || token != 'G')
            _exit(81);

        pid_t grandchild = fork();
        int allowed = 0;
        if (grandchild == 0)
            _exit(0);
        if (grandchild > 0) {
            int status = 0;
            pid_t waited;
            do {
                waited = waitpid(grandchild, &status, 0);
            } while (waited < 0 && errno == EINTR);
            allowed = waited == grandchild && WIFEXITED(status) &&
                      WEXITSTATUS(status) == 0;
        }

        ssize_t wrote = write(result_pipe[1], &allowed, sizeof(allowed));
        close(result_pipe[1]);
        _exit(wrote == (ssize_t)sizeof(allowed) && allowed ? 0 : 82);
    }

    close(command_pipe[0]);
    close(result_pipe[1]);
    worker->pid = child;
    worker->command_fd = command_pipe[1];
    worker->result_fd = result_pipe[0];
    return 0;
}

static int zh_untracked_worker_run(struct zh_untracked_worker *worker)
{
    char token = 'G';
    ssize_t wrote = write(worker->command_fd, &token, sizeof(token));
    close(worker->command_fd);
    worker->command_fd = -1;
    if (wrote != (ssize_t)sizeof(token)) {
        fprintf(stderr, "signal untracked worker: %s\n", strerror(errno));
        return -1;
    }

    int allowed = 0;
    ssize_t got;
    do {
        got = read(worker->result_fd, &allowed, sizeof(allowed));
    } while (got < 0 && errno == EINTR);
    close(worker->result_fd);
    worker->result_fd = -1;

    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(worker->pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    pid_t child = worker->pid;
    worker->pid = -1;

    if (got != (ssize_t)sizeof(allowed) || !allowed ||
        waited != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "untracked task was unexpectedly prevented from forking\n");
        return -1;
    }
    puts("PASS: task_alloc allows descendants of tasks with no Zero storage record");
    return 0;
}

static void zh_untracked_worker_cleanup(struct zh_untracked_worker *worker)
{
    if (worker->command_fd >= 0)
        close(worker->command_fd);
    if (worker->result_fd >= 0)
        close(worker->result_fd);
    if (worker->pid > 0) {
        kill(worker->pid, SIGKILL);
        while (waitpid(worker->pid, NULL, 0) < 0 && errno == EINTR) {
        }
    }
    worker->pid = -1;
    worker->command_fd = -1;
    worker->result_fd = -1;
}


static int zh_load_readonly_storage_writer(int map_fd, uint32_t hook_btf_id)
{
    struct bpf_insn insns[] = {
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_8,
          .src_reg = BPF_REG_1 },
        { .code = BPF_LDX | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_7,
          .src_reg = BPF_REG_8, .off = 0 },
        { .code = BPF_LD | BPF_DW | BPF_IMM, .dst_reg = BPF_REG_1,
          .src_reg = BPF_PSEUDO_MAP_FD, .imm = map_fd },
        { .code = 0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_2,
          .src_reg = BPF_REG_7 },
        { .code = BPF_ST | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_10,
          .off = -32, .imm = 0 },
        { .code = BPF_ST | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_10,
          .off = -24, .imm = 0 },
        { .code = BPF_ST | BPF_MEM | BPF_W, .dst_reg = BPF_REG_10,
          .off = -16, .imm = ZH_ROLE_WORKLOAD },
        { .code = BPF_ST | BPF_MEM | BPF_W, .dst_reg = BPF_REG_10,
          .off = -12, .imm = ZH_LIFECYCLE_ACTIVE },
        { .code = BPF_ST | BPF_MEM | BPF_W, .dst_reg = BPF_REG_10,
          .off = -8, .imm = ZH_PERMIT_CONSUMED },
        { .code = BPF_ST | BPF_MEM | BPF_W, .dst_reg = BPF_REG_10,
          .off = -4, .imm = 123 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_3,
          .src_reg = BPF_REG_10 },
        { .code = BPF_ALU64 | BPF_ADD | BPF_K, .dst_reg = BPF_REG_3,
          .imm = -32 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_4,
          .imm = BPF_LOCAL_STORAGE_GET_F_CREATE },
        { .code = BPF_JMP | BPF_CALL, .imm = BPF_FUNC_task_storage_get },
        { .code = BPF_JMP | BPF_JEQ | BPF_K, .dst_reg = BPF_REG_0,
          .off = 2, .imm = 0 },
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
          .imm = 0 },
        { .code = BPF_JMP | BPF_EXIT },
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
          .imm = -ENOMEM },
        { .code = BPF_JMP | BPF_EXIT },
    };
    static char log[ZH_BPF_LOG_SIZE];
    static const char license[] = "GPL";
    union bpf_attr attr = {};
    attr.prog_type = BPF_PROG_TYPE_LSM;
    attr.insn_cnt = (uint32_t)(sizeof(insns) / sizeof(insns[0]));
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.log_buf = (uint64_t)(uintptr_t)log;
    attr.log_size = sizeof(log);
    attr.log_level = 1;
    memcpy(attr.prog_name, "zh015_ro_user", sizeof("zh015_ro_user"));
    attr.expected_attach_type = BPF_LSM_MAC;
    attr.prog_flags = BPF_F_SLEEPABLE;
    attr.attach_btf_id = hook_btf_id;
    int fd = zh_bpf(BPF_PROG_LOAD, &attr);
    if (fd < 0)
        fprintf(stderr, "readonly-user writer BPF_PROG_LOAD failed: %s\\n%s\\n",
                strerror(errno), log);
    return fd;
}

static int zh_test_readonly_user_task_storage(uint32_t hook_btf_id)
{
    int btf_fd = zh_load_task_record_btf();
    if (btf_fd < 0)
        return -1;
    int map_fd = zh_create_typed_task_storage_map_flags(btf_fd, BPF_F_RDONLY);
    int readonly_user_supported = map_fd >= 0;
    if (map_fd < 0 && errno == EINVAL) {
        puts("EXPECTED: TASK_STORAGE rejects BPF_F_RDONLY on this kernel (EINVAL); testing map freeze instead");
        map_fd = zh_create_typed_task_storage_map_flags(btf_fd, 0);
    }
    close(btf_fd);
    if (map_fd < 0) {
        fprintf(stderr, "TASK_STORAGE map create for writer/freeze test: %s\\n", strerror(errno));
        return -1;
    }
    if (zh_bpf(BPF_MAP_FREEZE, &(union bpf_attr){.map_fd = (uint32_t)map_fd}) != 0) {
        fprintf(stderr, "TASK_STORAGE BPF_MAP_FREEZE: %s\\n", strerror(errno));
        close(map_fd);
        return -1;
    }
    int self_pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
    if (self_pidfd < 0) { close(map_fd); return -1; }
    struct zh_task_record forbidden_update = {
        .group_id = UINT64_C(0xabcdef), .generation = 1,
        .role = ZH_ROLE_SUPERVISOR, .lifecycle_state = ZH_LIFECYCLE_ACTIVE,
        .spawn_permit = ZH_PERMIT_AVAILABLE, .policy_id = 5,
    };
    errno = 0;
    int update_rc = zh_update_typed_pidfd(map_fd, self_pidfd, &forbidden_update);
    int update_errno = errno;
    if (update_rc == 0 || update_errno != EPERM) {
        fprintf(stderr, "frozen TASK_STORAGE unexpectedly allowed user update: rc=%d errno=%d\\n",
                update_rc, update_errno);
        close(self_pidfd); close(map_fd); return -1;
    }
    int prog_fd = zh_load_readonly_storage_writer(map_fd, hook_btf_id);
    if (prog_fd < 0) { close(self_pidfd); close(map_fd); return -1; }
    int link_fd = zh_attach_lsm(prog_fd);
    if (link_fd < 0) {
        fprintf(stderr, "frozen TASK_STORAGE writer attach: %s\\n", strerror(errno));
        close(prog_fd); close(self_pidfd); close(map_fd); return -1;
    }
    int gate[2];
    if (pipe(gate) != 0) {
        close(link_fd); close(prog_fd); close(self_pidfd); close(map_fd); return -1;
    }
    pid_t child = fork();
    if (child < 0) {
        close(gate[0]); close(gate[1]); close(link_fd); close(prog_fd);
        close(self_pidfd); close(map_fd); return -1;
    }
    if (child == 0) {
        close(gate[1]); char token;
        while (read(gate[0], &token, 1) < 0 && errno == EINTR) {}
        close(gate[0]); _exit(0);
    }
    close(gate[0]);
    int pidfd = (int)syscall(SYS_pidfd_open, child, 0);
    struct zh_task_record actual = {};
    int lookup_rc = pidfd >= 0 ? zh_lookup_typed_pidfd(map_fd, pidfd, &actual) : -1;
    int ok = lookup_rc == 0 &&
             actual.group_id == 0 && actual.generation == 0 &&
             actual.role == ZH_ROLE_WORKLOAD &&
             actual.lifecycle_state == ZH_LIFECYCLE_ACTIVE &&
             actual.spawn_permit == ZH_PERMIT_CONSUMED && actual.policy_id == 123;
    if (!ok) {
        fprintf(stderr, "BPF helper did not write typed record to frozen TASK_STORAGE: %s\\n",
                strerror(errno));
        kill(child, SIGKILL); waitpid(child, NULL, 0);
        if (pidfd >= 0) close(pidfd);
        close(gate[1]); close(link_fd); close(prog_fd); close(self_pidfd); close(map_fd);
        return -1;
    }
    /* User-space writes remain denied after BPF successfully created storage. */
    errno = 0;
    update_rc = zh_update_typed_pidfd(map_fd, pidfd, &forbidden_update);
    update_errno = errno;
    if (update_rc == 0 || update_errno != EPERM) {
        fprintf(stderr, "frozen TASK_STORAGE user update after BPF write was not denied\\n");
        kill(child, SIGKILL); waitpid(child, NULL, 0); close(pidfd); close(gate[1]);
        close(link_fd); close(prog_fd); close(self_pidfd); close(map_fd); return -1;
    }
    char token = 'G';
    ssize_t gate_write = write(gate[1], &token, 1);
    close(gate[1]);
    if (gate_write != 1) {
        kill(child, SIGKILL); waitpid(child, NULL, 0);
        close(pidfd); close(link_fd); close(prog_fd); close(self_pidfd); close(map_fd);
        return -1;
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    struct zh_task_record stale = {};
    errno = 0;
    lookup_rc = zh_lookup_typed_pidfd(map_fd, pidfd, &stale);
    int lookup_errno = errno;
    close(pidfd);
    close(link_fd); close(prog_fd); close(self_pidfd); close(map_fd);
    if (lookup_rc == 0 || lookup_errno != ENOENT) {
        fprintf(stderr, "frozen TASK_STORAGE post-reap lookup expected ENOENT\\n");
        return -1;
    }
    printf("PASS: BPF helper wrote TASK_STORAGE after BPF_MAP_FREEZE; user updates stayed EPERM (BPF_F_RDONLY supported=%s)\\n",
           readonly_user_supported ? "yes" : "no");
    return 0;
}

static int zh_typed_expect_fork_denied(const char *label)
{
    errno = 0;
    pid_t child = fork();
    if (child == 0)
        _exit(94);
    if (child > 0) {
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
    }
    if (child < 0 && errno == EPERM) {
        printf("PASS: typed task_alloc denied spawn for %s\n", label);
        return 0;
    }
    fprintf(stderr, "typed task_alloc expected EPERM for %s; pid=%ld errno=%d (%s)\n",
            label, (long)child, errno, strerror(errno));
    return -1;
}

static int zh_test_typed_task_alloc_hook(int map_fd, int self_pidfd,
                                         uint32_t hook_btf_id)
{
    struct zh_task_record supervisor = {
        .group_id = UINT64_C(0x9a7b6c5d4e3f2101),
        .generation = 42,
        .role = ZH_ROLE_SUPERVISOR,
        .lifecycle_state = ZH_LIFECYCLE_ACTIVE,
        .spawn_permit = ZH_PERMIT_AVAILABLE,
        .policy_id = 77,
    };
    if (zh_update_typed_pidfd(map_fd, self_pidfd, &supervisor) != 0) {
        fprintf(stderr, "seed typed supervisor record: %s\\n", strerror(errno));
        return -1;
    }
    struct zh_untracked_worker untracked = {
        .pid = -1, .command_fd = -1, .result_fd = -1
    };
    if (zh_untracked_worker_prepare(&untracked) != 0)
        return -1;
    int prog_fd = zh_load_typed_task_alloc_program(map_fd, hook_btf_id);
    if (prog_fd < 0) { zh_untracked_worker_cleanup(&untracked); return -1; }
    int link_fd = zh_attach_lsm(prog_fd);
    if (link_fd < 0) {
        fprintf(stderr, "attach typed task_alloc hook: %s\\n", strerror(errno));
        close(prog_fd); zh_untracked_worker_cleanup(&untracked); return -1;
    }
    int rc = -1;
    if (zh_untracked_worker_run(&untracked) != 0)
        goto out;

    supervisor.role = ZH_ROLE_WORKLOAD;
    if (zh_update_typed_pidfd(map_fd, self_pidfd, &supervisor) != 0 ||
        zh_typed_expect_fork_denied("workload role with an available permit") != 0)
        goto out;
    supervisor.role = ZH_ROLE_SUPERVISOR;
    supervisor.lifecycle_state = 0;
    if (zh_update_typed_pidfd(map_fd, self_pidfd, &supervisor) != 0 ||
        zh_typed_expect_fork_denied("inactive supervisor state") != 0)
        goto out;
    supervisor.lifecycle_state = ZH_LIFECYCLE_ACTIVE;
    supervisor.spawn_permit = ZH_PERMIT_CONSUMED;
    if (zh_update_typed_pidfd(map_fd, self_pidfd, &supervisor) != 0 ||
        zh_typed_expect_fork_denied("active supervisor with consumed permit") != 0)
        goto out;
    supervisor.spawn_permit = ZH_PERMIT_AVAILABLE;
    if (zh_update_typed_pidfd(map_fd, self_pidfd, &supervisor) != 0)
        goto out;
    puts("PASS: typed supervisor record restored after negative role/state/permit cases");

    supervisor.group_id = 0;
    if (zh_update_typed_pidfd(map_fd, self_pidfd, &supervisor) != 0 ||
        zh_typed_expect_fork_denied("zero group ID") != 0)
        goto out;
    supervisor.group_id = UINT64_C(0x9a7b6c5d4e3f2101);
    supervisor.generation = 0;
    if (zh_update_typed_pidfd(map_fd, self_pidfd, &supervisor) != 0 ||
        zh_typed_expect_fork_denied("zero generation") != 0)
        goto out;
    supervisor.generation = 42;
    supervisor.policy_id = 0;
    if (zh_update_typed_pidfd(map_fd, self_pidfd, &supervisor) != 0 ||
        zh_typed_expect_fork_denied("zero policy ID") != 0)
        goto out;
    supervisor.policy_id = 77;
    if (zh_update_typed_pidfd(map_fd, self_pidfd, &supervisor) != 0)
        goto out;
    puts("PASS: typed supervisor record restored after zero-identity cases");

    if (zh_typed_spawn_child_and_verify(map_fd, self_pidfd, &supervisor) != 0)
        goto out;
    struct zh_task_record current = {};
    if (zh_lookup_typed_pidfd(map_fd, self_pidfd, &current) != 0 ||
        current.spawn_permit != ZH_PERMIT_CONSUMED) {
        fprintf(stderr, "typed supervisor permit was not consumed\\n");
        goto out;
    }
    errno = 0;
    pid_t denied = fork();
    if (denied == 0) _exit(92);
    if (denied > 0) { kill(denied, SIGKILL); waitpid(denied, NULL, 0); }
    if (denied >= 0 || errno != EPERM) {
        fprintf(stderr, "typed supervisor fork without permit was not denied\\n");
        goto out;
    }
    puts("PASS: typed supervisor one-shot permit consumed and subsequent spawn denied");
    supervisor.spawn_permit = ZH_PERMIT_AVAILABLE;
    if (zh_update_typed_pidfd(map_fd, self_pidfd, &supervisor) != 0 ||
        zh_typed_spawn_child_and_verify(map_fd, self_pidfd, &supervisor) != 0)
        goto out;
    puts("PASS: typed supervisor re-arm admitted exactly one additional child");
    rc = 0;
out:
    close(link_fd);
    close(prog_fd);
    zh_untracked_worker_cleanup(&untracked);
    return rc;
}



static int zh_test_frozen_typed_admission(uint32_t hook_btf_id)
{
    int btf_fd = zh_load_task_record_btf();
    if (btf_fd < 0)
        return -1;
    int map_fd = zh_create_typed_task_storage_map(btf_fd);
    close(btf_fd);
    if (map_fd < 0) {
        fprintf(stderr, "frozen typed TASK_STORAGE map create: %s\\n", strerror(errno));
        return -1;
    }
    int self_pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
    if (self_pidfd < 0) { close(map_fd); return -1; }
    struct zh_task_record supervisor = {
        .group_id = UINT64_C(0x8877665544332211),
        .generation = 91,
        .role = ZH_ROLE_SUPERVISOR,
        .lifecycle_state = ZH_LIFECYCLE_ACTIVE,
        .spawn_permit = 3,
        .policy_id = 1234,
    };
    if (zh_update_typed_pidfd(map_fd, self_pidfd, &supervisor) != 0) {
        fprintf(stderr, "seed frozen typed supervisor: %s\\n", strerror(errno));
        close(self_pidfd); close(map_fd); return -1;
    }
    if (zh_bpf(BPF_MAP_FREEZE, &(union bpf_attr){.map_fd = (uint32_t)map_fd}) != 0) {
        fprintf(stderr, "freeze typed admission map: %s\\n", strerror(errno));
        close(self_pidfd); close(map_fd); return -1;
    }
    int prog_fd = zh_load_typed_task_alloc_program(map_fd, hook_btf_id);
    if (prog_fd < 0) { close(self_pidfd); close(map_fd); return -1; }
    int link_fd = zh_attach_lsm(prog_fd);
    if (link_fd < 0) {
        fprintf(stderr, "attach frozen typed task_alloc: %s\\n", strerror(errno));
        close(prog_fd); close(self_pidfd); close(map_fd); return -1;
    }
    int rc = -1;
    for (uint32_t child_index = 0; child_index < 3; child_index++) {
        if (zh_typed_spawn_child_and_verify(map_fd, self_pidfd, &supervisor) != 0)
            goto out;
        struct zh_task_record current = {};
        uint32_t expected_budget = 2U - child_index;
        if (zh_lookup_typed_pidfd(map_fd, self_pidfd, &current) != 0 ||
            current.spawn_permit != expected_budget ||
            current.group_id != supervisor.group_id ||
            current.generation != supervisor.generation ||
            current.policy_id != supervisor.policy_id) {
            fprintf(stderr, "frozen typed supervisor budget/identity mismatch: expected=%u\\n",
                    expected_budget);
            goto out;
        }
    }
    errno = 0;
    int update_rc = zh_update_typed_pidfd(map_fd, self_pidfd, &supervisor);
    if (update_rc == 0 || errno != EPERM) {
        fprintf(stderr, "frozen typed supervisor re-arm was not denied: rc=%d errno=%d\\n",
                update_rc, errno);
        goto out;
    }
    if (zh_typed_expect_fork_denied("frozen supervisor after its three pre-seeded permits were consumed") != 0)
        goto out;
    puts("PASS: frozen typed admission consumed exactly three pre-seeded permits, wrote three child records, and denied user-space re-arm");
    rc = 0;
out:
    close(link_fd);
    close(prog_fd);
    close(self_pidfd);
    close(map_fd);
    return rc;
}


struct zh_group_budget_worker_result {
    uint32_t ok;
    uint32_t remaining;
};

static int zh_test_shared_group_budget(uint32_t hook_btf_id)
{
    const uint64_t group_id = UINT64_C(0x76543210abcdef01);
    const struct zh_task_record supervisor_record = {
        .group_id = UINT64_C(0x76543210abcdef01),
        .generation = 313,
        .role = ZH_ROLE_SUPERVISOR,
        .lifecycle_state = ZH_LIFECYCLE_ACTIVE,
        .spawn_permit = 0,
        .policy_id = 9001,
    };
    const struct zh_group_budget_record seeded_budget = {
        .generation = 313, .policy_id = 9001, .remaining = 2,
    };
    int btf_fd = zh_load_task_record_btf();
    if (btf_fd < 0)
        return -1;
    int task_map_fd = zh_create_typed_task_storage_map(btf_fd);
    close(btf_fd);
    if (task_map_fd < 0) {
        fprintf(stderr, "group test TASK_STORAGE create: %s\\n", strerror(errno));
        return -1;
    }
    int group_map_fd = zh_create_group_budget_map();
    if (group_map_fd < 0) {
        fprintf(stderr, "group budget HASH create: %s\\n", strerror(errno));
        close(task_map_fd);
        return -1;
    }
    int self_pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
    if (self_pidfd < 0) { close(group_map_fd); close(task_map_fd); return -1; }
    if (zh_update_typed_pidfd(task_map_fd, self_pidfd, &supervisor_record) != 0 ||
        zh_update_group_budget(group_map_fd, group_id, &seeded_budget) != 0) {
        fprintf(stderr, "seed group-wide supervisor/budget: %s\\n", strerror(errno));
        close(self_pidfd); close(group_map_fd); close(task_map_fd); return -1;
    }
    int start_pipe[2], result_pipe[2];
    if (pipe(start_pipe) != 0 || pipe(result_pipe) != 0) {
        close(self_pidfd); close(group_map_fd); close(task_map_fd); return -1;
    }
    pid_t supervisor_b = fork();
    if (supervisor_b < 0) {
        close(start_pipe[0]); close(start_pipe[1]);
        close(result_pipe[0]); close(result_pipe[1]);
        close(self_pidfd); close(group_map_fd); close(task_map_fd); return -1;
    }
    if (supervisor_b == 0) {
        close(start_pipe[1]);
        close(result_pipe[0]);
        char token = 0;
        ssize_t got;
        do { got = read(start_pipe[0], &token, 1); }
        while (got < 0 && errno == EINTR);
        struct zh_group_budget_worker_result result = {};
        struct zh_group_budget_record budget_now = {};
        int own_pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
        if (got == 1 && token == 'B' && own_pidfd >= 0 &&
            zh_typed_spawn_child_and_verify(task_map_fd, own_pidfd,
                                             &supervisor_record) == 0 &&
            zh_lookup_group_budget(group_map_fd, group_id, &budget_now) == 0 &&
            (result.remaining = budget_now.remaining) == 0 &&
            zh_typed_expect_fork_denied("second supervisor after shared group budget exhaustion") == 0)
            result.ok = 1;
        if (own_pidfd >= 0) close(own_pidfd);
        ssize_t wrote = write(result_pipe[1], &result, sizeof(result));
        close(start_pipe[0]); close(result_pipe[1]);
        close(self_pidfd); close(group_map_fd); close(task_map_fd);
        _exit(wrote == (ssize_t)sizeof(result) && result.ok ? 0 : 1);
    }
    close(start_pipe[0]);
    close(result_pipe[1]);
    int supervisor_b_pidfd = (int)syscall(SYS_pidfd_open, supervisor_b, 0);
    if (supervisor_b_pidfd < 0 ||
        zh_update_typed_pidfd(task_map_fd, supervisor_b_pidfd,
                              &supervisor_record) != 0) {
        fprintf(stderr, "seed second supervisor task record: %s\\n", strerror(errno));
        kill(supervisor_b, SIGKILL); waitpid(supervisor_b, NULL, 0);
        if (supervisor_b_pidfd >= 0) close(supervisor_b_pidfd);
        close(start_pipe[1]); close(result_pipe[0]);
        close(self_pidfd); close(group_map_fd); close(task_map_fd); return -1;
    }
    if (zh_bpf(BPF_MAP_FREEZE, &(union bpf_attr){.map_fd = (uint32_t)task_map_fd}) != 0 ||
        zh_bpf(BPF_MAP_FREEZE, &(union bpf_attr){.map_fd = (uint32_t)group_map_fd}) != 0) {
        fprintf(stderr, "freeze shared group maps: %s\\n", strerror(errno));
        kill(supervisor_b, SIGKILL); waitpid(supervisor_b, NULL, 0);
        close(supervisor_b_pidfd); close(start_pipe[1]); close(result_pipe[0]);
        close(self_pidfd); close(group_map_fd); close(task_map_fd); return -1;
    }
    int prog_fd = zh_load_group_typed_task_alloc_program(task_map_fd,
                                                          group_map_fd,
                                                          hook_btf_id);
    if (prog_fd < 0) {
        kill(supervisor_b, SIGKILL); waitpid(supervisor_b, NULL, 0);
        close(supervisor_b_pidfd); close(start_pipe[1]); close(result_pipe[0]);
        close(self_pidfd); close(group_map_fd); close(task_map_fd); return -1;
    }
    int link_fd = zh_attach_lsm(prog_fd);
    if (link_fd < 0) {
        fprintf(stderr, "attach shared group admission hook: %s\\n", strerror(errno));
        close(prog_fd); kill(supervisor_b, SIGKILL); waitpid(supervisor_b, NULL, 0);
        close(supervisor_b_pidfd); close(start_pipe[1]); close(result_pipe[0]);
        close(self_pidfd); close(group_map_fd); close(task_map_fd); return -1;
    }
    int rc = -1;
    if (zh_typed_spawn_child_and_verify(task_map_fd, self_pidfd,
                                         &supervisor_record) != 0)
        goto out;
    struct zh_group_budget_record budget_now = {};
    if (zh_lookup_group_budget(group_map_fd, group_id, &budget_now) != 0 ||
        budget_now.remaining != 1) {
        fprintf(stderr, "group budget after supervisor A expected 1, got %u\\n", budget_now.remaining);
        goto out;
    }
    char start = 'B';
    ssize_t sent = write(start_pipe[1], &start, 1);
    close(start_pipe[1]);
    start_pipe[1] = -1;
    if (sent != 1) {
        fprintf(stderr, "could not start second supervisor\\n");
        goto out;
    }
    struct zh_group_budget_worker_result worker = {};
    ssize_t received;
    do { received = read(result_pipe[0], &worker, sizeof(worker)); }
    while (received < 0 && errno == EINTR);
    close(result_pipe[0]);
    result_pipe[0] = -1;
    int worker_status = 0;
    while (waitpid(supervisor_b, &worker_status, 0) < 0 && errno == EINTR) {}
    if (received != (ssize_t)sizeof(worker) || !worker.ok ||
        !WIFEXITED(worker_status) || WEXITSTATUS(worker_status) != 0 ||
        worker.remaining != 0) {
        fprintf(stderr, "second supervisor did not consume shared budget: read=%ld ok=%u remaining=%u status=%d\\n",
                (long)received, worker.ok, worker.remaining, worker_status);
        goto out;
    }
    if (zh_lookup_group_budget(group_map_fd, group_id, &budget_now) != 0 ||
        budget_now.remaining != 0 ||
        zh_typed_expect_fork_denied("first supervisor after second supervisor consumed group budget") != 0) {
        fprintf(stderr, "shared group budget did not remain exhausted\\n");
        goto out;
    }
    errno = 0;
    struct zh_group_budget_record replenish = seeded_budget;
    if (zh_update_group_budget(group_map_fd, group_id, &replenish) == 0 || errno != EPERM) {
        fprintf(stderr, "frozen group budget map permitted user-space replenish\\n");
        goto out;
    }
    errno = 0;
    if (zh_update_typed_pidfd(task_map_fd, self_pidfd,
                              &supervisor_record) == 0 || errno != EPERM) {
        fprintf(stderr, "frozen task-storage map permitted supervisor record rewrite\\n");
        goto out;
    }
    puts("PASS: two independent supervisors shared one frozen group budget; A and B consumed one each, then both were denied; user-space replenish stayed EPERM");
    rc = 0;
out:
    if (start_pipe[1] >= 0) close(start_pipe[1]);
    if (result_pipe[0] >= 0) close(result_pipe[0]);
    close(link_fd); close(prog_fd); close(supervisor_b_pidfd);
    close(self_pidfd); close(group_map_fd); close(task_map_fd);
    return rc;
}


static int zh_test_group_identity_binding(uint32_t hook_btf_id, int mismatch_kind)
{
    const uint64_t group_id = UINT64_C(0x1234fedcba987654);
    struct zh_task_record task_record = {
        .group_id = UINT64_C(0x1234fedcba987654),
        .generation = 515,
        .role = ZH_ROLE_SUPERVISOR,
        .lifecycle_state = ZH_LIFECYCLE_ACTIVE,
        .spawn_permit = 0,
        .policy_id = 2026,
    };
    const struct zh_group_budget_record group_record = {
        .generation = 515, .policy_id = 2026, .remaining = 1,
    };
    const char *label = "group identity mismatch";
    if (mismatch_kind == 1) {
        task_record.generation++;
        label = "supervisor generation does not match group record";
    } else if (mismatch_kind == 2) {
        task_record.policy_id++;
        label = "supervisor policy ID does not match group record";
    } else if (mismatch_kind == 3) {
        task_record.group_id++;
        label = "supervisor group ID has no group budget record";
    } else {
        errno = EINVAL;
        return -1;
    }
    int btf_fd = zh_load_task_record_btf();
    if (btf_fd < 0)
        return -1;
    int task_map_fd = zh_create_typed_task_storage_map(btf_fd);
    close(btf_fd);
    int group_map_fd = zh_create_group_budget_map();
    if (task_map_fd < 0 || group_map_fd < 0) {
        if (task_map_fd >= 0) close(task_map_fd);
        if (group_map_fd >= 0) close(group_map_fd);
        return -1;
    }
    int self_pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
    if (self_pidfd < 0 ||
        zh_update_typed_pidfd(task_map_fd, self_pidfd, &task_record) != 0 ||
        zh_update_group_budget(group_map_fd, group_id, &group_record) != 0) {
        fprintf(stderr, "seed group identity mismatch fixture: %s\\n", strerror(errno));
        if (self_pidfd >= 0) close(self_pidfd);
        close(group_map_fd); close(task_map_fd); return -1;
    }
    if (zh_bpf(BPF_MAP_FREEZE, &(union bpf_attr){.map_fd = (uint32_t)task_map_fd}) != 0 ||
        zh_bpf(BPF_MAP_FREEZE, &(union bpf_attr){.map_fd = (uint32_t)group_map_fd}) != 0) {
        fprintf(stderr, "freeze group identity fixture: %s\\n", strerror(errno));
        close(self_pidfd); close(group_map_fd); close(task_map_fd); return -1;
    }
    int prog_fd = zh_load_group_typed_task_alloc_program(task_map_fd,
                                                          group_map_fd,
                                                          hook_btf_id);
    if (prog_fd < 0) {
        close(self_pidfd); close(group_map_fd); close(task_map_fd); return -1;
    }
    int link_fd = zh_attach_lsm(prog_fd);
    if (link_fd < 0) {
        fprintf(stderr, "attach group identity binding hook: %s\\n", strerror(errno));
        close(prog_fd); close(self_pidfd); close(group_map_fd); close(task_map_fd); return -1;
    }
    int rc = -1;
    if (zh_typed_expect_fork_denied(label) != 0)
        goto out;
    struct zh_group_budget_record after = {};
    if (zh_lookup_group_budget(group_map_fd, group_id, &after) != 0 ||
        after.remaining != 1) {
        fprintf(stderr, "identity mismatch consumed group budget unexpectedly\\n");
        goto out;
    }
    printf("PASS: %s denied before shared group budget consumption\\n", label);
    rc = 0;
out:
    close(link_fd); close(prog_fd); close(self_pidfd);
    close(group_map_fd); close(task_map_fd);
    return rc;
}


struct zh_group_race_shared {
    _Atomic uint32_t start;
};

struct zh_group_race_result {
    uint32_t admitted;
    uint32_t error;
};

static int zh_read_exact(int fd, void *buffer, size_t length)
{
    unsigned char *p = buffer;
    size_t done = 0;
    while (done < length) {
        ssize_t n = read(fd, p + done, length - done);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            if (n == 0) errno = EPIPE;
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

static int zh_test_shared_group_budget_race(uint32_t hook_btf_id)
{
    const uint64_t group_id = UINT64_C(0xa55a76543210fedc);
    const struct zh_task_record supervisor_record = {
        .group_id = UINT64_C(0xa55a76543210fedc),
        .generation = 616,
        .role = ZH_ROLE_SUPERVISOR,
        .lifecycle_state = ZH_LIFECYCLE_ACTIVE,
        .spawn_permit = 0,
        .policy_id = 1616,
    };
    const struct zh_group_budget_record seeded_budget = {
        .generation = 616, .policy_id = 1616, .remaining = 1,
    };
    int btf_fd = zh_load_task_record_btf();
    if (btf_fd < 0)
        return -1;
    int task_map_fd = zh_create_typed_task_storage_map(btf_fd);
    close(btf_fd);
    int group_map_fd = zh_create_group_budget_map();
    if (task_map_fd < 0 || group_map_fd < 0) {
        if (task_map_fd >= 0) close(task_map_fd);
        if (group_map_fd >= 0) close(group_map_fd);
        return -1;
    }
    int ready_pipe[2], result_pipe[2];
    if (pipe(ready_pipe) != 0 || pipe(result_pipe) != 0) {
        close(group_map_fd); close(task_map_fd); return -1;
    }
    struct zh_group_race_shared *shared = mmap(NULL, sizeof(*shared),
        PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) {
        close(ready_pipe[0]); close(ready_pipe[1]);
        close(result_pipe[0]); close(result_pipe[1]);
        close(group_map_fd); close(task_map_fd); return -1;
    }
    atomic_init(&shared->start, 0);
    if (zh_update_group_budget(group_map_fd, group_id, &seeded_budget) != 0) {
        munmap(shared, sizeof(*shared)); close(ready_pipe[0]); close(ready_pipe[1]);
        close(result_pipe[0]); close(result_pipe[1]); close(group_map_fd); close(task_map_fd);
        return -1;
    }
    pid_t supervisors[2] = {-1, -1};
    int supervisor_pidfds[2] = {-1, -1};
    for (int i = 0; i < 2; i++) {
        supervisors[i] = fork();
        if (supervisors[i] < 0) {
            for (int j = 0; j < i; j++) kill(supervisors[j], SIGKILL);
            for (int j = 0; j < i; j++) waitpid(supervisors[j], NULL, 0);
            munmap(shared, sizeof(*shared)); close(ready_pipe[0]); close(ready_pipe[1]);
            close(result_pipe[0]); close(result_pipe[1]); close(group_map_fd); close(task_map_fd);
            return -1;
        }
        if (supervisors[i] == 0) {
            close(ready_pipe[0]);
            close(result_pipe[0]);
            int self_pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
            char ready = 'R';
            ssize_t wrote_ready = write(ready_pipe[1], &ready, 1);
            while (atomic_load_explicit(&shared->start, memory_order_acquire) == 0)
                sched_yield();
            struct zh_group_race_result result = {};
            if (self_pidfd < 0 || wrote_ready != 1) {
                result.error = (uint32_t)(errno ? errno : EIO);
            } else {
                errno = 0;
                int spawn_rc = zh_typed_spawn_child_and_verify(task_map_fd,
                    self_pidfd, &supervisor_record);
                if (spawn_rc == 0)
                    result.admitted = 1;
                else if (errno != EPERM)
                    result.error = (uint32_t)(errno ? errno : EIO);
            }
            if (self_pidfd >= 0) close(self_pidfd);
            ssize_t wrote_result = write(result_pipe[1], &result, sizeof(result));
            close(ready_pipe[1]); close(result_pipe[1]);
            close(group_map_fd); close(task_map_fd);
            munmap(shared, sizeof(*shared));
            _exit(wrote_result == (ssize_t)sizeof(result) && result.error == 0 ? 0 : 1);
        }
    }
    close(ready_pipe[1]);
    close(result_pipe[1]);
    int rc = -1;
    for (int i = 0; i < 2; i++) {
        supervisor_pidfds[i] = (int)syscall(SYS_pidfd_open, supervisors[i], 0);
        if (supervisor_pidfds[i] < 0 ||
            zh_update_typed_pidfd(task_map_fd, supervisor_pidfds[i],
                                  &supervisor_record) != 0) {
            fprintf(stderr, "seed racing supervisor %d: %s\\n", i, strerror(errno));
            goto out;
        }
    }
    if (zh_bpf(BPF_MAP_FREEZE, &(union bpf_attr){.map_fd = (uint32_t)task_map_fd}) != 0 ||
        zh_bpf(BPF_MAP_FREEZE, &(union bpf_attr){.map_fd = (uint32_t)group_map_fd}) != 0) {
        fprintf(stderr, "freeze shared budget race maps: %s\\n", strerror(errno));
        goto out;
    }
    int prog_fd = zh_load_group_typed_task_alloc_program(task_map_fd,
                                                          group_map_fd,
                                                          hook_btf_id);
    if (prog_fd < 0)
        goto out;
    int link_fd = zh_attach_lsm(prog_fd);
    if (link_fd < 0) {
        fprintf(stderr, "attach shared budget race hook: %s\\n", strerror(errno));
        close(prog_fd);
        goto out;
    }
    char ready[2];
    if (zh_read_exact(ready_pipe[0], ready, sizeof(ready)) != 0 ||
        ready[0] != 'R' || ready[1] != 'R') {
        fprintf(stderr, "both supervisors did not reach shared admission barrier\\n");
        close(link_fd); close(prog_fd); goto out;
    }
    atomic_store_explicit(&shared->start, 1, memory_order_release);
    struct zh_group_race_result results[2] = {};
    if (zh_read_exact(result_pipe[0], &results[0], sizeof(results[0])) != 0 ||
        zh_read_exact(result_pipe[0], &results[1], sizeof(results[1])) != 0) {
        fprintf(stderr, "could not read both concurrent admission results: %s\\n", strerror(errno));
        close(link_fd); close(prog_fd); goto out;
    }
    int statuses[2] = {0, 0};
    for (int i = 0; i < 2; i++) {
        while (waitpid(supervisors[i], &statuses[i], 0) < 0 && errno == EINTR) {}
        supervisors[i] = -1;
    }
    uint32_t admitted = results[0].admitted + results[1].admitted;
    struct zh_group_budget_record final_budget = {};
    if (results[0].error || results[1].error || admitted != 1 ||
        !WIFEXITED(statuses[0]) || WEXITSTATUS(statuses[0]) != 0 ||
        !WIFEXITED(statuses[1]) || WEXITSTATUS(statuses[1]) != 0 ||
        zh_lookup_group_budget(group_map_fd, group_id, &final_budget) != 0 ||
        final_budget.remaining != 0) {
        fprintf(stderr, "group budget race invariant failed: admitted=%u err=%u/%u status=%d/%d remaining=%u\\n",
                admitted, results[0].error, results[1].error,
                statuses[0], statuses[1], final_budget.remaining);
        close(link_fd); close(prog_fd); goto out;
    }
    errno = 0;
    struct zh_group_budget_record replenish = seeded_budget;
    if (zh_update_group_budget(group_map_fd, group_id, &replenish) == 0 || errno != EPERM) {
        fprintf(stderr, "racing frozen group map permitted user-space replenish\\n");
        close(link_fd); close(prog_fd); goto out;
    }
    printf("PASS: two supervisors released concurrently against one group token; admitted=%u denied=%u; no duplicate budget spend\\n",
           admitted, 2U - admitted);
    close(link_fd); close(prog_fd);
    rc = 0;
out:
    for (int i = 0; i < 2; i++) {
        if (supervisors[i] > 0) {
            /* A completed child is already reaped; ECHILD is harmless. */
            kill(supervisors[i], SIGKILL);
            while (waitpid(supervisors[i], NULL, 0) < 0 && errno == EINTR) {}
        }
        if (supervisor_pidfds[i] >= 0) close(supervisor_pidfds[i]);
    }
    close(ready_pipe[0]); close(result_pipe[0]);
    munmap(shared, sizeof(*shared));
    close(group_map_fd); close(task_map_fd);
    return rc;
}


struct zh_multi_group_worker_result {
    uint32_t worker_index;
    uint32_t admitted;
    uint32_t denied_initial;
    uint32_t denied_after;
    uint32_t error;
    uint32_t remaining;
};

static int zh_test_multi_group_budget_isolation(uint32_t hook_btf_id)
{
    enum { WORKERS = 3, GROUPS = 4, UNUSED_GROUP_BUDGET = 3 };
    const uint64_t group_ids[GROUPS] = {
        UINT64_C(0x1010101010101010),
        UINT64_C(0x2020202020202020),
        UINT64_C(0x3030303030303030),
        UINT64_C(0x4040404040404040),
    };
    const struct zh_task_record task_records[WORKERS] = {
        {
            .group_id = UINT64_C(0x1010101010101010), .generation = 901,
            .role = ZH_ROLE_SUPERVISOR, .lifecycle_state = ZH_LIFECYCLE_ACTIVE,
            .spawn_permit = 0, .policy_id = 1901,
        },
        {
            .group_id = UINT64_C(0x2020202020202020), .generation = 902,
            .role = ZH_ROLE_SUPERVISOR, .lifecycle_state = ZH_LIFECYCLE_ACTIVE,
            .spawn_permit = 0, .policy_id = 1902,
        },
        {
            .group_id = UINT64_C(0x3030303030303030), .generation = 903,
            .role = ZH_ROLE_SUPERVISOR, .lifecycle_state = ZH_LIFECYCLE_ACTIVE,
            .spawn_permit = 0, .policy_id = 1903,
        },
    };
    const struct zh_group_budget_record budget_records[GROUPS] = {
        {.generation = 901, .policy_id = 1901, .remaining = 1},
        {.generation = 902, .policy_id = 1902, .remaining = 1},
        {.generation = 903, .policy_id = 1903, .remaining = 0},
        {.generation = 904, .policy_id = 1904, .remaining = UNUSED_GROUP_BUDGET},
    };
    int btf_fd = zh_load_task_record_btf();
    if (btf_fd < 0)
        return -1;
    int task_map_fd = zh_create_typed_task_storage_map(btf_fd);
    close(btf_fd);
    int group_map_fd = zh_create_group_budget_map();
    if (task_map_fd < 0 || group_map_fd < 0) {
        if (task_map_fd >= 0) close(task_map_fd);
        if (group_map_fd >= 0) close(group_map_fd);
        return -1;
    }
    for (int i = 0; i < GROUPS; i++) {
        if (zh_update_group_budget(group_map_fd, group_ids[i],
                                   &budget_records[i]) != 0) {
            fprintf(stderr, "seed independent group %d budget: %s\\n", i, strerror(errno));
            close(group_map_fd); close(task_map_fd); return -1;
        }
    }
    int ready_pipe[2] = {-1, -1};
    int result_pipe[2] = {-1, -1};
    if (pipe(ready_pipe) != 0 || pipe(result_pipe) != 0) {
        if (ready_pipe[0] >= 0) close(ready_pipe[0]);
        if (ready_pipe[1] >= 0) close(ready_pipe[1]);
        if (result_pipe[0] >= 0) close(result_pipe[0]);
        if (result_pipe[1] >= 0) close(result_pipe[1]);
        close(group_map_fd); close(task_map_fd); return -1;
    }
    struct zh_group_race_shared *shared = mmap(NULL, sizeof(*shared),
        PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) {
        close(ready_pipe[0]); close(ready_pipe[1]);
        close(result_pipe[0]); close(result_pipe[1]);
        close(group_map_fd); close(task_map_fd); return -1;
    }
    atomic_init(&shared->start, 0);
    pid_t workers[WORKERS] = {-1, -1, -1};
    int worker_pidfds[WORKERS] = {-1, -1, -1};
    int prog_fd = -1;
    int link_fd = -1;
    int rc = -1;
    for (int i = 0; i < WORKERS; i++) {
        workers[i] = fork();
        if (workers[i] < 0) {
            fprintf(stderr, "fork multi-group worker %d: %s\\n", i, strerror(errno));
            goto out;
        }
        if (workers[i] == 0) {
            close(ready_pipe[0]);
            close(result_pipe[0]);
            int self_pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
            char ready = 'R';
            ssize_t ready_wrote = write(ready_pipe[1], &ready, 1);
            while (atomic_load_explicit(&shared->start, memory_order_acquire) == 0)
                sched_yield();
            struct zh_multi_group_worker_result result = {
                .worker_index = (uint32_t)i,
            };
            if (self_pidfd < 0 || ready_wrote != 1) {
                result.error = (uint32_t)(errno ? errno : EIO);
            } else {
                errno = 0;
                int spawn_rc = zh_typed_spawn_child_and_verify(task_map_fd,
                    self_pidfd, &task_records[i]);
                if (spawn_rc == 0) {
                    result.admitted = 1;
                    struct zh_group_budget_record own_budget = {};
                    if (zh_lookup_group_budget(group_map_fd, group_ids[i],
                                               &own_budget) != 0)
                        result.error = (uint32_t)(errno ? errno : EIO);
                    else
                        result.remaining = own_budget.remaining;
                    if (!result.error && own_budget.remaining == 0 &&
                        zh_typed_expect_fork_denied("supervisor after its own independent group budget was exhausted") == 0)
                        result.denied_after = 1;
                    else if (!result.error)
                        result.error = (uint32_t)(errno ? errno : EIO);
                } else if (errno == EPERM) {
                    result.denied_initial = 1;
                    struct zh_group_budget_record own_budget = {};
                    if (zh_lookup_group_budget(group_map_fd, group_ids[i],
                                               &own_budget) != 0)
                        result.error = (uint32_t)(errno ? errno : EIO);
                    else
                        result.remaining = own_budget.remaining;
                } else {
                    result.error = (uint32_t)(errno ? errno : EIO);
                }
            }
            if (self_pidfd >= 0) close(self_pidfd);
            ssize_t wrote = write(result_pipe[1], &result, sizeof(result));
            close(ready_pipe[1]); close(result_pipe[1]);
            close(group_map_fd); close(task_map_fd);
            munmap(shared, sizeof(*shared));
            _exit(wrote == (ssize_t)sizeof(result) && result.error == 0 ? 0 : 1);
        }
    }
    close(ready_pipe[1]); ready_pipe[1] = -1;
    close(result_pipe[1]); result_pipe[1] = -1;
    for (int i = 0; i < WORKERS; i++) {
        worker_pidfds[i] = (int)syscall(SYS_pidfd_open, workers[i], 0);
        if (worker_pidfds[i] < 0 ||
            zh_update_typed_pidfd(task_map_fd, worker_pidfds[i],
                                  &task_records[i]) != 0) {
            fprintf(stderr, "seed independent supervisor %d record: %s\\n", i, strerror(errno));
            goto out;
        }
    }
    if (zh_bpf(BPF_MAP_FREEZE, &(union bpf_attr){.map_fd = (uint32_t)task_map_fd}) != 0 ||
        zh_bpf(BPF_MAP_FREEZE, &(union bpf_attr){.map_fd = (uint32_t)group_map_fd}) != 0) {
        fprintf(stderr, "freeze independent group maps: %s\\n", strerror(errno));
        goto out;
    }
    prog_fd = zh_load_group_typed_task_alloc_program(task_map_fd,
                                                      group_map_fd,
                                                      hook_btf_id);
    if (prog_fd < 0)
        goto out;
    link_fd = zh_attach_lsm(prog_fd);
    if (link_fd < 0) {
        fprintf(stderr, "attach independent group budget hook: %s\\n", strerror(errno));
        goto out;
    }
    char ready[WORKERS];
    if (zh_read_exact(ready_pipe[0], ready, sizeof(ready)) != 0 ||
        ready[0] != 'R' || ready[1] != 'R' || ready[2] != 'R') {
        fprintf(stderr, "independent group supervisors did not reach barrier\\n");
        goto out;
    }
    atomic_store_explicit(&shared->start, 1, memory_order_release);
    struct zh_multi_group_worker_result results[WORKERS] = {};
    int result_seen[WORKERS] = {0, 0, 0};
    for (int i = 0; i < WORKERS; i++) {
        struct zh_multi_group_worker_result received = {};
        if (zh_read_exact(result_pipe[0], &received, sizeof(received)) != 0) {
            fprintf(stderr, "read independent group worker result %d: %s\\n", i, strerror(errno));
            goto out;
        }
        if (received.worker_index >= WORKERS || result_seen[received.worker_index]) {
            fprintf(stderr, "duplicate or invalid independent worker result index=%u\\n",
                    received.worker_index);
            goto out;
        }
        results[received.worker_index] = received;
        result_seen[received.worker_index] = 1;
    }
    uint32_t statuses[WORKERS] = {};
    for (int i = 0; i < WORKERS; i++) {
        int status = 0;
        while (waitpid(workers[i], &status, 0) < 0 && errno == EINTR) {}
        workers[i] = -1;
        statuses[i] = (uint32_t)status;
    }
    for (int i = 0; i < WORKERS; i++) {
        const int funded_group = i < 2;
        if (!result_seen[i] ||
            (funded_group && (results[i].admitted != 1 ||
                              results[i].denied_initial != 0 ||
                              results[i].remaining != 0 ||
                              results[i].denied_after != 1)) ||
            (!funded_group && (results[i].admitted != 0 ||
                               results[i].denied_initial != 1 ||
                               results[i].remaining != 0 ||
                               results[i].denied_after != 0)) ||
            results[i].error != 0 ||
            !WIFEXITED((int)statuses[i]) || WEXITSTATUS((int)statuses[i]) != 0) {
            fprintf(stderr, "independent group %d invariant failed: admitted=%u denied_initial=%u remaining=%u denied_after=%u error=%u status=%d\\n",
                    i, results[i].admitted, results[i].denied_initial,
                    results[i].remaining, results[i].denied_after,
                    results[i].error, statuses[i]);
            goto out;
        }
    }
    for (int i = 0; i < 3; i++) {
        struct zh_group_budget_record own_group = {};
        if (zh_lookup_group_budget(group_map_fd, group_ids[i], &own_group) != 0 ||
            own_group.remaining != 0 ||
            own_group.generation != budget_records[i].generation ||
            own_group.policy_id != budget_records[i].policy_id) {
            fprintf(stderr, "group %d final budget/identity mismatch\\n", i);
            goto out;
        }
    }
    struct zh_group_budget_record unused_group = {};
    if (zh_lookup_group_budget(group_map_fd, group_ids[3], &unused_group) != 0 ||
        unused_group.remaining != UNUSED_GROUP_BUDGET ||
        unused_group.generation != budget_records[3].generation ||
        unused_group.policy_id != budget_records[3].policy_id) {
        fprintf(stderr, "unused fourth group budget was modified by another group\\n");
        goto out;
    }
    errno = 0;
    if (zh_update_group_budget(group_map_fd, group_ids[0], &budget_records[0]) == 0 || errno != EPERM) {
        fprintf(stderr, "frozen group A budget permitted user update\\n");
        goto out;
    }
    printf("PASS: two funded groups spent independent budgets concurrently; zero-budget group could not borrow; unused fourth group retained %u tokens\\n",
           unused_group.remaining);
    rc = 0;
out:
    if (link_fd >= 0) close(link_fd);
    if (prog_fd >= 0) close(prog_fd);
    for (int i = 0; i < WORKERS; i++) {
        if (workers[i] > 0) {
            kill(workers[i], SIGKILL);
            while (waitpid(workers[i], NULL, 0) < 0 && errno == EINTR) {}
        }
        if (worker_pidfds[i] >= 0) close(worker_pidfds[i]);
    }
    if (ready_pipe[0] >= 0) close(ready_pipe[0]);
    if (ready_pipe[1] >= 0) close(ready_pipe[1]);
    if (result_pipe[0] >= 0) close(result_pipe[0]);
    if (result_pipe[1] >= 0) close(result_pipe[1]);
    munmap(shared, sizeof(*shared));
    close(group_map_fd); close(task_map_fd);
    return rc;
}

static int zh_test_shared_group_budget_nway(uint32_t hook_btf_id)
{
    enum { SUPERVISORS = 8, GROUP_BUDGET = 4 };
    const uint64_t group_id = UINT64_C(0xc001d00d76543210);
    const struct zh_task_record supervisor_record = {
        .group_id = UINT64_C(0xc001d00d76543210),
        .generation = 717,
        .role = ZH_ROLE_SUPERVISOR,
        .lifecycle_state = ZH_LIFECYCLE_ACTIVE,
        .spawn_permit = 0,
        .policy_id = 1717,
    };
    const struct zh_group_budget_record seeded_budget = {
        .generation = 717, .policy_id = 1717, .remaining = GROUP_BUDGET,
    };
    int btf_fd = zh_load_task_record_btf();
    if (btf_fd < 0)
        return -1;
    int task_map_fd = zh_create_typed_task_storage_map(btf_fd);
    close(btf_fd);
    int group_map_fd = zh_create_group_budget_map();
    if (task_map_fd < 0 || group_map_fd < 0) {
        if (task_map_fd >= 0) close(task_map_fd);
        if (group_map_fd >= 0) close(group_map_fd);
        return -1;
    }
    int ready_pipe[2] = {-1, -1};
    int result_pipe[2] = {-1, -1};
    if (pipe(ready_pipe) != 0 || pipe(result_pipe) != 0) {
        if (ready_pipe[0] >= 0) close(ready_pipe[0]);
        if (ready_pipe[1] >= 0) close(ready_pipe[1]);
        if (result_pipe[0] >= 0) close(result_pipe[0]);
        if (result_pipe[1] >= 0) close(result_pipe[1]);
        close(group_map_fd); close(task_map_fd); return -1;
    }
    struct zh_group_race_shared *shared = mmap(NULL, sizeof(*shared),
        PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) {
        close(ready_pipe[0]); close(ready_pipe[1]);
        close(result_pipe[0]); close(result_pipe[1]);
        close(group_map_fd); close(task_map_fd); return -1;
    }
    atomic_init(&shared->start, 0);
    if (zh_update_group_budget(group_map_fd, group_id, &seeded_budget) != 0) {
        fprintf(stderr, "seed N-way group budget: %s\\n", strerror(errno));
        munmap(shared, sizeof(*shared)); close(ready_pipe[0]); close(ready_pipe[1]);
        close(result_pipe[0]); close(result_pipe[1]); close(group_map_fd); close(task_map_fd);
        return -1;
    }

    pid_t supervisors[SUPERVISORS];
    int supervisor_pidfds[SUPERVISORS];
    for (int i = 0; i < SUPERVISORS; i++) {
        supervisors[i] = -1;
        supervisor_pidfds[i] = -1;
    }
    int prog_fd = -1;
    int link_fd = -1;
    int rc = -1;
    for (int i = 0; i < SUPERVISORS; i++) {
        supervisors[i] = fork();
        if (supervisors[i] < 0) {
            fprintf(stderr, "fork N-way supervisor %d: %s\\n", i, strerror(errno));
            goto out;
        }
        if (supervisors[i] == 0) {
            close(ready_pipe[0]);
            close(result_pipe[0]);
            int self_pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
            char ready = 'R';
            ssize_t ready_wrote = write(ready_pipe[1], &ready, 1);
            while (atomic_load_explicit(&shared->start, memory_order_acquire) == 0)
                sched_yield();
            struct zh_group_race_result result = {};
            if (self_pidfd < 0 || ready_wrote != 1) {
                result.error = (uint32_t)(errno ? errno : EIO);
            } else {
                errno = 0;
                int spawn_rc = zh_typed_spawn_child_and_verify(task_map_fd,
                    self_pidfd, &supervisor_record);
                if (spawn_rc == 0)
                    result.admitted = 1;
                else if (errno != EPERM)
                    result.error = (uint32_t)(errno ? errno : EIO);
            }
            if (self_pidfd >= 0) close(self_pidfd);
            ssize_t wrote_result = write(result_pipe[1], &result, sizeof(result));
            close(ready_pipe[1]); close(result_pipe[1]);
            close(group_map_fd); close(task_map_fd);
            munmap(shared, sizeof(*shared));
            _exit(wrote_result == (ssize_t)sizeof(result) && result.error == 0 ? 0 : 1);
        }
    }
    close(ready_pipe[1]); ready_pipe[1] = -1;
    close(result_pipe[1]); result_pipe[1] = -1;

    for (int i = 0; i < SUPERVISORS; i++) {
        supervisor_pidfds[i] = (int)syscall(SYS_pidfd_open, supervisors[i], 0);
        if (supervisor_pidfds[i] < 0 ||
            zh_update_typed_pidfd(task_map_fd, supervisor_pidfds[i],
                                  &supervisor_record) != 0) {
            fprintf(stderr, "seed N-way supervisor %d: %s\\n", i, strerror(errno));
            goto out;
        }
    }
    if (zh_bpf(BPF_MAP_FREEZE, &(union bpf_attr){.map_fd = (uint32_t)task_map_fd}) != 0 ||
        zh_bpf(BPF_MAP_FREEZE, &(union bpf_attr){.map_fd = (uint32_t)group_map_fd}) != 0) {
        fprintf(stderr, "freeze N-way group maps: %s\\n", strerror(errno));
        goto out;
    }
    prog_fd = zh_load_group_typed_task_alloc_program(task_map_fd,
                                                      group_map_fd,
                                                      hook_btf_id);
    if (prog_fd < 0)
        goto out;
    link_fd = zh_attach_lsm(prog_fd);
    if (link_fd < 0) {
        fprintf(stderr, "attach N-way group budget hook: %s\\n", strerror(errno));
        goto out;
    }

    char ready[SUPERVISORS];
    if (zh_read_exact(ready_pipe[0], ready, sizeof(ready)) != 0) {
        fprintf(stderr, "read N-way supervisor barrier: %s\\n", strerror(errno));
        goto out;
    }
    for (int i = 0; i < SUPERVISORS; i++) {
        if (ready[i] != 'R') {
            fprintf(stderr, "N-way supervisor %d missed admission barrier\\n", i);
            goto out;
        }
    }
    atomic_store_explicit(&shared->start, 1, memory_order_release);

    struct zh_group_race_result results[SUPERVISORS] = {};
    for (int i = 0; i < SUPERVISORS; i++) {
        if (zh_read_exact(result_pipe[0], &results[i], sizeof(results[i])) != 0) {
            fprintf(stderr, "read N-way supervisor result %d: %s\\n", i, strerror(errno));
            goto out;
        }
    }
    uint32_t statuses[SUPERVISORS] = {};
    for (int i = 0; i < SUPERVISORS; i++) {
        int status = 0;
        while (waitpid(supervisors[i], &status, 0) < 0 && errno == EINTR) {}
        supervisors[i] = -1;
        statuses[i] = (uint32_t)status;
    }
    uint32_t admitted = 0;
    uint32_t errors = 0;
    for (int i = 0; i < SUPERVISORS; i++) {
        admitted += results[i].admitted;
        errors += results[i].error;
        if (!WIFEXITED((int)statuses[i]) || WEXITSTATUS((int)statuses[i]) != 0)
            errors++;
    }
    struct zh_group_budget_record final_budget = {};
    if (errors || admitted != GROUP_BUDGET ||
        zh_lookup_group_budget(group_map_fd, group_id, &final_budget) != 0 ||
        final_budget.remaining != 0) {
        fprintf(stderr, "N-way shared budget invariant failed: admitted=%u expected=%u errors=%u remaining=%u\\n",
                admitted, GROUP_BUDGET, errors, final_budget.remaining);
        goto out;
    }
    errno = 0;
    struct zh_group_budget_record replenish = seeded_budget;
    if (zh_update_group_budget(group_map_fd, group_id, &replenish) == 0 || errno != EPERM) {
        fprintf(stderr, "N-way frozen group map permitted user-space replenish\\n");
        goto out;
    }
    printf("PASS: eight independent supervisors released concurrently against four group tokens; admitted=%u denied=%u; no overspend\\n",
           admitted, SUPERVISORS - admitted);
    rc = 0;
out:
    if (link_fd >= 0) close(link_fd);
    if (prog_fd >= 0) close(prog_fd);
    for (int i = 0; i < SUPERVISORS; i++) {
        if (supervisors[i] > 0) {
            kill(supervisors[i], SIGKILL);
            while (waitpid(supervisors[i], NULL, 0) < 0 && errno == EINTR) {}
        }
        if (supervisor_pidfds[i] >= 0) close(supervisor_pidfds[i]);
    }
    if (ready_pipe[0] >= 0) close(ready_pipe[0]);
    if (ready_pipe[1] >= 0) close(ready_pipe[1]);
    if (result_pipe[0] >= 0) close(result_pipe[0]);
    if (result_pipe[1] >= 0) close(result_pipe[1]);
    munmap(shared, sizeof(*shared));
    close(group_map_fd); close(task_map_fd);
    return rc;
}


struct zh_lookup_race_request { uint32_t iterations; };
struct zh_lookup_race_stats {
    uint32_t marker_hits, absent_hits, wrong_value_hits, unexpected_errors;
};
struct zh_lookup_race_worker { pid_t pid; int socket_fd; };

static void zh_lookup_race_worker_child(int sock, int map_fd)
{
    for (;;) {
        struct zh_lookup_race_request req = {};
        char control[CMSG_SPACE(sizeof(int))] = {};
        struct iovec iov = { .iov_base = &req, .iov_len = sizeof(req) };
        struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
                              .msg_control = control,
                              .msg_controllen = sizeof(control) };
        ssize_t n;
        do { n = recvmsg(sock, &msg, 0); } while (n < 0 && errno == EINTR);
        if (n != (ssize_t)sizeof(req)) _exit(91);
        if (!req.iterations) _exit(0);
        int pidfd = -1;
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c;
             c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
                c->cmsg_len >= CMSG_LEN(sizeof(int))) {
                memcpy(&pidfd, CMSG_DATA(c), sizeof(pidfd));
                break;
            }
        }
        if (pidfd < 0) _exit(92);
        struct zh_lookup_race_stats stats = {};
        for (uint32_t i = 0; i < req.iterations; i++) {
            int value = -1;
            if (zh_lookup_pidfd(map_fd, pidfd, &value) == 0) {
                if (value == ZH_MAGIC_CHILD) stats.marker_hits++;
                else stats.wrong_value_hits++;
            } else if (errno == ENOENT || errno == ESRCH) {
                stats.absent_hits++;
            } else {
                stats.unexpected_errors++;
            }
            if (i == 0) {
                char ready = 'R';
                if (write(sock, &ready, 1) != 1) _exit(93);
            }
        }
        close(pidfd);
        if (write(sock, &stats, sizeof(stats)) != (ssize_t)sizeof(stats))
            _exit(94);
    }
}

static int zh_lookup_race_worker_prepare(struct zh_lookup_race_worker *w,
                                         int map_fd)
{
    int sv[2];
    w->pid = -1; w->socket_fd = -1;
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0)
        return -1;
    pid_t pid = fork();
    if (pid < 0) { close(sv[0]); close(sv[1]); return -1; }
    if (pid == 0) {
        close(sv[0]);
        zh_lookup_race_worker_child(sv[1], map_fd);
        _exit(95);
    }
    close(sv[1]);
    w->pid = pid; w->socket_fd = sv[0];
    return 0;
}

static int zh_lookup_race_start(struct zh_lookup_race_worker *w, int pidfd,
                                uint32_t iterations)
{
    struct zh_lookup_race_request req = { .iterations = iterations };
    char control[CMSG_SPACE(sizeof(int))] = {};
    struct iovec iov = { .iov_base = &req, .iov_len = sizeof(req) };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
                          .msg_control = control,
                          .msg_controllen = sizeof(control) };
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (!c) { errno = EINVAL; return -1; }
    c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &pidfd, sizeof(pidfd));
    ssize_t n;
    do { n = sendmsg(w->socket_fd, &msg, MSG_NOSIGNAL); }
    while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof(req)) return -1;
    char ready = 0;
    do { n = read(w->socket_fd, &ready, 1); } while (n < 0 && errno == EINTR);
    return n == 1 && ready == 'R' ? 0 : -1;
}

static int zh_lookup_race_collect(struct zh_lookup_race_worker *w,
                                  struct zh_lookup_race_stats *stats)
{
    ssize_t n;
    do { n = read(w->socket_fd, stats, sizeof(*stats)); }
    while (n < 0 && errno == EINTR);
    return n == (ssize_t)sizeof(*stats) ? 0 : -1;
}

static void zh_lookup_race_worker_cleanup(struct zh_lookup_race_worker *w)
{
    if (w->socket_fd >= 0) {
        struct zh_lookup_race_request stop = {};
        (void)send(w->socket_fd, &stop, sizeof(stop), MSG_NOSIGNAL);
        close(w->socket_fd);
    }
    if (w->pid > 0) {
        int status = 0;
        while (waitpid(w->pid, &status, 0) < 0 && errno == EINTR) {}
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
            kill(w->pid, SIGKILL);
    }
    w->pid = -1; w->socket_fd = -1;
}

static int zh_test_task_storage_exit_race(int map_fd, int self_pidfd,
                                          struct zh_lookup_race_worker *w)
{
    const uint32_t iterations = 50000;
    const int rounds = 4;
    uint64_t markers = 0, absent = 0;
    for (int round = 0; round < rounds; round++) {
        if (zh_update_pidfd(map_fd, self_pidfd, ZH_PERMIT_AVAILABLE) != 0)
            return -1;
        int gate[2];
        if (pipe(gate) != 0) return -1;
        pid_t child = fork();
        if (child < 0) { close(gate[0]); close(gate[1]); return -1; }
        if (child == 0) {
            close(gate[1]); char token;
            while (read(gate[0], &token, 1) < 0 && errno == EINTR) {}
            close(gate[0]); _exit(0);
        }
        close(gate[0]);
        int pidfd = (int)syscall(SYS_pidfd_open, child, 0);
        if (pidfd < 0) {
            close(gate[1]); kill(child, SIGKILL); waitpid(child, NULL, 0);
            return -1;
        }
        if (zh_lookup_race_start(w, pidfd, iterations) != 0) {
            close(pidfd); close(gate[1]); kill(child, SIGKILL);
            waitpid(child, NULL, 0); return -1;
        }
        char token = 'G';
        ssize_t wrote;
        do { wrote = write(gate[1], &token, 1); }
        while (wrote < 0 && errno == EINTR);
        close(gate[1]);
        int status = 0; pid_t waited;
        do { waited = waitpid(child, &status, 0); }
        while (waited < 0 && errno == EINTR);
        close(pidfd);
        struct zh_lookup_race_stats stats = {};
        if (wrote != 1 || waited != child || !WIFEXITED(status) ||
            WEXITSTATUS(status) != 0 ||
            zh_lookup_race_collect(w, &stats) != 0 ||
            !stats.marker_hits || !stats.absent_hits ||
            stats.wrong_value_hits || stats.unexpected_errors) {
            fprintf(stderr, "exit-race round %d failed: marker=%u absent=%u wrong=%u errors=%u\n",
                    round + 1, stats.marker_hits, stats.absent_hits,
                    stats.wrong_value_hits, stats.unexpected_errors);
            return -1;
        }
        markers += stats.marker_hits; absent += stats.absent_hits;
        printf("PASS: task-storage lookup/exit race round %d marker=%u absent=%u wrong=%u errors=%u\n",
               round + 1, stats.marker_hits, stats.absent_hits,
               stats.wrong_value_hits, stats.unexpected_errors);
    }
    printf("PASS: concurrent task-storage lookup/exit stress total marker=%llu absent=%llu rounds=%d iterations_per_round=%u\n",
           (unsigned long long)markers, (unsigned long long)absent,
           rounds, iterations);
    return 0;
}

static int zh_spawn_and_check(int map_fd, int *retained_pidfd_out,
                              pid_t *retired_pid_out)
{
    if (retained_pidfd_out)
        *retained_pidfd_out = -1;
    if (retired_pid_out)
        *retired_pid_out = -1;

    int status_pipe[2];
    if (pipe(status_pipe) != 0) {
        fprintf(stderr, "pipe for child self-check: %s\n", strerror(errno));
        return -1;
    }

    pid_t child = fork();
    if (child < 0) {
        fprintf(stderr, "fork with available permit failed: %s\n", strerror(errno));
        close(status_pipe[0]);
        close(status_pipe[1]);
        return -1;
    }
    if (child == 0) {
        close(status_pipe[0]);
        errno = 0;
        pid_t nested = fork();
        int nested_result = 0;
        if (nested < 0 && errno == EPERM) {
            nested_result = 1;
        } else if (nested == 0) {
            _exit(90);
        } else if (nested > 0) {
            kill(nested, SIGKILL);
            waitpid(nested, NULL, 0);
        }
        ssize_t wrote = write(status_pipe[1], &nested_result, sizeof(nested_result));
        close(status_pipe[1]);
        if (wrote != (ssize_t)sizeof(nested_result))
            _exit(93);
        for (;;)
            pause();
    }

    close(status_pipe[1]);
    int nested_result = 0;
    ssize_t got;
    do {
        got = read(status_pipe[0], &nested_result, sizeof(nested_result));
    } while (got < 0 && errno == EINTR);
    close(status_pipe[0]);

    if (got != (ssize_t)sizeof(nested_result) || nested_result != 1) {
        fprintf(stderr, "child workload was not denied from spawning a descendant\n");
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        return -1;
    }
    puts("PASS: tagged workload cannot fork a descendant without a spawn permit");

    int child_pidfd = zh_child_pidfd_with_value(map_fd, child, ZH_MAGIC_CHILD);
    if (child_pidfd < 0) {
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        return -1;
    }

    printf("PASS: task_alloc attached child storage before child user code ran (pid=%ld)\n",
           (long)child);
    kill(child, SIGTERM);
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited != child) {
        fprintf(stderr, "waitpid for protected child failed: %s\n", strerror(errno));
        close(child_pidfd);
        return -1;
    }

    int stale_value = -1;
    errno = 0;
    int lookup_rc = zh_lookup_pidfd(map_fd, child_pidfd, &stale_value);
    int lookup_errno = errno;
    close(child_pidfd);
    if (lookup_rc == 0 || lookup_errno != ENOENT) {
        fprintf(stderr, "task storage remained visible after child reaping: rc=%d errno=%d value=0x%x\n",
                lookup_rc, lookup_errno, stale_value);
        return -1;
    }
    puts("PASS: task-storage lookup returns ENOENT after child exit and reaping");

    if (retired_pid_out)
        *retired_pid_out = child;
    if (retained_pidfd_out)
        *retained_pidfd_out = child_pidfd;
    else
        close(child_pidfd);
    return 0;
}


static int zh_read_pid_max(void)
{
    char buffer[64] = {};
    int fd = open("/proc/sys/kernel/pid_max", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t count;
    do {
        count = read(fd, buffer, sizeof(buffer) - 1);
    } while (count < 0 && errno == EINTR);
    int saved = errno;
    close(fd);
    if (count <= 0) {
        errno = count == 0 ? EIO : saved;
        return -1;
    }
    char *end = NULL;
    errno = 0;
    long value = strtol(buffer, &end, 10);
    if (errno || end == buffer || value < 301 || value > 4194304) {
        errno = EINVAL;
        return -1;
    }
    return (int)value;
}


static int zh_write_pid_max(int value)
{
    char buffer[32];
    int length = snprintf(buffer, sizeof(buffer), "%d\n", value);
    if (length <= 0 || (size_t)length >= sizeof(buffer)) {
        errno = EINVAL;
        return -1;
    }
    int fd = open("/proc/sys/kernel/pid_max", O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t count;
    do {
        count = write(fd, buffer, (size_t)length);
    } while (count < 0 && errno == EINTR);
    int saved = errno;
    close(fd);
    if (count != length) {
        errno = count < 0 ? saved : EIO;
        return -1;
    }
    return 0;
}


static int zh_test_pid_reuse(int map_fd, int self_pidfd)
{
    const int narrowed_pid_max = 301;
    const pid_t reusable_pid = 300;
    int original_pid_max = zh_read_pid_max();
    int old_pidfd = -1;
    int new_pidfd = -1;
    int result = -1;

    if (original_pid_max < 0) {
        fprintf(stderr, "read guest pid_max: %s\n", strerror(errno));
        return -1;
    }
    printf("PID_REUSE_BEGIN target_pid=%ld original_pid_max=%d narrowed_pid_max=%d\n",
           (long)reusable_pid, original_pid_max, narrowed_pid_max);
    if (zh_write_pid_max(narrowed_pid_max) != 0) {
        fprintf(stderr, "narrow guest pid_max: %s\n", strerror(errno));
        return -1;
    }
    int effective_pid_max = zh_read_pid_max();
    printf("PID_REUSE_CONFIG requested_pid_max=%d effective_pid_max=%d\n",
           narrowed_pid_max, effective_pid_max);
    if (effective_pid_max != narrowed_pid_max) {
        fprintf(stderr, "guest pid_max read-back mismatch\n");
        goto restore;
    }

    for (int attempt = 0; attempt < 400; attempt++) {
        if (zh_update_pidfd(map_fd, self_pidfd, ZH_PERMIT_AVAILABLE) != 0) {
            fprintf(stderr, "re-arm supervisor permit at PID allocation %d: %s\n",
                    attempt + 1, strerror(errno));
            goto restore;
        }

        int gate[2] = {-1, -1};
        if (pipe(gate) != 0) {
            fprintf(stderr, "PID reuse gate pipe: %s\n", strerror(errno));
            goto restore;
        }
        pid_t child = fork();
        if (child < 0) {
            fprintf(stderr, "fork at PID allocation %d: %s\n",
                    attempt + 1, strerror(errno));
            close(gate[0]);
            close(gate[1]);
            goto restore;
        }
        if (child == 0) {
            close(gate[1]);
            char token = 0;
            ssize_t count;
            do {
                count = read(gate[0], &token, sizeof(token));
            } while (count < 0 && errno == EINTR);
            close(gate[0]);
            _exit(0);
        }
        close(gate[0]);

        if (child != reusable_pid) {
            close(gate[1]);
            int status = 0;
            pid_t waited;
            do {
                waited = waitpid(child, &status, 0);
            } while (waited < 0 && errno == EINTR);
            if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                fprintf(stderr, "intermediate PID %ld did not reap cleanly\n",
                        (long)child);
                goto restore;
            }
            if (attempt < 3 || (attempt + 1) % 50 == 0)
                printf("PID_REUSE_SCAN allocation=%d pid=%ld\n",
                       attempt + 1, (long)child);
            continue;
        }

        printf("PID_REUSE_RETIRED_CANDIDATE pid=%ld allocation=%d\n",
               (long)child, attempt + 1);
        old_pidfd = (int)syscall(SYS_pidfd_open, child, 0);
        if (old_pidfd < 0) {
            fprintf(stderr, "pidfd_open retired PID: %s\n", strerror(errno));
            close(gate[1]);
            kill(child, SIGKILL);
            waitpid(child, NULL, 0);
            goto restore;
        }
        int marker = -1;
        if (zh_lookup_pidfd(map_fd, old_pidfd, &marker) != 0 ||
            marker != ZH_MAGIC_CHILD) {
            fprintf(stderr, "retired candidate marker mismatch: value=0x%x errno=%s\n",
                    marker, strerror(errno));
            close(gate[1]);
            kill(child, SIGKILL);
            waitpid(child, NULL, 0);
            goto restore;
        }
        char token = 'G';
        ssize_t wrote;
        do {
            wrote = write(gate[1], &token, sizeof(token));
        } while (wrote < 0 && errno == EINTR);
        close(gate[1]);
        int status = 0;
        pid_t waited;
        do {
            waited = waitpid(child, &status, 0);
        } while (waited < 0 && errno == EINTR);
        if (wrote != (ssize_t)sizeof(token) || waited != child ||
            !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "retired PID 300 child did not exit/reap cleanly\n");
            goto restore;
        }
        int stale_value = -1;
        errno = 0;
        int old_lookup_rc = zh_lookup_pidfd(map_fd, old_pidfd, &stale_value);
        if (old_lookup_rc == 0 || errno != ENOENT) {
            fprintf(stderr, "retired PIDFD expected ENOENT before reuse: rc=%d errno=%d value=0x%x\n",
                    old_lookup_rc, errno, stale_value);
            goto restore;
        }
        puts("PASS: PID 300 task-storage lookup returns ENOENT after exit and reaping");
        break;
    }

    if (old_pidfd < 0) {
        fprintf(stderr, "PID 300 was not allocated within the bounded scan\n");
        goto restore;
    }

    if (zh_update_pidfd(map_fd, self_pidfd, ZH_PERMIT_AVAILABLE) != 0) {
        fprintf(stderr, "re-arm supervisor for PID 300 reuse: %s\n", strerror(errno));
        goto restore;
    }
    int gate[2] = {-1, -1};
    if (pipe(gate) != 0) {
        fprintf(stderr, "reused PID gate pipe: %s\n", strerror(errno));
        goto restore;
    }
    pid_t reused_child = fork();
    if (reused_child < 0) {
        fprintf(stderr, "fork to reuse PID 300: %s\n", strerror(errno));
        close(gate[0]);
        close(gate[1]);
        goto restore;
    }
    if (reused_child == 0) {
        close(gate[1]);
        char token = 0;
        ssize_t count;
        do {
            count = read(gate[0], &token, sizeof(token));
        } while (count < 0 && errno == EINTR);
        close(gate[0]);
        _exit(0);
    }
    close(gate[0]);
    printf("PID_REUSE_NEW_TASK pid=%ld\n", (long)reused_child);
    if (reused_child != reusable_pid) {
        fprintf(stderr, "expected reused PID 300, got %ld\n", (long)reused_child);
        close(gate[1]);
        kill(reused_child, SIGKILL);
        waitpid(reused_child, NULL, 0);
        goto restore;
    }

    new_pidfd = (int)syscall(SYS_pidfd_open, reused_child, 0);
    if (new_pidfd < 0) {
        fprintf(stderr, "pidfd_open reused PID 300: %s\n", strerror(errno));
        close(gate[1]);
        kill(reused_child, SIGKILL);
        waitpid(reused_child, NULL, 0);
        goto restore;
    }
    int new_value = -1;
    if (zh_lookup_pidfd(map_fd, new_pidfd, &new_value) != 0 ||
        new_value != ZH_MAGIC_CHILD) {
        fprintf(stderr, "new PIDFD marker mismatch: value=0x%x errno=%s\n",
                new_value, strerror(errno));
        close(gate[1]);
        kill(reused_child, SIGKILL);
        waitpid(reused_child, NULL, 0);
        goto restore;
    }

    int stale_value = -1;
    errno = 0;
    int old_lookup_rc = zh_lookup_pidfd(map_fd, old_pidfd, &stale_value);
    int old_lookup_errno = errno;
    if (old_lookup_rc == 0 || old_lookup_errno != ENOENT) {
        fprintf(stderr, "old PIDFD resolved after numeric PID reuse: rc=%d errno=%d value=0x%x\n",
                old_lookup_rc, old_lookup_errno, stale_value);
        close(gate[1]);
        kill(reused_child, SIGKILL);
        waitpid(reused_child, NULL, 0);
        goto restore;
    }
    errno = 0;
    long old_signal_rc = syscall(SYS_pidfd_send_signal, old_pidfd, 0, NULL, 0);
    int old_signal_errno = errno;
    if (old_signal_rc == 0 || old_signal_errno != ESRCH) {
        fprintf(stderr, "old PIDFD signal-0 expected ESRCH: rc=%ld errno=%d\n",
                old_signal_rc, old_signal_errno);
        close(gate[1]);
        kill(reused_child, SIGKILL);
        waitpid(reused_child, NULL, 0);
        goto restore;
    }
    if (syscall(SYS_pidfd_send_signal, new_pidfd, 0, NULL, 0) != 0) {
        fprintf(stderr, "new PIDFD signal-0 liveness check failed: %s\n",
                strerror(errno));
        close(gate[1]);
        kill(reused_child, SIGKILL);
        waitpid(reused_child, NULL, 0);
        goto restore;
    }

    char token = 'G';
    ssize_t wrote;
    do {
        wrote = write(gate[1], &token, sizeof(token));
    } while (wrote < 0 && errno == EINTR);
    close(gate[1]);
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(reused_child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (wrote != (ssize_t)sizeof(token) || waited != reused_child ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "reused PID 300 child did not exit/reap cleanly\n");
        goto restore;
    }

    puts("PASS: numeric PID 300 was reused by a distinct task");
    puts("PASS: fresh PIDFD resolves the new task-storage marker while retained old PIDFD remains ENOENT");
    puts("PASS: pidfd_send_signal(0) returns ESRCH for old PIDFD and succeeds for new PIDFD");
    result = 0;

restore:
    if (new_pidfd >= 0)
        close(new_pidfd);
    if (old_pidfd >= 0)
        close(old_pidfd);
    if (zh_write_pid_max(original_pid_max) != 0) {
        fprintf(stderr, "restore guest pid_max to %d failed: %s\n",
                original_pid_max, strerror(errno));
        result = -1;
    } else if (result == 0) {
        puts("PASS: guest pid_max restored after isolated PID reuse test");
    }
    return result;
}

static int zh_expect_clone3_denied(void)
{
#ifdef SYS_clone3
    struct {
        uint64_t flags;
        uint64_t exit_signal;
        const char *label;
    } variants[16] = {
        {0, SIGCHLD, "clone3"},
        {CLONE_VM, SIGCHLD, "clone3 CLONE_VM"},
        {CLONE_FS, SIGCHLD, "clone3 CLONE_FS"},
        {CLONE_FILES, SIGCHLD, "clone3 CLONE_FILES"},
        {CLONE_SIGHAND | CLONE_VM, SIGCHLD,
         "clone3 CLONE_SIGHAND|CLONE_VM"},
        {CLONE_SYSVSEM, SIGCHLD, "clone3 CLONE_SYSVSEM"},
    };
    size_t variant_count = 6;
    /* Exercise namespace creation through the same task_alloc boundary.
     * These are disposable-guest negative tests: namespace creation must be
     * rejected before a new task can be published into an unpermitted group. */
#ifdef CLONE_NEWNS
    variants[variant_count].flags = CLONE_NEWNS;
    variants[variant_count].exit_signal = SIGCHLD;
    variants[variant_count].label = "clone3 CLONE_NEWNS";
    variant_count++;
#endif
#ifdef CLONE_NEWCGROUP
    variants[variant_count].flags = CLONE_NEWCGROUP;
    variants[variant_count].exit_signal = SIGCHLD;
    variants[variant_count].label = "clone3 CLONE_NEWCGROUP";
    variant_count++;
#endif
#ifdef CLONE_NEWUTS
    variants[variant_count].flags = CLONE_NEWUTS;
    variants[variant_count].exit_signal = SIGCHLD;
    variants[variant_count].label = "clone3 CLONE_NEWUTS";
    variant_count++;
#endif
#ifdef CLONE_NEWIPC
    variants[variant_count].flags = CLONE_NEWIPC;
    variants[variant_count].exit_signal = SIGCHLD;
    variants[variant_count].label = "clone3 CLONE_NEWIPC";
    variant_count++;
#endif
#ifdef CLONE_NEWUSER
    variants[variant_count].flags = CLONE_NEWUSER;
    variants[variant_count].exit_signal = SIGCHLD;
    variants[variant_count].label = "clone3 CLONE_NEWUSER";
    variant_count++;
#endif
#ifdef CLONE_NEWPID
    variants[variant_count].flags = CLONE_NEWPID;
    variants[variant_count].exit_signal = SIGCHLD;
    variants[variant_count].label = "clone3 CLONE_NEWPID";
    variant_count++;
#endif
#ifdef CLONE_NEWNET
    variants[variant_count].flags = CLONE_NEWNET;
    variants[variant_count].exit_signal = SIGCHLD;
    variants[variant_count].label = "clone3 CLONE_NEWNET";
    variant_count++;
#endif
#ifdef CLONE_NEWTIME
    variants[variant_count].flags = CLONE_NEWTIME;
    variants[variant_count].exit_signal = SIGCHLD;
    variants[variant_count].label = "clone3 CLONE_NEWTIME";
    variant_count++;
#endif
    for (size_t i = 0; i < variant_count; i++) {
        struct clone_args args = {};
        args.flags = variants[i].flags;
        args.exit_signal = variants[i].exit_signal;
        errno = 0;
        long result = syscall(SYS_clone3, &args, sizeof(args));
        if (result == 0)
            _exit(91);
        if (result < 0 && errno == EPERM) {
            printf("PASS: task_alloc denied %s without a permit\n",
                   variants[i].label);
            continue;
        }
        if (result > 0)
            waitpid((pid_t)result, NULL, 0);
        fprintf(stderr, "%s denial expected EPERM, result=%ld errno=%d (%s)\n",
                variants[i].label, result, errno, strerror(errno));
        return -1;
    }

    /* CLONE_PARENT is rejected by clone3 validation before task_alloc. */
    struct clone_args parent_args = {};
    parent_args.flags = CLONE_PARENT;
    parent_args.exit_signal = SIGCHLD;
    errno = 0;
    long parent_result = syscall(SYS_clone3, &parent_args, sizeof(parent_args));
    if (parent_result == 0)
        _exit(92);
    if (parent_result > 0)
        waitpid((pid_t)parent_result, NULL, 0);
    if (parent_result < 0 && errno == EINVAL) {
        puts("PASS: clone3 CLONE_PARENT rejected by syscall validation before task_alloc (not counted as hook denial)");
        return 0;
    }
    fprintf(stderr, "clone3 CLONE_PARENT expected pre-hook EINVAL, result=%ld errno=%d (%s)\n",
            parent_result, errno, strerror(errno));
    return -1;
#else
    fprintf(stderr, "clone3 syscall number is unavailable in build headers\n");
    return -1;
#endif
}

static int zh_expect_clone3_namespace_pairs_denied(void)
{
#ifdef SYS_clone3
    /* Pair the new-user namespace with each other namespace type. Linux
     * creates the user namespace first for this combined form, so the
     * remaining namespace setup is valid for a privileged disposable guest.
     * Every attempted child must still be rejected by task_alloc because
     * this supervisor has no remaining admission permit. */
    const struct {
        uint64_t flags;
        const char *label;
    } variants[] = {
        {CLONE_NEWUSER | CLONE_NEWNS, "CLONE_NEWUSER|CLONE_NEWNS"},
        {CLONE_NEWUSER | CLONE_NEWCGROUP, "CLONE_NEWUSER|CLONE_NEWCGROUP"},
        {CLONE_NEWUSER | CLONE_NEWUTS, "CLONE_NEWUSER|CLONE_NEWUTS"},
        {CLONE_NEWUSER | CLONE_NEWIPC, "CLONE_NEWUSER|CLONE_NEWIPC"},
        {CLONE_NEWUSER | CLONE_NEWPID, "CLONE_NEWUSER|CLONE_NEWPID"},
        {CLONE_NEWUSER | CLONE_NEWNET, "CLONE_NEWUSER|CLONE_NEWNET"},
#ifdef CLONE_NEWTIME
        {CLONE_NEWUSER | CLONE_NEWTIME, "CLONE_NEWUSER|CLONE_NEWTIME"},
#endif
    };

    for (size_t i = 0; i < sizeof(variants) / sizeof(variants[0]); i++) {
        struct clone_args args = {};
        args.flags = variants[i].flags;
        args.exit_signal = SIGCHLD;
        errno = 0;
        long result = syscall(SYS_clone3, &args, sizeof(args));
        if (result == 0)
            _exit(93);
        if (result < 0 && errno == EPERM) {
            printf("PASS: task_alloc denied clone3 namespace pair %s without a permit\n",
                   variants[i].label);
            continue;
        }
        if (result > 0)
            waitpid((pid_t)result, NULL, 0);
        fprintf(stderr,
                "clone3 namespace pair %s denial expected EPERM, result=%ld errno=%d (%s)\n",
                variants[i].label, result, errno, strerror(errno));
        return -1;
    }
    puts("PASS: clone3 namespace pair matrix denied every valid NEWUSER combination");
    return 0;
#else
    fprintf(stderr, "clone3 syscall number is unavailable in build headers\n");
    return -1;
#endif
}

static int zh_expect_vfork_denied(void)
{
    errno = 0;
    pid_t result = vfork();
    if (result == 0)
        _exit(92);
    if (result < 0 && errno == EPERM) {
        puts("PASS: task_alloc denied vfork without a permit");
        return 0;
    }
    if (result > 0)
        waitpid(result, NULL, 0);
    fprintf(stderr, "vfork denial expected EPERM, result=%ld errno=%d (%s)\n",
            (long)result, errno, strerror(errno));
    return -1;
}

static int zh_plain_clone_child(void *unused)
{
    (void)unused;
    return 0;
}


static int zh_expect_legacy_clone_denied(void)
{
    const size_t stack_size = 64U * 1024U;
    void *stack = mmap(NULL, stack_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (stack == MAP_FAILED) {
        fprintf(stderr, "mmap for clone stack: %s\n", strerror(errno));
        return -1;
    }

    struct {
        int flags;
        const char *label;
    } variants[] = {
        {SIGCHLD, "legacy clone"},
        {CLONE_PARENT | SIGCHLD, "legacy clone CLONE_PARENT"},
    };

    for (size_t i = 0; i < sizeof(variants) / sizeof(variants[0]); i++) {
        errno = 0;
        int child = clone(zh_plain_clone_child, (char *)stack + stack_size,
                          variants[i].flags, NULL);
        if (child < 0 && errno == EPERM) {
            printf("PASS: task_alloc denied %s without a permit\n",
                   variants[i].label);
            continue;
        }
        if (child > 0)
            waitpid(child, NULL, 0);
        munmap(stack, stack_size);
        fprintf(stderr, "%s denial expected EPERM, result=%d errno=%d (%s)\n",
                variants[i].label, child, errno, strerror(errno));
        return -1;
    }

    munmap(stack, stack_size);
    return 0;
}

static int zh_thread_child(void *opaque)
{
    atomic_int *done = opaque;
    atomic_store_explicit(done, 1, memory_order_release);
    return 0;
}

static int zh_expect_clone_thread_denied(void)
{
    const size_t stack_size = 64U * 1024U;
    void *stack = mmap(NULL, stack_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (stack == MAP_FAILED) {
        fprintf(stderr, "mmap for CLONE_THREAD stack: %s\n", strerror(errno));
        return -1;
    }

    atomic_int done = ATOMIC_VAR_INIT(0);
    int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                CLONE_THREAD | CLONE_SYSVSEM;
    errno = 0;
    int thread_id = clone(zh_thread_child, (char *)stack + stack_size,
                          flags, &done);
    if (thread_id < 0 && errno == EPERM) {
        munmap(stack, stack_size);
        puts("PASS: task_alloc denied CLONE_THREAD without a permit");
        return 0;
    }
    if (thread_id > 0) {
        for (unsigned i = 0; i < 1000000U &&
             atomic_load_explicit(&done, memory_order_acquire) == 0; i++)
            sched_yield();
        if (atomic_load_explicit(&done, memory_order_acquire) == 1)
            munmap(stack, stack_size);
        fprintf(stderr, "CLONE_THREAD unexpectedly succeeded (tid=%d)\n", thread_id);
        return -1;
    }
    munmap(stack, stack_size);
    fprintf(stderr, "CLONE_THREAD denial expected EPERM, result=%d errno=%d (%s)\n",
            thread_id, errno, strerror(errno));
    return -1;
}

int main(int argc, char **argv)
{
    struct zh_btf_blob btf = {};
    int btf_fd = -1;
    int map_fd = -1;
    int typed_map_fd = -1;
    int program_fd = -1;
    int link_fd = -1;
    int self_pidfd = -1;
    int retired_child_pidfd = -1;
    pid_t retired_child_pid = -1;
    int rc = 1;
    struct zh_untracked_worker untracked = {
        .pid = -1, .command_fd = -1, .result_fd = -1
    };
    struct zh_lookup_race_worker lookup_race = {
        .pid = -1, .socket_fd = -1
    };

    if (argc == 2 && strcmp(argv[1], "--inspect-btf") == 0) {
        if (zh_btf_open(&btf, "/sys/kernel/btf/vmlinux") != 0) {
            fprintf(stderr, "BTF inspect failed: %s\n", strerror(errno));
            free(btf.data);
            return 1;
        }
        printf("BTF_INSPECT_PASS int_type_id=%u bpf_lsm_task_alloc_id=%u bpf_lsm_bpf_id=%u\n",
               btf.int_type_id, btf.task_alloc_type_id, btf.bpf_hook_type_id);
        free(btf.data);
        return 0;
    }
    if (argc != 1) {
        fprintf(stderr, "usage: %s [--inspect-btf]\n", argv[0]);
        return 2;
    }

    puts("ZH015_TASK_STORAGE_SPAWN_PROBE_BEGIN");
    fflush(stdout);

    if (zh_btf_open(&btf, "/sys/kernel/btf/vmlinux") != 0) {
        fprintf(stderr, "read/parse vmlinux BTF: %s\n", strerror(errno));
        goto out;
    }
    printf("BTF: int_type_id=%u bpf_lsm_task_alloc_id=%u bpf_lsm_bpf_id=%u\n",
           btf.int_type_id, btf.task_alloc_type_id, btf.bpf_hook_type_id);

    btf_fd = zh_vmlinux_btf_fd();
    if (btf_fd < 0) {
        fprintf(stderr, "BPF_BTF_GET_FD_BY_ID(vmlinux): %s\n", strerror(errno));
        goto out;
    }
    printf("PASS: opened kernel vmlinux BTF object (fd=%d)\n", btf_fd);

    int plain_map_fd = zh_create_plain_array_map();
    if (plain_map_fd < 0) {
        fprintf(stderr, "BPF_MAP_CREATE(plain ARRAY control) failed: %s\n", strerror(errno));
        goto out;
    }
    puts("PASS: plain ARRAY map create control");
    close(plain_map_fd);

    int user_btf_fd = zh_load_minimal_int_btf();
    if (user_btf_fd < 0)
        goto out;
    puts("PASS: loaded minimal userspace BTF object containing signed int");

    map_fd = zh_create_task_storage_map(user_btf_fd, 1);
    close(user_btf_fd);
    if (map_fd < 0) {
        fprintf(stderr, "BPF_MAP_CREATE(TASK_STORAGE with user BTF): %s\n", strerror(errno));
        goto out;
    }
    puts("PASS: TASK_STORAGE created with userspace BTF int key/value, key_size=4, max_entries=0, NO_PREALLOC");

    self_pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
    if (self_pidfd < 0) {
        fprintf(stderr, "pidfd_open(self): %s\n", strerror(errno));
        goto out;
    }

    if (zh_test_typed_task_record(self_pidfd, &typed_map_fd) != 0)
        goto out;

    int permit = ZH_PERMIT_AVAILABLE;
    if (zh_update_pidfd(map_fd, self_pidfd, permit) != 0) {
        fprintf(stderr, "TASK_STORAGE pidfd update(self): %s\n", strerror(errno));
        goto out;
    }
    int readback = -1;
    if (zh_lookup_pidfd(map_fd, self_pidfd, &readback) != 0 ||
        readback != ZH_PERMIT_AVAILABLE) {
        fprintf(stderr, "TASK_STORAGE pidfd lookup(self) mismatch: value=%d errno=%s\n",
                readback, strerror(errno));
        goto out;
    }
    puts("PASS: userspace pidfd-keyed task-storage update and lookup");

    if (zh_untracked_worker_prepare(&untracked) != 0)
        goto out;
    if (zh_lookup_race_worker_prepare(&lookup_race, map_fd) != 0)
        goto out;

    program_fd = zh_load_task_alloc_program(map_fd, btf.task_alloc_type_id);
    if (program_fd < 0)
        goto out;

    link_fd = zh_attach_lsm(program_fd);
    if (link_fd < 0) {
        fprintf(stderr, "BPF_LINK_CREATE(task_alloc): %s\n", strerror(errno));
        goto out;
    }
    puts("PASS: sleepable BPF LSM task_alloc hook attached in disposable QEMU guest");

    if (zh_untracked_worker_run(&untracked) != 0)
        goto out;

    if (zh_spawn_and_check(map_fd, &retired_child_pidfd,
                           &retired_child_pid) != 0)
        goto out;

    readback = -1;
    if (zh_lookup_pidfd(map_fd, self_pidfd, &readback) != 0 ||
        readback != ZH_PERMIT_CONSUMED) {
        fprintf(stderr, "permit not consumed: value=%d errno=%s\n",
                readback, strerror(errno));
        goto out;
    }
    puts("PASS: one-shot spawn permit changed from 1 to 0");

    errno = 0;
    pid_t denied = fork();
    if (denied == 0) {
        _exit(99);
    }
    if (denied > 0) {
        kill(denied, SIGKILL);
        waitpid(denied, NULL, 0);
        fprintf(stderr, "FAIL: second fork unexpectedly succeeded without a permit\n");
        goto out;
    }
    if (errno != EPERM) {
        fprintf(stderr, "FAIL: unpermitted fork returned errno=%d (%s), expected EPERM\n",
                errno, strerror(errno));
        goto out;
    }
    puts("PASS: task_alloc denied a second fork after the permit was consumed");

    if (zh_expect_legacy_clone_denied() != 0 ||
        zh_expect_clone3_denied() != 0 ||
        zh_expect_clone3_namespace_pairs_denied() != 0 ||
        zh_expect_vfork_denied() != 0 ||
        zh_expect_clone_thread_denied() != 0)
        goto out;

    if (zh_test_pid_reuse(map_fd, self_pidfd) != 0)
        goto out;
    if (zh_test_task_storage_exit_race(map_fd, self_pidfd, &lookup_race) != 0)
        goto out;
    if (retired_child_pidfd >= 0) {
        close(retired_child_pidfd);
        retired_child_pidfd = -1;
    }

    permit = ZH_PERMIT_AVAILABLE;
    if (zh_update_pidfd(map_fd, self_pidfd, permit) != 0) {
        fprintf(stderr, "re-arm permit through pidfd map update: %s\n", strerror(errno));
        goto out;
    }
    puts("PASS: supervisor re-armed its one-shot permit through pidfd map update");

    if (zh_spawn_and_check(map_fd, NULL, NULL) != 0)
        goto out;
    readback = -1;
    if (zh_lookup_pidfd(map_fd, self_pidfd, &readback) != 0 ||
        readback != ZH_PERMIT_CONSUMED) {
        fprintf(stderr, "second permit not consumed: value=%d errno=%s\n",
                readback, strerror(errno));
        goto out;
    }
    puts("PASS: re-armed permit admitted exactly one further child");

    /* Detach the legacy-u32 hook before exercising the typed-record hook. */
    close(link_fd); link_fd = -1;
    close(program_fd); program_fd = -1;
    if (zh_test_typed_task_alloc_hook(typed_map_fd, self_pidfd,
                                      btf.task_alloc_type_id) != 0)
        goto out;
    if (zh_test_readonly_user_task_storage(btf.task_alloc_type_id) != 0)
        goto out;
    if (zh_test_frozen_typed_admission(btf.task_alloc_type_id) != 0)
        goto out;
    if (zh_test_shared_group_budget(btf.task_alloc_type_id) != 0 ||
        zh_test_group_identity_binding(btf.task_alloc_type_id, 1) != 0 ||
        zh_test_group_identity_binding(btf.task_alloc_type_id, 2) != 0 ||
        zh_test_group_identity_binding(btf.task_alloc_type_id, 3) != 0 ||
        zh_test_shared_group_budget_race(btf.task_alloc_type_id) != 0 ||
        zh_test_multi_group_budget_isolation(btf.task_alloc_type_id) != 0 ||
        zh_test_shared_group_budget_nway(btf.task_alloc_type_id) != 0 ||
        zh_test_bpf_command_custody(btf.bpf_hook_type_id) != 0)
        goto out;

    puts("ZH015_TASK_STORAGE_SPAWN_PROBE_PASS");
    rc = 0;

out:
    zh_lookup_race_worker_cleanup(&lookup_race);
    zh_untracked_worker_cleanup(&untracked);
    if (link_fd >= 0)
        close(link_fd);
    if (program_fd >= 0)
        close(program_fd);
    if (retired_child_pidfd >= 0)
        close(retired_child_pidfd);
    if (self_pidfd >= 0)
        close(self_pidfd);
    if (map_fd >= 0)
        close(map_fd);
    if (typed_map_fd >= 0)
        close(typed_map_fd);
    if (btf_fd >= 0)
        close(btf_fd);
    free(btf.data);
    if (rc != 0)
        puts("ZH015_TASK_STORAGE_SPAWN_PROBE_FAIL");
    fflush(stdout);
    return rc;
}
