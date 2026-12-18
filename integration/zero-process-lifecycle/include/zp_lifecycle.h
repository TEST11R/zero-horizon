#ifndef ZP_LIFECYCLE_H
#define ZP_LIFECYCLE_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#define ZP_GROUP_MAX_MEMBERS 32u
#define ZP_RELEASE_BYTE 0xA5u
enum zp_group_state { ZP_GROUP_EMPTY=0, ZP_GROUP_PREPARING, ZP_GROUP_FROZEN,
    ZP_GROUP_DRAINING, ZP_GROUP_STOPPED, ZP_GROUP_FAILED_CLOSED };
enum zp_member_role { ZP_ROLE_SUPERVISOR=1, ZP_ROLE_MINI_HORIZON=2, ZP_ROLE_PROVIDER=3 };
enum zp_member_state { ZP_MEMBER_EMPTY=0, ZP_MEMBER_HELD, ZP_MEMBER_ENROLLED, ZP_MEMBER_RELEASED };
struct zp_process_ref {
    uint64_t generation, start_ticks, pid_ns_device, pid_ns_inode;
    uint32_t slot;
    pid_t pid;
    enum zp_member_role role;
};
struct zp_member { struct zp_process_ref ref; int pidfd, release_fd; enum zp_member_state state; };
struct zp_group {
    uint64_t generation;
    pid_t owner_pid;
    enum zp_group_state state;
    size_t member_count;
    struct zp_member members[ZP_GROUP_MAX_MEMBERS];
};
typedef int (*zp_enroll_fn)(const struct zp_process_ref *, void *);
typedef int (*zp_arm_fn)(uint64_t, size_t, void *);
int zp_group_init(struct zp_group *, uint64_t);
int zp_group_admit_held(struct zp_group *, pid_t, int, enum zp_member_role, struct zp_process_ref *);
int zp_group_freeze(struct zp_group *, zp_enroll_fn, zp_arm_fn, void *);
int zp_group_release_all(struct zp_group *);
int zp_group_validate_ref(struct zp_group *, const struct zp_process_ref *);
int zp_group_shutdown(struct zp_group *, int);
int zp_group_abort(struct zp_group *);
int zp_group_destroy(struct zp_group *);
#endif
