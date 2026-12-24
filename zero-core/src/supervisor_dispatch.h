#ifndef ARCUM_SUPERVISOR_DISPATCH_H
#define ARCUM_SUPERVISOR_DISPATCH_H

#include <stddef.h>
#include <stdint.h>

#define ARCUM_SUPERVISOR_DISPATCH_MAGIC UINT32_C(0x5a445731)
#define ARCUM_SUPERVISOR_DISPATCH_VERSION 1u
#define ARCUM_SUPERVISOR_DISPATCH_MAX_TASKS 16u

enum arcum_supervisor_dispatch_operation {
    ARCUM_SUPERVISOR_DISPATCH_SPAWN = 1,
    ARCUM_SUPERVISOR_DISPATCH_STOP = 2,
    ARCUM_SUPERVISOR_DISPATCH_QUERY = 3,
    ARCUM_SUPERVISOR_DISPATCH_QUIT = 4
};

enum arcum_supervisor_task_state {
    ARCUM_SUPERVISOR_TASK_EMPTY = 0,
    ARCUM_SUPERVISOR_TASK_RUNNING = 1,
    ARCUM_SUPERVISOR_TASK_EXITED = 2,
    ARCUM_SUPERVISOR_TASK_STOPPED = 3
};

/* Private AF_UNIX/SOCK_SEQPACKET messages. They contain only a manifest
 * index or an opaque task handle; no paths, argv, envp, or caller PID. */
struct arcum_supervisor_dispatch_request {
    uint32_t magic;
    uint16_t version;
    uint16_t operation;
    uint64_t sequence;
    uint64_t task_id;
    uint32_t manifest_index;
    uint32_t reserved;
};

struct arcum_supervisor_dispatch_response {
    uint32_t magic;
    uint16_t version;
    uint16_t operation;
    uint64_t sequence;
    uint64_t task_id;
    int32_t status;
    int32_t error_number;
    uint32_t task_state;
    uint32_t reserved;
};

int arcum_supervisor_dispatch_validate_request(
    const struct arcum_supervisor_dispatch_request *request,
    uint64_t expected_sequence, size_t manifest_entries);
int arcum_supervisor_dispatch_validate_response(
    const struct arcum_supervisor_dispatch_response *response,
    uint16_t expected_operation, uint64_t expected_sequence);
const char *arcum_supervisor_task_state_name(uint32_t state);

#endif
