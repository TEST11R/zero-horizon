#include "supervisor_dispatch.h"

#include <errno.h>

int arcum_supervisor_dispatch_validate_request(
    const struct arcum_supervisor_dispatch_request *r,
    uint64_t expected_sequence, size_t manifest_entries) {
    if (!r || expected_sequence == 0 ||
        r->magic != ARCUM_SUPERVISOR_DISPATCH_MAGIC ||
        r->version != ARCUM_SUPERVISOR_DISPATCH_VERSION ||
        r->sequence != expected_sequence || r->reserved != 0 ||
        manifest_entries > 32u) {
        errno = EPROTO;
        return -1;
    }
    switch (r->operation) {
    case ARCUM_SUPERVISOR_DISPATCH_SPAWN:
        if (r->task_id != 0 || r->manifest_index >= manifest_entries) {
            errno = EINVAL;
            return -1;
        }
        return 0;
    case ARCUM_SUPERVISOR_DISPATCH_STOP:
    case ARCUM_SUPERVISOR_DISPATCH_QUERY:
        if (r->task_id == 0 || r->manifest_index != 0) {
            errno = EINVAL;
            return -1;
        }
        return 0;
    case ARCUM_SUPERVISOR_DISPATCH_QUIT:
        if (r->task_id != 0 || r->manifest_index != 0) {
            errno = EINVAL;
            return -1;
        }
        return 0;
    default:
        errno = EOPNOTSUPP;
        return -1;
    }
}

int arcum_supervisor_dispatch_validate_response(
    const struct arcum_supervisor_dispatch_response *r,
    uint16_t expected_operation, uint64_t expected_sequence) {
    if (!r || expected_sequence == 0 ||
        r->magic != ARCUM_SUPERVISOR_DISPATCH_MAGIC ||
        r->version != ARCUM_SUPERVISOR_DISPATCH_VERSION ||
        r->operation != expected_operation || r->sequence != expected_sequence ||
        (r->status != 0 && r->status != -1) || r->reserved != 0 ||
        r->task_state > ARCUM_SUPERVISOR_TASK_STOPPED ||
        (r->status == 0 && r->error_number != 0) ||
        (r->status == -1 && r->error_number <= 0)) {
        errno = EPROTO;
        return -1;
    }
    return 0;
}

const char *arcum_supervisor_task_state_name(uint32_t state) {
    switch (state) {
    case ARCUM_SUPERVISOR_TASK_EMPTY: return "EMPTY";
    case ARCUM_SUPERVISOR_TASK_RUNNING: return "RUNNING";
    case ARCUM_SUPERVISOR_TASK_EXITED: return "EXITED";
    case ARCUM_SUPERVISOR_TASK_STOPPED: return "STOPPED";
    default: return "INVALID";
    }
}
