#include "supervisor_dispatch.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#define CHECK(x, m) do { if (!(x)) { \
    fprintf(stderr, "FAIL supervisor-dispatch: %s line=%d errno=%d\\n", \
            (m), __LINE__, errno); return 1; } } while (0)

int main(void) {
    struct arcum_supervisor_dispatch_request q;
    struct arcum_supervisor_dispatch_response r;
    memset(&q, 0, sizeof q);
    q.magic = ARCUM_SUPERVISOR_DISPATCH_MAGIC;
    q.version = ARCUM_SUPERVISOR_DISPATCH_VERSION;
    q.operation = ARCUM_SUPERVISOR_DISPATCH_SPAWN;
    q.sequence = 1;
    q.manifest_index = 0;
    CHECK(arcum_supervisor_dispatch_validate_request(&q, 1, 2) == 0,
          "valid SPAWN manifest selector");
    CHECK(arcum_supervisor_dispatch_validate_request(&q, 2, 2) == -1 && errno == EPROTO,
          "replay/out-of-order sequence denied");
    q.sequence = 2; q.manifest_index = 2;
    CHECK(arcum_supervisor_dispatch_validate_request(&q, 2, 2) == -1 && errno == EINVAL,
          "manifest index outside signed catalog denied");
    q.sequence = 2; q.manifest_index = 0; q.task_id = 7;
    CHECK(arcum_supervisor_dispatch_validate_request(&q, 2, 2) == -1 && errno == EINVAL,
          "SPAWN cannot smuggle task id");
    q.operation = ARCUM_SUPERVISOR_DISPATCH_STOP; q.task_id = 7;
    CHECK(arcum_supervisor_dispatch_validate_request(&q, 2, 2) == 0,
          "valid opaque STOP handle");
    q.manifest_index = 1;
    CHECK(arcum_supervisor_dispatch_validate_request(&q, 2, 2) == -1 && errno == EINVAL,
          "STOP cannot smuggle manifest selector");
    q.manifest_index = 0; q.operation = 99;
    CHECK(arcum_supervisor_dispatch_validate_request(&q, 2, 2) == -1 && errno == EOPNOTSUPP,
          "unknown operation denied");

    memset(&r, 0, sizeof r);
    r.magic = ARCUM_SUPERVISOR_DISPATCH_MAGIC;
    r.version = ARCUM_SUPERVISOR_DISPATCH_VERSION;
    r.operation = ARCUM_SUPERVISOR_DISPATCH_SPAWN;
    r.sequence = 3;
    r.task_id = 9;
    r.status = 0;
    r.task_state = ARCUM_SUPERVISOR_TASK_RUNNING;
    CHECK(arcum_supervisor_dispatch_validate_response(&r,
          ARCUM_SUPERVISOR_DISPATCH_SPAWN, 3) == 0,
          "valid correlated success response");
    r.sequence = 2;
    CHECK(arcum_supervisor_dispatch_validate_response(&r,
          ARCUM_SUPERVISOR_DISPATCH_SPAWN, 3) == -1 && errno == EPROTO,
          "response replay denied");
    r.sequence = 3; r.status = -1; r.error_number = EACCES;
    CHECK(arcum_supervisor_dispatch_validate_response(&r,
          ARCUM_SUPERVISOR_DISPATCH_SPAWN, 3) == 0,
          "bounded error response");
    r.error_number = 0;
    CHECK(arcum_supervisor_dispatch_validate_response(&r,
          ARCUM_SUPERVISOR_DISPATCH_SPAWN, 3) == -1 && errno == EPROTO,
          "error response must contain errno");
    CHECK(strcmp(arcum_supervisor_task_state_name(ARCUM_SUPERVISOR_TASK_RUNNING),
                 "RUNNING") == 0, "stable state name");
    puts("PASS supervisor dispatch protocol: exact sequence, operation grammar, manifest-index confinement, opaque task handles and correlated responses");
    return 0;
}
