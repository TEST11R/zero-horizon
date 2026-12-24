#ifndef ARCUM_ADMISSION_OWNER_H
#define ARCUM_ADMISSION_OWNER_H

#include "arcum.h"
#include "../../integration/zero-process-lifecycle/include/zp_kernel_admission_rpc.h"

struct arcum_admission_owner_context {
    uint64_t generation;
    uint32_t policy_id;
    uint64_t lease_expires_ns;
    pid_t supervisor_pid;
    uint64_t group_id;
    uint8_t lease_proof_digest[32];
};

/*
 * Bind the generic pidfd RPC server to Zero Core's real owner-thread checks.
 * Call only from the original seal-owner thread, after supervisor
 * authorization, Guardian attach and ARM. The context must outlive the
 * RPC server and supervisor. This does not start or service the event loop.
 */
int arcum_admission_owner_configure(
    struct zp_kernel_admission_rpc_owner *owner,
    struct arcum_admission_owner_context *context,
    uint64_t generation, uint32_t policy_id,
    uint64_t lease_expires_ns, pid_t supervisor_pid,
    const uint8_t lease_proof_digest[32]);

void arcum_admission_owner_clear(
    struct zp_kernel_admission_rpc_owner *owner,
    struct arcum_admission_owner_context *context);

#endif
