#ifndef ZP_KERNEL_ADMISSION_RPC_H
#define ZP_KERNEL_ADMISSION_RPC_H

#include "zp_lifecycle.h"

#include <stdint.h>
#include <sys/types.h>

#define ZP_KERNEL_ADMISSION_RPC_MAGIC UINT32_C(0x5a415231)
#define ZP_KERNEL_ADMISSION_RPC_VERSION 3u

enum zp_kernel_admission_rpc_operation {
    ZP_KERNEL_ADMISSION_RPC_VERIFY_SUPERVISOR = 1u,
    ZP_KERNEL_ADMISSION_RPC_VERIFY_WORKLOAD = 2u,
    ZP_KERNEL_ADMISSION_RPC_SIGNAL_WORKLOAD = 3u
};

struct zp_kernel_admission_rpc_client {
    int socket_fd;
    uint64_t generation;
    uint32_t policy_id;
    uint64_t lease_expires_ns;
    uint64_t next_sequence;
    uint8_t proof_digest[32];
    /* Optional pidfd opened by the supervisor before Zero ARM installs the
     * post-arm pidfd_open blindfold. Borrowed; the caller owns its lifetime. */
    int supervisor_pidfd;
};

typedef int (*zp_kernel_admission_rpc_supervisor_fn)(
    int pidfd, uint64_t generation, uint32_t policy_id,
    uint64_t lease_expires_ns, const uint8_t proof_digest[32],
    void *context);
typedef int (*zp_kernel_admission_rpc_workload_fn)(
    int pidfd, const struct zp_process_ref *ref,
    uint32_t policy_id, void *context);
typedef int (*zp_kernel_admission_rpc_signal_fn)(
    int pidfd, const struct zp_process_ref *ref,
    uint32_t policy_id, int signal_number, void *context);

struct zp_kernel_admission_rpc_owner {
    uint64_t generation;
    uint32_t policy_id;
    uint64_t lease_expires_ns;
    pid_t expected_supervisor_pid;
    uint64_t last_sequence;
    uint8_t proof_digest[32];
    zp_kernel_admission_rpc_supervisor_fn verify_supervisor;
    zp_kernel_admission_rpc_workload_fn verify_workload;
    zp_kernel_admission_rpc_signal_fn signal_workload;
    void *context;
};

/*
 * Client callbacks for zp_group_init_kernel_admitted(). The client endpoint
 * must be a private SOCK_SEQPACKET socket inherited by the secret-free
 * supervisor. The peer endpoint is serviced synchronously by the original
 * Zero Core seal-owner thread; BPF map access never moves into the supervisor.
 */
int zp_kernel_admission_rpc_client_init(
    struct zp_kernel_admission_rpc_client *client, int socket_fd,
    uint64_t generation, uint32_t policy_id, uint64_t lease_expires_ns,
    const uint8_t proof_digest[32]);
int zp_kernel_admission_rpc_client_set_supervisor_pidfd(
    struct zp_kernel_admission_rpc_client *client, int pidfd);
int zp_kernel_admission_rpc_verify_supervisor(uint64_t generation,
                                              void *context);
int zp_kernel_admission_rpc_verify_workload(
    int pidfd, const struct zp_process_ref *ref, void *context);
int zp_kernel_admission_rpc_signal_workload(
    int pidfd, const struct zp_process_ref *ref, int signal_number,
    void *context);

/*
 * Process exactly one request on the owner endpoint. The received pidfd is
 * transferred with SCM_RIGHTS, checked against the PID in the request, then
 * handed to the owner-thread callbacks. Each call handles one packet and
 * returns only after the response is sent. The caller must invoke this from
 * the original seal-owner thread and arrange to service it from its event
 * loop; it is not safe to call the BPF verifier from a worker thread.
 */
int zp_kernel_admission_rpc_serve_one(
    int socket_fd, struct zp_kernel_admission_rpc_owner *owner);

#endif
