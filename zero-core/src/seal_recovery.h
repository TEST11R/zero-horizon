#ifndef ARCUM_SEAL_RECOVERY_H
#define ARCUM_SEAL_RECOVERY_H
#include <stdint.h>
#include "supervisor_lease.h"
enum arcum_seal_recovery_state {
    ARCUM_RECOVERY_IDLE = 0,
    ARCUM_RECOVERY_PREPARING = 1,
    ARCUM_RECOVERY_ARMING = 2,
    ARCUM_RECOVERY_ARMED = 3,
    ARCUM_RECOVERY_RECOVERED = 4,
    ARCUM_RECOVERY_GUARDIAN_LOST = 5
};
struct arcum_seal_recovery_status {
    uint32_t state;
    uint64_t generation;
    uint64_t sequence;
};
/* Missing journal reports IDLE. Corruption, unsafe ownership/mode/links,
 * partial records or invalid transitions return -1 (fail closed). */
int arcum_seal_recovery_read(const char *runtime,
                             struct arcum_seal_recovery_status *out);
int arcum_seal_recovery_begin(const char *runtime, uint64_t generation);
int arcum_seal_recovery_mark_arming(const char *runtime, uint64_t generation);
int arcum_seal_recovery_mark_armed(const char *runtime, uint64_t generation);
/* Recovery completion accepts only a process-authenticated capability minted
 * from the live signed supervisor lease. The capability is bound to the
 * exact authenticated subject and to generation+1; no boolean trust flag. */
int arcum_seal_recovery_complete(const char *runtime, uint64_t generation,
    const struct arcum_supervisor_authority *authority,
    uint64_t subject_pid_tgid,
    const struct arcum_supervisor_lease_capability *capability);
/* Record a terminal dual-Guardian-loss event only after the broker's
 * retained pidfds have both reported exit-ready. The current generation
 * cannot be re-armed or resumed; the next broker start requires fresh owner
 * proof and a strictly higher generation. */
int arcum_seal_recovery_guardians_lost(const char *runtime,
                                       uint64_t generation,
                                       int both_pidfds_confirmed_dead);
#endif
