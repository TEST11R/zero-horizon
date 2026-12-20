#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define CLOSED_BIT UINT64_C(1)
#define ADMISSION_STEP UINT64_C(2)
#define HELD_WORKERS 32
#define RACE_WORKERS 8
#define RACE_ROUNDS 32

struct admission_gate {
    _Atomic uint64_t state;
    _Atomic uint64_t admitted_total;
    _Atomic unsigned ready;
    _Atomic unsigned start;
    _Atomic unsigned release;
    _Atomic unsigned denied;
    _Atomic unsigned errors;
};

struct admission_ticket {
    _Atomic unsigned pending;
};

struct held_worker {
    struct admission_gate *gate;
    struct admission_ticket ticket;
};

struct race_worker {
    struct admission_gate *gate;
};

static int admission_reserve(struct admission_gate *gate) {
    uint64_t observed = atomic_load_explicit(&gate->state, memory_order_acquire);

    for (unsigned attempt = 0; attempt < 100000; attempt++) {
        if ((observed & CLOSED_BIT) != 0) {
            atomic_fetch_add_explicit(&gate->denied, 1, memory_order_relaxed);
            return 0;
        }
        if (observed > UINT64_MAX - ADMISSION_STEP)
            return -1;

        const uint64_t desired = observed + ADMISSION_STEP;
        if (atomic_compare_exchange_weak_explicit(
                &gate->state, &observed, desired,
                memory_order_acq_rel, memory_order_acquire)) {
            atomic_fetch_add_explicit(&gate->admitted_total, 1,
                                      memory_order_relaxed);
            return 1;
        }
    }
    return -1;
}

/* Models the BPF pending-map delete: exactly one completion path owns release. */
static void admission_complete(struct admission_gate *gate,
                               struct admission_ticket *ticket) {
    if (atomic_exchange_explicit(&ticket->pending, 0,
                                 memory_order_acq_rel) == 0)
        return;

    const uint64_t before = atomic_fetch_sub_explicit(
        &gate->state, ADMISSION_STEP, memory_order_acq_rel);
    if ((before >> 1) == 0)
        atomic_fetch_add_explicit(&gate->errors, 1, memory_order_relaxed);
}

static void *held_worker_main(void *opaque) {
    struct held_worker *worker = opaque;
    int admitted = admission_reserve(worker->gate);
    if (admitted != 1) {
        atomic_fetch_add_explicit(&worker->gate->errors, 1,
                                  memory_order_relaxed);
        return NULL;
    }

    atomic_store_explicit(&worker->ticket.pending, 1, memory_order_release);
    atomic_fetch_add_explicit(&worker->gate->ready, 1, memory_order_release);
    while (atomic_load_explicit(&worker->gate->release,
                                memory_order_acquire) == 0)
        sched_yield();

    /* Race two completion paths for the same task_struct-keyed ticket. */
    admission_complete(worker->gate, &worker->ticket);
    admission_complete(worker->gate, &worker->ticket);
    return NULL;
}

static void *racing_worker_main(void *opaque) {
    struct race_worker *worker = opaque;
    while (atomic_load_explicit(&worker->gate->start,
                                memory_order_acquire) == 0)
        sched_yield();

    for (;;) {
        struct admission_ticket ticket;
        atomic_init(&ticket.pending, 0);
        int admitted = admission_reserve(worker->gate);
        if (admitted == 0)
            return NULL;
        if (admitted < 0) {
            atomic_fetch_add_explicit(&worker->gate->errors, 1,
                                      memory_order_relaxed);
            return NULL;
        }

        atomic_store_explicit(&ticket.pending, 1, memory_order_release);
        admission_complete(worker->gate, &ticket);
        sched_yield();
    }
}

static int held_drain_test(void) {
    struct admission_gate gate;
    atomic_init(&gate.state, 0);
    atomic_init(&gate.admitted_total, 0);
    atomic_init(&gate.ready, 0);
    atomic_init(&gate.start, 0);
    atomic_init(&gate.release, 0);
    atomic_init(&gate.denied, 0);
    atomic_init(&gate.errors, 0);

    struct held_worker workers[HELD_WORKERS];
    pthread_t threads[HELD_WORKERS];

    for (unsigned i = 0; i < HELD_WORKERS; i++) {
        workers[i].gate = &gate;
        atomic_init(&workers[i].ticket.pending, 0);
        if (pthread_create(&threads[i], NULL, held_worker_main, &workers[i]) != 0)
            return -1;
    }

    for (unsigned spin = 0; spin < 10000000; spin++) {
        if (atomic_load_explicit(&gate.ready, memory_order_acquire) == HELD_WORKERS)
            break;
        if (spin == 9999999)
            return -1;
        sched_yield();
    }

    const uint64_t closed_before = atomic_fetch_or_explicit(
        &gate.state, CLOSED_BIT, memory_order_acq_rel);
    if ((closed_before >> 1) != HELD_WORKERS ||
        (closed_before & CLOSED_BIT) != 0)
        return -1;

    const uint64_t closed_state = atomic_load_explicit(&gate.state,
                                                       memory_order_acquire);
    if ((closed_state & CLOSED_BIT) == 0 ||
        (closed_state >> 1) != HELD_WORKERS)
        return -1;

    struct admission_ticket rejected_ticket;
    atomic_init(&rejected_ticket.pending, 0);
    if (admission_reserve(&gate) != 0)
        return -1;

    atomic_store_explicit(&gate.release, 1, memory_order_release);
    for (unsigned i = 0; i < HELD_WORKERS; i++) {
        if (pthread_join(threads[i], NULL) != 0)
            return -1;
    }

    const uint64_t drained = atomic_load_explicit(&gate.state,
                                                   memory_order_acquire);
    if (drained != CLOSED_BIT ||
        atomic_load_explicit(&gate.errors, memory_order_relaxed) != 0 ||
        atomic_load_explicit(&gate.admitted_total, memory_order_relaxed) != HELD_WORKERS)
        return -1;
    return 0;
}

static int close_race_test(unsigned round) {
    (void)round;
    struct admission_gate gate;
    atomic_init(&gate.state, 0);
    atomic_init(&gate.admitted_total, 0);
    atomic_init(&gate.ready, 0);
    atomic_init(&gate.start, 0);
    atomic_init(&gate.release, 0);
    atomic_init(&gate.denied, 0);
    atomic_init(&gate.errors, 0);

    struct race_worker workers[RACE_WORKERS];
    pthread_t threads[RACE_WORKERS];
    for (unsigned i = 0; i < RACE_WORKERS; i++) {
        workers[i].gate = &gate;
        if (pthread_create(&threads[i], NULL, racing_worker_main, &workers[i]) != 0)
            return -1;
    }

    atomic_store_explicit(&gate.start, 1, memory_order_release);
    for (unsigned spin = 0; spin < 10000000; spin++) {
        if (atomic_load_explicit(&gate.admitted_total, memory_order_relaxed) >= 128)
            break;
        if (spin == 9999999)
            return -1;
        sched_yield();
    }

    /* This fetch_or is the close linearization point against every CAS. */
    atomic_fetch_or_explicit(&gate.state, CLOSED_BIT, memory_order_acq_rel);
    for (unsigned i = 0; i < RACE_WORKERS; i++) {
        if (pthread_join(threads[i], NULL) != 0)
            return -1;
    }

    const uint64_t drained = atomic_load_explicit(&gate.state,
                                                   memory_order_acquire);
    return drained == CLOSED_BIT &&
           atomic_load_explicit(&gate.admitted_total, memory_order_relaxed) >= 128 &&
           atomic_load_explicit(&gate.denied, memory_order_relaxed) >= RACE_WORKERS &&
           atomic_load_explicit(&gate.errors, memory_order_relaxed) == 0 ? 0 : -1;
}

int main(void) {
    if (held_drain_test() != 0) {
        fprintf(stderr, "FAIL held admission drain / idempotent completion\n");
        return 1;
    }

    for (unsigned round = 0; round < RACE_ROUNDS; round++) {
        if (close_race_test(round) != 0) {
            fprintf(stderr, "FAIL close/admission CAS race round %u\n", round);
            return 1;
        }
    }

    puts("PASS task admission CAS: 32 held tickets drain after close; duplicate completion is idempotent; 32 concurrent close/admission races leave CLOSED with count zero");
    return 0;
}