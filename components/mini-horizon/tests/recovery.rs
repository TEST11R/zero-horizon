use mini_horizon_v2::contracts::{ClientId, TenantId};
use mini_horizon_v2::recovery::{
    RecordedState, RecoveredRow, RecoveryAction, RecoveryError, TaskKey, plan_scope,
};
use std::num::NonZeroU64;

fn n(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}
fn sample(task: u64, state: RecordedState) -> RecoveredRow {
    RecoveredRow {
        key: TaskKey {
            tenant: TenantId::new("tenant.a").unwrap(),
            client: ClientId::new("app.a").unwrap(),
            task: n(task),
        },
        row_revision: n(3),
        last_attempt: n(9),
        state,
    }
}

#[test]
fn restore_plan_never_requeues_older_epoch_work_even_if_it_looks_queued() {
    let queued = sample(1, RecordedState::Queued);
    let reserved = sample(2, RecordedState::Reserved);
    let sent = sample(3, RecordedState::Dispatched);
    let finished = sample(4, RecordedState::Terminal);
    let tenant = &queued.key.tenant;
    let client = &queued.key.client;
    let plan = plan_scope(
        tenant,
        client,
        n(2),
        n(3),
        [
            sent.clone(),
            finished.clone(),
            reserved.clone(),
            queued.clone(),
        ],
    )
    .unwrap();
    assert_eq!(
        plan.guard_queued_fence(n(3), &queued),
        Err(mini_horizon_v2::recovery::QueuedFenceError::UnsafeState)
    );
    let plan = plan.rows();
    assert_eq!(
        plan.keys().map(|key| key.task.get()).collect::<Vec<_>>(),
        [1, 2, 3, 4]
    );
    assert_eq!(
        plan[&queued.key].action,
        RecoveryAction::ReconcileUnknownOutcome
    );
    let current_only = plan_scope(tenant, client, n(3), n(3), [queued.clone()]).unwrap();
    assert_eq!(
        current_only.rows()[&queued.key].action,
        RecoveryAction::FenceBeforeRequeue {
            next_attempt: n(10)
        }
    );
    assert_eq!(
        plan[&reserved.key].action,
        RecoveryAction::ReconcileUnknownOutcome
    );
    assert_eq!(
        plan[&sent.key].action,
        RecoveryAction::ReconcileUnknownOutcome
    );
    assert_eq!(plan[&finished.key].action, RecoveryAction::RetainTerminal);
    assert_eq!(plan[&finished.key].recovered_revision, n(3));
    assert_eq!(plan[&finished.key].recovered_epoch, n(2));
    assert_eq!(plan[&finished.key].current_epoch, n(3));
}

#[test]
fn mixed_scope_duplicates_epoch_rollback_and_attempt_overflow_fail_closed() {
    let row = sample(1, RecordedState::Reserved);
    let tenant = &row.key.tenant;
    let client = &row.key.client;
    assert_eq!(
        plan_scope(tenant, client, n(9), n(8), [row.clone()]),
        Err(RecoveryError::EpochRegressed)
    );
    assert_eq!(
        plan_scope(tenant, client, n(1), n(1), [row.clone(), row.clone()]),
        Err(RecoveryError::DuplicateRow)
    );
    let mut foreign = sample(2, RecordedState::Queued);
    foreign.key.client = ClientId::new("app.b").unwrap();
    assert_eq!(
        plan_scope(tenant, client, n(1), n(1), [row.clone(), foreign]),
        Err(RecoveryError::ScopeMismatch)
    );
    let mut foreign_tenant = sample(2, RecordedState::Queued);
    foreign_tenant.key.tenant = TenantId::new("tenant.b").unwrap();
    assert_eq!(
        plan_scope(tenant, client, n(1), n(1), [row.clone(), foreign_tenant]),
        Err(RecoveryError::ScopeMismatch)
    );
    let mut exhausted = sample(3, RecordedState::Queued);
    exhausted.last_attempt = n(u64::MAX);
    assert_eq!(
        plan_scope(tenant, client, n(1), n(1), [exhausted]),
        Err(RecoveryError::AttemptExhausted)
    );
    assert_eq!(
        plan_scope(
            tenant,
            client,
            n(1),
            n(1),
            (1..=1025).map(|i| sample(i, RecordedState::Queued))
        ),
        Err(RecoveryError::LimitReached)
    );
}

#[test]
fn receipt_and_independent_closure_are_required_for_exact_dispatch() {
    use mini_horizon_v2::recovery::{
        CommittedReceipt, DispatchIdentity, EvidenceMismatch, IndependentClosure, ReceiptDecision,
        reconcile_dispatch,
    };
    let exact = DispatchIdentity {
        scope: sample(1, RecordedState::Dispatched).key,
        attempt: n(2),
        dispatch_digest: [17; 32],
    };
    let receipt = CommittedReceipt {
        dispatch: exact.clone(),
        row_revision: n(4),
        epoch: n(6),
    };
    let closure = IndependentClosure {
        dispatch: exact.clone(),
    };
    assert_eq!(
        reconcile_dispatch(&exact, n(6), None, None),
        Ok(ReceiptDecision::AwaitReceiptAndClosure)
    );
    assert_eq!(
        reconcile_dispatch(&exact, n(6), Some(&receipt), None),
        Ok(ReceiptDecision::AwaitIndependentClosure)
    );
    assert_eq!(
        reconcile_dispatch(&exact, n(6), None, Some(&closure)),
        Ok(ReceiptDecision::AwaitCommittedReceipt)
    );
    assert_eq!(
        reconcile_dispatch(&exact, n(6), Some(&receipt), Some(&closure)),
        Ok(ReceiptDecision::TerminalMetadataOnly {
            epoch: n(6),
            expected_revision: n(4)
        })
    );
    assert_eq!(
        reconcile_dispatch(&exact, n(7), Some(&receipt), Some(&closure)),
        Err(EvidenceMismatch::Epoch)
    );
    let mut stale = closure.clone();
    stale.dispatch.attempt = n(1);
    assert_eq!(
        reconcile_dispatch(&exact, n(6), Some(&receipt), Some(&stale)),
        Err(EvidenceMismatch::Dispatch)
    );
    stale.dispatch = exact.clone();
    stale.dispatch.dispatch_digest[0] ^= 1;
    assert_eq!(
        reconcile_dispatch(&exact, n(6), None, Some(&stale)),
        Err(EvidenceMismatch::Dispatch)
    );
    let mut wrong = receipt.clone();
    wrong.dispatch.scope.client = ClientId::new("app.b").unwrap();
    assert_eq!(
        reconcile_dispatch(&exact, n(6), Some(&wrong), Some(&closure)),
        Err(EvidenceMismatch::Dispatch)
    );
}

#[test]
fn exact_evidence_cannot_overwrite_a_changed_current_row() {
    use mini_horizon_v2::recovery::{
        CommittedReceipt, CurrentDispatchRow, DispatchIdentity, IndependentClosure,
        TerminalGuardError, guard_terminal_update,
    };
    let exact = DispatchIdentity {
        scope: sample(1, RecordedState::Dispatched).key,
        attempt: n(4),
        dispatch_digest: [23; 32],
    };
    let mut current = CurrentDispatchRow {
        dispatch: exact.clone(),
        epoch: n(3),
        row_revision: n(7),
        state: RecordedState::Dispatched,
    };
    let receipt = CommittedReceipt {
        dispatch: exact.clone(),
        row_revision: n(7),
        epoch: n(3),
    };
    let closure = IndependentClosure {
        dispatch: exact.clone(),
    };
    assert_eq!(
        guard_terminal_update(&exact, &current, Some(&receipt), None),
        Err(TerminalGuardError::MissingEvidence)
    );
    assert_eq!(
        guard_terminal_update(&exact, &current, Some(&receipt), Some(&closure))
            .unwrap()
            .condition(),
        (&exact, n(3), n(7))
    );
    current.row_revision = n(8);
    assert_eq!(
        guard_terminal_update(&exact, &current, Some(&receipt), Some(&closure)),
        Err(TerminalGuardError::RowChanged)
    );
    current.state = RecordedState::Terminal;
    assert_eq!(
        guard_terminal_update(&exact, &current, Some(&receipt), Some(&closure)),
        Err(TerminalGuardError::RetiredAttempt)
    );
    current.state = RecordedState::Dispatched;
    current.dispatch.attempt = n(5);
    assert_eq!(
        guard_terminal_update(&exact, &current, Some(&receipt), Some(&closure)),
        Err(TerminalGuardError::RetiredAttempt)
    );
}

#[test]
fn queued_recovery_only_proposes_a_fence_for_the_exact_current_row_and_epoch() {
    use mini_horizon_v2::recovery::QueuedFenceError;
    let queued = sample(1, RecordedState::Queued);
    let dispatched = sample(2, RecordedState::Dispatched);
    let reserved = sample(3, RecordedState::Reserved);
    let finished = sample(4, RecordedState::Terminal);
    let plan = plan_scope(
        &queued.key.tenant,
        &queued.key.client,
        n(3),
        n(3),
        [
            queued.clone(),
            dispatched.clone(),
            reserved.clone(),
            finished.clone(),
        ],
    )
    .unwrap();
    let proposal = plan.guard_queued_fence(n(3), &queued).unwrap();
    assert_eq!(proposal.condition(), (&queued.key, n(3), n(3), n(9)));
    assert_eq!(proposal.fence(), n(10));
    for epoch in [n(2), n(4)] {
        assert_eq!(
            plan.guard_queued_fence(epoch, &queued),
            Err(QueuedFenceError::EpochChanged)
        );
    }
    for mut other in [dispatched, reserved, finished] {
        // A current row that looks queued cannot erase known prior effects.
        other.state = RecordedState::Queued;
        assert_eq!(
            plan.guard_queued_fence(n(3), &other),
            Err(QueuedFenceError::UnsafeState)
        );
    }
    for state in [
        RecordedState::Reserved,
        RecordedState::Dispatched,
        RecordedState::Terminal,
    ] {
        let mut moved = queued.clone();
        moved.state = state;
        assert_eq!(
            plan.guard_queued_fence(n(3), &moved),
            Err(QueuedFenceError::UnsafeState)
        );
    }

    let mut changed = queued.clone();
    changed.last_attempt = proposal.fence();
    assert_eq!(
        plan.guard_queued_fence(n(3), &changed),
        Err(QueuedFenceError::RowChanged)
    );
    changed.last_attempt = queued.last_attempt;
    changed.row_revision = n(4);
    assert_eq!(
        plan.guard_queued_fence(n(3), &changed),
        Err(QueuedFenceError::RowChanged)
    );
    let mut foreign = queued.clone();
    foreign.key.tenant = TenantId::new("tenant.b").unwrap();
    assert_eq!(
        plan.guard_queued_fence(n(3), &foreign),
        Err(QueuedFenceError::Missing)
    );
    foreign = queued.clone();
    foreign.key.client = ClientId::new("app.b").unwrap();
    assert_eq!(
        plan.guard_queued_fence(n(3), &foreign),
        Err(QueuedFenceError::Missing)
    );
}

#[test]
fn requeue_consideration_needs_the_exact_committed_write_and_fresh_queued_row() {
    use mini_horizon_v2::recovery::{
        FenceConfirmationError, QueuedFenceReceipt, QueuedFenceWrite, confirm_queued_fence,
    };
    let queued = sample(1, RecordedState::Queued);
    let plan = plan_scope(
        &queued.key.tenant,
        &queued.key.client,
        n(3),
        n(3),
        [queued.clone()],
    )
    .unwrap();
    let proposal = plan.guard_queued_fence(n(3), &queued).unwrap();
    let write = QueuedFenceWrite {
        proposal,
        request_id: [11; 16],
    };
    let mut fresh = queued.clone();
    fresh.row_revision = n(7); // Other rows can advance the store generation.
    fresh.last_attempt = n(10);
    let mut receipt = QueuedFenceReceipt {
        write: write.clone(),
        written_revision: n(7),
    };
    assert_eq!(
        confirm_queued_fence(&write, None, n(3), &fresh, [13; 16]),
        Err(FenceConfirmationError::MissingReceipt)
    );
    assert_eq!(
        confirm_queued_fence(&write, Some(&receipt), n(4), &fresh, [13; 16]),
        Err(FenceConfirmationError::EpochChanged)
    );
    assert_eq!(
        confirm_queued_fence(&write, Some(&receipt), n(3), &queued, [13; 16]),
        Err(FenceConfirmationError::RowChanged)
    );
    assert_eq!(
        confirm_queued_fence(&write, Some(&receipt), n(3), &fresh, [13; 16])
            .unwrap()
            .current_condition(),
        (&fresh.key, n(3), n(7), n(10))
    );

    for read_id in [[0; 16], write.request_id] {
        assert_eq!(
            confirm_queued_fence(&write, Some(&receipt), n(3), &fresh, read_id),
            Err(FenceConfirmationError::WrongRead)
        );
    }

    receipt.write.request_id = [12; 16];
    assert_eq!(
        confirm_queued_fence(&write, Some(&receipt), n(3), &fresh, [13; 16]),
        Err(FenceConfirmationError::WrongWrite)
    );
    receipt.write = write.clone();
    receipt.written_revision = queued.row_revision;
    assert_eq!(
        confirm_queued_fence(&write, Some(&receipt), n(3), &fresh, [13; 16]),
        Err(FenceConfirmationError::WrongWrite)
    );
    receipt.written_revision = n(7);
    for changed in [
        RecoveredRow {
            row_revision: n(8),
            ..fresh.clone()
        },
        RecoveredRow {
            last_attempt: n(11),
            ..fresh.clone()
        },
        RecoveredRow {
            state: RecordedState::Dispatched,
            ..fresh.clone()
        },
        RecoveredRow {
            key: sample(2, RecordedState::Queued).key,
            ..fresh.clone()
        },
    ] {
        assert_eq!(
            confirm_queued_fence(&write, Some(&receipt), n(3), &changed, [13; 16]),
            Err(FenceConfirmationError::RowChanged)
        );
    }
}

#[test]
fn terminal_recovery_confirmation_requires_exact_commit_and_fresh_row() {
    use mini_horizon_v2::recovery::{
        CommittedReceipt, CurrentDispatchRow, DispatchIdentity, IndependentClosure,
        TerminalConfirmationError, TerminalUpdateReceipt, TerminalUpdateWrite,
        confirm_terminal_update, guard_terminal_update,
    };

    let exact = DispatchIdentity {
        scope: sample(1, RecordedState::Dispatched).key,
        attempt: n(4),
        dispatch_digest: [7; 32],
    };
    let mut current = CurrentDispatchRow {
        dispatch: exact.clone(),
        epoch: n(3),
        row_revision: n(7),
        state: RecordedState::Dispatched,
    };
    let prior = CommittedReceipt {
        dispatch: exact.clone(),
        row_revision: n(7),
        epoch: n(3),
    };
    let closure = IndependentClosure {
        dispatch: exact.clone(),
    };
    let write = TerminalUpdateWrite {
        proposal: guard_terminal_update(&exact, &current, Some(&prior), Some(&closure)).unwrap(),
        request_id: [11; 16],
    };
    let mut receipt = TerminalUpdateReceipt {
        write: write.clone(),
        written_revision: n(9),
    };

    assert_eq!(
        confirm_terminal_update(&write, None, &current, [13; 16]),
        Err(TerminalConfirmationError::MissingReceipt)
    );
    assert_eq!(
        confirm_terminal_update(&write, Some(&receipt), &current, [13; 16]),
        Err(TerminalConfirmationError::RowChanged)
    );
    current.state = RecordedState::Terminal;
    current.row_revision = n(9);
    assert_eq!(
        confirm_terminal_update(&write, Some(&receipt), &current, [13; 16])
            .unwrap()
            .condition(),
        (&exact, n(3), n(9))
    );

    for bad_read in [[0; 16], write.request_id] {
        assert_eq!(
            confirm_terminal_update(&write, Some(&receipt), &current, bad_read),
            Err(TerminalConfirmationError::WrongRead)
        );
    }
    receipt.write.request_id = [12; 16];
    assert_eq!(
        confirm_terminal_update(&write, Some(&receipt), &current, [13; 16]),
        Err(TerminalConfirmationError::WrongWrite)
    );
    receipt.write = write.clone();
    receipt.written_revision = n(7);
    assert_eq!(
        confirm_terminal_update(&write, Some(&receipt), &current, [13; 16]),
        Err(TerminalConfirmationError::WrongWrite)
    );
    receipt.written_revision = n(9);
    let zero_write = TerminalUpdateWrite {
        request_id: [0; 16],
        ..write.clone()
    };
    assert_eq!(
        confirm_terminal_update(
            &zero_write,
            Some(&TerminalUpdateReceipt {
                write: zero_write.clone(),
                written_revision: n(9)
            }),
            &current,
            [13; 16],
        ),
        Err(TerminalConfirmationError::WrongWrite)
    );
    current.epoch = n(4);
    assert_eq!(
        confirm_terminal_update(&write, Some(&receipt), &current, [13; 16]),
        Err(TerminalConfirmationError::EpochChanged)
    );
    current.epoch = n(3);
    current.row_revision = n(10);
    assert_eq!(
        confirm_terminal_update(&write, Some(&receipt), &current, [13; 16]),
        Err(TerminalConfirmationError::RowChanged)
    );
    current.row_revision = n(9);
    current.dispatch.attempt = n(5);
    assert_eq!(
        confirm_terminal_update(&write, Some(&receipt), &current, [13; 16]),
        Err(TerminalConfirmationError::RowChanged)
    );
}

#[test]
fn known_unresolved_dispatch_disables_same_epoch_requeue_only_for_its_task() {
    use mini_horizon_v2::recovery::{
        DispatchIdentity, QueuedFenceError, plan_scope_with_dispatch_witnesses,
    };
    let queued = sample(71, RecordedState::Queued);
    let unrelated = sample(72, RecordedState::Queued);
    let terminal = sample(73, RecordedState::Terminal);
    let tenant = &queued.key.tenant;
    let client = &queued.key.client;
    for earlier_or_later in [8, 9, 10] {
        let witness = DispatchIdentity {
            scope: queued.key.clone(),
            attempt: n(earlier_or_later),
            dispatch_digest: [7; 32],
        };
        let plan = plan_scope_with_dispatch_witnesses(
            tenant,
            client,
            n(3),
            n(3),
            [queued.clone(), unrelated.clone(), terminal.clone()],
            Ok([witness]),
        )
        .unwrap();
        assert_eq!(
            plan.rows()[&queued.key].action,
            RecoveryAction::ReconcileUnknownOutcome
        );
        assert_eq!(
            plan.guard_queued_fence(n(3), &queued),
            Err(QueuedFenceError::UnsafeState)
        );
        assert_eq!(
            plan.rows()[&unrelated.key].action,
            RecoveryAction::FenceBeforeRequeue {
                next_attempt: n(10)
            }
        );
        assert_eq!(
            plan.rows()[&terminal.key].action,
            RecoveryAction::RetainTerminal
        );
    }
}

#[test]
fn malformed_foreign_or_oversized_unresolved_dispatch_evidence_refuses_the_plan() {
    use mini_horizon_v2::recovery::{DispatchIdentity, plan_scope_with_dispatch_witnesses};
    let row = sample(70, RecordedState::Queued);
    let tenant = &row.key.tenant;
    let client = &row.key.client;
    let mut witness = DispatchIdentity {
        scope: row.key.clone(),
        attempt: n(9),
        dispatch_digest: [0; 32],
    };
    assert_eq!(
        plan_scope_with_dispatch_witnesses(
            tenant,
            client,
            n(3),
            n(3),
            [row.clone()],
            Ok([witness.clone()])
        ),
        Err(RecoveryError::InvalidDispatchWitness)
    );
    witness.dispatch_digest = [7; 32];
    witness.scope.client = ClientId::new("app.b").unwrap();
    assert_eq!(
        plan_scope_with_dispatch_witnesses(
            tenant,
            client,
            n(3),
            n(3),
            [row.clone()],
            Ok([witness.clone()])
        ),
        Err(RecoveryError::ScopeMismatch)
    );
    witness.scope.client = client.clone();
    assert_eq!(
        plan_scope_with_dispatch_witnesses(
            tenant,
            client,
            n(3),
            n(3),
            [row.clone()],
            Ok(std::iter::repeat_n(witness, 1025)),
        ),
        Err(RecoveryError::LimitReached)
    );
}

#[test]
fn fresh_witness_is_checked_before_proposing_a_queued_fence() {
    use mini_horizon_v2::recovery::{
        DispatchIdentity, QueuedFenceError, WitnessFenceGuardError, WitnessReadUnavailable,
        plan_scope_with_dispatch_witnesses,
    };
    let row = sample(70, RecordedState::Queued);
    let epoch = n(3);
    let ready = plan_scope_with_dispatch_witnesses(
        &row.key.tenant,
        &row.key.client,
        epoch,
        epoch,
        [row.clone()],
        Ok([]),
    )
    .unwrap();
    let fresh = DispatchIdentity {
        scope: row.key.clone(),
        attempt: row.last_attempt,
        dispatch_digest: [7; 32],
    };
    assert_eq!(
        ready.guard_queued_fence_with_dispatch_witnesses(epoch, &row, Ok([fresh.clone()])),
        Err(WitnessFenceGuardError::UnresolvedDispatch)
    );
    assert_eq!(
        ready.guard_queued_fence_with_dispatch_witnesses(
            epoch,
            &row,
            Err::<[DispatchIdentity; 0], _>(WitnessReadUnavailable)
        ),
        Err(WitnessFenceGuardError::DispatchWitnessUnavailable)
    );
    let mut wrong = fresh.clone();
    wrong.scope.tenant = TenantId::new("tenant.b").unwrap();
    assert_eq!(
        ready.guard_queued_fence_with_dispatch_witnesses(epoch, &row, Ok([wrong])),
        Err(WitnessFenceGuardError::InvalidDispatchWitness)
    );
    let changed = RecoveredRow {
        row_revision: n(9),
        ..row.clone()
    };
    assert_eq!(
        ready.guard_queued_fence_with_dispatch_witnesses(epoch, &changed, Ok([])),
        Err(WitnessFenceGuardError::Fence(QueuedFenceError::RowChanged))
    );
    let unrelated = DispatchIdentity {
        scope: sample(72, RecordedState::Queued).key,
        ..fresh
    };
    assert_eq!(
        ready.guard_queued_fence_with_dispatch_witnesses(epoch, &row, Ok([unrelated])),
        ready
            .guard_queued_fence(epoch, &row)
            .map_err(WitnessFenceGuardError::Fence)
    );
}

#[test]
fn late_unresolved_dispatch_denies_confirmation_despite_a_committed_fence() {
    use mini_horizon_v2::recovery::{
        DispatchIdentity, FenceConfirmationError, QueuedFenceReceipt, QueuedFenceWrite,
        confirm_queued_fence_with_dispatch_witnesses,
    };
    let queued = sample(71, RecordedState::Queued);
    let plan = plan_scope(
        &queued.key.tenant,
        &queued.key.client,
        n(3),
        n(3),
        [queued.clone()],
    )
    .unwrap();
    let proposal = plan.guard_queued_fence(n(3), &queued).unwrap();
    let fresh = RecoveredRow {
        row_revision: n(7),
        last_attempt: proposal.fence(),
        ..queued.clone()
    };
    let write = QueuedFenceWrite {
        proposal,
        request_id: [10; 16],
    };
    let receipt = QueuedFenceReceipt {
        write: write.clone(),
        written_revision: fresh.row_revision,
    };
    let unresolved = DispatchIdentity {
        scope: queued.key.clone(),
        attempt: queued.last_attempt,
        dispatch_digest: [7; 32],
    };
    let result = |witness| {
        confirm_queued_fence_with_dispatch_witnesses(
            &write,
            Some(&receipt),
            n(3),
            &fresh,
            [11; 16],
            Ok([witness]),
        )
    };
    assert_eq!(
        result(unresolved.clone()),
        Err(FenceConfirmationError::UnresolvedDispatch)
    );
    let unrelated = DispatchIdentity {
        scope: sample(72, RecordedState::Queued).key,
        ..unresolved.clone()
    };
    assert_eq!(
        result(unrelated).unwrap().current_condition(),
        (&fresh.key, n(3), n(7), n(10))
    );
    let mut foreign = unresolved.clone();
    foreign.scope.tenant = TenantId::new("tenant.b").unwrap();
    assert_eq!(
        result(foreign),
        Err(FenceConfirmationError::InvalidDispatchWitness)
    );
    let malformed = DispatchIdentity {
        dispatch_digest: [0; 32],
        ..unresolved.clone()
    };
    assert_eq!(
        result(malformed),
        Err(FenceConfirmationError::InvalidDispatchWitness)
    );
    assert_eq!(
        confirm_queued_fence_with_dispatch_witnesses(
            &write,
            None,
            n(3),
            &fresh,
            [11; 16],
            Ok([unresolved])
        ),
        Err(FenceConfirmationError::MissingReceipt)
    );
}

#[test]
fn unavailable_authenticated_witness_read_is_not_an_empty_success() {
    use mini_horizon_v2::recovery::{
        DispatchIdentity, FenceConfirmationError, QueuedFenceReceipt, QueuedFenceWrite,
        WitnessReadUnavailable, confirm_queued_fence_with_dispatch_witnesses,
        plan_scope_with_dispatch_witnesses,
    };
    let queued = sample(79, RecordedState::Queued);
    let (tenant, client) = (&queued.key.tenant, &queued.key.client);
    let epoch = n(3);
    assert_eq!(
        plan_scope_with_dispatch_witnesses(
            tenant,
            client,
            epoch,
            epoch,
            [queued.clone()],
            Err::<[DispatchIdentity; 0], _>(WitnessReadUnavailable),
        ),
        Err(RecoveryError::DispatchWitnessUnavailable),
    );
    let ready =
        plan_scope_with_dispatch_witnesses(tenant, client, epoch, epoch, [queued.clone()], Ok([]))
            .unwrap();
    let proposal = ready.guard_queued_fence(epoch, &queued).unwrap();
    let fresh = RecoveredRow {
        row_revision: n(7),
        last_attempt: proposal.fence(),
        ..queued.clone()
    };
    let write = QueuedFenceWrite {
        proposal,
        request_id: [21; 16],
    };
    let receipt = QueuedFenceReceipt {
        write: write.clone(),
        written_revision: fresh.row_revision,
    };
    assert_eq!(
        confirm_queued_fence_with_dispatch_witnesses(
            &write,
            Some(&receipt),
            epoch,
            &fresh,
            [22; 16],
            Err::<[DispatchIdentity; 0], _>(WitnessReadUnavailable),
        ),
        Err(FenceConfirmationError::DispatchWitnessUnavailable),
    );
    assert!(
        confirm_queued_fence_with_dispatch_witnesses(
            &write,
            Some(&receipt),
            epoch,
            &fresh,
            [22; 16],
            Ok([]),
        )
        .is_ok()
    );
}

#[test]
fn matching_zero_digests_cannot_authorize_a_terminal_update() {
    use mini_horizon_v2::recovery::{
        CommittedReceipt, CurrentDispatchRow, DispatchIdentity, EvidenceMismatch,
        IndependentClosure, TerminalGuardError, guard_terminal_update, reconcile_dispatch,
    };
    let exact = DispatchIdentity {
        scope: sample(1, RecordedState::Dispatched).key,
        attempt: n(2),
        dispatch_digest: [0; 32],
    };
    let current = CurrentDispatchRow {
        dispatch: exact.clone(),
        epoch: n(6),
        row_revision: n(4),
        state: RecordedState::Dispatched,
    };
    let receipt = CommittedReceipt {
        dispatch: exact.clone(),
        row_revision: current.row_revision,
        epoch: current.epoch,
    };
    let closure = IndependentClosure {
        dispatch: exact.clone(),
    };
    assert_eq!(
        reconcile_dispatch(&exact, current.epoch, None, None),
        Err(EvidenceMismatch::Dispatch)
    );
    assert_eq!(
        guard_terminal_update(&exact, &current, Some(&receipt), Some(&closure)),
        Err(TerminalGuardError::Evidence(EvidenceMismatch::Dispatch))
    );
}

#[test]
fn recovery_keeps_orphan_dispatch_distinct_from_an_unobserved_task() {
    use mini_horizon_v2::recovery::{
        DispatchIdentity, QueuedFenceError, plan_scope_with_dispatch_witnesses,
    };
    let present = sample(91, RecordedState::Queued);
    let absent = sample(92, RecordedState::Queued);
    let never_seen = sample(93, RecordedState::Queued);
    let witness = |row: &RecoveredRow, attempt| DispatchIdentity {
        scope: row.key.clone(),
        attempt: n(attempt),
        dispatch_digest: [7; 32],
    };
    for current_epoch in [3, 4] {
        let plan = plan_scope_with_dispatch_witnesses(
            &present.key.tenant,
            &present.key.client,
            n(3),
            n(current_epoch),
            [present.clone()],
            Ok([
                witness(&present, 10),
                witness(&absent, 7),
                witness(&absent, 8),
            ]),
        )
        .unwrap();
        assert_eq!(
            plan.rows()[&present.key].action,
            RecoveryAction::ReconcileUnknownOutcome
        );
        assert_eq!(plan.unresolved_without_rows(), &[absent.key.clone()].into());
        assert!(!plan.unresolved_without_rows().contains(&never_seen.key));
        assert_eq!(plan.rows().len(), 1);
        assert_eq!(
            plan.guard_queued_fence(n(current_epoch), &absent),
            Err(QueuedFenceError::Missing)
        );
        assert_eq!(
            plan.guard_queued_fence(n(current_epoch), &never_seen),
            Err(QueuedFenceError::Missing)
        );
    }
}

#[test]
fn empty_recovery_plans_preserve_exact_client_and_epoch_scope() {
    use mini_horizon_v2::recovery::RecoveryScope;

    let task = sample(91, RecordedState::Queued).key;
    let other = ClientId::new("app.other").unwrap();
    let plan = plan_scope(&task.tenant, &task.client, n(3), n(4), []).unwrap();
    assert!(plan.rows().is_empty());
    assert!(plan.unresolved_without_rows().is_empty());
    assert_eq!(
        plan.scope(),
        &RecoveryScope {
            tenant: task.tenant.clone(),
            client: task.client.clone(),
            recovered_epoch: n(3),
            current_epoch: n(4),
        }
    );
    assert_ne!(
        plan,
        plan_scope(&task.tenant, &other, n(3), n(4), []).unwrap()
    );
    assert_ne!(
        plan,
        plan_scope(&task.tenant, &task.client, n(3), n(5), []).unwrap()
    );
    assert_ne!(
        plan,
        plan_scope(&task.tenant, &task.client, n(4), n(4), []).unwrap()
    );
}

#[test]
fn current_recovery_requires_one_exact_native_publication_even_for_empty_rows() {
    use mini_horizon_v2::recovery::{
        DispatchIdentity, RecoveryPublication, RecoveryPublicationError, ScopedRecoveryRead,
        WitnessReadUnavailable, plan_current_publication,
    };

    let scope = sample(1, RecordedState::Queued).key;
    let floor = RecoveryPublication {
        building: [1; 16],
        flat: [2; 16],
        epoch: n(3),
        generation: n(4),
    };
    let fresh = RecoveryPublication {
        generation: n(5),
        ..floor
    };
    let next = RecoveryPublication {
        generation: n(6),
        ..floor
    };
    let plan = |rows_at,
                witnesses_at,
                current,
                unresolved: Result<[DispatchIdentity; 0], WitnessReadUnavailable>| {
        plan_current_publication(
            &scope.tenant,
            &scope.client,
            floor,
            ScopedRecoveryRead {
                rows_at,
                rows: [],
                witnesses_at,
                unresolved,
            },
            current,
        )
    };
    assert!(plan(fresh, fresh, fresh, Ok([])).unwrap().rows().is_empty());
    assert_eq!(
        plan(fresh, next, next, Ok([])),
        Err(RecoveryPublicationError::PublicationChanged)
    );
    assert_eq!(
        plan(fresh, fresh, next, Ok([])),
        Err(RecoveryPublicationError::PublicationChanged)
    );
    let old = RecoveryPublication {
        generation: n(3),
        ..floor
    };
    assert_eq!(
        plan(old, old, old, Ok([])),
        Err(RecoveryPublicationError::BelowTrustedFloor)
    );
    let other = RecoveryPublication {
        flat: [3; 16],
        ..fresh
    };
    assert_eq!(
        plan(other, other, other, Ok([])),
        Err(RecoveryPublicationError::ScopeMismatch)
    );
    let restored = RecoveryPublication {
        epoch: n(4),
        ..fresh
    };
    assert_eq!(
        plan(restored, restored, restored, Ok([])),
        Err(RecoveryPublicationError::ScopeMismatch)
    );
    assert_eq!(
        plan(fresh, fresh, fresh, Err(WitnessReadUnavailable)),
        Err(RecoveryPublicationError::Planning(
            RecoveryError::DispatchWitnessUnavailable
        ))
    );
}

#[test]
fn queued_fence_requires_the_same_publication_and_a_fresh_witness_read() {
    use mini_horizon_v2::recovery::{
        PublicationFenceError, RecoveryPublication, ScopedRecoveryRead, WitnessFenceGuardError,
        WitnessReadUnavailable, plan_current_publication,
    };

    let row = sample(108, RecordedState::Queued);
    let plan = plan_scope(&row.key.tenant, &row.key.client, n(2), n(2), [row.clone()]).unwrap();
    let publication = RecoveryPublication {
        building: [3; 16],
        flat: [4; 16],
        epoch: n(2),
        generation: n(10),
    };
    assert_eq!(
        plan.guard_queued_fence_at_publication(publication, &row, Ok([])),
        Err(PublicationFenceError::NoPublication)
    );
    let plan = plan_current_publication(
        &row.key.tenant,
        &row.key.client,
        publication,
        ScopedRecoveryRead {
            rows_at: publication,
            rows: [row.clone()],
            witnesses_at: publication,
            unresolved: Ok([]),
        },
        publication,
    )
    .unwrap();
    let next = RecoveryPublication {
        generation: n(11),
        ..publication
    };
    assert_eq!(
        plan.guard_queued_fence_at_publication(next, &row, Ok([])),
        Err(PublicationFenceError::PublicationChanged)
    );
    assert_eq!(
        plan.guard_queued_fence_at_publication(
            publication,
            &row,
            Err::<[mini_horizon_v2::recovery::DispatchIdentity; 0], _>(WitnessReadUnavailable),
        ),
        Err(PublicationFenceError::Fence(
            WitnessFenceGuardError::DispatchWitnessUnavailable
        ))
    );
    let (actual, fence) = plan
        .guard_queued_fence_at_publication(publication, &row, Ok([]))
        .unwrap()
        .into_condition();
    assert_eq!(actual, publication);
    assert_eq!(
        fence.condition(),
        (
            &row.key,
            publication.epoch,
            row.row_revision,
            row.last_attempt
        )
    );
}
