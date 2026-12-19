//! Recovery planning only. A plan is not durable state or execution authority.
//! An eventual canonical SSDB adapter must compare-and-commit each change
//! under its native receipt rules and revalidate destination authority.

use crate::contracts::{ClientId, TenantId};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::num::NonZeroU64;

const MAX_ROWS: usize = 1024;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TaskKey {
    pub tenant: TenantId,
    pub client: ClientId,
    pub task: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordedState {
    Queued,
    Reserved,
    Dispatched,
    Terminal,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveredRow {
    pub key: TaskKey,
    pub row_revision: NonZeroU64,
    pub last_attempt: NonZeroU64,
    pub state: RecordedState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryAction {
    /// Keep terminal custody; recovery does not authorize result disclosure.
    RetainTerminal,
    /// A current-epoch queued row can be fenced before fresh admission.
    /// An older snapshot's queued row does not prove work never dispatched.
    FenceBeforeRequeue { next_attempt: NonZeroU64 },
    /// Dispatch may have caused an effect. Reconcile through exact receipt and
    /// destination evidence. Do not rerun from timeout, restore or crash alone.
    ReconcileUnknownOutcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlannedRow {
    pub recovered_revision: NonZeroU64,
    pub recovered_attempt: NonZeroU64,
    pub recovered_epoch: NonZeroU64,
    pub current_epoch: NonZeroU64,
    pub action: RecoveryAction,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryError {
    EpochRegressed,
    DuplicateRow,
    ScopeMismatch,
    LimitReached,
    AttemptExhausted,
    InvalidDispatchWitness,
    DispatchWitnessUnavailable,
}

/// Identity and epochs of the observation used to construct an inert plan.
/// Even an empty plan carries these fields. They do not certify that the
/// snapshot was complete, authenticated, or current when later consumed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryScope {
    pub tenant: TenantId,
    pub client: ClientId,
    pub recovered_epoch: NonZeroU64,
    pub current_epoch: NonZeroU64,
}

/// An inert scoped plan. The map is inspectable but cannot be rewritten
/// before checking an authenticated observation against its source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryPlan {
    scope: RecoveryScope,
    publication: Option<RecoveryPublication>,
    rows: BTreeMap<TaskKey, PlannedRow>,
    unresolved_without_rows: BTreeSet<TaskKey>,
}

impl RecoveryPlan {
    pub(crate) fn publication(&self) -> Option<RecoveryPublication> {
        self.publication
    }

    pub fn scope(&self) -> &RecoveryScope {
        &self.scope
    }

    pub fn rows(&self) -> &BTreeMap<TaskKey, PlannedRow> {
        &self.rows
    }

    /// Task keys with an unresolved dispatch witness but no task row in
    /// this recovery snapshot. Keep them visible for custody reconciliation.
    /// These keys are not rows, receipts, or authority to retry an operation.
    pub fn unresolved_without_rows(&self) -> &BTreeSet<TaskKey> {
        &self.unresolved_without_rows
    }

    /// Produce only a comparison and a new fence value for a still-queued
    /// row. The caller must read this row using current scoped enrollment.
    /// No attempt may start based on this proposal, even if CAS later wins.
    pub fn guard_queued_fence(
        &self,
        current_epoch: NonZeroU64,
        current: &RecoveredRow,
    ) -> Result<QueuedFence, QueuedFenceError> {
        let from = self
            .rows
            .get(&current.key)
            .ok_or(QueuedFenceError::Missing)?;
        if current_epoch != from.current_epoch {
            return Err(QueuedFenceError::EpochChanged);
        }
        let RecoveryAction::FenceBeforeRequeue { next_attempt } = from.action else {
            return Err(QueuedFenceError::UnsafeState);
        };
        if current.state != RecordedState::Queued {
            return Err(QueuedFenceError::UnsafeState);
        }
        if current.row_revision != from.recovered_revision
            || current.last_attempt != from.recovered_attempt
        {
            return Err(QueuedFenceError::RowChanged);
        }
        Ok(QueuedFence {
            key: current.key.clone(),
            epoch: current_epoch,
            expected_revision: current.row_revision,
            expected_attempt: current.last_attempt,
            next_attempt,
        })
    }

    /// Check a fresh authenticated witness view before proposing the queued
    /// CAS. A late witness or unavailable read leaves the queued row alone.
    /// This does not replace the native atomic compare or post-write checks.
    pub fn guard_queued_fence_with_dispatch_witnesses(
        &self,
        current_epoch: NonZeroU64,
        current: &RecoveredRow,
        unresolved: Result<impl IntoIterator<Item = DispatchIdentity>, WitnessReadUnavailable>,
    ) -> Result<QueuedFence, WitnessFenceGuardError> {
        let proposal = self
            .guard_queued_fence(current_epoch, current)
            .map_err(WitnessFenceGuardError::Fence)?;
        let key = &proposal.key;
        let witnessed =
            unresolved_dispatch_tasks(&key.tenant, &key.client, unresolved).map_err(|error| {
                match error {
                    RecoveryError::DispatchWitnessUnavailable => {
                        WitnessFenceGuardError::DispatchWitnessUnavailable
                    }
                    _ => WitnessFenceGuardError::InvalidDispatchWitness,
                }
            })?;
        if witnessed.contains(key) {
            return Err(WitnessFenceGuardError::UnresolvedDispatch);
        }
        Ok(proposal)
    }

    /// Produce a compare-only proposal bound to the exact current native
    /// publication and task row. The storage adapter must include both in
    /// one native conditional write; this does not admit the task.
    pub fn guard_queued_fence_at_publication(
        &self,
        current: RecoveryPublication,
        row: &RecoveredRow,
        unresolved: Result<impl IntoIterator<Item = DispatchIdentity>, WitnessReadUnavailable>,
    ) -> Result<PublicationQueuedFence, PublicationFenceError> {
        let planned = self
            .publication
            .ok_or(PublicationFenceError::NoPublication)?;
        if current != planned {
            return Err(PublicationFenceError::PublicationChanged);
        }
        let fence = self
            .guard_queued_fence_with_dispatch_witnesses(current.epoch, row, unresolved)
            .map_err(PublicationFenceError::Fence)?;
        Ok(PublicationQueuedFence { current, fence })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicationFenceError {
    NoPublication,
    PublicationChanged,
    Fence(WitnessFenceGuardError),
}

/// Exact native publication plus the existing compare-only row proposal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicationQueuedFence {
    current: RecoveryPublication,
    fence: QueuedFence,
}

impl PublicationQueuedFence {
    /// Consume together when making the atomic native compare.
    pub fn into_condition(self) -> (RecoveryPublication, QueuedFence) {
        (self.current, self.fence)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WitnessFenceGuardError {
    Fence(QueuedFenceError),
    DispatchWitnessUnavailable,
    InvalidDispatchWitness,
    UnresolvedDispatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueuedFenceError {
    Missing,
    EpochChanged,
    UnsafeState,
    RowChanged,
}

/// Compare-only proposal for a native atomic write. Persist a new fence
/// without changing the row to Reserved or Dispatched. The compare must
/// include the same epoch and native row version in the active scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueuedFence {
    key: TaskKey,
    epoch: NonZeroU64,
    expected_revision: NonZeroU64,
    expected_attempt: NonZeroU64,
    next_attempt: NonZeroU64,
}

impl QueuedFence {
    pub fn condition(&self) -> (&TaskKey, NonZeroU64, NonZeroU64, NonZeroU64) {
        (
            &self.key,
            self.epoch,
            self.expected_revision,
            self.expected_attempt,
        )
    }

    pub fn fence(&self) -> NonZeroU64 {
        self.next_attempt
    }
}

/// The native adapter associates a unique request with the exact queued
/// CAS. The adapter must bind that request to the authenticated database
/// scope and epoch; a receipt copied from a restored snapshot is not current
/// evidence. This is not an application-supplied claim or a new wire format.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueuedFenceWrite {
    pub proposal: QueuedFence,
    pub request_id: [u8; 16],
}

/// Evidence from a verified exact write (or its authenticated receipt replay).
/// The revision is the one written by that mutation, not a later store head.
pub struct QueuedFenceReceipt {
    pub write: QueuedFenceWrite,
    pub written_revision: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceConfirmationError {
    MissingReceipt,
    WrongWrite,
    WrongRead,
    EpochChanged,
    RowChanged,
    InvalidDispatchWitness,
    UnresolvedDispatch,
    DispatchWitnessUnavailable,
}

/// A fresh queued observation suitable only for considering a new admission.
/// It cannot reserve capacity, claim an attempt or authorize a dispatch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfirmedQueuedFence {
    row: RecoveredRow,
    epoch: NonZeroU64,
}

impl ConfirmedQueuedFence {
    pub fn current_condition(&self) -> (&TaskKey, NonZeroU64, NonZeroU64, NonZeroU64) {
        (
            &self.row.key,
            self.epoch,
            self.row.row_revision,
            self.row.last_attempt,
        )
    }
}

/// Join an exact committed CAS receipt with a separate fresh row read.
/// The trusted adapter supplies the read's authenticated request identity
/// (or its own observation identity for an in-process storage read).
pub fn confirm_queued_fence(
    write: &QueuedFenceWrite,
    receipt: Option<&QueuedFenceReceipt>,
    current_epoch: NonZeroU64,
    current: &RecoveredRow,
    read_request_id: [u8; 16],
) -> Result<ConfirmedQueuedFence, FenceConfirmationError> {
    let proposal = &write.proposal;
    if current_epoch != proposal.epoch {
        return Err(FenceConfirmationError::EpochChanged);
    }
    let receipt = receipt.ok_or(FenceConfirmationError::MissingReceipt)?;
    if &receipt.write != write
        || write.request_id == [0; 16]
        || receipt.written_revision <= proposal.expected_revision
    {
        return Err(FenceConfirmationError::WrongWrite);
    }
    if read_request_id == [0; 16] || read_request_id == write.request_id {
        return Err(FenceConfirmationError::WrongRead);
    }
    if current.key != proposal.key
        || current.state != RecordedState::Queued
        || current.last_attempt != proposal.next_attempt
        || current.row_revision != receipt.written_revision
    {
        return Err(FenceConfirmationError::RowChanged);
    }
    Ok(ConfirmedQueuedFence {
        row: current.clone(),
        epoch: current_epoch,
    })
}

/// Also check a fresh authenticated external witness set after the native
/// fence write. A matching unresolved dispatch can arrive after planning;
/// the committed queued row must not hide it. This is only a consideration
/// step, not an atomic admission, reservation, or permission to execute.
pub fn confirm_queued_fence_with_dispatch_witnesses(
    write: &QueuedFenceWrite,
    receipt: Option<&QueuedFenceReceipt>,
    current_epoch: NonZeroU64,
    current: &RecoveredRow,
    read_request_id: [u8; 16],
    unresolved: Result<impl IntoIterator<Item = DispatchIdentity>, WitnessReadUnavailable>,
) -> Result<ConfirmedQueuedFence, FenceConfirmationError> {
    let confirmed = confirm_queued_fence(write, receipt, current_epoch, current, read_request_id)?;
    let key = &confirmed.row.key;
    let witnessed = unresolved_dispatch_tasks(&key.tenant, &key.client, unresolved).map_err(
        |error| match error {
            RecoveryError::DispatchWitnessUnavailable => {
                FenceConfirmationError::DispatchWitnessUnavailable
            }
            _ => FenceConfirmationError::InvalidDispatchWitness,
        },
    )?;
    if witnessed.contains(key) {
        return Err(FenceConfirmationError::UnresolvedDispatch);
    }
    Ok(confirmed)
}

/// Native receipt with the exact base and committed publications. As with the
/// inner receipt, the embedding must validate it from the storage authority.
pub struct PublishedQueuedFenceReceipt {
    pub base: RecoveryPublication,
    pub committed: RecoveryPublication,
    pub receipt: QueuedFenceReceipt,
}

/// The row and dispatch inventory are separately read, then the native
/// publication is rechecked. A mixed-generation read cannot confirm a fence.
pub struct PublishedQueuedFenceObservation<'a, Witnesses> {
    pub row_at: RecoveryPublication,
    pub witnesses_at: RecoveryPublication,
    pub checked_at: RecoveryPublication,
    pub row: &'a RecoveredRow,
    pub read_request_id: [u8; 16],
    pub unresolved: Result<Witnesses, WitnessReadUnavailable>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishedFenceConfirmationError {
    MissingReceipt,
    WrongPublication,
    Fence(FenceConfirmationError),
}

/// Confirm custody for the exact conditional write and a fresh observation
/// pinned to its current committed publication. No dispatch is authorized.
pub fn confirm_published_queued_fence(
    proposal: &PublicationQueuedFence,
    request_id: [u8; 16],
    receipt: Option<&PublishedQueuedFenceReceipt>,
    observed: PublishedQueuedFenceObservation<'_, impl IntoIterator<Item = DispatchIdentity>>,
) -> Result<ConfirmedQueuedFence, PublishedFenceConfirmationError> {
    let receipt = receipt.ok_or(PublishedFenceConfirmationError::MissingReceipt)?;
    let base = proposal.current;
    let committed = receipt.committed;
    if receipt.base != base
        || committed != observed.row_at
        || committed != observed.witnesses_at
        || committed != observed.checked_at
        || committed.building != base.building
        || committed.flat != base.flat
        || committed.epoch != base.epoch
        || committed.generation <= base.generation
    {
        return Err(PublishedFenceConfirmationError::WrongPublication);
    }
    let write = QueuedFenceWrite {
        proposal: proposal.fence.clone(),
        request_id,
    };
    confirm_queued_fence_with_dispatch_witnesses(
        &write,
        Some(&receipt.receipt),
        committed.epoch,
        observed.row,
        observed.read_request_id,
        observed.unresolved,
    )
    .map_err(PublishedFenceConfirmationError::Fence)
}

/// The trusted adapter could not complete a fresh authenticated witness read.
/// Permission loss, timeouts and unreadable evidence are not an empty success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WitnessReadUnavailable;

fn unresolved_dispatch_tasks(
    tenant: &TenantId,
    client: &ClientId,
    unresolved: Result<impl IntoIterator<Item = DispatchIdentity>, WitnessReadUnavailable>,
) -> Result<BTreeSet<TaskKey>, RecoveryError> {
    let mut witnessed = BTreeSet::new();
    let unresolved = unresolved.map_err(|_| RecoveryError::DispatchWitnessUnavailable)?;
    for (index, dispatch) in unresolved.into_iter().enumerate() {
        if index >= MAX_ROWS {
            return Err(RecoveryError::LimitReached);
        }
        if &dispatch.scope.tenant != tenant || &dispatch.scope.client != client {
            return Err(RecoveryError::ScopeMismatch);
        }
        if dispatch.dispatch_digest == [0; 32] {
            return Err(RecoveryError::InvalidDispatchWitness);
        }
        // A stale row can trail an attempt ahead of it or still look queued
        // while an older uncertain attempt remains. Neither warrants requeue.
        witnessed.insert(dispatch.scope);
    }
    Ok(witnessed)
}

/// Native SSDB scope and publication generation. The trusted embedding must
/// read these with the same authenticated scope as the record inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryPublication {
    pub building: [u8; 16],
    pub flat: [u8; 16],
    pub epoch: NonZeroU64,
    pub generation: NonZeroU64,
}

/// Separately observed task and witness inventories. A successful empty
/// iterator is different from an unavailable read. The embedding must
/// validate completeness before constructing either observation.
pub struct ScopedRecoveryRead<Rows, Witnesses> {
    pub rows_at: RecoveryPublication,
    pub rows: Rows,
    pub witnesses_at: RecoveryPublication,
    pub unresolved: Result<Witnesses, WitnessReadUnavailable>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryPublicationError {
    ScopeMismatch,
    BelowTrustedFloor,
    PublicationChanged,
    Planning(RecoveryError),
}

/// Join an exact currently authenticated snapshot. Values alone are not
/// authority: the embedding must obtain an independent protected floor and
/// re-read the current publication after reading both complete inventories.
/// An accepted plan remains inert and cannot authorize a queued retry.
pub fn plan_current_publication(
    tenant: &TenantId,
    client: &ClientId,
    protected_floor: RecoveryPublication,
    read: ScopedRecoveryRead<
        impl IntoIterator<Item = RecoveredRow>,
        impl IntoIterator<Item = DispatchIdentity>,
    >,
    current: RecoveryPublication,
) -> Result<RecoveryPlan, RecoveryPublicationError> {
    for publication in [read.rows_at, read.witnesses_at, current] {
        if publication.building != protected_floor.building
            || publication.flat != protected_floor.flat
            || publication.epoch != protected_floor.epoch
        {
            return Err(RecoveryPublicationError::ScopeMismatch);
        }
        if publication.generation < protected_floor.generation {
            return Err(RecoveryPublicationError::BelowTrustedFloor);
        }
    }
    if read.rows_at != current || read.witnesses_at != current {
        return Err(RecoveryPublicationError::PublicationChanged);
    }
    let mut plan = plan_scope_with_dispatch_witnesses(
        tenant,
        client,
        current.epoch,
        current.epoch,
        read.rows,
        read.unresolved,
    )
    .map_err(RecoveryPublicationError::Planning)?;
    plan.publication = Some(current);
    Ok(plan)
}

pub fn plan_scope(
    tenant: &TenantId,
    client: &ClientId,
    recovered_epoch: NonZeroU64,
    current_epoch: NonZeroU64,
    rows: impl IntoIterator<Item = RecoveredRow>,
) -> Result<RecoveryPlan, RecoveryError> {
    plan_scope_with_dispatch_witnesses(tenant, client, recovered_epoch, current_epoch, rows, Ok([]))
}

/// A verified unresolved dispatch is positive evidence against a new admission,
/// even if a same-epoch task row still appears queued. The adapter must bind its
/// observations to the existing tenant/client/task and exact dispatch using
/// trusted records, not caller metadata. Do not pass a journal entry as a
/// receipt or closure. Resolve the earlier operation independently before
/// clearing its witness; a timeout or a missing read cannot clear it.
pub fn plan_scope_with_dispatch_witnesses(
    tenant: &TenantId,
    client: &ClientId,
    recovered_epoch: NonZeroU64,
    current_epoch: NonZeroU64,
    rows: impl IntoIterator<Item = RecoveredRow>,
    unresolved: Result<impl IntoIterator<Item = DispatchIdentity>, WitnessReadUnavailable>,
) -> Result<RecoveryPlan, RecoveryError> {
    if current_epoch < recovered_epoch {
        return Err(RecoveryError::EpochRegressed);
    }
    let witnessed = unresolved_dispatch_tasks(tenant, client, unresolved)?;
    let mut plan = BTreeMap::new();
    for row in rows {
        if plan.len() >= MAX_ROWS {
            return Err(RecoveryError::LimitReached);
        }
        if &row.key.tenant != tenant || &row.key.client != client {
            return Err(RecoveryError::ScopeMismatch);
        }
        let action = match row.state {
            RecordedState::Terminal => RecoveryAction::RetainTerminal,
            RecordedState::Reserved | RecordedState::Dispatched => {
                RecoveryAction::ReconcileUnknownOutcome
            }
            // A restored prefix can predate dispatch (and even completion)
            // of a task that still appeared queued at backup time. A new
            // storage epoch cannot prove that such a task had no effect.
            RecordedState::Queued
                if current_epoch > recovered_epoch || witnessed.contains(&row.key) =>
            {
                RecoveryAction::ReconcileUnknownOutcome
            }
            RecordedState::Queued => {
                let next_attempt = row
                    .last_attempt
                    .get()
                    .checked_add(1)
                    .and_then(NonZeroU64::new)
                    .ok_or(RecoveryError::AttemptExhausted)?;
                RecoveryAction::FenceBeforeRequeue { next_attempt }
            }
        };
        match plan.entry(row.key) {
            Entry::Occupied(_) => return Err(RecoveryError::DuplicateRow),
            Entry::Vacant(slot) => {
                slot.insert(PlannedRow {
                    recovered_revision: row.row_revision,
                    recovered_attempt: row.last_attempt,
                    recovered_epoch,
                    current_epoch,
                    action,
                });
            }
        }
    }
    let unresolved_without_rows = witnessed
        .into_iter()
        .filter(|key| !plan.contains_key(key))
        .collect();
    Ok(RecoveryPlan {
        publication: None,
        scope: RecoveryScope {
            tenant: tenant.clone(),
            client: client.clone(),
            recovered_epoch,
            current_epoch,
        },
        rows: plan,
        unresolved_without_rows,
    })
}

/// Identifies one exact dispatch, not just the logical task or its latest ID.
/// The digest is the canonical dispatch digest supplied by the caller, not
/// a new wire format defined by this recovery planner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DispatchIdentity {
    pub scope: TaskKey,
    pub attempt: NonZeroU64,
    pub dispatch_digest: [u8; 32],
}

/// Neither observation can be substituted for the other. Values must come
/// from verified, separately scoped adapter evidence, never from app fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommittedReceipt {
    pub dispatch: DispatchIdentity,
    pub row_revision: NonZeroU64,
    pub epoch: NonZeroU64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndependentClosure {
    pub dispatch: DispatchIdentity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiptDecision {
    AwaitReceiptAndClosure,
    AwaitCommittedReceipt,
    AwaitIndependentClosure,
    /// An adapter may preserve terminal metadata under a native version
    /// comparison. This does not authorize disclosure or retry.
    TerminalMetadataOnly {
        epoch: NonZeroU64,
        expected_revision: NonZeroU64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceMismatch {
    Dispatch,
    Epoch,
}

/// Evaluate verified recovery evidence without executing work or returning its
/// payload. A read miss or timeout remains an absent observation, not proof of
/// nonexecution, and never yields a retry decision.
pub fn reconcile_dispatch(
    exact: &DispatchIdentity,
    current_epoch: NonZeroU64,
    receipt: Option<&CommittedReceipt>,
    closure: Option<&IndependentClosure>,
) -> Result<ReceiptDecision, EvidenceMismatch> {
    // Match the queued-fence witness rule. Agreement on a missing digest
    // cannot identify a dispatch, even if both evidence sources repeat it.
    if exact.dispatch_digest == [0; 32]
        || receipt.is_some_and(|r| &r.dispatch != exact)
        || closure.is_some_and(|c| &c.dispatch != exact)
    {
        return Err(EvidenceMismatch::Dispatch);
    }
    if receipt.is_some_and(|r| r.epoch != current_epoch) {
        return Err(EvidenceMismatch::Epoch);
    }
    Ok(match (receipt, closure) {
        (None, None) => ReceiptDecision::AwaitReceiptAndClosure,
        (None, Some(_)) => ReceiptDecision::AwaitCommittedReceipt,
        (Some(_), None) => ReceiptDecision::AwaitIndependentClosure,
        (Some(receipt), Some(_)) => ReceiptDecision::TerminalMetadataOnly {
            epoch: receipt.epoch,
            expected_revision: receipt.row_revision,
        },
    })
}

/// The current row, read from the newly enrolled scope, never from the old
/// snapshot. The embedding must authenticate this read.
pub struct CurrentDispatchRow {
    pub dispatch: DispatchIdentity,
    pub epoch: NonZeroU64,
    pub row_revision: NonZeroU64,
    pub state: RecordedState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalGuardError {
    Evidence(EvidenceMismatch),
    MissingEvidence,
    RetiredAttempt,
    RowChanged,
}

/// Compare-only proposal. A real adapter still has to submit an atomic
/// compare-and-commit with this exact revision in the current scoped epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TerminalUpdate {
    dispatch: DispatchIdentity,
    epoch: NonZeroU64,
    expected_revision: NonZeroU64,
}

impl TerminalUpdate {
    pub fn condition(&self) -> (&DispatchIdentity, NonZeroU64, NonZeroU64) {
        (&self.dispatch, self.epoch, self.expected_revision)
    }
}

pub fn guard_terminal_update(
    exact: &DispatchIdentity,
    current: &CurrentDispatchRow,
    receipt: Option<&CommittedReceipt>,
    closure: Option<&IndependentClosure>,
) -> Result<TerminalUpdate, TerminalGuardError> {
    if &current.dispatch != exact || current.state != RecordedState::Dispatched {
        return Err(TerminalGuardError::RetiredAttempt);
    }
    let decision = reconcile_dispatch(exact, current.epoch, receipt, closure)
        .map_err(TerminalGuardError::Evidence)?;
    let ReceiptDecision::TerminalMetadataOnly {
        epoch,
        expected_revision,
    } = decision
    else {
        return Err(TerminalGuardError::MissingEvidence);
    };
    if expected_revision != current.row_revision {
        return Err(TerminalGuardError::RowChanged);
    }
    Ok(TerminalUpdate {
        dispatch: exact.clone(),
        epoch,
        expected_revision,
    })
}

/// Adapter-scoped request for the exact terminal metadata CAS. The request
/// ID must come from the authenticated writer, never an app-supplied hint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TerminalUpdateWrite {
    pub proposal: TerminalUpdate,
    pub request_id: [u8; 16],
}

/// Evidence of the exact committed write or authenticated receipt replay.
pub struct TerminalUpdateReceipt {
    pub write: TerminalUpdateWrite,
    pub written_revision: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalConfirmationError {
    MissingReceipt,
    WrongWrite,
    WrongRead,
    EpochChanged,
    RowChanged,
}

/// Confirmed terminal metadata only. No payload, authority to retry, or
/// permission to disclose results is returned by recovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfirmedTerminalUpdate {
    dispatch: DispatchIdentity,
    epoch: NonZeroU64,
    row_revision: NonZeroU64,
}

impl ConfirmedTerminalUpdate {
    pub fn condition(&self) -> (&DispatchIdentity, NonZeroU64, NonZeroU64) {
        (&self.dispatch, self.epoch, self.row_revision)
    }
}

/// Require both the verified exact commit and an independent fresh
/// authenticated read in its current enrolled epoch. A lost response is
/// not proof of failure; resolve it through the exact receipt, never retry.
pub fn confirm_terminal_update(
    write: &TerminalUpdateWrite,
    receipt: Option<&TerminalUpdateReceipt>,
    current: &CurrentDispatchRow,
    read_request_id: [u8; 16],
) -> Result<ConfirmedTerminalUpdate, TerminalConfirmationError> {
    let proposal = &write.proposal;
    if current.epoch != proposal.epoch {
        return Err(TerminalConfirmationError::EpochChanged);
    }
    let receipt = receipt.ok_or(TerminalConfirmationError::MissingReceipt)?;
    if &receipt.write != write
        || write.request_id == [0; 16]
        || receipt.written_revision <= proposal.expected_revision
    {
        return Err(TerminalConfirmationError::WrongWrite);
    }
    if read_request_id == [0; 16] || read_request_id == write.request_id {
        return Err(TerminalConfirmationError::WrongRead);
    }
    if current.dispatch != proposal.dispatch
        || current.state != RecordedState::Terminal
        || current.row_revision != receipt.written_revision
    {
        return Err(TerminalConfirmationError::RowChanged);
    }
    Ok(ConfirmedTerminalUpdate {
        dispatch: current.dispatch.clone(),
        epoch: current.epoch,
        row_revision: current.row_revision,
    })
}

/// Terminal metadata write bound to a current native publication. This
/// comparison cannot replace the independent receipt and closure checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicationTerminalUpdate {
    base: RecoveryPublication,
    proposal: TerminalUpdate,
}

impl PublicationTerminalUpdate {
    pub fn into_condition(self) -> (RecoveryPublication, TerminalUpdate) {
        (self.base, self.proposal)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicationTerminalGuardError {
    WrongPublication,
    Guard(TerminalGuardError),
}

/// Require the protected native scope and the independently rechecked
/// publication before generating a terminal metadata compare. Both the
/// exact native generation and row revision must reach the same CAS.
pub fn guard_terminal_update_at_publication(
    protected_floor: RecoveryPublication,
    row_at: RecoveryPublication,
    checked_at: RecoveryPublication,
    exact: &DispatchIdentity,
    current: &CurrentDispatchRow,
    receipt: Option<&CommittedReceipt>,
    closure: Option<&IndependentClosure>,
) -> Result<PublicationTerminalUpdate, PublicationTerminalGuardError> {
    if row_at != checked_at
        || row_at.building != protected_floor.building
        || row_at.flat != protected_floor.flat
        || row_at.epoch != protected_floor.epoch
        || row_at.epoch != current.epoch
        || row_at.generation < protected_floor.generation
    {
        return Err(PublicationTerminalGuardError::WrongPublication);
    }
    let proposal = guard_terminal_update(exact, current, receipt, closure)
        .map_err(PublicationTerminalGuardError::Guard)?;
    Ok(PublicationTerminalUpdate {
        base: row_at,
        proposal,
    })
}
