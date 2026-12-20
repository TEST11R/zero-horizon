//! Native file-backed SSDB adapter. Compile this module in the pinned SSDB
//! storage workspace alongside the V2 library. It never opens a service or
//! accepts an app-selected path, scope, placement, or storage key.
use mini_horizon_v2::{
    bindings::Scope as OperationScope,
    bootstrap::RegistrationView,
    recovery::RecoveryPublication,
    tasks::{
        confirm_request_history, ConfirmedRequestHistory, NativeTaskJournal, NativeTerminalOutcome,
        RequestHistoryError, RestoredRequestKey, TaskJournalError, MAX_RESTORED_REQUESTS,
    },
};
use sha2::{Digest, Sha256};
use ssdb_storage::{commit_once_at_generation, Flat, FlatKey, Mutation, RequestId, Scope};
use std::{cell::RefCell, collections::BTreeMap, num::NonZeroU64, path::Path, time::Instant};

const TAG: &[u8; 8] = b"MHJNL001";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JournalRecoveryCounts {
    pub unresolved: usize,
    pub completed: usize,
    pub failed: usize,
}

/// Validated snapshot of retained requests and their stored disposition.
/// Counts are host diagnostics, not task receipts or readiness evidence.
pub struct JournalRecovery {
    counts: JournalRecoveryCounts,
    history: ConfirmedRequestHistory,
}

impl JournalRecovery {
    pub fn counts(&self) -> JournalRecoveryCounts {
        self.counts
    }

    pub fn into_history(self) -> ConfirmedRequestHistory {
        self.history
    }
}

#[derive(Clone, Copy)]
enum SavedState {
    Unresolved,
    Completed,
    Failed,
}

struct Started {
    version: u64,
    intent: Vec<u8>,
}

pub struct FileTaskJournal<'a> {
    path: &'a Path,
    scope: Scope,
    storage_key: &'a FlatKey,
    installation: &'a RegistrationView,
    started: RefCell<BTreeMap<NonZeroU64, Started>>,
}

impl<'a> FileTaskJournal<'a> {
    /// An install owner chooses this private deployment, key and placement.
    /// Provisioning, authentication, grants, and process custody are separate.
    pub fn new(
        path: &'a Path,
        scope: Scope,
        storage_key: &'a FlatKey,
        installation: &'a RegistrationView,
    ) -> Self {
        Self {
            path,
            scope,
            storage_key,
            installation,
            started: RefCell::new(BTreeMap::new()),
        }
    }

    fn prefix(&self) -> Vec<u8> {
        let a = self.installation;
        let mut digest = Sha256::new();
        digest.update(b"mini-horizon-v2/ssdb-task-journal/deployment/v1");
        for id in [a.identity.tenant.as_str(), a.identity.client.as_str()] {
            digest.update((id.len() as u16).to_be_bytes());
            digest.update(id.as_bytes());
        }
        digest.update(a.deployment_revision.get().to_be_bytes());
        let mut key = b"v2/task/".to_vec();
        key.extend_from_slice(&digest.finalize());
        key
    }

    fn row(&self, request: &RestoredRequestKey) -> Vec<u8> {
        let mut row = self.prefix();
        row.extend_from_slice(&request.request.get().to_be_bytes());
        row
    }

    fn record(
        &self,
        request: &RestoredRequestKey,
        op: &OperationScope,
    ) -> Result<Vec<u8>, TaskJournalError> {
        let app = self.installation;
        if request.tenant != app.identity.tenant
            || request.client != app.identity.client
            || request.deployment_revision != app.deployment_revision
            || op.tenant != request.tenant
            || op.client != request.client
        {
            return Err(TaskJournalError::Unconfirmed);
        }
        let resource = op.resource.as_ref().ok_or(TaskJournalError::Unconfirmed)?;
        let mut body = TAG.to_vec();
        body.push(0); // Intent. Outcome byte is set only by terminal CAS.
        for field in [
            app.identity.publisher.as_str(),
            op.capability.as_str(),
            op.provider.as_str(),
            op.operation.as_str(),
            resource.id.as_str(),
        ] {
            let size = u16::try_from(field.len()).map_err(|_| TaskJournalError::Unconfirmed)?;
            body.extend_from_slice(&size.to_be_bytes());
            body.extend_from_slice(field.as_bytes());
        }
        body.extend_from_slice(app.manifest_fingerprint.as_bytes());
        body.extend_from_slice(&op.contract.major.get().to_be_bytes());
        body.extend_from_slice(&op.contract.minor.to_be_bytes());
        body.extend_from_slice(&op.contract.patch.to_be_bytes());
        body.extend_from_slice(&op.provider_generation.get().to_be_bytes());
        body.extend_from_slice(&resource.generation.get().to_be_bytes());
        Ok(body)
    }

    fn open(&self) -> Result<Flat<'_>, ssdb_storage::Error> {
        Flat::open_scoped(self.path, self.scope, self.storage_key)
    }

    fn publication(&self, flat: &Flat<'_>) -> Option<RecoveryPublication> {
        Some(RecoveryPublication {
            building: self.scope.identity.building,
            flat: self.scope.identity.flat,
            epoch: self.scope.epoch,
            generation: NonZeroU64::new(flat.generation())?,
        })
    }

    fn check_deadline(deadline: Instant) -> Result<(), TaskJournalError> {
        if Instant::now() < deadline {
            Ok(())
        } else {
            Err(TaskJournalError::Unconfirmed)
        }
    }

    fn commit(
        &self,
        generation: u64,
        key: &[u8],
        previous: Option<u64>,
        value: &[u8],
        deadline: Instant,
    ) -> Result<u64, TaskJournalError> {
        Self::check_deadline(deadline)?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| TaskJournalError::Unconfirmed)?;
        let version = commit_once_at_generation(
            self.path,
            self.scope.into(),
            self.storage_key,
            RequestId(nonce),
            generation,
            &[Mutation::CompareAndSet {
                key,
                expected_version: previous,
                value,
            }],
        )
        .map_err(|_| TaskJournalError::Unconfirmed)?;
        Self::check_deadline(deadline)?;
        let flat = self.open().map_err(|_| TaskJournalError::Unconfirmed)?;
        let row = flat
            .get(key)
            .map_err(|_| TaskJournalError::Unconfirmed)?
            .ok_or(TaskJournalError::Unconfirmed)?;
        if row.version() != version || row.value() != value {
            return Err(TaskJournalError::Unconfirmed);
        }
        Self::check_deadline(deadline)?;
        Ok(version)
    }

    fn saved_state(&self, bytes: &[u8]) -> Option<SavedState> {
        let (&state, mut body) = bytes.strip_prefix(TAG)?.split_first()?;
        let state = match state {
            0 => SavedState::Unresolved,
            1 => SavedState::Completed,
            2 => SavedState::Failed,
            _ => return None,
        };
        for index in 0..5 {
            let (size, tail) = body.split_at_checked(2)?;
            let length = u16::from_be_bytes([size[0], size[1]]) as usize;
            let (field, tail) = tail.split_at_checked(length)?;
            let field = std::str::from_utf8(field).ok()?;
            let valid = match index {
                0 => field == self.installation.identity.publisher.as_str(),
                1 => mini_horizon_v2::contracts::CapabilityId::new(field).is_ok(),
                2 => mini_horizon_v2::contracts::ProviderId::new(field).is_ok(),
                3 => mini_horizon_v2::contracts::OperationId::new(field).is_ok(),
                4 => mini_horizon_v2::contracts::AppResourceId::new(field).is_ok(),
                _ => false,
            };
            if !valid {
                return None;
            }
            body = tail;
        }
        (body.len() == 60
            && &body[..32] == self.installation.manifest_fingerprint.as_bytes()
            && body[32..36] != [0; 4]
            && body[44..52] != [0; 8]
            && body[52..60] != [0; 8])
            .then_some(state)
    }

    /// Report every spent request in the trusted deployment scope. The
    /// independent current floor is mandatory and never inferred here.
    /// Both an unresolved intent and a terminal marker prevent replay.
    pub fn confirm_history(
        &self,
        independent_floor: RecoveryPublication,
        deadline: Instant,
    ) -> Result<ConfirmedRequestHistory, RequestHistoryError> {
        self.confirm_recovery(independent_floor, deadline)
            .map(JournalRecovery::into_history)
    }

    /// Inspect classifications from the same scoped snapshot that suppresses
    /// replay. Partial, malformed, or superseded scans yield no report.
    pub fn confirm_recovery(
        &self,
        independent_floor: RecoveryPublication,
        deadline: Instant,
    ) -> Result<JournalRecovery, RequestHistoryError> {
        let unavailable = RequestHistoryError::Unavailable;
        Self::check_deadline(deadline).map_err(|_| unavailable)?;
        let prefix = self.prefix();
        let a = self.installation;
        let (observed, requests, counts) = {
            let flat = self.open().map_err(|_| unavailable)?;
            let observed = self.publication(&flat).ok_or(unavailable)?;
            let mut requests = Vec::new();
            let mut counts = JournalRecoveryCounts::default();
            for (row, saved) in flat.entries_with_prefix(&prefix) {
                if requests.len() == MAX_RESTORED_REQUESTS {
                    return Err(RequestHistoryError::LimitReached);
                }
                let suffix = row.strip_prefix(prefix.as_slice()).ok_or(unavailable)?;
                let request = NonZeroU64::new(u64::from_be_bytes(
                    suffix.try_into().map_err(|_| unavailable)?,
                ))
                .ok_or(unavailable)?;
                match self.saved_state(saved.value()).ok_or(unavailable)? {
                    SavedState::Unresolved => counts.unresolved += 1,
                    SavedState::Completed => counts.completed += 1,
                    SavedState::Failed => counts.failed += 1,
                }
                requests.push(RestoredRequestKey {
                    tenant: a.identity.tenant.clone(),
                    client: a.identity.client.clone(),
                    deployment_revision: a.deployment_revision,
                    request,
                });
            }
            (observed, requests, counts)
        };
        let current = self
            .publication(&self.open().map_err(|_| unavailable)?)
            .ok_or(unavailable)?;
        Self::check_deadline(deadline).map_err(|_| unavailable)?;
        let history = confirm_request_history(
            (
                &a.identity.tenant,
                &a.identity.client,
                a.deployment_revision,
            ),
            independent_floor,
            observed,
            current,
            Ok(requests),
        )?;
        Ok(JournalRecovery { counts, history })
    }
}

impl NativeTaskJournal for FileTaskJournal<'_> {
    fn record_start(
        &self,
        request: &RestoredRequestKey,
        op: &OperationScope,
        deadline: Instant,
    ) -> Result<(), TaskJournalError> {
        Self::check_deadline(deadline)?;
        let intent = self.record(request, op)?;
        let key = self.row(request);
        let mut started = self.started.borrow_mut();
        if started.contains_key(&request.request) {
            return Err(TaskJournalError::AlreadyRecorded);
        }
        if started.len() >= MAX_RESTORED_REQUESTS {
            return Err(TaskJournalError::Unconfirmed);
        }
        let generation = {
            let flat = self.open().map_err(|_| TaskJournalError::Unconfirmed)?;
            if flat
                .get(&key)
                .map_err(|_| TaskJournalError::Unconfirmed)?
                .is_some()
            {
                return Err(TaskJournalError::AlreadyRecorded);
            }
            // Count spent keys at the same generation guarded by commit().
            // Counting only this process's intents loses terminal and reopened
            // history, allowing a write that the recovery reader cannot load.
            if flat
                .entries_with_prefix(&self.prefix())
                .take(MAX_RESTORED_REQUESTS)
                .count()
                >= MAX_RESTORED_REQUESTS
            {
                return Err(TaskJournalError::Unconfirmed);
            }
            flat.generation()
        };
        let version = self.commit(generation, &key, None, &intent, deadline)?;
        started.insert(request.request, Started { version, intent });
        Ok(())
    }

    fn record_terminal(
        &self,
        request: &RestoredRequestKey,
        op: &OperationScope,
        outcome: NativeTerminalOutcome,
        deadline: Instant,
    ) -> Result<(), TaskJournalError> {
        Self::check_deadline(deadline)?;
        let mut intent = self.record(request, op)?;
        let key = self.row(request);
        let mut started = self.started.borrow_mut();
        let owned = started
            .get(&request.request)
            .ok_or(TaskJournalError::Unconfirmed)?;
        if owned.intent != intent {
            return Err(TaskJournalError::Unconfirmed);
        }
        let version = owned.version;
        let generation = {
            let flat = self.open().map_err(|_| TaskJournalError::Unconfirmed)?;
            let saved = flat
                .get(&key)
                .map_err(|_| TaskJournalError::Unconfirmed)?
                .ok_or(TaskJournalError::Unconfirmed)?;
            if saved.version() != version || saved.value() != intent {
                return Err(TaskJournalError::Unconfirmed);
            }
            flat.generation()
        };
        intent[TAG.len()] = match outcome {
            NativeTerminalOutcome::Completed => 1,
            NativeTerminalOutcome::Failed => 2,
        };
        // Consume ownership before attempting the write. A lost reply does not
        // authorize retry, and the durable start remains a spent request.
        started.remove(&request.request);
        self.commit(generation, &key, Some(version), &intent, deadline)?;
        Ok(())
    }
}
