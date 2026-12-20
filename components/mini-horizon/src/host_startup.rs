//! Native-host startup budgets. Checking a configuration does not establish
//! an authority, recover durable state, or authorize application operations.

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::Read;
use std::num::{NonZeroU64, NonZeroUsize};

use crate::bindings::OperationAuthority;
use crate::bootstrap::{
    ActiveInstalledRead, AppVerifier, BootstrapError, FreshInstalledAppVerifier,
    InstalledReadScope, InstalledRegistrationSource, Manifest, NativeInstalledReader,
    NativeInstalledRegistrationSource, RegistrationView,
};
use crate::install_approval::ControllerInstalledPins;
use crate::local_runtime::LocalRuntime;
use crate::native_host::{HostCapacity, NativeHost};
use crate::recovery::{RecoveryAction, RecoveryPlan, RecoveryPublication, TaskKey};
use crate::tasks::{
    ConfirmedRequestHistory, MAX_RECOVERED_INSTALLATIONS, NativeTaskJournal, RequestHistoryError,
};

pub const MAX_HOST_CONFIG_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostStartupError {
    ConfigRead,
    ConfigTooLarge,
    InvalidConfig,
    InvalidConfigDigest,
    ConfigDigestMismatch,
    UnknownCpuAvailability,
    InsufficientCpuAvailability,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostStartupConfig {
    cpu_slots: NonZeroUsize,
    memory_bytes: NonZeroU64,
    storage_bytes: NonZeroU64,
}

impl HostStartupConfig {
    /// Read the small, closed `mini-horizon-host/1` configuration. A trusted
    /// operator chooses the budgets; these are not inferred from host totals.
    pub fn read(input: impl Read) -> Result<Self, HostStartupError> {
        Self::parse(&Self::read_bytes(input)?)
    }

    /// Validate the independent digest before parsing the exact bytes.
    /// The digest is an integrity pin, not approval or a trust decision.
    pub fn read_pinned(input: impl Read, sha256: &str) -> Result<Self, HostStartupError> {
        if sha256.len() != 64
            || !sha256
                .bytes()
                .all(|value| value.is_ascii_digit() || (b'a'..=b'f').contains(&value))
        {
            return Err(HostStartupError::InvalidConfigDigest);
        }
        let bytes = Self::read_bytes(input)?;
        if format!("{:x}", Sha256::digest(&bytes)) != sha256 {
            return Err(HostStartupError::ConfigDigestMismatch);
        }
        Self::parse(&bytes)
    }

    fn read_bytes(input: impl Read) -> Result<Vec<u8>, HostStartupError> {
        let mut bytes = Vec::new();
        input
            .take((MAX_HOST_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| HostStartupError::ConfigRead)?;
        if bytes.len() > MAX_HOST_CONFIG_BYTES {
            return Err(HostStartupError::ConfigTooLarge);
        }
        Ok(bytes)
    }

    fn parse(bytes: &[u8]) -> Result<Self, HostStartupError> {
        let config = std::str::from_utf8(bytes).map_err(|_| HostStartupError::InvalidConfig)?;
        let mut lines = config.split_terminator('\n');
        if lines.next() != Some("mini-horizon-host/1") {
            return Err(HostStartupError::InvalidConfig);
        }
        let (mut cpu, mut memory, mut storage) = (None, None, None);
        for line in lines {
            let (key, value) = line
                .split_once('=')
                .ok_or(HostStartupError::InvalidConfig)?;
            let slot = match key {
                "cpu_slots" => &mut cpu,
                "memory_bytes" => &mut memory,
                "storage_bytes" => &mut storage,
                _ => return Err(HostStartupError::InvalidConfig),
            };
            if slot.is_some()
                || value.starts_with('0')
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(HostStartupError::InvalidConfig);
            }
            *slot = Some(
                value
                    .parse::<NonZeroU64>()
                    .map_err(|_| HostStartupError::InvalidConfig)?,
            );
        }
        let cpu_slots = cpu
            .and_then(|value| usize::try_from(value.get()).ok())
            .and_then(NonZeroUsize::new)
            .ok_or(HostStartupError::InvalidConfig)?;
        Ok(Self {
            cpu_slots,
            memory_bytes: memory.ok_or(HostStartupError::InvalidConfig)?,
            storage_bytes: storage.ok_or(HostStartupError::InvalidConfig)?,
        })
    }

    /// Prepare the existing inert native reservation host for this process.
    /// Refuse unavailable CPU capacity or an oversized configured budget;
    /// never silently select different capacity. This is not OS isolation.
    pub fn prepare(self) -> Result<NativeHost, HostStartupError> {
        self.prepare_on(HostCapacity::detect().parallelism)
    }

    fn prepare_on(self, available: Option<NonZeroUsize>) -> Result<NativeHost, HostStartupError> {
        let detected = available.ok_or(HostStartupError::UnknownCpuAvailability)?;
        if detected < self.cpu_slots {
            return Err(HostStartupError::InsufficientCpuAvailability);
        }
        Ok(NativeHost::new(
            HostCapacity {
                parallelism: Some(detected),
                memory_bytes: Some(self.memory_bytes.get()),
                storage_bytes: Some(self.storage_bytes.get()),
            },
            self.cpu_slots,
        ))
    }
}

/// Inputs supplied only by the trusted host embedding, not by an app
/// request or by the binary's diagnostic configuration file.
pub struct RecoveredHostInputs<'trust> {
    pub verifier: &'trust dyn AppVerifier,
    pub authority: &'trust dyn OperationAuthority,
    pub journal: &'trust dyn NativeTaskJournal,
    pub task_limit: NonZeroUsize,
}

#[derive(Debug, Eq, PartialEq)]
pub enum RecoveredHostError {
    EmptyInstallations,
    DuplicateInstallation,
    Config(HostStartupError),
    History(RequestHistoryError),
    Installation(BootstrapError),
}

/// Compose the host budgets, separately supplied authorities and journal
/// before handing a runtime back to the embedding. Refuse to hand back a
/// partially attached runtime if the exact installed app or scoped history
/// cannot be verified. This starts no listener and grants no operation.
pub fn prepare_recovered_host<'trust>(
    config: HostStartupConfig,
    trusted: RecoveredHostInputs<'trust>,
    histories: impl IntoIterator<Item = ConfirmedRequestHistory>,
    manifest: &Manifest,
    evidence: &[u8],
    expected: &RegistrationView,
) -> Result<LocalRuntime<'trust>, RecoveredHostError> {
    prepare_recovered_host_for_apps(
        config,
        trusted,
        histories,
        &[RecoveredAppInput {
            manifest,
            evidence,
            expected,
        }],
    )
}

/// One app selected by the trusted embedding, not by an incoming request.
pub struct RecoveredAppInput<'a> {
    pub manifest: &'a Manifest,
    pub evidence: &'a [u8],
    pub expected: &'a RegistrationView,
}

/// Prepare a shared host for an entire configured app set rather than
/// exposing a partially attached runtime. A trusted embedding must provide
/// all chosen apps and their individually verified request-history inputs.
/// Final authority checks occur after attachment, but cannot make
/// independent sources atomic. This starts no listener and grants no work.
pub fn prepare_recovered_host_for_apps<'trust>(
    config: HostStartupConfig,
    trusted: RecoveredHostInputs<'trust>,
    histories: impl IntoIterator<Item = ConfirmedRequestHistory>,
    apps: &[RecoveredAppInput<'_>],
) -> Result<LocalRuntime<'trust>, RecoveredHostError> {
    validate_app_set(apps)?;
    prepare_validated_apps(config, trusted, histories, apps)
}

fn validate_app_set(apps: &[RecoveredAppInput<'_>]) -> Result<(), RecoveredHostError> {
    if apps.is_empty() {
        return Err(RecoveredHostError::EmptyInstallations);
    }
    // A configured set that cannot fit in recovery is rejected before
    // building the uniqueness index or reading any durable history.
    if apps.len() > MAX_RECOVERED_INSTALLATIONS {
        return Err(RecoveredHostError::History(
            RequestHistoryError::LimitReached,
        ));
    }
    let mut unique = BTreeSet::new();
    for app in apps {
        let identity = &app.expected.identity;
        if !unique.insert((&identity.tenant, &identity.client)) {
            return Err(RecoveredHostError::DuplicateInstallation);
        }
    }
    Ok(())
}

fn prepare_validated_apps<'trust>(
    config: HostStartupConfig,
    trusted: RecoveredHostInputs<'trust>,
    histories: impl IntoIterator<Item = ConfirmedRequestHistory>,
    apps: &[RecoveredAppInput<'_>],
) -> Result<LocalRuntime<'trust>, RecoveredHostError> {
    let host = config.prepare().map_err(RecoveredHostError::Config)?;
    let mut runtime = LocalRuntime::with_recovered_task_journal(
        trusted.verifier,
        trusted.authority,
        host,
        trusted.task_limit,
        histories,
        trusted.journal,
    )
    .map_err(RecoveredHostError::History)?;
    // Reject an incomplete recovered app set before consulting the install
    // owner for any app. Attachment still enforces the same check itself.
    if apps
        .iter()
        .any(|app| !runtime.has_recovered_installation(app.expected))
    {
        return Err(RecoveredHostError::Installation(
            BootstrapError::AuthorityUnavailable,
        ));
    }
    for app in apps {
        runtime
            .attach_recovered_installation(app.evidence, app.manifest.clone(), app.expected)
            .map_err(RecoveredHostError::Installation)?;
    }
    for app in apps {
        runtime
            .client_for_recovered_installation(app.manifest, app.evidence, app.expected)
            .map_err(RecoveredHostError::Installation)?;
    }
    Ok(runtime)
}

/// The supervisor supplies both independent controller inputs through
/// ControllerInstalledPins and a separate authenticated native reader.
pub struct ManagedInstallations<'a> {
    pub controller: ControllerInstalledPins<'a>,
    pub native: &'a dyn NativeInstalledReader,
}

impl InstalledRegistrationSource for ManagedInstallations<'_> {
    fn read_active(
        &self,
        scope: InstalledReadScope<'_>,
    ) -> Result<ActiveInstalledRead, BootstrapError> {
        NativeInstalledRegistrationSource::new(&self.controller, self.native).read_active(scope)
    }
}

impl ManagedInstallations<'_> {
    /// trusted.verifier supplies identity proof only. Keep the joined verifier
    /// alive for the entire supervisor callback, including all later requests.
    /// Startup never substitutes an empty history for a failed native read.
    pub fn with_host<R, H>(
        &self,
        config: HostStartupConfig,
        trusted: RecoveredHostInputs<'_>,
        apps: &[RecoveredAppInput<'_>],
        mut read_history: H,
        supervise: impl FnOnce(&mut LocalRuntime<'_>) -> R,
    ) -> Result<R, RecoveredHostError>
    where
        H: FnMut(&RegistrationView) -> Result<ConfirmedRequestHistory, RequestHistoryError>,
    {
        validate_app_set(apps)?;
        let mut histories = Vec::with_capacity(apps.len());
        for app in apps {
            let pin = app.expected;
            let history = read_history(pin).map_err(RecoveredHostError::History)?;
            if !history.matches_deployment(
                &pin.identity.tenant,
                &pin.identity.client,
                pin.deployment_revision,
            ) {
                return Err(RecoveredHostError::History(
                    RequestHistoryError::ScopeMismatch,
                ));
            }
            histories.push(history);
        }
        let verifier = FreshInstalledAppVerifier::new(trusted.verifier, self);
        let mut runtime = prepare_validated_apps(
            config,
            RecoveredHostInputs {
                verifier: &verifier,
                ..trusted
            },
            histories,
            apps,
        )?;
        Ok(supervise(&mut runtime))
    }
}

/// What an embedding observed during startup inspection. A plan is scoped
/// input to recovery; none of these outcomes proves a complete durable read,
/// reconstructs the queue, or permits a host to start accepting work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupRecoveryObservation {
    Unavailable,
    NoRecordsInObservation,
    CustodyPending {
        orphaned_tasks: usize,
        uncertain_rows: usize,
        queued_without_fence: usize,
        terminal_rows_to_retain: usize,
    },
}

/// Summarize the custody work visible in an inert task recovery plan. Keep
/// missing observations distinct from rowless observations, and retain all
/// classes of work to avoid losing newer fences or terminal idempotency.
pub fn inspect_startup_recovery(plan: Option<&RecoveryPlan>) -> StartupRecoveryObservation {
    let Some(plan) = plan else {
        return StartupRecoveryObservation::Unavailable;
    };
    let orphaned_tasks = plan.unresolved_without_rows().len();
    if orphaned_tasks == 0 && plan.rows().is_empty() {
        return StartupRecoveryObservation::NoRecordsInObservation;
    }

    let (mut uncertain_rows, mut queued_without_fence, mut terminal_rows_to_retain) = (0, 0, 0);
    for row in plan.rows().values() {
        match row.action {
            RecoveryAction::ReconcileUnknownOutcome => uncertain_rows += 1,
            RecoveryAction::FenceBeforeRequeue { .. } => queued_without_fence += 1,
            RecoveryAction::RetainTerminal => terminal_rows_to_retain += 1,
        }
    }

    StartupRecoveryObservation::CustodyPending {
        orphaned_tasks,
        uncertain_rows,
        queued_without_fence,
        terminal_rows_to_retain,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupRecoveryJoinError {
    Unavailable,
    ScopeMismatch,
    PublicationChanged,
}

/// Inspect custody for an installed app only when its deployment-specific
/// request history and its tenant/client-wide task plan came from the same
/// native publication. A trusted embedding supplies a fresh authenticated
/// publication observed after both reads. This is a point-in-time diagnostic,
/// not installation verification, operation admission, or queue restoration.
pub fn inspect_joined_startup_recovery(
    expected: &RegistrationView,
    plan: Option<&RecoveryPlan>,
    history: Option<&ConfirmedRequestHistory>,
    current: Option<RecoveryPublication>,
) -> Result<StartupRecoveryObservation, StartupRecoveryJoinError> {
    let plan = checked_recovery_plan(expected, plan, history, current)?;
    Ok(inspect_startup_recovery(Some(plan)))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupTaskCustody {
    NotObserved,
    DispatchWithoutRow,
    OutcomeUnresolved,
    QueuedNeedsFence,
    TerminalRetained,
}

/// Inspect a task by its trusted host task key. The plan is tenant/client
/// scoped, not a deployment-specific task lookup: do not expose this to an
/// app or translate a caller's request ID into a task key. None of these
/// observations grants authority to retry, release a result or start work.
pub fn inspect_startup_task_custody(
    expected: &RegistrationView,
    task: &TaskKey,
    plan: Option<&RecoveryPlan>,
    history: Option<&ConfirmedRequestHistory>,
    current: Option<RecoveryPublication>,
) -> Result<StartupTaskCustody, StartupRecoveryJoinError> {
    let plan = checked_recovery_plan(expected, plan, history, current)?;
    if (&task.tenant, &task.client) != (&plan.scope().tenant, &plan.scope().client) {
        return Err(StartupRecoveryJoinError::ScopeMismatch);
    }
    Ok(match plan.rows().get(task).map(|row| row.action) {
        Some(RecoveryAction::RetainTerminal) => StartupTaskCustody::TerminalRetained,
        Some(RecoveryAction::FenceBeforeRequeue { .. }) => StartupTaskCustody::QueuedNeedsFence,
        Some(RecoveryAction::ReconcileUnknownOutcome) => StartupTaskCustody::OutcomeUnresolved,
        None if plan.unresolved_without_rows().contains(task) => {
            StartupTaskCustody::DispatchWithoutRow
        }
        None => StartupTaskCustody::NotObserved,
    })
}

fn checked_recovery_plan<'plan>(
    expected: &RegistrationView,
    plan: Option<&'plan RecoveryPlan>,
    history: Option<&ConfirmedRequestHistory>,
    current: Option<RecoveryPublication>,
) -> Result<&'plan RecoveryPlan, StartupRecoveryJoinError> {
    let (Some(plan), Some(history), Some(current)) = (plan, history, current) else {
        return Err(StartupRecoveryJoinError::Unavailable);
    };
    let publication = plan
        .publication()
        .ok_or(StartupRecoveryJoinError::Unavailable)?;
    let (tenant, client) = (&expected.identity.tenant, &expected.identity.client);
    if (&plan.scope().tenant, &plan.scope().client) != (tenant, client)
        || !history.matches_deployment(tenant, client, expected.deployment_revision)
    {
        return Err(StartupRecoveryJoinError::ScopeMismatch);
    }
    if publication != current || history.publication() != current {
        return Err(StartupRecoveryJoinError::PublicationChanged);
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_budgets_prepare_the_native_host_without_hidden_capacity_defaults() {
        let config = HostStartupConfig::read(
            &b"mini-horizon-host/1\ncpu_slots=2\nmemory_bytes=4096\nstorage_bytes=1024\n"[..],
        )
        .unwrap();
        assert!(matches!(
            config.prepare_on(None),
            Err(HostStartupError::UnknownCpuAvailability)
        ));
        assert!(matches!(
            config.prepare_on(NonZeroUsize::new(1)),
            Err(HostStartupError::InsufficientCpuAvailability)
        ));
        let host = config.prepare_on(NonZeroUsize::new(4)).unwrap();
        assert_eq!(host.usage().cpu_limit, NonZeroUsize::new(2));
        assert_eq!(host.usage().memory_limit_bytes, Some(4096));
        assert_eq!(host.usage().storage_limit_bytes, Some(1024));
        assert_eq!(host.usage().active_reservations, 0);
    }

    #[test]
    fn startup_inspection_never_conflates_missing_empty_and_incomplete_custody() {
        use crate::contracts::{ClientId, TenantId};
        use crate::recovery::{
            DispatchIdentity, RecordedState, RecoveredRow, TaskKey,
            plan_scope_with_dispatch_witnesses,
        };

        let tenant = TenantId::new("fixture.tenant").unwrap();
        let client = ClientId::new("fixture.client").unwrap();
        let epoch = NonZeroU64::MIN;
        let key = |task| TaskKey {
            tenant: tenant.clone(),
            client: client.clone(),
            task: NonZeroU64::new(task).unwrap(),
        };
        let row = |task, state| RecoveredRow {
            key: key(task),
            row_revision: NonZeroU64::MIN,
            last_attempt: NonZeroU64::MIN,
            state,
        };
        let orphan = DispatchIdentity {
            scope: key(9),
            attempt: NonZeroU64::MIN,
            dispatch_digest: [7; 32],
        };
        let empty =
            plan_scope_with_dispatch_witnesses(&tenant, &client, epoch, epoch, [], Ok([])).unwrap();
        assert_eq!(
            inspect_startup_recovery(None),
            StartupRecoveryObservation::Unavailable
        );
        assert_eq!(
            inspect_startup_recovery(Some(&empty)),
            StartupRecoveryObservation::NoRecordsInObservation
        );

        let orphan_only = plan_scope_with_dispatch_witnesses(
            &tenant,
            &client,
            epoch,
            epoch,
            [],
            Ok([orphan.clone()]),
        )
        .unwrap();
        assert_eq!(
            inspect_startup_recovery(Some(&orphan_only)),
            StartupRecoveryObservation::CustodyPending {
                orphaned_tasks: 1,
                uncertain_rows: 0,
                queued_without_fence: 0,
                terminal_rows_to_retain: 0,
            }
        );

        let rows = [
            row(1, RecordedState::Queued),
            row(2, RecordedState::Dispatched),
            row(3, RecordedState::Terminal),
        ];
        let mixed =
            plan_scope_with_dispatch_witnesses(&tenant, &client, epoch, epoch, rows, Ok([orphan]))
                .unwrap();
        assert_eq!(
            inspect_startup_recovery(Some(&mixed)),
            StartupRecoveryObservation::CustodyPending {
                orphaned_tasks: 1,
                uncertain_rows: 1,
                queued_without_fence: 1,
                terminal_rows_to_retain: 1,
            }
        );
    }
}
