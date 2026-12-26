//! Mini Horizon orchestration over the shared Zero Workload contract.
//! Registration, catalogue visibility and provider health are not authorization.
//! Process control stays inside Zero Workload; this module does not spawn a
//! private process path.

use crate::bindings::{AppContext, Binding, BindingError, BindingManager, OperationAuthority};
use crate::bootstrap::{ApplicationClients, Manifest, VerifiedApp};
use crate::registry::Catalogues;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;
use zero_workload::contract::{
    CONTRACT_VERSION, EffectClass, OperatingMode, QueryRequest, ResourceCeilings,
    SecurityRequirement, SpawnRequest, StopRequest, WorkloadBinding,
};
use zero_workload::cp167::{BoundZeroAuthority, Cp167UnixAuthority};
use zero_workload::{SpawnResult, WorkloadError, WorkloadRuntime, WorkloadStatus};

/// App-scoped secret held by the orchestrator. Never shared across apps.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppSecret(String);

impl AppSecret {
    pub fn new(value: &str) -> Self {
        Self(value.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Isolated per-app orchestration state.
#[derive(Default)]
struct AppScope {
    tasks: BTreeSet<u64>,
    secrets: BTreeMap<String, AppSecret>,
    events: Vec<String>,
    results: BTreeMap<u64, u64>,
    reservations: BTreeMap<u64, u64>,
    grants: BTreeSet<String>,
}

/// Shared-provider orchestration that keeps two apps isolated.
pub struct WorkloadOrchestrator {
    runtime: WorkloadRuntime<BoundZeroAuthority>,
    apps: BTreeMap<(String, String), AppScope>,
    next_reservation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OrchestrationError {
    Binding(BindingError),
    Workload(WorkloadError),
    Denied,
    UnknownApp,
    UnknownTask,
    CrossAppDenied,
}

impl From<WorkloadError> for OrchestrationError {
    fn from(error: WorkloadError) -> Self {
        Self::Workload(error)
    }
}

impl WorkloadOrchestrator {
    pub fn host_os(policy_generation: u64) -> Self {
        Self {
            runtime: WorkloadRuntime::host_os_bound(policy_generation),
            apps: BTreeMap::new(),
            next_reservation: 1,
        }
    }

    pub fn zero_native_unready(policy_generation: u64) -> Self {
        Self {
            runtime: WorkloadRuntime::zero_native(
                policy_generation,
                BoundZeroAuthority::fail_closed(),
            ),
            apps: BTreeMap::new(),
            next_reservation: 1,
        }
    }

    /// Test-only adapter for the local CP167 harness; never use for production.
    pub fn zero_native_cp167_test_harness(
        policy_generation: u64,
        socket: impl AsRef<Path>,
        manifest_index: u32,
        lease_expires_unix_ms: u64,
    ) -> Result<Self, WorkloadError> {
        let authority = Cp167UnixAuthority::connect_test_harness(
            socket,
            manifest_index,
            policy_generation,
            lease_expires_unix_ms,
        )?;
        Ok(Self {
            runtime: WorkloadRuntime::zero_native(
                policy_generation,
                BoundZeroAuthority::cp167_test_harness(authority),
            ),
            apps: BTreeMap::new(),
            next_reservation: 1,
        })
    }

    pub fn runtime(&self) -> &WorkloadRuntime<BoundZeroAuthority> {
        &self.runtime
    }

    /// Catalogue registration or a healthy provider never grants execution.
    pub fn registration_or_health_authorizes(&self, _registered: bool, _healthy: bool) -> bool {
        false
    }

    pub fn record_grant(&mut self, identity: &VerifiedApp, grant: &str) {
        self.scope_mut(identity).grants.insert(grant.to_owned());
    }

    pub fn put_secret(&mut self, identity: &VerifiedApp, name: &str, secret: AppSecret) {
        self.scope_mut(identity)
            .secrets
            .insert(name.to_owned(), secret);
    }

    pub fn secret(&self, identity: &VerifiedApp, name: &str) -> Option<&AppSecret> {
        self.apps
            .get(&scope_key(identity))
            .and_then(|scope| scope.secrets.get(name))
    }

    pub fn events(&self, identity: &VerifiedApp) -> &[String] {
        self.apps
            .get(&scope_key(identity))
            .map(|scope| scope.events.as_slice())
            .unwrap_or(&[])
    }

    pub fn result(&self, identity: &VerifiedApp, task_id: u64) -> Option<u64> {
        self.apps
            .get(&scope_key(identity))
            .and_then(|scope| scope.results.get(&task_id).copied())
    }

    pub fn reservations(&self, identity: &VerifiedApp) -> BTreeSet<u64> {
        self.apps
            .get(&scope_key(identity))
            .map(|scope| scope.reservations.values().copied().collect())
            .unwrap_or_default()
    }

    pub fn grants(&self, identity: &VerifiedApp) -> BTreeSet<String> {
        self.apps
            .get(&scope_key(identity))
            .map(|scope| scope.grants.clone())
            .unwrap_or_default()
    }

    /// Spawn through Zero Workload after binding and grant checks.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        &mut self,
        clients: &ApplicationClients,
        catalogues: &Catalogues,
        bindings: &BindingManager,
        app: AppContext<'_>,
        identity: &VerifiedApp,
        manifest: &Manifest,
        binding: &Binding,
        authority: Option<&dyn OperationAuthority>,
        executable: &str,
        args: &[&str],
        deadline: Duration,
    ) -> Result<SpawnResult, OrchestrationError> {
        self.spawn_in(
            clients, catalogues, bindings, app, identity, manifest, binding, authority, executable,
            args, deadline, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn spawn_in(
        &mut self,
        clients: &ApplicationClients,
        catalogues: &Catalogues,
        bindings: &BindingManager,
        app: AppContext<'_>,
        identity: &VerifiedApp,
        manifest: &Manifest,
        binding: &Binding,
        authority: Option<&dyn OperationAuthority>,
        executable: &str,
        args: &[&str],
        deadline: Duration,
        cwd: Option<&std::path::Path>,
    ) -> Result<SpawnResult, OrchestrationError> {
        bindings
            .revalidate(clients, catalogues, app, binding, authority)
            .map_err(OrchestrationError::Binding)?;
        let scope = binding.scope();
        if scope.tenant != identity.tenant || scope.client != identity.client {
            return Err(OrchestrationError::Denied);
        }
        let request = SpawnRequest {
            contract_version: CONTRACT_VERSION,
            mode: self.runtime.mode(),
            required_profile: match self.runtime.mode() {
                OperatingMode::HostOs => SecurityRequirement::HostManaged,
                OperatingMode::ZeroNative => SecurityRequirement::ZeroProtected,
            },
            binding: workload_binding(
                identity,
                manifest,
                binding,
                self.runtime.policy_generation(),
            ),
            executable: executable.to_owned(),
            args: args.iter().map(|value| (*value).to_owned()).collect(),
            env: BTreeMap::new(),
            deadline,
            resources: ResourceCeilings::default(),
            effect: EffectClass::NonIdempotent,
        };
        let spawned = self.runtime.spawn_in(request, cwd)?;
        let reservation = self.next_reservation;
        self.next_reservation += 1;
        let app_scope = self.scope_mut(identity);
        app_scope.tasks.insert(spawned.task.task_id);
        app_scope
            .reservations
            .insert(spawned.task.task_id, reservation);
        app_scope
            .events
            .push(format!("spawned:{}", spawned.task.task_id));
        Ok(spawned)
    }

    pub fn query(
        &mut self,
        identity: &VerifiedApp,
        spawned: &SpawnResult,
    ) -> Result<WorkloadStatus, OrchestrationError> {
        self.require_owned_task(identity, spawned.task.task_id)?;
        let status = self.runtime.query(QueryRequest {
            contract_version: CONTRACT_VERSION,
            mode: self.runtime.mode(),
            binding: spawned.admission.binding.clone(),
            task_id: spawned.task.task_id,
            receipt: spawned.admission.fingerprint,
        })?;
        if let Some(result) = status.execution.as_ref() {
            if let (
                zero_workload::ExitState::Exited { code },
                zero_workload::CleanupStatus::Complete,
            ) = (result.exit, result.cleanup)
            {
                self.scope_mut(identity)
                    .results
                    .insert(spawned.task.task_id, code as u64);
            }
        }
        Ok(status)
    }

    pub fn stop(
        &mut self,
        identity: &VerifiedApp,
        spawned: &SpawnResult,
    ) -> Result<WorkloadStatus, OrchestrationError> {
        self.require_owned_task(identity, spawned.task.task_id)?;
        let status = self.runtime.stop(StopRequest {
            contract_version: CONTRACT_VERSION,
            mode: self.runtime.mode(),
            binding: spawned.admission.binding.clone(),
            task_id: spawned.task.task_id,
            receipt: spawned.admission.fingerprint,
        })?;
        self.scope_mut(identity)
            .events
            .push(format!("stopped:{}", spawned.task.task_id));
        Ok(status)
    }

    pub(crate) fn resume_host_ids(&mut self, last: u64) -> Result<(), OrchestrationError> {
        self.runtime.resume_host_ids(last)?;
        Ok(())
    }

    // Restore only accounting, never process ownership or a task handle.
    pub(crate) fn hold_unconfirmed(&mut self, owner: &VerifiedApp, id: u64) {
        let reservation = self.next_reservation;
        self.next_reservation += 1;
        self.scope_mut(owner).reservations.insert(id, reservation);
    }

    // Called only after the host has durably recorded this execution.
    pub(crate) fn retire_host_task(&mut self, identity: &VerifiedApp, task: u64) {
        self.scope_mut(identity).reservations.remove(&task);
    }

    pub fn query_foreign_task(
        &self,
        requester: &VerifiedApp,
        owner: &VerifiedApp,
        task_id: u64,
    ) -> Result<(), OrchestrationError> {
        if scope_key(requester) == scope_key(owner) {
            return Ok(());
        }
        if self
            .apps
            .get(&scope_key(owner))
            .is_some_and(|scope| scope.tasks.contains(&task_id))
        {
            return Err(OrchestrationError::CrossAppDenied);
        }
        Err(OrchestrationError::UnknownTask)
    }

    fn require_owned_task(
        &self,
        identity: &VerifiedApp,
        task_id: u64,
    ) -> Result<(), OrchestrationError> {
        match self.apps.get(&scope_key(identity)) {
            Some(scope) if scope.tasks.contains(&task_id) => Ok(()),
            Some(_) => Err(OrchestrationError::CrossAppDenied),
            None => Err(OrchestrationError::UnknownApp),
        }
    }

    fn scope_mut(&mut self, identity: &VerifiedApp) -> &mut AppScope {
        self.apps.entry(scope_key(identity)).or_default()
    }
}

fn scope_key(identity: &VerifiedApp) -> (String, String) {
    (
        identity.tenant.as_str().to_owned(),
        identity.client.as_str().to_owned(),
    )
}

fn workload_binding(
    identity: &VerifiedApp,
    manifest: &Manifest,
    binding: &Binding,
    policy_generation: u64,
) -> WorkloadBinding {
    let scope = binding.scope();
    WorkloadBinding {
        tenant: identity.tenant.as_str().to_owned(),
        app: identity.client.as_str().to_owned(),
        publisher: identity.publisher.as_str().to_owned(),
        manifest_id: manifest.client.id.as_str().to_owned(),
        manifest_version: format!(
            "{}.{}.{}",
            manifest.client.manifest_version.major,
            manifest.client.manifest_version.minor,
            manifest.client.manifest_version.patch
        ),
        provider: scope.provider.as_str().to_owned(),
        capability: scope.capability.as_str().to_owned(),
        policy_generation,
        task_attempt: 1,
    }
}
