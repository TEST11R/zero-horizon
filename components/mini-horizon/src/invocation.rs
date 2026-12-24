//! Action → Work Module → capability/provider → grant re-check → Zero Workload.
//!
//! Registry membership, module readiness and provider health never authorize
//! invocation. Zero-native mode fails closed and never falls back to Host OS.

use crate::action_registry::{ActionOwner, ActionRegistry, ActionRegistryError};
use crate::bindings::{AppContext, BindRequest, BindingError, BindingManager, OperationAuthority};
use crate::bootstrap::{ApplicationClients, BootstrapError, Manifest, VerifiedApp};
use crate::contracts::{
    ActionId, CapabilityId, ClientId, ModuleId, OperationId, PublisherId, TenantId, Version,
};
use crate::registry::Catalogues;
use crate::work_module_registry::{WorkModuleRegistry, WorkModuleRegistryError};
use crate::workload::{OrchestrationError, WorkloadOrchestrator};
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::time::Duration;
use zero_workload::contract::OperatingMode;
use zero_workload::{SpawnResult, WorkloadStatus};

const MAX_IDEMPOTENCY: usize = 4096;
const MAX_INPUT: usize = 64 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InvocationError {
    Bootstrap(BootstrapError),
    Action(ActionRegistryError),
    Module(WorkModuleRegistryError),
    Binding(BindingError),
    Workload(OrchestrationError),
    Denied,
    StaleGeneration,
    IdempotencyConflict,
    UnknownTask,
    CrossAppDenied,
    InputTooLarge,
    ModeMismatch,
}

impl From<BootstrapError> for InvocationError {
    fn from(error: BootstrapError) -> Self {
        Self::Bootstrap(error)
    }
}

impl From<ActionRegistryError> for InvocationError {
    fn from(error: ActionRegistryError) -> Self {
        Self::Action(error)
    }
}

impl From<WorkModuleRegistryError> for InvocationError {
    fn from(error: WorkModuleRegistryError) -> Self {
        Self::Module(error)
    }
}

impl From<BindingError> for InvocationError {
    fn from(error: BindingError) -> Self {
        Self::Binding(error)
    }
}

impl From<OrchestrationError> for InvocationError {
    fn from(error: OrchestrationError) -> Self {
        Self::Workload(error)
    }
}

/// Exact action/module grant re-check. An absent adapter denies.
pub trait ActionGrantAuthority {
    fn action_grant_revision(
        &self,
        scope: &ActionGrantScope,
    ) -> Result<NonZeroU64, InvocationError>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActionGrantScope {
    pub tenant: TenantId,
    pub app: ClientId,
    pub publisher: PublisherId,
    pub action: ActionId,
    pub version: Version,
    pub module: Option<ModuleId>,
    pub capability: CapabilityId,
    pub operation: OperationId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActionInvokeRequest {
    pub action: ActionId,
    pub version: Version,
    pub module: Option<ModuleId>,
    pub module_generation: Option<NonZeroU64>,
    pub capability: CapabilityId,
    pub operation: OperationId,
    pub idempotency_key: NonZeroU64,
    pub expected_app_generation: NonZeroU64,
    pub input: Vec<u8>,
    pub deadline: Duration,
    pub mode: OperatingMode,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActionTask {
    pub task_id: u64,
    pub action: ActionId,
    pub module: Option<ModuleId>,
    pub spawned: SpawnResult,
}

#[derive(Clone, Debug)]
struct IdempotentRecord {
    fingerprint: [u8; 32],
    task: ActionTask,
}

#[derive(Default)]
struct AppInvocationScope {
    tasks: BTreeMap<u64, ActionTask>,
    events: Vec<String>,
    results: BTreeMap<u64, u64>,
    idempotency: BTreeMap<u64, IdempotentRecord>,
}

#[derive(Default)]
pub struct InvocationEngine {
    apps: BTreeMap<(String, String), AppInvocationScope>,
}

impl InvocationEngine {
    pub fn membership_authorizes(&self, _registered: bool, _ready: bool) -> bool {
        false
    }

    #[allow(clippy::too_many_arguments)]
    pub fn invoke(
        &mut self,
        clients: &ApplicationClients,
        catalogues: &Catalogues,
        bindings: &BindingManager,
        actions: &mut ActionRegistry,
        modules: &mut WorkModuleRegistry,
        workloads: &mut WorkloadOrchestrator,
        app: AppContext<'_>,
        identity: &VerifiedApp,
        manifest: &Manifest,
        operation_authority: Option<&dyn OperationAuthority>,
        action_authority: Option<&dyn ActionGrantAuthority>,
        request: &ActionInvokeRequest,
        executable: &str,
        args: &[&str],
    ) -> Result<ActionTask, InvocationError> {
        if request.input.len() > MAX_INPUT {
            return Err(InvocationError::InputTooLarge);
        }
        if request.mode != workloads.runtime().mode() {
            return Err(InvocationError::ModeMismatch);
        }
        let current = clients
            .current_app(catalogues, app.verifier, app.evidence, manifest)
            .map_err(InvocationError::Bootstrap)?;
        if current != *identity {
            return Err(InvocationError::Denied);
        }
        let generation = catalogues
            .client(&identity.tenant, &identity.client)
            .ok_or(InvocationError::Denied)?
            .revision;
        if generation != request.expected_app_generation {
            return Err(InvocationError::StaleGeneration);
        }

        let fingerprint = request_fingerprint(request);
        if let Some(existing) = self
            .apps
            .get(&scope_key(identity))
            .and_then(|scope| scope.idempotency.get(&request.idempotency_key.get()))
        {
            if existing.fingerprint != fingerprint {
                return Err(InvocationError::IdempotencyConflict);
            }
            return Ok(existing.task.clone());
        }
        if self
            .apps
            .values()
            .map(|scope| scope.idempotency.len())
            .sum::<usize>()
            >= MAX_IDEMPOTENCY
        {
            return Err(InvocationError::Denied);
        }

        let action = actions.require_invocable(
            &identity.tenant,
            &identity.client,
            &request.action,
            request.version,
        )?;
        if action
            .descriptor
            .capability_deps
            .iter()
            .all(|dep| dep != &request.capability)
            && !action.descriptor.capability_deps.is_empty()
        {
            return Err(InvocationError::Denied);
        }

        let module_id = request
            .module
            .clone()
            .or_else(|| action.descriptor.handler.module.clone())
            .or_else(|| action.descriptor.module_deps.first().cloned());
        if let Some(module_id) = module_id.as_ref() {
            let expected = request
                .module_generation
                .ok_or(InvocationError::StaleGeneration)?;
            let record = modules.require_ready(&identity.tenant, module_id, expected)?;
            if !record.descriptor.exported_actions.contains(&request.action)
                && action.descriptor.owner != ActionOwner::Module(module_id.clone())
            {
                return Err(InvocationError::Denied);
            }
            if record
                .descriptor
                .required_capabilities
                .iter()
                .all(|cap| cap != &request.capability)
                && !record.descriptor.required_capabilities.is_empty()
            {
                return Err(InvocationError::Denied);
            }
            // Resolution inspects descriptors only. Module bytes are never executed here.
            let _ = modules.resolve_exported_action(&identity.tenant, &request.action);
        }

        let binding = bindings.bind(
            clients,
            catalogues,
            copy_context(&app),
            BindRequest {
                capability: &request.capability,
                operation: &request.operation,
            },
            operation_authority,
        )?;
        bindings.revalidate(
            clients,
            catalogues,
            copy_context(&app),
            &binding,
            operation_authority,
        )?;

        let grant_scope = ActionGrantScope {
            tenant: identity.tenant.clone(),
            app: identity.client.clone(),
            publisher: identity.publisher.clone(),
            action: request.action.clone(),
            version: request.version,
            module: module_id.clone(),
            capability: request.capability.clone(),
            operation: request.operation.clone(),
        };
        let action_authority = action_authority.ok_or(InvocationError::Denied)?;
        let _grant = action_authority.action_grant_revision(&grant_scope)?;

        let spawned = workloads.spawn(
            clients,
            catalogues,
            bindings,
            copy_context(&app),
            identity,
            manifest,
            &binding,
            operation_authority,
            executable,
            args,
            request.deadline,
        )?;
        let task = ActionTask {
            task_id: spawned.task.task_id,
            action: request.action.clone(),
            module: module_id,
            spawned,
        };
        let scope = self.apps.entry(scope_key(identity)).or_default();
        scope.tasks.insert(task.task_id, task.clone());
        scope.events.push(format!(
            "invoked:{}:{}",
            request.action.as_str(),
            task.task_id
        ));
        scope.idempotency.insert(
            request.idempotency_key.get(),
            IdempotentRecord {
                fingerprint,
                task: task.clone(),
            },
        );
        Ok(task)
    }

    pub fn observe(
        &mut self,
        identity: &VerifiedApp,
        workloads: &mut WorkloadOrchestrator,
        task_id: u64,
    ) -> Result<WorkloadStatus, InvocationError> {
        let task = self.owned_task(identity, task_id)?;
        let status = workloads.query(identity, &task.spawned)?;
        if let Some(result) = status.execution.as_ref() {
            let code = match result.exit {
                zero_workload::ExitState::Exited { code } => code as u64,
                _ => 0,
            };
            self.apps
                .entry(scope_key(identity))
                .or_default()
                .results
                .insert(task_id, code);
        }
        Ok(status)
    }

    pub fn cancel(
        &mut self,
        identity: &VerifiedApp,
        workloads: &mut WorkloadOrchestrator,
        task_id: u64,
    ) -> Result<WorkloadStatus, InvocationError> {
        let task = self.owned_task(identity, task_id)?;
        let status = workloads.stop(identity, &task.spawned)?;
        self.apps
            .entry(scope_key(identity))
            .or_default()
            .events
            .push(format!("cancelled:{task_id}"));
        Ok(status)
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

    pub fn query_foreign(
        &self,
        requester: &VerifiedApp,
        owner: &VerifiedApp,
        task_id: u64,
    ) -> Result<(), InvocationError> {
        if scope_key(requester) == scope_key(owner) {
            return Ok(());
        }
        if self
            .apps
            .get(&scope_key(owner))
            .is_some_and(|scope| scope.tasks.contains_key(&task_id))
        {
            return Err(InvocationError::CrossAppDenied);
        }
        Err(InvocationError::UnknownTask)
    }

    pub fn export_receipts(&self) -> Vec<PersistedInvocationReceipt> {
        let mut receipts = Vec::new();
        for ((tenant, app), scope) in &self.apps {
            for (key, record) in &scope.idempotency {
                receipts.push(PersistedInvocationReceipt {
                    tenant: tenant.clone(),
                    app: app.clone(),
                    idempotency_key: *key,
                    fingerprint: record.fingerprint,
                    task_id: record.task.task_id,
                    action: record.task.action.as_str().to_owned(),
                    module: record
                        .task
                        .module
                        .as_ref()
                        .map(|module| module.as_str().to_owned()),
                    result: scope.results.get(&record.task.task_id).copied(),
                    events: scope.events.clone(),
                });
            }
        }
        receipts
    }

    pub fn lookup_receipt(
        &self,
        identity: &VerifiedApp,
        idempotency_key: u64,
    ) -> Option<PersistedInvocationReceipt> {
        self.apps
            .get(&scope_key(identity))
            .and_then(|scope| scope.idempotency.get(&idempotency_key))
            .map(|record| PersistedInvocationReceipt {
                tenant: identity.tenant.as_str().to_owned(),
                app: identity.client.as_str().to_owned(),
                idempotency_key,
                fingerprint: record.fingerprint,
                task_id: record.task.task_id,
                action: record.task.action.as_str().to_owned(),
                module: record
                    .task
                    .module
                    .as_ref()
                    .map(|module| module.as_str().to_owned()),
                result: self.result(identity, record.task.task_id),
                events: self.events(identity).to_vec(),
            })
    }

    fn owned_task(
        &self,
        identity: &VerifiedApp,
        task_id: u64,
    ) -> Result<ActionTask, InvocationError> {
        if let Some(task) = self
            .apps
            .get(&scope_key(identity))
            .and_then(|scope| scope.tasks.get(&task_id))
            .cloned()
        {
            return Ok(task);
        }
        if self
            .apps
            .values()
            .any(|scope| scope.tasks.contains_key(&task_id))
        {
            return Err(InvocationError::CrossAppDenied);
        }
        Err(InvocationError::UnknownTask)
    }
}

fn copy_context<'a>(app: &AppContext<'a>) -> AppContext<'a> {
    AppContext {
        manifest: app.manifest,
        evidence: app.evidence,
        verifier: app.verifier,
    }
}

fn scope_key(identity: &VerifiedApp) -> (String, String) {
    (
        identity.tenant.as_str().to_owned(),
        identity.client.as_str().to_owned(),
    )
}

/// Durable idempotency receipt. Live process handles are not restored; a
/// matching key returns the stored task identity and result after restart.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersistedInvocationReceipt {
    pub tenant: String,
    pub app: String,
    pub idempotency_key: u64,
    pub fingerprint: [u8; 32],
    pub task_id: u64,
    pub action: String,
    pub module: Option<String>,
    pub result: Option<u64>,
    pub events: Vec<String>,
}

pub fn request_fingerprint(request: &ActionInvokeRequest) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(request.action.as_str().as_bytes());
    hasher.update(request.version.major.get().to_le_bytes());
    hasher.update(request.version.minor.to_le_bytes());
    hasher.update(request.version.patch.to_le_bytes());
    hasher.update(request.idempotency_key.get().to_le_bytes());
    hasher.update(&request.input);
    hasher.update(request.capability.as_str().as_bytes());
    hasher.update(request.operation.as_str().as_bytes());
    hasher.finalize().into()
}
