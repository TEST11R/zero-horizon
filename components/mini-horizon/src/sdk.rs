//! Typed Client App SDK helpers. Generated apps may declare and request work;
//! they do not self-publish, self-enable, self-qualify, or self-authorize.

use crate::action_registry::{
    ActionDescriptor, ActionOwner, ActionRegistryError, ActionSemantics, HandlerReference,
    PermissionScope, SchemaDescriptor,
};
use crate::contracts::{
    ActionId, CapabilityId, ClientId, ModuleId, PublisherId, SchemaId, TenantId, Version,
};
use crate::invocation::{ActionInvokeRequest, ActionTask, InvocationError};
use crate::local_runtime::LocalClient;
use crate::work_module_registry::{
    IsolationClass, ModuleDescriptor, PackageMetadata, WorkModuleRegistryError, WorkflowStep,
};
use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;
use zero_workload::EffectClass;
use zero_workload::contract::OperatingMode;

/// Stable identity copied from the generated manifest. This is not a grant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppIdentity {
    pub app_id: ClientId,
    pub publisher: PublisherId,
    pub version: Version,
}

impl AppIdentity {
    pub fn parse(app_id: &str, publisher: &str, version: Version) -> Result<Self, InvocationError> {
        Ok(Self {
            app_id: ClientId::new(app_id).map_err(|_| InvocationError::Denied)?,
            publisher: PublisherId::new(publisher).map_err(|_| InvocationError::Denied)?,
            version,
        })
    }
}

pub fn example_schema(id: &str) -> Result<SchemaDescriptor, ActionRegistryError> {
    Ok(SchemaDescriptor {
        id: SchemaId::new(id).map_err(|_| ActionRegistryError::InvalidDescriptor)?,
        digest: [1; 32],
    })
}

pub fn example_action_descriptor(
    identity: &AppIdentity,
    action_id: &str,
    capability: &str,
    module: Option<&str>,
) -> Result<ActionDescriptor, ActionRegistryError> {
    let module_id = module
        .map(ModuleId::new)
        .transpose()
        .map_err(|_| ActionRegistryError::InvalidDescriptor)?;
    Ok(ActionDescriptor {
        id: ActionId::new(action_id).map_err(|_| ActionRegistryError::InvalidDescriptor)?,
        version: identity.version,
        owner: ActionOwner::App(identity.app_id.clone()),
        publisher: identity.publisher.clone(),
        input_schema: example_schema("schema.input")?,
        output_schema: example_schema("schema.output")?,
        error_schema: example_schema("schema.error")?,
        effect: EffectClass::Idempotent,
        permission_scope: PermissionScope {
            resource: "app.resource".to_owned(),
            operations: ["invoke".to_owned()].into(),
        },
        capability_deps: vec![
            CapabilityId::new(capability).map_err(|_| ActionRegistryError::InvalidDescriptor)?,
        ],
        module_deps: module_id.clone().into_iter().collect(),
        modes: ["host-os".to_owned(), "zero-native".to_owned()].into(),
        platforms: ["linux".to_owned()].into(),
        semantics: ActionSemantics {
            deadline: Duration::from_secs(5),
            cancellable: true,
            idempotent: true,
            max_input_bytes: 4096,
        },
        handler: HandlerReference {
            module: module_id,
            handler: "example_action".to_owned(),
            artifact_digest: [2; 32],
        },
        compatibility_major: 1,
    })
}

pub fn example_module_descriptor(
    identity: &AppIdentity,
    tenant: &TenantId,
    module_id: &str,
    action_id: &str,
    capability: &str,
) -> Result<ModuleDescriptor, WorkModuleRegistryError> {
    let action =
        ActionId::new(action_id).map_err(|_| WorkModuleRegistryError::InvalidDescriptor)?;
    Ok(ModuleDescriptor {
        id: ModuleId::new(module_id).map_err(|_| WorkModuleRegistryError::InvalidDescriptor)?,
        publisher: identity.publisher.clone(),
        version: identity.version,
        package: PackageMetadata {
            digest: [3; 32],
            signature: [4; 64],
            signer: identity.publisher.clone(),
        },
        exported_actions: vec![action.clone()],
        dependencies: Vec::new(),
        steps: vec![WorkflowStep {
            id: "run".to_owned(),
            action,
            depends_on: Vec::new(),
        }],
        input_mapping: BTreeMap::from([("in".to_owned(), "payload".to_owned())]),
        output_mapping: BTreeMap::from([("out".to_owned(), "result".to_owned())]),
        triggers: ["invoke".to_owned()].into(),
        required_capabilities: vec![
            CapabilityId::new(capability)
                .map_err(|_| WorkModuleRegistryError::InvalidDescriptor)?,
        ],
        effects: ["idempotent".to_owned()].into(),
        permissions: ["invoke".to_owned()].into(),
        tenant_scope: tenant.clone(),
        resource_scope: "module.resource".to_owned(),
        max_steps: 8,
        modes: ["host-os".to_owned(), "zero-native".to_owned()].into(),
        platforms: ["linux".to_owned()].into(),
        isolation: IsolationClass::IsolatedProcess,
        health_protocol: "ready-probe".to_owned(),
        upgrade_from: None,
        rollback_to: None,
        qualification_evidence: "fixture".to_owned(),
    })
}

/// Generated apps may request registration. Publication, qualification,
/// enablement and grants remain trusted-embedding decisions.
pub fn register_action(
    client: &mut LocalClient<'_, '_, '_>,
    descriptor: ActionDescriptor,
) -> Result<NonZeroU64, ActionRegistryError> {
    client.register_action(descriptor)
}

pub fn inspect_action(
    client: &LocalClient<'_, '_, '_>,
    action: &ActionId,
    version: Version,
) -> Result<crate::action_registry::ActionRecord, ActionRegistryError> {
    client.inspect_action(action, version)
}

pub fn register_module(
    client: &mut LocalClient<'_, '_, '_>,
    descriptor: ModuleDescriptor,
) -> Result<NonZeroU64, WorkModuleRegistryError> {
    client.register_module(descriptor)
}

pub fn inspect_module(
    client: &LocalClient<'_, '_, '_>,
    module: &ModuleId,
) -> Result<crate::work_module_registry::ModuleRecord, WorkModuleRegistryError> {
    client.inspect_module(module)
}

pub fn invoke_action(
    client: &mut LocalClient<'_, '_, '_>,
    request: ActionInvokeRequest,
) -> Result<ActionTask, InvocationError> {
    client.invoke_action(request)
}

pub fn observe_task(
    client: &mut LocalClient<'_, '_, '_>,
    task_id: u64,
) -> Result<crate::sdk::ObservedTask, InvocationError> {
    client.observe_action_task(task_id)
}

pub fn cancel_task(
    client: &mut LocalClient<'_, '_, '_>,
    task_id: u64,
) -> Result<crate::sdk::ObservedTask, InvocationError> {
    client.cancel_action_task(task_id)
}

/// App-visible task status re-exported so generated crates do not depend on
/// Zero Workload directly.
pub type ObservedTask = zero_workload::WorkloadStatus;

#[allow(clippy::too_many_arguments)]
pub fn host_os_request(
    action: ActionId,
    version: Version,
    module: Option<ModuleId>,
    module_generation: Option<NonZeroU64>,
    capability: CapabilityId,
    operation: crate::contracts::OperationId,
    idempotency_key: NonZeroU64,
    expected_app_generation: NonZeroU64,
) -> ActionInvokeRequest {
    ActionInvokeRequest {
        action,
        version,
        module,
        module_generation,
        capability,
        operation,
        idempotency_key,
        expected_app_generation,
        input: b"{}".to_vec(),
        deadline: Duration::from_secs(5),
        mode: OperatingMode::HostOs,
    }
}

/// Template contract: generated projects never advertise these privileges.
pub fn generated_app_self_authority() -> (bool, bool, bool) {
    (false, false, false)
}

pub fn example_version() -> Version {
    Version {
        major: NonZeroU32::MIN,
        minor: 0,
        patch: 0,
    }
}
