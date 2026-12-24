use mini_horizon_v2::contracts::{
    ActionId, CapabilityId, ModuleId, PublisherId, TenantId, Version,
};
use mini_horizon_v2::work_module_registry::{
    IsolationClass, ModuleDescriptor, ModuleLifecycle, ModulePackageVerifier, PackageMetadata,
    WorkModuleRegistry, WorkModuleRegistryError, WorkflowStep,
};
use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};

struct AcceptingVerifier;
impl ModulePackageVerifier for AcceptingVerifier {
    fn verify(&self, _: &PublisherId, digest: &[u8; 32], signature: &[u8; 64]) -> bool {
        digest == &[3; 32] && signature == &[4; 64]
    }
}

struct RejectingVerifier;
impl ModulePackageVerifier for RejectingVerifier {
    fn verify(&self, _: &PublisherId, _: &[u8; 32], _: &[u8; 64]) -> bool {
        false
    }
}

fn version(patch: u32) -> Version {
    Version {
        major: NonZeroU32::MIN,
        minor: 0,
        patch,
    }
}

fn descriptor(tenant: &TenantId, patch: u32) -> ModuleDescriptor {
    ModuleDescriptor {
        id: ModuleId::new("module.lead.enrich").unwrap(),
        publisher: PublisherId::new("fixture.publisher").unwrap(),
        version: version(patch),
        package: PackageMetadata {
            digest: [3; 32],
            signature: [4; 64],
            signer: PublisherId::new("fixture.publisher").unwrap(),
        },
        exported_actions: vec![ActionId::new("sales.lead.qualify").unwrap()],
        dependencies: Vec::new(),
        steps: vec![WorkflowStep {
            id: "run".into(),
            action: ActionId::new("sales.lead.qualify").unwrap(),
            depends_on: Vec::new(),
        }],
        input_mapping: BTreeMap::from([("in".into(), "payload".into())]),
        output_mapping: BTreeMap::from([("out".into(), "result".into())]),
        triggers: ["invoke".into()].into(),
        required_capabilities: vec![CapabilityId::new("arcum.host.arithmetic").unwrap()],
        effects: ["idempotent".into()].into(),
        permissions: ["invoke".into()].into(),
        tenant_scope: tenant.clone(),
        resource_scope: "module.resource".into(),
        max_steps: 8,
        modes: ["host-os".into()].into(),
        platforms: ["linux".into()].into(),
        isolation: IsolationClass::IsolatedProcess,
        health_protocol: "ready-probe".into(),
        upgrade_from: None,
        rollback_to: None,
        qualification_evidence: "fixture".into(),
    }
}

fn advance_to_ready(
    registry: &mut WorkModuleRegistry,
    tenant: &TenantId,
    id: &ModuleId,
    mut revision: NonZeroU64,
    start: ModuleLifecycle,
) -> NonZeroU64 {
    let verifier = AcceptingVerifier;
    let reviewer = PublisherId::new("platform.reviewer").unwrap();
    let path = match start {
        ModuleLifecycle::Proposed => vec![
            ModuleLifecycle::Reviewed,
            ModuleLifecycle::Packaged,
            ModuleLifecycle::SignatureVerified,
            ModuleLifecycle::CompatibilityChecked,
            ModuleLifecycle::Staged,
            ModuleLifecycle::Registered,
            ModuleLifecycle::Qualified,
            ModuleLifecycle::Enabled,
            ModuleLifecycle::Ready,
        ],
        ModuleLifecycle::Packaged => vec![
            ModuleLifecycle::SignatureVerified,
            ModuleLifecycle::CompatibilityChecked,
            ModuleLifecycle::Staged,
            ModuleLifecycle::Registered,
            ModuleLifecycle::Qualified,
            ModuleLifecycle::Enabled,
            ModuleLifecycle::Ready,
        ],
        ModuleLifecycle::RolledBack => vec![
            ModuleLifecycle::SignatureVerified,
            ModuleLifecycle::CompatibilityChecked,
            ModuleLifecycle::Staged,
            ModuleLifecycle::Registered,
            ModuleLifecycle::Qualified,
            ModuleLifecycle::Enabled,
            ModuleLifecycle::Ready,
        ],
        _ => panic!("unexpected start"),
    };
    for next in path {
        revision = registry
            .advance(tenant, id, revision, next, Some(&verifier), Some(&reviewer))
            .unwrap();
    }
    revision
}

#[test]
fn module_lifecycle_is_explicit_and_resolution_does_not_execute_code() {
    let mut registry = WorkModuleRegistry::default();
    let tenant = TenantId::new("tenant.a").unwrap();
    let id = ModuleId::new("module.lead.enrich").unwrap();
    let revision = registry.propose(&tenant, descriptor(&tenant, 0)).unwrap();
    assert_eq!(
        registry.get(&tenant, &id).unwrap().lifecycle,
        ModuleLifecycle::Proposed
    );
    assert_eq!(
        registry.require_ready(&tenant, &id, NonZeroU64::MIN),
        Err(WorkModuleRegistryError::NotReady)
    );
    advance_to_ready(
        &mut registry,
        &tenant,
        &id,
        revision,
        ModuleLifecycle::Proposed,
    );
    let action = ActionId::new("sales.lead.qualify").unwrap();
    let (record, _) = registry.resolve_exported_action(&tenant, &action).unwrap();
    assert_eq!(record.lifecycle, ModuleLifecycle::Ready);
    assert!(!registry.membership_authorizes(true));
}

#[test]
fn failed_verification_quarantines_and_self_approval_is_denied() {
    let mut registry = WorkModuleRegistry::default();
    let tenant = TenantId::new("tenant.a").unwrap();
    let id = ModuleId::new("module.lead.enrich").unwrap();
    let mut revision = registry.propose(&tenant, descriptor(&tenant, 0)).unwrap();
    revision = registry
        .advance(
            &tenant,
            &id,
            revision,
            ModuleLifecycle::Reviewed,
            None,
            None,
        )
        .unwrap();
    revision = registry
        .advance(
            &tenant,
            &id,
            revision,
            ModuleLifecycle::Packaged,
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        registry.advance(
            &tenant,
            &id,
            revision,
            ModuleLifecycle::SignatureVerified,
            Some(&RejectingVerifier),
            None,
        ),
        Err(WorkModuleRegistryError::VerificationFailed)
    );
    let record = registry.get(&tenant, &id).unwrap();
    assert!(record.quarantined);
    assert_eq!(record.lifecycle, ModuleLifecycle::Failed);

    let mut registry = WorkModuleRegistry::default();
    let mut revision = registry.propose(&tenant, descriptor(&tenant, 0)).unwrap();
    revision = advance_until_registered(&mut registry, &tenant, &id, revision);
    let publisher = PublisherId::new("fixture.publisher").unwrap();
    assert_eq!(
        registry.advance(
            &tenant,
            &id,
            revision,
            ModuleLifecycle::Qualified,
            Some(&AcceptingVerifier),
            Some(&publisher),
        ),
        Err(WorkModuleRegistryError::SelfApprovalDenied)
    );
}

fn advance_until_registered(
    registry: &mut WorkModuleRegistry,
    tenant: &TenantId,
    id: &ModuleId,
    mut revision: NonZeroU64,
) -> NonZeroU64 {
    let verifier = AcceptingVerifier;
    for next in [
        ModuleLifecycle::Reviewed,
        ModuleLifecycle::Packaged,
        ModuleLifecycle::SignatureVerified,
        ModuleLifecycle::CompatibilityChecked,
        ModuleLifecycle::Staged,
        ModuleLifecycle::Registered,
    ] {
        revision = registry
            .advance(tenant, id, revision, next, Some(&verifier), None)
            .unwrap();
    }
    revision
}

#[test]
fn upgrade_and_rollback_do_not_require_core_rebuild() {
    let mut registry = WorkModuleRegistry::default();
    let tenant = TenantId::new("tenant.a").unwrap();
    let id = ModuleId::new("module.lead.enrich").unwrap();
    let revision = registry.propose(&tenant, descriptor(&tenant, 0)).unwrap();
    advance_to_ready(
        &mut registry,
        &tenant,
        &id,
        revision,
        ModuleLifecycle::Proposed,
    );
    let generation = registry
        .upgrade(&tenant, NonZeroU64::MIN, descriptor(&tenant, 1))
        .unwrap();
    assert_eq!(
        registry.get(&tenant, &id).unwrap().descriptor.version.patch,
        1
    );
    assert_eq!(
        registry.get(&tenant, &id).unwrap().lifecycle,
        ModuleLifecycle::Packaged
    );
    let rolled = registry.rollback(&tenant, &id, generation).unwrap();
    assert_eq!(
        registry.get(&tenant, &id).unwrap().descriptor.version.patch,
        0
    );
    assert_eq!(
        registry.get(&tenant, &id).unwrap().lifecycle,
        ModuleLifecycle::RolledBack
    );
    advance_to_ready(
        &mut registry,
        &tenant,
        &id,
        NonZeroU64::MIN,
        ModuleLifecycle::RolledBack,
    );
    registry.require_ready(&tenant, &id, rolled).unwrap();
}

#[test]
fn cross_tenant_module_lookup_is_rejected() {
    let mut registry = WorkModuleRegistry::default();
    let tenant = TenantId::new("tenant.a").unwrap();
    let other = TenantId::new("tenant.b").unwrap();
    let id = ModuleId::new("module.lead.enrich").unwrap();
    registry.propose(&tenant, descriptor(&tenant, 0)).unwrap();
    assert_eq!(
        registry.lookup(&tenant, &other, &id).unwrap_err(),
        WorkModuleRegistryError::CrossTenant
    );
}

#[test]
fn cyclic_workflow_graph_is_rejected() {
    let mut registry = WorkModuleRegistry::default();
    let tenant = TenantId::new("tenant.a").unwrap();
    let mut module = descriptor(&tenant, 0);
    module.steps = vec![
        WorkflowStep {
            id: "a".into(),
            action: ActionId::new("sales.lead.qualify").unwrap(),
            depends_on: vec!["b".into()],
        },
        WorkflowStep {
            id: "b".into(),
            action: ActionId::new("sales.lead.qualify").unwrap(),
            depends_on: vec!["a".into()],
        },
    ];
    assert_eq!(
        registry.propose(&tenant, module),
        Err(WorkModuleRegistryError::Cycle)
    );
}
