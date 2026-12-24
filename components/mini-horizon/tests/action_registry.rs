use mini_horizon_v2::action_registry::{
    ActionDescriptor, ActionLifecycle, ActionOwner, ActionRegistry, ActionRegistryError,
    ActionSemantics, ActionVisibility, HandlerReference, PermissionScope, SchemaDescriptor,
};
use mini_horizon_v2::contracts::{
    ActionId, CapabilityId, ClientId, PublisherId, SchemaId, TenantId, Version,
};
use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;
use zero_workload::EffectClass;

fn version() -> Version {
    Version {
        major: NonZeroU32::MIN,
        minor: 0,
        patch: 0,
    }
}

fn schema(id: &str) -> SchemaDescriptor {
    SchemaDescriptor {
        id: SchemaId::new(id).unwrap(),
        digest: [9; 32],
    }
}

fn descriptor(app: &str, action: &str) -> ActionDescriptor {
    ActionDescriptor {
        id: ActionId::new(action).unwrap(),
        version: version(),
        owner: ActionOwner::App(ClientId::new(app).unwrap()),
        publisher: PublisherId::new("fixture.publisher").unwrap(),
        input_schema: schema("schema.input"),
        output_schema: schema("schema.output"),
        error_schema: schema("schema.error"),
        effect: EffectClass::Idempotent,
        permission_scope: PermissionScope {
            resource: "app.resource".into(),
            operations: ["invoke".into()].into(),
        },
        capability_deps: vec![CapabilityId::new("arcum.host.arithmetic").unwrap()],
        module_deps: Vec::new(),
        modes: ["host-os".into()].into(),
        platforms: ["linux".into()].into(),
        semantics: ActionSemantics {
            deadline: Duration::from_secs(5),
            cancellable: true,
            idempotent: true,
            max_input_bytes: 1024,
        },
        handler: HandlerReference {
            module: None,
            handler: "example".into(),
            artifact_digest: [8; 32],
        },
        compatibility_major: 1,
    }
}

#[test]
fn app_owned_actions_are_private_until_publisher_authenticated_publish() {
    let mut registry = ActionRegistry::default();
    let tenant = TenantId::new("tenant.a").unwrap();
    let owner = ClientId::new("app.owner").unwrap();
    let other = ClientId::new("app.other").unwrap();
    let action = ActionId::new("sales.lead.qualify").unwrap();
    registry
        .register(&tenant, descriptor("app.owner", "sales.lead.qualify"))
        .unwrap();
    assert!(
        registry
            .lookup(&tenant, &tenant, &owner, &action, version())
            .is_ok()
    );
    assert_eq!(
        registry
            .lookup(&tenant, &tenant, &other, &action, version())
            .unwrap_err(),
        ActionRegistryError::Private
    );
    let publisher = PublisherId::new("fixture.publisher").unwrap();
    registry
        .publish(&tenant, &publisher, &action, version(), NonZeroU64::MIN)
        .unwrap();
    let published = registry
        .lookup(&tenant, &tenant, &other, &action, version())
        .unwrap();
    assert_eq!(published.visibility, ActionVisibility::Published);
    assert!(!registry.membership_authorizes(true));
}

#[test]
fn stale_revision_and_cross_tenant_discovery_are_rejected() {
    let mut registry = ActionRegistry::default();
    let tenant = TenantId::new("tenant.a").unwrap();
    let other_tenant = TenantId::new("tenant.b").unwrap();
    let owner = ClientId::new("app.owner").unwrap();
    let action = ActionId::new("sales.lead.qualify").unwrap();
    registry
        .register(&tenant, descriptor("app.owner", "sales.lead.qualify"))
        .unwrap();
    let mut updated = descriptor("app.owner", "sales.lead.qualify");
    updated.handler.handler = "revised".into();
    assert_eq!(
        registry.update(&tenant, NonZeroU64::new(9).unwrap(), updated.clone()),
        Err(ActionRegistryError::StaleRevision)
    );
    registry.update(&tenant, NonZeroU64::MIN, updated).unwrap();
    assert_eq!(
        registry
            .lookup(&tenant, &other_tenant, &owner, &action, version())
            .unwrap_err(),
        ActionRegistryError::CrossTenant
    );
}

#[test]
fn lifecycle_publish_deprecate_revoke_and_audit_are_explicit() {
    let mut registry = ActionRegistry::default();
    let tenant = TenantId::new("tenant.a").unwrap();
    let action = ActionId::new("sales.lead.qualify").unwrap();
    let mut revision = registry
        .register(&tenant, descriptor("app.owner", "sales.lead.qualify"))
        .unwrap();
    for next in [
        ActionLifecycle::Qualified,
        ActionLifecycle::Enabled,
        ActionLifecycle::Invocable,
    ] {
        revision = registry
            .transition(&tenant, &action, version(), revision, next)
            .unwrap();
    }
    let owner = ClientId::new("app.owner").unwrap();
    registry
        .require_invocable(&tenant, &owner, &action, version())
        .unwrap();
    revision = registry
        .transition(
            &tenant,
            &action,
            version(),
            revision,
            ActionLifecycle::Deprecated,
        )
        .unwrap();
    registry
        .transition(
            &tenant,
            &action,
            version(),
            revision,
            ActionLifecycle::Revoked,
        )
        .unwrap();
    assert!(registry.audit_events().len() >= 5);
    assert_eq!(
        registry
            .require_invocable(&tenant, &owner, &action, version())
            .unwrap_err(),
        ActionRegistryError::NotInvocable
    );
}

#[test]
fn publish_requires_matching_authenticated_publisher() {
    let mut registry = ActionRegistry::default();
    let tenant = TenantId::new("tenant.a").unwrap();
    let action = ActionId::new("sales.lead.qualify").unwrap();
    registry
        .register(&tenant, descriptor("app.owner", "sales.lead.qualify"))
        .unwrap();
    assert_eq!(
        registry.publish(
            &tenant,
            &PublisherId::new("other.publisher").unwrap(),
            &action,
            version(),
            NonZeroU64::MIN,
        ),
        Err(ActionRegistryError::PublisherMismatch)
    );
}
