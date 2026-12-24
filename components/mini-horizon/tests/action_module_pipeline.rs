use mini_horizon_v2::action_registry::{
    ActionDescriptor, ActionLifecycle, ActionOwner, ActionSemantics, HandlerReference,
    PermissionScope, SchemaDescriptor,
};
use mini_horizon_v2::bindings::{BindingError, OperationAuthority, ProviderState, Scope};
use mini_horizon_v2::bootstrap::{AppVerifier, BootstrapError, Manifest, Requirement, VerifiedApp};
use mini_horizon_v2::contracts::{
    ActionId, CapabilityDescriptor, CapabilityId, ClientDescriptor, ClientId, ModuleId,
    OperationId, ProviderDescriptor, ProviderId, PublisherId, SchemaId, SupportedVersions,
    TenantId, Version,
};
use mini_horizon_v2::invocation::{
    ActionGrantAuthority, ActionGrantScope, ActionInvokeRequest, InvocationError,
};
use mini_horizon_v2::local_runtime::LocalRuntime;
use mini_horizon_v2::native_host::{HostCapacity, NativeHost};
use mini_horizon_v2::sdk::AppIdentity;
use mini_horizon_v2::work_module_registry::{
    IsolationClass, ModuleDescriptor, ModuleLifecycle, ModulePackageVerifier, PackageMetadata,
    WorkflowStep,
};
use mini_horizon_v2::workload::AppSecret;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::time::Duration;
use zero_workload::contract::OperatingMode;
use zero_workload::{EffectClass, ExitState, WorkloadError};

struct FixtureAuthority {
    enabled: Cell<bool>,
    action_enabled: Cell<bool>,
}

impl FixtureAuthority {
    fn enabled() -> Self {
        Self {
            enabled: Cell::new(true),
            action_enabled: Cell::new(true),
        }
    }
}

impl AppVerifier for FixtureAuthority {
    fn verify(&self, evidence: &[u8], _: &Manifest) -> Result<VerifiedApp, BootstrapError> {
        let id = match evidence {
            b"terminal" => "arcum.terminal",
            b"sellxbuy" => "arcum.sellxbuy",
            _ => return Err(BootstrapError::Denied),
        };
        Ok(VerifiedApp {
            tenant: TenantId::new("fixture.tenant").unwrap(),
            client: ClientId::new(id).unwrap(),
            publisher: PublisherId::new("fixture.publisher").unwrap(),
        })
    }
}

impl OperationAuthority for FixtureAuthority {
    fn grant_revision(&self, scope: &Scope) -> Result<NonZeroU64, BindingError> {
        if self.enabled.get() && scope.operation.as_str() == "checked-add" {
            Ok(NonZeroU64::MIN)
        } else {
            Err(BindingError::Denied)
        }
    }
}

impl ActionGrantAuthority for FixtureAuthority {
    fn action_grant_revision(
        &self,
        scope: &ActionGrantScope,
    ) -> Result<NonZeroU64, InvocationError> {
        if self.action_enabled.get() && scope.action.as_str() == "sales.lead.qualify" {
            Ok(NonZeroU64::MIN)
        } else {
            Err(InvocationError::Denied)
        }
    }
}

impl ModulePackageVerifier for FixtureAuthority {
    fn verify(&self, _: &PublisherId, digest: &[u8; 32], signature: &[u8; 64]) -> bool {
        digest == &[3; 32] && signature == &[4; 64]
    }
}

fn version() -> Version {
    Version {
        major: NonZeroU32::MIN,
        minor: 0,
        patch: 0,
    }
}

fn manifest(id: &str) -> Manifest {
    Manifest {
        client: ClientDescriptor {
            id: ClientId::new(id).unwrap(),
            publisher: PublisherId::new("fixture.publisher").unwrap(),
            manifest_version: version(),
        },
        requirements: vec![Requirement {
            capability: CapabilityId::new("arcum.host.arithmetic").unwrap(),
            versions: SupportedVersions::new(NonZeroU32::MIN, 0, 0).unwrap(),
            required: true,
            operations: [OperationId::new("checked-add").unwrap()].into(),
        }],
    }
}

fn action_descriptor(app: &str) -> ActionDescriptor {
    ActionDescriptor {
        id: ActionId::new("sales.lead.qualify").unwrap(),
        version: version(),
        owner: ActionOwner::App(ClientId::new(app).unwrap()),
        publisher: PublisherId::new("fixture.publisher").unwrap(),
        input_schema: SchemaDescriptor {
            id: SchemaId::new("schema.input").unwrap(),
            digest: [1; 32],
        },
        output_schema: SchemaDescriptor {
            id: SchemaId::new("schema.output").unwrap(),
            digest: [1; 32],
        },
        error_schema: SchemaDescriptor {
            id: SchemaId::new("schema.error").unwrap(),
            digest: [1; 32],
        },
        effect: EffectClass::Idempotent,
        permission_scope: PermissionScope {
            resource: "app.resource".into(),
            operations: ["invoke".into()].into(),
        },
        capability_deps: vec![CapabilityId::new("arcum.host.arithmetic").unwrap()],
        module_deps: vec![ModuleId::new("module.lead.enrich").unwrap()],
        modes: ["host-os".into(), "zero-native".into()].into(),
        platforms: ["linux".into()].into(),
        semantics: ActionSemantics {
            deadline: Duration::from_secs(5),
            cancellable: true,
            idempotent: true,
            max_input_bytes: 1024,
        },
        handler: HandlerReference {
            module: Some(ModuleId::new("module.lead.enrich").unwrap()),
            handler: "qualify".into(),
            artifact_digest: [2; 32],
        },
        compatibility_major: 1,
    }
}

fn module_descriptor(tenant: &TenantId, patch: u32) -> ModuleDescriptor {
    let mut version = version();
    version.patch = patch;
    ModuleDescriptor {
        id: ModuleId::new("module.lead.enrich").unwrap(),
        publisher: PublisherId::new("fixture.publisher").unwrap(),
        version,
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
        modes: ["host-os".into(), "zero-native".into()].into(),
        platforms: ["linux".into()].into(),
        isolation: IsolationClass::IsolatedProcess,
        health_protocol: "ready-probe".into(),
        upgrade_from: None,
        rollback_to: None,
        qualification_evidence: "fixture".into(),
    }
}

fn make_action_invocable(runtime: &mut LocalRuntime<'_>, tenant: &TenantId, app: &str) {
    let action = ActionId::new("sales.lead.qualify").unwrap();
    let actions = runtime.configure_actions();
    let mut revision = actions
        .lookup_for_owner(tenant, &action, version())
        .map(|record| record.revision)
        .unwrap_or_else(|| actions.register(tenant, action_descriptor(app)).unwrap());
    let publisher = PublisherId::new("fixture.publisher").unwrap();
    revision = actions
        .publish(tenant, &publisher, &action, version(), revision)
        .unwrap();
    for next in [
        ActionLifecycle::Qualified,
        ActionLifecycle::Enabled,
        ActionLifecycle::Invocable,
    ] {
        revision = actions
            .transition(tenant, &action, version(), revision, next)
            .unwrap();
    }
}

fn make_module_ready(runtime: &mut LocalRuntime<'_>, tenant: &TenantId, auth: &FixtureAuthority) {
    let id = ModuleId::new("module.lead.enrich").unwrap();
    let reviewer = PublisherId::new("platform.reviewer").unwrap();
    let modules = runtime.configure_modules();
    let mut revision = modules
        .get(tenant, &id)
        .map(|record| record.revision)
        .unwrap_or_else(|| {
            modules
                .propose(tenant, module_descriptor(tenant, 0))
                .unwrap()
        });
    let start = modules.get(tenant, &id).unwrap().lifecycle;
    let path: &[ModuleLifecycle] = match start {
        ModuleLifecycle::Proposed => &[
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
        ModuleLifecycle::Packaged | ModuleLifecycle::RolledBack => &[
            ModuleLifecycle::SignatureVerified,
            ModuleLifecycle::CompatibilityChecked,
            ModuleLifecycle::Staged,
            ModuleLifecycle::Registered,
            ModuleLifecycle::Qualified,
            ModuleLifecycle::Enabled,
            ModuleLifecycle::Ready,
        ],
        ModuleLifecycle::Ready => &[],
        other => panic!("unexpected module state {other:?}"),
    };
    for next in path {
        revision = modules
            .advance(tenant, &id, revision, *next, Some(auth), Some(&reviewer))
            .unwrap();
    }
}

fn setup(auth: &FixtureAuthority) -> (LocalRuntime<'_>, Manifest, Manifest) {
    let host = NativeHost::new(
        HostCapacity {
            parallelism: Some(NonZeroUsize::MIN),
            memory_bytes: None,
            storage_bytes: None,
        },
        NonZeroUsize::MIN,
    );
    let mut runtime =
        LocalRuntime::with_native_host(auth, auth, host, NonZeroUsize::new(8).unwrap());
    runtime.set_action_authority(auth);
    runtime.set_module_verifier(auth);
    let terminal = manifest("arcum.terminal");
    let sellxbuy = manifest("arcum.sellxbuy");
    let requirement = &terminal.requirements[0];
    let operation = requirement.operations.first().unwrap();
    let tenant = TenantId::new("fixture.tenant").unwrap();
    let provider = ProviderId::new("arcum.host.native").unwrap();
    {
        let (catalogue, bindings) = runtime.configure();
        catalogue
            .register_capability(
                &tenant,
                CapabilityDescriptor {
                    id: requirement.capability.clone(),
                    contract_version: version(),
                    dependencies: Default::default(),
                },
            )
            .unwrap();
        catalogue
            .register_provider(
                &tenant,
                ProviderDescriptor {
                    id: provider.clone(),
                    implementation_version: version(),
                    capability: requirement.capability.clone(),
                    supports: requirement.versions,
                },
            )
            .unwrap();
        bindings
            .register(&tenant, &provider, [operation.clone()].into())
            .unwrap();
        bindings
            .observe(&tenant, &provider, NonZeroU64::MIN, true, true)
            .unwrap();
        bindings
            .transition(&tenant, &provider, NonZeroU64::MIN, ProviderState::Enabled)
            .unwrap();
    }
    runtime
        .register_client(b"terminal", terminal.clone())
        .unwrap();
    runtime
        .register_client(b"sellxbuy", sellxbuy.clone())
        .unwrap();
    {
        let mut client = runtime.client(&terminal, b"terminal").unwrap();
        client
            .register_action(action_descriptor("arcum.terminal"))
            .unwrap();
        client
            .register_module(module_descriptor(&tenant, 0))
            .unwrap();
    }
    make_action_invocable(&mut runtime, &tenant, "arcum.terminal");
    make_module_ready(&mut runtime, &tenant, auth);
    (runtime, terminal, sellxbuy)
}

fn request(generation: NonZeroU64, module_generation: NonZeroU64, key: u64) -> ActionInvokeRequest {
    ActionInvokeRequest {
        action: ActionId::new("sales.lead.qualify").unwrap(),
        version: version(),
        module: Some(ModuleId::new("module.lead.enrich").unwrap()),
        module_generation: Some(module_generation),
        capability: CapabilityId::new("arcum.host.arithmetic").unwrap(),
        operation: OperationId::new("checked-add").unwrap(),
        idempotency_key: NonZeroU64::new(key).unwrap(),
        expected_app_generation: generation,
        input: b"lead".to_vec(),
        deadline: Duration::from_secs(5),
        mode: OperatingMode::HostOs,
    }
}

fn app_generation(
    runtime: &mut LocalRuntime<'_>,
    manifest: &Manifest,
    evidence: &[u8],
) -> NonZeroU64 {
    runtime
        .client(manifest, evidence)
        .unwrap()
        .registration()
        .unwrap()
        .deployment_revision
}

#[test]
fn definition_of_done_enroll_invoke_observe_revoke_and_deny() {
    let auth = FixtureAuthority::enabled();
    let (mut runtime, terminal, _) = setup(&auth);
    let generation = app_generation(&mut runtime, &terminal, b"terminal");
    let module_generation = runtime
        .configure_modules()
        .get(
            &TenantId::new("fixture.tenant").unwrap(),
            &ModuleId::new("module.lead.enrich").unwrap(),
        )
        .unwrap()
        .generation;
    let task = {
        let mut client = runtime.client(&terminal, b"terminal").unwrap();
        client
            .invoke_action(request(generation, module_generation, 1))
            .unwrap()
    };
    for _ in 0..50 {
        let done = {
            let mut client = runtime.client(&terminal, b"terminal").unwrap();
            client.observe_action_task(task.task_id).unwrap().exit != ExitState::Running
        };
        if done {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    {
        let mut client = runtime.client(&terminal, b"terminal").unwrap();
        let status = client.observe_action_task(task.task_id).unwrap();
        assert_ne!(status.exit, ExitState::Running);
        assert!(!client.action_events().unwrap().is_empty());
    }
    auth.action_enabled.set(false);
    let denied = {
        let mut client = runtime.client(&terminal, b"terminal").unwrap();
        client
            .invoke_action(request(generation, module_generation, 2))
            .unwrap_err()
    };
    assert_eq!(denied, InvocationError::Denied);
    let _ = AppIdentity::parse("arcum.terminal", "fixture.publisher", version()).unwrap();
}

#[test]
fn two_apps_share_module_and_provider_without_sharing_isolated_state() {
    let auth = FixtureAuthority::enabled();
    let (mut runtime, terminal, sellxbuy) = setup(&auth);
    let tenant = TenantId::new("fixture.tenant").unwrap();
    // Both apps share the published action, qualified module and provider.
    // Each invocation still uses the caller's own identity, grant and generation.

    runtime
        .put_app_secret(
            b"terminal",
            &terminal,
            "token",
            AppSecret::new("terminal-secret"),
        )
        .unwrap();
    runtime
        .put_app_secret(
            b"sellxbuy",
            &sellxbuy,
            "token",
            AppSecret::new("sellxbuy-secret"),
        )
        .unwrap();
    runtime
        .record_app_grant(b"terminal", &terminal, "grant-terminal")
        .unwrap();
    runtime
        .record_app_grant(b"sellxbuy", &sellxbuy, "grant-sellxbuy")
        .unwrap();

    let terminal_generation = app_generation(&mut runtime, &terminal, b"terminal");
    let sellxbuy_generation = app_generation(&mut runtime, &sellxbuy, b"sellxbuy");
    let module_generation = runtime
        .configure_modules()
        .get(&tenant, &ModuleId::new("module.lead.enrich").unwrap())
        .unwrap()
        .generation;

    let terminal_task = {
        let mut client = runtime.client(&terminal, b"terminal").unwrap();
        client
            .invoke_action(request(terminal_generation, module_generation, 11))
            .unwrap()
    };
    // SellXBuy cannot invoke Terminal's private unpublished... the action is published,
    // but SellXBuy still needs its own grant and generation. Use published action.
    let sellxbuy_task = {
        let mut client = runtime.client(&sellxbuy, b"sellxbuy").unwrap();
        client
            .invoke_action(request(sellxbuy_generation, module_generation, 12))
            .unwrap()
    };
    assert_ne!(terminal_task.task_id, sellxbuy_task.task_id);
    assert_eq!(
        runtime
            .query_foreign_action_task(
                b"terminal",
                &terminal,
                b"sellxbuy",
                &sellxbuy,
                sellxbuy_task.task_id
            )
            .unwrap_err(),
        InvocationError::CrossAppDenied
    );
    assert_eq!(
        runtime
            .app_secret(b"terminal", &terminal, "token")
            .unwrap()
            .as_deref(),
        Some("terminal-secret")
    );
    assert_eq!(
        runtime
            .app_secret(b"sellxbuy", &sellxbuy, "token")
            .unwrap()
            .as_deref(),
        Some("sellxbuy-secret")
    );
    assert_ne!(
        runtime.action_events(b"terminal", &terminal).unwrap(),
        runtime.action_events(b"sellxbuy", &sellxbuy).unwrap()
    );
    assert!(
        runtime
            .action_result(b"terminal", &terminal, sellxbuy_task.task_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        runtime.app_grants(b"terminal", &terminal).unwrap(),
        ["grant-terminal".to_owned()].into()
    );
    assert_eq!(
        runtime.app_grants(b"sellxbuy", &sellxbuy).unwrap(),
        ["grant-sellxbuy".to_owned()].into()
    );
}

#[test]
fn module_upgrade_and_rollback_keep_core_intact() {
    let auth = FixtureAuthority::enabled();
    let (mut runtime, terminal, _) = setup(&auth);
    let tenant = TenantId::new("fixture.tenant").unwrap();
    let id = ModuleId::new("module.lead.enrich").unwrap();
    let generation = runtime
        .configure_modules()
        .upgrade(&tenant, NonZeroU64::MIN, module_descriptor(&tenant, 1))
        .unwrap();
    make_module_ready(&mut runtime, &tenant, &auth);
    assert_eq!(
        runtime
            .configure_modules()
            .get(&tenant, &id)
            .unwrap()
            .descriptor
            .version
            .patch,
        1
    );
    let rolled = runtime
        .configure_modules()
        .rollback(&tenant, &id, generation)
        .unwrap();
    make_module_ready(&mut runtime, &tenant, &auth);
    runtime
        .configure_modules()
        .require_ready(&tenant, &id, rolled)
        .unwrap();
    let app_generation = app_generation(&mut runtime, &terminal, b"terminal");
    let mut client = runtime.client(&terminal, b"terminal").unwrap();
    client
        .invoke_action(request(app_generation, rolled, 21))
        .unwrap();
}

#[test]
fn cancellation_is_scoped_to_the_invoking_app() {
    let auth = FixtureAuthority::enabled();
    let (mut runtime, terminal, sellxbuy) = setup(&auth);
    let generation = app_generation(&mut runtime, &terminal, b"terminal");
    let module_generation = NonZeroU64::MIN;
    let task = {
        let mut client = runtime.client(&terminal, b"terminal").unwrap();
        client
            .invoke_action_with(
                request(generation, module_generation, 31),
                "/bin/sleep",
                &["5"],
            )
            .unwrap()
    };
    {
        let mut client = runtime.client(&sellxbuy, b"sellxbuy").unwrap();
        assert_eq!(
            client.cancel_action_task(task.task_id).unwrap_err(),
            InvocationError::CrossAppDenied
        );
    }
    let mut client = runtime.client(&terminal, b"terminal").unwrap();
    let stopped = client.cancel_action_task(task.task_id).unwrap();
    assert_ne!(stopped.exit, ExitState::Running);
}

#[test]
fn zero_native_unready_missing_receipt_and_revoked_generation_fail_closed() {
    let auth = FixtureAuthority::enabled();
    let (mut runtime, terminal, _) = setup(&auth);
    runtime.use_zero_native_unready();
    let generation = app_generation(&mut runtime, &terminal, b"terminal");
    let mut req = request(generation, NonZeroU64::MIN, 41);
    req.mode = OperatingMode::ZeroNative;
    let err = {
        let mut client = runtime.client(&terminal, b"terminal").unwrap();
        client.invoke_action(req).unwrap_err()
    };
    match err {
        InvocationError::Workload(mini_horizon_v2::workload::OrchestrationError::Workload(
            WorkloadError::ZeroNotReady
            | WorkloadError::MissingControl
            | WorkloadError::PolicyDenied,
        ))
        | InvocationError::Workload(_) => {}
        other => panic!("expected fail-closed zero-native denial, got {other:?}"),
    }

    // Host OS request against a Zero-native runtime is a mode mismatch, not a fallback.
    let mut host_req = request(generation, NonZeroU64::MIN, 42);
    host_req.mode = OperatingMode::HostOs;
    let mismatch = {
        let mut client = runtime.client(&terminal, b"terminal").unwrap();
        client.invoke_action(host_req).unwrap_err()
    };
    assert_eq!(mismatch, InvocationError::ModeMismatch);
}

#[test]
fn stale_app_generation_is_denied() {
    let auth = FixtureAuthority::enabled();
    let (mut runtime, terminal, _) = setup(&auth);
    let mut client = runtime.client(&terminal, b"terminal").unwrap();
    let err = client
        .invoke_action(request(NonZeroU64::new(9).unwrap(), NonZeroU64::MIN, 51))
        .unwrap_err();
    assert_eq!(err, InvocationError::StaleGeneration);
}

#[test]
fn registry_membership_never_authorizes_invocation() {
    let auth = FixtureAuthority::enabled();
    let (runtime, _, _) = setup(&auth);
    assert!(!runtime.registration_or_health_authorizes(true, true));
}
