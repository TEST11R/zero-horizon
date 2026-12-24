use mini_horizon_v2::bindings::{
    BindRequest, BindingError, OperationAuthority, ProviderState, Scope,
};
use mini_horizon_v2::bootstrap::{AppVerifier, BootstrapError, Manifest, Requirement, VerifiedApp};
use mini_horizon_v2::contracts::{
    CapabilityDescriptor, CapabilityId, ClientDescriptor, ClientId, OperationId,
    ProviderDescriptor, ProviderId, PublisherId, SupportedVersions, TenantId, Version,
};
use mini_horizon_v2::local_runtime::LocalRuntime;
use mini_horizon_v2::native_host::{HostCapacity, NativeHost};
use mini_horizon_v2::workload::{AppSecret, OrchestrationError};
use std::cell::Cell;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::time::Duration;
use zero_workload::ExitState;

struct FixtureAuthority {
    enabled: Cell<bool>,
}

impl FixtureAuthority {
    fn enabled() -> Self {
        Self {
            enabled: Cell::new(true),
        }
    }
}

impl AppVerifier for FixtureAuthority {
    fn verify(&self, evidence: &[u8], _: &Manifest) -> Result<VerifiedApp, BootstrapError> {
        let id = match evidence {
            b"app-one" => "fixture.one",
            b"app-two" => "fixture.two",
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
    let one = manifest("fixture.one");
    let two = manifest("fixture.two");
    let requirement = &one.requirements[0];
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
    runtime.register_client(b"app-one", one.clone()).unwrap();
    runtime.register_client(b"app-two", two.clone()).unwrap();
    (runtime, one, two)
}

fn bind_app<'a>(
    runtime: &'a mut LocalRuntime<'_>,
    manifest: &'a Manifest,
    evidence: &'a [u8],
) -> mini_horizon_v2::bindings::Binding {
    let requirement = &manifest.requirements[0];
    let client = runtime.client(manifest, evidence).unwrap();
    client
        .bind(BindRequest {
            capability: &requirement.capability,
            operation: requirement.operations.first().unwrap(),
        })
        .unwrap()
}

#[test]
fn registration_and_health_never_equal_authorization() {
    let auth = FixtureAuthority::enabled();
    let (runtime, _, _) = setup(&auth);
    assert!(!runtime.registration_or_health_authorizes(true, true));
    assert!(!runtime.registration_or_health_authorizes(true, false));
}

#[test]
fn spawn_without_grant_is_denied() {
    let auth = FixtureAuthority::enabled();
    let (mut runtime, one, _) = setup(&auth);
    let binding = bind_app(&mut runtime, &one, b"app-one");
    auth.enabled.set(false);
    let mut client = runtime.client(&one, b"app-one").unwrap();
    let err = client
        .spawn_workload(&binding, "/usr/bin/true", &[], Duration::from_secs(2))
        .unwrap_err();
    assert_eq!(err, OrchestrationError::Binding(BindingError::Denied));
}

#[test]
fn two_apps_sharing_a_provider_do_not_share_isolated_state() {
    let auth = FixtureAuthority::enabled();
    let (mut runtime, one, two) = setup(&auth);

    runtime
        .put_app_secret(b"app-one", &one, "token", AppSecret::new("secret-one"))
        .unwrap();
    runtime
        .put_app_secret(b"app-two", &two, "token", AppSecret::new("secret-two"))
        .unwrap();
    runtime
        .record_app_grant(b"app-one", &one, "grant-one")
        .unwrap();
    runtime
        .record_app_grant(b"app-two", &two, "grant-two")
        .unwrap();

    let binding_one = bind_app(&mut runtime, &one, b"app-one");
    let spawned_one = {
        let mut client = runtime.client(&one, b"app-one").unwrap();
        client
            .spawn_workload(&binding_one, "/usr/bin/true", &[], Duration::from_secs(2))
            .unwrap()
    };
    let binding_two = bind_app(&mut runtime, &two, b"app-two");
    let spawned_two = {
        let mut client = runtime.client(&two, b"app-two").unwrap();
        client
            .spawn_workload(&binding_two, "/usr/bin/true", &[], Duration::from_secs(2))
            .unwrap()
    };

    assert_ne!(spawned_one.task.task_id, spawned_two.task.task_id);
    assert_eq!(
        runtime
            .query_foreign_workload(b"app-one", &one, b"app-two", &two, spawned_two.task.task_id)
            .unwrap_err(),
        OrchestrationError::CrossAppDenied
    );
    {
        let mut client = runtime.client(&one, b"app-one").unwrap();
        assert_eq!(
            client.query_workload(&spawned_two).unwrap_err(),
            OrchestrationError::CrossAppDenied
        );
    }

    // Wait for both host processes to finish through their owning apps.
    for _ in 0..50 {
        let done_one = {
            let mut client = runtime.client(&one, b"app-one").unwrap();
            client.query_workload(&spawned_one).unwrap().exit != ExitState::Running
        };
        let done_two = {
            let mut client = runtime.client(&two, b"app-two").unwrap();
            client.query_workload(&spawned_two).unwrap().exit != ExitState::Running
        };
        if done_one && done_two {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    assert_eq!(
        runtime
            .app_secret(b"app-one", &one, "token")
            .unwrap()
            .as_deref(),
        Some("secret-one")
    );
    assert_eq!(
        runtime
            .app_secret(b"app-two", &two, "token")
            .unwrap()
            .as_deref(),
        Some("secret-two")
    );
    assert_ne!(
        runtime.app_events(b"app-one", &one).unwrap(),
        runtime.app_events(b"app-two", &two).unwrap()
    );
    assert!(
        runtime
            .app_result(b"app-one", &one, spawned_two.task.task_id)
            .unwrap()
            .is_none()
    );
    assert!(
        runtime
            .app_result(b"app-two", &two, spawned_one.task.task_id)
            .unwrap()
            .is_none()
    );
    let reservations_one = runtime.app_reservations(b"app-one", &one).unwrap();
    let reservations_two = runtime.app_reservations(b"app-two", &two).unwrap();
    assert!(reservations_one.is_disjoint(&reservations_two));
    assert_eq!(
        runtime.app_grants(b"app-one", &one).unwrap(),
        ["grant-one".to_owned()].into()
    );
    assert_eq!(
        runtime.app_grants(b"app-two", &two).unwrap(),
        ["grant-two".to_owned()].into()
    );
}

#[test]
fn mini_horizon_host_spawn_uses_zero_workload_receipts() {
    let auth = FixtureAuthority::enabled();
    let (mut runtime, one, _) = setup(&auth);
    let binding = bind_app(&mut runtime, &one, b"app-one");
    let spawned = {
        let mut client = runtime.client(&one, b"app-one").unwrap();
        client
            .spawn_workload(&binding, "/usr/bin/true", &[], Duration::from_secs(2))
            .unwrap()
    };
    spawned.admission.verify_fingerprint().unwrap();
    assert_eq!(
        spawned.admission.profile,
        zero_workload::SecurityProfile::HostManaged
    );
    assert_eq!(spawned.admission.binding.app, "fixture.one");
    assert_eq!(spawned.admission.binding.provider, "arcum.host.native");
    let mut client = runtime.client(&one, b"app-one").unwrap();
    let _ = client.stop_workload(&spawned);
}
