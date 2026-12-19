// Disposable product-facing SDK acceptance. All proofs are synthetic;
// the embedding drives local arithmetic only, with no transport or provider service.
use mini_horizon_v2::{
    bindings::{BindingError, OperationAuthority, ProviderState, Scope},
    bootstrap::{AppVerifier, BootstrapError, Manifest, PlanState, Requirement, VerifiedApp},
    contracts::{
        CapabilityDescriptor, CapabilityId, ClientDescriptor, ClientId, OperationId,
        ProviderDescriptor, ProviderId, PublisherId, SupportedVersions, TenantId, Version,
    },
    local_runtime::LocalRuntime,
    native_host::{HostCapacity, NativeHost},
    tasks::{CheckedAdd, Start, TaskError, TaskState},
};
use std::cell::Cell;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::time::{Duration, Instant};

struct FixtureAuthority {
    revoke_first: Cell<bool>,
}

impl AppVerifier for FixtureAuthority {
    fn verify(&self, proof: &[u8], manifest: &Manifest) -> Result<VerifiedApp, BootstrapError> {
        let id = match proof {
            b"first-app" => "fixture.first",
            b"second-app" => "fixture.second",
            _ => return Err(BootstrapError::Denied),
        };
        if manifest.client.id.as_str() != id
            || manifest.client.publisher.as_str() != "fixture.publisher"
        {
            return Err(BootstrapError::Denied);
        }
        Ok(VerifiedApp {
            tenant: TenantId::new("fixture.tenant").unwrap(),
            client: manifest.client.id.clone(),
            publisher: manifest.client.publisher.clone(),
        })
    }
}

impl OperationAuthority for FixtureAuthority {
    fn grant_revision(&self, scope: &Scope) -> Result<NonZeroU64, BindingError> {
        if (self.revoke_first.get() && scope.client.as_str() == "fixture.first")
            || scope.operation.as_str() != "checked-add"
        {
            return Err(BindingError::Denied);
        }
        Ok(NonZeroU64::MIN)
    }
}

#[test]
fn generated_apps_use_one_installed_sdk_without_sharing_authority() {
    let version = Version {
        major: NonZeroU32::MIN,
        minor: 0,
        patch: 0,
    };
    let versions = SupportedVersions::new(NonZeroU32::MIN, 0, 0).unwrap();
    let tenant = TenantId::new("fixture.tenant").unwrap();
    let capability = CapabilityId::new("arcum.host.arithmetic").unwrap();
    let operation = OperationId::new("checked-add").unwrap();
    let provider = ProviderId::new("arcum.host.native").unwrap();
    let manifest = |id| Manifest {
        client: ClientDescriptor {
            id: ClientId::new(id).unwrap(),
            publisher: PublisherId::new("fixture.publisher").unwrap(),
            manifest_version: version,
        },
        requirements: vec![Requirement {
            capability: capability.clone(),
            versions,
            required: true,
            operations: [operation.clone()].into(),
        }],
    };
    let first_manifest = manifest("fixture.first");
    let second_manifest = manifest("fixture.second");
    let authority = FixtureAuthority {
        revoke_first: Cell::new(false),
    };
    let host = NativeHost::new(
        HostCapacity {
            parallelism: Some(NonZeroUsize::MIN),
            memory_bytes: None,
            storage_bytes: None,
        },
        NonZeroUsize::MIN,
    );
    let mut runtime =
        LocalRuntime::with_native_host(&authority, &authority, host, NonZeroUsize::new(4).unwrap());
    let (catalogue, bindings) = runtime.configure();
    catalogue
        .register_capability(
            &tenant,
            CapabilityDescriptor {
                id: capability.clone(),
                contract_version: version,
                dependencies: Default::default(),
            },
        )
        .unwrap();
    catalogue
        .register_provider(
            &tenant,
            ProviderDescriptor {
                id: provider.clone(),
                implementation_version: version,
                capability: capability.clone(),
                supports: versions,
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
    runtime
        .register_client(b"first-app", first_manifest.clone())
        .unwrap();
    runtime
        .register_client(b"second-app", second_manifest.clone())
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut first = runtime.client(&first_manifest, b"first-app").unwrap();
    assert_eq!(
        first_app::ClientApp::inspect_capabilities(&first)
            .unwrap()
            .state,
        PlanState::NeedsBindings
    );
    let first_binding =
        first_app::ClientApp::bind_operation(&first, &capability, &operation).unwrap();
    let first_ticket = first
        .submit(
            first_binding,
            NonZeroU64::MIN,
            CheckedAdd { left: 6, right: 7 },
            deadline,
        )
        .unwrap();

    let mut second = runtime.client(&second_manifest, b"second-app").unwrap();
    assert_eq!(
        second_app::ClientApp::inspect_capabilities(&second)
            .unwrap()
            .state,
        PlanState::NeedsBindings
    );
    assert_eq!(
        second.observe(&first_ticket),
        Err(TaskError::Binding(BindingError::Denied))
    );
    assert_eq!(
        second.cancel(&first_ticket),
        Err(TaskError::Binding(BindingError::Denied))
    );
    let second_binding =
        second_app::ClientApp::bind_operation(&second, &capability, &operation).unwrap();
    let second_ticket = second
        .submit(
            second_binding,
            NonZeroU64::MIN,
            CheckedAdd {
                left: 20,
                right: 22,
            },
            deadline,
        )
        .unwrap();

    let Start::Started(attempt) = runtime
        .start_native(&first_manifest, b"first-app", &first_ticket)
        .unwrap()
    else {
        panic!("first generated app was not scheduled");
    };
    assert_eq!(
        runtime.finish_native(&first_manifest, b"first-app", &attempt),
        Ok(TaskState::Completed)
    );
    assert_eq!(
        runtime
            .client(&first_manifest, b"first-app")
            .unwrap()
            .observe(&first_ticket),
        Ok((TaskState::Completed, Some(13)))
    );
    authority.revoke_first.set(true);
    assert_eq!(
        runtime
            .client(&first_manifest, b"first-app")
            .unwrap()
            .observe(&first_ticket),
        Err(TaskError::Binding(BindingError::Denied))
    );

    let Start::Started(attempt) = runtime
        .start_native(&second_manifest, b"second-app", &second_ticket)
        .unwrap()
    else {
        panic!("second generated app was not scheduled");
    };
    assert_eq!(
        runtime.finish_native(&second_manifest, b"second-app", &attempt),
        Ok(TaskState::Completed)
    );
    assert_eq!(
        runtime
            .client(&second_manifest, b"second-app")
            .unwrap()
            .observe(&second_ticket),
        Ok((TaskState::Completed, Some(42)))
    );
}

#[cfg(target_os = "linux")]
#[test]
fn generated_apps_call_through_the_installed_linux_sdk() {
    use mini_horizon_v2::{
        host_request::{CheckedAddReply, CheckedAddRequest, CHECKED_ADD_REQUEST_BYTES},
        native_host::connected_peer::ExpectedPeer,
    };
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
    };

    let nonroot_id = |name| NonZeroU32::new(std::env::var(name).unwrap().parse().unwrap());
    let (Some(uid), Some(gid)) = (
        nonroot_id("V2_GENERATED_FIXTURE_UID"),
        nonroot_id("V2_GENERATED_FIXTURE_GID"),
    ) else {
        eprintln!("connected SDK test requires an unprivileged fixture owner");
        return;
    };
    let peer = || ExpectedPeer {
        pid: NonZeroU32::new(std::process::id()).unwrap(),
        uid,
        gid,
    };
    let (first_server, first_stream) = UnixStream::pair().unwrap();
    let (second_server, second_stream) = UnixStream::pair().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let id = NonZeroU64::MIN;
    let first = first_app::fixture_local_call::submit(
        first_stream,
        peer(),
        id,
        CheckedAdd { left: 6, right: 7 },
        deadline,
    )
    .unwrap();
    let second = second_app::fixture_local_call::submit(
        second_stream,
        peer(),
        id,
        CheckedAdd {
            left: 20,
            right: 22,
        },
        deadline,
    )
    .unwrap();
    // The host runtime and journal are qualified separately. Here an
    // in-process fixture verifies the installed wire API in both directions.
    for mut server in [second_server, first_server] {
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bytes = [0; CHECKED_ADD_REQUEST_BYTES];
        server.read_exact(&mut bytes).unwrap();
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
        let request = CheckedAddRequest::decode(&bytes).unwrap();
        let reply = CheckedAddReply {
            request_id: request.request_id,
            value: request
                .operands
                .left
                .checked_add(request.operands.right)
                .unwrap(),
        };
        server.write_all(&reply.encode()).unwrap();
    }
    assert_eq!(first.receive().unwrap().value, 13);
    assert_eq!(second.receive().unwrap().value, 42);
}
