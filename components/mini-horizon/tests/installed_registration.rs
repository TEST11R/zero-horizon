use mini_horizon_v2::{
    bindings::{BindRequest, BindingError, OperationAuthority, ProviderState, Scope},
    bootstrap::{
        AppVerifier, BootstrapError, Manifest, RegistrationView, Requirement, VerifiedApp,
    },
    contracts::{
        CapabilityDescriptor, CapabilityId, ClientDescriptor, ClientId, OperationId,
        ProviderDescriptor, ProviderId, PublisherId, SupportedVersions, TenantId, Version,
    },
    local_runtime::LocalRuntime,
    tasks::{CheckedAdd, NativeCleanup, Start, TaskError, TaskState, Ticket},
};
use std::{
    cell::{Cell, RefCell},
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    time::{Duration, Instant},
};

struct Authority {
    app: VerifiedApp,
    current: RefCell<Option<RegistrationView>>,
    checks: Cell<usize>,
    unavailable: Cell<bool>,
}

impl AppVerifier for Authority {
    fn verify(&self, evidence: &[u8], _: &Manifest) -> Result<VerifiedApp, BootstrapError> {
        match evidence {
            EVIDENCE => Ok(self.app.clone()),
            OTHER_EVIDENCE => Ok(VerifiedApp {
                client: ClientId::new("lab.other").unwrap(),
                ..self.app.clone()
            }),
            OTHER_PUBLISHER_EVIDENCE => Ok(VerifiedApp {
                publisher: PublisherId::new("lab.other-publisher").unwrap(),
                ..self.app.clone()
            }),
            _ => Err(BootstrapError::Denied),
        }
    }

    fn installed_registration(
        &self,
        identity: &VerifiedApp,
        _: &Manifest,
    ) -> Result<RegistrationView, BootstrapError> {
        self.checks.set(self.checks.get() + 1);
        if self.unavailable.get() {
            return Err(BootstrapError::AuthorityUnavailable);
        }
        self.current
            .borrow()
            .as_ref()
            .filter(|pin| &pin.identity == identity)
            .cloned()
            .ok_or(BootstrapError::Denied)
    }
}

struct NoGrants;

impl OperationAuthority for NoGrants {
    fn grant_revision(&self, _: &Scope) -> Result<NonZeroU64, BindingError> {
        Err(BindingError::Denied)
    }
}

const EVIDENCE: &[u8] = b"verified identity fixture";
const OTHER_EVIDENCE: &[u8] = b"independent app fixture";
const OTHER_PUBLISHER_EVIDENCE: &[u8] = b"other publisher fixture";

fn fixture() -> (Authority, Manifest, RegistrationView) {
    let app = VerifiedApp {
        tenant: TenantId::new("lab.tenant").unwrap(),
        client: ClientId::new("lab.terminal").unwrap(),
        publisher: PublisherId::new("lab.publisher").unwrap(),
    };
    let ver = Version {
        major: NonZeroU32::MIN,
        minor: 0,
        patch: 0,
    };
    let manifest = Manifest {
        client: ClientDescriptor {
            id: app.client.clone(),
            publisher: app.publisher.clone(),
            manifest_version: ver,
        },
        requirements: vec![Requirement {
            capability: CapabilityId::new("arcum.host.arithmetic").unwrap(),
            versions: SupportedVersions::new(NonZeroU32::MIN, 0, 0).unwrap(),
            required: true,
            operations: [OperationId::new("checked-add").unwrap()].into(),
        }],
    };
    let registration = RegistrationView {
        identity: app.clone(),
        manifest_version: ver,
        manifest_fingerprint: manifest.fingerprint().unwrap(),
        deployment_revision: NonZeroU64::new(7).unwrap(),
    };
    let authority = Authority {
        app,
        current: RefCell::new(Some(registration.clone())),
        checks: Cell::new(0),
        unavailable: Cell::new(false),
    };
    (authority, manifest, registration)
}

#[test]
fn malformed_and_stale_installed_receipts_do_not_claim_the_identity() {
    let (authority, manifest, current) = fixture();
    let mut runtime =
        LocalRuntime::new(&authority, &NoGrants, NonZeroUsize::MIN, NonZeroUsize::MIN);
    let mut stale = current.clone();
    stale.deployment_revision = NonZeroU64::new(6).unwrap();
    assert!(
        runtime
            .attach_installed_client(EVIDENCE, manifest.clone(), &stale)
            .is_err()
    );
    assert!(
        runtime
            .attach_installed_client(b"wrong identity", manifest.clone(), &current)
            .is_err()
    );
    let mut changed = manifest.clone();
    changed.client.manifest_version.patch = 1;
    assert!(
        runtime
            .attach_installed_client(EVIDENCE, changed, &current)
            .is_err()
    );
    assert_eq!(
        runtime
            .attach_installed_client(EVIDENCE, manifest.clone(), &current)
            .unwrap(),
        current
    );
    assert!(
        runtime
            .attach_installed_client(EVIDENCE, manifest, &current)
            .is_err()
    );
}

#[test]
fn attached_clients_follow_the_authority_and_cannot_replace_the_local_pin() {
    let (authority, manifest, current) = fixture();
    let mut runtime =
        LocalRuntime::new(&authority, &NoGrants, NonZeroUsize::MIN, NonZeroUsize::MIN);
    runtime
        .attach_installed_client(EVIDENCE, manifest.clone(), &current)
        .unwrap();
    assert!(
        runtime
            .client_for_pinned_deployment(&manifest, EVIDENCE, &current)
            .is_ok()
    );
    assert!(
        runtime
            .replace_client(manifest.clone(), EVIDENCE, current.deployment_revision)
            .is_err()
    );
    assert_eq!(
        runtime.retire_client(&manifest, EVIDENCE, current.deployment_revision),
        Err(BootstrapError::Denied)
    );
    assert!(
        runtime
            .client_for_pinned_deployment(&manifest, EVIDENCE, &current)
            .is_ok()
    );
    let mut advanced = current.clone();
    advanced.deployment_revision = NonZeroU64::new(8).unwrap();
    authority.current.replace(Some(advanced));
    assert!(
        runtime
            .client_for_pinned_deployment(&manifest, EVIDENCE, &current)
            .is_err()
    );
    authority.current.replace(None);
    assert!(
        runtime
            .client_for_pinned_deployment(&manifest, EVIDENCE, &current)
            .is_err()
    );
    assert!(authority.checks.get() >= 4);
}

#[test]
fn installed_only_check_requires_current_authority_on_every_request() {
    let (authority, manifest, current) = fixture();
    let mut local = LocalRuntime::new(&authority, &NoGrants, NonZeroUsize::MIN, NonZeroUsize::MIN);
    local.enroll_client(EVIDENCE, manifest.clone()).unwrap();
    let local_pin = local
        .client(&manifest, EVIDENCE)
        .unwrap()
        .registration()
        .unwrap();
    assert!(
        local
            .client_for_pinned_deployment(&manifest, EVIDENCE, &local_pin)
            .is_ok()
    );
    assert_eq!(
        local.check_installed_deployment(&manifest, EVIDENCE, &local_pin),
        Err(BootstrapError::Denied)
    );
    assert_eq!(authority.checks.get(), 0);

    let mut runtime =
        LocalRuntime::new(&authority, &NoGrants, NonZeroUsize::MIN, NonZeroUsize::MIN);
    runtime
        .attach_installed_client(EVIDENCE, manifest.clone(), &current)
        .unwrap();
    assert_eq!(
        runtime.check_installed_deployment(&manifest, EVIDENCE, &current),
        Ok(())
    );
    let mut different = current.clone();
    different.deployment_revision = NonZeroU64::new(8).unwrap();
    assert_eq!(
        runtime.check_installed_deployment(&manifest, EVIDENCE, &different),
        Err(BootstrapError::Denied)
    );
    authority.unavailable.set(true);
    assert_eq!(
        runtime.check_installed_deployment(&manifest, EVIDENCE, &current),
        Err(BootstrapError::AuthorityUnavailable)
    );
    authority.unavailable.set(false);
    authority.current.replace(None);
    assert_eq!(
        runtime.check_installed_deployment(&manifest, EVIDENCE, &current),
        Err(BootstrapError::Denied)
    );
    assert_eq!(authority.checks.get(), 5);
}

#[test]
fn recovered_installation_requires_one_exact_history_and_a_journal() {
    use mini_horizon_v2::native_host::{HostCapacity, NativeHost};
    use mini_horizon_v2::recovery::RecoveryPublication;
    use mini_horizon_v2::tasks::{
        NativeTaskJournal, NativeTerminalOutcome, RestoredRequestKey, TaskJournalError,
        confirm_request_history,
    };

    struct UnavailableJournal;
    impl NativeTaskJournal for UnavailableJournal {
        fn record_start(
            &self,
            _: &RestoredRequestKey,
            _: &Scope,
            _: Instant,
        ) -> Result<(), TaskJournalError> {
            Err(TaskJournalError::Unconfirmed)
        }

        fn record_terminal(
            &self,
            _: &RestoredRequestKey,
            _: &Scope,
            _: NativeTerminalOutcome,
            _: Instant,
        ) -> Result<(), TaskJournalError> {
            Err(TaskJournalError::Unconfirmed)
        }
    }

    let (authority, manifest, pin) = fixture();
    let host = || NativeHost::new(HostCapacity::detect(), NonZeroUsize::MIN);
    let at = RecoveryPublication {
        building: [1; 16],
        flat: [2; 16],
        epoch: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    };
    let history = |revision| {
        confirm_request_history(
            (&pin.identity.tenant, &pin.identity.client, revision),
            at,
            at,
            at,
            Ok([]),
        )
        .unwrap()
    };
    let mut memory = LocalRuntime::with_restored_requests(
        &authority,
        &NoGrants,
        host(),
        NonZeroUsize::MIN,
        [history(pin.deployment_revision)],
    )
    .unwrap();
    memory
        .attach_installed_client(EVIDENCE, manifest.clone(), &pin)
        .unwrap();
    assert!(matches!(
        memory.client_for_recovered_installation(&manifest, EVIDENCE, &pin),
        Err(BootstrapError::AuthorityUnavailable)
    ));

    let mut previous = pin.clone();
    previous.deployment_revision = NonZeroU64::new(6).unwrap();
    for histories in [
        vec![],
        vec![history(previous.deployment_revision)],
        vec![
            history(pin.deployment_revision),
            history(pin.deployment_revision),
        ],
    ] {
        let mut runtime = LocalRuntime::with_recovered_task_journal(
            &authority,
            &NoGrants,
            host(),
            NonZeroUsize::MIN,
            histories,
            &UnavailableJournal,
        )
        .unwrap();
        runtime
            .attach_installed_client(EVIDENCE, manifest.clone(), &pin)
            .unwrap();
        assert!(matches!(
            runtime.client_for_recovered_installation(&manifest, EVIDENCE, &pin),
            Err(BootstrapError::AuthorityUnavailable)
        ));
    }

    let mut runtime = LocalRuntime::with_recovered_task_journal(
        &authority,
        &NoGrants,
        host(),
        NonZeroUsize::MIN,
        [history(pin.deployment_revision)],
        &UnavailableJournal,
    )
    .unwrap();
    runtime
        .attach_installed_client(EVIDENCE, manifest.clone(), &pin)
        .unwrap();
    let client = runtime
        .client_for_recovered_installation(&manifest, EVIDENCE, &pin)
        .unwrap();
    assert_eq!(client.registration(), Ok(pin.clone()));

    use mini_horizon_v2::host_startup::{
        HostStartupConfig, RecoveredHostError, RecoveredHostInputs, prepare_recovered_host,
    };
    let config = HostStartupConfig::read(
        &b"mini-horizon-host/1\ncpu_slots=1\nmemory_bytes=4096\nstorage_bytes=8192\n"[..],
    )
    .unwrap();
    let inputs = || RecoveredHostInputs {
        verifier: &authority,
        authority: &NoGrants,
        journal: &UnavailableJournal,
        task_limit: NonZeroUsize::MIN,
    };
    assert!(matches!(
        prepare_recovered_host(config, inputs(), [], &manifest, EVIDENCE, &pin),
        Err(RecoveredHostError::Installation(
            BootstrapError::AuthorityUnavailable
        ))
    ));
    assert!(matches!(
        prepare_recovered_host(
            config,
            inputs(),
            [history(previous.deployment_revision)],
            &manifest,
            EVIDENCE,
            &previous,
        ),
        Err(RecoveredHostError::Installation(BootstrapError::Denied))
    ));
    let mut prepared = prepare_recovered_host(
        config,
        inputs(),
        [history(pin.deployment_revision)],
        &manifest,
        EVIDENCE,
        &pin,
    )
    .unwrap();
    let usage = prepared.native_usage();
    assert_eq!(usage.cpu_limit, Some(NonZeroUsize::MIN));
    assert_eq!(usage.memory_limit_bytes, Some(4096));
    assert_eq!(usage.storage_limit_bytes, Some(8192));
    assert_eq!(usage.active_reservations, 0);
    assert_eq!(
        prepared
            .client_for_recovered_installation(&manifest, EVIDENCE, &pin)
            .unwrap()
            .registration(),
        Ok(pin)
    );
}

#[test]
fn shared_recovered_host_checks_each_apps_history_and_current_installation() {
    check_shared_recovered_host(None);
}

#[test]
#[ignore = "run ci/check-recovered-client-processes.sh with the pinned SDK fixture"]
fn separate_sdk_processes_share_one_recovered_host() {
    let executable = std::env::var_os("V2_CHECKED_ADD_CLIENT_FIXTURE").unwrap();
    check_shared_recovered_host(Some(&executable));
}

fn check_shared_recovered_host(executable: Option<&std::ffi::OsStr>) {
    use mini_horizon_v2::host_request::CheckedAddRequest;
    use mini_horizon_v2::host_startup::{
        HostStartupConfig, RecoveredAppInput, RecoveredHostError, RecoveredHostInputs,
        prepare_recovered_host, prepare_recovered_host_for_apps,
    };
    use mini_horizon_v2::recovery::RecoveryPublication;
    use mini_horizon_v2::tasks::{
        NativeTaskJournal, NativeTerminalOutcome, RestoredRequestKey, TaskJournalError,
        confirm_request_history,
    };
    use mini_horizon_v2::{bindings::ResourceScope, contracts::AppResourceId};
    use std::process::{Command, Stdio};

    struct SharedAuthority {
        first: RefCell<Option<RegistrationView>>,
        second: RegistrationView,
        verify_calls: Cell<usize>,
    }
    impl AppVerifier for SharedAuthority {
        fn verify(&self, evidence: &[u8], _: &Manifest) -> Result<VerifiedApp, BootstrapError> {
            self.verify_calls.set(self.verify_calls.get() + 1);
            match evidence {
                EVIDENCE => self
                    .first
                    .borrow()
                    .as_ref()
                    .map(|record| record.identity.clone()),
                OTHER_EVIDENCE => Some(self.second.identity.clone()),
                _ => None,
            }
            .ok_or(BootstrapError::Denied)
        }

        fn installed_registration(
            &self,
            identity: &VerifiedApp,
            _: &Manifest,
        ) -> Result<RegistrationView, BootstrapError> {
            if identity == &self.second.identity {
                return Ok(self.second.clone());
            }
            self.first
                .borrow()
                .as_ref()
                .filter(|record| &record.identity == identity)
                .cloned()
                .ok_or(BootstrapError::Denied)
        }
    }
    #[derive(Default)]
    struct TestJournal {
        started: RefCell<Vec<RestoredRequestKey>>,
        finished: RefCell<Vec<RestoredRequestKey>>,
    }
    impl NativeTaskJournal for TestJournal {
        fn record_start(
            &self,
            key: &RestoredRequestKey,
            _: &Scope,
            _: Instant,
        ) -> Result<(), TaskJournalError> {
            assert!(!self.started.borrow().contains(key));
            self.started.borrow_mut().push(key.clone());
            Ok(())
        }

        fn record_terminal(
            &self,
            key: &RestoredRequestKey,
            _: &Scope,
            _: NativeTerminalOutcome,
            _: Instant,
        ) -> Result<(), TaskJournalError> {
            assert!(self.started.borrow().contains(key));
            assert!(!self.finished.borrow().contains(key));
            self.finished.borrow_mut().push(key.clone());
            Ok(())
        }
    }
    let (_, first_manifest, first) = fixture();
    let mut second_manifest = first_manifest.clone();
    second_manifest.client.id = ClientId::new("lab.other").unwrap();
    let mut second = first.clone();
    second.identity.client = second_manifest.client.id.clone();
    second.manifest_fingerprint = second_manifest.fingerprint().unwrap();
    let authority = SharedAuthority {
        first: RefCell::new(Some(first.clone())),
        second: second.clone(),
        verify_calls: Cell::new(0),
    };
    struct PilotGrants([(ClientId, ResourceScope); 2]);
    impl OperationAuthority for PilotGrants {
        fn grant_revision(&self, _: &Scope) -> Result<NonZeroU64, BindingError> {
            Err(BindingError::Denied)
        }
        fn resource_grant_revision(&self, scope: &Scope) -> Result<NonZeroU64, BindingError> {
            if scope.tenant.as_str() == "lab.tenant"
                && scope.operation.as_str() == "checked-add"
                && scope.provider.as_str() == "arcum.host.native"
                && scope.capability.as_str() == "arcum.host.arithmetic"
                && scope.provider_generation.get() == 2
                && self.0.iter().any(|(client, resource)| {
                    &scope.client == client && scope.resource.as_ref() == Some(resource)
                })
            {
                Ok(NonZeroU64::MIN)
            } else {
                Err(BindingError::Denied)
            }
        }
    }
    let resource = |name| ResourceScope {
        id: AppResourceId::new(name).unwrap(),
        generation: NonZeroU64::MIN,
    };
    let first_resource = resource("lab.counter-one");
    let second_resource = resource("lab.counter-two");
    let grants = PilotGrants([
        (first.identity.client.clone(), first_resource.clone()),
        (second.identity.client.clone(), second_resource.clone()),
    ]);
    let journal = TestJournal::default();
    let config = HostStartupConfig::read(
        &b"mini-horizon-host/1\ncpu_slots=1\nmemory_bytes=4096\nstorage_bytes=8192\n"[..],
    )
    .unwrap();
    let at = RecoveryPublication {
        building: [1; 16],
        flat: [2; 16],
        epoch: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    };
    let history = |pin: &RegistrationView| {
        let key = RestoredRequestKey {
            tenant: pin.identity.tenant.clone(),
            client: pin.identity.client.clone(),
            deployment_revision: pin.deployment_revision,
            request: NonZeroU64::MIN,
        };
        confirm_request_history(
            (
                &pin.identity.tenant,
                &pin.identity.client,
                pin.deployment_revision,
            ),
            at,
            at,
            at,
            Ok([key]),
        )
        .unwrap()
    };
    let input = || RecoveredHostInputs {
        verifier: &authority,
        authority: &grants,
        journal: &journal,
        task_limit: NonZeroUsize::new(2).unwrap(),
    };
    let mut missing = prepare_recovered_host(
        config,
        input(),
        [history(&first)],
        &first_manifest,
        EVIDENCE,
        &first,
    )
    .unwrap();
    assert_eq!(
        missing.attach_recovered_installation(OTHER_EVIDENCE, second_manifest.clone(), &second),
        Err(BootstrapError::AuthorityUnavailable),
    );
    assert!(
        missing
            .client_for_recovered_installation(&first_manifest, EVIDENCE, &first)
            .is_ok()
    );

    assert!(
        missing
            .client_for_installed_deployment(&second_manifest, OTHER_EVIDENCE, &second)
            .is_err(),
        "failed recovery must not create a local installed client"
    );

    let first_app = || RecoveredAppInput {
        manifest: &first_manifest,
        evidence: EVIDENCE,
        expected: &first,
    };
    let second_app = || RecoveredAppInput {
        manifest: &second_manifest,
        evidence: OTHER_EVIDENCE,
        expected: &second,
    };
    authority.verify_calls.set(0);
    {
        use mini_horizon_v2::{
            bootstrap::{
                InstalledPublication, InstalledReadScope, NativeInstalledObservation,
                NativeInstalledReader, ProtectedInstalledPin,
            },
            host_startup::ManagedInstallations,
            install_approval::{
                CommittedApprovalRead, ControllerInstalledPins, ControllerRecoveryFloor,
                ControllerRecoveryFloorSource, InstallationApprovalReadback,
            },
            tasks::RequestHistoryError,
        };

        struct Offline;
        impl InstallationApprovalReadback for Offline {
            fn read_committed(
                &self,
                _: &InstalledReadScope<'_>,
            ) -> Result<CommittedApprovalRead, BootstrapError> {
                Err(BootstrapError::AuthorityUnavailable)
            }
        }
        impl ControllerRecoveryFloorSource for Offline {
            fn read_current_floor(
                &self,
                _: &InstalledReadScope<'_>,
            ) -> Result<ControllerRecoveryFloor, BootstrapError> {
                panic!("no controller record")
            }
        }
        impl NativeInstalledReader for Offline {
            fn read(
                &self,
                _: &InstalledReadScope<'_>,
                _: &ProtectedInstalledPin,
            ) -> Result<NativeInstalledObservation, BootstrapError> {
                panic!("no approved pin")
            }

            fn recheck(
                &self,
                _: &InstalledReadScope<'_>,
                _: &ProtectedInstalledPin,
            ) -> Result<InstalledPublication, BootstrapError> {
                panic!("no native read")
            }
        }
        let managed = ManagedInstallations {
            controller: ControllerInstalledPins::new(&Offline, &Offline),
            native: &Offline,
        };
        let apps = [first_app(), second_app()];
        fn stop(_: &mut LocalRuntime<'_>) {
            panic!("must not serve")
        }
        assert_eq!(
            managed.with_host(config, input(), &apps, |_| Ok(history(&second)), stop),
            Err(RecoveredHostError::History(
                RequestHistoryError::ScopeMismatch
            ))
        );
        assert_eq!(authority.verify_calls.get(), 0);
        assert_eq!(
            managed.with_host(config, input(), &apps, |pin| Ok(history(pin)), stop),
            Err(RecoveredHostError::Installation(
                BootstrapError::AuthorityUnavailable
            ))
        );
        assert!(authority.verify_calls.get() > 0);
        authority.verify_calls.set(0);
    }
    let over_limit: Vec<_> = (0..=mini_horizon_v2::tasks::MAX_RECOVERED_INSTALLATIONS)
        .map(|_| first_app())
        .collect();
    assert!(matches!(
        prepare_recovered_host_for_apps(
            config,
            input(),
            std::iter::from_fn(|| panic!("oversized startup must not read history")),
            &over_limit,
        ),
        Err(RecoveredHostError::History(
            mini_horizon_v2::tasks::RequestHistoryError::LimitReached
        ))
    ));
    assert!(matches!(
        prepare_recovered_host_for_apps(config, input(), [], &[]),
        Err(RecoveredHostError::EmptyInstallations)
    ));
    assert!(matches!(
        prepare_recovered_host_for_apps(config, input(), [], &[first_app(), first_app()]),
        Err(RecoveredHostError::DuplicateInstallation)
    ));
    assert!(matches!(
        prepare_recovered_host_for_apps(
            config,
            input(),
            [history(&first)],
            &[first_app(), second_app()],
        ),
        Err(RecoveredHostError::Installation(
            BootstrapError::AuthorityUnavailable
        ))
    ));
    assert_eq!(
        authority.verify_calls.get(),
        0,
        "a missing second history must stop startup before even the first app is verified"
    );
    assert!(matches!(
        prepare_recovered_host_for_apps(
            config,
            input(),
            [history(&first), history(&second)],
            &[
                first_app(),
                RecoveredAppInput {
                    evidence: EVIDENCE,
                    ..second_app()
                }
            ],
        ),
        Err(RecoveredHostError::Installation(BootstrapError::Denied))
    ));
    let mut host = prepare_recovered_host_for_apps(
        config,
        input(),
        [history(&first), history(&second)],
        &[first_app(), second_app()],
    )
    .unwrap();
    if let Some(executable) = executable {
        configure_native(&mut host, &first_manifest, &first.identity.tenant);
        let requirement = &first_manifest.requirements[0];
        host.configure()
            .1
            .require_resource(
                &first.identity.tenant,
                &requirement.capability,
                requirement.operations.first().unwrap(),
            )
            .unwrap();
        // Choose both local test processes independently. Request bytes
        // contain no client identity, grant, resource or provider choice.
        let launch = |left| {
            Command::new(executable)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .args(["2", left, "40"])
                .spawn()
                .unwrap()
        };
        let first_child = launch("6");
        let second_child = launch("9");
        let decode = |child: std::process::Child| {
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success());
            assert!(output.stderr.is_empty());
            CheckedAddRequest::decode(&output.stdout).unwrap()
        };
        let a = decode(first_child);
        let b = decode(second_child);
        assert_eq!(a.request_id, b.request_id);
        let deadline = Instant::now() + Duration::from_secs(10);
        #[cfg(target_os = "linux")]
        {
            use mini_horizon_v2::{
                host_request::{
                    HostReplyError,
                    linux_client::{PilotClientError, send_checked_add},
                    linux_peer::{
                        PilotDeliveryError, PilotSubmissionError, RecoveredPilotTarget,
                        admit_pilot_reply,
                    },
                },
                native_host::connected_peer::ExpectedPeer,
            };
            use rustix::process::{getegid, geteuid};
            use std::os::unix::net::UnixStream;

            if let (Some(uid), Some(gid)) = (
                NonZeroU32::new(geteuid().as_raw()),
                NonZeroU32::new(getegid().as_raw()),
            ) {
                for scenario in [
                    "reverse",
                    "revoked",
                    "disconnected",
                    "replaced",
                    "linux-managed",
                    "linux-managed-withdraw",
                    "linux-instance",
                    "linux-image",
                    "linux-expired",
                    "linux-reinstall",
                    "linux-live",
                    "linux-exit",
                    "linux-withdraw",
                ] {
                    let duplex_journal = TestJournal::default();
                    let mut duplex = prepare_recovered_host_for_apps(
                        config,
                        RecoveredHostInputs {
                            journal: &duplex_journal,
                            ..input()
                        },
                        [history(&first), history(&second)],
                        &[first_app(), second_app()],
                    )
                    .unwrap();
                    configure_native(&mut duplex, &first_manifest, &first.identity.tenant);
                    duplex
                        .configure()
                        .1
                        .require_resource(
                            &first.identity.tenant,
                            &requirement.capability,
                            requirement.operations.first().unwrap(),
                        )
                        .unwrap();
                    let peer = || ExpectedPeer {
                        pid: NonZeroU32::new(std::process::id()).unwrap(),
                        uid,
                        gid,
                    };
                    let setup = |request: CheckedAddRequest| {
                        let (server, caller) = UnixStream::pair().unwrap();
                        (
                            server,
                            send_checked_add(caller, peer(), request, deadline).unwrap(),
                        )
                    };
                    if scenario.starts_with("linux-") {
                        use mini_horizon_v2::host_request::linux_relay::{
                            ImageApprovals, InstalledImage, LaunchCustody, LinuxRelay,
                        };
                        use mini_horizon_v2::host_request::{
                            CHECKED_ADD_REQUEST_BYTES, linux_peer::LaunchReadback,
                        };
                        use std::io::Read;
                        use std::os::fd::AsFd;
                        use std::os::fd::BorrowedFd;

                        // Inert authority doubles. No real image attestation.
                        use std::sync::atomic::{AtomicBool, Ordering};
                        struct Records(InstalledImage, AtomicBool, &'static str);
                        impl ImageApprovals for Records {
                            fn current_image(
                                &self,
                                app: &RegistrationView,
                                end: Instant,
                            ) -> Option<(InstalledImage, Instant)> {
                                let mut pin = self.0.clone();
                                if self.1.load(Ordering::Acquire) && self.2 == "linux-reinstall" {
                                    pin.generation = NonZeroU64::new(2).unwrap();
                                }
                                (app == &pin.installation).then_some((pin, end))
                            }
                        }
                        impl LaunchCustody for Records {
                            fn measured(
                                &self,
                                _: BorrowedFd<'_>,
                                mut end: Instant,
                            ) -> Option<(InstalledImage, NonZeroU64, Instant)>
                            {
                                let mut image = self.0.clone();
                                if self.1.load(Ordering::Acquire) {
                                    match self.2 {
                                        "linux-instance" => {
                                            return Some((image, NonZeroU64::new(2).unwrap(), end));
                                        }
                                        "linux-image" => image.sha256[0] ^= 1,
                                        "linux-expired" => end = Instant::now(),
                                        _ => {}
                                    }
                                }
                                Some((image, NonZeroU64::MIN, end))
                            }
                        }
                        let mut child = Command::new(executable)
                            .env_clear()
                            .env("V2_FIXTURE_WAIT_FOR_EOF", "1")
                            .args(["2", "6", "40"])
                            .stdin(Stdio::piped())
                            .stdout(Stdio::piped())
                            .spawn()
                            .unwrap();
                        let records = Records(
                            InstalledImage {
                                installation: first.clone(),
                                generation: NonZeroU64::MIN,
                                sha256: [7; 32],
                                bytes: NonZeroU64::MIN,
                            },
                            AtomicBool::new(false),
                            scenario,
                        );
                        let until = Instant::now() + Duration::from_secs(5);
                        if scenario.starts_with("linux-managed") {
                            use mini_horizon_v2::host_request::linux_relay::{
                                PilotFailure, PilotSupervisor,
                            };
                            use mini_horizon_v2::install_approval::ControllerImages;
                            let store = pilot_store::Store::new(first.clone(), until);
                            struct Owner<'a>(
                                &'a Records,
                                &'a pilot_store::Store,
                                std::sync::Mutex<Option<CheckedAddRequest>>,
                            );
                            impl LaunchCustody for Owner<'_> {
                                fn measured(
                                    &self,
                                    process: BorrowedFd<'_>,
                                    end: Instant,
                                ) -> Option<(InstalledImage, NonZeroU64, Instant)>
                                {
                                    self.0.measured(process, end)
                                }
                            }
                            impl PilotSupervisor for Owner<'_> {
                                fn take_request(
                                    &self,
                                    _: BorrowedFd<'_>,
                                    instance: NonZeroU64,
                                    _: Instant,
                                ) -> Option<CheckedAddRequest> {
                                    assert_eq!(instance, NonZeroU64::MIN);
                                    if self.0.2 == "linux-managed-withdraw" {
                                        self.1.withdraw();
                                    }
                                    self.2.lock().unwrap().take()
                                }
                            }
                            let mut bytes = [0; CHECKED_ADD_REQUEST_BYTES];
                            child.stdout.take().unwrap().read_exact(&mut bytes).unwrap();
                            let owner = Owner(
                                &records,
                                &store,
                                std::sync::Mutex::new(Some(
                                    CheckedAddRequest::decode(&bytes).unwrap(),
                                )),
                            );
                            let images = ControllerImages {
                                controller: &store,
                                recovery: &store,
                                native: &store,
                            };
                            let result = images
                                .with_native_pilot(
                                    config,
                                    RecoveredHostInputs {
                                        journal: &duplex_journal,
                                        ..input()
                                    },
                                    &[first_app()],
                                    |pin| Ok(history(pin)),
                                    &owner,
                                    |mut host| {
                                        configure_parts(
                                            host.configure(),
                                            &first_manifest,
                                            &first.identity.tenant,
                                        );
                                        host.configure()
                                            .1
                                            .require_resource(
                                                &first.identity.tenant,
                                                &requirement.capability,
                                                requirement.operations.first().unwrap(),
                                            )
                                            .unwrap();
                                        host.serve_one(
                                            &mut child,
                                            RecoveredPilotTarget {
                                                app: first_app(),
                                                resource: &first_resource,
                                                deadline: until,
                                            },
                                        )
                                    },
                                )
                                .unwrap();
                            assert!(owner.2.lock().unwrap().is_none());
                            let count = if scenario == "linux-managed" {
                                assert_eq!(result.unwrap().value, 46);
                                1
                            } else {
                                assert!(matches!(result, Err(PilotFailure::Submission(_))));
                                0
                            };
                            assert_eq!(duplex_journal.started.borrow().len(), count);
                            assert_eq!(duplex_journal.finished.borrow().len(), count);
                            assert!(child.wait().unwrap().success());
                            continue;
                        }
                        assert!(
                            LinuxRelay::open(
                                &mut child,
                                &mut duplex,
                                second_app(),
                                &records,
                                &records,
                                until
                            )
                            .is_none()
                        );
                        let (relay, client) = LinuxRelay::open(
                            &mut child,
                            &mut duplex,
                            first_app(),
                            &records,
                            &records,
                            until,
                        )
                        .unwrap();
                        assert!(relay.current(client.as_fd(), until).is_none());
                        let mut bytes = [0; CHECKED_ADD_REQUEST_BYTES];
                        child.stdout.take().unwrap().read_exact(&mut bytes).unwrap();
                        let request = CheckedAddRequest::decode(&bytes).unwrap();
                        let caller = send_checked_add(client, peer(), request, until).unwrap();
                        let target = || RecoveredPilotTarget {
                            app: first_app(),
                            resource: &first_resource,
                            deadline: until,
                        };
                        let pending = relay.admit(&mut duplex, target()).unwrap();
                        assert!(relay.admit(&mut duplex, target()).is_err());
                        assert_eq!(pending.state(&mut duplex), Ok(TaskState::Queued));
                        records.1.store(true, Ordering::Release);
                        if scenario == "linux-exit" {
                            assert!(child.wait().unwrap().success());
                        } else if scenario == "linux-withdraw" {
                            relay.withdraw();
                        }
                        if scenario != "linux-live" {
                            assert!(pending.state(&mut duplex).is_err());
                            // Restoring a fixture record cannot reopen a retired relay.
                            records.1.store(false, Ordering::Release);
                            if scenario == "linux-expired" {
                                assert!(
                                    LinuxRelay::open(
                                        &mut child,
                                        &mut duplex,
                                        first_app(),
                                        &records,
                                        &records,
                                        Instant::now()
                                    )
                                    .is_none()
                                );
                                let (fresh, _peer) = LinuxRelay::open(
                                    &mut child,
                                    &mut duplex,
                                    first_app(),
                                    &records,
                                    &records,
                                    until,
                                )
                                .unwrap();
                                fresh.withdraw();
                            }
                        }
                        if scenario == "linux-live" {
                            pending.complete_and_reply(&mut duplex).unwrap();
                            assert_eq!(caller.receive().unwrap().value, 46);
                            assert_eq!(duplex_journal.started.borrow().len(), 1);
                            assert_eq!(duplex_journal.finished.borrow().len(), 1);
                        } else {
                            assert!(matches!(
                                pending.complete_and_reply(&mut duplex),
                                Err(PilotDeliveryError::Task(TaskError::Binding(
                                    BindingError::Denied
                                )))
                            ));
                            assert!(duplex_journal.started.borrow().is_empty());
                            assert!(duplex_journal.finished.borrow().is_empty());
                            assert_eq!(
                                caller.receive(),
                                Err(PilotClientError::Reply(HostReplyError::Length))
                            );
                        }
                        if scenario != "linux-exit" {
                            assert!(child.wait().unwrap().success());
                        }
                        continue;
                    }
                    let (server_a, caller_a) = setup(a);
                    let (server_b, caller_b) = setup(b);
                    use mini_horizon_v2::host_request::linux_peer::{
                        LaunchReadback, SupervisedLaunch, admit_supervised_reply,
                    };
                    use rustix::fs::fstat;
                    use std::sync::Mutex;
                    struct Relay(u64, Mutex<SupervisedLaunch>);
                    impl LaunchReadback for Relay {
                        fn current(
                            &self,
                            fd: std::os::fd::BorrowedFd<'_>,
                            _: Instant,
                        ) -> Option<SupervisedLaunch> {
                            (fstat(fd).ok()?.st_ino == self.0)
                                .then(|| self.1.lock().unwrap().clone())
                        }
                    }
                    let relay = Relay(
                        fstat(&server_a).unwrap().st_ino,
                        Mutex::new(SupervisedLaunch {
                            instance: NonZeroU64::MIN,
                            peer: peer(),
                            installation: first.clone(),
                        }),
                    );
                    let (other, _client) = UnixStream::pair().unwrap();
                    assert!(matches!(
                        admit_supervised_reply(
                            &mut duplex,
                            other,
                            &relay,
                            RecoveredPilotTarget {
                                app: first_app(),
                                resource: &first_resource,
                                deadline,
                            }
                        ),
                        Err(PilotSubmissionError::Task(TaskError::Binding(
                            BindingError::Denied
                        )))
                    ));
                    let pending_a = admit_supervised_reply(
                        &mut duplex,
                        server_a,
                        &relay,
                        RecoveredPilotTarget {
                            app: first_app(),
                            resource: &first_resource,
                            deadline,
                        },
                    )
                    .unwrap();
                    let pending_b = admit_pilot_reply(
                        &mut duplex,
                        server_b,
                        peer(),
                        RecoveredPilotTarget {
                            app: second_app(),
                            resource: &second_resource,
                            deadline,
                        },
                    )
                    .unwrap();
                    assert!(duplex_journal.started.borrow().is_empty());
                    match scenario {
                        "reverse" => {
                            pending_b.complete_and_reply(&mut duplex).unwrap();
                            pending_a.complete_and_reply(&mut duplex).unwrap();
                            assert_eq!(caller_a.receive().unwrap().value, 46);
                        }
                        "revoked" => {
                            let installed = authority.first.replace(None);
                            // EOF would produce a payload error if read before revocation.
                            let (server, empty) = UnixStream::pair().unwrap();
                            drop(empty);
                            assert!(matches!(
                                admit_pilot_reply(
                                    &mut duplex,
                                    server,
                                    peer(),
                                    RecoveredPilotTarget {
                                        app: first_app(),
                                        resource: &first_resource,
                                        deadline,
                                    },
                                ),
                                Err(PilotSubmissionError::Task(TaskError::Binding(
                                    BindingError::Client(BootstrapError::Denied)
                                )))
                            ));
                            assert!(matches!(
                                pending_a.state(&mut duplex),
                                Err(PilotDeliveryError::Task(TaskError::Binding(
                                    BindingError::Client(BootstrapError::Denied)
                                )))
                            ));
                            assert_eq!(pending_b.state(&mut duplex), Ok(TaskState::Queued));
                            assert!(duplex_journal.started.borrow().is_empty());
                            assert!(matches!(
                                pending_a.complete_and_reply(&mut duplex),
                                Err(PilotDeliveryError::Task(TaskError::Binding(
                                    BindingError::Client(BootstrapError::Denied)
                                )))
                            ));
                            assert_eq!(
                                caller_a.receive(),
                                Err(PilotClientError::Reply(HostReplyError::Length))
                            );
                            assert!(duplex_journal.started.borrow().is_empty());
                            assert!(duplex_journal.finished.borrow().is_empty());
                            pending_b.complete_and_reply(&mut duplex).unwrap();
                            authority.first.replace(installed);
                        }
                        "replaced" => {
                            // Same relay PID and deployment, different launch.
                            relay.1.lock().unwrap().instance = NonZeroU64::new(2).unwrap();
                            assert_eq!(
                                pending_a.complete_and_reply(&mut duplex),
                                Err(PilotDeliveryError::Task(TaskError::Binding(
                                    BindingError::Denied
                                )))
                            );
                            assert!(duplex_journal.started.borrow().is_empty());
                            assert_eq!(
                                caller_a.receive(),
                                Err(PilotClientError::Reply(HostReplyError::Length))
                            );
                            pending_b.complete_and_reply(&mut duplex).unwrap();
                        }
                        "disconnected" => {
                            drop(caller_a);
                            assert_eq!(
                                pending_a.complete_and_reply(&mut duplex),
                                Err(PilotDeliveryError::Io(std::io::ErrorKind::BrokenPipe))
                            );
                            pending_b.complete_and_reply(&mut duplex).unwrap();
                            // Same-runtime recovery returns the retained
                            // result, without another journal transition.
                            let (server, caller) = setup(a);
                            admit_pilot_reply(
                                &mut duplex,
                                server,
                                peer(),
                                RecoveredPilotTarget {
                                    app: first_app(),
                                    resource: &first_resource,
                                    deadline,
                                },
                            )
                            .unwrap()
                            .complete_and_reply(&mut duplex)
                            .unwrap();
                            assert_eq!(caller.receive().unwrap().value, 46);

                            // Reusing the ID with different operands is not
                            // a retry of this request.
                            let (server, _caller) = setup(b);
                            assert!(matches!(
                                admit_pilot_reply(
                                    &mut duplex,
                                    server,
                                    peer(),
                                    RecoveredPilotTarget {
                                        app: first_app(),
                                        resource: &first_resource,
                                        deadline
                                    },
                                ),
                                Err(PilotSubmissionError::Task(TaskError::Conflict))
                            ));
                        }
                        _ => unreachable!(),
                    }
                    assert_eq!(caller_b.receive().unwrap().value, 49);
                    let events = duplex_journal.finished.borrow();
                    assert_eq!(
                        events.len(),
                        if matches!(scenario, "revoked" | "replaced") {
                            1
                        } else {
                            2
                        }
                    );
                    assert_eq!(duplex_journal.started.borrow().len(), events.len());
                    let clients: Vec<_> = events.iter().map(|event| &event.client).collect();
                    match scenario {
                        "reverse" => {
                            assert_eq!(clients, [&second.identity.client, &first.identity.client])
                        }
                        "revoked" | "replaced" => assert_eq!(clients, [&second.identity.client]),
                        "disconnected" => {
                            assert_eq!(clients, [&first.identity.client, &second.identity.client])
                        }
                        _ => unreachable!(),
                    }
                    assert!(events.iter().all(|event| event.request == a.request_id));
                }
            }
        }
        let submit = |host: &mut LocalRuntime<'_>,
                      app: RecoveredAppInput<'_>,
                      resource: &ResourceScope,
                      request: CheckedAddRequest|
         -> Result<Ticket, TaskError> {
            #[cfg(target_os = "linux")]
            {
                use mini_horizon_v2::{
                    host_request::linux_peer::{
                        PilotSubmissionError, RecoveredPilotTarget, submit_pilot_request,
                    },
                    native_host::connected_peer::ExpectedPeer,
                };
                use rustix::process::{getegid, geteuid};
                use std::{io::Write, net::Shutdown, os::unix::net::UnixStream};
                if let (Some(uid), Some(gid)) = (
                    NonZeroU32::new(geteuid().as_raw()),
                    NonZeroU32::new(getegid().as_raw()),
                ) {
                    // The fixture relays child output over its own socketpair.
                    // Only the relay peer is checked; this proves no child identity.
                    let (receive, mut send) = UnixStream::pair().unwrap();
                    send.write_all(&request.encode()).unwrap();
                    send.shutdown(Shutdown::Write).unwrap();
                    let peer = ExpectedPeer {
                        pid: NonZeroU32::new(std::process::id()).unwrap(),
                        uid,
                        gid,
                    };
                    return match submit_pilot_request(
                        host,
                        receive,
                        peer,
                        RecoveredPilotTarget {
                            app,
                            resource,
                            deadline,
                        },
                    ) {
                        Ok(ticket) => Ok(ticket),
                        Err(PilotSubmissionError::Task(error)) => Err(error),
                        Err(error) => panic!("unexpected fixture transport refusal: {error:?}"),
                    };
                }
            }
            host.submit_recovered_checked_add(
                app.manifest,
                app.evidence,
                app.expected,
                request.with_host_scope(resource, deadline),
            )
        };
        assert!(submit(&mut host, first_app(), &second_resource, a).is_err());
        assert_eq!(host.native_usage().active_reservations, 0);
        assert!(journal.started.borrow().is_empty());
        let one = submit(&mut host, first_app(), &first_resource, a).unwrap();
        let two = submit(&mut host, second_app(), &second_resource, b).unwrap();
        let one_result = host
            .drive_recovered_installed_task(
                &first_manifest,
                EVIDENCE,
                &first,
                &first_resource,
                &one,
            )
            .unwrap();
        assert_eq!(one_result.result, Some(46));
        authority.first.replace(None);
        assert!(matches!(
            submit(&mut host, first_app(), &first_resource, a),
            Err(TaskError::Binding(BindingError::Client(
                BootstrapError::Denied
            )))
        ));
        assert!(
            host.drive_recovered_installed_task(
                &first_manifest,
                EVIDENCE,
                &first,
                &first_resource,
                &one,
            )
            .is_err()
        );
        assert!(
            host.drive_recovered_installed_task(
                &second_manifest,
                OTHER_EVIDENCE,
                &second,
                &second_resource,
                &one,
            )
            .is_err()
        );
        let two_result = host
            .drive_recovered_installed_task(
                &second_manifest,
                OTHER_EVIDENCE,
                &second,
                &second_resource,
                &two,
            )
            .unwrap();
        assert_eq!(two_result.result, Some(49));
        let events = journal.finished.borrow();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].request, events[1].request);
        assert_ne!(events[0].client, events[1].client);
    } else {
        assert!(journal.started.borrow().is_empty());
        assert!(journal.finished.borrow().is_empty());
        authority.first.replace(None);
    }
    assert!(matches!(
        host.client_for_recovered_installation(&first_manifest, EVIDENCE, &first),
        Err(BootstrapError::Denied)
    ));
    assert_eq!(
        host.client_for_recovered_installation(&second_manifest, OTHER_EVIDENCE, &second)
            .unwrap()
            .registration(),
        Ok(second),
    );
    assert_eq!(host.native_usage().active_reservations, 0);
}

#[test]
fn installed_request_client_rechecks_the_bound_deployment_when_used() {
    let (authority, manifest, current) = fixture();
    let grants = ConfiguredGrants(Cell::new(true));
    let mut runtime = LocalRuntime::new(&authority, &grants, NonZeroUsize::MIN, NonZeroUsize::MIN);
    configure_native(&mut runtime, &manifest, &current.identity.tenant);
    runtime
        .attach_installed_client(EVIDENCE, manifest.clone(), &current)
        .unwrap();
    let mut client = runtime
        .client_for_installed_deployment(&manifest, EVIDENCE, &current)
        .unwrap();
    let requirement = &manifest.requirements[0];
    let bind = || BindRequest {
        capability: &requirement.capability,
        operation: requirement.operations.first().unwrap(),
    };
    let binding = client.bind(bind()).unwrap();
    let ticket = client
        .submit(
            binding,
            NonZeroU64::MIN,
            CheckedAdd { left: 1, right: 2 },
            Instant::now() + Duration::from_secs(30),
        )
        .unwrap();
    assert_eq!(client.snapshot(&ticket).unwrap().state, TaskState::Queued);
    let mut replacement = current.clone();
    replacement.deployment_revision = NonZeroU64::new(8).unwrap();
    authority.current.replace(Some(replacement));
    assert_eq!(client.registration(), Err(BootstrapError::Denied));
    assert!(matches!(
        client.bind(bind()),
        Err(BindingError::Client(BootstrapError::Denied))
    ));
    let denied = TaskError::Binding(BindingError::Client(BootstrapError::Denied));
    assert_eq!(client.snapshot(&ticket), Err(denied));
    assert_eq!(client.cancel(&ticket), Err(denied));
}

#[test]
fn installed_registration_does_not_grant_operations() {
    let (authority, manifest, current) = fixture();
    let mut runtime =
        LocalRuntime::new(&authority, &NoGrants, NonZeroUsize::MIN, NonZeroUsize::MIN);
    configure_native(&mut runtime, &manifest, &current.identity.tenant);
    runtime
        .attach_installed_client(EVIDENCE, manifest.clone(), &current)
        .unwrap();
    let client = runtime
        .client_for_pinned_deployment(&manifest, EVIDENCE, &current)
        .unwrap();
    let requirement = &manifest.requirements[0];
    assert!(matches!(
        client.bind(BindRequest {
            capability: &requirement.capability,
            operation: requirement.operations.first().unwrap(),
        }),
        Err(BindingError::Denied)
    ));
}

fn configure_native(runtime: &mut LocalRuntime<'_>, manifest: &Manifest, tenant: &TenantId) {
    configure_parts(runtime.configure(), manifest, tenant);
}

fn configure_parts(
    (cat, bindings): (
        &mut mini_horizon_v2::registry::Catalogues,
        &mut mini_horizon_v2::bindings::BindingManager,
    ),
    manifest: &Manifest,
    tenant: &TenantId,
) {
    let provider = ProviderId::new("arcum.host.native").unwrap();
    let requirement = &manifest.requirements[0];
    cat.register_capability(
        tenant,
        CapabilityDescriptor {
            id: requirement.capability.clone(),
            contract_version: manifest.client.manifest_version,
            dependencies: Default::default(),
        },
    )
    .unwrap();
    cat.register_provider(
        tenant,
        ProviderDescriptor {
            id: provider.clone(),
            implementation_version: manifest.client.manifest_version,
            capability: requirement.capability.clone(),
            supports: requirement.versions,
        },
    )
    .unwrap();
    bindings
        .register(tenant, &provider, requirement.operations.clone())
        .unwrap();
    bindings
        .observe(tenant, &provider, NonZeroU64::MIN, true, true)
        .unwrap();
    bindings
        .transition(tenant, &provider, NonZeroU64::MIN, ProviderState::Enabled)
        .unwrap();
}

struct ConfiguredGrants(Cell<bool>);

impl OperationAuthority for ConfiguredGrants {
    fn grant_revision(&self, scope: &Scope) -> Result<NonZeroU64, BindingError> {
        if self.0.get()
            && scope.tenant.as_str() == "lab.tenant"
            && matches!(scope.client.as_str(), "lab.terminal" | "lab.other")
            && scope.operation.as_str() == "checked-add"
        {
            Ok(NonZeroU64::MIN)
        } else {
            Err(BindingError::Denied)
        }
    }
}

fn successor(manifest: &Manifest, pin: &RegistrationView) -> (Manifest, RegistrationView) {
    let mut manifest = manifest.clone();
    manifest.client.manifest_version.patch += 1;
    let mut pin = pin.clone();
    pin.manifest_version = manifest.client.manifest_version;
    pin.manifest_fingerprint = manifest.fingerprint().unwrap();
    pin.deployment_revision = NonZeroU64::new(10).unwrap();
    (manifest, pin)
}

fn submit(
    runtime: &mut LocalRuntime<'_>,
    manifest: &Manifest,
    evidence: &[u8],
    request: u64,
) -> Ticket {
    let mut client = runtime.client(manifest, evidence).unwrap();
    let requirement = &manifest.requirements[0];
    let binding = client
        .bind(BindRequest {
            capability: &requirement.capability,
            operation: requirement.operations.first().unwrap(),
        })
        .unwrap();
    client
        .submit(
            binding,
            NonZeroU64::new(request).unwrap(),
            CheckedAdd {
                left: request,
                right: 41,
            },
            Instant::now() + Duration::from_secs(30),
        )
        .unwrap()
}

#[test]
fn authoritative_cutover_fences_only_old_native_work_and_never_grants_access() {
    let (authority, manifest, current) = fixture();
    let grants = ConfiguredGrants(Cell::new(true));
    let mut runtime = LocalRuntime::new(
        &authority,
        &grants,
        NonZeroUsize::new(2).unwrap(),
        NonZeroUsize::new(12).unwrap(),
    );
    configure_native(&mut runtime, &manifest, &current.identity.tenant);
    runtime
        .attach_installed_client(EVIDENCE, manifest.clone(), &current)
        .unwrap();
    let mut other = manifest.clone();
    other.client.id = ClientId::new("lab.other").unwrap();
    runtime
        .register_client(OTHER_EVIDENCE, other.clone())
        .unwrap();
    let done = submit(&mut runtime, &manifest, EVIDENCE, 1);
    let Start::Started(first) = runtime.start_native(&manifest, EVIDENCE, &done).unwrap() else {
        panic!("expected old app to start");
    };
    assert_eq!(
        runtime.finish_native(&manifest, EVIDENCE, &first),
        Ok(TaskState::Completed)
    );
    let active = submit(&mut runtime, &manifest, EVIDENCE, 2);
    let queued = submit(&mut runtime, &manifest, EVIDENCE, 3);
    let other_ticket = submit(&mut runtime, &other, OTHER_EVIDENCE, 1);
    let Start::Started(old_attempt) = runtime.start_native(&manifest, EVIDENCE, &active).unwrap()
    else {
        panic!("expected old app to hold a slot");
    };
    let Start::Started(other_attempt) = runtime
        .start_native(&other, OTHER_EVIDENCE, &other_ticket)
        .unwrap()
    else {
        panic!("expected other app to hold a slot");
    };
    assert_eq!(runtime.native_usage().active_reservations, 2);

    let (next_manifest, next) = successor(&manifest, &current);
    authority.current.replace(Some(next.clone()));
    grants.0.set(false);
    let (receipt, change) = runtime
        .advance_installed_client(EVIDENCE, next_manifest.clone(), &current, &next)
        .unwrap();
    assert_eq!(receipt, next);
    assert_eq!(change.revision, next.deployment_revision);
    assert_eq!(
        change.native_cleanup,
        NativeCleanup {
            cancelled: 2,
            pending: 0
        }
    );
    assert_eq!(runtime.native_usage().active_reservations, 1);
    assert!(matches!(
        runtime.client(&manifest, EVIDENCE),
        Err(BootstrapError::Denied)
    ));
    assert_eq!(
        runtime.abandon_native(&old_attempt),
        Err(TaskError::StaleAttempt)
    );

    let client = runtime.client(&next_manifest, EVIDENCE).unwrap();
    let requirement = &next_manifest.requirements[0];
    assert!(matches!(
        client.bind(BindRequest {
            capability: &requirement.capability,
            operation: requirement.operations.first().unwrap(),
        }),
        Err(BindingError::Denied)
    ));
    grants.0.set(true);
    let mut client = runtime.client(&next_manifest, EVIDENCE).unwrap();
    for old in [&done, &active, &queued] {
        assert_eq!(
            client.observe(old),
            Err(TaskError::Binding(BindingError::Stale))
        );
    }
    assert_eq!(
        runtime.finish_native(&other, OTHER_EVIDENCE, &other_attempt),
        Ok(TaskState::Completed)
    );
    let fresh = submit(&mut runtime, &next_manifest, EVIDENCE, 1);
    let Start::Started(fresh_attempt) = runtime
        .start_native(&next_manifest, EVIDENCE, &fresh)
        .unwrap()
    else {
        panic!("expected distinct submission under the same request ID");
    };
    assert_eq!(
        runtime.finish_native(&next_manifest, EVIDENCE, &fresh_attempt),
        Ok(TaskState::Completed)
    );
}

#[test]
fn installed_cutover_does_not_mutate_local_state_on_denied_or_unavailable_evidence() {
    let (authority, manifest, current) = fixture();
    let mut runtime =
        LocalRuntime::new(&authority, &NoGrants, NonZeroUsize::MIN, NonZeroUsize::MIN);
    runtime
        .attach_installed_client(EVIDENCE, manifest.clone(), &current)
        .unwrap();
    let (next_manifest, next) = successor(&manifest, &current);
    let mut wrong_previous = current.clone();
    wrong_previous.deployment_revision = NonZeroU64::MIN;
    assert_eq!(
        runtime.advance_installed_client(EVIDENCE, next_manifest.clone(), &wrong_previous, &next),
        Err(BootstrapError::Denied)
    );
    assert_eq!(
        runtime.advance_installed_client(OTHER_EVIDENCE, next_manifest.clone(), &current, &next),
        Err(BootstrapError::Denied)
    );
    assert_eq!(
        runtime.advance_installed_client(EVIDENCE, next_manifest.clone(), &current, &next),
        Err(BootstrapError::Denied)
    );
    authority.current.replace(Some(next.clone()));
    authority.unavailable.set(true);
    assert_eq!(
        runtime.advance_installed_client(EVIDENCE, next_manifest.clone(), &current, &next),
        Err(BootstrapError::AuthorityUnavailable)
    );
    authority.unavailable.set(false);
    let mut foreign_manifest = next_manifest.clone();
    let mut foreign = next.clone();
    foreign.identity.publisher = PublisherId::new("lab.other-publisher").unwrap();
    foreign_manifest.client.publisher = foreign.identity.publisher.clone();
    foreign.manifest_fingerprint = foreign_manifest.fingerprint().unwrap();
    let mut forged_predecessor = current.clone();
    forged_predecessor.identity.publisher = foreign.identity.publisher.clone();
    authority.current.replace(Some(foreign.clone()));
    assert_eq!(
        runtime.advance_installed_client(
            OTHER_PUBLISHER_EVIDENCE,
            foreign_manifest,
            &forged_predecessor,
            &foreign
        ),
        Err(BootstrapError::Denied)
    );
    authority.current.replace(Some(next.clone()));
    runtime
        .advance_installed_client(EVIDENCE, next_manifest.clone(), &current, &next)
        .unwrap();
    assert_eq!(
        runtime.advance_installed_client(EVIDENCE, next_manifest, &current, &next),
        Err(BootstrapError::Denied)
    );
    authority.current.replace(Some(current.clone()));
    assert_eq!(
        runtime.advance_installed_client(EVIDENCE, manifest.clone(), &next, &current),
        Err(BootstrapError::Denied)
    );
    let mut downgrade = current.clone();
    downgrade.deployment_revision = NonZeroU64::new(11).unwrap();
    authority.current.replace(Some(downgrade.clone()));
    assert_eq!(
        runtime.advance_installed_client(EVIDENCE, manifest.clone(), &next, &downgrade),
        Err(BootstrapError::Denied)
    );
    assert!(runtime.client(&manifest, EVIDENCE).is_err());
}

#[test]
fn native_candidate_and_local_identity_are_not_installed_authority() {
    use mini_horizon_v2::{
        Placement,
        bindings::ResourceScope,
        bootstrap::{PlanState, Selection},
        contracts::AppResourceId,
        local_runtime::PrepareError,
    };

    // Non-Terminal app. Delegation here models only verified identity; the
    // installed registration and exact resource authority are separate.
    struct IdentityOnly<'a>(&'a Authority);
    impl AppVerifier for IdentityOnly<'_> {
        fn verify(
            &self,
            evidence: &[u8],
            manifest: &Manifest,
        ) -> Result<VerifiedApp, BootstrapError> {
            self.0.verify(evidence, manifest)
        }
    }

    let (mut authority, mut manifest, mut installed) = fixture();
    let client = ClientId::new("lab.other").unwrap();
    manifest.client.id = client.clone();
    authority.app.client = client.clone();
    installed.identity.client = client;
    installed.manifest_fingerprint = manifest.fingerprint().unwrap();
    authority.current.replace(Some(installed.clone()));
    let identity_only = IdentityOnly(&authority);
    let app_wide_only = ConfiguredGrants(Cell::new(true));
    let tenant = &installed.identity.tenant;
    let requirement = &manifest.requirements[0];
    let operation = requirement.operations.first().unwrap();
    let mut runtime = LocalRuntime::new(
        &identity_only,
        &app_wide_only,
        NonZeroUsize::MIN,
        NonZeroUsize::MIN,
    );
    configure_native(&mut runtime, &manifest, tenant);
    let before = runtime.native_usage();
    assert_eq!(Placement::default(), Placement::NativeHost);
    assert_eq!(
        runtime.attach_installed_client(EVIDENCE, manifest.clone(), &installed),
        Err(BootstrapError::AuthorityUnavailable)
    );
    assert!(
        runtime
            .configure()
            .0
            .client(tenant, &installed.identity.client)
            .is_none()
    );
    assert_eq!(runtime.native_usage(), before);

    let local = runtime.enroll_client(EVIDENCE, manifest.clone()).unwrap();
    let diagnostic = runtime
        .inspect_pinned_deployment(&manifest, EVIDENCE, &local)
        .unwrap();
    assert_eq!(diagnostic.plan.state, PlanState::NeedsBindings);
    assert!(matches!(
        diagnostic.plan.selections.get(&requirement.capability),
        Some(Selection::Candidate { provider, .. }) if provider.as_str() == "arcum.host.native"
    ));
    assert_eq!(
        runtime.inspect_pinned_deployment(&manifest, EVIDENCE, &installed),
        Err(BootstrapError::Denied)
    );

    let mut installed_runtime = LocalRuntime::new(
        &authority,
        &app_wide_only,
        NonZeroUsize::MIN,
        NonZeroUsize::MIN,
    );
    configure_native(&mut installed_runtime, &manifest, tenant);
    installed_runtime
        .attach_installed_client(EVIDENCE, manifest.clone(), &installed)
        .unwrap();
    let client = installed_runtime
        .client_for_pinned_deployment(&manifest, EVIDENCE, &installed)
        .unwrap();
    let request = || BindRequest {
        capability: &requirement.capability,
        operation,
    };
    assert!(
        client.bind(request()).is_ok(),
        "app-wide authority is deliberately present"
    );
    let target = ResourceScope {
        id: AppResourceId::new("lab.independent-resource").unwrap(),
        generation: NonZeroU64::MIN,
    };
    assert!(matches!(
        client.prepare_resource_bindings(target, &[request()]),
        Err(PrepareError::Required {
            reason: BindingError::Denied,
            ..
        })
    ));
    assert_eq!(installed_runtime.native_usage().active_reservations, 0);
}

#[test]
fn installed_epoch_advance_during_resource_grant_denies_bind_and_native_admission() {
    use mini_horizon_v2::{bindings::ResourceScope, contracts::AppResourceId};

    struct Grants<'a> {
        authority: &'a Authority,
        advance: Cell<bool>,
    }
    impl OperationAuthority for Grants<'_> {
        fn grant_revision(&self, _: &Scope) -> Result<NonZeroU64, BindingError> {
            panic!("an exact resource must not fall back to an app-wide grant")
        }

        fn resource_grant_revision(&self, scope: &Scope) -> Result<NonZeroU64, BindingError> {
            assert!(scope.resource.is_some());
            if self.advance.replace(false) {
                let mut current = self.authority.current.borrow_mut();
                current.as_mut().unwrap().deployment_revision = NonZeroU64::new(8).unwrap();
            }
            // The operation grant itself is still unchanged.
            Ok(NonZeroU64::MIN)
        }
    }

    for advance_in_bind in [true, false] {
        let (authority, manifest, installed) = fixture();
        let grants = Grants {
            authority: &authority,
            advance: Cell::new(false),
        };
        let tenant = &installed.identity.tenant;
        let requirement = &manifest.requirements[0];
        let operation = requirement.operations.first().unwrap();
        let resource = ResourceScope {
            id: AppResourceId::new("lab.pinned-resource").unwrap(),
            generation: NonZeroU64::MIN,
        };
        let mut runtime =
            LocalRuntime::new(&authority, &grants, NonZeroUsize::MIN, NonZeroUsize::MIN);
        configure_native(&mut runtime, &manifest, tenant);
        runtime
            .configure()
            .1
            .require_resource(tenant, &requirement.capability, operation)
            .unwrap();
        runtime
            .attach_installed_client(EVIDENCE, manifest.clone(), &installed)
            .unwrap();
        let before = runtime.native_usage();
        let mut client = runtime
            .client_for_pinned_deployment(&manifest, EVIDENCE, &installed)
            .unwrap();
        let bind = BindRequest {
            capability: &requirement.capability,
            operation,
        };
        grants.advance.set(advance_in_bind);
        if advance_in_bind {
            assert!(
                matches!(
                    client.bind_resource(bind, resource),
                    Err(BindingError::Client(BootstrapError::Denied))
                ),
                "installed deployment changed within the resource grant callback"
            );
        } else {
            let held = client.bind_resource(bind, resource.clone()).unwrap();
            grants.advance.set(true);
            assert!(
                matches!(
                    client.submit_for_resource(
                        &resource,
                        held,
                        NonZeroU64::MIN,
                        CheckedAdd { left: 1, right: 2 },
                        Instant::now() + Duration::from_secs(5)
                    ),
                    Err(TaskError::Binding(BindingError::Client(
                        BootstrapError::Denied
                    )))
                ),
                "stale installed deployment must not queue work"
            );
        }
        assert!(!grants.advance.get(), "the grant callback must have run");
        assert_eq!(runtime.native_usage(), before);
    }
}

#[test]
fn fresh_adapter_binds_source_time_scope_and_uncached_per_app_readback() {
    use mini_horizon_v2::bootstrap::{
        ActiveInstalledRead, FreshInstalledAppVerifier, InstalledReadScope,
        InstalledRegistrationSource, ManifestFingerprint,
    };
    use mini_horizon_v2::contracts::TenantId;

    #[derive(Clone, Copy)]
    enum Read {
        Current,
        Unavailable,
        Retired,
        Stale,
        Future,
        Expired,
        ExcessiveLifetime,
        WrongTenant,
        WrongManifest,
        WrongFingerprint,
        OldRevision,
    }
    struct Source {
        current: RegistrationView,
        other_fingerprint: ManifestFingerprint,
        behavior: Cell<Read>,
        queries: Cell<usize>,
    }
    impl InstalledRegistrationSource for Source {
        fn read_active(
            &self,
            scope: InstalledReadScope<'_>,
        ) -> Result<ActiveInstalledRead, BootstrapError> {
            self.queries.set(self.queries.get() + 1);
            assert_eq!(scope.identity, &self.current.identity);
            assert_eq!(scope.manifest_version, self.current.manifest_version);
            assert_eq!(
                scope.manifest_fingerprint,
                self.current.manifest_fingerprint
            );
            let mut registration = self.current.clone();
            let mut checked_at = Instant::now();
            assert!(checked_at < scope.deadline);
            let mut valid_until = checked_at + Duration::from_secs(2);
            match self.behavior.get() {
                Read::Current => {}
                Read::Unavailable => return Err(BootstrapError::AuthorityUnavailable),
                Read::Retired => return Err(BootstrapError::Denied),
                Read::Stale => checked_at -= Duration::from_secs(1),
                Read::Future => checked_at += Duration::from_secs(1),
                Read::Expired => valid_until = checked_at,
                Read::ExcessiveLifetime => valid_until += Duration::from_secs(5),
                Read::WrongTenant => {
                    registration.identity.tenant = TenantId::new("lab.unrelated").unwrap();
                }
                Read::WrongManifest => registration.manifest_version.patch += 1,
                Read::WrongFingerprint => {
                    registration.manifest_fingerprint = self.other_fingerprint
                }
                Read::OldRevision => registration.deployment_revision = NonZeroU64::MIN,
            }
            Ok(ActiveInstalledRead {
                registration,
                checked_at,
                valid_until,
            })
        }
    }

    let (auth, manifest, pin) = fixture();
    let mut other_manifest = manifest.clone();
    other_manifest.requirements.clear();
    let source = Source {
        current: pin.clone(),
        other_fingerprint: other_manifest.fingerprint().unwrap(),
        behavior: Cell::new(Read::Current),
        queries: Cell::new(0),
    };
    let adapter = FreshInstalledAppVerifier::new(&auth, &source);
    let mut runtime = LocalRuntime::new(&adapter, &NoGrants, NonZeroUsize::MIN, NonZeroUsize::MIN);
    assert!(
        runtime
            .attach_installed_client(OTHER_EVIDENCE, manifest.clone(), &pin)
            .is_err()
    );
    assert_eq!(source.queries.get(), 0);
    assert_eq!(
        runtime
            .attach_installed_client(EVIDENCE, manifest.clone(), &pin)
            .unwrap(),
        pin,
    );
    assert_eq!(source.queries.get(), 1);
    for (index, behavior) in [
        Read::Unavailable,
        Read::Retired,
        Read::Stale,
        Read::Future,
        Read::Expired,
        Read::ExcessiveLifetime,
        Read::WrongTenant,
        Read::WrongManifest,
        Read::WrongFingerprint,
        Read::OldRevision,
    ]
    .into_iter()
    .enumerate()
    {
        source.behavior.set(behavior);
        assert!(
            runtime
                .client_for_pinned_deployment(&manifest, EVIDENCE, &pin)
                .is_err()
        );
        assert_eq!(source.queries.get(), index + 2);
    }
    source.behavior.set(Read::Current);
    assert_eq!(
        runtime
            .client_for_pinned_deployment(&manifest, EVIDENCE, &pin)
            .unwrap()
            .registration()
            .unwrap(),
        pin
    );
    assert_eq!(auth.checks.get(), 0); // old verifier's installation path is never used
}

#[test]
fn checked_prepared_resource_handoff_denies_scope_drift_and_never_revives_consumed_handles() {
    use mini_horizon_v2::{bindings::ResourceScope, contracts::AppResourceId};

    struct Grants<'a> {
        exact: &'a ResourceScope,
        current: Cell<NonZeroU64>,
        available: Cell<bool>,
    }
    impl OperationAuthority for Grants<'_> {
        fn grant_revision(&self, _: &Scope) -> Result<NonZeroU64, BindingError> {
            panic!("resource handoff may not consult an app-wide grant")
        }

        fn resource_grant_revision(&self, scope: &Scope) -> Result<NonZeroU64, BindingError> {
            assert_eq!(scope.resource.as_ref(), Some(self.exact));
            if self.available.get() {
                Ok(self.current.get())
            } else {
                Err(BindingError::AuthorityUnavailable)
            }
        }
    }

    let (authority, manifest, installed) = fixture();
    let tenant = &installed.identity.tenant;
    let capability = &manifest.requirements[0].capability;
    let operation = manifest.requirements[0].operations.first().unwrap();
    let request = || BindRequest {
        capability,
        operation,
    };
    let resource = ResourceScope {
        id: AppResourceId::new("lab.pinned-resource").unwrap(),
        generation: NonZeroU64::MIN,
    };
    let grants = Grants {
        exact: &resource,
        current: Cell::new(NonZeroU64::MIN),
        available: Cell::new(true),
    };
    let mut runtime = LocalRuntime::new(&authority, &grants, NonZeroUsize::MIN, NonZeroUsize::MIN);
    configure_native(&mut runtime, &manifest, tenant);
    runtime
        .configure()
        .1
        .require_resource(tenant, capability, operation)
        .unwrap();
    runtime
        .attach_installed_client(EVIDENCE, manifest.clone(), &installed)
        .unwrap();
    let before = runtime.native_usage();
    let client = runtime
        .client_for_pinned_deployment(&manifest, EVIDENCE, &installed)
        .unwrap();
    let prepare = || {
        client
            .prepare_resource_bindings(resource.clone(), &[request()])
            .unwrap()
    };
    let take = |batch: &mut _, expected: &ResourceScope| {
        client.take_current_resource_binding(batch, expected, request())
    };

    let mut batch = prepare();
    let replaced_resource = ResourceScope {
        generation: NonZeroU64::new(2).unwrap(),
        ..resource.clone()
    };
    assert!(matches!(
        take(&mut batch, &replaced_resource),
        Err(BindingError::Denied)
    ));
    assert!(take(&mut batch, &resource).is_ok());
    assert!(matches!(
        take(&mut batch, &resource),
        Err(BindingError::Denied)
    ));

    let mut batch = prepare();
    grants.current.set(NonZeroU64::new(2).unwrap());
    assert!(matches!(
        take(&mut batch, &resource),
        Err(BindingError::Stale)
    ));
    grants.current.set(NonZeroU64::MIN);
    assert!(matches!(
        take(&mut batch, &resource),
        Err(BindingError::Denied)
    ));

    let mut batch = prepare();
    *authority.current.borrow_mut() = None;
    assert!(matches!(
        take(&mut batch, &resource),
        Err(BindingError::Client(BootstrapError::Denied))
    ));
    *authority.current.borrow_mut() = Some(installed.clone());
    assert!(matches!(
        take(&mut batch, &resource),
        Err(BindingError::Denied)
    ));

    let mut batch = prepare();
    grants.available.set(false);
    assert!(matches!(
        take(&mut batch, &resource),
        Err(BindingError::AuthorityUnavailable)
    ));
    grants.available.set(true);
    assert!(matches!(
        take(&mut batch, &resource),
        Err(BindingError::Denied)
    ));
    assert!(take(&mut prepare(), &resource).is_ok());
    assert_eq!(runtime.native_usage(), before);
}

#[test]
fn typed_provider_status_can_deny_but_cannot_restore_or_qualify_an_installed_route() {
    use mini_horizon_v2::{
        bindings::{ResourceScope, Scope},
        contracts::AppResourceId,
        provider_wire::Health,
    };

    struct ScopedGrant(ResourceScope);
    impl OperationAuthority for ScopedGrant {
        fn grant_revision(&self, _: &Scope) -> Result<NonZeroU64, BindingError> {
            panic!("resource authority must not fall back to an app-wide grant")
        }
        fn resource_grant_revision(&self, scope: &Scope) -> Result<NonZeroU64, BindingError> {
            if scope.resource.as_ref() == Some(&self.0)
                && scope.tenant.as_str() == "lab.tenant"
                && scope.client.as_str() == "lab.terminal"
                && scope.provider.as_str() == "arcum.host.native"
                && scope.capability.as_str() == "arcum.host.arithmetic"
                && scope.operation.as_str() == "checked-add"
                && scope.provider_generation == NonZeroU64::new(2).unwrap()
            {
                Ok(NonZeroU64::MIN)
            } else {
                Err(BindingError::Denied)
            }
        }
    }

    let (authority, manifest, pin) = fixture();
    let tenant = &pin.identity.tenant;
    let provider = ProviderId::new("arcum.host.native").unwrap();
    let enabled = NonZeroU64::new(2).unwrap();
    let requirement = &manifest.requirements[0];
    let operation = requirement.operations.first().unwrap();
    let request = || BindRequest {
        capability: &requirement.capability,
        operation,
    };
    let resource = ResourceScope {
        id: AppResourceId::new("lab.fixture-counter").unwrap(),
        generation: NonZeroU64::MIN,
    };
    let grants = ScopedGrant(resource.clone());
    let mut runtime = LocalRuntime::new(&authority, &grants, NonZeroUsize::MIN, NonZeroUsize::MIN);
    configure_native(&mut runtime, &manifest, tenant);
    runtime
        .configure()
        .1
        .require_resource(tenant, &requirement.capability, operation)
        .unwrap();
    runtime
        .attach_installed_client(EVIDENCE, manifest.clone(), &pin)
        .unwrap();
    let queued = {
        let mut client = runtime
            .client_for_pinned_deployment(&manifest, EVIDENCE, &pin)
            .unwrap();
        let handle = client.bind_resource(request(), resource.clone()).unwrap();
        client
            .submit_for_resource(
                &resource,
                handle,
                NonZeroU64::MIN,
                CheckedAdd { left: 40, right: 2 },
                Instant::now() + Duration::from_secs(30),
            )
            .unwrap()
    };
    assert_eq!(
        runtime.observe_reported_provider_status(tenant, &provider, enabled, Health::Unhealthy),
        Ok(true)
    );
    assert_eq!(
        runtime.observe_reported_provider_status(tenant, &provider, enabled, Health::Healthy),
        Ok(false)
    );
    let client = runtime
        .client_for_pinned_deployment(&manifest, EVIDENCE, &pin)
        .unwrap();
    assert_eq!(client.registration().unwrap(), pin);
    assert!(matches!(
        client.bind_resource(request(), resource.clone()),
        Err(BindingError::Denied)
    ));
    assert!(matches!(
        runtime.start_native_for_resource(&manifest, EVIDENCE, &resource, &queued),
        Err(TaskError::Binding(BindingError::Unqualified))
    ));
    assert_eq!(runtime.native_usage().active_reservations, 0);

    // Separate trusted observation, not a package self-report, restores
    // current transient health without minting another binding or grant.
    let restored = runtime
        .observe_provider_health(tenant, &provider, enabled, true, true)
        .unwrap();
    assert!(!restored.disabled_by_observation);
    let Start::Started(attempt) = runtime
        .start_native_for_resource(&manifest, EVIDENCE, &resource, &queued)
        .unwrap()
    else {
        panic!("a separately host-qualified current provider may serve");
    };
    assert_eq!(
        runtime.finish_native_for_resource(&manifest, EVIDENCE, &resource, &attempt),
        Ok(TaskState::Completed)
    );

    // The independent qualification decision fences the generation. Both
    // old positive reports and new-generation self-reports cannot enable it.
    let revoked = runtime
        .observe_provider_health(tenant, &provider, enabled, true, false)
        .unwrap();
    assert!(revoked.disabled_by_observation);
    assert_eq!(
        runtime.observe_reported_provider_status(tenant, &provider, enabled, Health::Healthy),
        Err(BindingError::Stale)
    );
    assert_eq!(
        runtime.observe_reported_provider_status(
            tenant,
            &provider,
            revoked.provider_generation,
            Health::Healthy
        ),
        Ok(false)
    );
    assert_eq!(
        runtime.configure().1.transition(
            tenant,
            &provider,
            revoked.provider_generation,
            ProviderState::Enabled
        ),
        Err(BindingError::Unqualified)
    );
    let client = runtime
        .client_for_pinned_deployment(&manifest, EVIDENCE, &pin)
        .unwrap();
    assert_eq!(client.registration().unwrap(), pin);
    assert!(client.bind_resource(request(), resource).is_err());
}

#[test]
fn startup_recovery_keeps_task_custody_and_request_history_on_one_publication() {
    use mini_horizon_v2::host_startup::{
        StartupRecoveryJoinError, StartupRecoveryObservation, inspect_joined_startup_recovery,
    };
    use mini_horizon_v2::recovery::{
        DispatchIdentity, RecoveryPublication, ScopedRecoveryRead, TaskKey,
        plan_current_publication, plan_scope_with_dispatch_witnesses,
    };
    use mini_horizon_v2::tasks::confirm_request_history;

    let (_, _, expected) = fixture();
    let tenant = &expected.identity.tenant;
    let client = &expected.identity.client;
    let epoch = NonZeroU64::MIN;
    let at = RecoveryPublication {
        building: [1; 16],
        flat: [2; 16],
        epoch,
        generation: epoch,
    };
    let newer = RecoveryPublication {
        generation: NonZeroU64::new(2).unwrap(),
        ..at
    };
    let history = |revision, stamp| {
        confirm_request_history((tenant, client, revision), at, stamp, stamp, Ok([])).unwrap()
    };
    let witness = DispatchIdentity {
        scope: TaskKey {
            tenant: tenant.clone(),
            client: client.clone(),
            task: epoch,
        },
        attempt: epoch,
        dispatch_digest: [3; 32],
    };
    let plan = plan_current_publication(
        tenant,
        client,
        at,
        ScopedRecoveryRead {
            rows_at: at,
            witnesses_at: at,
            rows: [],
            unresolved: Ok([witness]),
        },
        at,
    )
    .unwrap();
    let current_history = history(expected.deployment_revision, at);
    assert_eq!(
        inspect_joined_startup_recovery(&expected, Some(&plan), Some(&current_history), Some(at)),
        Ok(StartupRecoveryObservation::CustodyPending {
            orphaned_tasks: 1,
            uncertain_rows: 0,
            queued_without_fence: 0,
            terminal_rows_to_retain: 0,
        })
    );
    assert_eq!(
        inspect_joined_startup_recovery(&expected, Some(&plan), None, Some(at)),
        Err(StartupRecoveryJoinError::Unavailable)
    );
    assert_eq!(
        inspect_joined_startup_recovery(&expected, Some(&plan), Some(&current_history), None),
        Err(StartupRecoveryJoinError::Unavailable)
    );
    assert_eq!(
        inspect_joined_startup_recovery(
            &expected,
            Some(&plan),
            Some(&current_history),
            Some(newer)
        ),
        Err(StartupRecoveryJoinError::PublicationChanged)
    );
    let moved_history = history(expected.deployment_revision, newer);
    assert_eq!(
        inspect_joined_startup_recovery(&expected, Some(&plan), Some(&moved_history), Some(at)),
        Err(StartupRecoveryJoinError::PublicationChanged)
    );
    let older_history = history(epoch, at);
    assert_eq!(
        inspect_joined_startup_recovery(&expected, Some(&plan), Some(&older_history), Some(at)),
        Err(StartupRecoveryJoinError::ScopeMismatch)
    );
    let foreign = ClientId::new("lab.foreign").unwrap();
    let foreign_plan = plan_current_publication(
        tenant,
        &foreign,
        at,
        ScopedRecoveryRead {
            rows_at: at,
            witnesses_at: at,
            rows: [],
            unresolved: Ok([]),
        },
        at,
    )
    .unwrap();
    assert_eq!(
        inspect_joined_startup_recovery(
            &expected,
            Some(&foreign_plan),
            Some(&current_history),
            Some(at)
        ),
        Err(StartupRecoveryJoinError::ScopeMismatch)
    );
    let unbound =
        plan_scope_with_dispatch_witnesses(tenant, client, epoch, epoch, [], Ok([])).unwrap();
    assert_eq!(
        inspect_joined_startup_recovery(
            &expected,
            Some(&unbound),
            Some(&current_history),
            Some(at)
        ),
        Err(StartupRecoveryJoinError::Unavailable)
    );
}

#[test]
fn recovered_host_is_not_returned_while_one_app_approval_is_pending() {
    use mini_horizon_v2::{
        host_startup::{
            HostStartupConfig, RecoveredAppInput, RecoveredHostError, RecoveredHostInputs,
            prepare_recovered_host_for_apps,
        },
        recovery::RecoveryPublication,
        tasks::{
            NativeTaskJournal, NativeTerminalOutcome, RestoredRequestKey, TaskJournalError,
            confirm_request_history,
        },
    };
    use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};

    #[derive(Clone, Copy)]
    enum Outcome {
        BothCurrent,
        SecondUnavailable,
        FirstWithdrawn,
    }
    const TIMEOUT: Duration = Duration::from_secs(5);

    struct HeldVerifier {
        first: RegistrationView,
        second: RegistrationView,
        second_entered: Sender<()>,
        release_second: Receiver<Outcome>,
        outcome: Cell<Option<Outcome>>,
    }

    impl AppVerifier for HeldVerifier {
        fn verify(&self, evidence: &[u8], _: &Manifest) -> Result<VerifiedApp, BootstrapError> {
            match evidence {
                EVIDENCE => Ok(self.first.identity.clone()),
                OTHER_EVIDENCE => Ok(self.second.identity.clone()),
                _ => Err(BootstrapError::Denied),
            }
        }

        fn installed_registration(
            &self,
            identity: &VerifiedApp,
            _: &Manifest,
        ) -> Result<RegistrationView, BootstrapError> {
            if identity == &self.first.identity {
                if matches!(self.outcome.get(), Some(Outcome::FirstWithdrawn)) {
                    return Err(BootstrapError::Denied);
                }
                return Ok(self.first.clone());
            }
            assert_eq!(identity, &self.second.identity);
            if self.outcome.get().is_none() {
                self.second_entered.send(()).unwrap();
                self.outcome
                    .set(Some(self.release_second.recv_timeout(TIMEOUT).unwrap()));
            }
            if matches!(self.outcome.get(), Some(Outcome::SecondUnavailable)) {
                return Err(BootstrapError::AuthorityUnavailable);
            }
            Ok(self.second.clone())
        }
    }

    struct NoJournalWrites;
    impl NativeTaskJournal for NoJournalWrites {
        fn record_start(
            &self,
            _: &RestoredRequestKey,
            _: &Scope,
            _: Instant,
        ) -> Result<(), TaskJournalError> {
            panic!("preparation must not start work")
        }

        fn record_terminal(
            &self,
            _: &RestoredRequestKey,
            _: &Scope,
            _: NativeTerminalOutcome,
            _: Instant,
        ) -> Result<(), TaskJournalError> {
            panic!("preparation must not complete work")
        }
    }

    for outcome in [
        Outcome::BothCurrent,
        Outcome::SecondUnavailable,
        Outcome::FirstWithdrawn,
    ] {
        let (second_entered, entered) = channel();
        let (resume, release_second) = channel();
        let (complete, completed) = channel();
        let worker = std::thread::spawn(move || {
            let (_, first_manifest, first) = fixture();
            let mut second_manifest = first_manifest.clone();
            second_manifest.client.id = ClientId::new("lab.delayed-second").unwrap();
            let mut second = first.clone();
            second.identity.client = second_manifest.client.id.clone();
            second.manifest_fingerprint = second_manifest.fingerprint().unwrap();
            let verifier = HeldVerifier {
                first,
                second,
                second_entered,
                release_second,
                outcome: Cell::new(None),
            };
            let at = RecoveryPublication {
                building: [1; 16],
                flat: [2; 16],
                epoch: NonZeroU64::MIN,
                generation: NonZeroU64::MIN,
            };
            let history = |pin: &RegistrationView| {
                confirm_request_history(
                    (
                        &pin.identity.tenant,
                        &pin.identity.client,
                        pin.deployment_revision,
                    ),
                    at,
                    at,
                    at,
                    Ok([]),
                )
                .unwrap()
            };
            let apps = [
                RecoveredAppInput {
                    manifest: &first_manifest,
                    evidence: EVIDENCE,
                    expected: &verifier.first,
                },
                RecoveredAppInput {
                    manifest: &second_manifest,
                    evidence: OTHER_EVIDENCE,
                    expected: &verifier.second,
                },
            ];
            let config = HostStartupConfig::read(
                &b"mini-horizon-host/1\ncpu_slots=1\nmemory_bytes=4096\nstorage_bytes=8192\n"[..],
            )
            .unwrap();
            let result = prepare_recovered_host_for_apps(
                config,
                RecoveredHostInputs {
                    verifier: &verifier,
                    authority: &NoGrants,
                    journal: &NoJournalWrites,
                    task_limit: NonZeroUsize::MIN,
                },
                [history(&verifier.first), history(&verifier.second)],
                &apps,
            );
            // Report only actual return of the embedding API, never daemon readiness.
            let observation = result.map(|mut runtime| {
                for app in apps {
                    assert_eq!(
                        runtime
                            .client_for_recovered_installation(
                                app.manifest,
                                app.evidence,
                                app.expected
                            )
                            .unwrap()
                            .registration(),
                        Ok(app.expected.clone())
                    );
                }
                assert_eq!(runtime.native_usage().active_reservations, 0);
            });
            complete.send(observation).unwrap();
        });
        entered.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(completed.try_recv(), Err(TryRecvError::Empty));
        resume.send(outcome).unwrap();
        let expected = match outcome {
            Outcome::BothCurrent => Ok(()),
            Outcome::SecondUnavailable => Err(RecoveredHostError::Installation(
                BootstrapError::AuthorityUnavailable,
            )),
            Outcome::FirstWithdrawn => {
                Err(RecoveredHostError::Installation(BootstrapError::Denied))
            }
        };
        assert_eq!(completed.recv_timeout(TIMEOUT).unwrap(), expected);
        worker.join().unwrap();
        assert_eq!(completed.try_recv(), Err(TryRecvError::Disconnected));
    }
}

// In-memory publication and native observations for the SDK child only.
#[cfg(target_os = "linux")]
mod pilot_store {
    use super::*;
    use mini_horizon_v2::bootstrap::{
        InstalledPublication, InstalledReadScope, InstalledRowRead, InstalledRowState,
        NativeInstalledObservation, NativeInstalledReader, ProtectedInstalledPin,
    };
    use mini_horizon_v2::install_approval::*;
    use std::sync::Mutex;

    pub(super) struct Store {
        app: RegistrationView,
        row: Mutex<(NonZeroU64, Vec<u8>)>,
    }

    fn stamp(n: u8) -> InstalledPublication {
        InstalledPublication {
            building: [1; 16],
            rack: [n; 16],
            epoch: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        }
    }
    impl Store {
        pub(super) fn new(app: RegistrationView, end: Instant) -> Self {
            let store = Self {
                app,
                row: Mutex::new((NonZeroU64::MIN, vec![])),
            };
            assert!(matches!(
                ControllerInstalledPins::new(&store, &store)
                    .publish_image(&store, &store, &store.app, None, end),
                PublicationResult::Confirmed(_)
            ));
            store
        }
        pub(super) fn withdraw(&self) {
            let mut row = self.row.lock().unwrap();
            let retired = InstallApproval::reopen_record(&row.1, row.0, self.app.clone(), stamp(2))
                .unwrap()
                .withdraw(row.0)
                .unwrap();
            *row = (retired.controller_revision(), retired.encode_record());
        }
    }

    impl InstallationWriter for Store {
        fn verify(&self, app: &RegistrationView, end: Instant) -> Option<VerifiedDeployment> {
            (app == &self.app).then(|| VerifiedDeployment {
                registration: self.app.clone(),
                previous: None,
                floor: stamp(2),
                digest: [7; 32],
                bytes: NonZeroU64::MIN,
                observed_at: Instant::now(),
                valid_until: end,
            })
        }
        fn compare_once(
            &self,
            app: &RegistrationView,
            previous: Option<NonZeroU64>,
            record: &[u8],
            _: Instant,
        ) -> WriteReceipt {
            let mut row = self.row.lock().unwrap();
            assert!(app == &self.app && previous.is_none() && row.1.is_empty());
            row.1 = record.to_vec();
            WriteReceipt::Committed
        }
    }

    impl InstallationApprovalReadback for Store {
        fn read_committed(
            &self,
            scope: &InstalledReadScope<'_>,
        ) -> Result<CommittedApprovalRead, BootstrapError> {
            let row = self.row.lock().unwrap();
            Ok(CommittedApprovalRead {
                bytes: row.1.clone(),
                expected_revision: row.0,
                controller_publication: stamp(3),
                registration: self.app.clone(),
                floor: stamp(2),
                observed_at: Instant::now(),
                valid_until: scope.deadline,
            })
        }
    }
    impl ControllerRecoveryFloorSource for Store {
        fn read_current_floor(
            &self,
            scope: &InstalledReadScope<'_>,
        ) -> Result<ControllerRecoveryFloor, BootstrapError> {
            Ok(ControllerRecoveryFloor {
                identity: self.app.identity.clone(),
                publication: stamp(3),
                minimum_revision: NonZeroU64::MIN,
                observed_at: Instant::now(),
                valid_until: scope.deadline,
            })
        }
    }
    impl NativeInstalledReader for Store {
        fn read(
            &self,
            scope: &InstalledReadScope<'_>,
            _: &ProtectedInstalledPin,
        ) -> Result<NativeInstalledObservation, BootstrapError> {
            Ok(NativeInstalledObservation {
                row: InstalledRowRead {
                    publication: stamp(2),
                    row_revision: NonZeroU64::MIN,
                    state: InstalledRowState::Active,
                    registration: self.app.clone(),
                },
                valid_until: scope.deadline,
            })
        }
        fn recheck(
            &self,
            _: &InstalledReadScope<'_>,
            _: &ProtectedInstalledPin,
        ) -> Result<InstalledPublication, BootstrapError> {
            Ok(stamp(2))
        }
    }
}
