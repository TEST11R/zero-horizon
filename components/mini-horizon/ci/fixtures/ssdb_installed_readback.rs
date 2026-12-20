//! Disposable, file-only fixture. The byte layout and installer decisions
//! are fixtures, not a production registry schema or authenticated app.
use mini_horizon_v2::{
    bootstrap::{
        confirm_installed_row, InstalledPublication, InstalledRowRead, InstalledRowState, Manifest,
        RegistrationView, VerifiedApp,
    },
    contracts::{ClientDescriptor, ClientId, PublisherId, TenantId, Version},
};
use ssdb_storage::{commit_once, provision, Flat, FlatKey, Identity, Mutation, RequestId, Scope};
use std::{
    num::{NonZeroU32, NonZeroU64},
    path::Path,
};
use tempfile::TempDir;

const KEY: &[u8] = b"fixture/installed/fixture.tenant/fixture.app";

fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

fn registration() -> RegistrationView {
    let identity = VerifiedApp {
        tenant: TenantId::new("fixture.tenant").unwrap(),
        client: ClientId::new("fixture.app").unwrap(),
        publisher: PublisherId::new("fixture.publisher").unwrap(),
    };
    let version = Version {
        major: NonZeroU32::MIN,
        minor: 0,
        patch: 1,
    };
    let manifest = Manifest {
        client: ClientDescriptor {
            id: identity.client.clone(),
            publisher: identity.publisher.clone(),
            manifest_version: version,
        },
        requirements: Vec::new(),
    };
    RegistrationView {
        identity,
        manifest_version: version,
        manifest_fingerprint: manifest.fingerprint().unwrap(),
        deployment_revision: nz(7),
    }
}

// Closed test layout binds ship/app key plus publisher, manifest digest/version
// and deployment. This intentionally is not exported as a deployable codec.
fn fixture_body(pin: &RegistrationView, state: u8) -> Vec<u8> {
    let version = pin.manifest_version;
    let mut b = vec![state];
    for id in [
        pin.identity.tenant.as_str(),
        pin.identity.client.as_str(),
        pin.identity.publisher.as_str(),
    ] {
        b.push(u8::try_from(id.len()).unwrap());
        b.extend_from_slice(id.as_bytes());
    }
    for n in [version.major.get(), version.minor, version.patch] {
        b.extend_from_slice(&n.to_be_bytes());
    }
    b.extend_from_slice(pin.manifest_fingerprint.as_bytes());
    b.extend_from_slice(&pin.deployment_revision.get().to_be_bytes());
    b
}

fn stamp(scope: Scope, generation: u64) -> InstalledPublication {
    InstalledPublication {
        building: scope.identity.building,
        rack: scope.identity.flat,
        epoch: scope.epoch,
        generation: nz(generation),
    }
}

fn read(
    path: &Path,
    scope: Scope,
    key: &FlatKey,
    pin: &RegistrationView,
) -> Option<InstalledRowRead> {
    let flat = Flat::open_scoped(path, scope, key).unwrap();
    let app_key = format!(
        "fixture/installed/{}/{}",
        pin.identity.tenant.as_str(),
        pin.identity.client.as_str()
    );
    let row = flat.get(app_key.as_bytes()).unwrap()?;
    // Decode only the fixture's exact preapproved active/retired alternatives.
    let state = if row.value() == fixture_body(pin, 1) {
        InstalledRowState::Active
    } else if row.value() == fixture_body(pin, 2) {
        InstalledRowState::Retired
    } else {
        return None;
    };
    Some(InstalledRowRead {
        publication: stamp(scope, flat.generation()),
        row_revision: nz(row.version()),
        state,
        registration: pin.clone(),
    })
}

fn recheck(path: &Path, scope: Scope, key: &FlatKey) -> InstalledPublication {
    stamp(
        scope,
        Flat::open_scoped(path, scope, key).unwrap().generation(),
    )
}

#[test]
fn native_installed_readback_joins_exact_active_row_and_rejects_retirement_race() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("installed");
    let identity = Identity {
        building: [61; 16],
        flat: [62; 16],
    };
    let scope = Scope::initial(identity);
    let key = FlatKey::generate().unwrap(); // ephemeral fixture storage only
    provision(&path, identity, &key).unwrap();
    let pin = registration();
    let active = fixture_body(&pin, 1);
    assert_eq!(
        commit_once(
            &path,
            scope,
            &key,
            RequestId([1; 16]),
            &[Mutation::CompareAndSet {
                key: KEY,
                expected_version: None,
                value: &active
            },]
        )
        .unwrap(),
        1
    );
    let floor = recheck(&path, scope, &key);
    assert_eq!(
        confirm_installed_row(&pin, floor, read(&path, scope, &key, &pin).unwrap(), floor).unwrap(),
        pin
    );

    let mut wrong = pin.clone();
    wrong.deployment_revision = nz(8);
    assert!(read(&path, scope, &key, &wrong).is_none());
    assert!(confirm_installed_row(
        &wrong,
        floor,
        read(&path, scope, &key, &pin).unwrap(),
        floor
    )
    .is_err());
    wrong = pin.clone();
    wrong.identity.publisher = PublisherId::new("fixture.unrelated").unwrap();
    assert!(read(&path, scope, &key, &wrong).is_none());

    wrong = pin.clone();
    wrong.manifest_fingerprint = Manifest {
        client: ClientDescriptor {
            id: pin.identity.client.clone(),
            publisher: PublisherId::new("fixture.other-manifest").unwrap(),
            manifest_version: pin.manifest_version,
        },
        requirements: Vec::new(),
    }
    .fingerprint()
    .unwrap();
    assert!(read(&path, scope, &key, &wrong).is_none());
    let mut newer_floor = floor;
    newer_floor.generation = nz(2);
    assert!(confirm_installed_row(
        &pin,
        newer_floor,
        read(&path, scope, &key, &pin).unwrap(),
        floor
    )
    .is_err());
    let mut other_epoch = floor;
    other_epoch.epoch = nz(2);
    assert!(confirm_installed_row(
        &pin,
        other_epoch,
        read(&path, scope, &key, &pin).unwrap(),
        floor
    )
    .is_err());

    // Unrelated publication does not change the exact app row's version.
    assert_eq!(
        commit_once(
            &path,
            scope,
            &key,
            RequestId([2; 16]),
            &[Mutation::Put {
                key: b"fixture/installed/unrelated",
                value: b"unrelated"
            },]
        )
        .unwrap(),
        2
    );
    let before = read(&path, scope, &key, &pin).unwrap();
    assert_eq!(before.row_revision, nz(1));
    assert_eq!(before.publication.generation, nz(2));
    assert!(confirm_installed_row(&pin, floor, before, recheck(&path, scope, &key)).is_ok());

    let stale = read(&path, scope, &key, &pin).unwrap();
    let retired = fixture_body(&pin, 2);
    assert_eq!(
        commit_once(
            &path,
            scope,
            &key,
            RequestId([3; 16]),
            &[Mutation::CompareAndSet {
                key: KEY,
                expected_version: Some(stale.row_revision.get()),
                value: &retired
            },]
        )
        .unwrap(),
        3
    );
    let latest = recheck(&path, scope, &key);
    assert!(confirm_installed_row(&pin, floor, stale, latest).is_err());
    let current = read(&path, scope, &key, &pin).unwrap();
    assert_eq!(current.row_revision, nz(3));
    assert!(confirm_installed_row(&pin, floor, current, latest).is_err());
}

#[test]
fn native_installed_readback_public_adapter_denies_after_real_retirement() {
    use mini_horizon_v2::{
        bindings::{
            BindRequest, BindingError, OperationAuthority, ProviderState, ResourceScope,
            Scope as GrantScope,
        },
        bootstrap::{
            AppVerifier, BootstrapError, FreshInstalledAppVerifier, InstalledReadScope,
            NativeInstalledObservation, NativeInstalledReader, NativeInstalledRegistrationSource,
            ProtectedInstalledPin, ProtectedInstalledPins, Requirement,
        },
        contracts::{
            AppResourceId, CapabilityDescriptor, CapabilityId, OperationId, ProviderDescriptor,
            ProviderId, SupportedVersions,
        },
        host_request::CheckedAddRequest,
        host_startup::{
            inspect_joined_startup_recovery, inspect_startup_task_custody,
            StartupRecoveryJoinError, StartupRecoveryObservation, StartupTaskCustody,
        },
        local_runtime::LocalRuntime,
        native_host::{HostCapacity, NativeHost},
        recovery::{
            plan_current_publication, RecordedState, RecoveredRow, RecoveryPublication,
            ScopedRecoveryRead, TaskKey,
        },
        tasks::{
            confirm_request_history, CheckedAdd, NativeTaskJournal, NativeTerminalOutcome,
            RequestHistoryError, RestoredRequestKey, Start, TaskError, TaskJournalError, TaskState,
            Ticket,
        },
    };
    use ssdb_storage::{export_backup, restore_backup, BackupKey, RestoreSource, RestoreTarget};
    use std::{
        cell::Cell,
        num::NonZeroUsize,
        time::{Duration, Instant},
    };

    struct FixturePins {
        expected: [RegistrationView; 2],
        floor: InstalledPublication,
        cutoff: Cell<Instant>,
    }
    impl ProtectedInstalledPins for FixturePins {
        fn lookup(
            &self,
            requested: &InstalledReadScope<'_>,
        ) -> Result<ProtectedInstalledPin, BootstrapError> {
            Ok(ProtectedInstalledPin {
                registration: self
                    .expected
                    .iter()
                    .find(|pin| &pin.identity == requested.identity)
                    .cloned()
                    .ok_or(BootstrapError::Denied)?,
                floor: self.floor,
                valid_until: self.cutoff.get(),
            })
        }
    }

    struct FileReader<'a> {
        path: &'a Path,
        scope: Scope,
        key: &'a FlatKey,
        reads: Cell<usize>,
        fences: Cell<usize>,
        cutoff: Cell<Instant>,
    }
    impl NativeInstalledReader for FileReader<'_> {
        fn read(
            &self,
            _: &InstalledReadScope<'_>,
            pin: &ProtectedInstalledPin,
        ) -> Result<NativeInstalledObservation, BootstrapError> {
            self.reads.set(self.reads.get() + 1);
            Ok(NativeInstalledObservation {
                row: read(self.path, self.scope, self.key, &pin.registration)
                    .ok_or(BootstrapError::Denied)?,
                valid_until: self.cutoff.get(),
            })
        }

        fn recheck(
            &self,
            _: &InstalledReadScope<'_>,
            _: &ProtectedInstalledPin,
        ) -> Result<InstalledPublication, BootstrapError> {
            self.fences.set(self.fences.get() + 1);
            Ok(recheck(self.path, self.scope, self.key))
        }
    }
    struct FixtureProof([VerifiedApp; 2]);
    impl AppVerifier for FixtureProof {
        fn verify(&self, evidence: &[u8], _: &Manifest) -> Result<VerifiedApp, BootstrapError> {
            match evidence {
                MARKER => Ok(self.0[0].clone()),
                OTHER_MARKER => Ok(self.0[1].clone()),
                _ => Err(BootstrapError::Denied),
            }
        }
        fn installed_registration(
            &self,
            _: &VerifiedApp,
            _: &Manifest,
        ) -> Result<RegistrationView, BootstrapError> {
            panic!("the independent native source must be used")
        }
    }
    struct ScopedGrant {
        scope: [GrantScope; 2],
        uses: Cell<usize>,
    }
    impl OperationAuthority for ScopedGrant {
        fn grant_revision(&self, _: &GrantScope) -> Result<NonZeroU64, BindingError> {
            panic!("a scoped fixture must not use app-wide authority")
        }

        fn resource_grant_revision(
            &self,
            requested: &GrantScope,
        ) -> Result<NonZeroU64, BindingError> {
            if !self.scope.contains(requested) {
                return Err(BindingError::Denied);
            }
            self.uses.set(self.uses.get() + 1);
            Ok(nz(5))
        }
    }
    const MARKER: &[u8] = b"fixed fixture marker";
    const OTHER_MARKER: &[u8] = b"independent fixture marker";
    const OTHER_KEY: &[u8] = b"fixture/installed/fixture.tenant/fixture.other";

    let directory = TempDir::new().unwrap();
    let path = directory.path().join("installed-adapter");
    let identity = Identity {
        building: [71; 16],
        flat: [72; 16],
    };
    let scope = Scope::initial(identity);
    let key = FlatKey::generate().unwrap();
    provision(&path, identity, &key).unwrap();
    let mut pin = registration();
    let capability = CapabilityId::new("arcum.host.arithmetic").unwrap();
    let operation = OperationId::new("checked-add").unwrap();
    let provider = ProviderId::new("arcum.host.native").unwrap();
    let versions = SupportedVersions::new(NonZeroU32::MIN, 0, 0).unwrap();
    let target = ResourceScope {
        id: AppResourceId::new("fixture.counter").unwrap(),
        generation: nz(3),
    };
    let manifest = Manifest {
        client: ClientDescriptor {
            id: pin.identity.client.clone(),
            publisher: pin.identity.publisher.clone(),
            manifest_version: pin.manifest_version,
        },
        requirements: vec![Requirement {
            capability: capability.clone(),
            versions,
            required: true,
            operations: [operation.clone()].into(),
        }],
    };
    pin.manifest_fingerprint = manifest.fingerprint().unwrap();
    let mut other_manifest = manifest.clone();
    other_manifest.client.id = ClientId::new("fixture.other").unwrap();
    let mut other_pin = pin.clone();
    other_pin.identity.client = other_manifest.client.id.clone();
    other_pin.manifest_fingerprint = other_manifest.fingerprint().unwrap();
    // A disposable fixture record, not a product history schema. The
    // embedding reads a known consumed key before constructing a new queue.
    let history_key = b"fixture/retained/primary-app-request";
    let mut history_bytes = [0u8; 16];
    history_bytes[..8].copy_from_slice(&pin.deployment_revision.get().to_be_bytes());
    history_bytes[8..].copy_from_slice(&4u64.to_be_bytes());
    assert_eq!(
        commit_once(
            &path,
            scope,
            &key,
            RequestId([11; 16]),
            &[
                Mutation::CompareAndSet {
                    key: KEY,
                    expected_version: None,
                    value: &fixture_body(&pin, 1),
                },
                Mutation::CompareAndSet {
                    key: OTHER_KEY,
                    expected_version: None,
                    value: &fixture_body(&other_pin, 1),
                },
                Mutation::CompareAndSet {
                    key: history_key,
                    expected_version: None,
                    value: &history_bytes,
                },
            ],
        )
        .unwrap(),
        1
    );
    let future = || Instant::now() + Duration::from_secs(60);
    let pins = FixturePins {
        expected: [pin.clone(), other_pin.clone()],
        floor: recheck(&path, scope, &key),
        cutoff: Cell::new(future()),
    };
    let reader = FileReader {
        path: &path,
        scope,
        key: &key,
        reads: Cell::new(0),
        fences: Cell::new(0),
        cutoff: Cell::new(future()),
    };
    let proof = FixtureProof([pin.identity.clone(), other_pin.identity.clone()]);
    let installed = NativeInstalledRegistrationSource::new(&pins, &reader);
    let verifier = FreshInstalledAppVerifier::new(&proof, &installed);
    let planned_scope = |pin: &RegistrationView| GrantScope {
        tenant: pin.identity.tenant.clone(),
        client: pin.identity.client.clone(),
        capability: capability.clone(),
        provider: provider.clone(),
        contract: manifest.client.manifest_version,
        operation: operation.clone(),
        provider_generation: nz(2),
        resource: Some(target.clone()),
    };
    let grants = ScopedGrant {
        scope: [planned_scope(&pin), planned_scope(&other_pin)],
        uses: Cell::new(0),
    };
    let publication = |read: InstalledPublication| RecoveryPublication {
        building: read.building,
        flat: read.rack,
        epoch: read.epoch,
        generation: read.generation,
    };
    let (history_at, saved_request) = {
        let storage = Flat::open_scoped(&path, scope, &key).unwrap();
        let history_at = publication(stamp(scope, storage.generation()));
        let saved = storage.get(history_key).unwrap().unwrap();
        assert_eq!(saved.version(), 1);
        let bytes: [u8; 16] = saved.value().try_into().unwrap();
        (
            history_at,
            RestoredRequestKey {
                tenant: pin.identity.tenant.clone(),
                client: pin.identity.client.clone(),
                deployment_revision: nz(u64::from_be_bytes(bytes[..8].try_into().unwrap())),
                request: nz(u64::from_be_bytes(bytes[8..].try_into().unwrap())),
            },
        )
    };
    assert_eq!(saved_request.deployment_revision, pin.deployment_revision);
    let old_request = saved_request.request;
    let checked_history = confirm_request_history(
        (
            &pin.identity.tenant,
            &pin.identity.client,
            pin.deployment_revision,
        ),
        publication(pins.floor),
        history_at,
        publication(recheck(&path, scope, &key)),
        Ok([saved_request]),
    )
    .unwrap();
    struct FixtureJournal<'a> {
        path: &'a Path,
        scope: Scope,
        key: &'a FlatKey,
        writes: Cell<u8>,
        completed: Cell<u8>,
    }
    impl NativeTaskJournal for FixtureJournal<'_> {
        fn record_start(
            &self,
            request: &RestoredRequestKey,
            operation: &GrantScope,
            deadline: Instant,
        ) -> Result<(), TaskJournalError> {
            assert_eq!(operation.client, request.client);
            assert_eq!(operation.tenant, request.tenant);
            assert_eq!(operation.operation.as_str(), "checked-add");
            if Instant::now() >= deadline {
                return Err(TaskJournalError::Unconfirmed);
            }
            let row = format!(
                "fixture/start/{}/{}/{}/{}",
                request.tenant.as_str(),
                request.client.as_str(),
                request.deployment_revision,
                request.request,
            );
            let id = 100 + self.writes.get();
            let change = [Mutation::CompareAndSet {
                key: row.as_bytes(),
                expected_version: None,
                value: b"fixture-start-intent",
            }];
            commit_once(
                self.path,
                self.scope,
                self.key,
                RequestId([id; 16]),
                &change,
            )
            .map_err(|_| TaskJournalError::Unconfirmed)?;
            self.writes.set(self.writes.get() + 1);
            Ok(())
        }

        fn record_terminal(
            &self,
            request: &RestoredRequestKey,
            operation: &GrantScope,
            outcome: NativeTerminalOutcome,
            deadline: Instant,
        ) -> Result<(), TaskJournalError> {
            assert_eq!(operation.client, request.client);
            assert_eq!(operation.tenant, request.tenant);
            assert_eq!(outcome, NativeTerminalOutcome::Completed);
            if Instant::now() >= deadline {
                return Err(TaskJournalError::Unconfirmed);
            }
            let row = format!(
                "fixture/start/{}/{}/{}/{}",
                request.tenant.as_str(),
                request.client.as_str(),
                request.deployment_revision,
                request.request,
            );
            let (generation, expected) = {
                let flat = Flat::open_scoped(self.path, self.scope, self.key).unwrap();
                let saved = flat.get(row.as_bytes()).unwrap().unwrap();
                assert_eq!(saved.value(), b"fixture-start-intent");
                (flat.generation(), saved.version())
            };
            let id = 110 + self.completed.get();
            ssdb_storage::commit_once_at_generation(
                self.path,
                self.scope.into(),
                self.key,
                RequestId([id; 16]),
                generation,
                &[Mutation::CompareAndSet {
                    key: row.as_bytes(),
                    expected_version: Some(expected),
                    value: b"fixture-terminal-marker",
                }],
            )
            .map_err(|_| TaskJournalError::Unconfirmed)?;
            self.completed.set(self.completed.get() + 1);
            Ok(())
        }
    }
    let journal = FixtureJournal {
        path: &path,
        scope,
        key: &key,
        writes: Cell::new(0),
        completed: Cell::new(0),
    };
    let mut runtime = LocalRuntime::with_recovered_task_journal(
        &verifier,
        &grants,
        NativeHost::new(HostCapacity::detect(), NonZeroUsize::MIN),
        NonZeroUsize::new(8).unwrap(),
        [checked_history],
        &journal,
    )
    .unwrap();
    let tenant = &pin.identity.tenant;
    let configure = |runtime: &mut LocalRuntime<'_>| {
        let (catalogue, bindings) = runtime.configure();
        catalogue
            .register_capability(
                tenant,
                CapabilityDescriptor {
                    id: capability.clone(),
                    contract_version: manifest.client.manifest_version,
                    dependencies: Default::default(),
                },
            )
            .unwrap();
        catalogue
            .register_provider(
                tenant,
                ProviderDescriptor {
                    id: provider.clone(),
                    implementation_version: manifest.client.manifest_version,
                    capability: capability.clone(),
                    supports: versions.clone(),
                },
            )
            .unwrap();
        bindings
            .register(tenant, &provider, [operation.clone()].into())
            .unwrap();
        bindings
            .observe(tenant, &provider, NonZeroU64::MIN, true, true)
            .unwrap();
        assert_eq!(
            bindings
                .transition(tenant, &provider, NonZeroU64::MIN, ProviderState::Enabled)
                .unwrap(),
            nz(2)
        );
        bindings
            .require_resource(tenant, &capability, &operation)
            .unwrap();
    };
    configure(&mut runtime);
    assert_eq!(
        runtime
            .attach_installed_client(MARKER, manifest.clone(), &pin)
            .unwrap(),
        pin
    );
    assert_eq!((reader.reads.get(), reader.fences.get()), (1, 1));

    pins.cutoff.set(Instant::now());
    assert!(matches!(
        runtime.client_for_pinned_deployment(&manifest, MARKER, &pin),
        Err(BootstrapError::Denied)
    ));
    assert_eq!((reader.reads.get(), reader.fences.get()), (1, 1));
    pins.cutoff.set(future());
    reader.cutoff.set(Instant::now());
    assert!(matches!(
        runtime.client_for_pinned_deployment(&manifest, MARKER, &pin),
        Err(BootstrapError::Denied)
    ));
    assert_eq!((reader.reads.get(), reader.fences.get()), (2, 1));
    reader.cutoff.set(future());
    assert!(runtime
        .client_for_pinned_deployment(&manifest, MARKER, &pin)
        .is_ok());
    assert_eq!((reader.reads.get(), reader.fences.get()), (3, 2));

    assert_eq!(grants.uses.get(), 0, "registration is not a grant");
    runtime
        .attach_installed_client(OTHER_MARKER, other_manifest.clone(), &other_pin)
        .unwrap();
    {
        let mut client = runtime.client(&manifest, MARKER).unwrap();
        let handle = client
            .bind_resource(
                BindRequest {
                    capability: &capability,
                    operation: &operation,
                },
                target.clone(),
            )
            .unwrap();
        assert!(matches!(
            client.submit_for_resource(
                &target,
                handle,
                old_request,
                CheckedAdd { left: 4, right: 40 },
                Instant::now() + Duration::from_secs(30),
            ),
            Err(TaskError::Conflict)
        ));
    }
    assert_eq!(runtime.native_usage().active_reservations, 0);
    let submit =
        |runtime: &mut LocalRuntime<'_>, manifest: &Manifest, marker: &[u8], request| -> Ticket {
            let mut client = runtime.client(manifest, marker).unwrap();
            let handle = client
                .bind_resource(
                    BindRequest {
                        capability: &capability,
                        operation: &operation,
                    },
                    target.clone(),
                )
                .unwrap();
            client
                .submit_for_resource(
                    &target,
                    handle,
                    nz(request),
                    CheckedAdd {
                        left: request,
                        right: 40,
                    },
                    Instant::now() + Duration::from_secs(30),
                )
                .unwrap()
        };
    let complete =
        |runtime: &mut LocalRuntime<'_>, manifest: &Manifest, marker: &[u8], ticket: &Ticket| {
            let Start::Started(attempt) = runtime
                .start_native_for_resource(manifest, marker, &target, ticket)
                .unwrap()
            else {
                panic!("expected exactly one in-process attempt");
            };
            assert_eq!(
                runtime.finish_native_for_resource(manifest, marker, &target, &attempt),
                Ok(TaskState::Completed)
            );
            let result = runtime
                .client(manifest, marker)
                .unwrap()
                .snapshot_for_resource(&target, ticket)
                .unwrap();
            assert_eq!(result.state, TaskState::Completed);
            assert!(matches!(
                runtime.start_native_for_resource(manifest, marker, &target, ticket),
                Ok(Start::Unchanged(TaskState::Completed))
            ));
            result.result
        };
    assert_eq!(journal.writes.get(), 0);
    let first = submit(&mut runtime, &manifest, MARKER, 2);
    assert_eq!(complete(&mut runtime, &manifest, MARKER, &first), Some(42));
    assert_eq!(journal.writes.get(), 1);
    let queued = submit(&mut runtime, &manifest, MARKER, 3);
    let independent = submit(&mut runtime, &other_manifest, OTHER_MARKER, 4);
    // A handle may already exist when the native record is retired. Drop
    // the borrow only after proving this caller's queued state before it.
    assert_eq!(
        runtime
            .client(&manifest, MARKER)
            .unwrap()
            .snapshot_for_resource(&target, &queued)
            .unwrap()
            .state,
        TaskState::Queued
    );
    let denied = TaskError::Binding(BindingError::Client(BootstrapError::Denied));
    let (reads_before, fences_before, grants_before) = {
        let mut stale_client = runtime.client(&manifest, MARKER).unwrap();
        let before = (reader.reads.get(), reader.fences.get(), grants.uses.get());
        assert_eq!(
            commit_once(
                &path,
                scope,
                &key,
                RequestId([12; 16]),
                &[Mutation::CompareAndSet {
                    key: KEY,
                    expected_version: Some(1),
                    value: &fixture_body(&pin, 2)
                }],
            )
            .unwrap(),
            4
        );
        assert_eq!(
            stale_client.snapshot_for_resource(&target, &first),
            Err(denied)
        );
        assert_eq!(
            stale_client.snapshot_for_resource(&target, &queued),
            Err(denied)
        );
        before
    };
    assert!(matches!(
        runtime.client_for_pinned_deployment(&manifest, MARKER, &pin),
        Err(BootstrapError::Denied)
    ));
    assert!(matches!(
        runtime.start_native_for_resource(&manifest, MARKER, &target, &queued),
        Err(err) if err == denied
    ));
    assert!(matches!(
        runtime.start_native_for_resource(&manifest, MARKER, &target, &first),
        Err(err) if err == denied
    ));
    assert_eq!(reader.reads.get() - reads_before, 5);
    assert_eq!(reader.fences.get() - fences_before, 5);
    assert_eq!(
        grants.uses.get(),
        grants_before,
        "retired app cannot reach its grant"
    );
    assert_eq!(runtime.native_usage().active_reservations, 0);

    assert_eq!(
        complete(&mut runtime, &other_manifest, OTHER_MARKER, &independent),
        Some(44)
    );
    assert_eq!(runtime.native_usage().active_reservations, 0);
    assert_eq!(journal.writes.get(), 2);
    assert_eq!(journal.completed.get(), 2);
    // Leave one independently authorized request at durable start before
    // the runtime is discarded. An intent without an outcome is not retryable.
    let pending = submit(&mut runtime, &other_manifest, OTHER_MARKER, 5);
    assert!(matches!(
        runtime.start_native_for_resource(&other_manifest, OTHER_MARKER, &target, &pending),
        Ok(Start::Started(_))
    ));
    assert_eq!(journal.writes.get(), 3);
    assert_eq!(journal.completed.get(), 2);
    drop(runtime);

    // The fixture knows the complete journal for the second app: two rows.
    // Confirm them from one reopened scoped file publication.
    let requests = [4, 5].map(|request| RestoredRequestKey {
        tenant: other_pin.identity.tenant.clone(),
        client: other_pin.identity.client.clone(),
        deployment_revision: other_pin.deployment_revision,
        request: nz(request),
    });
    let (history_at, rows) = {
        let flat = Flat::open_scoped(&path, scope, &key).unwrap();
        let mut rows = Vec::new();
        for (request, stage, state) in [
            (
                &requests[0],
                b"fixture-terminal-marker".as_slice(),
                RecordedState::Terminal,
            ),
            // A start intent cannot distinguish a still-reserved attempt from
            // one that went further. Retain it as an uncertain outcome.
            (
                &requests[1],
                b"fixture-start-intent".as_slice(),
                RecordedState::Reserved,
            ),
        ] {
            let row = format!(
                "fixture/start/{}/{}/{}/{}",
                request.tenant.as_str(),
                request.client.as_str(),
                request.deployment_revision,
                request.request,
            );
            let saved = flat.get(row.as_bytes()).unwrap().unwrap();
            assert_eq!(saved.value(), stage);
            rows.push(RecoveredRow {
                key: TaskKey {
                    tenant: request.tenant.clone(),
                    client: request.client.clone(),
                    task: request.request,
                },
                row_revision: nz(saved.version()),
                // This disposable fixture only creates first attempts; it
                // is not an adapter for a production task/attempt schema.
                last_attempt: NonZeroU64::MIN,
                state,
            });
        }
        (publication(stamp(scope, flat.generation())), rows)
    };
    let observed = publication(recheck(&path, scope, &key));
    let backup_key = BackupKey::generate().unwrap();
    let mut before_fresh_request = Vec::new();
    export_backup(
        RestoreSource {
            path: &path,
            scope,
            generation: observed.generation.get(),
            key: &key,
        },
        &backup_key,
        &mut before_fresh_request,
    )
    .unwrap();
    let confirm_history = || {
        confirm_request_history(
            (
                &other_pin.identity.tenant,
                &other_pin.identity.client,
                other_pin.deployment_revision,
            ),
            publication(pins.floor),
            history_at,
            observed,
            Ok(requests.clone()),
        )
        .unwrap()
    };
    let history = confirm_history();
    let plan = plan_current_publication(
        &other_pin.identity.tenant,
        &other_pin.identity.client,
        publication(pins.floor),
        ScopedRecoveryRead {
            rows_at: history_at,
            rows,
            witnesses_at: history_at,
            // This fixture uses only the local native journal.
            unresolved: Ok([]),
        },
        observed,
    )
    .unwrap();
    assert_eq!(
        inspect_joined_startup_recovery(&other_pin, Some(&plan), Some(&history), Some(observed)),
        Ok(StartupRecoveryObservation::CustodyPending {
            orphaned_tasks: 0,
            uncertain_rows: 1,
            queued_without_fence: 0,
            terminal_rows_to_retain: 1,
        })
    );
    let custody_key = |task| TaskKey {
        tenant: other_pin.identity.tenant.clone(),
        client: other_pin.identity.client.clone(),
        task: nz(task),
    };
    let custody = |task: &TaskKey, current| {
        inspect_startup_task_custody(&other_pin, task, Some(&plan), Some(&history), Some(current))
    };
    assert_eq!(
        custody(&custody_key(4), observed),
        Ok(StartupTaskCustody::TerminalRetained)
    );
    assert_eq!(
        custody(&custody_key(5), observed),
        Ok(StartupTaskCustody::OutcomeUnresolved)
    );
    assert_eq!(
        custody(&custody_key(6), observed),
        Ok(StartupTaskCustody::NotObserved)
    );
    let foreign = TaskKey {
        client: pin.identity.client.clone(),
        ..custody_key(5)
    };
    assert_eq!(
        custody(&foreign, observed),
        Err(StartupRecoveryJoinError::ScopeMismatch)
    );
    let mut restarted = LocalRuntime::with_recovered_task_journal(
        &verifier,
        &grants,
        NativeHost::new(HostCapacity::detect(), NonZeroUsize::MIN),
        NonZeroUsize::new(8).unwrap(),
        [confirm_history()],
        &journal,
    )
    .unwrap();
    configure(&mut restarted);
    restarted
        .attach_installed_client(OTHER_MARKER, other_manifest.clone(), &other_pin)
        .unwrap();
    let submit = |runtime: &mut LocalRuntime<'_>,
                  expected: &RegistrationView,
                  request: u64|
     -> Result<Ticket, TaskError> {
        // The harness chooses the fixture executable independently of its
        // stdout. The command output supplies request data, not identity.
        let binary = std::env::var_os("V2_CHECKED_ADD_CLIENT_FIXTURE")
            .expect("runner must provide the compiled client fixture");
        let output = std::process::Command::new(binary)
            .env_clear()
            .args([request.to_string(), request.to_string(), "40".into()])
            .output()
            .expect("start separate SDK fixture process");
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let deadline = Instant::now() + Duration::from_secs(30);
        #[cfg(target_os = "linux")]
        {
            use mini_horizon_v2::{
                host_request::linux_peer::{
                    submit_pilot_request, PilotSubmissionError, RecoveredPilotTarget,
                },
                host_startup::RecoveredAppInput,
                native_host::connected_peer::ExpectedPeer,
            };
            use std::{io::Write, net::Shutdown, num::NonZeroU32, os::unix::net::UnixStream};
            let nonzero_id = |name| {
                std::env::var(name)
                    .expect("file fixture runner supplies effective relay identity")
                    .parse::<u32>()
                    .map(NonZeroU32::new)
                    .unwrap()
            };
            if let (Some(uid), Some(gid)) = (
                nonzero_id("V2_FILE_FIXTURE_UID"),
                nonzero_id("V2_FILE_FIXTURE_GID"),
            ) {
                // Exercise the bounded socket input without a listener. The
                // peer is this trusted relay, not the child who produced bytes.
                let (receive, mut relay) = UnixStream::pair().unwrap();
                relay.write_all(&output.stdout).unwrap();
                relay.shutdown(Shutdown::Write).unwrap();
                let peer = ExpectedPeer {
                    pid: NonZeroU32::new(std::process::id()).unwrap(),
                    uid,
                    gid,
                };
                let outcome = submit_pilot_request(
                    runtime,
                    receive,
                    peer,
                    RecoveredPilotTarget {
                        app: RecoveredAppInput {
                            manifest: &other_manifest,
                            evidence: OTHER_MARKER,
                            expected,
                        },
                        resource: &target,
                        deadline,
                    },
                );
                return match outcome {
                    Ok(ticket) => Ok(ticket),
                    Err(PilotSubmissionError::Task(error)) => Err(error),
                    Err(error) => panic!("unexpected local relay refusal: {error:?}"),
                };
            }
        }
        runtime.submit_recovered_checked_add(
            &other_manifest,
            OTHER_MARKER,
            expected,
            CheckedAddRequest::decode(&output.stdout)
                .unwrap()
                .with_host_scope(&target, deadline),
        )
    };
    for request in [4, 5] {
        assert!(matches!(
            submit(&mut restarted, &other_pin, request),
            Err(TaskError::Conflict)
        ));
    }
    assert!(matches!(
        submit(&mut restarted, &pin, 6),
        Err(TaskError::Binding(BindingError::Client(
            BootstrapError::Denied
        )))
    ));
    let fresh = submit(&mut restarted, &other_pin, 6).unwrap();
    assert_eq!(journal.writes.get(), 3);
    assert_eq!(journal.completed.get(), 2);
    let result = restarted
        .drive_recovered_installed_task(&other_manifest, OTHER_MARKER, &other_pin, &target, &fresh)
        .unwrap();
    assert_eq!(result.state, TaskState::Completed);
    assert_eq!(result.result, Some(46));
    let durable_at = publication(recheck(&path, scope, &key));
    assert_eq!(journal.writes.get(), 4);
    assert_eq!(journal.completed.get(), 3);
    // This is a fixture delivery attempt, not a new product response format.
    // The client has gone away after completion but before receiving its reply.
    #[cfg(unix)]
    {
        use std::io::{ErrorKind, Write};
        use std::os::unix::net::UnixStream;
        let (mut delivery, disconnected_client) = UnixStream::pair().unwrap();
        drop(disconnected_client);
        let reply = mini_horizon_v2::host_request::CheckedAddReply {
            request_id: nz(6),
            value: result.result.unwrap(),
        };
        let error = delivery.write_all(&reply.encode()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    }

    // A still-authorized app can read its held ticket in this same runtime
    // without re-dispatch. A foreign app cannot use that ticket. Expiry must
    // also block the original app until the authority issues a fresh scope.
    let status = restarted
        .client_for_recovered_installation(&other_manifest, OTHER_MARKER, &other_pin)
        .unwrap()
        .snapshot_for_resource(&target, &fresh)
        .unwrap();
    assert_eq!(status.state, TaskState::Completed);
    assert_eq!(status.result, Some(46));
    #[cfg(unix)]
    {
        use mini_horizon_v2::host_request::{
            CheckedAddReply, HostReplyError, CHECKED_ADD_REPLY_BYTES,
        };
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        let reply = CheckedAddReply {
            request_id: nz(6),
            value: status.result.unwrap(),
        };
        let (mut delivery, mut caller) = UnixStream::pair().unwrap();
        delivery.write_all(&reply.encode()).unwrap();
        drop(delivery);
        let mut bytes = [0u8; CHECKED_ADD_REPLY_BYTES];
        caller.read_exact(&mut bytes).unwrap();
        assert_eq!(caller.read(&mut [0]).unwrap(), 0);
        assert_eq!(CheckedAddReply::decode(&bytes, nz(6)), Ok(reply));
        assert_eq!(
            CheckedAddReply::decode(&bytes, nz(7)),
            Err(HostReplyError::WrongRequest)
        );
    }

    assert!(restarted
        .client_for_recovered_installation(&manifest, MARKER, &pin)
        .is_err());
    pins.cutoff.set(Instant::now());
    assert!(restarted
        .client_for_recovered_installation(&other_manifest, OTHER_MARKER, &other_pin)
        .is_err());
    pins.cutoff.set(future());
    assert_eq!(journal.writes.get(), 4);
    assert_eq!(journal.completed.get(), 3);
    assert_eq!(publication(recheck(&path, scope, &key)), durable_at);
    drop(restarted);
    let row_key = |request: u64| {
        format!(
            "fixture/start/{}/{}/{}/{}",
            other_pin.identity.tenant.as_str(),
            other_pin.identity.client.as_str(),
            other_pin.deployment_revision,
            request,
        )
    };
    let current = {
        let flat = Flat::open_scoped(&path, scope, &key).unwrap();
        for (request, marker) in [
            (5, b"fixture-start-intent".as_slice()),
            (6, b"fixture-terminal-marker".as_slice()),
        ] {
            let key = row_key(request);
            assert_eq!(flat.get(key.as_bytes()).unwrap().unwrap().value(), marker);
        }
        publication(stamp(scope, flat.generation()))
    };
    assert!(current.generation > observed.generation);
    assert_eq!(
        custody(&custody_key(5), current),
        Err(StartupRecoveryJoinError::PublicationChanged)
    );

    assert_eq!(
        inspect_joined_startup_recovery(&other_pin, Some(&plan), Some(&history), Some(current)),
        Err(StartupRecoveryJoinError::PublicationChanged)
    );

    // Restore only to a different disposable destination. A valid older
    // backup does not contain the new terminal marker and cannot replace
    // independently retained current authority.
    let stale = directory.path().join("restore-before-fresh-request");
    let stale_key = FlatKey::generate().unwrap();
    let stale_scope = Scope {
        epoch: nz(scope.epoch.get() + 1),
        ..scope
    };
    restore_backup(
        std::io::Cursor::new(before_fresh_request),
        scope,
        observed.generation.get(),
        &key,
        &backup_key,
        RestoreTarget {
            path: &stale,
            epoch: stale_scope.epoch,
            key: &stale_key,
        },
    )
    .unwrap();
    let stale_at = {
        let restored = Flat::open_scoped(&stale, stale_scope, &stale_key).unwrap();
        assert!(restored.get(row_key(6).as_bytes()).unwrap().is_none());
        assert_eq!(
            restored
                .get(row_key(5).as_bytes())
                .unwrap()
                .unwrap()
                .value(),
            b"fixture-start-intent"
        );
        publication(stamp(stale_scope, restored.generation()))
    };
    assert!(matches!(
        confirm_request_history(
            (
                &other_pin.identity.tenant,
                &other_pin.identity.client,
                other_pin.deployment_revision
            ),
            current,
            stale_at,
            stale_at,
            Ok(requests.clone()),
        ),
        Err(RequestHistoryError::ScopeMismatch)
    ));

    // Recover again using the present journal, including its new terminal
    // marker, and refuse a second submission through the bounded local path.
    let present = {
        let live = Flat::open_scoped(&path, scope, &key).unwrap();
        let mut present = requests.to_vec();
        let marker = row_key(6);
        assert_eq!(
            live.get(marker.as_bytes()).unwrap().unwrap().value(),
            b"fixture-terminal-marker"
        );
        assert_eq!(publication(stamp(scope, live.generation())), current);
        present.push(RestoredRequestKey {
            request: nz(6),
            ..requests[0].clone()
        });
        present
    };
    let present = confirm_request_history(
        (
            &other_pin.identity.tenant,
            &other_pin.identity.client,
            other_pin.deployment_revision,
        ),
        current,
        current,
        publication(recheck(&path, scope, &key)),
        Ok(present),
    )
    .unwrap();
    let mut reopened = LocalRuntime::with_recovered_task_journal(
        &verifier,
        &grants,
        NativeHost::new(HostCapacity::detect(), NonZeroUsize::MIN),
        NonZeroUsize::new(8).unwrap(),
        [present],
        &journal,
    )
    .unwrap();
    configure(&mut reopened);
    reopened
        .attach_recovered_installation(OTHER_MARKER, other_manifest.clone(), &other_pin)
        .unwrap();
    assert!(matches!(
        submit(&mut reopened, &other_pin, 6),
        Err(TaskError::Conflict)
    ));
    assert_eq!(journal.writes.get(), 4);
    assert_eq!(journal.completed.get(), 3);

    let assert_old_ticket_missing = |runtime: &mut LocalRuntime<'_>| {
        let mut client = runtime
            .client_for_recovered_installation(&other_manifest, OTHER_MARKER, &other_pin)
            .unwrap();
        assert_eq!(
            client.snapshot_for_resource(&target, &fresh),
            Err(TaskError::Missing)
        );
        assert!(client
            .progress_since_for_resource(&target, &fresh, 0)
            .is_err());
    };
    assert_old_ticket_missing(&mut reopened);
    assert_eq!(publication(recheck(&path, scope, &key)), current);

    // The reconstructed runtime has durable completion markers, not result
    // bytes from the old process. A genuinely new request can still run.
    #[cfg(target_os = "linux")]
    let connected_result = {
        use mini_horizon_v2::{
            host_request::{
                linux_client::send_checked_add,
                linux_peer::{admit_pilot_reply, RecoveredPilotTarget},
            },
            host_startup::RecoveredAppInput,
            native_host::connected_peer::ExpectedPeer,
        };
        use std::{num::NonZeroU32, os::unix::net::UnixStream};
        let nonroot_id = |name| NonZeroU32::new(std::env::var(name).unwrap().parse().unwrap());
        if let (Some(uid), Some(gid)) = (
            nonroot_id("V2_FILE_FIXTURE_UID"),
            nonroot_id("V2_FILE_FIXTURE_GID"),
        ) {
            let peer = || ExpectedPeer {
                pid: NonZeroU32::new(std::process::id()).unwrap(),
                uid,
                gid,
            };
            let (server, sdk) = UnixStream::pair().unwrap();
            let request = CheckedAddRequest {
                request_id: nz(7),
                operands: CheckedAdd { left: 7, right: 40 },
            };
            let deadline = Instant::now() + Duration::from_secs(5);
            let caller = send_checked_add(sdk, peer(), request, deadline).unwrap();
            let pending = admit_pilot_reply(
                &mut reopened,
                server,
                peer(),
                RecoveredPilotTarget {
                    app: RecoveredAppInput {
                        manifest: &other_manifest,
                        evidence: OTHER_MARKER,
                        expected: &other_pin,
                    },
                    resource: &target,
                    deadline,
                },
            )
            .unwrap();
            assert_eq!(journal.writes.get(), 4);
            assert_eq!(journal.completed.get(), 3);
            pending.complete_and_reply(&mut reopened).unwrap();
            let flat = Flat::open_scoped(&path, scope, &key).unwrap();
            assert_eq!(
                flat.get(row_key(7).as_bytes()).unwrap().unwrap().value(),
                b"fixture-terminal-marker"
            );
            assert!(publication(stamp(scope, flat.generation())).generation > current.generation);
            drop(flat);
            Some(caller.receive().unwrap().value)
        } else {
            None
        }
    };
    #[cfg(not(target_os = "linux"))]
    let connected_result: Option<u64> = None;
    let new_result = connected_result.unwrap_or_else(|| {
        let new_request = submit(&mut reopened, &other_pin, 7).unwrap();
        reopened
            .drive_recovered_installed_task(
                &other_manifest,
                OTHER_MARKER,
                &other_pin,
                &target,
                &new_request,
            )
            .unwrap()
            .result
            .unwrap()
    });
    assert_eq!(new_result, 47);
    let after_new = publication(recheck(&path, scope, &key));
    // Even with a fresh completed task in the same app and resource,
    // the old ticket may not resolve against this runtime's task table.
    assert_old_ticket_missing(&mut reopened);
    assert_eq!(publication(recheck(&path, scope, &key)), after_new);
    assert_eq!(journal.writes.get(), 5);
    assert_eq!(journal.completed.get(), 4);

    // Use the reusable journal behind the same recovered host and installed
    // client, without the handcrafted marker history or compatibility shim.
    let journal_path = directory.path().join("native-runtime-journal");
    let journal_id = Identity {
        building: [91; 16],
        flat: [93; 16],
    };
    let journal_scope = Scope::initial(journal_id);
    let journal_key = FlatKey::generate().unwrap();
    provision(&journal_path, journal_id, &journal_key).unwrap();
    commit_once(
        &journal_path,
        journal_scope,
        &journal_key,
        RequestId([21; 16]),
        &[Mutation::CompareAndSet {
            key: b"fixture-floor",
            expected_version: None,
            value: b"seed",
        }],
    )
    .unwrap();
    let floor = publication(recheck(&journal_path, journal_scope, &journal_key));
    let new_journal = || {
        native_file_task_journal::FileTaskJournal::new(
            &journal_path,
            journal_scope,
            &journal_key,
            &other_pin,
        )
    };
    let recovered = |journal: &native_file_task_journal::FileTaskJournal<'_>,
                     expected: (usize, usize, usize)| {
        let snapshot = journal.confirm_recovery(floor, future()).unwrap();
        let counts = snapshot.counts();
        assert_eq!(
            (counts.unresolved, counts.completed, counts.failed),
            expected
        );
        snapshot.into_history()
    };
    let assert_journal = |writes: u64, rows: usize| {
        let flat = Flat::open_scoped(&journal_path, journal_scope, &journal_key).unwrap();
        assert_eq!(flat.generation(), floor.generation.get() + writes);
        assert_eq!(flat.entries_with_prefix(b"v2/task/").count(), rows);
    };
    {
        let adapter = new_journal();
        let mut runtime = LocalRuntime::with_recovered_task_journal(
            &verifier,
            &grants,
            NativeHost::new(HostCapacity::detect(), NonZeroUsize::MIN),
            NonZeroUsize::new(8).unwrap(),
            [recovered(&adapter, (0, 0, 0))],
            &adapter,
        )
        .unwrap();
        configure(&mut runtime);
        runtime
            .attach_recovered_installation(OTHER_MARKER, other_manifest.clone(), &other_pin)
            .unwrap();
        let completed = submit(&mut runtime, &other_pin, 8).unwrap();
        assert_journal(0, 0);
        let result = runtime
            .drive_recovered_installed_task(
                &other_manifest,
                OTHER_MARKER,
                &other_pin,
                &target,
                &completed,
            )
            .unwrap();
        assert_eq!(
            (result.state, result.result),
            (TaskState::Completed, Some(48))
        );
        assert_journal(2, 1);
        let pending = submit(&mut runtime, &other_pin, 9).unwrap();
        assert!(matches!(
            runtime.start_native_for_resource(&other_manifest, OTHER_MARKER, &target, &pending),
            Ok(Start::Started(_))
        ));
        assert_journal(3, 2);
    }
    let adapter = new_journal();
    let mut runtime = LocalRuntime::with_recovered_task_journal(
        &verifier,
        &grants,
        NativeHost::new(HostCapacity::detect(), NonZeroUsize::MIN),
        NonZeroUsize::new(8).unwrap(),
        [recovered(&adapter, (1, 1, 0))],
        &adapter,
    )
    .unwrap();
    configure(&mut runtime);
    runtime
        .attach_recovered_installation(OTHER_MARKER, other_manifest.clone(), &other_pin)
        .unwrap();
    for spent in [8, 9] {
        assert!(matches!(
            submit(&mut runtime, &other_pin, spent),
            Err(TaskError::Conflict)
        ));
    }
    assert_journal(3, 2);
    let fresh = submit(&mut runtime, &other_pin, 10).unwrap();
    let result = runtime
        .drive_recovered_installed_task(&other_manifest, OTHER_MARKER, &other_pin, &target, &fresh)
        .unwrap();
    assert_eq!(
        (result.state, result.result),
        (TaskState::Completed, Some(50))
    );
    assert_journal(5, 3);
}

#[test]
fn controller_withdrawal_survives_file_reopen_without_accepting_old_approval() {
    use mini_horizon_v2::bootstrap::{
        InstalledRegistrationSource, NativeInstalledObservation, NativeInstalledReader,
        NativeInstalledRegistrationSource, ProtectedInstalledPin,
    };
    use mini_horizon_v2::{
        bootstrap::{BootstrapError, InstalledReadScope},
        install_approval::{
            CommittedApprovalRead, ControllerInstalledPins, ControllerRecoveryFloor,
            ControllerRecoveryFloorSource, InstallApproval, InstallApprovalError,
            InstallationApprovalReadback,
        },
    };
    use std::{
        cell::Cell,
        time::{Duration, Instant},
    };

    type Storage<'a> = (&'a Path, Scope, &'a FlatKey);

    fn copy_closed_fixture(source: &Path, destination: &Path) {
        let kind = source.symlink_metadata().unwrap().file_type();
        if kind.is_dir() {
            std::fs::create_dir(destination).unwrap();
            for entry in source.read_dir().unwrap() {
                let entry = entry.unwrap();
                copy_closed_fixture(&entry.path(), &destination.join(entry.file_name()));
            }
        } else {
            assert!(
                kind.is_file(),
                "fixture snapshot contains a non-regular entry"
            );
            std::fs::copy(source, destination).unwrap();
        }
    }

    struct ControllerSource<'a> {
        store: Storage<'a>,
        record_key: &'a [u8],
        registration: &'a RegistrationView,
        floor: InstalledPublication,
        current_revision: Cell<NonZeroU64>,
    }

    impl InstallationApprovalReadback for ControllerSource<'_> {
        fn read_committed(
            &self,
            scope: &InstalledReadScope<'_>,
        ) -> Result<CommittedApprovalRead, BootstrapError> {
            let (path, storage_scope, key) = self.store;
            let flat = Flat::open_scoped(path, storage_scope, key)
                .map_err(|_| BootstrapError::AuthorityUnavailable)?;
            let row = flat
                .get(self.record_key)
                .map_err(|_| BootstrapError::AuthorityUnavailable)?
                .ok_or(BootstrapError::Denied)?;
            Ok(CommittedApprovalRead {
                bytes: row.value().to_vec(),
                expected_revision: self.current_revision.get(),
                controller_publication: stamp(storage_scope, flat.generation()),
                registration: self.registration.clone(),
                floor: self.floor,
                observed_at: Instant::now(),
                valid_until: scope.deadline,
            })
        }
    }

    struct RecoverySource {
        current: Cell<InstalledPublication>,
        revision: Cell<NonZeroU64>,
        available: Cell<bool>,
    }

    impl ControllerRecoveryFloorSource for RecoverySource {
        fn read_current_floor(
            &self,
            scope: &InstalledReadScope<'_>,
        ) -> Result<ControllerRecoveryFloor, BootstrapError> {
            if !self.available.get() {
                return Err(BootstrapError::AuthorityUnavailable);
            }
            Ok(ControllerRecoveryFloor {
                identity: scope.identity.clone(),
                publication: self.current.get(),
                minimum_revision: self.revision.get(),
                observed_at: Instant::now(),
                valid_until: scope.deadline,
            })
        }
    }

    struct NativeSource<'a>(Storage<'a>);

    impl NativeInstalledReader for NativeSource<'_> {
        fn read(
            &self,
            scope: &InstalledReadScope<'_>,
            pin: &ProtectedInstalledPin,
        ) -> Result<NativeInstalledObservation, BootstrapError> {
            let (path, storage_scope, key) = self.0;
            let active =
                read(path, storage_scope, key, &pin.registration).ok_or(BootstrapError::Denied)?;
            Ok(NativeInstalledObservation {
                row: active,
                valid_until: scope.deadline,
            })
        }

        fn recheck(
            &self,
            _: &InstalledReadScope<'_>,
            _: &ProtectedInstalledPin,
        ) -> Result<InstalledPublication, BootstrapError> {
            let (path, storage_scope, key) = self.0;
            Ok(recheck(path, storage_scope, key))
        }
    }

    let temp = TempDir::new().unwrap();
    let path = temp.path().join("controller-approvals");
    let identity = Identity {
        building: [71; 16],
        flat: [72; 16],
    };
    let scope = Scope::initial(identity);
    let key = FlatKey::generate().unwrap();
    provision(&path, identity, &key).unwrap();
    let registration = registration();
    let app_path = temp.path().join("installed-apps");
    let app_identity = Identity {
        building: [61; 16],
        flat: [62; 16],
    };
    let app_scope = Scope::initial(app_identity);
    let app_key = FlatKey::generate().unwrap();
    provision(&app_path, app_identity, &app_key).unwrap();
    assert_eq!(
        commit_once(
            &app_path,
            app_scope,
            &app_key,
            RequestId([11; 16]),
            &[Mutation::CompareAndSet {
                key: KEY,
                expected_version: None,
                value: &fixture_body(&registration, 1),
            }]
        )
        .unwrap(),
        1,
    );
    // Dedicated controller and app stores have separate paths, identities
    // and keys. The fixture independently fixes their approved checkpoints.
    let floor = recheck(&app_path, app_scope, &app_key);
    let row = b"controller/fixture.tenant/fixture.app";
    let controller = ControllerSource {
        store: (&path, scope, &key),
        record_key: row,
        registration: &registration,
        floor,
        current_revision: Cell::new(nz(1)),
    };
    let native = NativeSource((&app_path, app_scope, &app_key));
    let independent = RecoverySource {
        current: Cell::new(stamp(scope, 1)),
        revision: Cell::new(nz(1)),
        available: Cell::new(true),
    };
    use mini_horizon_v2::install_approval::{
        InstallationWriter, PublicationResult, VerifiedDeployment, WriteReceipt,
    };
    // Disposable installer decisions only. Use real file CAS and reopen.
    struct Writer<'a> {
        source: &'a ControllerSource<'a>,
        attempts: Cell<u8>,
        lose_reply: bool,
    }
    impl InstallationWriter for Writer<'_> {
        fn verify(&self, app: &RegistrationView, deadline: Instant) -> Option<VerifiedDeployment> {
            (app == self.source.registration).then(|| VerifiedDeployment {
                registration: self.source.registration.clone(),
                previous: None,
                floor: self.source.floor,
                digest: [9; 32],
                bytes: nz(73),
                observed_at: Instant::now(),
                valid_until: deadline,
            })
        }
        fn compare_once(
            &self,
            app: &RegistrationView,
            previous: Option<NonZeroU64>,
            record: &[u8],
            deadline: Instant,
        ) -> WriteReceipt {
            assert_eq!(app, self.source.registration);
            assert!(Instant::now() < deadline);
            let (path, scope, key) = self.source.store;
            let id = self.attempts.get() + 1;
            self.attempts.set(id);
            match commit_once(
                path,
                scope,
                key,
                RequestId([90 + id; 16]),
                &[Mutation::CompareAndSet {
                    key: self.source.record_key,
                    expected_version: previous.map(NonZeroU64::get),
                    value: record,
                }],
            ) {
                Ok(1) if self.lose_reply => WriteReceipt::Unknown,
                Ok(1) => WriteReceipt::Committed,
                Err(ssdb_storage::Error::Conflict) => WriteReceipt::Conflict,
                _ => panic!("unexpected fixture CAS result"),
            }
        }
    }
    let publish = |source: &ControllerSource<'_>, lose_reply| {
        let writer = Writer {
            source,
            attempts: Cell::new(0),
            lose_reply,
        };
        let pins = ControllerInstalledPins::new(source, &independent);
        let submit = |previous| {
            pins.publish_image(
                &writer,
                &native,
                &registration,
                previous,
                Instant::now() + Duration::from_secs(2),
            )
        };
        assert_eq!(submit(Some(nz(1))), PublicationResult::Refused);
        assert_eq!(writer.attempts.get(), 0);
        let approval = match (lose_reply, submit(None)) {
            (true, PublicationResult::CurrentWithoutReceipt(record))
            | (false, PublicationResult::Confirmed(record)) => record,
            _ => panic!("missing exact readback"),
        };
        assert_eq!(writer.attempts.get(), 1);
        assert_eq!(submit(None), PublicationResult::Refused);
        assert_eq!(writer.attempts.get(), 2);
        approval
    };
    let other = temp.path().join("lost-reply");
    let other_key = FlatKey::generate().unwrap();
    provision(&other, identity, &other_key).unwrap();
    let uncertain = ControllerSource {
        store: (&other, scope, &other_key),
        record_key: row,
        registration: &registration,
        floor,
        current_revision: Cell::new(nz(1)),
    };
    let recovered = publish(&uncertain, true);
    let approval = publish(&controller, false);
    assert_eq!(approval, recovered);
    let active = approval.encode_record();
    let combined = mini_horizon_v2::host_startup::ManagedInstallations {
        controller: ControllerInstalledPins::new(&controller, &independent),
        native: &native,
    };
    let read_scope = || InstalledReadScope {
        identity: &registration.identity,
        manifest_version: registration.manifest_version,
        manifest_fingerprint: registration.manifest_fingerprint,
        deadline: Instant::now() + Duration::from_secs(2),
    };
    assert_eq!(
        combined.read_active(read_scope()).unwrap().registration,
        registration
    );

    #[cfg(target_os = "linux")]
    {
        let deadline = read_scope().deadline;
        let (image, expiry) = combined
            .controller
            .read_image(&native, &registration, deadline)
            .unwrap();
        assert_eq!(
            (image.sha256, image.bytes, image.generation),
            ([9; 32], nz(73), nz(1))
        );
        assert!(expiry <= deadline);
        let mut wrong = registration.clone();
        wrong.deployment_revision = nz(registration.deployment_revision.get() + 1);
        assert!(combined
            .controller
            .read_image(&native, &wrong, deadline)
            .is_none());
    }

    // Startup-only fixture. Proof can identify the app, never approve it.
    use mini_horizon_v2::{
        bindings::{BindingError, OperationAuthority, Scope as GrantScope},
        bootstrap::AppVerifier,
        host_startup::{
            HostStartupConfig, RecoveredAppInput, RecoveredHostError, RecoveredHostInputs,
        },
        recovery::RecoveryPublication,
        tasks::{
            confirm_request_history, NativeTaskJournal, NativeTerminalOutcome, RequestHistoryError,
            RestoredRequestKey, TaskJournalError,
        },
    };
    struct Startup<'a>(&'a RegistrationView);
    impl AppVerifier for Startup<'_> {
        fn verify(
            &self,
            evidence: &[u8],
            manifest: &Manifest,
        ) -> Result<VerifiedApp, BootstrapError> {
            if evidence != b"fixture" || manifest.fingerprint()? != self.0.manifest_fingerprint {
                return Err(BootstrapError::Denied);
            }
            Ok(self.0.identity.clone())
        }
    }
    impl OperationAuthority for Startup<'_> {
        fn grant_revision(&self, _: &GrantScope) -> Result<NonZeroU64, BindingError> {
            panic!("startup must not issue work")
        }
    }
    impl NativeTaskJournal for Startup<'_> {
        fn record_start(
            &self,
            _: &RestoredRequestKey,
            _: &GrantScope,
            _: Instant,
        ) -> Result<(), TaskJournalError> {
            panic!("unexpected start")
        }
        fn record_terminal(
            &self,
            _: &RestoredRequestKey,
            _: &GrantScope,
            _: NativeTerminalOutcome,
            _: Instant,
        ) -> Result<(), TaskJournalError> {
            panic!("unexpected completion")
        }
    }
    let records = temp.path().join("startup-history");
    let id = Identity {
        building: [81; 16],
        flat: [82; 16],
    };
    let hs = Scope::initial(id);
    let hk = FlatKey::generate().unwrap();
    provision(&records, id, &hk).unwrap();
    let history_key = b"fixture/history/fixture.tenant/fixture.app/7";
    assert_eq!(registration.deployment_revision, nz(7));
    let advance = |n: u8, previous| {
        commit_once(
            &records,
            hs,
            &hk,
            RequestId([n; 16]),
            &[Mutation::CompareAndSet {
                key: history_key,
                expected_version: previous,
                value: &[n],
            }],
        )
        .unwrap();
        let db = Flat::open_scoped(&records, hs, &hk).unwrap();
        let row = db.get(history_key).unwrap().unwrap();
        assert_eq!(row.value(), &[n]);
        (stamp(hs, db.generation()), row.value()[0])
    };
    let first = advance(1, None);
    let publication = |p: InstalledPublication| RecoveryPublication {
        building: p.building,
        flat: p.rack,
        epoch: p.epoch,
        generation: p.generation,
    };
    let host = Startup(&registration);
    let manifest = Manifest {
        client: ClientDescriptor {
            id: registration.identity.client.clone(),
            publisher: registration.identity.publisher.clone(),
            manifest_version: registration.manifest_version,
        },
        requirements: Vec::new(),
    };
    let config = HostStartupConfig::read(
        &b"mini-horizon-host/1\ncpu_slots=1\nmemory_bytes=4096\nstorage_bytes=8192\n"[..],
    )
    .unwrap();
    let entered = Cell::new(0);
    let start = |(at, through): (InstalledPublication, u8)| {
        combined.with_host(
            config,
            RecoveredHostInputs {
                verifier: &host,
                authority: &host,
                journal: &host,
                task_limit: std::num::NonZeroUsize::new(8).unwrap(),
            },
            &[RecoveredAppInput {
                manifest: &manifest,
                evidence: b"fixture",
                expected: &registration,
            }],
            |pin| {
                assert_eq!(pin, &registration);
                let identity = &pin.identity;
                // The one fixture row records a contiguous prefix of spent IDs.
                confirm_request_history(
                    (&identity.tenant, &identity.client, pin.deployment_revision),
                    publication(first.0),
                    publication(at),
                    publication(recheck(&records, hs, &hk)),
                    Ok((1..=through).map(|request| RestoredRequestKey {
                        tenant: identity.tenant.clone(),
                        client: identity.client.clone(),
                        deployment_revision: pin.deployment_revision,
                        request: nz(request.into()),
                    })),
                )
            },
            |runtime| {
                entered.set(entered.get() + 1);
                runtime
                    .client_for_recovered_installation(&manifest, b"fixture", &registration)
                    .unwrap()
                    .registration()
                    .unwrap()
            },
        )
    };
    assert_eq!(start(first).unwrap(), registration);
    let fresh = advance(2, Some(1));
    assert_eq!(
        start(first),
        Err(RecoveredHostError::History(
            RequestHistoryError::PublicationChanged
        ))
    );
    independent.available.set(false);
    assert_eq!(
        start(fresh),
        Err(RecoveredHostError::Installation(
            BootstrapError::AuthorityUnavailable
        ))
    );
    independent.available.set(true);
    assert_eq!(entered.get(), 1);
    assert_eq!(start(fresh).unwrap(), registration);
    assert_eq!(entered.get(), 2);

    // Save both valid before-withdrawal snapshots. No production data,
    // key rotation, or in-place restore is involved in this fixture.
    let historical_controller = temp.path().join("old-controller");
    let historical_app = temp.path().join("old-app");
    copy_closed_fixture(&path, &historical_controller);
    copy_closed_fixture(&app_path, &historical_app);
    let historical_source = ControllerSource {
        store: (&historical_controller, scope, &key),
        record_key: row,
        registration: &registration,
        floor,
        current_revision: Cell::new(nz(1)),
    };
    let historical_native = NativeSource((&historical_app, app_scope, &app_key));
    let historical_pins = ControllerInstalledPins::new(&historical_source, &independent);
    let historical = NativeInstalledRegistrationSource::new(&historical_pins, &historical_native);
    assert_eq!(
        historical.read_active(read_scope()).unwrap().registration,
        registration
    );

    independent.available.set(false);
    assert!(matches!(
        historical.read_active(read_scope()),
        Err(BootstrapError::AuthorityUnavailable),
    ));
    independent.available.set(true);

    let withdrawn = approval.withdraw(nz(1)).unwrap();
    let retired = withdrawn.encode_record();
    assert_eq!(
        commit_once(
            &path,
            scope,
            &key,
            RequestId([2; 16]),
            &[Mutation::CompareAndSet {
                key: row,
                expected_version: Some(1),
                value: &retired,
            }]
        )
        .unwrap(),
        2,
    );
    assert!(commit_once(
        &path,
        scope,
        &key,
        RequestId([3; 16]),
        &[Mutation::CompareAndSet {
            key: row,
            expected_version: Some(1),
            value: &active,
        }]
    )
    .is_err());
    controller.current_revision.set(nz(2));
    independent.current.set(recheck(&path, scope, &key));
    independent.revision.set(nz(2));
    #[cfg(target_os = "linux")]
    {
        assert!(combined
            .controller
            .read_image(&native, &registration, read_scope().deadline)
            .is_none());
        assert!(historical_pins
            .read_image(&historical_native, &registration, read_scope().deadline)
            .is_none());
    }
    assert!(matches!(
        historical.read_active(read_scope()),
        Err(BootstrapError::Denied)
    ));
    assert_eq!(
        read(&app_path, app_scope, &app_key, &registration)
            .unwrap()
            .state,
        InstalledRowState::Active,
    );
    assert_eq!(recheck(&app_path, app_scope, &app_key), floor);
    assert!(matches!(
        combined.read_active(read_scope()),
        Err(BootstrapError::Denied)
    ));
    assert_eq!(
        start(fresh),
        Err(RecoveredHostError::Installation(BootstrapError::Denied))
    );
    assert_eq!(entered.get(), 2);

    let disk = {
        let file = Flat::open_scoped(&path, scope, &key).unwrap();
        assert_eq!(file.generation(), 2);
        file.get(row).unwrap().unwrap().value().to_vec()
    };

    let reopened =
        InstallApproval::reopen_record(&disk, nz(2), registration.clone(), floor).unwrap();
    assert_eq!(reopened, withdrawn);
    assert_eq!(
        InstallApproval::reopen_record(&active, nz(2), registration.clone(), floor),
        Err(InstallApprovalError::RecordMismatch),
        "the prior authenticated bytes are not the committed current record",
    );
    let now = Instant::now();
    let lookup = InstalledReadScope {
        identity: &registration.identity,
        manifest_version: registration.manifest_version,
        manifest_fingerprint: registration.manifest_fingerprint,
        deadline: now + Duration::from_secs(2),
    };
    assert!(matches!(
        reopened.pin(&lookup, lookup.deadline),
        Err(BootstrapError::Denied)
    ));
    assert_eq!(
        reopened.advance(nz(2), registration.clone(), floor),
        Err(InstallApprovalError::StaleInstallation),
    );

    // Positive control after the withdrawal: publish a new exact
    // installation and its separate controller approval at newer fences.
    let mut replacement = registration.clone();
    replacement.deployment_revision = nz(registration.deployment_revision.get() + 1);
    assert_eq!(
        commit_once(
            &app_path,
            app_scope,
            &app_key,
            RequestId([12; 16]),
            &[Mutation::CompareAndSet {
                key: KEY,
                expected_version: Some(1),
                value: &fixture_body(&replacement, 1),
            }]
        )
        .unwrap(),
        2,
    );
    let replacement_floor = recheck(&app_path, app_scope, &app_key);
    let next = reopened
        .advance(nz(2), replacement.clone(), replacement_floor)
        .unwrap();
    assert_eq!(
        commit_once(
            &path,
            scope,
            &key,
            RequestId([4; 16]),
            &[Mutation::CompareAndSet {
                key: row,
                expected_version: Some(2),
                value: &next.encode_record(),
            }]
        )
        .unwrap(),
        3,
    );
    independent.current.set(recheck(&path, scope, &key));
    independent.revision.set(nz(3));
    let current_controller = ControllerSource {
        registration: &replacement,
        floor: replacement_floor,
        current_revision: Cell::new(nz(3)),
        ..controller
    };
    let current_pins = ControllerInstalledPins::new(&current_controller, &independent);
    #[cfg(target_os = "linux")]
    assert!(current_pins
        .read_image(&native, &replacement, read_scope().deadline)
        .is_none());
    let current = NativeInstalledRegistrationSource::new(&current_pins, &native);
    assert_eq!(
        current.read_active(read_scope()).unwrap().registration,
        replacement
    );
    assert!(matches!(
        historical.read_active(read_scope()),
        Err(BootstrapError::Denied)
    ));
}

/// Exercise the reusable journal against scoped native files rather than the
/// legacy marker-only fixture. No managed service is started.
#[test]
fn native_task_journal_binds_terminal_to_confirmed_start_and_preserves_spent_ids() {
    use mini_horizon_v2::{
        bindings::{ResourceScope, Scope as OperationScope},
        contracts::{AppResourceId, CapabilityId, OperationId, ProviderId},
        recovery::RecoveryPublication,
        tasks::{
            NativeTaskJournal, NativeTerminalOutcome, RequestHistoryError, RestoredRequestKey,
            TaskJournalError, MAX_RESTORED_REQUESTS,
        },
    };
    use native_file_task_journal::FileTaskJournal;
    use std::time::{Duration, Instant};

    let private = tempfile::tempdir().unwrap();
    let path = private.path().join("journal");
    let identity = Identity {
        building: [91; 16],
        flat: [92; 16],
    };
    let scope = Scope::initial(identity);
    let key = FlatKey::generate().unwrap();
    provision(&path, identity, &key).unwrap();
    let floor = RecoveryPublication {
        building: identity.building,
        flat: identity.flat,
        epoch: scope.epoch,
        generation: nz(commit_once(
            &path,
            scope,
            &key,
            RequestId([41; 16]),
            &[Mutation::CompareAndSet {
                key: b"fixture-seed",
                expected_version: None,
                value: b"seed",
            }],
        )
        .unwrap()),
    };
    let app = registration();
    let request = |id| RestoredRequestKey {
        tenant: app.identity.tenant.clone(),
        client: app.identity.client.clone(),
        deployment_revision: app.deployment_revision,
        request: nz(id),
    };
    let op = OperationScope {
        tenant: app.identity.tenant.clone(),
        client: app.identity.client.clone(),
        capability: CapabilityId::new("arcum.native.arithmetic").unwrap(),
        provider: ProviderId::new("arcum.host.native").unwrap(),
        contract: app.manifest_version,
        operation: OperationId::new("checked-add").unwrap(),
        provider_generation: nz(2),
        resource: Some(ResourceScope {
            id: AppResourceId::new("fixture.counter").unwrap(),
            generation: nz(1),
        }),
    };
    let now = Instant::now() + Duration::from_secs(30);
    let owned = FileTaskJournal::new(&path, scope, &key, &app);
    let other = FileTaskJournal::new(&path, scope, &key, &app);
    assert_eq!(owned.record_start(&request(1), &op, now), Ok(()));
    assert_eq!(
        other.record_start(&request(1), &op, now),
        Err(TaskJournalError::AlreadyRecorded)
    );
    assert_eq!(
        other.record_terminal(&request(1), &op, NativeTerminalOutcome::Completed, now),
        Err(TaskJournalError::Unconfirmed)
    );
    let mut wrong = op.clone();
    wrong.resource.as_mut().unwrap().generation = nz(2);
    assert_eq!(
        owned.record_terminal(&request(1), &wrong, NativeTerminalOutcome::Completed, now),
        Err(TaskJournalError::Unconfirmed)
    );
    assert_eq!(
        owned.record_terminal(&request(1), &op, NativeTerminalOutcome::Completed, now),
        Ok(())
    );
    assert_eq!(
        owned.record_terminal(&request(1), &op, NativeTerminalOutcome::Completed, now),
        Err(TaskJournalError::Unconfirmed)
    );
    assert_eq!(owned.record_start(&request(2), &op, now), Ok(()));
    drop(owned);

    let reopened = FileTaskJournal::new(&path, scope, &key, &app);
    assert_eq!(
        reopened.record_start(&request(1), &op, now),
        Err(TaskJournalError::AlreadyRecorded)
    );
    assert_eq!(
        reopened.record_start(&request(2), &op, now),
        Err(TaskJournalError::AlreadyRecorded)
    );
    assert_eq!(
        reopened.record_terminal(&request(2), &op, NativeTerminalOutcome::Completed, now),
        Err(TaskJournalError::Unconfirmed)
    );
    let history = reopened.confirm_history(floor, now).unwrap();
    let restored = [request(1), request(2)];
    let flat = Flat::open_scoped(&path, scope, &key).unwrap();
    assert_eq!(
        flat.entries_with_prefix(b"v2/task/").count(),
        restored.len()
    );
    assert_eq!(flat.generation(), history.publication().generation.get());
    drop(flat);
    let mut wrong_epoch = floor;
    wrong_epoch.epoch = nz(floor.epoch.get() + 1);
    assert!(matches!(
        reopened.confirm_history(wrong_epoch, now),
        Err(RequestHistoryError::ScopeMismatch)
    ));
    assert!(matches!(
        reopened.confirm_history(floor, Instant::now()),
        Err(RequestHistoryError::Unavailable)
    ));

    // Seed completed historical entries through a single storage commit.
    // Leave one slot for a real journal write, then verify both the writer
    // and a fresh journal instance refuse to make the history unreadable.
    let (prefix, terminal) = {
        let flat = Flat::open_scoped(&path, scope, &key).unwrap();
        let (existing, row) = flat.entries_with_prefix(b"v2/task/").next().unwrap();
        (
            existing[..existing.len() - 8].to_vec(),
            row.value().to_vec(),
        )
    };
    let row_key = |id: u64| {
        let mut row = prefix.clone();
        row.extend_from_slice(&id.to_be_bytes());
        row
    };
    let limit = u64::try_from(MAX_RESTORED_REQUESTS).unwrap();
    let seeded: Vec<_> = (3..limit).map(row_key).collect();
    let mutations: Vec<_> = seeded
        .iter()
        .map(|row| Mutation::CompareAndSet {
            key: row.as_slice(),
            expected_version: None,
            value: terminal.as_slice(),
        })
        .collect();
    commit_once(&path, scope, &key, RequestId([42; 16]), &mutations).unwrap();
    let now = Instant::now() + Duration::from_secs(30);
    assert_eq!(reopened.record_start(&request(limit), &op, now), Ok(()));
    let full = recheck(&path, scope, &key);
    let fresh = FileTaskJournal::new(&path, scope, &key, &app);
    for journal in [&reopened, &fresh] {
        assert_eq!(
            journal.record_start(&request(limit + 1), &op, now),
            Err(TaskJournalError::Unconfirmed)
        );
        assert_eq!(
            journal.record_start(&request(limit), &op, now),
            Err(TaskJournalError::AlreadyRecorded)
        );
        assert_eq!(
            journal.confirm_history(floor, now).unwrap().publication(),
            RecoveryPublication {
                building: full.building,
                flat: full.rack,
                epoch: full.epoch,
                generation: full.generation,
            }
        );
    }
    assert_eq!(recheck(&path, scope, &key), full);
    assert_eq!(
        reopened.record_terminal(&request(limit), &op, NativeTerminalOutcome::Failed, now),
        Ok(())
    );
    let snapshot = fresh.confirm_recovery(floor, now).unwrap();
    assert_eq!(
        snapshot.counts(),
        native_file_task_journal::JournalRecoveryCounts {
            unresolved: 1,
            completed: MAX_RESTORED_REQUESTS - 2,
            failed: 1,
        }
    );
    let terminal_at = snapshot.into_history().publication();
    let mut ahead = terminal_at;
    ahead.generation = nz(terminal_at.generation.get() + 1);
    assert!(matches!(
        fresh.confirm_recovery(ahead, now),
        Err(RequestHistoryError::PublicationChanged)
    ));
    assert_eq!(terminal_at.generation.get(), full.generation.get() + 1);

    // Corrupt a fixture entry without enlarging the retained set: full is
    // acceptable, malformed is not.
    let malformed = row_key(3);
    let version = Flat::open_scoped(&path, scope, &key)
        .unwrap()
        .get(&malformed)
        .unwrap()
        .unwrap()
        .version();
    commit_once(
        &path,
        scope,
        &key,
        RequestId([43; 16]),
        &[Mutation::CompareAndSet {
            key: &malformed,
            expected_version: Some(version),
            value: b"malformed fixture journal record",
        }],
    )
    .unwrap();
    assert!(matches!(
        reopened.confirm_history(floor, now),
        Err(RequestHistoryError::Unavailable)
    ));
}

#[path = "v2_installed_readback/native_file_task_journal.rs"]
mod native_file_task_journal;
