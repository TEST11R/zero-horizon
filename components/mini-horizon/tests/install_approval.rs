use mini_horizon_v2::{
    bootstrap::{
        BootstrapError, InstalledPublication, InstalledReadScope, Manifest, RegistrationView,
        VerifiedApp,
    },
    contracts::{ClientDescriptor, ClientId, PublisherId, TenantId, Version},
    install_approval::{InstallApproval, InstallApprovalError},
};
use std::{
    num::{NonZeroU32, NonZeroU64},
    time::{Duration, Instant},
};

fn n(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn fixture() -> (RegistrationView, InstalledPublication) {
    let identity = VerifiedApp {
        tenant: TenantId::new("lab.tenant").unwrap(),
        client: ClientId::new("lab.app").unwrap(),
        publisher: PublisherId::new("lab.publisher").unwrap(),
    };
    let manifest = Manifest {
        client: ClientDescriptor {
            id: identity.client.clone(),
            publisher: identity.publisher.clone(),
            manifest_version: Version {
                major: NonZeroU32::MIN,
                minor: 0,
                patch: 1,
            },
        },
        requirements: Vec::new(),
    };
    (
        RegistrationView {
            identity,
            manifest_version: manifest.client.manifest_version,
            manifest_fingerprint: manifest.fingerprint().unwrap(),
            deployment_revision: n(5),
        },
        InstalledPublication {
            building: [1; 16],
            rack: [2; 16],
            epoch: n(2),
            generation: n(10),
        },
    )
}

#[test]
fn withdrawal_preserves_the_fence_and_requires_a_new_deployment() {
    let (installed, floor) = fixture();
    let approval = InstallApproval::initial(installed.clone(), floor).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let lookup = InstalledReadScope {
        identity: &installed.identity,
        manifest_version: installed.manifest_version,
        manifest_fingerprint: installed.manifest_fingerprint,
        deadline,
    };
    let expiry = deadline - Duration::from_secs(1);
    let pin = approval.pin(&lookup, expiry).unwrap();
    assert_eq!(pin.registration, installed);
    assert_eq!(pin.valid_until, expiry);

    let withdrawn = approval.withdraw(n(1)).unwrap();
    assert_eq!(withdrawn.controller_revision(), n(2));
    assert!(matches!(
        withdrawn.pin(&lookup, expiry),
        Err(BootstrapError::Denied)
    ));
    assert_eq!(
        withdrawn.advance(n(1), installed.clone(), floor),
        Err(InstallApprovalError::StaleControllerRevision)
    );
    assert_eq!(
        withdrawn.advance(n(2), installed.clone(), floor),
        Err(InstallApprovalError::StaleInstallation)
    );
    assert_eq!(
        withdrawn.withdraw(n(2)),
        Err(InstallApprovalError::AlreadyWithdrawn)
    );
    let mut replacement = installed.clone();
    replacement.deployment_revision = n(6);
    let next = withdrawn.advance(n(2), replacement.clone(), floor).unwrap();
    assert_eq!(next.controller_revision(), n(3));
    assert_eq!(next.pin(&lookup, expiry).unwrap().registration, replacement);
    assert!(matches!(
        next.pin(&lookup, Instant::now()),
        Err(BootstrapError::Denied)
    ));
}

#[test]
fn ordinary_approval_cannot_change_identity_or_reanchor_restored_storage() {
    let (installed, floor) = fixture();
    let approval = InstallApproval::initial(installed.clone(), floor).unwrap();
    let mut next = installed;
    next.deployment_revision = n(6);
    for wrong_floor in [
        InstalledPublication {
            epoch: n(3),
            ..floor
        },
        InstalledPublication {
            generation: n(9),
            ..floor
        },
        InstalledPublication {
            building: [3; 16],
            ..floor
        },
    ] {
        assert_eq!(
            approval.advance(n(1), next.clone(), wrong_floor),
            Err(InstallApprovalError::InvalidPublication)
        );
    }
    let mut different = next.clone();
    different.identity.publisher = PublisherId::new("lab.other").unwrap();
    assert_eq!(
        approval.advance(n(1), different, floor),
        Err(InstallApprovalError::ChangedIdentity)
    );
    next.manifest_version.patch = 0;
    assert_eq!(
        approval.advance(n(1), next, floor),
        Err(InstallApprovalError::StaleInstallation)
    );
}

#[test]
fn controller_readback_denies_bad_scope_stale_observation_and_oversize() {
    use mini_horizon_v2::{
        bootstrap::ProtectedInstalledPins,
        install_approval::{
            CommittedApprovalRead, ControllerInstalledPins, ControllerRecoveryFloor,
            ControllerRecoveryFloorSource, InstallationApprovalReadback,
            MAX_INSTALL_APPROVAL_RECORD_BYTES,
        },
    };
    use std::cell::Cell;

    struct Readback<F> {
        response: F,
        calls: Cell<usize>,
    }
    impl<F: Fn() -> Result<CommittedApprovalRead, BootstrapError>> InstallationApprovalReadback
        for Readback<F>
    {
        fn read_committed(
            &self,
            _: &InstalledReadScope<'_>,
        ) -> Result<CommittedApprovalRead, BootstrapError> {
            self.calls.set(self.calls.get() + 1);
            (self.response)()
        }
    }

    struct Recovery {
        publication: InstalledPublication,
        calls: Cell<usize>,
        unavailable: bool,
        shorten: bool,
    }
    impl ControllerRecoveryFloorSource for Recovery {
        fn read_current_floor(
            &self,
            scope: &InstalledReadScope<'_>,
        ) -> Result<ControllerRecoveryFloor, BootstrapError> {
            self.calls.set(self.calls.get() + 1);
            if self.unavailable {
                return Err(BootstrapError::AuthorityUnavailable);
            }
            Ok(ControllerRecoveryFloor {
                identity: scope.identity.clone(),
                publication: self.publication,
                minimum_revision: n(1),
                observed_at: Instant::now(),
                valid_until: if self.shorten {
                    scope.deadline - Duration::from_secs(1)
                } else {
                    scope.deadline
                },
            })
        }
    }

    let (installed, floor) = fixture();
    let approval = InstallApproval::initial(installed.clone(), floor).unwrap();
    let before_test = Instant::now();
    let deadline = before_test + Duration::from_secs(5);
    let lookup = InstalledReadScope {
        identity: &installed.identity,
        manifest_version: installed.manifest_version,
        manifest_fingerprint: installed.manifest_fingerprint,
        deadline,
    };
    let mut unrelated = installed.clone();
    unrelated.identity.client = ClientId::new("lab.unrelated").unwrap();
    let unrelated_bytes = InstallApproval::initial(unrelated.clone(), floor)
        .unwrap()
        .encode_record();

    let withdrawn = approval.withdraw(n(1)).unwrap().encode_record();

    for case in 0..12 {
        let readback = Readback {
            calls: Cell::new(0),
            response: || {
                let mut result = CommittedApprovalRead {
                    bytes: approval.encode_record(),
                    expected_revision: n(1),
                    controller_publication: floor,
                    registration: installed.clone(),
                    floor,
                    observed_at: Instant::now(),
                    valid_until: deadline + Duration::from_secs(1),
                };
                match case {
                    1 => result.observed_at = before_test - Duration::from_secs(1),
                    2 => result.observed_at = deadline + Duration::from_secs(1),
                    3 => result.valid_until = Instant::now(),
                    4 => result
                        .bytes
                        .resize(MAX_INSTALL_APPROVAL_RECORD_BYTES + 1, 0),
                    5 => {
                        result.registration = unrelated.clone();
                        result.bytes = unrelated_bytes.clone();
                    }
                    6 => result.expected_revision = n(2),
                    7 => return Err(BootstrapError::AuthorityUnavailable),
                    8 => {
                        result.bytes = withdrawn.clone();
                        result.expected_revision = n(2);
                    }
                    9 => result.bytes.truncate(9),
                    _ => {}
                }
                Ok(result)
            },
        };
        let recovery = Recovery {
            publication: floor,
            calls: Cell::new(0),
            unavailable: case == 10,
            shorten: case == 11,
        };
        let pins = ControllerInstalledPins::new(&readback, &recovery);
        let response = pins.lookup(&lookup);
        match case {
            0 | 11 => {
                let pin = response.unwrap();
                assert_eq!(pin.registration, installed);
                assert_eq!(
                    pin.valid_until,
                    deadline - Duration::from_secs(u64::from(case == 11))
                );
            }
            7 | 10 => assert!(matches!(
                response,
                Err(BootstrapError::AuthorityUnavailable)
            )),
            _ => assert!(matches!(response, Err(BootstrapError::Denied))),
        }
        assert_eq!(readback.calls.get(), 1);
        let floor_calls = usize::from(matches!(case, 0 | 10 | 11));
        assert_eq!(recovery.calls.get(), floor_calls, "case {case}");

        let expired = InstalledReadScope {
            deadline: Instant::now(),
            ..lookup
        };
        assert!(matches!(pins.lookup(&expired), Err(BootstrapError::Denied)));
        assert_eq!(
            readback.calls.get(),
            1,
            "expired input must not contact the controller"
        );
        assert_eq!(recovery.calls.get(), floor_calls);
    }
}
