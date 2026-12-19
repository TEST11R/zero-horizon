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
