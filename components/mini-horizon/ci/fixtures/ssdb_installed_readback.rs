//! Disposable, file-only fixture. The byte layout and installer decisions
//! are fixtures, not a production registry schema or authenticated app.
use mini_horizon_v2::{
    bootstrap::{
        InstalledPublication, InstalledRowRead, InstalledRowState, Manifest, RegistrationView,
        VerifiedApp, confirm_installed_row,
    },
    contracts::{ClientDescriptor, ClientId, PublisherId, TenantId, Version},
};
use ssdb_storage::{Flat, FlatKey, Identity, Mutation, RequestId, Scope, commit_once, provision};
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
    let row = flat.get(KEY).unwrap()?;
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
    assert!(
        confirm_installed_row(
            &wrong,
            floor,
            read(&path, scope, &key, &pin).unwrap(),
            floor
        )
        .is_err()
    );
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
    assert!(
        confirm_installed_row(
            &pin,
            newer_floor,
            read(&path, scope, &key, &pin).unwrap(),
            floor
        )
        .is_err()
    );
    let mut other_epoch = floor;
    other_epoch.epoch = nz(2);
    assert!(
        confirm_installed_row(
            &pin,
            other_epoch,
            read(&path, scope, &key, &pin).unwrap(),
            floor
        )
        .is_err()
    );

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
