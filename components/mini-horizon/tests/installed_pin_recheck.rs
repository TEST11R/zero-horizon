use mini_horizon_v2::{
    bootstrap::{
        BootstrapError, InstalledPublication, InstalledReadScope, InstalledRegistrationSource,
        InstalledRowRead, InstalledRowState, Manifest, NativeInstalledObservation,
        NativeInstalledReader, NativeInstalledRegistrationSource, ProtectedInstalledPin,
        ProtectedInstalledPins, RegistrationView, VerifiedApp,
    },
    contracts::{ClientDescriptor, ClientId, PublisherId, TenantId, Version},
};
use std::{
    cell::Cell,
    num::{NonZeroU32, NonZeroU64},
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
enum Change {
    None,
    Revoke,
    Replace,
    MoveFloor,
    Expire,
    Shorten,
    Extend,
}

struct InstalledFixture {
    registration: RegistrationView,
    publication: InstalledPublication,
    during_read: Change,
    native_rechecked: Cell<bool>,
    pin_reads: Cell<usize>,
    deadline: Instant,
}

impl ProtectedInstalledPins for InstalledFixture {
    fn lookup(
        &self,
        scope: &InstalledReadScope<'_>,
    ) -> Result<ProtectedInstalledPin, BootstrapError> {
        assert_eq!(scope.identity, &self.registration.identity);
        assert_eq!(
            scope.manifest_fingerprint,
            self.registration.manifest_fingerprint
        );
        self.pin_reads.set(self.pin_reads.get() + 1);
        let mut pin = ProtectedInstalledPin {
            registration: self.registration.clone(),
            floor: self.publication,
            valid_until: self.deadline - Duration::from_secs(2),
        };
        if self.native_rechecked.get() {
            assert_eq!(scope.deadline, pin.valid_until);
            match self.during_read {
                Change::None => {}
                Change::Revoke => return Err(BootstrapError::Denied),
                Change::Replace => {
                    pin.registration.deployment_revision = NonZeroU64::new(2).unwrap()
                }
                Change::MoveFloor => pin.floor.generation = NonZeroU64::new(2).unwrap(),
                Change::Expire => pin.valid_until = Instant::now(),
                Change::Shorten => pin.valid_until -= Duration::from_secs(1),
                Change::Extend => pin.valid_until = self.deadline,
            }
        }
        Ok(pin)
    }
}

impl NativeInstalledReader for InstalledFixture {
    fn read(
        &self,
        _: &InstalledReadScope<'_>,
        _: &ProtectedInstalledPin,
    ) -> Result<NativeInstalledObservation, BootstrapError> {
        Ok(NativeInstalledObservation {
            row: InstalledRowRead {
                publication: self.publication,
                row_revision: NonZeroU64::MIN,
                state: InstalledRowState::Active,
                registration: self.registration.clone(),
            },
            valid_until: self.deadline,
        })
    }

    fn recheck(
        &self,
        _: &InstalledReadScope<'_>,
        _: &ProtectedInstalledPin,
    ) -> Result<InstalledPublication, BootstrapError> {
        self.native_rechecked.set(true);
        Ok(self.publication)
    }
}

#[test]
fn a_matching_active_row_cannot_override_a_changed_or_expired_authority_pin() {
    let identity = VerifiedApp {
        tenant: TenantId::new("lab.tenant").unwrap(),
        client: ClientId::new("lab.application").unwrap(),
        publisher: PublisherId::new("lab.publisher").unwrap(),
    };
    let version = Version {
        major: NonZeroU32::MIN,
        minor: 0,
        patch: 0,
    };
    let manifest = Manifest {
        client: ClientDescriptor {
            id: identity.client.clone(),
            publisher: identity.publisher.clone(),
            manifest_version: version,
        },
        requirements: Vec::new(),
    };
    let fingerprint = manifest.fingerprint().unwrap();
    for (change, cutoff) in [
        (Change::None, Some(2)),
        (Change::Revoke, None),
        (Change::Replace, None),
        (Change::MoveFloor, None),
        (Change::Expire, None),
        (Change::Shorten, Some(3)),
        (Change::Extend, Some(2)),
    ] {
        let fixture = InstalledFixture {
            registration: RegistrationView {
                identity: identity.clone(),
                manifest_version: version,
                manifest_fingerprint: fingerprint,
                deployment_revision: NonZeroU64::MIN,
            },
            publication: InstalledPublication {
                building: [1; 16],
                rack: [2; 16],
                epoch: NonZeroU64::MIN,
                generation: NonZeroU64::MIN,
            },
            during_read: change,
            native_rechecked: Cell::new(false),
            pin_reads: Cell::new(0),
            deadline: Instant::now() + Duration::from_secs(5),
        };
        let source = NativeInstalledRegistrationSource::new(&fixture, &fixture);
        let result = source.read_active(InstalledReadScope {
            identity: &identity,
            manifest_version: version,
            manifest_fingerprint: fingerprint,
            deadline: fixture.deadline,
        });
        assert_eq!(fixture.pin_reads.get(), 2);
        if let Some(seconds) = cutoff {
            let active = result.unwrap();
            assert_eq!(active.registration, fixture.registration);
            assert_eq!(
                active.valid_until,
                fixture.deadline - Duration::from_secs(seconds)
            );
        } else {
            assert!(matches!(result, Err(BootstrapError::Denied)));
        }
    }
}
