//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Synthetic embedding only. No installed registration or authenticated session.
use arcum_domain::ship::{PilotKind, ShipContext, ShipMembership, ShipMemberships, ShipRole};
use arcum_domain::zero_app_client::{
    Account, AccountCredential, AccountKind, AccountPublicView, AccountStatus, MembershipLevel,
    MembershipType, OperatorOnly,
};
use mini_horizon_v2::bindings::ResourceScope;
use mini_horizon_v2::bindings::{
    BindRequest, BindingError, OperationAuthority, ProviderState, Scope,
};
use mini_horizon_v2::bootstrap::Selection;
use mini_horizon_v2::bootstrap::{AppVerifier, BootstrapError, Manifest, Requirement, VerifiedApp};
use mini_horizon_v2::contracts::AppResourceId;
use mini_horizon_v2::contracts::{
    CapabilityDescriptor, CapabilityId, ClientDescriptor, ClientId, OperationId,
    ProviderDescriptor, ProviderId, PublisherId, SupportedVersions, TenantId, Version,
};
use mini_horizon_v2::local_runtime::LocalRuntime;
use std::cell::RefCell;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use uuid::Uuid;

const SELL: &str = "fixture.sellxbuy";
const OTHER: &str = "fixture.terminal";
const ABSENT: [&str; 2] = ["fixture.ssdb", "fixture.vault"];

fn version() -> Version {
    Version {
        major: NonZeroU32::MIN,
        minor: 0,
        patch: 0,
    }
}
fn manifest(id: &str) -> Manifest {
    let mut app = Manifest {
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
    };
    // Test-only capability names. Neither is installed or granted.
    for name in ABSENT {
        app.requirements.push(Requirement {
            capability: CapabilityId::new(name).unwrap(),
            versions: SupportedVersions::new(NonZeroU32::MIN, 0, 0).unwrap(),
            required: false,
            operations: [OperationId::new("resolve").unwrap()].into(),
        });
    }
    app
}

fn roster(ship: Uuid, revision: u64) -> ShipMemberships {
    let members = [ShipRole::Master, ShipRole::Crew]
        .into_iter()
        .enumerate()
        .map(|(i, role)| ShipMembership {
            id: Uuid::from_u128(10 + i as u128),
            user_id: Uuid::from_u128(1 + i as u128),
            ship_id: ship,
            role,
            pilot_kind: PilotKind::Human,
            active: true,
            revision: 1,
            assigned_by: None,
            assigned_by_kind: None,
        })
        .collect();
    ShipMemberships::validate(ship, revision, members).unwrap()
}

struct Lab {
    account: AccountPublicView,
    current: RefCell<ShipMemberships>,
    selected: ShipContext,
}

fn lab(user: u128) -> Lab {
    lab_with_status(user, AccountStatus::Active)
}

fn lab_with_status(user: u128, status: AccountStatus) -> Lab {
    // Construct the actual shared Item 2 account model with its explicit
    // legacy-only credential marker, not a password or a real token. The
    // in-memory trust adapter is synthetic and cannot authenticate this user.
    let source = Account {
        account_id: Uuid::from_u128(user),
        account_kind: AccountKind::Human,
        handle: format!("lab{user}"),
        display_name: "Synthetic Pilot".into(),
        credential: AccountCredential::Legacy(OperatorOnly::OperatorToken),
        membership_type: MembershipType::Subscription,
        membership_level: MembershipLevel::Lvl2,
        status,
        created_at: 1,
        revision: 1,
        deleted_at: (status == AccountStatus::Deleted).then_some(2),
        ban_reason: (status == AccountStatus::Banned).then(|| "Synthetic test".into()),
        banned_by: (status == AccountStatus::Banned).then_some(Uuid::from_u128(90)),
        banned_at: (status == AccountStatus::Banned).then_some(2),
    };
    source.validate().unwrap();
    let account = source.public_view(Default::default());
    let current = roster(Uuid::from_u128(100), 1);
    Lab {
        selected: current.select(account.account_id).unwrap(),
        current: RefCell::new(current),
        account,
    }
}

impl AppVerifier for Lab {
    fn verify(&self, evidence: &[u8], app: &Manifest) -> Result<VerifiedApp, BootstrapError> {
        // Fixed lab evidence labels, never a login token.
        let id = match evidence {
            b"sell" => SELL,
            b"terminal" => OTHER,
            _ => return Err(BootstrapError::Denied),
        };
        if app != &manifest(id) {
            return Err(BootstrapError::Denied);
        }
        Ok(VerifiedApp {
            tenant: TenantId::new("fixture.tenant").unwrap(),
            client: ClientId::new(id).unwrap(),
            publisher: PublisherId::new("fixture.publisher").unwrap(),
        })
    }
}

fn resource(id: &str) -> ResourceScope {
    ResourceScope {
        id: AppResourceId::new(id).unwrap(),
        generation: NonZeroU64::MIN,
    }
}

impl OperationAuthority for Lab {
    fn grant_revision(&self, _: &Scope) -> Result<NonZeroU64, BindingError> {
        Err(BindingError::Denied)
    }

    fn resource_grant_revision(&self, s: &Scope) -> Result<NonZeroU64, BindingError> {
        let target = match s.client.as_str() {
            SELL => "fixture.orders",
            OTHER => "fixture.inventory",
            _ => return Err(BindingError::Denied),
        };
        if self.account.status != AccountStatus::Active
            || self.account.account_id != self.selected.user_id()
            || self.selected.ship_id() != Uuid::from_u128(100)
            || self
                .current
                .borrow()
                .require_master(&self.selected)
                .is_err()
            || s.tenant.as_str() != "fixture.tenant"
            || s.capability.as_str() != "arcum.host.arithmetic"
            || s.operation.as_str() != "checked-add"
            || s.provider.as_str() != "arcum.host.native"
            || s.provider_generation.get() != 2
            || s.contract != version()
            || s.resource.as_ref() != Some(&resource(target))
        {
            return Err(BindingError::Denied);
        }
        Ok(NonZeroU64::MIN)
    }
}

fn setup(auth: &Lab) -> (LocalRuntime<'_>, Manifest, Manifest) {
    let mut runtime = LocalRuntime::new(auth, auth, NonZeroUsize::MIN, NonZeroUsize::MIN);
    let one = manifest(SELL);
    let two = manifest(OTHER);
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
        bindings
            .require_resource(&tenant, &requirement.capability, operation)
            .unwrap();
    }
    let sell = runtime.enroll_client(b"sell", one.clone()).unwrap();
    let other = runtime.enroll_client(b"terminal", two.clone()).unwrap();
    assert_eq!(sell.identity.tenant, other.identity.tenant);
    assert_ne!(sell.identity.client, other.identity.client);
    assert_ne!(sell.manifest_fingerprint, other.manifest_fingerprint);
    (runtime, one, two)
}

fn request(r: &Requirement) -> BindRequest<'_> {
    BindRequest {
        capability: &r.capability,
        operation: r.operations.first().unwrap(),
    }
}

#[test]
fn same_master_and_ship_do_not_share_app_authority() {
    let auth = lab(1);
    let (mut runtime, sell, terminal) = setup(&auth);
    let orders = resource("fixture.orders");
    let inventory = resource("fixture.inventory");
    assert!(matches!(
        runtime.client(&sell, b"terminal"),
        Err(BootstrapError::Denied)
    ));
    let bound = {
        let client = runtime.client(&sell, b"sell").unwrap();
        let req = &sell.requirements[0];
        let own = client.bind_resource(request(req), orders.clone()).unwrap();
        client.verify_resource_binding(&own, &orders).unwrap();
        let stale_resource = ResourceScope {
            id: orders.id.clone(),
            generation: NonZeroU64::new(2).unwrap(),
        };
        assert!(matches!(
            client.bind_resource(request(req), stale_resource.clone()),
            Err(BindingError::Denied)
        ));
        assert!(
            client
                .verify_resource_binding(&own, &stale_resource)
                .is_err()
        );
        assert!(client.bind(request(req)).is_err());
        assert!(matches!(
            client.bind_resource(request(req), inventory.clone()),
            Err(BindingError::Denied)
        ));
        let plan = client.plan().unwrap();
        for absent in &sell.requirements[1..] {
            assert!(matches!(
                plan.selections.get(&absent.capability),
                Some(Selection::MissingCapability)
            ));
            assert!(client.bind(request(absent)).is_err());
        }
        own
    };
    let client = runtime.client(&terminal, b"terminal").unwrap();
    let req = &terminal.requirements[0];
    let own = client
        .bind_resource(request(req), inventory.clone())
        .unwrap();
    client.verify_resource_binding(&own, &inventory).unwrap();
    assert_eq!(
        client.verify_resource_binding(&bound, &orders),
        Err(BindingError::Denied)
    );
    assert!(matches!(
        client.bind_resource(request(req), orders),
        Err(BindingError::Denied)
    ));
}

#[test]
fn ship_permission_is_current_and_independent_of_app_enrollment() {
    for user in [1, 2] {
        let auth = lab(user);
        let (mut runtime, sell, _) = setup(&auth);
        let client = runtime.client(&sell, b"sell").unwrap();
        let orders = resource("fixture.orders");
        let bind = || client.bind_resource(request(&sell.requirements[0]), orders.clone());
        if user == 2 {
            assert!(matches!(bind(), Err(BindingError::Denied)));
            continue;
        }
        let bound = bind().unwrap();
        for (ship, revision) in [(100, 2), (101, 1)] {
            *auth.current.borrow_mut() = roster(Uuid::from_u128(ship), revision);
            assert!(client.verify_resource_binding(&bound, &orders).is_err());
            assert!(matches!(bind(), Err(BindingError::Denied)));
        }
    }
}

#[test]
fn inactive_shared_account_cannot_use_enrolled_client() {
    for status in [AccountStatus::Banned, AccountStatus::Deleted] {
        let auth = lab_with_status(1, status);
        let (mut runtime, sell, terminal) = setup(&auth);
        // Enrollment is app metadata, not proof of account permission.
        for (app, proof, id) in [
            (&sell, b"sell".as_slice(), "fixture.orders"),
            (&terminal, b"terminal".as_slice(), "fixture.inventory"),
        ] {
            let client = runtime.client(app, proof).unwrap();
            assert!(matches!(
                client.bind_resource(request(&app.requirements[0]), resource(id)),
                Err(BindingError::Denied)
            ));
        }
    }
}
