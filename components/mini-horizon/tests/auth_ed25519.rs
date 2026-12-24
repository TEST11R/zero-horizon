use mini_horizon_v2::auth::{AuthAuthority, AuthError, LocalEd25519Authority};
use mini_horizon_v2::contracts::{
    ActionId, CapabilityId, ClientId, OperationId, PublisherId, TenantId, Version,
};
use mini_horizon_v2::invocation::ActionGrantScope;
use std::num::NonZeroU32;

fn version() -> Version {
    Version {
        major: NonZeroU32::MIN,
        minor: 0,
        patch: 0,
    }
}

fn scope() -> ActionGrantScope {
    ActionGrantScope {
        tenant: TenantId::new("fixture.tenant").unwrap(),
        app: ClientId::new("app.terminal").unwrap(),
        publisher: PublisherId::new("fixture.publisher").unwrap(),
        action: ActionId::new("sales.lead.qualify").unwrap(),
        version: version(),
        module: None,
        capability: CapabilityId::new("arcum.host.arithmetic").unwrap(),
        operation: OperationId::new("checked-add").unwrap(),
    }
}

#[test]
fn signed_enrollment_package_grant_and_revocation() {
    let mut auth = LocalEd25519Authority::from_seed([9; 32]);
    let tenant = TenantId::new("fixture.tenant").unwrap();
    let app = ClientId::new("app.terminal").unwrap();
    let publisher = PublisherId::new("fixture.publisher").unwrap();
    let enrollment = auth.sign_enrollment(&tenant, &app, &publisher, [3; 32]);
    auth.enroll_app(&enrollment).unwrap();

    let digest = [4; 32];
    let signature = auth.sign_package(&publisher, &digest);
    auth.verify_package(&publisher, &digest, &signature)
        .unwrap();
    let mut tampered = signature;
    tampered[0] ^= 0xff;
    assert_eq!(
        auth.verify_package(&publisher, &digest, &tampered)
            .unwrap_err(),
        AuthError::InvalidSignature
    );

    let grant_scope = scope();
    assert!(auth.check_action_grant(&grant_scope, None).is_err());
    let pass = auth.issue_action_grant(&grant_scope).unwrap();
    auth.check_action_grant(&grant_scope, Some(&pass)).unwrap();
    auth.revoke_grant(&pass.grant_id).unwrap();
    assert_eq!(
        auth.check_action_grant(&grant_scope, Some(&pass))
            .unwrap_err(),
        AuthError::Revoked
    );

    let pass = auth.issue_action_grant(&grant_scope).unwrap();
    auth.bump_policy_generation();
    assert_eq!(
        auth.check_action_grant(&grant_scope, Some(&pass))
            .unwrap_err(),
        AuthError::StaleGeneration
    );
}

#[test]
fn tampered_enrollment_is_denied() {
    let mut auth = LocalEd25519Authority::from_seed([8; 32]);
    let tenant = TenantId::new("fixture.tenant").unwrap();
    let app = ClientId::new("app.terminal").unwrap();
    let publisher = PublisherId::new("fixture.publisher").unwrap();
    let mut enrollment = auth.sign_enrollment(&tenant, &app, &publisher, [3; 32]);
    enrollment.signature[0] ^= 1;
    assert_eq!(
        auth.enroll_app(&enrollment).unwrap_err(),
        AuthError::InvalidSignature
    );
}
