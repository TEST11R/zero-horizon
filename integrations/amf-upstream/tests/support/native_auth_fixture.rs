//! Disposable native Auth login and current membership for the existing
//! one-listener platform fixture. No live accounts, no production enrollment.
use super::{PIN, ROUTER, TENANT, current, now};
use arcum_core::{Authority, Class, CreatePrincipal, Effect, FileRack, Role};
use mini_horizon_canonical_runtime::{
    gateway::Identity,
    native_auth::{AuthSessionBinding, CurrentAuthSessions, NativeAuthIdentity, SESSION_ACTION},
};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const AUD: &str = "https://terminal-lab.invalid/identity";
const REDIRECT: &str = "https://terminal-lab.invalid/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

struct FixtureBinding(AuthSessionBinding);
impl CurrentAuthSessions for FixtureBinding {
    fn current(&self, pin: &[u8; 32]) -> Option<AuthSessionBinding> {
        (*pin == PIN).then(|| self.0.clone())
    }
}

pub struct NativeFixture {
    pub identity: Arc<dyn Identity>,
    pub expires: u64,
    authority: Arc<Mutex<Authority>>,
    owner: Zeroizing<String>,
    token: Zeroizing<String>,
    policy_id: String,
    subject_selector: String,
    resource: String,
}

impl NativeFixture {
    pub fn new() -> Self {
        let mut auth =
            Authority::new(Box::new(FileRack::memory()), [57; 32], "auth-lab.invalid").unwrap();
        let root = auth
            .bootstrap("lab-root", "Synthetic-root-password-82")
            .unwrap();
        auth.open_tenant(
            &root.access_token,
            TENANT,
            "tenant-owner",
            "Synthetic-owner-password-82",
        )
        .unwrap();
        let owner = auth
            .login(TENANT, "tenant-owner", "Synthetic-owner-password-82")
            .unwrap();
        let member = auth
            .create_principal(
                &owner.access_token,
                CreatePrincipal {
                    class: Class::Human,
                    name: "tenant-member".into(),
                    role: Role::Member,
                    password: Some("Synthetic-member-password-82".into()),
                    parent_id: None,
                    tools: vec![],
                },
            )
            .unwrap();
        let login = auth
            .login(TENANT, "tenant-member", "Synthetic-member-password-82")
            .unwrap();
        let client = auth
            .register_client(
                &owner.access_token,
                "terminal-lab",
                &[REDIRECT.into()],
                true,
            )
            .unwrap();
        let resources = vec![AUD.into()];
        let code = auth
            .authorize_code(
                &login.access_token,
                &client.client_id,
                REDIRECT,
                CHALLENGE,
                &["openid".into()],
                true,
                "native-fixture",
                &resources,
                &[],
            )
            .unwrap();
        let issued = auth
            .redeem_code(
                &client.client_id,
                None,
                &code.code,
                REDIRECT,
                VERIFIER,
                &resources,
                None,
                &[],
            )
            .unwrap();
        let expires = now() + 90;
        let mut principal = current();
        principal.expires = expires;
        let resource = principal.caller().unwrap();
        let subject_selector = format!("id:{}", member.principal.id);
        let policy = auth
            .add_policy(
                &owner.access_token,
                Effect::Allow,
                &subject_selector,
                SESSION_ACTION,
                &resource,
            )
            .unwrap();
        let token = Zeroizing::new(issued.access_token);
        let binding =
            AuthSessionBinding::new(PIN, 1, principal, member.principal.id, token.clone()).unwrap();
        let authority = Arc::new(Mutex::new(auth));
        let identity = Arc::new(
            NativeAuthIdentity::new(
                authority.clone(),
                Arc::new(FixtureBinding(binding)),
                TENANT.into(),
                ROUTER.into(),
                AUD.into(),
            )
            .unwrap(),
        );
        Self {
            identity,
            expires,
            authority,
            owner: Zeroizing::new(owner.access_token),
            token,
            policy_id: policy.id,
            subject_selector,
            resource,
        }
    }
    pub fn revoke_policy(&self) {
        self.authority
            .lock()
            .unwrap()
            .drop_policy(&self.owner, &self.policy_id)
            .unwrap();
    }
    pub fn renew_policy(&self) {
        self.authority
            .lock()
            .unwrap()
            .add_policy(
                &self.owner,
                Effect::Allow,
                &self.subject_selector,
                SESSION_ACTION,
                &self.resource,
            )
            .unwrap();
    }
    pub fn revoke_token(&self) {
        self.authority
            .lock()
            .unwrap()
            .revoke_token(&self.owner, &self.token)
            .unwrap();
    }
}
