//! Disposable native Auth and actual platform login custody for the existing
//! one-listener fixture. No live accounts, no production enrollment.
use super::{ROUTER, TENANT, current, now};
use arcum_core::{Authority, Class, CoreError, CreatePrincipal, Effect, FileRack, Rack, Role};
use mini_horizon_canonical_runtime::{
    gateway::{Identity, Principal},
    native_auth::{LoginConfig, NativeAuthIdentity, NativeLoginCustody, SESSION_ACTION},
};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

const AUD: &str = "https://terminal-lab.invalid/identity";
const REDIRECT: &str = "https://terminal-lab.invalid/callback";
const BROWSER: [u8; 32] = [61; 32];

struct TimedIdentity(NativeAuthIdentity);
impl Identity for TimedIdentity {
    fn resolve(&self, pin: &[u8; 32], now: u64) -> Option<Principal> {
        let when = std::time::Instant::now();
        let result = self.0.resolve(pin, now);
        println!(
            "NATIVE-AUTH-RESOLVE allowed={} elapsed={}ms",
            result.is_some(),
            when.elapsed().as_millis()
        );
        result
    }
}

pub struct NativeFixture {
    pub identity: Arc<dyn Identity>,
    pub pin: [u8; 32],
    pub expires: u64,
    authority: Arc<Mutex<Authority>>,
    custody: Arc<NativeLoginCustody>,
    owner: Zeroizing<String>,
    member_access: Zeroizing<String>,
    policy_id: String,
    subject_selector: String,
    resource: String,
}

fn test_rack(root: &Path) -> Box<dyn Rack> {
    let mode = std::env::var("AMF_PLATFORM_AUTH_RACK").unwrap_or_else(|_| "0".into());
    match (
        mode.as_str(),
        std::env::var_os("AMF_PLATFORM_AUTH_CONNECTION"),
    ) {
        ("0", None) => Box::new(FileRack::memory()),
        ("1", Some(connection)) => {
            let connection = std::path::PathBuf::from(connection);
            assert!(connection.is_absolute());
            assert!(
                connection
                    .canonicalize()
                    .unwrap()
                    .starts_with(root.canonicalize().unwrap().join("auth-db"))
            );
            #[cfg(feature = "native-auth-rack")]
            {
                Box::new(arcum_store::SsdbRack::open(connection).unwrap())
            }
            #[cfg(not(feature = "native-auth-rack"))]
            {
                panic!("persistent Auth fixture requires native-auth-rack")
            }
        }
        _ => panic!("persistent Auth fixture selector/connection mismatch"),
    }
}

impl NativeFixture {
    pub fn new(root: &Path) -> Self {
        let mut auth = Authority::new(test_rack(root), [57; 32], "auth-lab.invalid").unwrap();
        let root_token = auth
            .bootstrap("lab-root", "Synthetic-root-password-82")
            .unwrap();
        auth.open_tenant(
            &root_token.access_token,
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
        let mut principal = current();
        principal.expires = now() + 90;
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

        let authority = Arc::new(Mutex::new(auth));
        let custody = NativeLoginCustody::new(
            authority.clone(),
            LoginConfig {
                issuer: "https://auth-lab.invalid".into(),
                client_id: client.client_id.clone(),
                redirect: REDIRECT.into(),
                audience: AUD.into(),
                tenant: TENANT.into(),
                router: ROUTER.into(),
            },
        )
        .unwrap();
        let when = std::time::Instant::now();
        let started = custody.begin(BROWSER, principal.clone(), now()).unwrap();
        let code = authority
            .lock()
            .unwrap()
            .authorize_code(
                &login.access_token,
                &client.client_id,
                REDIRECT,
                &started.challenge,
                &["openid".into()],
                true,
                &started.nonce,
                &[AUD.into()],
                &[],
            )
            .unwrap();
        assert!(
            custody
                .finish([62; 32], &started.state, &code.code, now())
                .is_none()
        );
        let pin = custody
            .finish(BROWSER, &started.state, &code.code, now())
            .unwrap();
        assert!(
            custody
                .finish(BROWSER, &started.state, &code.code, now())
                .is_none()
        );
        let identity = NativeAuthIdentity::new(
            authority.clone(),
            custody.clone(),
            TENANT.into(),
            ROUTER.into(),
            AUD.into(),
        )
        .unwrap();
        // finish already completed the canonical membership checks. The
        // first real platform request below checks current authority again;
        // don't consume two extra logical wakes merely to duplicate test setup.
        println!(
            "NATIVE-AUTH-PLATFORM-LOGIN-CUSTODY-PASS elapsed={}ms",
            when.elapsed().as_millis()
        );
        Self {
            identity: Arc::new(TimedIdentity(identity)),
            pin,
            expires: principal.expires,
            authority,
            custody,
            owner: Zeroizing::new(owner.access_token),
            member_access: Zeroizing::new(login.access_token),
            policy_id: policy.id,
            subject_selector,
            resource,
        }
    }

    /// Drain only the disposable member's original logical Auth wake budget
    /// with already authorized reads. Do not lower/raise limits, alter time,
    /// suspend the principal or count a storage failure as budget exhaustion.
    pub fn exhaust_member_wake_budget(&self) {
        use mini_horizon_canonical_runtime::auth_session::CurrentAuthSessions;
        assert!(self.custody.current(&self.pin).is_some());
        let started = std::time::Instant::now();
        // Resolve the exact current session repeatedly. Each canonical
        // membership resolution preserves two logical wakes. Confirm the
        // precise cause independently with an ordinary already authorized
        // read against the same principal, not a mapped Gateway denial.
        for _ in 0..16 {
            let at = now();
            assert!(at < self.expires, "member session expired instead of exhausting budget");
            assert!(started.elapsed() < std::time::Duration::from_secs(60),
                "wake window elapsed before exact budget refusal");
            if self.identity.resolve(&self.pin, at).is_some() {
                continue;
            }
            let mut authority = self.authority.lock().unwrap();
            authority.set_resource(None);
            authority.set_presentation(None);
            authority.set_cert_proof(None);
            match authority.authorize(&self.member_access, SESSION_ACTION, &self.resource) {
                Err(CoreError::Switch { reason, .. }) if reason == "wake budget exhausted" => {
                    println!("E5-NATIVE-AUTH-LOGICAL-WAKE-BUDGET-EXHAUSTED");
                    return;
                }
                _ => panic!("native member refused for a reason other than exact logical wake budget"),
            }
        }
        panic!("original logical wake budget was not exhausted");
    }

    /// Exercise real custody logout once, then independently check the local
    /// binding is gone. Canonical revocation cannot be claimed if the issuer
    /// exhausted its logical wake budget.
    pub fn logout_after_budget_exhausted(&self) {
        use mini_horizon_canonical_runtime::auth_session::CurrentAuthSessions;
        assert!(self.custody.current(&self.pin).is_some());
        assert!(!self.custody.logout([62; 32], &self.pin));
        assert!(self.custody.current(&self.pin).is_some());
        assert!(!self.custody.logout(BROWSER, &self.pin),
            "canonical logout unexpectedly confirmed after exact budget refusal");
        assert!(self.custody.current(&self.pin).is_none());
        println!("E5-NATIVE-LOCAL-LOGOUT-CLOSED-CANONICAL-REVOCATION-UNCONFIRMED");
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
        assert!(!self.custody.logout([62; 32], &self.pin));
        assert!(self.custody.logout(BROWSER, &self.pin));
        assert!(!self.custody.logout(BROWSER, &self.pin));
    }
}
