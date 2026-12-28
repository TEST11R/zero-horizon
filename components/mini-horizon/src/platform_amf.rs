//! Platform-owned AMF client ingress on the existing authenticated ZHIP.
//! No second listener, router, Guard, identity issuer, or workload engine.
use crate::bootstrap::VerifiedApp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const IPC_OP: &str = "platform_amf_v1";
const ACTION_PREFIX: &str = "arcum.amf.gateway";
pub const CAPABILITY: &str = "arcum.amf.gateway";
pub const PROVIDER: &str = "arcum.amf.native";
pub const OPERATION: &str = "access";
const MAX_REQUEST: usize = 32 * 1024;
pub(crate) const MAX_RESPONSE: usize = 24 * 1024;

// Intentionally not Debug: the session pin is private.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayRequest {
    pub session_pin: [u8; 32],
    pub ship: String,
    pub pilot: String,
    pub expires: u64,
    pub method: String,
    pub params: Value,
}

impl GatewayRequest {
    pub fn decode(raw: &str, now: u64) -> Option<Self> {
        if raw.len() > MAX_REQUEST || now == 0 {
            return None;
        }
        let request: Self = serde_json::from_str(raw).ok()?;
        let valid_id = |value: &str| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        };
        if request.session_pin == [0; 32]
            || request.expires <= now
            || !valid_id(&request.ship)
            || !valid_id(&request.pilot)
        {
            return None;
        }
        let valid = match request.method.as_str() {
            "amf/status" => {
                request.params.is_null() || request.params.as_object().is_some_and(|m| m.is_empty())
            }
            "amf/call" | "amf/submit" | "amf/result" => request.params.is_object(),
            _ => false,
        };
        valid.then_some(request)
    }
}

// Durable request custody is not a grant and is not a process-exit receipt.
// No prompt, credentials, session pin or output bytes are stored here.
/// Trusted backend declaration, not a health or authority claim.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BoundAiProviders {
    pub local_llm: bool,
    pub r2d2: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum ControlTarget {
    #[serde(rename = "endpoint")]
    Endpoint,
    #[serde(rename = "local-llm")]
    LocalLlm,
    #[serde(rename = "r2d2")]
    R2d2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct ControlSlot {
    pub enabled: bool,
    pub revision: u64,
}
impl Default for ControlSlot {
    fn default() -> Self {
        Self {
            enabled: true,
            revision: 1,
        }
    }
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct AmfControls {
    pub endpoint: ControlSlot,
    pub local_llm: ControlSlot,
    pub r2d2: ControlSlot,
}
impl AmfControls {
    pub(crate) fn slot(&self, target: ControlTarget) -> &ControlSlot {
        match target {
            ControlTarget::Endpoint => &self.endpoint,
            ControlTarget::LocalLlm => &self.local_llm,
            ControlTarget::R2d2 => &self.r2d2,
        }
    }
    pub(crate) fn slot_mut(&mut self, target: ControlTarget) -> &mut ControlSlot {
        match target {
            ControlTarget::Endpoint => &mut self.endpoint,
            ControlTarget::LocalLlm => &mut self.local_llm,
            ControlTarget::R2d2 => &mut self.r2d2,
        }
    }
    pub(crate) fn valid(&self) -> bool {
        [self.endpoint, self.local_llm, self.r2d2]
            .iter()
            .all(|s| s.revision > 0)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ControlChange {
    pub target: ControlTarget,
    pub enabled: bool,
    pub expected_revision: u64,
}
impl GatewayRequest {
    pub(crate) fn control_target(&self) -> ControlTarget {
        match (
            self.params.get("service").and_then(Value::as_str),
            self.params.get("operation").and_then(Value::as_str),
        ) {
            (Some("ai.local-inference"), Some("ai.infer")) => ControlTarget::LocalLlm,
            (Some("ai.distributed-intelligence"), Some("metric.calc")) => ControlTarget::R2d2,
            _ => ControlTarget::Endpoint,
        }
    }
}

pub(crate) const MAX_OWNED_AMF: usize = 256;
pub(crate) const MAX_OWNED_PER_APP: usize = 32;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum OwnedAmfState {
    Pending,
    OutcomeWithheld,
    ResultDigest([u8; 32]),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct OwnedAmfRecord {
    pub tenant: String,
    pub app: String,
    pub owner: [u8; 32],
    pub key: [u8; 32],
    pub request_digest: [u8; 32],
    pub ingress: [std::num::NonZeroU64; 4],
    #[serde(default)]
    pub control_fence: [u64; 2],
    pub created: u64,
    pub expires: u64,
    pub state: OwnedAmfState,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InferenceCall {
    service: String,
    operation: String,
    payload: Vec<u8>,
    revision: u64,
    digest: String,
    expires: u64,
    nonce: [u8; 16],
}

impl GatewayRequest {
    /// Exact local inference attempt identity. Malformed cross-service
    /// requests cannot reserve a receipt; canonical AMF still owns effect
    /// admission. A different session cannot burn this session's nonce.
    pub(crate) fn owned_inference(
        &self,
        owner: [u8; 32],
        now: u64,
        ingress: [std::num::NonZeroU64; 4],
        identity: &VerifiedApp,
    ) -> Result<Option<OwnedAmfRecord>, ()> {
        if self.method != "amf/call" {
            return Ok(None);
        }
        let service = self.params.get("service").and_then(Value::as_str);
        let operation = self.params.get("operation").and_then(Value::as_str);
        let cpu = service == Some("ai.local-inference") || operation == Some("ai.infer");
        let metric =
            service == Some("ai.distributed-intelligence") || operation == Some("metric.calc");
        if !cpu && !metric {
            return Ok(None);
        }
        let call: InferenceCall = serde_json::from_value(self.params.clone()).map_err(|_| ())?;
        let max = match (call.service.as_str(), call.operation.as_str()) {
            ("ai.local-inference", "ai.infer") => 4096,
            ("ai.distributed-intelligence", "metric.calc") => 1024,
            _ => return Err(()),
        };
        if call.payload.is_empty()
            || call.payload.len() > max
            || call.revision == 0
            || call.digest.len() != 64
            || !call
                .digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || call.nonce == [0; 16]
            || call.expires <= now
            || call.expires > self.expires
        {
            return Err(());
        }
        let digest = serde_json::to_vec(self).map_err(|_| ())?;
        let request_digest: [u8; 32] = Sha256::digest(digest).into();
        let key: [u8; 32] = Sha256::digest(
            serde_json::to_vec(&(
                "zh-amf-owned-attempt-v1",
                owner,
                self.session_pin,
                &self.ship,
                &self.pilot,
                call.nonce,
            ))
            .map_err(|_| ())?,
        )
        .into();
        Ok(Some(OwnedAmfRecord {
            tenant: identity.tenant.as_str().to_owned(),
            app: identity.client.as_str().to_owned(),
            owner,
            key,
            request_digest,
            ingress,
            control_fence: [0; 2],
            created: now,
            expires: call.expires,
            state: OwnedAmfState::Pending,
        }))
    }
}

/// Trusted platform composition only. The backend MUST independently
/// resolve the current Ship/pilot session, match the authenticated app
/// scope, check signed current connector metadata, canonical Guard and
/// independent destination authority before any effect. The app enrollment
/// and gateway-admission grant are not operation authority.
/// No reentrant call into the same HostRuntime mutex is permitted.
/// A live ingress fence supplied only by the existing runtime-owned job.
/// It must not hold the HostRuntime mutex when the backend invokes it.
pub type LiveIngress = std::sync::Arc<dyn Fn() -> bool + Send + Sync>;
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedCataloguePin {
    pub tenant: String,
    pub app_router: String,
    pub generation: u64,
    pub policy_revision: u64,
    pub digest: String,
    pub expires_at_unix: u64,
}
#[derive(Clone)]
pub struct OwnedGatewayResult {
    pub value: Value,
    pub pin: OwnedCataloguePin,
}

pub(crate) enum OwnedPoll {
    Pending,
    Withheld,
    Ready(OwnedGatewayResult),
}

/// Owner-controlled browser login on the existing platform listener. These
/// values contain no issuer credentials; only the local runtime owner may
/// supply a trusted browser/Ship/Pilot binding.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerLoginBegin {
    pub browser: [u8; 32],
    pub expected_revision: u64,
    pub ship: String,
    pub pilot: String,
    pub expires: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerLoginFinish {
    pub browser: [u8; 32],
    pub expected_revision: u64,
    pub state: String,
    pub code: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerLoginLogout {
    pub browser: [u8; 32],
    pub expected_revision: u64,
    pub pin: [u8; 32],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerLoginStart {
    pub issuer: String,
    pub client_id: String,
    pub redirect: String,
    pub audience: String,
    pub state: String,
    pub nonce: String,
    pub challenge: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerLoginSession {
    pub pin: [u8; 32],
    pub ship: String,
    pub pilot: String,
    pub expires: u64,
}

/// Bind the browser to this exact endpoint enable generation. Old pending
/// state cannot be consumed after an endpoint disable/re-enable transition.
pub(crate) fn login_browser(browser: &[u8; 32], revision: u64) -> Option<[u8; 32]> {
    if browser == &[0; 32] || revision == 0 {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"zh-amf-owner-login-v1");
    h.update(browser);
    h.update(revision.to_be_bytes());
    Some(h.finalize().into())
}

pub trait PlatformAmfGateway: Send + Sync {
    /// Optional trusted platform login custody. No application dispatch op
    /// may call these defaults. Actual network calls run outside HostRuntime.
    fn owner_login_begin(
        &self,
        _browser: [u8; 32],
        _ship: &str,
        _pilot: &str,
        _expires: u64,
        _now: u64,
    ) -> Option<OwnerLoginStart> {
        None
    }
    fn owner_login_finish(
        &self,
        _browser: [u8; 32],
        _state: &str,
        _code: &str,
        _now: u64,
    ) -> Option<OwnerLoginSession> {
        None
    }
    fn owner_login_logout(&self, _browser: [u8; 32], _pin: &[u8; 32]) -> bool {
        false
    }

    /// Non-authoritative infrastructure diagnostics for runtime owner only.
    /// Must never block on the runtime mutex or expose session credentials.
    fn owner_diagnostics(&self) -> Option<Value> {
        None
    }
    fn bound_ai_providers(&self) -> BoundAiProviders {
        BoundAiProviders::default()
    }

    fn request(&self, app: &VerifiedApp, request: &GatewayRequest) -> Option<Value>;
    /// Defaults deny: a backend that has not composed the owned effect
    /// fence cannot be used by asynchronous submission.
    fn request_owned(
        &self,
        _: &VerifiedApp,
        _: &GatewayRequest,
        _: LiveIngress,
    ) -> Option<OwnedGatewayResult> {
        None
    }
    /// Fresh result readback, not effect admission or a replay.
    fn revalidate_owned_result(
        &self,
        _: &VerifiedApp,
        _: &GatewayRequest,
        _: &OwnedCataloguePin,
        _: LiveIngress,
    ) -> bool {
        false
    }
}

/// Registries key actions by tenant and action ID. The deterministic scoped
/// ID lets different apps consume the same platform provider without sharing
/// an action owner or grant.
pub fn action_for(app: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{ACTION_PREFIX}.app.s{:x}", Sha256::digest(app.as_bytes()))
}

pub(crate) fn reserved(action: &str, capability: &str) -> bool {
    action == ACTION_PREFIX || action.starts_with("arcum.amf.gateway.") || capability == CAPABILITY
}

pub(crate) fn now_unix() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

#[cfg(test)]
mod owned_ai_tests {
    use super::*;
    use crate::contracts::{ClientId, PublisherId, TenantId};
    use std::num::NonZeroU64;

    #[test]
    fn exact_metric_ownership_rejects_crossed_pair_and_retains_shared_nonce_fence() {
        let app = VerifiedApp {
            tenant: TenantId::new("tenant-a").unwrap(),
            client: ClientId::new("arcum.terminal.v4").unwrap(),
            publisher: PublisherId::new("arcum.official").unwrap(),
        };
        let request = |service: &str, operation: &str, payload: Vec<u8>, session: [u8; 32]| {
            GatewayRequest {
                session_pin: session,
                ship: "ship-a".into(),
                pilot: "pilot-a".into(),
                expires: 200,
                method: "amf/call".into(),
                params: serde_json::json!({"service":service,"operation":operation,"payload":payload,"revision":7,"digest":"a".repeat(64),"expires":150,"nonce":([1u8;16])}),
            }
        };
        let ingress = [NonZeroU64::new(1).unwrap(); 4];
        let owned = |r: GatewayRequest| r.owned_inference([4; 32], 100, ingress, &app);
        let metric = owned(request(
            "ai.distributed-intelligence",
            "metric.calc",
            b"{\"samples\":[1]}".to_vec(),
            [2; 32],
        ))
        .unwrap()
        .unwrap();
        let cpu = owned(request(
            "ai.local-inference",
            "ai.infer",
            b"synthetic".to_vec(),
            [2; 32],
        ))
        .unwrap()
        .unwrap();
        assert_eq!(metric.key, cpu.key);
        assert_ne!(metric.request_digest, cpu.request_digest);
        assert!(
            owned(request(
                "ai.distributed-intelligence",
                "ai.infer",
                vec![1],
                [2; 32]
            ))
            .is_err()
        );
        assert!(owned(request("inventory", "metric.calc", vec![1], [2; 32])).is_err());
        assert!(
            owned(request(
                "ai.distributed-intelligence",
                "metric.calc",
                vec![1; 1025],
                [2; 32]
            ))
            .is_err()
        );
        let different = owned(request(
            "ai.distributed-intelligence",
            "metric.calc",
            vec![1],
            [3; 32],
        ))
        .unwrap()
        .unwrap();
        assert_ne!(metric.key, different.key);
    }
}

#[cfg(test)]
mod private_owned_method_tests {
    use super::*;
    #[test]
    fn public_gateway_rejects_private_owned_invocation_and_release_methods() {
        for (method, accepted) in [
            ("amf/call", true),
            ("amf/submit", true),
            ("amf/result", true),
            ("amf/owned-infer", false),
            ("amf/owned-result-check", false),
        ] {
            let raw = serde_json::json!({
                "session_pin": vec![1u8; 32],
                "ship": "ship-a", "pilot": "pilot-a", "expires": 100,
                "method": method, "params": {}
            })
            .to_string();
            assert_eq!(GatewayRequest::decode(&raw, 1).is_some(), accepted);
        }
    }
}
