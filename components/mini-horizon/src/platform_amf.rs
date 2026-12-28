//! Platform-owned AMF client ingress on the existing authenticated ZHIP.
//! No second listener, router, Guard, identity issuer, or workload engine.
use crate::bootstrap::VerifiedApp;
use serde::Deserialize;
use serde_json::Value;

pub const IPC_OP: &str = "platform_amf_v1";
const ACTION_PREFIX: &str = "arcum.amf.gateway";
pub const CAPABILITY: &str = "arcum.amf.gateway";
pub const PROVIDER: &str = "arcum.amf.native";
pub const OPERATION: &str = "access";
const MAX_REQUEST: usize = 32 * 1024;
pub(crate) const MAX_RESPONSE: usize = 24 * 1024;

// Intentionally not Debug: the session pin is private.
#[derive(Deserialize)]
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
            "amf/call" => request.params.is_object(),
            _ => false,
        };
        valid.then_some(request)
    }
}

/// Trusted platform composition only. The backend MUST independently
/// resolve the current Ship/pilot session, match the authenticated app
/// scope, check signed current connector metadata, canonical Guard and
/// independent destination authority before any effect. The app enrollment
/// and gateway-admission grant are not operation authority.
/// No reentrant call into the same HostRuntime mutex is permitted.
pub trait PlatformAmfGateway: Send + Sync {
    fn request(&self, app: &VerifiedApp, request: &GatewayRequest) -> Option<Value>;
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
