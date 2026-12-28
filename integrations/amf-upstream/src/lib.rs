//! Trusted host composition: install with NativeBridge::with_amf_upstream(upstream(node)).
//! No private Git dependencies enter the default Terminal build.
use mini_horizon_canonical_runtime::gateway::{Call, Node, Session};
pub mod local;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

/// JSON inside the canonical AMF payload. No caller, tools, model path or route.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferRequest {
    pub prompt: String,
    pub max_tokens: u16,
}
impl InferRequest {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > 4096 || bytes.first() != Some(&b'{') {
            return None;
        }
        let r: Self = serde_json::from_slice(bytes).ok()?;
        (!r.prompt.trim().is_empty()
            && r.prompt.len() <= 2048
            && !r.prompt.contains('\0')
            && (1..=128).contains(&r.max_tokens))
        .then_some(r)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferResult {
    pub text: String,
    pub tokens: u16,
    pub nonce: [u8; 16],
    pub caller: String,
    pub request_digest: String,
    pub metadata_digest: String,
}

impl InferResult {
    fn checked(bytes: &[u8], req: &Request, limit: u16, metadata: &str) -> Option<Self> {
        if bytes.len() > 8192 || bytes.first() != Some(&b'{') {
            return None;
        }
        let r: Self = serde_json::from_slice(bytes).ok()?;
        (r.nonce == req.nonce
            && r.request_digest == amf_contracts::sha256_digest(&req.payload)
            && r.metadata_digest == metadata
            && (1..=limit).contains(&r.tokens)
            && !r.text.trim().is_empty()
            && r.text.len() <= 4096
            && !r.text.contains('\0'))
        .then_some(r)
    }
}

pub type Upstream =
    Arc<dyn Fn(&[u8; 32], &str, &str, u64, &str, Value) -> Option<Value> + Send + Sync>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    service: String,
    operation: String,
    payload: Vec<u8>,
    revision: u64,
    digest: String,
    nonce: [u8; 16],
    expires: u64,
}

pub type SessionResolver = Arc<dyn Fn(&[u8; 32]) -> Option<(String, String, u64)> + Send + Sync>;

/// Bind a trusted deployment mapping to exactly one Ship. The host resolver
/// rereads protected sessions and selects a current registry member on each use.
pub struct TerminalIdentity {
    pub tenant: String,
    pub router: String,
    pub ship: String,
    pub resolve_session: SessionResolver,
}

impl mini_horizon_canonical_runtime::gateway::Identity for TerminalIdentity {
    fn resolve(
        &self,
        pin: &[u8; 32],
        now: u64,
    ) -> Option<mini_horizon_canonical_runtime::gateway::Principal> {
        let (ship, pilot, expires) = (self.resolve_session)(pin)?;
        if ship != self.ship || expires <= now || pilot.is_empty() || ship.is_empty() {
            return None;
        }
        Some(mini_horizon_canonical_runtime::gateway::Principal {
            tenant: self.tenant.clone(),
            router: self.router.clone(),
            ship,
            pilot,
            expires,
        })
    }
}

pub fn terminal_factory(
    port: Arc<mini_horizon_canonical_runtime::SsdbCanonicalAmfPort>,
    tenant: String,
    router: String,
    ship: String,
    destination: Option<Arc<dyn mini_horizon_canonical_runtime::gateway::Destination>>,
) -> Box<dyn FnOnce(SessionResolver) -> Upstream + Send> {
    Box::new(move |resolve_session| {
        let identity = TerminalIdentity {
            tenant: tenant.clone(),
            router: router.clone(),
            ship,
            resolve_session,
        };
        upstream(Node::new(
            port,
            tenant,
            router,
            Some(Arc::new(identity)),
            destination,
        ))
    })
}

pub fn upstream(node: Node) -> Upstream {
    bound_upstream(node, None)
}
fn bound_upstream(node: Node, local: Option<Arc<local::Local>>) -> Upstream {
    let service = Mutex::new(node);
    Arc::new(move |pin, ship, pilot, expires, method, params| {
        let session = Session { pin, ship, pilot };
        let mut node = service.lock().ok()?;
        match method {
            "amf/status" if params.is_null() || params == json!({}) => {
                let observed = node.observe(&session).ok()?;
                let services: Vec<_> = observed
                    .services
                    .iter()
                    .map(|s| {
                        json!({
                            "service": s.service_id, "provider": s.provider_id,
                            "operations": s.operations.iter().map(|o| &o.name).collect::<Vec<_>>()
                        })
                    })
                    .collect();
                Some(json!({"revision":observed.pin.policy_revision,
                    "digest":observed.pin.digest,"expires":observed.pin.expires_at_unix.min(expires),
                    "services":services,"guard":"required_per_call","anp_ready":false}))
            }
            "amf/call" => {
                let req: Request = serde_json::from_value(params).ok()?;
                if req.expires > expires {
                    return None;
                }
                let observed = node.observe(&session).ok()?;
                if req.revision != observed.pin.policy_revision || req.digest != observed.pin.digest
                {
                    return None;
                }
                let inference = if req.operation == "ai.infer" {
                    let input = InferRequest::decode(&req.payload)?;
                    let descriptor = observed
                        .services
                        .iter()
                        .find(|s| s.service_id == req.service)?;
                    if req.service != "ai.local-inference"
                        || descriptor.provider_id != "ai.local-llm"
                        || !descriptor.operations.iter().any(|op| {
                            op.name == req.operation
                                && op.effect == mini_horizon_v2::amf_adapter::AmfEffect::Write
                        })
                    {
                        return None;
                    }
                    Some((input.max_tokens, &descriptor.metadata_digest))
                } else {
                    None
                };
                // The node lock serializes dispatch and its temporary session binding.
                if let Some(cpu) = &local {
                    cpu.begin(*pin, inference?.1)?;
                }
                let result = node.dispatch(
                    &session,
                    &Call {
                        pin: &observed.pin,
                        service: &req.service,
                        operation: &req.operation,
                        payload: &req.payload,
                        expires: req.expires,
                        nonce: req.nonce,
                    },
                );
                if let Some(cpu) = &local {
                    cpu.clear()?;
                }
                let result = result.ok()?;
                if let Some((limit, metadata)) = inference {
                    let output = InferResult::checked(&result, &req, limit, metadata)?;
                    let expected = mini_horizon_canonical_runtime::gateway::Principal {
                        tenant: observed.pin.tenant.clone(),
                        router: observed.pin.app_router.clone(),
                        ship: ship.into(),
                        pilot: pilot.into(),
                        expires,
                    }
                    .caller()
                    .ok()?;
                    if output.caller != expected {
                        return None;
                    }
                    // Re-resolve the same authenticated session after a slow effect.
                    let current = node.observe(&session).ok()?;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .ok()?
                        .as_secs();
                    if now >= req.expires
                        || current.pin.digest != req.digest
                        || current.pin.policy_revision != req.revision
                        || current.pin.generation != observed.pin.generation
                    {
                        return None;
                    }
                }
                Some(json!({"payload":result}))
            }
            _ => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_accept_authority_from_rpc_parameters() {
        let params = json!({"service":"inventory","operation":"tools/call:lookup","payload":[123,125],
            "revision":7,"digest":"a".repeat(64),"nonce":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],"expires":100});
        assert!(serde_json::from_value::<Request>(params.clone()).is_ok());
        for field in [
            "ship",
            "tenant",
            "pilot",
            "router",
            "caller",
            "guard",
            "effect",
            "session_pin",
        ] {
            let mut bad = params.clone();
            bad[field] = json!("forged");
            assert!(serde_json::from_value::<Request>(bad).is_err());
        }
    }
}
