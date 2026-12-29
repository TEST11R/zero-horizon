//! Trusted host composition: install with NativeBridge::with_amf_upstream(upstream(node)).
//! No private Git dependencies enter the default Terminal build.
use mini_horizon_canonical_runtime::gateway::{ClientCall, Denial, Node, Session};
#[cfg(feature = "native-durable")]
mod snapshot_delta;
#[cfg(feature = "native-durable")]
pub mod native_snapshot;
pub mod local;
#[cfg(feature = "platform-gateway")]
pub mod platform;
#[cfg(feature = "external-auth")]
pub mod startup;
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
    /// Host-managed evidence from the actual Zero Workload capture, not a
    /// Zero-native attestation. Synthetic external destinations omit this.
    #[serde(default)]
    pub workload_receipt: Option<InferenceReceipt>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceReceipt {
    pub task_id: u64,
    pub attempt: u64,
    pub admission: [u8; 32],
    pub execution: [u8; 32],
    pub artifact_metadata_digest: String,
    pub mode: String,
}

impl InferenceReceipt {
    pub fn verify_host_managed(&self) -> bool {
        use zero_workload::{OperatingMode, ReceiptFingerprint, SecurityProfile, TaskIdentity};
        self.mode == "host_managed_not_fully_activated"
            && self.task_id != 0
            && self.attempt != 0
            && self.admission != [0; 32]
            && self.artifact_metadata_digest == local::LocalCpu::metadata_digest()
            && self.execution
                == zero_workload::receipt::execution_fingerprint(
                    TaskIdentity {
                        task_id: self.task_id,
                        attempt: self.attempt,
                    },
                    OperatingMode::HostOs,
                    SecurityProfile::HostManaged,
                    ReceiptFingerprint(self.admission),
                    0,
                    1,
                )
                .0
    }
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
/// Optional trusted diagnostic observer. Only categorical denials are
/// surfaced: no payload, pin, credentials, or identity are passed.
pub type DenialObserver =
    Arc<dyn Fn(&'static str, &mini_horizon_canonical_runtime::gateway::Denial) + Send + Sync>;

fn report<T>(
    result: Result<T, mini_horizon_canonical_runtime::gateway::Denial>,
    phase: &'static str,
    observer: &Option<DenialObserver>,
) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(denial) => {
            if let Some(observer) = observer {
                observer(phase, &denial);
            }
            None
        }
    }
}

fn bound_upstream(node: Node, local: Option<Arc<local::Local>>) -> Upstream {
    bound_upstream_observed(node, local, None)
}

pub(crate) type CatalogueReadback = Arc<Mutex<Option<Value>>>;

fn bound_upstream_observed(
    node: Node,
    local: Option<Arc<local::Local>>,
    observer: Option<DenialObserver>,
) -> Upstream {
    bound_upstream_with_readback(node, local, observer, None)
}
fn bound_upstream_with_readback(
    node: Node,
    local: Option<Arc<local::Local>>,
    observer: Option<DenialObserver>,
    readback: Option<CatalogueReadback>,
) -> Upstream {
    let service = Mutex::new(node);
    Arc::new(move |pin, ship, pilot, expires, method, params| {
        let session = Session { pin, ship, pilot };
        let mut node = service.lock().ok()?;
        match method {
            "amf/status" if params.is_null() || params == json!({}) => {
                let Some(observed) = report(node.observe(&session), "catalogue", &observer) else {
                    if let Some(readback) = &readback
                        && let Ok(mut last) = readback.lock()
                    {
                        *last = None;
                    }
                    return None;
                };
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
                if let Some(readback) = &readback {
                    let at = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .ok()?
                        .as_secs();
                    let valid_until = observed.pin.expires_at_unix.min(expires);
                    let observation = json!({"revision":observed.pin.policy_revision,
                        "generation":observed.pin.generation,"digest":observed.pin.digest,
                        "observed_at":at,"valid_until":valid_until,"services":services});
                    if let Ok(mut slot) = readback.lock() {
                        *slot = (at < valid_until && observation.to_string().len() <= 16 * 1024)
                            .then_some(observation);
                    }
                }
                Some(json!({"revision":observed.pin.policy_revision,
                    "digest":observed.pin.digest,"expires":observed.pin.expires_at_unix.min(expires),
                    "services":services,"guard":"required_per_call","anp_ready":false}))
            }
            // Internal owned result check is unreachable from the public
            // GatewayRequest decoder. No effect or Guard consumption.
            "amf/owned-result-check" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Pin {
                    tenant: String,
                    app_router: String,
                    generation: u64,
                    policy_revision: u64,
                    digest: String,
                    expires_at_unix: u64,
                }
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Check {
                    call: Request,
                    pin: Pin,
                }
                let check: Check = serde_json::from_value(params).ok()?;
                let req = check.call;
                let cpu = local.is_some()
                    && req.service == "ai.local-inference"
                    && req.operation == "ai.infer"
                    && InferRequest::decode(&req.payload).is_some();
                #[cfg(feature = "r2d2-provider")]
                let metric = req.service == zero_horizon_r2d2_metric::SERVICE
                    && req.operation == zero_horizon_r2d2_metric::OPERATION
                    && zero_horizon_r2d2_metric::durable_destination::valid_payload(&req.payload);
                #[cfg(not(feature = "r2d2-provider"))]
                let metric = false;
                if (!cpu && !metric)
                    || req.expires > expires
                    || check.pin.policy_revision != req.revision
                    || check.pin.digest != req.digest
                    || req.expires > check.pin.expires_at_unix
                {
                    return None;
                }
                let pin = mini_horizon_v2::amf_adapter::AmfCataloguePin {
                    tenant: check.pin.tenant,
                    app_router: check.pin.app_router,
                    generation: check.pin.generation,
                    policy_revision: check.pin.policy_revision,
                    digest: check.pin.digest,
                    expires_at_unix: check.pin.expires_at_unix,
                };
                // The worker never releases output to a caller. Perform the
                // same canonical two-current-identity result-release check
                // here, against its exact observed pin, once at disclosure.
                report(
                    node.revalidate_effect_result(&session, &pin, &req.service, req.expires),
                    "owned-result-post",
                    &observer,
                )?;
                Some(json!({"current":true}))
            }
            "amf/call" | "amf/owned-infer" => {
                let req: Request = serde_json::from_value(params).ok()?;
                if method == "amf/owned-infer" {
                    let cpu = local.is_some()
                        && req.service == "ai.local-inference"
                        && req.operation == "ai.infer";
                    #[cfg(feature = "r2d2-provider")]
                    let metric = req.service == zero_horizon_r2d2_metric::SERVICE
                        && req.operation == zero_horizon_r2d2_metric::OPERATION
                        && zero_horizon_r2d2_metric::durable_destination::valid_payload(
                            &req.payload,
                        );
                    #[cfg(not(feature = "r2d2-provider"))]
                    let metric = false;
                    if !cpu && !metric {
                        return None;
                    }
                }
                if req.expires > expires {
                    return None;
                }
                let call = ClientCall {
                    revision: req.revision,
                    digest: &req.digest,
                    service: &req.service,
                    operation: &req.operation,
                    payload: &req.payload,
                    expires: req.expires,
                    nonce: req.nonce,
                };
                #[cfg(feature = "r2d2-provider")]
                let metric = req.service == zero_horizon_r2d2_metric::SERVICE
                    || req.operation == zero_horizon_r2d2_metric::OPERATION;
                #[cfg(feature = "r2d2-provider")]
                if metric
                    && (req.service != zero_horizon_r2d2_metric::SERVICE
                        || req.operation != zero_horizon_r2d2_metric::OPERATION)
                {
                    return None;
                }
                let mut local_started = false;
                // Typed preflight consumes the dispatch's own just-refreshed
                // canonical observation, not a separate redundant SSDB read.
                // The node retains its final Guard/effect identity refresh.
                let result = node.dispatch_checked(&session, &call, |observed| {
                    #[cfg(feature = "r2d2-provider")]
                    if metric
                        && !observed.services.iter().any(|s| {
                            s.service_id == zero_horizon_r2d2_metric::SERVICE
                                && s.provider_id == "ai.r2d2"
                                && s.operations.iter().any(|op| {
                                    op.name == zero_horizon_r2d2_metric::OPERATION
                                        && op.effect
                                            == mini_horizon_v2::amf_adapter::AmfEffect::Write
                                })
                        })
                    {
                        return Err(Denial::Destination);
                    }
                    let inference = if req.operation == "ai.infer" {
                        let input =
                            InferRequest::decode(&req.payload).ok_or(Denial::Destination)?;
                        let descriptor = observed
                            .services
                            .iter()
                            .find(|s| s.service_id == req.service)
                            .ok_or(Denial::Destination)?;
                        if req.service != "ai.local-inference"
                            || descriptor.provider_id != "ai.local-llm"
                            || !descriptor.operations.iter().any(|op| {
                                op.name == req.operation
                                    && op.effect == mini_horizon_v2::amf_adapter::AmfEffect::Write
                            })
                        {
                            return Err(Denial::Destination);
                        }
                        Some((input.max_tokens, descriptor.metadata_digest.clone()))
                    } else {
                        None
                    };
                    // The node lock serializes the temporary local lab binding.
                    if let (Some(cpu), Some((_, metadata))) = (&local, &inference) {
                        cpu.begin(*pin, metadata, method == "amf/owned-infer")
                            .ok_or(Denial::Destination)?;
                        local_started = true;
                    }
                    Ok(inference)
                });
                if local_started {
                    local.as_ref()?.clear()?;
                }
                let (result, inference, used_pin) = report(result, "dispatch", &observer)?;
                if let Some((limit, metadata)) = inference {
                    let output = InferResult::checked(&result, &req, limit, &metadata)?;
                    if local.is_some()
                        && !output
                            .workload_receipt
                            .as_ref()
                            .is_some_and(InferenceReceipt::verify_host_managed)
                    {
                        return None;
                    }
                    let expected = mini_horizon_canonical_runtime::gateway::Principal {
                        tenant: used_pin.tenant.clone(),
                        router: used_pin.app_router.clone(),
                        ship: ship.into(),
                        pilot: pilot.into(),
                        expires,
                    }
                    .caller()
                    .ok()?;
                    if output.caller != expected {
                        return None;
                    }
                    // Synchronous disclosure checks current result authority
                    // here. An owned worker withholds its private result until
                    // the exact same check at actual poll disclosure.
                    if method != "amf/owned-infer" {
                        let current = report(
                            node.revalidate_effect_result(
                                &session,
                                &used_pin,
                                &req.service,
                                req.expires,
                            ),
                            "post-effect",
                            &observer,
                        )?;
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .ok()?
                            .as_secs();
                        if now >= req.expires
                            || current.digest != req.digest
                            || current.policy_revision != req.revision
                            || current.generation != used_pin.generation
                        {
                            return None;
                        }
                    }
                }
                #[cfg(feature = "r2d2-provider")]
                if metric {
                    let caller = mini_horizon_canonical_runtime::gateway::Principal {
                        tenant: used_pin.tenant.clone(),
                        router: used_pin.app_router.clone(),
                        ship: ship.into(),
                        pilot: pilot.into(),
                        expires,
                    }
                    .caller()
                    .ok()?;
                    zero_horizon_r2d2_metric::check_answer(
                        &req.payload,
                        &result,
                        &caller,
                        req.nonce,
                        req.expires,
                        &used_pin,
                    )?;
                    if method != "amf/owned-infer" {
                        report(
                            node.revalidate_effect_result(
                                &session,
                                &used_pin,
                                &req.service,
                                req.expires,
                            ),
                            "r2d2-post-effect",
                            &observer,
                        )?;
                    }
                }
                if method == "amf/owned-infer" {
                    Some(json!({"payload":result,"owned_pin":{
                        "tenant":used_pin.tenant,"app_router":used_pin.app_router,
                        "generation":used_pin.generation,"policy_revision":used_pin.policy_revision,
                        "digest":used_pin.digest,"expires_at_unix":used_pin.expires_at_unix
                    }}))
                } else {
                    Some(json!({"payload":result}))
                }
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
