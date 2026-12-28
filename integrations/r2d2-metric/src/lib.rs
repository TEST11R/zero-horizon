//! A single, deterministic ai.r2d2 operation. No CLI, inference alias or network transport.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
use amf_contracts::sha256_digest;
use mini_horizon_canonical_runtime::gateway::{
    Call, Denial, Destination, Identity, Observation, Principal,
};
#[cfg(feature = "legacy-fixture")]
use mini_horizon_canonical_runtime::{
    SsdbCanonicalAmfPort,
    gateway::{Node, Session},
};
use mini_horizon_v2::amf_adapter::{
    AmfCataloguePin, AmfEffect, AmfEffectBoundary, AmfEffectDenial, CanonicalInvocationScope,
    connector::{ConnectorFamily, ConnectorManifest},
};
use r2d2_bridge::HBridge;

pub mod durable_destination;
pub mod native_store;
use r2d2_core::Grant;
use serde::{Deserialize, Serialize};
use std::{
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub const SERVICE: &str = "ai.distributed-intelligence";
pub const OPERATION: &str = "metric.calc";
pub fn metadata_digest() -> String {
    sha256_digest(b"ai.r2d2/113f1c768c17ecd84aadf4577cbee3c2881f899e/metric.calc/i32-mean-v1")
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    samples: Vec<i32>,
}
fn decode(payload: &[u8]) -> Result<Input, Denial> {
    if payload.len() > 1024 || payload.first() != Some(&b'{') {
        return Err(Denial::Destination);
    }
    let input: Input = serde_json::from_slice(payload).map_err(|_| Denial::Destination)?;
    if !(1..=64).contains(&input.samples.len()) {
        return Err(Denial::Destination);
    }
    Ok(input)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub mean: i64,
    pub sample_count: usize,
    pub audit_head: String,
    pub request: [u8; 32],
}
/// Strict typed response verification for the existing platform Gateway.
pub fn check_answer(
    payload: &[u8],
    bytes: &[u8],
    caller: &str,
    nonce: [u8; 16],
    expires: u64,
    pin: &AmfCataloguePin,
) -> Option<Answer> {
    let input = decode(payload).ok()?;
    if bytes.len() > 1024 {
        return None;
    }
    let answer: Answer = serde_json::from_slice(bytes).ok()?;
    let digest = sha256_digest(payload);
    let expected = metric_fingerprint(caller, &digest, nonce, expires, pin).ok()?;
    let mean =
        input.samples.iter().map(|v| i64::from(*v)).sum::<i64>() / input.samples.len() as i64;
    (answer.request == expected
        && answer.sample_count == input.samples.len()
        && answer.mean == mean
        && answer.audit_head.len() == 64
        && answer
            .audit_head
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(answer)
}

fn metric_fingerprint(
    caller: &str,
    argument_digest: &str,
    nonce: [u8; 16],
    expires: u64,
    pin: &AmfCataloguePin,
) -> Result<[u8; 32], Denial> {
    Ok(r2d2_core::sha256::sha256(
        &serde_json::to_vec(&(
            "ai.r2d2/metric.calc/v1",
            caller,
            argument_digest,
            nonce,
            expires,
            &pin.digest,
            pin.policy_revision,
        ))
        .map_err(|_| Denial::Destination)?,
    ))
}

fn now() -> Result<u64, Denial> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| Denial::Offline)
}

/// Optional destination on the platform's existing canonical node. Binding
/// a provider never constructs a second node or grants an operation.
pub struct MetricDestination {
    bridge: Arc<Mutex<HBridge>>,
    grant: Grant,
    issued: Instant,
    caller: String,
    router: String,
    tenant: String,
    policy: Arc<dyn AmfEffectBoundary>,
    signed: Option<SignedScope>,
}
struct SignedScope {
    owner: Principal,
    session_pin: [u8; 32],
    identity: Arc<dyn Identity>,
    catalogue_digest: String,
    revision: u64,
    generation: u64,
}
pub struct SignedMetricBinding {
    pub owner: Principal,
    pub session_pin: [u8; 32],
    pub identity: Arc<dyn Identity>,
    pub policy: Arc<dyn AmfEffectBoundary>,
    pub bridge: Arc<Mutex<HBridge>>,
    pub grant: Grant,
    pub manifest: ConnectorManifest,
    pub catalogue: Observation,
}

impl AmfEffectBoundary for MetricDestination {
    fn authorize_effect(
        &self,
        pin: &AmfCataloguePin,
        s: &CanonicalInvocationScope,
        e: AmfEffect,
        at: u64,
    ) -> Result<(), AmfEffectDenial> {
        if e != AmfEffect::Write
            || s.operation != OPERATION
            || s.service != SERVICE
            || s.tenant != self.tenant
            || pin.tenant != self.tenant
            || pin.app_router != self.router
            || s.caller != self.caller
            || at >= s.expires_at_unix
            || at >= pin.expires_at_unix
            || s.policy_revision != pin.policy_revision
            || self.signed.as_ref().is_some_and(|signed| {
                pin.digest != signed.catalogue_digest
                    || pin.policy_revision != signed.revision
                    || pin.generation != signed.generation
            })
        {
            return Err(AmfEffectDenial::Denied);
        }
        self.policy.authorize_effect(pin, s, e, at)
    }
}
impl MetricDestination {
    fn refresh(&self, bridge: &mut HBridge) -> Result<(), Denial> {
        let at = self
            .grant
            .issued_at
            .checked_add(self.issued.elapsed().as_secs())
            .ok_or(Denial::Stale)?;
        bridge.advance(at.saturating_sub(bridge.now()));
        if bridge.now() >= self.grant.expires_at
            || bridge.governance().grant(&self.grant.id) != Some(&self.grant)
            || self.grant.revoked
        {
            return Err(Denial::Destination);
        }
        Ok(())
    }
}
impl Destination for MetricDestination {
    fn execute(&self, p: &Principal, c: &Call<'_>) -> Result<Vec<u8>, Denial> {
        let input = decode(c.payload)?;
        let scope = CanonicalInvocationScope {
            tenant: p.tenant.clone(),
            caller: p.caller()?,
            service: c.service.into(),
            operation: c.operation.into(),
            argument_digest: sha256_digest(c.payload),
            expires_at_unix: c.expires,
            nonce: c.nonce,
            policy_revision: c.pin.policy_revision,
        };
        let live = || {
            let at = now()?;
            if at >= p.expires
                || self.signed.as_ref().is_some_and(|signed| {
                    p != &signed.owner
                        || signed.identity.resolve(&signed.session_pin, at).as_ref() != Some(p)
                })
            {
                return Err(Denial::Identity);
            }
            self.authorize_effect(c.pin, &scope, AmfEffect::Write, at)
                .map_err(|_| Denial::Destination)
        };
        let fingerprint = metric_fingerprint(
            &scope.caller,
            &scope.argument_digest,
            scope.nonce,
            scope.expires_at_unix,
            c.pin,
        )?;
        live()?;
        let result = {
            let mut bridge = self.bridge.try_lock().map_err(|_| Denial::Offline)?;
            self.refresh(&mut bridge)?;
            bridge
                .metric_mean(fingerprint, &input.samples, &self.grant, 1)
                .map_err(|_| Denial::Destination)?
        };
        live()?;
        let mut bridge = self.bridge.try_lock().map_err(|_| Denial::Offline)?;
        self.refresh(&mut bridge)?;
        if result.request != fingerprint || result.audit_head.len() != 64 {
            return Err(Denial::Destination);
        }
        serde_json::to_vec(&Answer {
            mean: result.mean,
            sample_count: result.sample_count,
            audit_head: result.audit_head,
            request: fingerprint,
        })
        .map_err(|_| Denial::Destination)
    }
}

impl MetricDestination {
    /// Trusted startup supplies the current catalogue observation and signed
    /// descriptor, independent R2D2 grant/bridge and live principal. The
    /// existing platform Node still verifies the owner signature and canonical
    /// Guard on every invocation. No authority is issued by this constructor.
    pub fn bind_signed(binding: SignedMetricBinding) -> Result<Arc<Self>, Denial> {
        let SignedMetricBinding {
            owner,
            session_pin,
            identity,
            policy,
            bridge,
            grant,
            manifest,
            catalogue,
        } = binding;
        let at = now()?;
        if session_pin == [0; 32]
            || owner.expires <= at
            || identity.resolve(&session_pin, at).as_ref() != Some(&owner)
            || manifest.tenant.as_str() != owner.tenant
            || manifest.app_router != owner.router
            || manifest.family != ConnectorFamily::AiProvider
            || manifest.service_id != SERVICE
            || manifest.provider_id != "ai.r2d2"
            || manifest.operations.len() != 1
            || manifest.operations.get(OPERATION) != Some(&AmfEffect::Write)
            || manifest.issued_at_unix > at
            || manifest.expires_at_unix <= at
            || manifest.max_payload_bytes > 1024
            || catalogue.pin.tenant != owner.tenant
            || catalogue.pin.app_router != owner.router
            || catalogue.pin.expires_at_unix <= at
            || catalogue.pin.generation != manifest.generation
            || catalogue.pin.policy_revision != manifest.policy_revision
        {
            return Err(Denial::Destination);
        }
        let metadata = manifest
            .metadata_digest()
            .map_err(|_| Denial::Destination)?;
        if !catalogue.services.iter().any(|s| {
            s.service_id == SERVICE
                && s.provider_id == "ai.r2d2"
                && s.metadata_digest == metadata
                && s.operations
                    .iter()
                    .any(|op| op.name == OPERATION && op.effect == AmfEffect::Write)
        }) {
            return Err(Denial::Destination);
        }
        let issued = Instant::now();
        {
            let b = bridge.try_lock().map_err(|_| Denial::Offline)?;
            if b.now() != grant.issued_at
                || grant.revoked
                || grant.expires_at <= b.now()
                || grant.expires_at - b.now() > 60
                || grant.capabilities.len() != 1
                || grant.capabilities[0].as_str() != OPERATION
                || b.governance().grant(&grant.id) != Some(&grant)
            {
                return Err(Denial::Destination);
            }
        }
        Ok(Arc::new(Self {
            caller: owner.caller()?,
            tenant: owner.tenant.clone(),
            router: owner.router.clone(),
            bridge,
            grant,
            issued,
            policy,
            signed: Some(SignedScope {
                owner,
                session_pin,
                identity,
                catalogue_digest: catalogue.pin.digest,
                revision: catalogue.pin.policy_revision,
                generation: catalogue.pin.generation,
            }),
        }))
    }
}

/// Legacy standalone composition retained for its existing explicit fixture.
/// Production platform callers use MetricDestination on their existing Node.
#[cfg(feature = "legacy-fixture")]
pub struct Provider {
    node: Node,
    identity: Arc<dyn Identity>,
    owner: Principal,
    metric: Arc<MetricDestination>,
}
#[cfg(feature = "legacy-fixture")]
impl Provider {
    pub fn bind(
        port: Arc<SsdbCanonicalAmfPort>,
        identity: Arc<dyn Identity>,
        owner: Principal,
        policy: Arc<dyn AmfEffectBoundary>,
        bridge: Arc<Mutex<HBridge>>,
        grant: Grant,
    ) -> Result<Self, Denial> {
        let issued = Instant::now();
        {
            let b = bridge.try_lock().map_err(|_| Denial::Offline)?;
            if owner.expires <= now()?
                || b.now() != grant.issued_at
                || grant.revoked
                || grant.expires_at <= b.now()
                || grant.expires_at - b.now() > 60
                || grant.capabilities.len() != 1
                || grant.capabilities[0].as_str() != "metric.calc"
                || b.governance().grant(&grant.id) != Some(&grant)
            {
                return Err(Denial::Destination);
            }
        }
        let metric = Arc::new(MetricDestination {
            bridge,
            grant,
            issued,
            caller: owner.caller()?,
            tenant: owner.tenant.clone(),
            router: owner.router.clone(),
            policy,
            signed: None,
        });
        let node = Node::new(
            port,
            owner.tenant.clone(),
            owner.router.clone(),
            Some(identity.clone()),
            Some(metric.clone()),
        );
        Ok(Self {
            node,
            identity,
            owner,
            metric,
        })
    }
    /// Only the trusted host supplies session and exact preissued AMF coordinates.
    pub fn invoke(
        &mut self,
        session: &Session<'_>,
        payload: &[u8],
        nonce: [u8; 16],
        expires: u64,
    ) -> Result<Answer, Denial> {
        decode(payload)?;
        if self.identity.resolve(session.pin, now()?).as_ref() != Some(&self.owner) {
            return Err(Denial::Identity);
        }
        let before = self.node.observe(session)?;
        if !before.services.iter().any(|s| {
            s.service_id == SERVICE
                && s.provider_id == "ai.r2d2"
                && s.metadata_digest == metadata_digest()
                && s.operations
                    .iter()
                    .any(|o| o.name == OPERATION && o.effect == AmfEffect::Write)
        }) {
            return Err(Denial::Destination);
        }
        let bytes = self.node.dispatch(
            session,
            &Call {
                pin: &before.pin,
                service: SERVICE,
                operation: OPERATION,
                payload,
                nonce,
                expires,
            },
        )?;
        let after = self.node.observe(session)?;
        if before.pin.digest != after.pin.digest
            || before.pin.policy_revision != after.pin.policy_revision
            || before.pin.generation != after.pin.generation
            || now()? >= expires
            || self.identity.resolve(session.pin, now()?).as_ref() != Some(&self.owner)
        {
            return Err(Denial::Stale);
        }
        let mut b = self.metric.bridge.try_lock().map_err(|_| Denial::Offline)?;
        self.metric.refresh(&mut b)?;
        serde_json::from_slice(&bytes).map_err(|_| Denial::Destination)
    }
}
