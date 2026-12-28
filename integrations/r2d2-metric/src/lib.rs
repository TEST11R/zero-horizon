//! A single, deterministic ai.r2d2 operation. No CLI, inference alias or network transport.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
use amf_contracts::sha256_digest;
use mini_horizon_canonical_runtime::{
    SsdbCanonicalAmfPort,
    gateway::{Call, Denial, Destination, Identity, Node, Principal, Session},
};
use mini_horizon_v2::amf_adapter::{
    AmfCataloguePin, AmfEffect, AmfEffectBoundary, AmfEffectDenial, CanonicalInvocationScope,
};
use r2d2_bridge::HBridge;
use r2d2_core::Grant;
use serde::{Deserialize, Serialize};
use std::{
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub const SERVICE: &str = "ai.distributed-intelligence";
pub const OPERATION: &str = "metric.calc";
pub fn metadata_digest() -> String {
    sha256_digest(b"ai.r2d2/b4630aa6b6ddad1c3085d6dd483e37d244ba8f8e/metric.calc/i32-mean-v1")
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
fn now() -> Result<u64, Denial> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| Denial::Offline)
}

struct Metric {
    bridge: Arc<Mutex<HBridge>>,
    grant: Grant,
    issued: Instant,
    caller: String,
    router: String,
    tenant: String,
    policy: Arc<dyn AmfEffectBoundary>,
}
impl AmfEffectBoundary for Metric {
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
        {
            return Err(AmfEffectDenial::Denied);
        }
        self.policy.authorize_effect(pin, s, e, at)
    }
}
impl Metric {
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
impl Destination for Metric {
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
            if at >= p.expires {
                return Err(Denial::Identity);
            }
            self.authorize_effect(c.pin, &scope, AmfEffect::Write, at)
                .map_err(|_| Denial::Destination)
        };
        let fingerprint = r2d2_core::sha256::sha256(
            &serde_json::to_vec(&(
                "ai.r2d2/metric.calc/v1",
                &scope.caller,
                &scope.argument_digest,
                scope.nonce,
                scope.expires_at_unix,
                &c.pin.digest,
                scope.policy_revision,
            ))
            .map_err(|_| Denial::Destination)?,
        );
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

/// Host-only composition. The independent issuer keeps the bridge handle for
/// revocation. Supply a fresh, exclusive, single-principal bridge at issuance.
pub struct Provider {
    node: Node,
    identity: Arc<dyn Identity>,
    owner: Principal,
    metric: Arc<Metric>,
}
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
        let metric = Arc::new(Metric {
            bridge,
            grant,
            issued,
            caller: owner.caller()?,
            tenant: owner.tenant.clone(),
            router: owner.router.clone(),
            policy,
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
