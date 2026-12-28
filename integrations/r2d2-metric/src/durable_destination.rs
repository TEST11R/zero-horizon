//! Current native R2D2 governance destination on the existing signed AMF Node.
//! No issuer or router. Exact owner/caller, signed manifest, current independent
//! effect policy, durable metric execution, and fresh readback at disclosure.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
use super::*;
use crate::native_store::NativeMetricStore;
use r2d2_bridge::durable_metric::{execute_metric, validate_metric_authority};

pub struct NativeMetricAuthority {
    pub store: NativeMetricStore,
    pub governance_key: Vec<u8>,
    pub grant_id: String,
    pub caller: String,
}

pub struct DurableMetricDestination {
    store: Mutex<NativeMetricStore>,
    key: Vec<u8>,
    grant_id: String,
    caller: String,
    tenant: String,
    router: String,
    revision: u64,
    generation: u64,
    manifest_expires: u64,
    policy: Arc<dyn AmfEffectBoundary>,
}

pub fn valid_payload(payload: &[u8]) -> bool {
    decode(payload).is_ok()
}

impl DurableMetricDestination {
    pub fn bind(
        mut authority: NativeMetricAuthority,
        manifest: &ConnectorManifest,
        tenant: &str,
        router: &str,
        policy: Arc<dyn AmfEffectBoundary>,
    ) -> Result<Arc<Self>, Denial> {
        let at = now()?;
        if authority.caller.is_empty()
            || authority.caller.len() > 256
            || !(32..=128).contains(&authority.governance_key.len())
            || manifest.tenant.as_str() != tenant
            || manifest.app_router != router
            || manifest.family != ConnectorFamily::AiProvider
            || manifest.service_id != SERVICE
            || manifest.provider_id != "ai.r2d2"
            || manifest.operations.len() != 1
            || manifest.operations.get(OPERATION) != Some(&AmfEffect::Write)
            || manifest.issued_at_unix > at
            || manifest.expires_at_unix <= at
            || manifest.max_payload_bytes > 1024
        {
            return Err(Denial::Destination);
        }
        validate_metric_authority(
            &mut authority.store,
            &authority.governance_key,
            at,
            &authority.grant_id,
            None,
        )
        .map_err(|_| Denial::Destination)?;
        Ok(Arc::new(Self {
            store: Mutex::new(authority.store),
            key: authority.governance_key,
            grant_id: authority.grant_id,
            caller: authority.caller,
            tenant: tenant.into(),
            router: router.into(),
            generation: manifest.generation,
            revision: manifest.policy_revision,
            manifest_expires: manifest.expires_at_unix,
            policy,
        }))
    }

    /// Reuse the exact same externally provisioned policy at the result
    /// release boundary. Reject a substituted authority rather than
    /// assuming two distinct policy objects are equivalent.
    pub fn revalidate_result_with_policy(
        &self,
        expected: &Arc<dyn AmfEffectBoundary>,
        pin: &AmfCataloguePin,
        scope: &CanonicalInvocationScope,
        at: u64,
    ) -> Result<(), Denial> {
        if !Arc::ptr_eq(&self.policy, expected) {
            return Err(Denial::Destination);
        }
        self.revalidate_result(pin, scope, at)
    }

    /// No effects; proves that this exact completed attempt is still authorized
    /// by the original native governance grant at time of actual disclosure.
    pub fn revalidate_result(
        &self,
        pin: &AmfCataloguePin,
        scope: &CanonicalInvocationScope,
        at: u64,
    ) -> Result<(), Denial> {
        self.authorize_effect(pin, scope, AmfEffect::Write, at)
            .map_err(|_| Denial::Destination)?;
        let fingerprint = metric_fingerprint(
            &scope.caller,
            &scope.argument_digest,
            scope.nonce,
            scope.expires_at_unix,
            pin,
        )?;
        validate_metric_authority(
            &mut *self.store.try_lock().map_err(|_| Denial::Offline)?,
            &self.key,
            now()?,
            &self.grant_id,
            Some(fingerprint),
        )
        .map_err(|_| Denial::Destination)?;
        if now()? >= scope.expires_at_unix {
            return Err(Denial::Destination);
        }
        Ok(())
    }
}
impl AmfEffectBoundary for DurableMetricDestination {
    fn authorize_effect(
        &self,
        pin: &AmfCataloguePin,
        scope: &CanonicalInvocationScope,
        effect: AmfEffect,
        at: u64,
    ) -> Result<(), AmfEffectDenial> {
        if effect != AmfEffect::Write
            || scope.service != SERVICE
            || scope.operation != OPERATION
            || scope.tenant != self.tenant
            || scope.caller != self.caller
            || pin.tenant != self.tenant
            || pin.app_router != self.router
            || pin.generation != self.generation
            || pin.policy_revision != self.revision
            || scope.policy_revision != self.revision
            || at >= scope.expires_at_unix
            || at >= pin.expires_at_unix
            || at >= self.manifest_expires
        {
            return Err(AmfEffectDenial::Denied);
        }
        self.policy.authorize_effect(pin, scope, effect, at)
    }
}
impl Destination for DurableMetricDestination {
    fn execute(&self, p: &Principal, c: &Call<'_>) -> Result<Vec<u8>, Denial> {
        let input = decode(c.payload)?;
        if p.tenant != self.tenant
            || p.router != self.router
            || p.caller()? != self.caller
            || now()? >= p.expires
        {
            return Err(Denial::Identity);
        }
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
        self.authorize_effect(c.pin, &scope, AmfEffect::Write, now()?)
            .map_err(|_| Denial::Destination)?;
        let fingerprint = metric_fingerprint(
            &scope.caller,
            &scope.argument_digest,
            scope.nonce,
            scope.expires_at_unix,
            c.pin,
        )?;
        let result = execute_metric(
            &mut *self.store.try_lock().map_err(|_| Denial::Offline)?,
            &self.key,
            || now().unwrap_or(u64::MAX),
            fingerprint,
            &input.samples,
            &self.grant_id,
            1,
        )
        .map_err(|_| Denial::Destination)?;
        self.revalidate_result(c.pin, &scope, now()?)?;
        if result.request != fingerprint || result.audit_head.len() != 64 || now()? >= p.expires {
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
