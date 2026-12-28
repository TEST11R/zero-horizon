//! Explicit trusted-host composition. No automatic provider or runtime activation.
use super::*;
use mini_horizon_canonical_runtime::gateway::Call;
use mini_horizon_canonical_runtime::{
    SsdbCanonicalAmfPort,
    gateway::{Denial, Destination, Identity, Principal},
};
use mini_horizon_v2::amf_adapter::{
    AmfCataloguePin, AmfEffect, AmfEffectBoundary, AmfEffectDenial, CanonicalInvocationScope,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
pub use zero_workload::runtime::capture::local_cpu::LocalCpu;
use zero_workload::{OperatingMode, WorkloadBinding, WorkloadRuntime};

pub struct Host {
    pub model: LocalCpu,
    pub runtime: WorkloadRuntime,
    pub binding: WorkloadBinding,
    pub policy: Arc<dyn AmfEffectBoundary>,
}

pub(super) struct Local {
    host: Mutex<(WorkloadRuntime, WorkloadBinding)>,
    model: LocalCpu,
    policy: Arc<dyn AmfEffectBoundary>,
    identity: Arc<TerminalIdentity>,
    active: Mutex<Option<[u8; 32]>>,
}

impl Host {
    pub fn factory(
        self,
        port: Arc<SsdbCanonicalAmfPort>,
        router: String,
        ship: String,
    ) -> Result<Box<dyn FnOnce(SessionResolver) -> Upstream + Send>, Denial> {
        self.binding.validate().map_err(|_| Denial::Destination)?;
        if self.runtime.mode() != OperatingMode::HostOs
            || self.runtime.policy_generation() != self.binding.policy_generation
            || self.binding.manifest_id != LocalCpu::metadata_digest()
            || self.binding.provider != "ai.local-llm"
            || self.binding.capability != "ai.local-inference"
        {
            return Err(Denial::Destination);
        }
        Ok(Box::new(move |resolve_session| {
            let tenant = self.binding.tenant.clone();
            let identity = Arc::new(TerminalIdentity {
                tenant: tenant.clone(),
                router: router.clone(),
                ship,
                resolve_session,
            });
            let dest = Arc::new(Local {
                identity: identity.clone(),
                model: self.model,
                policy: self.policy,
                host: Mutex::new((self.runtime, self.binding)),
                active: Mutex::new(None),
            });
            bound_upstream(
                Node::new(port, tenant, router, Some(identity), Some(dest.clone())),
                Some(dest),
            )
        }))
    }
}
impl Local {
    pub(super) fn begin(&self, pin: [u8; 32], metadata: &str) -> Option<()> {
        if metadata != LocalCpu::metadata_digest() {
            return None;
        }
        let mut active = self.active.lock().ok()?;
        if active.is_some() {
            return None;
        }
        *active = Some(pin);
        Some(())
    }
    pub(super) fn clear(&self) -> Option<()> {
        self.active.lock().ok()?.take().map(|_| ())
    }
}
impl AmfEffectBoundary for Local {
    fn authorize_effect(
        &self,
        pin: &AmfCataloguePin,
        s: &CanonicalInvocationScope,
        e: AmfEffect,
        now: u64,
    ) -> Result<(), AmfEffectDenial> {
        if e != AmfEffect::Write
            || s.service != "ai.local-inference"
            || s.operation != "ai.infer"
            || s.tenant != self.identity.tenant
            || pin.tenant != s.tenant
            || pin.app_router != self.identity.router
            || pin.policy_revision != s.policy_revision
            || now >= s.expires_at_unix
            || now >= pin.expires_at_unix
        {
            return Err(AmfEffectDenial::Denied);
        }
        self.policy.authorize_effect(pin, s, e, now)
    }
}
impl Destination for Local {
    fn execute(&self, p: &Principal, c: &Call<'_>) -> Result<Vec<u8>, Denial> {
        let input = InferRequest::decode(c.payload).ok_or(Denial::Destination)?;
        let session = self
            .active
            .lock()
            .map_err(|_| Denial::Identity)?
            .ok_or(Denial::Identity)?;
        let scope = CanonicalInvocationScope {
            tenant: p.tenant.clone(),
            caller: p.caller()?,
            service: c.service.into(),
            operation: c.operation.into(),
            argument_digest: amf_contracts::sha256_digest(c.payload),
            expires_at_unix: c.expires,
            nonce: c.nonce,
            policy_revision: c.pin.policy_revision,
        };
        let live = || {
            let Ok(time) = SystemTime::now().duration_since(UNIX_EPOCH) else {
                return false;
            };
            let now = time.as_secs();
            self.identity.resolve(&session, now).as_ref() == Some(p)
                && self
                    .authorize_effect(c.pin, &scope, AmfEffect::Write, now)
                    .is_ok()
        };
        let mut host = self.host.lock().map_err(|_| Denial::Destination)?;
        let (rt, binding) = &mut *host;
        if binding.policy_generation != scope.policy_revision || !live() {
            return Err(Denial::Destination);
        }
        let current = binding.clone();
        binding.task_attempt = binding
            .task_attempt
            .checked_add(1)
            .ok_or(Denial::Destination)?;
        let deadline = UNIX_EPOCH
            .checked_add(Duration::from_secs(c.expires))
            .ok_or(Denial::Stale)?
            .duration_since(SystemTime::now())
            .map_err(|_| Denial::Stale)?;
        let (output, tokens) = rt
            .infer_local(
                &self.model,
                current,
                &input.prompt,
                input.max_tokens,
                deadline,
                live,
            )
            .map_err(|_| Denial::Destination)?;
        let text = std::str::from_utf8(output.stdout()).map_err(|_| Denial::Destination)?;
        let result=json!({"text":text,"tokens":tokens,"nonce":scope.nonce,"request_digest":scope.argument_digest,"metadata_digest":LocalCpu::metadata_digest(),"caller":scope.caller}).to_string().into_bytes();
        if result.len() > 8192 || !live() {
            return Err(Denial::Destination);
        }
        Ok(result)
    }
}
