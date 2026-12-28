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
    identity: Arc<dyn Identity>,
    tenant: String,
    router: String,
    connector_metadata: String,
    active: Mutex<Option<ActiveCall>>,
}

#[derive(Clone, Copy)]
struct ActiveCall {
    pin: [u8; 32],
    // Set only by the private platform-owned invocation entry point, never
    // by a client field. Actual disclosure performs a fresh independent
    // identity, catalogue, destination and ingress check.
    platform_owned: bool,
}

impl Host {
    /// Compose the existing worker with an independently supplied identity.
    /// Workload artifact metadata and signed connector metadata are distinct
    /// pins; neither may be inferred from an incoming request.
    pub(super) fn compose(
        self,
        tenant: String,
        router: String,
        connector_metadata: String,
        identity: Arc<dyn Identity>,
    ) -> Result<Arc<Local>, Denial> {
        self.binding.validate().map_err(|_| Denial::Destination)?;
        if self.runtime.mode() != OperatingMode::HostOs
            || self.runtime.policy_generation() != self.binding.policy_generation
            || self.binding.tenant != tenant
            || self.binding.manifest_id != LocalCpu::metadata_digest()
            || self.binding.provider != "ai.local-llm"
            || self.binding.capability != "ai.local-inference"
            || connector_metadata.len() != 64
            || !connector_metadata
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Denial::Destination);
        }
        Ok(Arc::new(Local {
            identity,
            tenant,
            router,
            connector_metadata,
            model: self.model,
            policy: self.policy,
            host: Mutex::new((self.runtime, self.binding)),
            active: Mutex::new(None),
        }))
    }

    /// Historical opt-in local host composition. No product or live fallback.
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
        Ok(Box::new(move |resolve_session| -> Upstream {
            let tenant = self.binding.tenant.clone();
            let identity = Arc::new(TerminalIdentity {
                tenant: tenant.clone(),
                router: router.clone(),
                ship,
                resolve_session,
            });
            let Ok(dest) = self.compose(
                tenant.clone(),
                router.clone(),
                LocalCpu::metadata_digest(),
                identity.clone(),
            ) else {
                return Arc::new(|_, _, _, _, _, _| None);
            };
            bound_upstream(
                Node::new(port, tenant, router, Some(identity), Some(dest.clone())),
                Some(dest),
            )
        }))
    }
}
impl Local {
    #[cfg(feature = "platform-gateway")]
    pub(super) fn owner_diagnostics(&self) -> serde_json::Value {
        json!({"state":self.model.runtime_state(),"model_name":self.model.model_name(),
            "context_tokens":512,"threads":1,"execution_target":"local_zero_workload",
            "artifact_metadata_digest":LocalCpu::metadata_digest(),
            "artifact_integrity_verified":self.model.artifact_integrity_verified(),"loaded_on_demand":true,
            "effect_authority":"independent_canonical_guard_required"})
    }

    pub(super) fn begin(&self, pin: [u8; 32], metadata: &str, platform_owned: bool) -> Option<()> {
        if metadata != self.connector_metadata {
            return None;
        }
        let mut active = self.active.lock().ok()?;
        if active.is_some() {
            return None;
        }
        *active = Some(ActiveCall {
            pin,
            platform_owned,
        });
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
            || s.tenant != self.tenant
            || pin.tenant != s.tenant
            || pin.app_router != self.router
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
            self.identity.resolve(&session.pin, now).as_ref() == Some(p)
                && self
                    .authorize_effect(c.pin, &scope, AmfEffect::Write, now)
                    .is_ok()
        };
        let mut host = self.host.lock().map_err(|_| Denial::Destination)?;
        let (rt, binding) = &mut *host;
        if binding.policy_generation != scope.policy_revision {
            return Err(Denial::Destination);
        }
        // infer_local validates artifacts and then performs this exact
        // live identity/destination check immediately before worker
        // spawn. No effect occurs here; repeating it before that native
        // admission consumed another four Auth wakes. The post-closure
        // and actual result-release checks remain independent.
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
            .map_err(|error| {
                // Machine-readable failure only; never log prompt, output,
                // session, credential, executable or model paths.
                eprintln!("local workload refusal={}", error.code());
                Denial::Destination
            })?;
        let text = std::str::from_utf8(output.stdout()).map_err(|_| Denial::Destination)?;
        // capture_input already verifies exact successful process closure.
        // Expose only the actual host-managed observation fingerprints, not
        // a fabricated receipt or a claim of Zero OS protection.
        let status = output.status();
        status
            .admission
            .verify_fingerprint()
            .map_err(|_| Denial::Destination)?;
        let execution = status.execution.as_ref().ok_or(Denial::Destination)?;
        if status.mode != OperatingMode::HostOs
            || status.profile != zero_workload::SecurityProfile::HostManaged
            || status.cleanup != zero_workload::CleanupStatus::Complete
            || status.exit != (zero_workload::ExitState::Exited { code: 0 })
            || status.admission.binding.manifest_id != LocalCpu::metadata_digest()
            || execution.task != status.task
            || execution.admission != status.admission.fingerprint
        {
            return Err(Denial::Destination);
        }
        let result=json!({"text":text,"tokens":tokens,"nonce":scope.nonce,"request_digest":scope.argument_digest,"metadata_digest":self.connector_metadata,"caller":scope.caller,"workload_receipt":{"task_id":status.task.task_id,"attempt":status.task.attempt,"admission":status.admission.fingerprint.0,"execution":execution.fingerprint.0,"artifact_metadata_digest":LocalCpu::metadata_digest(),"mode":"host_managed_not_fully_activated"}}).to_string().into_bytes();
        // infer_local already checked current identity and destination
        // after exact native closure. Direct synchronous output must
        // still perform its final live check here. An owned result is
        // private until the platform's independent exact final poll
        // authorization, so do not spend another identical pair of
        // current checks while merely serializing undisclosed output.
        if result.len() > 8192 || (!session.platform_owned && !live()) {
            return Err(Denial::Destination);
        }
        Ok(result)
    }
}
