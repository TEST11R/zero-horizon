//! One-shot AI provider admission for trusted Zero Horizon host composition.
//! Only lifecycle operations are supported here. A started task is not a
//! qualified inference endpoint. Do not expose the supervisor as an app API.
#![forbid(unsafe_code)]
use amf_contracts::sha256_digest;
use amf_storage::{KvStore, SsdbKvStore, StoreError};
use mini_horizon_canonical_runtime::{
    SsdbCanonicalAmfPort,
    gateway::{Call, Denial, Destination, Identity, Node, Principal, Session},
};
use mini_horizon_v2::{
    amf_adapter::{
        AmfCataloguePin, AmfEffect, AmfEffectBoundary, AmfEffectDenial, CanonicalInvocationScope,
    },
    contracts::{CapabilityId, TenantId},
    registry::Catalogues,
};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};
use zero_workload::{
    AdmissionReceipt, CONTRACT_VERSION, CleanupStatus, EffectClass, ExitState, OperatingMode,
    QueryRequest, SecurityProfile, SecurityRequirement, SpawnRequest, StopRequest, WorkloadError,
    WorkloadRuntime, WorkloadStatus, ZeroNativeAuthority,
};

const START: &str = "provider/start";

/// Provisioned by the host from the reviewed deployment manifest. Never
/// deserialize this from an RPC. The destination must independently verify
/// the deployment digest, publisher, generation and executable admission.
pub struct Deployment {
    pub router: String,
    pub metadata_digest: String,
    pub request: SpawnRequest,
}

impl Deployment {
    /// Exact bytes for the canonical invocation argument digest. No secrets or
    /// free-form RPC arguments. Environment and effect are fixed by assemble.
    pub fn grant_payload(&self) -> Vec<u8> {
        let r = &self.request;
        let b = &r.binding;
        let mut bytes = b"zh.ai.provider.start.v1".to_vec();
        bytes.extend_from_slice(&r.contract_version.to_be_bytes());
        bytes.push(match r.mode {
            OperatingMode::HostOs => 1,
            OperatingMode::ZeroNative => 2,
        });
        bytes.push(match r.required_profile {
            SecurityRequirement::HostManaged => 1,
            SecurityRequirement::ZeroProtected => 2,
        });
        for field in [
            &self.router,
            &self.metadata_digest,
            &b.tenant,
            &b.app,
            &b.publisher,
            &b.manifest_id,
            &b.manifest_version,
            &b.provider,
            &b.capability,
            &r.executable,
        ]
        .into_iter()
        .chain(&r.args)
        {
            bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
            bytes.extend_from_slice(field.as_bytes());
        }
        for n in [
            b.policy_generation,
            b.task_attempt,
            r.resources.cpu_seconds,
            r.resources.memory_bytes,
            r.resources.open_files,
            r.resources.processes,
        ] {
            bytes.extend_from_slice(&n.to_be_bytes());
        }
        bytes.extend_from_slice(&r.deadline.as_nanos().to_be_bytes());
        bytes
    }
}

/// A dedicated, pre-enrolled canonical SSDB table for one-shot AI launch
/// custody. It is host-provisioned, not an RPC field or AMF grant. No API
/// clears a reservation: prior task closure must be independently reconciled
/// before a future recovery workflow can authorize replacement.
pub struct LaunchJournal {
    store: Arc<dyn KvStore>,
    archive: Option<Arc<dyn KvStore>>,
}

impl LaunchJournal {
    pub fn open(connection_file: impl AsRef<Path>, table_name: &str) -> Result<Self, StoreError> {
        Ok(Self {
            store: Arc::new(SsdbKvStore::open_table(connection_file, table_name)?),
            archive: None,
        })
    }

    /// Recovery composition must retain an independently current enrollment.
    /// The restored archive may only veto admission; it never authorizes
    /// a launch and is never mutated by this journal. The caller must obtain
    /// both role bindings from trusted lifecycle custody, not from the archive.
    /// Different descriptor paths alone do NOT establish independent authority.
    pub fn open_recovery(
        current_connection: impl AsRef<Path>,
        restored_connection: impl AsRef<Path>,
        table_name: &str,
    ) -> Result<Self, StoreError> {
        let current = current_connection.as_ref().canonicalize().map_err(|_| {
            StoreError::Backend("current launch-journal descriptor unavailable".into())
        })?;
        let restored = restored_connection.as_ref().canonicalize().map_err(|_| {
            StoreError::Backend("archival launch-journal descriptor unavailable".into())
        })?;
        if current == restored {
            return Err(StoreError::InvalidKey);
        }
        let mut journal = Self::open(current, table_name)?;
        journal.archive = Some(Arc::new(SsdbKvStore::open_table(restored, table_name)?));
        Ok(journal)
    }

    fn key(deployment: &Deployment) -> String {
        // Deliberately stable across changed artifact, policy generation and
        // attempt: none of those changes proves the prior process closed.
        let binding = &deployment.request.binding;
        let mut scope = b"zh.ai.launch-slot.v1".to_vec();
        for field in [&binding.tenant, &deployment.router, &binding.provider] {
            scope.extend_from_slice(&(field.len() as u64).to_be_bytes());
            scope.extend_from_slice(field.as_bytes());
        }
        format!("zh-ai-launch/v1/{}", sha256_digest(&scope))
    }

    fn reservation(deployment: &Deployment) -> Vec<u8> {
        let mut record = b"ZHAI01".to_vec();
        record.extend_from_slice(sha256_digest(&deployment.grant_payload()).as_bytes());
        record
    }

    fn reserve(&self, deployment: &Deployment) -> Result<(), StoreError> {
        let key = Self::key(deployment);
        // Missing archive rows confer no authority. Check for additional
        // unresolved historical evidence, then atomically reserve only in
        // the independently current journal.
        if let Some(archive) = &self.archive
            && archive.get(&key)?.is_some()
        {
            return Err(StoreError::Conflict);
        }
        self.store
            .compare_put(&key, None, &Self::reservation(deployment))
    }

    fn record_admission(
        &self,
        deployment: &Deployment,
        receipt: &AdmissionReceipt,
    ) -> Result<(), StoreError> {
        let key = Self::key(deployment);
        let reserved = Self::reservation(deployment);
        let mut admitted = reserved.clone();
        admitted.extend_from_slice(receipt.fingerprint.as_bytes());
        self.store.compare_put(&key, Some(&reserved), &admitted)
    }

    fn has_prior_attempt(&self, deployment: &Deployment) -> Result<bool, StoreError> {
        // Even an unrecognized or partial record must not become absence.
        let key = Self::key(deployment);
        if self.store.get(&key)?.is_some() {
            return Ok(true);
        }
        match &self.archive {
            Some(archive) => archive.get(&key).map(|value| value.is_some()),
            None => Ok(false),
        }
    }
}

struct State<A: ZeroNativeAuthority> {
    runtime: WorkloadRuntime<A>,
    admission: Option<AdmissionReceipt>,
    attempted: bool,
    session_pin: Option<[u8; 32]>,
}

struct Launch<A: ZeroNativeAuthority> {
    state: Mutex<State<A>>,
    deployment: Deployment,
    authority: Arc<dyn AmfEffectBoundary>,
    journal: Arc<LaunchJournal>,
    port: Arc<SsdbCanonicalAmfPort>,
    identity: Arc<dyn Identity>,
}

impl<A: ZeroNativeAuthority + Send> AmfEffectBoundary for Launch<A> {
    fn authorize_effect(
        &self,
        pin: &AmfCataloguePin,
        scope: &CanonicalInvocationScope,
        effect: AmfEffect,
        now: u64,
    ) -> Result<(), AmfEffectDenial> {
        let binding = &self.deployment.request.binding;
        if scope.tenant != binding.tenant
            || pin.app_router != self.deployment.router
            || scope.service != binding.provider
            || scope.operation != START
            || effect != AmfEffect::Write
        {
            return Err(AmfEffectDenial::Denied);
        }
        self.authority.authorize_effect(pin, scope, effect, now)
    }
}

impl<A: ZeroNativeAuthority + Send> Launch<A> {
    fn revalidate_after_reservation(
        &self,
        principal: &Principal,
        call: &Call<'_>,
        session_pin: &[u8; 32],
    ) -> Result<(), Denial> {
        fn now() -> Result<u64, Denial> {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|duration| duration.as_secs())
                .filter(|value| *value > 0)
                .ok_or(Denial::Offline)
        }
        let before = now()?;
        if before >= call.expires
            || call.expires > principal.expires
            || call.expires > call.pin.expires_at_unix
            || self.identity.resolve(session_pin, before).as_ref() != Some(principal)
        {
            return Err(Denial::Identity);
        }
        let mut snapshot = self
            .port
            .load_catalogue_snapshot(
                &principal.tenant,
                &principal.router,
                1,
                before,
                before.checked_add(60).ok_or(Denial::Stale)?,
            )
            .map_err(Denial::Catalogue)?;
        snapshot.generation = snapshot.policy_revision;
        if snapshot.generation != call.pin.generation
            || snapshot.policy_revision != call.pin.policy_revision
            || snapshot.digest() != call.pin.digest
        {
            return Err(Denial::Stale);
        }
        let at = now()?;
        if at < before || at >= call.expires {
            return Err(Denial::Stale);
        }
        let scope = CanonicalInvocationScope {
            tenant: principal.tenant.clone(),
            caller: principal.caller()?,
            service: call.service.into(),
            operation: call.operation.into(),
            argument_digest: sha256_digest(call.payload),
            expires_at_unix: call.expires,
            nonce: call.nonce,
            policy_revision: call.pin.policy_revision,
        };
        self.authorize_effect(call.pin, &scope, AmfEffect::Write, at)
            .map_err(|_| Denial::Destination)?;
        let after = now()?;
        if after < at
            || after >= call.expires
            || self.identity.resolve(session_pin, after).as_ref() != Some(principal)
        {
            return Err(Denial::Identity);
        }
        let final_time = now()?;
        if final_time < after || final_time >= call.expires {
            return Err(Denial::Stale);
        }
        Ok(())
    }
}

impl<A: ZeroNativeAuthority + Send> Destination for Launch<A> {
    fn execute(&self, principal: &Principal, call: &Call<'_>) -> Result<Vec<u8>, Denial> {
        let request = &self.deployment.request;
        if principal.tenant != request.binding.tenant
            || principal.router != self.deployment.router
            || call.service != request.binding.provider
            || call.operation != START
            || call.payload != self.deployment.grant_payload()
        {
            return Err(Denial::Destination);
        }
        let mut state = self.state.lock().map_err(|_| Denial::Offline)?;
        if state.attempted {
            return Err(Denial::Destination);
        }
        // CAS the durable reservation before any process effect. An error
        // (including an indeterminate commit) cannot authorize a retry.
        state.attempted = true;
        self.journal.reserve(&self.deployment).map_err(|error| {
            if error == StoreError::Conflict {
                Denial::Destination
            } else {
                Denial::Offline
            }
        })?;
        // Native journal I/O may outlast the earlier proof. Recheck the
        // same verified identity, full canonical catalogue fence, live
        // destination policy and expiry immediately before the process effect.
        // The existing Guard nonce is never consumed a second time.
        let session_pin = state.session_pin.as_ref().ok_or(Denial::Identity)?;
        self.revalidate_after_reservation(principal, call, session_pin)?;
        let spawned = state
            .runtime
            .spawn(request.clone())
            .map_err(|_| Denial::Destination)?;
        state.admission = Some(spawned.admission.clone());
        // Persist exact receipt identity when available. An ambiguous write
        // is not a successful start reply; keep in-memory custody for stop.
        self.journal
            .record_admission(&self.deployment, &spawned.admission)
            .map_err(|_| Denial::Offline)?;
        Ok(Vec::new())
    }
}

/// Host-only lifecycle states. An unavailable receipt is not evidence
/// that a previously attempted provider has stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderLifecycleState {
    NotStarted,
    Unconfirmed,
    Running,
    CleanupPending,
    Stopped,
}

/// A bounded, non-secret observation for a trusted management composition.
/// This is not an authorization grant, a model response or liveness proof
/// for an inference transport. Client exposure needs its own scope check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderLifecycleObservation {
    pub provider: String,
    pub configured_mode: OperatingMode,
    pub required_profile: SecurityRequirement,
    pub observed_profile: Option<SecurityProfile>,
    pub state: ProviderLifecycleState,
    pub exit: Option<ExitState>,
    pub cleanup: Option<CleanupStatus>,
    /// A process receipt alone cannot qualify model inference.
    pub inference_ready: bool,
}

/// One owner, one configured provider, at most one spawn attempt. Retain
/// until cleanup is confirmed. There is no raw PID, shell or storage API.
pub struct Supervisor<A: ZeroNativeAuthority> {
    node: Node,
    launch: Arc<Launch<A>>,
}

impl<A: ZeroNativeAuthority + Send + 'static> Supervisor<A> {
    pub fn protected(
        port: Arc<SsdbCanonicalAmfPort>,
        identity: Arc<dyn Identity>,
        authority: Arc<dyn AmfEffectBoundary>,
        registry: &Catalogues,
        deployment: Deployment,
        runtime: WorkloadRuntime<A>,
        journal: Arc<LaunchJournal>,
    ) -> Result<Self, Denial> {
        if runtime.mode() != OperatingMode::ZeroNative
            || deployment.request.required_profile != SecurityRequirement::ZeroProtected
        {
            return Err(Denial::Destination);
        }
        Self::assemble(
            port, identity, authority, registry, deployment, runtime, journal,
        )
    }

    fn assemble(
        port: Arc<SsdbCanonicalAmfPort>,
        identity: Arc<dyn Identity>,
        authority: Arc<dyn AmfEffectBoundary>,
        registry: &Catalogues,
        deployment: Deployment,
        runtime: WorkloadRuntime<A>,
        journal: Arc<LaunchJournal>,
    ) -> Result<Self, Denial> {
        let request = &deployment.request;
        request.validate().map_err(|_| Denial::Destination)?;
        let b = &request.binding;
        let tenant = TenantId::new(&b.tenant).map_err(|_| Denial::Identity)?;
        let capability = CapabilityId::new(&b.capability).map_err(|_| Denial::Destination)?;
        if !matches!(
            (b.provider.as_str(), b.capability.as_str()),
            ("ai.local-llm", "ai.local-inference") | ("ai.r2d2", "ai.distributed-intelligence")
        ) || !registry
            .providers_for(&tenant, &capability)
            .any(|p| p.descriptor.id.as_str() == b.provider)
            || request.mode != runtime.mode()
            || b.policy_generation != runtime.policy_generation()
            || !request.env.is_empty()
            || request.effect != EffectClass::NonIdempotent
            || deployment.metadata_digest.len() != 64
            || !deployment
                .metadata_digest
                .bytes()
                .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
        {
            return Err(Denial::Destination);
        }
        let router = deployment.router.clone();
        let launch = Arc::new(Launch {
            state: Mutex::new(State {
                runtime,
                admission: None,
                attempted: false,
                session_pin: None,
            }),
            deployment,
            authority,
            journal,
            port: port.clone(),
            identity: identity.clone(),
        });
        let node = Node::new(
            port,
            tenant.as_str().into(),
            router,
            Some(identity),
            Some(launch.clone()),
        );
        Ok(Self { node, launch })
    }

    /// Guard checks the exact deployment payload. The canonical
    /// catalogue must still bind it to the selected service and provider.
    pub fn start(
        &mut self,
        session: &Session<'_>,
        nonce: [u8; 16],
        expires: u64,
    ) -> Result<(), Denial> {
        let observed = self.node.observe(session)?;
        let deployment = &self.launch.deployment;
        let provider = &deployment.request.binding.provider;
        if !observed.services.iter().any(|s| {
            s.service_id == *provider
                && s.provider_id == *provider
                && s.metadata_digest == deployment.metadata_digest
        }) {
            return Err(Denial::Stale);
        }
        // Retain the session pin only for this synchronous trusted call.
        // It never enters the durable record or observation.
        {
            let mut state = self.launch.state.lock().map_err(|_| Denial::Offline)?;
            state.session_pin = Some(*session.pin);
        }
        let result = self.node.dispatch(
            session,
            &Call {
                pin: &observed.pin,
                service: provider,
                operation: START,
                payload: &deployment.grant_payload(),
                nonce,
                expires,
            },
        );
        self.launch
            .state
            .lock()
            .map_err(|_| Denial::Offline)?
            .session_pin = None;
        result.map(|_| ())
    }

    /// Management-plane snapshot using the same receipt-bound query as
    /// host supervision. Preserve uncertainty if the backend loses evidence;
    /// never conflate a configured slot, process liveness and model readiness.
    pub fn observe_lifecycle(&self) -> Result<ProviderLifecycleObservation, WorkloadError> {
        let mut state = self
            .launch
            .state
            .lock()
            .map_err(|_| WorkloadError::PolicyDenied)?;
        let request = &self.launch.deployment.request;
        let mut observation = ProviderLifecycleObservation {
            provider: request.binding.provider.clone(),
            configured_mode: request.mode,
            required_profile: request.required_profile,
            observed_profile: None,
            state: if state.attempted
                || !matches!(
                    self.launch
                        .journal
                        .has_prior_attempt(&self.launch.deployment),
                    Ok(false)
                ) {
                ProviderLifecycleState::Unconfirmed
            } else {
                ProviderLifecycleState::NotStarted
            },
            exit: None,
            cleanup: None,
            inference_ready: false,
        };
        let Some(receipt) = state.admission.clone() else {
            return Ok(observation);
        };
        let Ok(status) = state.runtime.query(QueryRequest {
            contract_version: CONTRACT_VERSION,
            mode: receipt.mode,
            binding: receipt.binding.clone(),
            task_id: receipt.task.task_id,
            receipt: receipt.fingerprint,
        }) else {
            return Ok(observation);
        };
        if status.admission.fingerprint != receipt.fingerprint || status.task != receipt.task {
            return Ok(observation);
        }
        observation.observed_profile = Some(status.profile);
        observation.exit = Some(status.exit);
        observation.cleanup = Some(status.cleanup);
        observation.state = match (status.exit, status.cleanup) {
            // Host OS reports Pending for normal live tasks; Incomplete
            // instead denotes an unconfirmed closure and is not readiness.
            (ExitState::Running, CleanupStatus::NotStarted | CleanupStatus::Pending) => {
                ProviderLifecycleState::Running
            }
            (ExitState::Running, _) => ProviderLifecycleState::Unconfirmed,
            (_, CleanupStatus::Complete)
                if status.execution.as_ref().is_some_and(|execution| {
                    execution.admission == receipt.fingerprint
                        && execution.task == receipt.task
                        && execution.cleanup == CleanupStatus::Complete
                        && execution.exit == status.exit
                }) =>
            {
                ProviderLifecycleState::Stopped
            }
            (_, CleanupStatus::Complete) => ProviderLifecycleState::Unconfirmed,
            _ => ProviderLifecycleState::CleanupPending,
        };
        Ok(observation)
    }

    /// Host supervision and cleanup remain possible after caller revocation.
    /// Only the internally captured receipt can select a task.
    pub fn status(&self) -> Result<WorkloadStatus, WorkloadError> {
        let mut state = self
            .launch
            .state
            .lock()
            .map_err(|_| WorkloadError::PolicyDenied)?;
        let r = state.admission.clone().ok_or(WorkloadError::UnknownTask)?;
        state.runtime.query(QueryRequest {
            contract_version: CONTRACT_VERSION,
            mode: r.mode,
            binding: r.binding,
            task_id: r.task.task_id,
            receipt: r.fingerprint,
        })
    }

    pub fn stop(&mut self) -> Result<WorkloadStatus, WorkloadError> {
        self.node.stop();
        let mut state = self
            .launch
            .state
            .lock()
            .map_err(|_| WorkloadError::PolicyDenied)?;
        let r = state.admission.clone().ok_or(WorkloadError::UnknownTask)?;
        state.runtime.stop(StopRequest {
            contract_version: CONTRACT_VERSION,
            mode: r.mode,
            binding: r.binding,
            task_id: r.task.task_id,
            receipt: r.fingerprint,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use amf_contracts::{Identifier, InvocationScope};
    use amf_core::{
        ServiceRecord,
        durable::DurableCatalogue,
        durable_services::DurableServiceRegistry,
        services::{ServiceKind, ServiceSpec},
    };
    use amf_storage::MemoryKvStore;
    use mh_amf::LaboratoryGuard;
    use mini_horizon_v2::{
        amf_adapter::AmfAdapterError, bindings::BindingManager, registry::IntelligenceProvider,
    };
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::{Duration, SystemTime, UNIX_EPOCH},
    };
    use zero_workload::{FailClosedZeroNative, WorkloadBinding};

    struct Account;
    fn principal() -> Principal {
        Principal {
            tenant: "tenant-a".into(),
            router: "router-a".into(),
            ship: "ship-a".into(),
            pilot: "pilot-a".into(),
            expires: 4_000_000_000,
        }
    }
    impl Identity for Account {
        fn resolve(&self, pin: &[u8; 32], _: u64) -> Option<Principal> {
            (*pin == [1; 32]).then(principal)
        }
    }
    fn session() -> Session<'static> {
        Session {
            pin: &[1; 32],
            ship: "ship-a",
            pilot: "pilot-a",
        }
    }
    struct Policy {
        deny_at: usize,
        checks: AtomicUsize,
    }
    impl AmfEffectBoundary for Policy {
        fn authorize_effect(
            &self,
            _: &AmfCataloguePin,
            scope: &CanonicalInvocationScope,
            effect: AmfEffect,
            _: u64,
        ) -> Result<(), AmfEffectDenial> {
            assert_eq!(scope.caller, principal().caller().unwrap());
            assert_eq!(effect, AmfEffect::Write);
            if self.checks.fetch_add(1, Ordering::SeqCst) + 1 == self.deny_at {
                Err(AmfEffectDenial::Denied)
            } else {
                Ok(())
            }
        }
    }
    fn id(s: &str) -> Identifier {
        Identifier::parse(s).unwrap()
    }

    struct Lab {
        catalogue: Catalogues,
        deployment: Deployment,
        port: Arc<SsdbCanonicalAmfPort>,
        expires: u64,
        journal: Arc<LaunchJournal>,
    }
    impl Lab {
        fn new(slot: IntelligenceProvider, mode: OperatingMode) -> Self {
            Self::new_with_command(
                slot,
                mode,
                "/usr/bin/sleep".into(),
                vec!["10".into()],
                "a".repeat(64),
            )
        }

        fn new_with_command(
            slot: IntelligenceProvider,
            mode: OperatingMode,
            executable: String,
            args: Vec<String>,
            digest: String,
        ) -> Self {
            let tenant = TenantId::new("tenant-a").unwrap();
            let mut catalogue = Catalogues::default();
            let provider = catalogue
                .stage_intelligence_provider(&mut BindingManager::default(), &tenant, slot)
                .unwrap();
            let cap = match slot {
                IntelligenceProvider::R2d2 => "ai.distributed-intelligence",
                IntelligenceProvider::LocalLlm => "ai.local-inference",
            };
            let deployment = Deployment {
                router: "router-a".into(),
                metadata_digest: digest,
                request: SpawnRequest {
                    contract_version: CONTRACT_VERSION,
                    mode,
                    required_profile: if mode == OperatingMode::HostOs {
                        SecurityRequirement::HostManaged
                    } else {
                        SecurityRequirement::ZeroProtected
                    },
                    binding: WorkloadBinding {
                        tenant: tenant.as_str().into(),
                        app: "terminal-v4".into(),
                        publisher: "lab".into(),
                        manifest_id: "lab.provider".into(),
                        manifest_version: "1.0.0".into(),
                        provider: provider.as_str().into(),
                        capability: cap.into(),
                        policy_generation: 7,
                        task_attempt: 1,
                    },
                    executable,
                    args,
                    env: Default::default(),
                    deadline: Duration::from_secs(15),
                    resources: Default::default(),
                    effect: EffectClass::NonIdempotent,
                },
            };
            let store: Arc<dyn amf_storage::KvStore> = Arc::new(MemoryKvStore::default());
            let services = DurableServiceRegistry::from_store(store.clone());
            let records = DurableCatalogue::from_store(store);
            let service = id(provider.as_str());
            services
                .register(
                    &ServiceSpec {
                        service_id: service.clone(),
                        kind: ServiceKind::Custom,
                        tenant_id: id("tenant-a"),
                        app_router_id: id("router-a"),
                        operations: vec![START.into()],
                        write_operations: vec![START.into()],
                        max_payload_bytes: 4096,
                        max_result_bytes: 128,
                    },
                    7,
                )
                .unwrap();
            records
                .publish_metadata(&ServiceRecord {
                    tenant: id("tenant-a"),
                    service: service.clone(),
                    provider: service.clone(),
                    revision: 7,
                    metadata_digest: deployment.metadata_digest.clone(),
                })
                .unwrap();
            let guard = LaboratoryGuard::memory();
            let expires = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 45;
            guard
                .insert(&mh_amf::grant_for(InvocationScope {
                    tenant: id("tenant-a"),
                    caller: id(&principal().caller().unwrap()),
                    service,
                    operation: Identifier::parse_operation(START).unwrap(),
                    argument_digest: amf_contracts::sha256_digest(&deployment.grant_payload()),
                    expires_at_unix: expires,
                    nonce: [2; 16],
                    policy_revision: 7,
                }))
                .unwrap();
            Self {
                catalogue,
                deployment,
                port: Arc::new(SsdbCanonicalAmfPort::from_parts(guard, services, records)),
                expires,
                journal: Arc::new(LaunchJournal {
                    store: Arc::new(MemoryKvStore::default()),
                    archive: None,
                }),
            }
        }
        fn host(self, deny_at: usize) -> Supervisor<FailClosedZeroNative> {
            Supervisor::assemble(
                self.port,
                Arc::new(Account),
                Arc::new(Policy {
                    deny_at,
                    checks: AtomicUsize::new(0),
                }),
                &self.catalogue,
                self.deployment,
                WorkloadRuntime::host_os(7),
                self.journal,
            )
            .unwrap()
        }
    }

    #[test]
    fn protected_requires_real_zero_authority() {
        for mode in [OperatingMode::ZeroNative, OperatingMode::HostOs] {
            let lab = Lab::new(IntelligenceProvider::LocalLlm, mode);
            let runtime = if mode == OperatingMode::ZeroNative {
                WorkloadRuntime::zero_native_unready(7)
            } else {
                WorkloadRuntime::host_os(7)
            };
            let supervisor = Supervisor::protected(
                lab.port,
                Arc::new(Account),
                Arc::new(Policy {
                    deny_at: 0,
                    checks: AtomicUsize::new(0),
                }),
                &lab.catalogue,
                lab.deployment,
                runtime,
                lab.journal,
            );
            if mode == OperatingMode::HostOs {
                assert!(matches!(supervisor, Err(Denial::Destination)));
                continue;
            }
            let mut supervisor = supervisor.unwrap();
            assert_eq!(
                supervisor.start(&session(), [2; 16], lab.expires),
                Err(Denial::Destination)
            );
            assert!(matches!(
                supervisor.status(),
                Err(WorkloadError::UnknownTask)
            ));
        }
    }

    #[test]
    fn substitution_and_effect_denials_never_spawn() {
        for scenario in [
            "args",
            "digest",
            "missing",
            "before",
            "after",
            "post-reservation",
            "identity",
        ] {
            let mut lab = Lab::new(IntelligenceProvider::R2d2, OperatingMode::HostOs);
            let expires = lab.expires;
            if scenario == "args" {
                lab.deployment.request.args[0] = "11".into();
            }
            if scenario == "digest" {
                lab.deployment.metadata_digest = "b".repeat(64);
            }
            let mut supervisor = lab.host(match scenario {
                "before" => 1,
                "after" => 2,
                "post-reservation" => 3,
                _ => 0,
            });
            let mut s = session();
            if scenario == "identity" {
                s.pilot = "other";
            }
            let result = supervisor.start(
                &s,
                if scenario == "missing" {
                    [7; 16]
                } else {
                    [2; 16]
                },
                expires,
            );
            assert_eq!(
                result,
                Err(match scenario {
                    "identity" => Denial::Identity,
                    "digest" => Denial::Stale,
                    "before" | "after" => Denial::Adapter(AmfAdapterError::EffectDenied),
                    "post-reservation" => Denial::Destination,
                    _ => Denial::Adapter(AmfAdapterError::GuardDenied),
                })
            );
            assert!(matches!(
                supervisor.status(),
                Err(WorkloadError::UnknownTask)
            ));
        }
    }

    /// Executes the exact reviewed R2D2 demo CLI under the existing
    /// receipt-bound Host OS test adapter. Never claims protected mode,
    /// model inference, production governance or a provider listener.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires the exact independently built R2D2 lab CLI"]
    fn r2d2_exact_cli_through_receipt_bound_host_fixture() {
        let binary = std::path::PathBuf::from(std::env::var_os("R2D2_LAB_BIN").unwrap());
        assert!(binary.is_absolute());
        assert_eq!(binary.canonicalize().unwrap(), binary);
        let meta = binary.metadata().unwrap();
        assert!(meta.is_file() && meta.len() <= 64 * 1024 * 1024);
        let digest = amf_contracts::sha256_digest(&std::fs::read(&binary).unwrap());
        assert_eq!(digest, std::env::var("R2D2_LAB_SHA256").unwrap());
        for command in [
            "demo-cycle",
            "embedded-check",
            "governance-check",
            "offline-check",
        ] {
            let lab = Lab::new_with_command(
                IntelligenceProvider::R2d2,
                OperatingMode::HostOs,
                binary.to_str().unwrap().into(),
                vec![command.into(), "--json".into()],
                digest.clone(),
            );
            let expires = lab.expires;
            let mut supervisor = lab.host(0);
            supervisor.start(&session(), [2; 16], expires).unwrap();
            let status = (0..150)
                .find_map(|_| {
                    let status = supervisor.status().unwrap();
                    if status.exit == ExitState::Running {
                        std::thread::sleep(Duration::from_millis(20));
                        None
                    } else {
                        Some(status)
                    }
                })
                .expect("R2D2 fixture did not exit");
            assert_eq!(status.profile, SecurityProfile::HostManaged);
            assert_eq!(status.exit, ExitState::Exited { code: 0 });
            assert_eq!(status.cleanup, CleanupStatus::Complete);
            let receipt = status.execution.as_ref().unwrap();
            assert_eq!(receipt.admission, status.admission.fingerprint);
            assert_eq!(
                supervisor.start(&session(), [2; 16], expires),
                Err(Denial::Adapter(AmfAdapterError::GuardDenied))
            );
            let stopped = supervisor.stop().unwrap();
            assert_eq!(stopped.admission.fingerprint, status.admission.fingerprint);
            assert_eq!(stopped.cleanup, CleanupStatus::Complete);
            let observation = supervisor.observe_lifecycle().unwrap();
            assert_eq!(observation.state, ProviderLifecycleState::Stopped);
            assert_eq!(
                observation.observed_profile,
                Some(SecurityProfile::HostManaged)
            );
            assert!(!observation.inference_ready);
        }
    }

    /// Runs only the independently checksum-verified tiny public test
    /// model and real llama.cpp CPU binary. No model serving or protected
    /// execution is inferred from this Host OS fixture.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires exact separately qualified llama.cpp and tiny GGUF fixture"]
    fn local_llm_exact_fixture_through_receipt_bound_host() {
        fn verified_file(path_var: &str, digest_var: &str, max_bytes: u64) -> (String, String) {
            let path = std::path::PathBuf::from(std::env::var_os(path_var).unwrap());
            assert!(path.is_absolute());
            assert_eq!(path.canonicalize().unwrap(), path);
            let meta = path.metadata().unwrap();
            assert!(meta.is_file() && meta.len() > 0 && meta.len() <= max_bytes);
            let digest = amf_contracts::sha256_digest(&std::fs::read(&path).unwrap());
            assert_eq!(digest, std::env::var(digest_var).unwrap());
            (path.to_str().unwrap().into(), digest)
        }
        let (binary, binary_digest) =
            verified_file("LLM_LAB_BIN", "LLM_LAB_BIN_SHA256", 64 * 1024 * 1024);
        let (model, model_digest) =
            verified_file("LLM_LAB_MODEL", "LLM_LAB_MODEL_SHA256", 8 * 1024 * 1024);
        // Bind both artifact identities to the canonical metadata of this
        // synthetic provider. This is not a production installation receipt.
        let mut artifact_pair = b"zh.local-llm.lab-artifacts.v1".to_vec();
        for digest in [&binary_digest, &model_digest] {
            artifact_pair.extend_from_slice(&(digest.len() as u64).to_be_bytes());
            artifact_pair.extend_from_slice(digest.as_bytes());
        }
        let metadata_digest = amf_contracts::sha256_digest(&artifact_pair);
        let args = vec![
            "-m".into(),
            model,
            "-p".into(),
            "Once upon a time".into(),
            "-n".into(),
            "12".into(),
            "-c".into(),
            "128".into(),
            "-t".into(),
            "1".into(),
            "--seed".into(),
            "42".into(),
            "--temp".into(),
            "0".into(),
            "--no-display-prompt".into(),
            "--no-conversation".into(),
            "-ngl".into(),
            "0".into(),
        ];
        let mut altered = Lab::new_with_command(
            IntelligenceProvider::LocalLlm,
            OperatingMode::HostOs,
            binary.clone(),
            args.clone(),
            metadata_digest.clone(),
        );
        let expires = altered.expires;
        altered.deployment.request.args[1] = "/missing-synthetic-model.gguf".into();
        let mut denied = altered.host(0);
        assert_eq!(
            denied.start(&session(), [2; 16], expires),
            Err(Denial::Adapter(AmfAdapterError::GuardDenied))
        );
        assert!(matches!(denied.status(), Err(WorkloadError::UnknownTask)));

        let lab = Lab::new_with_command(
            IntelligenceProvider::LocalLlm,
            OperatingMode::HostOs,
            binary,
            args,
            metadata_digest,
        );
        let expires = lab.expires;
        let mut supervisor = lab.host(0);
        supervisor.start(&session(), [2; 16], expires).unwrap();
        let status = (0..150)
            .find_map(|_| {
                let status = supervisor.status().unwrap();
                if status.exit == ExitState::Running {
                    std::thread::sleep(Duration::from_millis(20));
                    None
                } else {
                    Some(status)
                }
            })
            .expect("local inference fixture did not exit");
        assert_eq!(status.profile, SecurityProfile::HostManaged);
        assert_eq!(status.exit, ExitState::Exited { code: 0 });
        assert_eq!(status.cleanup, CleanupStatus::Complete);
        assert_eq!(
            status.execution.as_ref().unwrap().admission,
            status.admission.fingerprint
        );
        assert_eq!(
            supervisor.start(&session(), [2; 16], expires),
            Err(Denial::Adapter(AmfAdapterError::GuardDenied))
        );
        let stopped = supervisor.stop().unwrap();
        assert_eq!(stopped.admission.fingerprint, status.admission.fingerprint);
        assert_eq!(stopped.cleanup, CleanupStatus::Complete);
        let observation = supervisor.observe_lifecycle().unwrap();
        assert_eq!(observation.state, ProviderLifecycleState::Stopped);
        assert_eq!(
            observation.observed_profile,
            Some(SecurityProfile::HostManaged)
        );
        assert!(!observation.inference_ready);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lifecycle_observation_distinguishes_configuration_process_and_terminal_receipt() {
        let lab = Lab::new(IntelligenceProvider::LocalLlm, OperatingMode::HostOs);
        let expiry = lab.expires;
        let mut supervisor = lab.host(0);
        let before = supervisor.observe_lifecycle().unwrap();
        assert_eq!(before.provider, "ai.local-llm");
        assert_eq!(before.state, ProviderLifecycleState::NotStarted);
        assert_eq!(before.observed_profile, None);
        assert!(!before.inference_ready);
        supervisor.start(&session(), [2; 16], expiry).unwrap();
        let running = supervisor.observe_lifecycle().unwrap();
        assert_eq!(running.state, ProviderLifecycleState::Running);
        assert_eq!(running.observed_profile, Some(SecurityProfile::HostManaged));
        assert_eq!(running.exit, Some(ExitState::Running));
        assert!(!running.inference_ready);
        supervisor.stop().unwrap();
        let stopped = supervisor.observe_lifecycle().unwrap();
        assert_eq!(stopped.state, ProviderLifecycleState::Stopped);
        assert_eq!(stopped.cleanup, Some(CleanupStatus::Complete));
        assert!(!stopped.inference_ready);

        let lab = Lab::new(IntelligenceProvider::LocalLlm, OperatingMode::ZeroNative);
        let expires = lab.expires;
        let mut unavailable = Supervisor::protected(
            lab.port,
            Arc::new(Account),
            Arc::new(Policy {
                deny_at: 0,
                checks: AtomicUsize::new(0),
            }),
            &lab.catalogue,
            lab.deployment,
            WorkloadRuntime::zero_native_unready(7),
            lab.journal,
        )
        .unwrap();
        assert_eq!(
            unavailable.start(&session(), [2; 16], expires),
            Err(Denial::Destination)
        );
        let status = unavailable.observe_lifecycle().unwrap();
        assert_eq!(status.state, ProviderLifecycleState::Unconfirmed);
        assert_eq!(status.observed_profile, None);
        assert!(!status.inference_ready);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restart_retains_uncertainty_and_refuses_replacement() {
        let lab = Lab::new(IntelligenceProvider::LocalLlm, OperatingMode::HostOs);
        let expiry = lab.expires;
        let journal = lab.journal.clone();
        let key = LaunchJournal::key(&lab.deployment);
        let mut first = lab.host(0);
        first.start(&session(), [2; 16], expiry).unwrap();
        let receipt = first.status().unwrap().admission;
        let stored = journal.store.get(&key).unwrap().unwrap();
        assert_eq!(&stored[stored.len() - 32..], receipt.fingerprint.as_bytes());
        // Losing the supervisor loses the observation, even if Drop happens
        // to terminate its harmless process. It does not prove closure.
        drop(first);
        let mut lab = Lab::new(IntelligenceProvider::LocalLlm, OperatingMode::HostOs);
        lab.journal = journal.clone();
        let expiry = lab.expires;
        let mut replacement = lab.host(0);
        assert_eq!(
            replacement.observe_lifecycle().unwrap().state,
            ProviderLifecycleState::Unconfirmed
        );
        // This is a new canonical Guard with a valid fresh grant, not a replay.
        assert_eq!(
            replacement.start(&session(), [2; 16], expiry),
            Err(Denial::Destination)
        );
        assert!(matches!(
            replacement.status(),
            Err(WorkloadError::UnknownTask)
        ));
        assert_eq!(journal.store.get(&key).unwrap(), Some(stored));
        assert!(!replacement.observe_lifecycle().unwrap().inference_ready);
    }

    #[test]
    fn reservation_is_stable_and_atomic_across_deployment_generations() {
        let mut lab = Lab::new(IntelligenceProvider::R2d2, OperatingMode::ZeroNative);
        let key = LaunchJournal::key(&lab.deployment);
        let old = LaunchJournal::reservation(&lab.deployment);
        lab.journal.reserve(&lab.deployment).unwrap();
        lab.deployment.request.binding.policy_generation += 1;
        lab.deployment.request.binding.task_attempt += 1;
        lab.deployment.metadata_digest = "b".repeat(64);
        assert_eq!(LaunchJournal::key(&lab.deployment), key);
        assert_ne!(LaunchJournal::reservation(&lab.deployment), old);
        assert_eq!(
            lab.journal.reserve(&lab.deployment),
            Err(StoreError::Conflict)
        );
        assert_eq!(lab.journal.store.get(&key).unwrap(), Some(old));
        let other = Lab::new(IntelligenceProvider::LocalLlm, OperatingMode::ZeroNative);
        assert!(!lab.journal.has_prior_attempt(&other.deployment).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ambiguous_reservation_reply_cannot_spawn_or_be_retried() {
        struct LostReply(Arc<MemoryKvStore>);
        impl KvStore for LostReply {
            fn get(&self, _: &str) -> Result<Option<Vec<u8>>, StoreError> {
                Err(StoreError::Indeterminate)
            }
            fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
                self.0.scan_prefix(prefix)
            }
            fn apply(&self, changes: &[amf_storage::Mutation<'_>]) -> Result<(), StoreError> {
                self.0.apply(changes)?;
                Err(StoreError::Indeterminate)
            }
        }
        let committed = Arc::new(MemoryKvStore::default());
        let mut lab = Lab::new(IntelligenceProvider::R2d2, OperatingMode::HostOs);
        let key = LaunchJournal::key(&lab.deployment);
        let reservation = LaunchJournal::reservation(&lab.deployment);
        let expiry = lab.expires;
        lab.journal = Arc::new(LaunchJournal {
            store: Arc::new(LostReply(committed.clone())),
            archive: None,
        });
        let mut first = lab.host(0);
        assert_eq!(
            first.observe_lifecycle().unwrap().state,
            ProviderLifecycleState::Unconfirmed
        );
        assert_eq!(
            first.start(&session(), [2; 16], expiry),
            Err(Denial::Offline)
        );
        assert!(matches!(first.status(), Err(WorkloadError::UnknownTask)));
        assert_eq!(committed.get(&key).unwrap(), Some(reservation.clone()));
        drop(first);
        let mut lab = Lab::new(IntelligenceProvider::R2d2, OperatingMode::HostOs);
        lab.journal = Arc::new(LaunchJournal {
            store: committed.clone(),
            archive: None,
        });
        let expiry = lab.expires;
        let mut restarted = lab.host(0);
        assert_eq!(
            restarted.observe_lifecycle().unwrap().state,
            ProviderLifecycleState::Unconfirmed
        );
        assert_eq!(
            restarted.start(&session(), [2; 16], expiry),
            Err(Denial::Destination)
        );
        assert!(matches!(
            restarted.status(),
            Err(WorkloadError::UnknownTask)
        ));
        assert_eq!(committed.get(&key).unwrap(), Some(reservation));
    }

    #[test]
    fn only_one_concurrent_reservation_can_win() {
        let lab = Lab::new(IntelligenceProvider::LocalLlm, OperatingMode::ZeroNative);
        let results = std::thread::scope(|scope| {
            let first = scope.spawn(|| lab.journal.reserve(&lab.deployment));
            let second = scope.spawn(|| lab.journal.reserve(&lab.deployment));
            [first.join().unwrap(), second.join().unwrap()]
        });
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Err(StoreError::Conflict))
                .count(),
            1
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a fresh disposable canonical SSDB table; run in two processes across engine restart"]
    fn native_ai_launch_journal_restart() {
        let root = std::path::PathBuf::from(std::env::var_os("AI_JOURNAL_LAB_ROOT").unwrap())
            .canonicalize()
            .unwrap();
        let connection =
            std::path::PathBuf::from(std::env::var_os("AI_JOURNAL_LAB_CONNECTION").unwrap())
                .canonicalize()
                .unwrap();
        assert!(connection.starts_with(root.join("db")));
        assert_eq!(
            std::fs::read_to_string(root.join("fixture-marker"))
                .unwrap()
                .trim(),
            "AI_JOURNAL_DISPOSABLE_V1"
        );
        let mut lab = Lab::new(IntelligenceProvider::LocalLlm, OperatingMode::HostOs);
        lab.journal = Arc::new(LaunchJournal::open(connection, "ai-journal-lab").unwrap());
        let journal = lab.journal.clone();
        let key = LaunchJournal::key(&lab.deployment);
        let expiry = lab.expires;
        let mut supervisor = lab.host(0);
        match std::env::var("AI_JOURNAL_LAB_PHASE").unwrap().as_str() {
            "seed" => {
                assert_eq!(
                    supervisor.observe_lifecycle().unwrap().state,
                    ProviderLifecycleState::NotStarted
                );
                supervisor.start(&session(), [2; 16], expiry).unwrap();
                let admission = supervisor.status().unwrap().admission;
                let record = journal.store.get(&key).unwrap().unwrap();
                assert_eq!(
                    &record[record.len() - 32..],
                    admission.fingerprint.as_bytes()
                );
                // Store a synthetic comparison fixture outside the database.
                std::fs::write(root.join("expected-receipt"), record).unwrap();
            }
            "check" => {
                let expected = std::fs::read(root.join("expected-receipt")).unwrap();
                assert_eq!(journal.store.get(&key).unwrap(), Some(expected.clone()));
                assert_eq!(
                    supervisor.observe_lifecycle().unwrap().state,
                    ProviderLifecycleState::Unconfirmed
                );
                assert_eq!(
                    supervisor.start(&session(), [2; 16], expiry),
                    Err(Denial::Destination)
                );
                assert!(matches!(
                    supervisor.status(),
                    Err(WorkloadError::UnknownTask)
                ));
                assert_eq!(journal.store.get(&key).unwrap(), Some(expected));
            }
            _ => panic!("invalid disposable phase"),
        }
    }

    #[test]
    fn archived_evidence_is_veto_only_and_router_scopes_remain_independent() {
        let mut lab = Lab::new(IntelligenceProvider::LocalLlm, OperatingMode::ZeroNative);
        let archive = Arc::new(MemoryKvStore::default());
        let current = Arc::new(MemoryKvStore::default());
        let key = LaunchJournal::key(&lab.deployment);
        let record = LaunchJournal::reservation(&lab.deployment);
        archive.compare_put(&key, None, &record).unwrap();
        let recovery = LaunchJournal {
            store: current.clone(),
            archive: Some(archive.clone()),
        };
        assert!(recovery.has_prior_attempt(&lab.deployment).unwrap());
        assert_eq!(recovery.reserve(&lab.deployment), Err(StoreError::Conflict));
        assert_eq!(current.get(&key).unwrap(), None);
        // These are independently provisioned router slots, not a migration
        // of an existing logical deployment.
        lab.deployment.router = "router-b".into();
        let other_key = LaunchJournal::key(&lab.deployment);
        assert_ne!(key, other_key);
        assert!(!recovery.has_prior_attempt(&lab.deployment).unwrap());
        recovery.reserve(&lab.deployment).unwrap();
        assert!(current.get(&other_key).unwrap().is_some());
        assert_eq!(archive.get(&other_key).unwrap(), None);
        assert_eq!(archive.get(&key).unwrap(), Some(record));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires current retained journal and genuine older SSDB archive restored as a separate enrollment"]
    fn native_ai_stale_archive_recovery() {
        let root = std::path::PathBuf::from(std::env::var_os("AI_JOURNAL_LAB_ROOT").unwrap())
            .canonicalize()
            .unwrap();
        let current =
            std::path::PathBuf::from(std::env::var_os("AI_JOURNAL_LAB_CONNECTION").unwrap())
                .canonicalize()
                .unwrap();
        let archived =
            std::path::PathBuf::from(std::env::var_os("AI_JOURNAL_ARCHIVE_CONNECTION").unwrap())
                .canonicalize()
                .unwrap();
        assert!(current.starts_with(root.join("db")));
        assert!(archived.starts_with(root.join("db")));
        assert_ne!(current, archived);
        assert_eq!(
            std::fs::read_to_string(root.join("fixture-marker"))
                .unwrap()
                .trim(),
            "AI_JOURNAL_DISPOSABLE_V1"
        );
        assert!(matches!(
            LaunchJournal::open_recovery(&current, &current, "ai-journal-lab"),
            Err(StoreError::InvalidKey)
        ));
        let journal =
            Arc::new(LaunchJournal::open_recovery(current, archived, "ai-journal-lab").unwrap());
        let mut old_lab = Lab::new(IntelligenceProvider::LocalLlm, OperatingMode::HostOs);
        let key = LaunchJournal::key(&old_lab.deployment);
        let expected = std::fs::read(root.join("expected-receipt")).unwrap();
        assert_eq!(journal.store.get(&key).unwrap(), Some(expected.clone()));
        assert_eq!(journal.archive.as_ref().unwrap().get(&key).unwrap(), None);
        old_lab.journal = journal.clone();
        let expiry = old_lab.expires;
        let mut prior = old_lab.host(0);
        assert_eq!(
            prior.observe_lifecycle().unwrap().state,
            ProviderLifecycleState::Unconfirmed
        );
        assert_eq!(
            prior.start(&session(), [2; 16], expiry),
            Err(Denial::Destination)
        );
        assert!(matches!(prior.status(), Err(WorkloadError::UnknownTask)));
        assert_eq!(journal.store.get(&key).unwrap(), Some(expected));
        assert_eq!(journal.archive.as_ref().unwrap().get(&key).unwrap(), None);

        // Genuinely fresh, independently identified provider slot: both
        // historical and current stores are absent. Only the current
        // journal may authorize the new one-shot reservation.
        let mut fresh_lab = Lab::new(IntelligenceProvider::R2d2, OperatingMode::HostOs);
        let fresh_key = LaunchJournal::key(&fresh_lab.deployment);
        assert_eq!(journal.store.get(&fresh_key).unwrap(), None);
        assert_eq!(
            journal.archive.as_ref().unwrap().get(&fresh_key).unwrap(),
            None
        );
        fresh_lab.journal = journal.clone();
        let expiry = fresh_lab.expires;
        let mut fresh = fresh_lab.host(0);
        assert_eq!(
            fresh.observe_lifecycle().unwrap().state,
            ProviderLifecycleState::NotStarted
        );
        fresh.start(&session(), [2; 16], expiry).unwrap();
        let status = fresh.stop().unwrap();
        assert_eq!(status.cleanup, CleanupStatus::Complete);
        assert_eq!(
            fresh.observe_lifecycle().unwrap().state,
            ProviderLifecycleState::Stopped
        );
        assert!(journal.store.get(&fresh_key).unwrap().is_some());
        assert_eq!(
            journal.archive.as_ref().unwrap().get(&fresh_key).unwrap(),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_fixture_exercises_real_receipt_bound_cleanup() {
        for slot in [IntelligenceProvider::LocalLlm, IntelligenceProvider::R2d2] {
            let lab = Lab::new(slot, OperatingMode::HostOs);
            let expires = lab.expires;
            let mut supervisor = lab.host(0);
            supervisor.start(&session(), [2; 16], expires).unwrap();
            let status = supervisor.status().unwrap();
            assert_eq!(status.profile, SecurityProfile::HostManaged);
            assert_eq!(status.exit, ExitState::Running);
            assert_eq!(
                supervisor.start(&session(), [2; 16], expires),
                Err(Denial::Adapter(AmfAdapterError::GuardDenied))
            );
            let stopped = supervisor.stop().unwrap();
            assert_eq!(status.admission.fingerprint, stopped.admission.fingerprint);
            assert_eq!(stopped.cleanup, CleanupStatus::Complete);
            assert_ne!(stopped.exit, ExitState::Running);
            assert_eq!(
                supervisor.start(&session(), [2; 16], expires),
                Err(Denial::Offline)
            );
        }
    }
}
