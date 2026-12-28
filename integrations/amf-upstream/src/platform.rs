//! Product-side composition of the existing platform Gateway with the
//! canonical AMF node. No new listener, routing protocol or Guard.
//! Independent publisher trust and current identity are supplied by
//! trusted platform startup; the application cannot provision either.
use crate::{CatalogueReadback, DenialObserver, Upstream, bound_upstream_with_readback};
use mini_horizon_canonical_runtime::{
    CanonicalRuntimeError, SsdbCanonicalAmfPort,
    gateway::{Destination, Identity, Node},
};
use mini_horizon_v2::amf_adapter::connector::ConnectorPublisherTrust;
use std::sync::{Arc, Mutex};
use zh_platform::bootstrap::VerifiedApp;
use zh_platform::contracts::TenantId;
use zh_platform::platform_amf::{
    BoundAiProviders, GatewayRequest, LiveIngress, OwnedCataloguePin, OwnedGatewayResult,
    PlatformAmfGateway,
};

/// First client binding. Canonical Principal's existing caller contract is
/// Terminal-specific; do not expose it to another app or alias its grants.
pub struct PlatformTerminalGateway {
    tenant: TenantId,
    hook: Upstream,
    // A single existing node serializes current-session operations. A
    // live app ingress fence is installed only for the duration of an owned
    // request, and cleared before another request can enter the node.
    serial: Mutex<()>,
    owned_identity: Option<Arc<IngressIdentity>>,
    bound_ai: BoundAiProviders,
    catalogue_readback: CatalogueReadback,
    local_readback: Option<Arc<crate::local::Local>>,
    #[cfg(feature = "external-auth")]
    external_login: Option<ExternalPlatformLogin>,
}

#[cfg(feature = "external-auth")]
struct ExternalPlatformLogin {
    custody: Arc<mini_horizon_canonical_runtime::auth_login::LoginCustody>,
    config: mini_horizon_canonical_runtime::auth_login::LoginConfig,
    effect: Option<Arc<ExternalEffectPolicy>>,
    #[cfg(feature = "r2d2-provider")]
    metric: Option<Arc<zero_horizon_r2d2_metric::durable_destination::DurableMetricDestination>>,
}

#[cfg(feature = "external-auth")]
struct ExternalEffectPolicy {
    custody: Arc<mini_horizon_canonical_runtime::auth_login::LoginCustody>,
    active: Mutex<Option<([u8; 32], LiveIngress)>>,
}
#[cfg(feature = "external-auth")]
struct ExternalEffectGuard<'a>(&'a ExternalEffectPolicy);
#[cfg(feature = "external-auth")]
impl Drop for ExternalEffectGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut active) = self.0.active.lock() {
            *active = None;
        }
    }
}
#[cfg(feature = "external-auth")]
impl ExternalEffectPolicy {
    fn install(&self, pin: [u8; 32], live: LiveIngress) -> Option<ExternalEffectGuard<'_>> {
        if pin == [0; 32] || !live() {
            return None;
        }
        let mut active = self.active.lock().ok()?;
        if active.is_some() {
            return None;
        }
        *active = Some((pin, live));
        Some(ExternalEffectGuard(self))
    }

    fn release(
        self: &Arc<Self>,
        req: &GatewayRequest,
        pin: &OwnedCataloguePin,
        live: LiveIngress,
        #[cfg(feature = "r2d2-provider")] metric: Option<
            &zero_horizon_r2d2_metric::durable_destination::DurableMetricDestination,
        >,
    ) -> Option<()> {
        use mini_horizon_canonical_runtime::auth_session::CurrentAuthSessions;
        use mini_horizon_v2::amf_adapter::{
            AmfCataloguePin, AmfEffect, AmfEffectBoundary, CanonicalInvocationScope,
        };
        let _guard = self.install(req.session_pin, live)?;
        let call: crate::Request = serde_json::from_value(req.params.clone()).ok()?;
        if !matches!(
            (call.service.as_str(), call.operation.as_str()),
            ("ai.local-inference", "ai.infer") | ("ai.distributed-intelligence", "metric.calc")
        ) || call.digest != pin.digest
            || call.revision != pin.policy_revision
            || call.expires > req.expires
            || call.expires > pin.expires_at_unix
        {
            return None;
        }
        let identity = self.custody.current(&req.session_pin)?;
        let p = identity.bound_principal();
        let scope = CanonicalInvocationScope {
            tenant: p.tenant.clone(),
            caller: p.caller().ok()?,
            service: call.service,
            operation: call.operation,
            argument_digest: amf_contracts::sha256_digest(&call.payload),
            expires_at_unix: call.expires,
            nonce: call.nonce,
            policy_revision: call.revision,
        };
        let catalogue = AmfCataloguePin {
            tenant: pin.tenant.clone(),
            app_router: pin.app_router.clone(),
            generation: pin.generation,
            policy_revision: pin.policy_revision,
            digest: pin.digest.clone(),
            expires_at_unix: pin.expires_at_unix,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        match (scope.service.as_str(), scope.operation.as_str()) {
            ("ai.local-inference", "ai.infer") => self
                .authorize_effect(&catalogue, &scope, AmfEffect::Write, now)
                .ok(),
            ("ai.distributed-intelligence", "metric.calc") => {
                #[cfg(feature = "r2d2-provider")]
                {
                    // The native metric release has its own mandatory
                    // current external authorization followed by original
                    // native governance grant and receipt validation. It
                    // must use this exact policy instance. Calling it after
                    // an identical external authorization burned another
                    // two wakes in the same release boundary.
                    let expected: Arc<dyn AmfEffectBoundary> = self.clone();
                    metric?
                        .revalidate_result_with_policy(&expected, &catalogue, &scope, now)
                        .ok()
                }
                #[cfg(not(feature = "r2d2-provider"))]
                {
                    None
                }
            }
            _ => None,
        }
    }
}
#[cfg(feature = "external-auth")]
impl mini_horizon_v2::amf_adapter::AmfEffectBoundary for ExternalEffectPolicy {
    fn authorize_effect(
        &self,
        pin: &mini_horizon_v2::amf_adapter::AmfCataloguePin,
        scope: &mini_horizon_v2::amf_adapter::CanonicalInvocationScope,
        effect: mini_horizon_v2::amf_adapter::AmfEffect,
        now: u64,
    ) -> Result<(), mini_horizon_v2::amf_adapter::AmfEffectDenial> {
        use mini_horizon_v2::amf_adapter::AmfEffectDenial;
        let (session, live) = self
            .active
            .lock()
            .map_err(|_| AmfEffectDenial::Unavailable)?
            .clone()
            .ok_or(AmfEffectDenial::Denied)?;
        if !live() {
            eprintln!("external effect refusal=ingress-before");
            return Err(AmfEffectDenial::Stale);
        }
        if self
            .custody
            .authorize_external_destination(&session, pin, scope, effect, now)
            .is_none()
        {
            eprintln!("external effect refusal=current-destination-authority");
            return Err(AmfEffectDenial::Denied);
        }
        if !live() {
            eprintln!("external effect refusal=ingress-after");
            return Err(AmfEffectDenial::Stale);
        }
        Ok(())
    }
}

struct IngressIdentity {
    upstream: Arc<dyn Identity>,
    live: Mutex<Option<LiveIngress>>,
}
impl IngressIdentity {
    fn new(upstream: Arc<dyn Identity>) -> Arc<Self> {
        Arc::new(Self {
            upstream,
            live: Mutex::new(None),
        })
    }
    fn install(&self, check: LiveIngress) -> Option<IngressGuard<'_>> {
        if !check() {
            return None;
        }
        let mut state = self.live.lock().ok()?;
        if state.is_some() {
            return None;
        }
        *state = Some(check);
        Some(IngressGuard(self))
    }
}
struct IngressGuard<'a>(&'a IngressIdentity);
impl Drop for IngressGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.live.lock() {
            *state = None;
        }
    }
}
impl Identity for IngressIdentity {
    fn resolve(
        &self,
        pin: &[u8; 32],
        now: u64,
    ) -> Option<mini_horizon_canonical_runtime::gateway::Principal> {
        let check = self.live.lock().ok()?.clone();
        if check.as_ref().is_some_and(|check| !check()) {
            return None;
        }
        let principal = self.upstream.resolve(pin, now)?;
        if check.as_ref().is_some_and(|check| !check()) {
            return None;
        }
        Some(principal)
    }
}

/// Trusted local model binding and its exact signed connector metadata.
#[cfg(feature = "external-auth")]
pub struct ExternalLocalCpuBinding<'a> {
    pub model: crate::local::LocalCpu,
    pub manifest: &'a mini_horizon_v2::amf_adapter::connector::ConnectorManifest,
}

#[cfg(all(feature = "external-auth", feature = "r2d2-provider"))]
pub struct ExternalDurableMetricBinding<'a> {
    pub cpu: Option<ExternalLocalCpuBinding<'a>>,
    pub authority: zero_horizon_r2d2_metric::durable_destination::NativeMetricAuthority,
    pub manifest: &'a mini_horizon_v2::amf_adapter::connector::ConnectorManifest,
}

pub struct LocalCpuBinding<'a> {
    pub host: crate::local::Host,
    pub manifest: &'a mini_horizon_v2::amf_adapter::connector::ConnectorManifest,
}

impl PlatformTerminalGateway {
    /// Normal platform composition with owner-provisioned publisher records
    /// in the same canonical native table. This never issues a record or
    /// treats the application enrollment as publisher trust.
    pub fn with_owner_publisher(
        port: Arc<SsdbCanonicalAmfPort>,
        tenant: TenantId,
        router: String,
        identity: Arc<dyn Identity>,
        owner_public_key: [u8; 32],
        destination: Option<Arc<dyn Destination>>,
        observer: Option<DenialObserver>,
    ) -> Result<Self, CanonicalRuntimeError> {
        let trust = port.publisher_trust(owner_public_key)?;
        Self::new(port, tenant, router, identity, trust, destination, observer)
    }

    /// Normal externally authenticated catalogue composition. The exact
    /// issuer, root, publisher owner and native SSDB descriptor are supplied
    /// only by trusted startup, not an application request.
    #[cfg(feature = "external-auth")]
    pub fn with_external_login(
        port: Arc<SsdbCanonicalAmfPort>,
        tenant: TenantId,
        router: String,
        config: mini_horizon_canonical_runtime::auth_login::LoginConfig,
        trust_anchor_der: &[u8],
        owner_public_key: [u8; 32],
        observer: Option<DenialObserver>,
    ) -> Result<Self, CanonicalRuntimeError> {
        if config.tenant != tenant.as_str() || config.router != router {
            return Err(CanonicalRuntimeError::InvalidIdentifier);
        }
        let custody = mini_horizon_canonical_runtime::auth_login::LoginCustody::new_external(
            config.clone(),
            trust_anchor_der,
        )
        .ok_or(CanonicalRuntimeError::InvalidSnapshot)?;
        let identity: Arc<dyn Identity> = Arc::new(
            custody
                .external_identity()
                .ok_or(CanonicalRuntimeError::InvalidSnapshot)?,
        );
        let mut gateway = Self::with_owner_publisher(
            port,
            tenant,
            router,
            identity,
            owner_public_key,
            None,
            observer,
        )?;
        gateway.external_login = Some(ExternalPlatformLogin {
            custody,
            config,
            effect: None,
            #[cfg(feature = "r2d2-provider")]
            metric: None,
        });
        Ok(gateway)
    }

    /// Explicit trusted, pinned CPU provider on the same platform-owned
    /// node. The independent destination grant is external canonical Auth;
    /// no ownership or capability is provisioned by this constructor.
    #[cfg(feature = "external-auth")]
    pub fn with_external_local_cpu(
        port: Arc<SsdbCanonicalAmfPort>,
        tenant: TenantId,
        router: String,
        config: mini_horizon_canonical_runtime::auth_login::LoginConfig,
        trust_anchor_der: &[u8],
        owner_public_key: [u8; 32],
        binding: ExternalLocalCpuBinding<'_>,
    ) -> Result<Self, CanonicalRuntimeError> {
        if config.tenant != tenant.as_str() || config.router != router {
            return Err(CanonicalRuntimeError::InvalidIdentifier);
        }
        let custody = mini_horizon_canonical_runtime::auth_login::LoginCustody::new_external(
            config.clone(),
            trust_anchor_der,
        )
        .ok_or(CanonicalRuntimeError::InvalidSnapshot)?;
        let identity: Arc<dyn Identity> = Arc::new(
            custody
                .external_identity()
                .ok_or(CanonicalRuntimeError::InvalidSnapshot)?,
        );
        let effect = Arc::new(ExternalEffectPolicy {
            custody: custody.clone(),
            active: Mutex::new(None),
        });
        let manifest = binding.manifest;
        let host = crate::local::Host {
            model: binding.model,
            runtime: zero_workload::WorkloadRuntime::host_os(manifest.policy_revision),
            binding: zero_workload::WorkloadBinding {
                tenant: tenant.as_str().into(),
                app: "arcum.terminal.v4".into(),
                publisher: "arcum.official".into(),
                manifest_id: crate::local::LocalCpu::metadata_digest(),
                manifest_version: "1".into(),
                provider: "ai.local-llm".into(),
                capability: "ai.local-inference".into(),
                policy_generation: manifest.policy_revision,
                task_attempt: 1,
            },
            policy: effect.clone(),
        };
        let trust = port.publisher_trust(owner_public_key)?;
        let mut gateway = Self::with_local_cpu(
            port,
            tenant,
            router,
            identity,
            trust,
            LocalCpuBinding { host, manifest },
            None,
        )?;
        gateway.external_login = Some(ExternalPlatformLogin {
            custody,
            config,
            effect: Some(effect),
            #[cfg(feature = "r2d2-provider")]
            metric: None,
        });
        Ok(gateway)
    }

    /// One normal external-auth Node, with an explicitly provisioned native
    /// durable metric and an optional already qualified CPU provider.
    #[cfg(all(feature = "external-auth", feature = "r2d2-provider"))]
    pub fn with_external_durable_metric(
        port: Arc<SsdbCanonicalAmfPort>,
        tenant: TenantId,
        router: String,
        config: mini_horizon_canonical_runtime::auth_login::LoginConfig,
        trust_anchor_der: &[u8],
        owner_public_key: [u8; 32],
        binding: ExternalDurableMetricBinding<'_>,
    ) -> Result<Self, CanonicalRuntimeError> {
        use zero_horizon_r2d2_metric::durable_destination::DurableMetricDestination;
        let ExternalDurableMetricBinding {
            cpu,
            authority,
            manifest,
        } = binding;
        if config.tenant != tenant.as_str() || config.router != router {
            return Err(CanonicalRuntimeError::InvalidIdentifier);
        }
        let login = mini_horizon_canonical_runtime::auth_login::LoginCustody::new_external(
            config.clone(),
            trust_anchor_der,
        )
        .ok_or(CanonicalRuntimeError::InvalidSnapshot)?;
        let identity: Arc<dyn Identity> = Arc::new(
            login
                .external_identity()
                .ok_or(CanonicalRuntimeError::InvalidSnapshot)?,
        );
        let guarded = IngressIdentity::new(identity);
        let identity: Arc<dyn Identity> = guarded.clone();
        let effect = Arc::new(ExternalEffectPolicy {
            custody: login.clone(),
            active: Mutex::new(None),
        });
        let metric = DurableMetricDestination::bind(
            authority,
            manifest,
            tenant.as_str(),
            &router,
            effect.clone(),
        )
        .map_err(|_| CanonicalRuntimeError::InvalidSnapshot)?;
        let local = cpu
            .map(|b| {
                let manifest = b.manifest;
                let host = crate::local::Host {
                    model: b.model,
                    runtime: zero_workload::WorkloadRuntime::host_os(manifest.policy_revision),
                    binding: zero_workload::WorkloadBinding {
                        tenant: tenant.as_str().into(),
                        app: "arcum.terminal.v4".into(),
                        publisher: "arcum.official".into(),
                        manifest_id: crate::local::LocalCpu::metadata_digest(),
                        manifest_version: "1".into(),
                        provider: "ai.local-llm".into(),
                        capability: "ai.local-inference".into(),
                        policy_generation: manifest.policy_revision,
                        task_attempt: 1,
                    },
                    policy: effect.clone(),
                };
                Self::compose_cpu_local(
                    &tenant,
                    &router,
                    identity.clone(),
                    LocalCpuBinding { host, manifest },
                )
            })
            .transpose()?;
        let publisher = port.publisher_trust(owner_public_key)?;
        let custody = port.connector_catalogue(publisher)?;
        let destination = Arc::new(AiDestinations {
            cpu: local.clone(),
            metric: metric.clone(),
        });
        let node = Node::new_signed(
            port,
            tenant.as_str().to_owned(),
            router,
            Some(identity),
            Some(destination),
            custody,
        );
        let catalogue_readback = Arc::new(Mutex::new(None));
        Ok(Self {
            tenant,
            external_login: Some(ExternalPlatformLogin {
                custody: login,
                config,
                effect: Some(effect),
                metric: Some(metric),
            }),
            hook: bound_upstream_with_readback(
                node,
                local.clone(),
                Some(Arc::new(|phase, denial| {
                    use mini_horizon_canonical_runtime::gateway::Denial;
                    use mini_horizon_v2::amf_adapter::{
                        AmfAdapterError, connector::ConnectorError,
                    };
                    let reason = match denial {
                        Denial::Identity => "identity",
                        Denial::Offline => "offline",
                        Denial::Stale => "stale",
                        Denial::Destination => "destination",
                        Denial::Catalogue(CanonicalRuntimeError::StorageUnavailable) => {
                            "catalogue-storage"
                        }
                        Denial::Catalogue(_) => "catalogue",
                        Denial::Connector(ConnectorError::Adapter(
                            AmfAdapterError::GuardDenied,
                        )) => "connector-guard",
                        Denial::Connector(ConnectorError::Adapter(
                            AmfAdapterError::EffectDenied,
                        )) => "connector-effect",
                        Denial::Connector(ConnectorError::Adapter(
                            AmfAdapterError::BackendUnavailable,
                        )) => "connector-backend",
                        Denial::Connector(ConnectorError::Adapter(
                            AmfAdapterError::StaleCatalogue,
                        )) => "connector-catalogue-stale",
                        Denial::Connector(ConnectorError::CatalogueMismatch) => {
                            "connector-catalogue-mismatch"
                        }
                        Denial::Connector(ConnectorError::UntrustedPublisher) => {
                            "connector-untrusted-publisher"
                        }
                        Denial::Connector(ConnectorError::Stale) => "connector-stale",
                        Denial::Connector(_) => "connector",
                        Denial::Adapter(AmfAdapterError::GuardDenied) => "guard",
                        Denial::Adapter(AmfAdapterError::EffectDenied) => "effect",
                        Denial::Adapter(AmfAdapterError::BackendUnavailable) => "backend",
                        Denial::Adapter(AmfAdapterError::StaleCatalogue) => "catalogue-stale",
                        Denial::Adapter(_) => "adapter",
                    };
                    // Static categorical codes only. No request or principal.
                    eprintln!("platform AMF refusal phase={phase} reason={reason}");
                })),
                Some(catalogue_readback.clone()),
            ),
            catalogue_readback,
            local_readback: local.clone(),
            serial: Mutex::new(()),
            owned_identity: Some(guarded),
            bound_ai: BoundAiProviders {
                local_llm: local.is_some(),
                r2d2: true,
            },
        })
    }

    /// Explicit local inference destination on the same platform-owned node.
    /// The connector record is verified independently on every call. Its
    /// signed metadata digest cannot be substituted for the immutable
    /// Zero Workload model/artifact metadata pin.
    pub fn with_local_cpu(
        port: Arc<SsdbCanonicalAmfPort>,
        tenant: TenantId,
        router: String,
        identity: Arc<dyn Identity>,
        publisher_trust: Arc<dyn ConnectorPublisherTrust + Send + Sync>,
        binding: LocalCpuBinding<'_>,
        observer: Option<DenialObserver>,
    ) -> Result<Self, CanonicalRuntimeError> {
        let custody = port.connector_catalogue(publisher_trust)?;
        let guarded = IngressIdentity::new(identity);
        let identity: Arc<dyn Identity> = guarded.clone();
        let local = Self::compose_cpu_local(&tenant, &router, identity.clone(), binding)?;
        let node = Node::new_signed(
            port,
            tenant.as_str().to_owned(),
            router,
            Some(identity),
            Some(local.clone()),
            custody,
        );
        let catalogue_readback = Arc::new(Mutex::new(None));
        Ok(Self {
            tenant,
            #[cfg(feature = "external-auth")]
            external_login: None,
            hook: bound_upstream_with_readback(
                node,
                Some(local.clone()),
                observer,
                Some(catalogue_readback.clone()),
            ),
            catalogue_readback,
            local_readback: Some(local),
            serial: Mutex::new(()),
            owned_identity: Some(guarded),
            bound_ai: BoundAiProviders {
                local_llm: true,
                r2d2: false,
            },
        })
    }

    fn compose_cpu_local(
        tenant: &TenantId,
        router: &str,
        identity: Arc<dyn Identity>,
        binding: LocalCpuBinding<'_>,
    ) -> Result<Arc<crate::local::Local>, CanonicalRuntimeError> {
        use mini_horizon_v2::amf_adapter::{AmfEffect, connector::ConnectorFamily};
        let LocalCpuBinding { host, manifest } = binding;
        if manifest.tenant.as_str() != tenant.as_str()
            || manifest.app_router != router
            || manifest.service_id != "ai.local-inference"
            || manifest.provider_id != "ai.local-llm"
            || manifest.family != ConnectorFamily::AiProvider
            || manifest.operations.get("ai.infer") != Some(&AmfEffect::Write)
            || host.binding.tenant != tenant.as_str()
            || host.binding.app != "arcum.terminal.v4"
            || host.binding.publisher != "arcum.official"
            || host.binding.policy_generation != manifest.policy_revision
        {
            return Err(CanonicalRuntimeError::InvalidSnapshot);
        }
        let metadata = manifest
            .metadata_digest()
            .map_err(|_| CanonicalRuntimeError::InvalidSnapshot)?;
        host.compose(
            tenant.as_str().to_owned(),
            router.to_owned(),
            metadata,
            identity,
        )
        .map_err(|_| CanonicalRuntimeError::InvalidSnapshot)
    }

    /// Both independently governed AI providers on one existing canonical
    /// Node. The metric binding supplies the shared live identity. No
    /// fallback, new routing authority or grant is created.
    #[cfg(feature = "r2d2-provider")]
    pub fn with_local_cpu_and_r2d2(
        port: Arc<SsdbCanonicalAmfPort>,
        tenant: TenantId,
        router: String,
        owner_public_key: [u8; 32],
        cpu: LocalCpuBinding<'_>,
        mut metric: zero_horizon_r2d2_metric::SignedMetricBinding,
        observer: Option<DenialObserver>,
    ) -> Result<Self, CanonicalRuntimeError> {
        if metric.owner.tenant != tenant.as_str() || metric.owner.router != router {
            return Err(CanonicalRuntimeError::InvalidSnapshot);
        }
        let guarded = IngressIdentity::new(metric.identity.clone());
        let identity: Arc<dyn Identity> = guarded.clone();
        metric.identity = identity.clone();
        let local = Self::compose_cpu_local(&tenant, &router, identity.clone(), cpu)?;
        let metric = zero_horizon_r2d2_metric::MetricDestination::bind_signed(metric)
            .map_err(|_| CanonicalRuntimeError::InvalidSnapshot)?;
        let trust = port.publisher_trust(owner_public_key)?;
        let custody = port.connector_catalogue(trust)?;
        let destination = Arc::new(AiDestinations {
            cpu: Some(local.clone()),
            metric,
        });
        let node = Node::new_signed(
            port,
            tenant.as_str().to_owned(),
            router,
            Some(identity),
            Some(destination),
            custody,
        );
        let catalogue_readback = Arc::new(Mutex::new(None));
        Ok(Self {
            tenant,
            #[cfg(feature = "external-auth")]
            external_login: None,
            hook: bound_upstream_with_readback(
                node,
                Some(local.clone()),
                observer,
                Some(catalogue_readback.clone()),
            ),
            catalogue_readback,
            local_readback: Some(local),
            serial: Mutex::new(()),
            owned_identity: Some(guarded),
            bound_ai: BoundAiProviders {
                local_llm: true,
                r2d2: true,
            },
        })
    }

    /// Optional application-independent governed R2D2 metric destination
    /// on the existing platform-owned canonical Node. No new listener or
    /// provider authority is minted here; binding requires independent
    /// governance, exact current manifest/catalogue and live session.
    #[cfg(feature = "r2d2-provider")]
    pub fn with_r2d2_metric(
        port: Arc<SsdbCanonicalAmfPort>,
        tenant: TenantId,
        router: String,
        owner_public_key: [u8; 32],
        binding: zero_horizon_r2d2_metric::SignedMetricBinding,
        observer: Option<DenialObserver>,
    ) -> Result<Self, CanonicalRuntimeError> {
        if binding.owner.tenant != tenant.as_str() || binding.owner.router != router {
            return Err(CanonicalRuntimeError::InvalidSnapshot);
        }
        let identity = binding.identity.clone();
        let destination = zero_horizon_r2d2_metric::MetricDestination::bind_signed(binding)
            .map_err(|_| CanonicalRuntimeError::InvalidSnapshot)?;
        Self::with_owner_publisher(
            port,
            tenant,
            router,
            identity,
            owner_public_key,
            Some(destination),
            observer,
        )
        .map(|mut gateway| {
            gateway.bound_ai.r2d2 = true;
            gateway
        })
    }

    /// Own the existing canonical node on the platform side. The custody
    /// constructor requires the same opened canonical SSDB table, not an
    /// arbitrary manifest from the application. No signing/grant is issued.
    pub fn new(
        port: Arc<SsdbCanonicalAmfPort>,
        tenant: TenantId,
        router: String,
        identity: Arc<dyn Identity>,
        publisher_trust: Arc<dyn ConnectorPublisherTrust + Send + Sync>,
        destination: Option<Arc<dyn Destination>>,
        observer: Option<DenialObserver>,
    ) -> Result<Self, CanonicalRuntimeError> {
        amf_contracts::Identifier::parse(tenant.as_str())
            .map_err(|_| CanonicalRuntimeError::InvalidIdentifier)?;
        amf_contracts::Identifier::parse(&router)
            .map_err(|_| CanonicalRuntimeError::InvalidIdentifier)?;
        let custody = port.connector_catalogue(publisher_trust)?;
        let node = Node::new_signed(
            port,
            tenant.as_str().to_owned(),
            router,
            Some(identity),
            destination,
            custody,
        );
        let catalogue_readback = Arc::new(Mutex::new(None));
        Ok(Self {
            tenant,
            #[cfg(feature = "external-auth")]
            external_login: None,
            hook: bound_upstream_with_readback(
                node,
                None,
                observer,
                Some(catalogue_readback.clone()),
            ),
            catalogue_readback,
            local_readback: None,
            serial: Mutex::new(()),
            owned_identity: None,
            bound_ai: BoundAiProviders::default(),
        })
    }
}

#[cfg(feature = "r2d2-provider")]
struct AiDestinations {
    cpu: Option<Arc<crate::local::Local>>,
    metric: Arc<dyn Destination>,
}

#[cfg(feature = "r2d2-provider")]
impl AiDestinations {
    fn select(&self, service: &str, operation: &str) -> Option<&dyn Destination> {
        match (service, operation) {
            ("ai.local-inference", "ai.infer") => {
                self.cpu.as_deref().map(|cpu| cpu as &dyn Destination)
            }
            (zero_horizon_r2d2_metric::SERVICE, zero_horizon_r2d2_metric::OPERATION) => {
                Some(self.metric.as_ref())
            }
            _ => None,
        }
    }
}
#[cfg(feature = "r2d2-provider")]
impl mini_horizon_v2::amf_adapter::AmfEffectBoundary for AiDestinations {
    fn authorize_effect(
        &self,
        pin: &mini_horizon_v2::amf_adapter::AmfCataloguePin,
        scope: &mini_horizon_v2::amf_adapter::CanonicalInvocationScope,
        effect: mini_horizon_v2::amf_adapter::AmfEffect,
        now: u64,
    ) -> Result<(), mini_horizon_v2::amf_adapter::AmfEffectDenial> {
        self.select(&scope.service, &scope.operation)
            .ok_or(mini_horizon_v2::amf_adapter::AmfEffectDenial::Denied)?
            .authorize_effect(pin, scope, effect, now)
    }
}
#[cfg(feature = "r2d2-provider")]
impl Destination for AiDestinations {
    fn execute(
        &self,
        principal: &mini_horizon_canonical_runtime::gateway::Principal,
        call: &mini_horizon_canonical_runtime::gateway::Call<'_>,
    ) -> Result<Vec<u8>, mini_horizon_canonical_runtime::gateway::Denial> {
        self.select(call.service, call.operation)
            .ok_or(mini_horizon_canonical_runtime::gateway::Denial::Destination)?
            .execute(principal, call)
    }
}

impl PlatformAmfGateway for PlatformTerminalGateway {
    #[cfg(feature = "external-auth")]
    fn owner_login_begin(
        &self,
        browser: [u8; 32],
        ship: &str,
        pilot: &str,
        expires: u64,
        now: u64,
    ) -> Option<zh_platform::platform_amf::OwnerLoginStart> {
        let login = self.external_login.as_ref()?;
        let start = login.custody.begin(
            browser,
            mini_horizon_canonical_runtime::gateway::Principal {
                tenant: login.config.tenant.clone(),
                router: login.config.router.clone(),
                ship: ship.into(),
                pilot: pilot.into(),
                expires,
            },
            now,
        )?;
        Some(zh_platform::platform_amf::OwnerLoginStart {
            issuer: login.config.issuer.clone(),
            client_id: login.config.client_id.clone(),
            redirect: login.config.redirect.clone(),
            audience: login.config.audience.clone(),
            state: start.state,
            nonce: start.nonce,
            challenge: start.challenge,
        })
    }
    #[cfg(feature = "external-auth")]
    fn owner_login_finish(
        &self,
        browser: [u8; 32],
        state: &str,
        code: &str,
        now: u64,
    ) -> Option<zh_platform::platform_amf::OwnerLoginSession> {
        use mini_horizon_canonical_runtime::auth_session::CurrentAuthSessions;
        let login = self.external_login.as_ref()?;
        let pin = login.custody.finish(browser, state, code, now)?;
        let Some(binding) = login.custody.current(&pin) else {
            let _ = login.custody.logout(browser, &pin);
            return None;
        };
        let p = binding.bound_principal();
        Some(zh_platform::platform_amf::OwnerLoginSession {
            pin,
            ship: p.ship.clone(),
            pilot: p.pilot.clone(),
            expires: p.expires,
        })
    }
    #[cfg(feature = "external-auth")]
    fn owner_login_logout(&self, browser: [u8; 32], pin: &[u8; 32]) -> bool {
        self.external_login
            .as_ref()
            .is_some_and(|login| login.custody.logout(browser, pin))
    }

    fn owner_diagnostics(&self) -> Option<serde_json::Value> {
        let mut catalogue = self.catalogue_readback.lock().ok()?.clone();
        if let Some(c) = &mut catalogue {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?
                .as_secs();
            let within = c["observed_at"]
                .as_u64()
                .zip(c["valid_until"].as_u64())
                .is_some_and(|(at, until)| at <= now && now < until);
            c["within_observed_expiry"] = serde_json::json!(within);
        }
        #[cfg(all(feature = "external-auth", feature = "r2d2-provider"))]
        let durable_metric = self
            .external_login
            .as_ref()
            .is_some_and(|login| login.metric.is_some());
        #[cfg(not(all(feature = "external-auth", feature = "r2d2-provider")))]
        let durable_metric = false;
        let r2d2=self.bound_ai.r2d2.then(||serde_json::json!({"mode":"embedded",
            "source_commit":"113f1c768c17ecd84aadf4577cbee3c2881f899e",
            "service":"ai.distributed-intelligence","operation":"metric.calc",
            "durable_governance":durable_metric,
            "governance":"independent_grant_and_amf_guard_required","qualification":"deterministic_metric_only"}));
        Some(serde_json::json!({"catalogue":catalogue,
            "local_llm":self.local_readback.as_ref().map(|p|p.owner_diagnostics()),
            "r2d2":r2d2}))
    }
    fn bound_ai_providers(&self) -> BoundAiProviders {
        self.bound_ai
    }
    fn request(&self, app: &VerifiedApp, req: &GatewayRequest) -> Option<serde_json::Value> {
        if !self.app_matches(app) {
            return None;
        }
        let _serial = self.serial.lock().ok()?;
        #[cfg(feature = "external-auth")]
        if self
            .external_login
            .as_ref()
            .is_some_and(|l| l.effect.is_some())
            && req.method == "amf/call"
            && (req
                .params
                .get("service")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| matches!(s, "ai.local-inference" | "ai.distributed-intelligence"))
                || req
                    .params
                    .get("operation")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| matches!(s, "ai.infer" | "metric.calc")))
        {
            return None; // use only platform-owned inference receipt flow
        }
        // Node verifies the current principal, exact signed catalogue and
        // canonical Guard + destination authority. Terminal's app admission
        // never replaces the independent session or per-operation proof.
        (self.hook)(
            &req.session_pin,
            &req.ship,
            &req.pilot,
            req.expires,
            &req.method,
            req.params.clone(),
        )
    }

    fn request_owned(
        &self,
        app: &VerifiedApp,
        req: &GatewayRequest,
        live: LiveIngress,
    ) -> Option<OwnedGatewayResult> {
        if !self.app_matches(app) || req.method != "amf/call" {
            return None;
        }
        let _serial = self.serial.lock().ok()?;
        let guarded = self.owned_identity.as_ref()?;
        let _guard = guarded.install(live.clone())?;
        #[cfg(feature = "external-auth")]
        let _effect = match self.external_login.as_ref().and_then(|l| l.effect.as_ref()) {
            Some(policy) => Some(policy.install(req.session_pin, live.clone())?),
            None => None,
        };
        let v = (self.hook)(
            &req.session_pin,
            &req.ship,
            &req.pilot,
            req.expires,
            "amf/owned-infer",
            req.params.clone(),
        )?;
        if !live() {
            return None;
        }
        let pin: OwnedCataloguePin = serde_json::from_value(v.get("owned_pin")?.clone()).ok()?;
        let payload = v.get("payload")?.clone();
        Some(OwnedGatewayResult {
            value: serde_json::json!({"payload":payload}),
            pin,
        })
    }

    fn revalidate_owned_result(
        &self,
        app: &VerifiedApp,
        req: &GatewayRequest,
        pin: &OwnedCataloguePin,
        live: LiveIngress,
    ) -> bool {
        if !self.app_matches(app) || req.method != "amf/call" {
            return false;
        }
        let Ok(_serial) = self.serial.lock() else {
            return false;
        };
        let Some(guarded) = self.owned_identity.as_ref() else {
            return false;
        };
        let Some(_guard) = guarded.install(live.clone()) else {
            return false;
        };
        let current = (self.hook)(
            &req.session_pin,
            &req.ship,
            &req.pilot,
            req.expires,
            "amf/owned-result-check",
            serde_json::json!({"call":req.params,"pin":pin}),
        )
        .is_some()
            && live();
        if !current {
            return false;
        }
        #[cfg(feature = "external-auth")]
        if let Some(policy) = self.external_login.as_ref().and_then(|l| l.effect.as_ref()) {
            // Current identity/catalogue/publisher is necessary but not
            // sufficient: the independent destination grant must also
            // still be authorized at the actual output disclosure.
            #[cfg(feature = "r2d2-provider")]
            let released = policy.release(
                req,
                pin,
                live.clone(),
                self.external_login
                    .as_ref()
                    .and_then(|login| login.metric.as_deref()),
            );
            #[cfg(not(feature = "r2d2-provider"))]
            let released = policy.release(req, pin, live.clone());
            return released.is_some() && live();
        }
        true
    }
}

impl PlatformTerminalGateway {
    fn app_matches(&self, app: &VerifiedApp) -> bool {
        app.tenant == self.tenant
            && app.client.as_str() == "arcum.terminal.v4"
            && app.publisher.as_str() == "arcum.official"
    }
}
