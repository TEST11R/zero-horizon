//! Product-side composition of the existing platform Gateway with the
//! canonical AMF node. No new listener, routing protocol or Guard.
//! Independent publisher trust and current identity are supplied by
//! trusted platform startup; the application cannot provision either.
use crate::{DenialObserver, Upstream, bound_upstream_observed};
use mini_horizon_canonical_runtime::{
    CanonicalRuntimeError, SsdbCanonicalAmfPort,
    gateway::{Destination, Identity, Node},
};
use mini_horizon_v2::amf_adapter::connector::ConnectorPublisherTrust;
use std::sync::Arc;
use zh_platform::bootstrap::VerifiedApp;
use zh_platform::contracts::TenantId;
use zh_platform::platform_amf::{GatewayRequest, PlatformAmfGateway};

/// First client binding. Canonical Principal's existing caller contract is
/// Terminal-specific; do not expose it to another app or alias its grants.
pub struct PlatformTerminalGateway {
    tenant: TenantId,
    hook: Upstream,
}

/// Trusted local model binding and its exact signed connector metadata.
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
        let custody = port.connector_catalogue(publisher_trust)?;
        let local = host
            .compose(
                tenant.as_str().to_owned(),
                router.clone(),
                metadata,
                identity.clone(),
            )
            .map_err(|_| CanonicalRuntimeError::InvalidSnapshot)?;
        let node = Node::new_signed(
            port,
            tenant.as_str().to_owned(),
            router,
            Some(identity),
            Some(local.clone()),
            custody,
        );
        Ok(Self {
            tenant,
            hook: bound_upstream_observed(node, Some(local), observer),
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
        Ok(Self {
            tenant,
            hook: bound_upstream_observed(node, None, observer),
        })
    }
}

impl PlatformAmfGateway for PlatformTerminalGateway {
    fn request(&self, app: &VerifiedApp, req: &GatewayRequest) -> Option<serde_json::Value> {
        if app.tenant != self.tenant
            || app.client.as_str() != "arcum.terminal.v4"
            || app.publisher.as_str() != "arcum.official"
        {
            return None;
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
}
