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
