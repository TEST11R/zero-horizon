//! Compose the existing canonical Mini Horizon V2 draft control session
//! with Zero Horizon's real local pairing/configuration authority. No data
//! plane, release permission, application execution or alternative router.
pub mod checkpoint;
#[cfg(target_os = "linux")]
pub mod owner;

use anp_core::{
    control_lifecycle::Event,
    framing::Frame,
    local::{
        Clock,
        authorization::Authentication,
        keys::{KeyProvider, ProofVerifier},
    },
};
use mini_horizon_anp_adapter::{
    Destination, EndpointId,
    draft_quic::{self, DraftPeerSession, DraftProvisioning},
    peer_control::PeerControl,
};
use std::{
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use zh_platform::{
    anp_topology::{DraftRouteKind, DraftTopologyError, DraftTopologyFence},
    host_runtime::HostRuntime,
};
const _: () = assert!(!anp_core::release_gate::ReleaseGate::ANP_READY);

#[derive(Debug)]
pub enum ControlError {
    Topology(DraftTopologyError),
    Route,
    Backend(draft_quic::DraftPeerError),
    Discovery(anp_core::envelope::EnvelopeError),
    Clock,
    Timeout,
}

/// Independent owner-provisioned ANP hybrid identity pins. The signed Zero
/// group invitation and the signed ANP discovery have different purposes;
/// neither supplies the other's identity or an operation grant.
#[derive(Clone, Copy, Debug)]
pub struct PinnedRoute {
    pub local: EndpointId,
    pub remote: EndpointId,
}

pub struct OwnedDraftControl<P> {
    runtime: Arc<Mutex<HostRuntime>>,
    fence: DraftTopologyFence,
    inner: DraftPeerSession<P>,
}

fn now_ms() -> Result<u64, ControlError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ControlError::Clock)?;
    u64::try_from(now.as_millis()).map_err(|_| ControlError::Clock)
}
fn current(
    runtime: &Arc<Mutex<HostRuntime>>,
    fence: &DraftTopologyFence,
) -> Result<(), ControlError> {
    let rt = runtime.lock().map_err(|_| ControlError::Route)?;
    fence
        .current(&rt, now_ms()?)
        .map_err(ControlError::Topology)
}

pub async fn connect<V, P>(
    runtime: Arc<Mutex<HostRuntime>>,
    fence: DraftTopologyFence,
    pins: PinnedRoute,
    peers: &PeerControl<V>,
    auth: Authentication<'_>,
    clock: &impl Clock,
    provision: DraftProvisioning<P>,
) -> Result<OwnedDraftControl<P>, ControlError>
where
    V: ProofVerifier,
    P: KeyProvider + Send + Sync + 'static,
{
    current(&runtime, &fence)?;
    if pins.local == pins.remote
        || pins.local.as_bytes() == &[0; 48]
        || pins.remote.as_bytes() == &[0; 48]
    {
        return Err(ControlError::Route);
    }
    let role = match fence.kind() {
        DraftRouteKind::LocalPeer => Destination::Node(pins.remote),
        DraftRouteKind::ArcumMaster => Destination::ArcumHorizon,
    };
    let observed = peers
        .observe(role, auth, clock)
        .map_err(ControlError::Discovery)?;
    if observed.proposal.source != pins.local
        || observed.proposal.target != pins.remote
        || observed.proposal.destination != role
        || provision.identity.pin() != *pins.local.as_bytes()
    {
        return Err(ControlError::Route);
    }
    let mut inner = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        draft_quic::connect(peers, role, auth, clock, provision),
    )
    .await
    .map_err(|_| ControlError::Timeout)?
    .map_err(ControlError::Backend)?;
    if let Err(error) = current(&runtime, &fence) {
        inner.close();
        return Err(error);
    }
    Ok(OwnedDraftControl {
        runtime,
        fence,
        inner,
    })
}
impl<P: KeyProvider + Send + Sync + 'static> OwnedDraftControl<P> {
    pub fn target(&self) -> EndpointId {
        self.inner.target()
    }
    pub fn role(&self) -> Destination {
        self.inner.role()
    }
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
    fn check(&mut self) -> Result<(), ControlError> {
        if let Err(error) = current(&self.runtime, &self.fence) {
            self.inner.close();
            return Err(error);
        }
        Ok(())
    }
    pub async fn send<V: ProofVerifier>(
        &mut self,
        peers: &PeerControl<V>,
        auth: Authentication<'_>,
        clock: &impl Clock,
        frame: &Frame,
    ) -> Result<Event, ControlError> {
        self.check()?;
        let result = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.inner.send(peers, auth, clock, frame),
        )
        .await
        {
            Ok(result) => result.map_err(ControlError::Backend)?,
            Err(_) => {
                self.inner.close();
                return Err(ControlError::Timeout);
            }
        };
        self.check()?;
        Ok(result)
    }
    pub async fn receive<V: ProofVerifier>(
        &mut self,
        peers: &PeerControl<V>,
        auth: Authentication<'_>,
        clock: &impl Clock,
    ) -> Result<(Frame, Event), ControlError> {
        self.check()?;
        let result = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.inner.receive(peers, auth, clock),
        )
        .await
        {
            Ok(result) => result.map_err(ControlError::Backend)?,
            Err(_) => {
                self.inner.close();
                return Err(ControlError::Timeout);
            }
        };
        self.check()?;
        Ok(result)
    }
}
