//! Linux trusted host activation for one separately enrolled peer slot.
//! The private owner file selects existing authority. No grants, keys,
//! enrollments, checkpoint creation or listeners are issued here.
use super::{checkpoint::OwnerSlot, *};
use anp_core::{
    control::{SuiteAllowList, discovery_destination},
    envelope::{SignerEnrollment, SignerSet},
    local::{
        ObjectId,
        authorization::{AccessRequest, LocalPolicy, Scope},
    },
};
use anp_keys_aws_lc::AwsLcProofVerifier;
use mini_horizon_anp_adapter::{
    Candidate, NodeFabric, PeerDefinition, TransportKind,
    peer_control::{CustodyUnavailable, InstalledPeer, Observation, PeerInstallation},
};
use serde::Deserialize;
use std::{
    fs,
    io::Read,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Profile {
    version: u8,
    #[serde(default)]
    accept_paired_control: bool,
    local_node: String,
    destination: String,
    local_pin: String,
    remote_pin: String,
    signer: [u8; 16],
    capability: [u8; 16],
    address: SocketAddr,
    minimum_sequence: u64,
    publisher: String,
    generation: u64,
    witness_public_key: [u8; 32],
    valid_from_ms: u64,
    expires_ms: u64,
}
fn private(path: &Path) -> Option<Profile> {
    let parent = path.parent()?;
    let uid = rustix::process::geteuid().as_raw();
    let dir = parent.metadata().ok()?;
    if path.canonicalize().ok()? != path || dir.uid() != uid || dir.mode() & 0o7777 != 0o700 {
        return None;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .ok()?;
    let m = file.metadata().ok()?;
    if !m.is_file()
        || m.len() > 4096
        || m.nlink() != 1
        || m.uid() != uid
        || m.mode() & 0o7777 != 0o600
    {
        return None;
    }
    let mut bytes = vec![];
    file.take(4097).read_to_end(&mut bytes).ok()?;
    let after = path.symlink_metadata().ok()?;
    if bytes.len() as u64 != m.len()
        || (m.dev(), m.ino(), m.ctime(), m.ctime_nsec())
            != (after.dev(), after.ino(), after.ctime(), after.ctime_nsec())
    {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}
fn pin(id: EndpointId) -> String {
    use std::fmt::Write;
    id.as_bytes().iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

/// All inputs come from the trusted host. The operator must independently
/// provision current canonical signers, policy, witness and custody secret.
pub struct OwnerActivation {
    pub runtime: Arc<Mutex<HostRuntime>>,
    pub fence: DraftTopologyFence,
    pub profile: PathBuf,
    pub local: EndpointId,
    pub enrollment: SignerEnrollment,
    pub signers: SignerSet,
    pub policy: LocalPolicy,
    pub slot: OwnerSlot,
}

/// Keep the original fence and peer control together across the handshake.
pub struct ActivePeer {
    accept_paired_control: bool,
    runtime: Arc<Mutex<HostRuntime>>,
    fence: DraftTopologyFence,
    pins: PinnedRoute,
    peers: PeerControl<AwsLcProofVerifier>,
    role: Destination,
}
impl OwnerActivation {
    pub fn activate(
        self,
        secret: &[u8; 32],
        advert: &[u8],
        auth: Authentication<'_>,
        clock: &impl Clock,
    ) -> Result<ActivePeer, ControlError> {
        let Self {
            runtime,
            fence,
            profile,
            local,
            enrollment,
            signers,
            policy,
            mut slot,
        } = self;
        current(&runtime, &fence)?;
        let cfg = private(&profile).ok_or(ControlError::Route)?;
        let remote = enrollment.endpoint;
        let now = now_ms()?;
        let root = slot.root.metadata().map_err(|_| ControlError::Route)?;
        if cfg.version != 1
            || root.uid() != rustix::process::geteuid().as_raw()
            || cfg.local_node != fence.local_node_id()
            || cfg.local_pin != pin(local)
            || cfg.remote_pin != pin(remote)
            || cfg.signer != *enrollment.id.as_bytes()
            || cfg.publisher != slot.publisher
            || cfg.generation != slot.generation
            || cfg.witness_public_key != slot.witness_public_key
            || !cfg.address.ip().is_loopback()
            || cfg.address.port() == 0
            || !(cfg.valid_from_ms..cfg.expires_ms).contains(&now)
        {
            return Err(ControlError::Route);
        }
        let peer = PeerDefinition {
            endpoint: remote,
            candidates: vec![Candidate {
                priority: 1,
                transport: TransportKind::Quic,
                address: cfg.address,
            }],
        };
        let (role, nodes, master) = match fence.kind() {
            DraftRouteKind::LocalPeer if Some(cfg.destination.as_str()) == fence.peer_node_id() => {
                (Destination::Node(remote), vec![peer], None)
            }
            DraftRouteKind::ArcumMaster if cfg.destination == "arcum-master" => {
                (Destination::ArcumHorizon, vec![], Some(peer))
            }
            _ => return Err(ControlError::Route),
        };
        let request = AccessRequest {
            audience: remote,
            capability_id: ObjectId::new(cfg.capability).map_err(|_| ControlError::Route)?,
            scope: Scope::new("discovery", "inspect", &discovery_destination(remote))
                .map_err(|_| ControlError::Route)?,
        };
        let prepared = PeerInstallation {
            topology: NodeFabric::new(local, nodes, master).map_err(|_| ControlError::Route)?,
            peers: vec![InstalledPeer {
                role,
                request,
                enrollment,
                last_sequence: cfg.minimum_sequence,
            }],
        }
        .prepare_custody(
            signers,
            AwsLcProofVerifier,
            policy,
            SuiteAllowList::closed_registry(),
            clock,
            secret,
        )
        .map_err(ControlError::Discovery)?;
        let rt = runtime.clone();
        let boot = fence.clone();
        let accept_paired_control = cfg.accept_paired_control;
        if accept_paired_control && fence.kind() != DraftRouteKind::LocalPeer {
            return Err(ControlError::Route);
        }
        let authority = slot.authority;
        let deadline = std::time::Instant::now()
            .checked_add(std::time::Duration::from_millis(cfg.expires_ms - now))
            .ok_or(ControlError::Clock)?;
        slot.authority = Box::new(move |prev, head, nonce| {
            let live = || {
                current(&rt, &boot).is_ok()
                    && private(&profile).as_ref() == Some(&cfg)
                    && std::time::Instant::now() < deadline
                    && now_ms().is_ok_and(|t| (cfg.valid_from_ms..cfg.expires_ms).contains(&t))
            };
            if !live() {
                return Err(CustodyUnavailable);
            }
            let signature = authority(prev, head, nonce)?;
            if !live() {
                return Err(CustodyUnavailable);
            }
            Ok(signature)
        });
        let mut peers = slot.restore(prepared).map_err(|_| ControlError::Route)?;
        peers
            .admit(role, advert, auth, clock)
            .map_err(ControlError::Discovery)?;
        let active = ActivePeer {
            accept_paired_control,
            runtime,
            fence,
            pins: PinnedRoute { local, remote },
            peers,
            role,
        };
        active.observe(auth, clock)?;
        Ok(active)
    }
}
impl ActivePeer {
    pub fn observe(
        &self,
        auth: Authentication<'_>,
        clock: &impl Clock,
    ) -> Result<Observation, ControlError> {
        current(&self.runtime, &self.fence)?;
        self.peers
            .observe(self.role, auth, clock)
            .map_err(ControlError::Discovery)
    }
    pub async fn connect<P: KeyProvider + Send + Sync + 'static>(
        &self,
        auth: Authentication<'_>,
        clock: &impl Clock,
        provision: DraftProvisioning<P>,
    ) -> Result<ActiveSession<'_, P>, ControlError> {
        let inner = super::connect(
            self.runtime.clone(),
            self.fence.clone(),
            self.pins,
            &self.peers,
            auth,
            clock,
            provision,
        )
        .await?;
        Ok(ActiveSession { inner, owner: self })
    }
    pub fn revoke_signer(&mut self, id: ObjectId) -> Result<(), ControlError> {
        self.peers
            .revoke_signer(id)
            .map_err(ControlError::Discovery)
    }
    pub fn revoke_capability(&mut self, id: ObjectId) -> Result<(), ControlError> {
        self.peers
            .revoke_capability(id)
            .map_err(|_| ControlError::Route)
    }
}

/// The caller cannot substitute another peer directory after activation.
pub struct ActiveSession<'a, P> {
    inner: OwnedDraftControl<P>,
    owner: &'a ActivePeer,
}
impl<P: KeyProvider + Send + Sync + 'static> ActiveSession<'_, P> {
    pub async fn send(
        &mut self,
        auth: Authentication<'_>,
        clock: &impl Clock,
        frame: &Frame,
    ) -> Result<Event, ControlError> {
        self.inner.send(&self.owner.peers, auth, clock, frame).await
    }
    pub async fn receive(
        &mut self,
        auth: Authentication<'_>,
        clock: &impl Clock,
    ) -> Result<(Frame, Event), ControlError> {
        self.inner.receive(&self.owner.peers, auth, clock).await
    }
}

use anp_transport_quic::{DraftIdentity, TlsCredentials};
use draft_quic::{DraftReceiver, ReceiverMode};

/// Single-use, explicitly enabled, loopback-only paired node receiver.
/// A configured Arcum uplink never makes Zero a master or accepts callers.
pub struct PairedReceiver<'a, P> {
    owner: &'a ActivePeer,
    receiver: DraftReceiver<P>,
}
impl ActivePeer {
    pub fn bind_paired<P: KeyProvider + Send + Sync + 'static>(
        &self,
        auth: Authentication<'_>,
        clock: &impl Clock,
        identity: Arc<DraftIdentity<P>>,
        tls: TlsCredentials,
    ) -> Result<PairedReceiver<'_, P>, ControlError> {
        if !self.accept_paired_control
            || self.fence.kind() != DraftRouteKind::LocalPeer
            || self.role != Destination::Node(self.pins.remote)
        {
            return Err(ControlError::Route);
        }
        self.observe(auth, clock)?;
        let receiver = DraftReceiver::bind(
            ReceiverMode::Node,
            &self.peers,
            self.pins.remote,
            auth,
            clock,
            identity,
            tls,
        )
        .map_err(ControlError::Backend)?;
        Ok(PairedReceiver {
            owner: self,
            receiver,
        })
    }
}
impl<'a, P: KeyProvider + Send + Sync + 'static> PairedReceiver<'a, P> {
    pub fn address(
        &self,
        auth: Authentication<'_>,
        clock: &impl Clock,
    ) -> Result<SocketAddr, ControlError> {
        self.owner.observe(auth, clock)?;
        Ok(self
            .receiver
            .status(&self.owner.peers, auth, clock)
            .map_err(ControlError::Backend)?
            .bound)
    }
    pub async fn accept(
        self,
        auth: Authentication<'_>,
        clock: &impl Clock,
    ) -> Result<ActiveSession<'a, P>, ControlError> {
        let owner = self.owner;
        self.address(auth, clock)?;
        let mut inner = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            self.receiver.accept(&owner.peers, auth, clock),
        )
        .await
        .map_err(|_| ControlError::Timeout)?
        .map_err(ControlError::Backend)?;
        if let Err(e) = owner.observe(auth, clock) {
            inner.close();
            return Err(e);
        }
        let inner = OwnedDraftControl {
            runtime: owner.runtime.clone(),
            fence: owner.fence.clone(),
            inner,
        };
        Ok(ActiveSession { owner, inner })
    }
}
