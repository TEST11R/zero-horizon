//! Existing Zero Horizon topology as an additional draft ANP control fence.
//! Not a transport, identity issuer, execution grant, or ANP readiness claim.
use crate::{
    host_runtime::HostRuntime,
    local_pairing::{LocalGroupInvitation, node_id_from_public_key, verify_invitation},
    operating_state::{ArcumIntegrationState, LocalGroupBinding, SubstrateMode},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DraftRouteKind {
    LocalPeer,
    ArcumMaster,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DraftTopologyError {
    MissingCurrentTopology,
    InvalidPeer,
    Expired,
    Changed,
}

/// Opaque boot-current fence created only from the runtime's real topology
/// and (for a local peer) the existing signed group invitation. The separate
/// ANP endpoint pin/peer discovery still needs its own operator custody.
#[derive(Clone, Debug)]
pub struct DraftTopologyFence {
    local_node_id: String,
    peer_node_id: Option<String>,
    local_binding: Option<LocalGroupBinding>,
    state_revision: u64,
    boot_nonce: [u8; 16],
    expires_unix_ms: u64,
    monotonic_deadline: std::time::Instant,
    kind: DraftRouteKind,
}
impl DraftTopologyFence {
    pub fn kind(&self) -> DraftRouteKind {
        self.kind
    }
    pub fn local_node_id(&self) -> &str {
        &self.local_node_id
    }
    pub fn peer_node_id(&self) -> Option<&str> {
        self.peer_node_id.as_deref()
    }

    pub fn local_peer(
        runtime: &HostRuntime,
        peer_invitation: &LocalGroupInvitation,
        trusted_master_key: [u8; 32],
        peer_zero_key: [u8; 32],
        now_unix_ms: u64,
    ) -> Result<Self, DraftTopologyError> {
        let state = runtime.operating_state();
        let local = runtime.local_node_id();
        let peer = node_id_from_public_key(&peer_zero_key);
        let binding = state
            .local_role
            .binding()
            .filter(|b| b.local_node_id == local)
            .ok_or(DraftTopologyError::MissingCurrentTopology)?;
        if state.substrate != SubstrateMode::HostOs
            || !state.local_group_authority_active()
            || peer == local
            || binding.master_node_id != node_id_from_public_key(&trusted_master_key)
        {
            return Err(DraftTopologyError::MissingCurrentTopology);
        }
        let verified = verify_invitation(
            peer_invitation,
            &trusted_master_key,
            &peer_zero_key,
            now_unix_ms,
        )
        .map_err(|_| DraftTopologyError::InvalidPeer)?;
        let other = verified
            .role
            .binding()
            .ok_or(DraftTopologyError::InvalidPeer)?;
        if other.group_id != binding.group_id
            || other.master_node_id != binding.master_node_id
            || other.local_node_id != peer
            || other.pairing_revision != binding.pairing_revision
        {
            return Err(DraftTopologyError::InvalidPeer);
        }
        Ok(Self {
            local_node_id: local,
            peer_node_id: Some(peer),
            local_binding: Some(binding.clone()),
            state_revision: state.revision,
            boot_nonce: runtime.anp_boot_nonce(),
            expires_unix_ms: peer_invitation.expires_unix_ms,
            monotonic_deadline: std::time::Instant::now()
                .checked_add(std::time::Duration::from_millis(
                    peer_invitation.expires_unix_ms - now_unix_ms,
                ))
                .ok_or(DraftTopologyError::Expired)?,
            kind: DraftRouteKind::LocalPeer,
        })
    }

    /// Owner-configured Arcum master diagnostic pre-connection only. Never
    /// mark the upstream draft as a verified Arcum connection or Auth lease.
    pub fn arcum_master(
        runtime: &HostRuntime,
        now_unix_ms: u64,
        expires_unix_ms: u64,
    ) -> Result<Self, DraftTopologyError> {
        let state = runtime.operating_state();
        if state.substrate != SubstrateMode::HostOs
            || state.effective_arcum_state() != ArcumIntegrationState::ConfiguredDisconnected
            || state.arcum_connection_verified_this_boot()
        {
            return Err(DraftTopologyError::MissingCurrentTopology);
        }
        if expires_unix_ms <= now_unix_ms || expires_unix_ms > now_unix_ms.saturating_add(600_000) {
            return Err(DraftTopologyError::Expired);
        }
        Ok(Self {
            local_node_id: runtime.local_node_id(),
            peer_node_id: None,
            local_binding: None,
            state_revision: state.revision,
            boot_nonce: runtime.anp_boot_nonce(),
            expires_unix_ms,
            monotonic_deadline: std::time::Instant::now()
                .checked_add(std::time::Duration::from_millis(
                    expires_unix_ms - now_unix_ms,
                ))
                .ok_or(DraftTopologyError::Expired)?,
            kind: DraftRouteKind::ArcumMaster,
        })
    }

    /// Call before and after every draft control exchange. A restarted,
    /// unpaired, changed or expired topology cannot retain this session.
    pub fn current(
        &self,
        runtime: &HostRuntime,
        now_unix_ms: u64,
    ) -> Result<(), DraftTopologyError> {
        if now_unix_ms >= self.expires_unix_ms
            || std::time::Instant::now() >= self.monotonic_deadline
        {
            return Err(DraftTopologyError::Expired);
        }
        let state = runtime.operating_state();
        if state.substrate != SubstrateMode::HostOs
            || runtime.local_node_id() != self.local_node_id
            || state.revision != self.state_revision
            || runtime.anp_boot_nonce() != self.boot_nonce
        {
            return Err(DraftTopologyError::Changed);
        }
        match self.kind {
            DraftRouteKind::LocalPeer
                if state.local_group_authority_active()
                    && state.local_role.binding() == self.local_binding.as_ref() =>
            {
                Ok(())
            }
            DraftRouteKind::ArcumMaster
                if state.effective_arcum_state()
                    == ArcumIntegrationState::ConfiguredDisconnected
                    && !state.arcum_connection_verified_this_boot() =>
            {
                Ok(())
            }
            _ => Err(DraftTopologyError::Changed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operating_state::LocalTopologyRole;
    use std::time::{SystemTime, UNIX_EPOCH};
    use zero_workload::OperatingMode;

    #[test]
    fn actual_signed_local_pair_and_distinct_arcum_diagnostic_fences() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let root =
            std::env::temp_dir().join(format!("zh-anp-topology-{}-{now}", std::process::id()));
        let worker = std::env::current_exe().unwrap();
        let mut a =
            HostRuntime::create(root.join("a"), &worker, [91; 32], OperatingMode::HostOs).unwrap();
        let mut b =
            HostRuntime::create(root.join("b"), &worker, [92; 32], OperatingMode::HostOs).unwrap();
        let master = a.local_node_public_key();
        let peer = b.local_node_public_key();
        let self_invite = a
            .issue_local_group_invitation("lab-group", &a.local_node_id(), 1, now + 120_000)
            .unwrap();
        a.apply_local_group_invitation(&self_invite, master)
            .unwrap();
        let peer_invite = a
            .issue_local_group_invitation("lab-group", &b.local_node_id(), 1, now + 120_000)
            .unwrap();
        b.apply_local_group_invitation(&peer_invite, master)
            .unwrap();
        let ab = DraftTopologyFence::local_peer(&a, &peer_invite, master, peer, now).unwrap();
        let ba = DraftTopologyFence::local_peer(&b, &self_invite, master, master, now).unwrap();
        assert_eq!(ab.peer_node_id(), Some(b.local_node_id().as_str()));
        assert_eq!(ba.peer_node_id(), Some(a.local_node_id().as_str()));
        assert!(ab.current(&a, now).is_ok());
        assert!(ab.current(&a, now + 120_000).is_err());
        assert!(ba.current(&b, now).is_ok());
        assert!(ab.current(&b, now).is_err());
        assert!(DraftTopologyFence::local_peer(&a, &peer_invite, [1; 32], peer, now).is_err());
        let mut forged = peer_invite.clone();
        forged.signature[0] ^= 1;
        assert!(DraftTopologyFence::local_peer(&a, &forged, master, peer, now).is_err());
        assert!(DraftTopologyFence::arcum_master(&a, now, now + 60_000).is_err());
        a.record_arcum_installation_detected().unwrap();
        a.record_arcum_configuration_validated().unwrap();
        let coordinator = DraftTopologyFence::arcum_master(&a, now, now + 60_000).unwrap();
        assert_eq!(coordinator.kind(), DraftRouteKind::ArcumMaster);
        assert!(coordinator.current(&a, now).is_ok());
        let short = DraftTopologyFence::arcum_master(&a, now, now + 1).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(3));
        assert!(short.current(&a, now).is_err());
        assert!(!a.operating_state().arcum_connection_verified_this_boot());
        assert!(!a.operating_state().global_management_authorized());
        // Runtime revision changed while the previous control association existed.
        assert!(ab.current(&a, now).is_err());
        b.set_local_topology_role(LocalTopologyRole::Standalone, None)
            .unwrap();
        assert!(ba.current(&b, now).is_err());
        drop(a);
        drop(b);
        let recovered =
            HostRuntime::create(root.join("a"), &worker, [91; 32], OperatingMode::HostOs).unwrap();
        assert!(!recovered.operating_state().local_group_authority_active());
        assert!(
            DraftTopologyFence::local_peer(&recovered, &peer_invite, master, peer, now).is_err()
        );
        // A configured disconnected role can still be inspected after boot,
        // but this old boot-specific fence is not an authenticated session.
        assert!(coordinator.current(&recovered, now).is_err());
        drop(recovered);
        std::fs::remove_dir_all(root).unwrap();
    }
}
