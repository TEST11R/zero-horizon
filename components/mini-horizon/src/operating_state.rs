//! Three orthogonal Zero Horizon operating axes.
//!
//! This is durable configuration and status, not an authorization engine.
//! Local group actions still require current scoped Zero Workload receipts.
//! Global actions still require live canonical Arcum Auth verification.
//! Connection and authorization evidence is deliberately boot-ephemeral.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use zero_workload::contract::OperatingMode;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubstrateMode {
    #[default]
    HostOs,
    ZeroOs,
}

impl SubstrateMode {
    pub fn from_operating_mode(mode: OperatingMode) -> Self {
        match mode {
            OperatingMode::HostOs => Self::HostOs,
            OperatingMode::ZeroNative => Self::ZeroOs,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::HostOs => "host_os",
            Self::ZeroOs => "zero_os",
        }
    }

    pub fn activation_label(self) -> &'static str {
        match self {
            Self::HostOs => "host_managed_not_fully_activated",
            Self::ZeroOs => "zero_native_broker_reachable",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalGroupBinding {
    pub group_id: String,
    pub local_node_id: String,
    pub master_node_id: String,
    pub pairing_revision: u64,
    pub pairing_digest: [u8; 32],
}

impl LocalGroupBinding {
    pub fn validate(&self) -> Result<(), OperatingStateError> {
        for value in [&self.group_id, &self.local_node_id, &self.master_node_id] {
            if value.is_empty()
                || value.len() > 96
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            {
                return Err(OperatingStateError::InvalidLocalBinding);
            }
        }
        if self.pairing_revision == 0 || self.pairing_digest == [0; 32] {
            return Err(OperatingStateError::InvalidLocalBinding);
        }
        Ok(())
    }
}

/// The role is local configuration. It never grants authority by itself.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum LocalTopologyRole {
    #[default]
    Standalone,
    LocalMaster {
        binding: LocalGroupBinding,
    },
    NonMaster {
        binding: LocalGroupBinding,
    },
}

impl LocalTopologyRole {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::LocalMaster { .. } => "local_master",
            Self::NonMaster { .. } => "non_master",
        }
    }

    pub fn binding(&self) -> Option<&LocalGroupBinding> {
        match self {
            Self::Standalone => None,
            Self::LocalMaster { binding } | Self::NonMaster { binding } => Some(binding),
        }
    }

    fn validate(&self) -> Result<(), OperatingStateError> {
        match self {
            Self::Standalone => Ok(()),
            Self::LocalMaster { binding } => {
                binding.validate()?;
                if binding.local_node_id != binding.master_node_id {
                    return Err(OperatingStateError::InvalidLocalBinding);
                }
                Ok(())
            }
            Self::NonMaster { binding } => {
                binding.validate()?;
                if binding.local_node_id == binding.master_node_id {
                    return Err(OperatingStateError::InvalidLocalBinding);
                }
                Ok(())
            }
        }
    }
}

/// Adapter-created only after verifying the signed local-group pairing record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedLocalGroupPairing {
    binding: LocalGroupBinding,
}

impl VerifiedLocalGroupPairing {
    /// Pairing adapters must call this only after signature, freshness,
    /// membership and local-group scope have been verified.
    #[allow(dead_code)] // Used by the future local-pairing adapter after signature verification.
    pub(crate) fn from_verified(binding: LocalGroupBinding) -> Result<Self, OperatingStateError> {
        binding.validate()?;
        Ok(Self { binding })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArcumIntegrationState {
    #[default]
    NotInstalled,
    InstalledUnconfigured,
    ConfiguredDisconnected,
    ConnectedUnauthorized,
    ConnectedAuthorized,
}

impl ArcumIntegrationState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotInstalled => "not_installed",
            Self::InstalledUnconfigured => "installed_unconfigured",
            Self::ConfiguredDisconnected => "configured_disconnected",
            Self::ConnectedUnauthorized => "connected_unauthorized",
            Self::ConnectedAuthorized => "connected_authorized",
        }
    }

    /// The enum alone is never enough to expose managed controls. Only
    /// OperatingState can return ManagedStatus after checking live proof.
    pub fn menu_visibility(self) -> ArcumMenuVisibility {
        match self {
            Self::NotInstalled => ArcumMenuVisibility::Hidden,
            Self::InstalledUnconfigured
            | Self::ConfiguredDisconnected
            | Self::ConnectedUnauthorized
            | Self::ConnectedAuthorized => ArcumMenuVisibility::SetupAndStatus,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArcumManagementRole {
    ManagedMaster,
    ManagedMember,
}

impl ArcumManagementRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ManagedMaster => "managed_master",
            Self::ManagedMember => "managed_member",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArcumMenuVisibility {
    Hidden,
    SetupAndStatus,
    ManagedStatus,
}

impl ArcumMenuVisibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hidden => "hidden",
            Self::SetupAndStatus => "setup_and_status",
            Self::ManagedStatus => "managed_status",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OperatingStateError {
    InvalidLocalBinding,
    StaleLocalPairing,
    MissingVerifiedPairing,
    PairingMismatch,
    InvalidArcumTransition,
    MissingVerifiedConnection,
    MissingVerifiedAuthorization,
    ExpiredAuthorization,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedArcumConnection {
    peer_identity_digest: [u8; 32],
    connection_generation: u64,
}

impl VerifiedArcumConnection {
    /// Called only after the Arcum peer identity and authenticated transport
    /// have been checked by the Arcum integration adapter.
    #[allow(dead_code)] // Used by the future Arcum transport adapter after peer verification.
    pub(crate) fn from_verified(
        peer_identity_digest: [u8; 32],
        connection_generation: u64,
    ) -> Result<Self, OperatingStateError> {
        if peer_identity_digest == [0; 32] || connection_generation == 0 {
            return Err(OperatingStateError::MissingVerifiedConnection);
        }
        Ok(Self {
            peer_identity_digest,
            connection_generation,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedArcumAuthorization {
    authority_revision: u64,
    expires_unix_ms: u64,
    receipt_digest: [u8; 32],
    connection_generation: u64,
    management_role: ArcumManagementRole,
}

impl VerifiedArcumAuthorization {
    /// Called only after canonical Arcum Auth verifies the signed authority
    /// receipt and binds it to the current authenticated connection.
    #[allow(dead_code)] // Used by the future Arcum Auth adapter after receipt verification.
    pub(crate) fn from_verified(
        authority_revision: u64,
        expires_unix_ms: u64,
        receipt_digest: [u8; 32],
        connection_generation: u64,
        management_role: ArcumManagementRole,
    ) -> Result<Self, OperatingStateError> {
        if authority_revision == 0
            || expires_unix_ms == 0
            || receipt_digest == [0; 32]
            || connection_generation == 0
        {
            return Err(OperatingStateError::MissingVerifiedAuthorization);
        }
        Ok(Self {
            authority_revision,
            expires_unix_ms,
            receipt_digest,
            connection_generation,
            management_role,
        })
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperatingState {
    pub substrate: SubstrateMode,
    pub local_role: LocalTopologyRole,
    pub arcum: ArcumIntegrationState,
    /// Incremented on each durable configuration transition.
    pub revision: u64,
    /// Per-group monotonic pairing revision floors survive unpair and restart.
    #[serde(default)]
    local_pairing_floors: BTreeMap<String, u64>,
    /// Connection/authorization proofs are never persisted across a restart.
    #[serde(skip)]
    local_pairing_verified_this_boot: bool,
    #[serde(skip)]
    arcum_connection_verified_this_boot: bool,
    #[serde(skip)]
    arcum_authorization_verified_this_boot: bool,
    #[serde(skip)]
    arcum_connection_generation: Option<u64>,
    #[serde(skip)]
    arcum_authorization_expires_unix_ms: Option<u64>,
    /// Monotonic, boot-local lease deadline; never serialized or restored.
    #[serde(skip)]
    arcum_authorization_deadline: Option<Instant>,
    #[serde(skip)]
    arcum_management_role: Option<ArcumManagementRole>,
}

impl OperatingState {
    pub fn for_boot(mode: OperatingMode, restored: Option<Self>) -> Self {
        let mut state = restored.unwrap_or_default();
        state.substrate = SubstrateMode::from_operating_mode(mode);
        if state.local_role.validate().is_err() {
            state.local_role = LocalTopologyRole::Standalone;
        }
        state.local_pairing_floors.retain(|group, revision| {
            !group.is_empty()
                && group.len() <= 96
                && *revision > 0
                && group
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        });
        // A previous process's socket and authorization lease are stale.
        if matches!(
            state.arcum,
            ArcumIntegrationState::ConnectedUnauthorized
                | ArcumIntegrationState::ConnectedAuthorized
        ) {
            state.arcum = ArcumIntegrationState::ConfiguredDisconnected;
        }
        state.local_pairing_verified_this_boot = false;
        state.arcum_connection_verified_this_boot = false;
        state.arcum_authorization_verified_this_boot = false;
        state.arcum_connection_generation = None;
        state.arcum_authorization_expires_unix_ms = None;
        state.arcum_authorization_deadline = None;
        state.arcum_management_role = None;
        state
    }

    pub fn local_pairing_verified_this_boot(&self) -> bool {
        self.local_pairing_verified_this_boot
    }

    pub fn arcum_connection_verified_this_boot(&self) -> bool {
        self.arcum_connection_verified_this_boot
    }

    pub fn arcum_management_role(&self) -> Option<ArcumManagementRole> {
        self.arcum_management_role
    }

    pub fn global_management_authorized(&self) -> bool {
        self.arcum == ArcumIntegrationState::ConnectedAuthorized
            && self.arcum_connection_verified_this_boot
            && self.arcum_authorization_verified_this_boot
            && self
                .arcum_authorization_deadline
                .is_some_and(|deadline| Instant::now() < deadline)
    }

    #[cfg(test)]
    fn global_management_authorized_at(&self, now_unix_ms: u64) -> bool {
        self.arcum == ArcumIntegrationState::ConnectedAuthorized
            && self.arcum_connection_verified_this_boot
            && self.arcum_authorization_verified_this_boot
            && self
                .arcum_authorization_expires_unix_ms
                .is_some_and(|expires| expires > now_unix_ms)
    }

    pub fn arcum_managed_master_controls_enabled(&self) -> bool {
        self.global_management_authorized()
            && self.arcum_management_role == Some(ArcumManagementRole::ManagedMaster)
    }

    #[cfg(test)]
    fn arcum_managed_master_controls_enabled_at(&self, now_unix_ms: u64) -> bool {
        self.global_management_authorized_at(now_unix_ms)
            && self.arcum_management_role == Some(ArcumManagementRole::ManagedMaster)
    }

    pub fn effective_arcum_state(&self) -> ArcumIntegrationState {
        if self.arcum == ArcumIntegrationState::ConnectedAuthorized
            && !self.global_management_authorized()
        {
            ArcumIntegrationState::ConnectedUnauthorized
        } else {
            self.arcum
        }
    }

    #[cfg(test)]
    fn effective_arcum_state_at(&self, now_unix_ms: u64) -> ArcumIntegrationState {
        if self.arcum == ArcumIntegrationState::ConnectedAuthorized
            && !self.global_management_authorized_at(now_unix_ms)
        {
            ArcumIntegrationState::ConnectedUnauthorized
        } else {
            self.arcum
        }
    }

    pub fn arcum_menu_visibility(&self) -> ArcumMenuVisibility {
        if self.arcum_managed_master_controls_enabled() {
            ArcumMenuVisibility::ManagedStatus
        } else {
            self.effective_arcum_state().menu_visibility()
        }
    }

    #[cfg(test)]
    fn arcum_menu_visibility_at(&self, now_unix_ms: u64) -> ArcumMenuVisibility {
        if self.arcum_managed_master_controls_enabled_at(now_unix_ms) {
            ArcumMenuVisibility::ManagedStatus
        } else {
            self.effective_arcum_state_at(now_unix_ms).menu_visibility()
        }
    }

    pub fn local_group_authority_active(&self) -> bool {
        !matches!(self.local_role, LocalTopologyRole::Standalone)
            && self.local_pairing_verified_this_boot
    }

    pub fn local_pairing_revision_floor(&self, group_id: &str) -> u64 {
        self.local_pairing_floors
            .get(group_id)
            .copied()
            .unwrap_or(1)
    }

    pub fn set_local_role(
        &mut self,
        role: LocalTopologyRole,
        pairing: Option<VerifiedLocalGroupPairing>,
    ) -> Result<(), OperatingStateError> {
        role.validate()?;
        let previous_binding = self.local_role.binding().cloned();
        if let Some(next_binding) = role.binding() {
            let floor = self
                .local_pairing_floors
                .get(&next_binding.group_id)
                .copied()
                .unwrap_or(1);
            if next_binding.pairing_revision < floor {
                return Err(OperatingStateError::StaleLocalPairing);
            }
            if let Some(previous) = previous_binding.as_ref() {
                if previous.group_id != next_binding.group_id
                    || previous.master_node_id != next_binding.master_node_id
                    || next_binding.pairing_revision < previous.pairing_revision
                    || (next_binding.pairing_revision == previous.pairing_revision
                        && next_binding.pairing_digest != previous.pairing_digest)
                {
                    return Err(OperatingStateError::StaleLocalPairing);
                }
            }
        }
        match (&role, pairing) {
            (LocalTopologyRole::Standalone, None) => {
                self.local_pairing_verified_this_boot = false;
            }
            (LocalTopologyRole::Standalone, Some(_)) => {
                return Err(OperatingStateError::PairingMismatch);
            }
            (LocalTopologyRole::LocalMaster { binding }, Some(proof))
                if *binding == proof.binding && binding.local_node_id == binding.master_node_id =>
            {
                self.local_pairing_verified_this_boot = true;
            }
            (LocalTopologyRole::NonMaster { binding }, Some(proof))
                if *binding == proof.binding && binding.local_node_id != binding.master_node_id =>
            {
                self.local_pairing_verified_this_boot = true;
            }
            (LocalTopologyRole::LocalMaster { .. } | LocalTopologyRole::NonMaster { .. }, None) => {
                return Err(OperatingStateError::MissingVerifiedPairing);
            }
            _ => return Err(OperatingStateError::PairingMismatch),
        }
        if matches!(&role, LocalTopologyRole::Standalone) {
            if let Some(previous) = previous_binding {
                let floor = previous.pairing_revision.saturating_add(1);
                self.local_pairing_floors
                    .entry(previous.group_id)
                    .and_modify(|current| *current = (*current).max(floor))
                    .or_insert(floor);
            }
        }
        self.local_role = role;
        self.revision = self.revision.saturating_add(1);
        Ok(())
    }

    pub fn mark_arcum_installed(&mut self) -> Result<(), OperatingStateError> {
        if self.arcum != ArcumIntegrationState::NotInstalled {
            return Err(OperatingStateError::InvalidArcumTransition);
        }
        self.arcum = ArcumIntegrationState::InstalledUnconfigured;
        self.bump();
        Ok(())
    }

    pub fn mark_arcum_configured(&mut self) -> Result<(), OperatingStateError> {
        if self.arcum != ArcumIntegrationState::InstalledUnconfigured {
            return Err(OperatingStateError::InvalidArcumTransition);
        }
        self.arcum = ArcumIntegrationState::ConfiguredDisconnected;
        self.bump();
        Ok(())
    }

    #[allow(dead_code)] // Called by the future verified Arcum connection adapter.
    pub(crate) fn mark_arcum_connected(
        &mut self,
        connection: VerifiedArcumConnection,
    ) -> Result<(), OperatingStateError> {
        if self.arcum != ArcumIntegrationState::ConfiguredDisconnected
            || connection.peer_identity_digest == [0; 32]
        {
            return Err(OperatingStateError::InvalidArcumTransition);
        }
        self.arcum = ArcumIntegrationState::ConnectedUnauthorized;
        self.arcum_connection_generation = Some(connection.connection_generation);
        self.arcum_connection_verified_this_boot = true;
        self.arcum_authorization_verified_this_boot = false;
        self.arcum_authorization_expires_unix_ms = None;
        self.arcum_authorization_deadline = None;
        self.arcum_management_role = None;
        self.bump();
        Ok(())
    }

    #[allow(dead_code)] // Called by the future canonical Arcum Auth adapter.
    pub(crate) fn mark_arcum_authorized(
        &mut self,
        authorization: VerifiedArcumAuthorization,
        now_unix_ms: u64,
    ) -> Result<(), OperatingStateError> {
        if self.arcum != ArcumIntegrationState::ConnectedUnauthorized
            || !self.arcum_connection_verified_this_boot
            || self.arcum_connection_generation != Some(authorization.connection_generation)
            || authorization.authority_revision == 0
            || authorization.receipt_digest == [0; 32]
        {
            return Err(OperatingStateError::InvalidArcumTransition);
        }
        if authorization.expires_unix_ms <= now_unix_ms {
            return Err(OperatingStateError::ExpiredAuthorization);
        }
        let lease_duration = Duration::from_millis(authorization.expires_unix_ms - now_unix_ms);
        let lease_deadline = Instant::now()
            .checked_add(lease_duration)
            .ok_or(OperatingStateError::ExpiredAuthorization)?;
        self.arcum = ArcumIntegrationState::ConnectedAuthorized;
        self.arcum_authorization_verified_this_boot = true;
        self.arcum_authorization_expires_unix_ms = Some(authorization.expires_unix_ms);
        self.arcum_authorization_deadline = Some(lease_deadline);
        self.arcum_management_role = Some(authorization.management_role);
        self.bump();
        Ok(())
    }

    pub fn mark_arcum_unauthorized(&mut self) -> Result<(), OperatingStateError> {
        if self.arcum != ArcumIntegrationState::ConnectedAuthorized {
            return Err(OperatingStateError::InvalidArcumTransition);
        }
        self.arcum = ArcumIntegrationState::ConnectedUnauthorized;
        self.arcum_authorization_verified_this_boot = false;
        self.arcum_authorization_expires_unix_ms = None;
        self.arcum_authorization_deadline = None;
        self.arcum_management_role = None;
        self.bump();
        Ok(())
    }

    pub fn mark_arcum_disconnected(&mut self) -> Result<(), OperatingStateError> {
        if !matches!(
            self.arcum,
            ArcumIntegrationState::ConnectedUnauthorized
                | ArcumIntegrationState::ConnectedAuthorized
        ) {
            return Err(OperatingStateError::InvalidArcumTransition);
        }
        self.arcum = ArcumIntegrationState::ConfiguredDisconnected;
        self.arcum_connection_verified_this_boot = false;
        self.arcum_authorization_verified_this_boot = false;
        self.arcum_connection_generation = None;
        self.arcum_authorization_expires_unix_ms = None;
        self.arcum_authorization_deadline = None;
        self.arcum_management_role = None;
        self.bump();
        Ok(())
    }

    pub fn mark_arcum_unconfigured(&mut self) -> Result<(), OperatingStateError> {
        if !matches!(
            self.arcum,
            ArcumIntegrationState::ConfiguredDisconnected
                | ArcumIntegrationState::ConnectedUnauthorized
                | ArcumIntegrationState::ConnectedAuthorized
        ) {
            return Err(OperatingStateError::InvalidArcumTransition);
        }
        self.arcum = ArcumIntegrationState::InstalledUnconfigured;
        self.arcum_connection_verified_this_boot = false;
        self.arcum_authorization_verified_this_boot = false;
        self.arcum_connection_generation = None;
        self.arcum_authorization_expires_unix_ms = None;
        self.arcum_authorization_deadline = None;
        self.arcum_management_role = None;
        self.bump();
        Ok(())
    }

    pub fn mark_arcum_uninstalled(&mut self) {
        self.arcum = ArcumIntegrationState::NotInstalled;
        self.arcum_connection_verified_this_boot = false;
        self.arcum_authorization_verified_this_boot = false;
        self.arcum_connection_generation = None;
        self.arcum_authorization_expires_unix_ms = None;
        self.arcum_authorization_deadline = None;
        self.arcum_management_role = None;
        self.bump();
    }

    fn bump(&mut self) {
        self.revision = self.revision.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zero_workload::contract::OperatingMode;

    fn binding(local: &str, master: &str) -> LocalGroupBinding {
        LocalGroupBinding {
            group_id: "group-east".into(),
            local_node_id: local.into(),
            master_node_id: master.into(),
            pairing_revision: 1,
            pairing_digest: [7; 32],
        }
    }

    #[test]
    fn substrate_is_derived_from_actual_runtime_mode_on_every_boot() {
        let saved = OperatingState {
            substrate: SubstrateMode::ZeroOs,
            ..OperatingState::default()
        };
        let host = OperatingState::for_boot(OperatingMode::HostOs, Some(saved.clone()));
        assert_eq!(host.substrate, SubstrateMode::HostOs);
        let zero = OperatingState::for_boot(OperatingMode::ZeroNative, Some(saved));
        assert_eq!(zero.substrate, SubstrateMode::ZeroOs);
    }

    #[test]
    fn local_master_and_non_master_require_verified_scoped_pairing() {
        let mut state = OperatingState::default();
        let master = binding("node-a", "node-a");
        assert_eq!(
            state.set_local_role(
                LocalTopologyRole::LocalMaster {
                    binding: master.clone()
                },
                None
            ),
            Err(OperatingStateError::MissingVerifiedPairing)
        );
        let proof = VerifiedLocalGroupPairing::from_verified(master.clone()).unwrap();
        state
            .set_local_role(
                LocalTopologyRole::LocalMaster { binding: master },
                Some(proof),
            )
            .unwrap();
        assert_eq!(state.local_role.name(), "local_master");
        assert!(state.local_pairing_verified_this_boot());

        let member = binding("node-b", "node-a");
        let proof = VerifiedLocalGroupPairing::from_verified(member.clone()).unwrap();
        state
            .set_local_role(
                LocalTopologyRole::NonMaster { binding: member },
                Some(proof),
            )
            .unwrap();
        assert_eq!(state.local_role.name(), "non_master");
    }

    #[test]
    fn invalid_or_cross_group_pairings_are_rejected() {
        let mut state = OperatingState::default();
        let declared = binding("node-b", "node-a");
        let proof = VerifiedLocalGroupPairing::from_verified(binding("node-c", "node-a")).unwrap();
        assert_eq!(
            state.set_local_role(
                LocalTopologyRole::NonMaster { binding: declared },
                Some(proof)
            ),
            Err(OperatingStateError::PairingMismatch)
        );
        let invalid = LocalGroupBinding {
            group_id: "../other".into(),
            ..binding("node-a", "node-a")
        };
        assert_eq!(
            VerifiedLocalGroupPairing::from_verified(invalid),
            Err(OperatingStateError::InvalidLocalBinding)
        );
    }

    #[test]
    fn arcum_state_machine_requires_install_config_connection_and_auth() {
        let mut state = OperatingState::default();
        assert_eq!(state.arcum_menu_visibility(), ArcumMenuVisibility::Hidden);
        assert!(!state.global_management_authorized());
        assert!(
            state
                .mark_arcum_connected(VerifiedArcumConnection::from_verified([3; 32], 1).unwrap())
                .is_err()
        );

        state.mark_arcum_installed().unwrap();
        assert_eq!(state.arcum, ArcumIntegrationState::InstalledUnconfigured);
        assert_eq!(
            state.arcum_menu_visibility(),
            ArcumMenuVisibility::SetupAndStatus
        );
        state.mark_arcum_configured().unwrap();
        assert_eq!(state.arcum, ArcumIntegrationState::ConfiguredDisconnected);

        state
            .mark_arcum_connected(VerifiedArcumConnection::from_verified([3; 32], 1).unwrap())
            .unwrap();
        assert_eq!(state.arcum, ArcumIntegrationState::ConnectedUnauthorized);
        assert!(!state.global_management_authorized());
        assert!(
            state
                .mark_arcum_authorized(
                    VerifiedArcumAuthorization::from_verified(
                        1,
                        900,
                        [4; 32],
                        1,
                        ArcumManagementRole::ManagedMaster
                    )
                    .unwrap(),
                    900
                )
                .is_err()
        );
        state
            .mark_arcum_authorized(
                VerifiedArcumAuthorization::from_verified(
                    1,
                    901,
                    [4; 32],
                    1,
                    ArcumManagementRole::ManagedMaster,
                )
                .unwrap(),
                900,
            )
            .unwrap();
        assert!(state.global_management_authorized_at(900));
        assert!(state.arcum_managed_master_controls_enabled_at(900));
        assert!(!state.global_management_authorized_at(901));
        assert!(!state.arcum_managed_master_controls_enabled_at(901));
        assert_eq!(
            state.arcum_menu_visibility_at(900),
            ArcumMenuVisibility::ManagedStatus
        );
        assert_eq!(
            state.arcum_menu_visibility_at(901),
            ArcumMenuVisibility::SetupAndStatus
        );

        state.mark_arcum_unauthorized().unwrap();
        assert!(!state.global_management_authorized());
        assert_eq!(
            state.arcum_menu_visibility(),
            ArcumMenuVisibility::SetupAndStatus
        );
        state.mark_arcum_disconnected().unwrap();
        assert_eq!(state.arcum, ArcumIntegrationState::ConfiguredDisconnected);
        state.mark_arcum_unconfigured().unwrap();
        assert_eq!(state.arcum, ArcumIntegrationState::InstalledUnconfigured);
        state.mark_arcum_uninstalled();
        assert_eq!(state.arcum, ArcumIntegrationState::NotInstalled);
    }

    #[test]
    fn persisted_connection_and_authorization_are_never_reused_after_restart() {
        let mut state = OperatingState::default();
        state.mark_arcum_installed().unwrap();
        state.mark_arcum_configured().unwrap();
        state
            .mark_arcum_connected(VerifiedArcumConnection::from_verified([3; 32], 1).unwrap())
            .unwrap();
        state
            .mark_arcum_authorized(
                VerifiedArcumAuthorization::from_verified(
                    1,
                    10_000,
                    [4; 32],
                    1,
                    ArcumManagementRole::ManagedMaster,
                )
                .unwrap(),
                1,
            )
            .unwrap();
        let bytes = serde_json::to_vec(&state).unwrap();
        let restored: OperatingState = serde_json::from_slice(&bytes).unwrap();
        let boot = OperatingState::for_boot(OperatingMode::HostOs, Some(restored));
        assert_eq!(boot.arcum, ArcumIntegrationState::ConfiguredDisconnected);
        assert!(!boot.global_management_authorized());
        assert_eq!(boot.substrate, SubstrateMode::HostOs);
    }

    #[test]
    fn local_role_configuration_survives_restart_but_pairing_must_be_reverified() {
        let mut state = OperatingState::default();
        let binding = binding("node-a", "node-a");
        let proof = VerifiedLocalGroupPairing::from_verified(binding.clone()).unwrap();
        state
            .set_local_role(LocalTopologyRole::LocalMaster { binding }, Some(proof))
            .unwrap();
        let bytes = serde_json::to_vec(&state).unwrap();
        let restored: OperatingState = serde_json::from_slice(&bytes).unwrap();
        let boot = OperatingState::for_boot(OperatingMode::HostOs, Some(restored));
        assert_eq!(boot.local_role.name(), "local_master");
        assert!(!boot.local_pairing_verified_this_boot());
    }
}

#[cfg(test)]
mod additional_fail_closed_tests {
    use super::*;

    #[test]
    fn connected_authorized_label_alone_never_exposes_managed_menu() {
        assert_eq!(
            ArcumIntegrationState::ConnectedAuthorized.menu_visibility(),
            ArcumMenuVisibility::SetupAndStatus
        );
        let forged = OperatingState {
            arcum: ArcumIntegrationState::ConnectedAuthorized,
            ..OperatingState::default()
        };
        assert!(!forged.global_management_authorized());
        assert_eq!(
            forged.arcum_menu_visibility(),
            ArcumMenuVisibility::SetupAndStatus
        );
    }

    #[test]
    fn invalid_persisted_local_role_is_downgraded_to_standalone() {
        let invalid = OperatingState {
            local_role: LocalTopologyRole::LocalMaster {
                binding: LocalGroupBinding {
                    group_id: "../escape".into(),
                    local_node_id: "node-a".into(),
                    master_node_id: "node-a".into(),
                    pairing_revision: 1,
                    pairing_digest: [5; 32],
                },
            },
            ..OperatingState::default()
        };
        let restored = OperatingState::for_boot(OperatingMode::HostOs, Some(invalid));
        assert_eq!(restored.local_role, LocalTopologyRole::Standalone);
        assert!(!restored.local_group_authority_active());
    }

    #[test]
    fn unpair_advances_revision_floor_and_rejects_old_group_invitation() {
        let mut state = OperatingState::default();
        let first = LocalGroupBinding {
            group_id: "group-east".into(),
            local_node_id: "node-member".into(),
            master_node_id: "node-master".into(),
            pairing_revision: 1,
            pairing_digest: [7; 32],
        };
        let first_proof = VerifiedLocalGroupPairing::from_verified(first.clone()).unwrap();
        state
            .set_local_role(
                LocalTopologyRole::NonMaster {
                    binding: first.clone(),
                },
                Some(first_proof),
            )
            .unwrap();

        let conflicting_revision = LocalGroupBinding {
            pairing_digest: [9; 32],
            ..first.clone()
        };
        let conflicting_proof =
            VerifiedLocalGroupPairing::from_verified(conflicting_revision.clone()).unwrap();
        assert_eq!(
            state.set_local_role(
                LocalTopologyRole::NonMaster {
                    binding: conflicting_revision,
                },
                Some(conflicting_proof)
            ),
            Err(OperatingStateError::StaleLocalPairing)
        );

        let other_group = LocalGroupBinding {
            group_id: "group-west".into(),
            ..first.clone()
        };
        let other_group_proof =
            VerifiedLocalGroupPairing::from_verified(other_group.clone()).unwrap();
        assert_eq!(
            state.set_local_role(
                LocalTopologyRole::NonMaster {
                    binding: other_group,
                },
                Some(other_group_proof)
            ),
            Err(OperatingStateError::StaleLocalPairing)
        );

        state
            .set_local_role(LocalTopologyRole::Standalone, None)
            .unwrap();

        let stale_proof = VerifiedLocalGroupPairing::from_verified(first.clone()).unwrap();
        assert_eq!(
            state.set_local_role(
                LocalTopologyRole::NonMaster { binding: first },
                Some(stale_proof)
            ),
            Err(OperatingStateError::StaleLocalPairing)
        );

        let renewed = LocalGroupBinding {
            group_id: "group-east".into(),
            local_node_id: "node-member".into(),
            master_node_id: "node-master".into(),
            pairing_revision: 2,
            pairing_digest: [8; 32],
        };
        let renewed_proof = VerifiedLocalGroupPairing::from_verified(renewed.clone()).unwrap();
        state
            .set_local_role(
                LocalTopologyRole::NonMaster { binding: renewed },
                Some(renewed_proof),
            )
            .unwrap();
        assert!(state.local_group_authority_active());
    }

    #[test]
    fn arcum_disconnect_preserves_local_topology_and_never_grants_local_workload_authority() {
        let mut state = OperatingState::default();
        let local = LocalGroupBinding {
            group_id: "group-east".into(),
            local_node_id: "node-b".into(),
            master_node_id: "node-a".into(),
            pairing_revision: 1,
            pairing_digest: [7; 32],
        };
        let proof = VerifiedLocalGroupPairing::from_verified(local.clone()).unwrap();
        state
            .set_local_role(LocalTopologyRole::NonMaster { binding: local }, Some(proof))
            .unwrap();
        assert!(state.local_group_authority_active());

        state.mark_arcum_installed().unwrap();
        state.mark_arcum_configured().unwrap();
        state
            .mark_arcum_connected(VerifiedArcumConnection::from_verified([3; 32], 9).unwrap())
            .unwrap();
        state
            .mark_arcum_authorized(
                VerifiedArcumAuthorization::from_verified(
                    3,
                    100_000,
                    [4; 32],
                    9,
                    ArcumManagementRole::ManagedMember,
                )
                .unwrap(),
                1,
            )
            .unwrap();
        assert!(state.global_management_authorized());

        state.mark_arcum_disconnected().unwrap();
        assert_eq!(state.arcum, ArcumIntegrationState::ConfiguredDisconnected);
        assert!(!state.global_management_authorized());
        assert_eq!(state.local_role.name(), "non_master");
        assert!(state.local_group_authority_active());

        state.mark_arcum_uninstalled();
        assert_eq!(state.arcum, ArcumIntegrationState::NotInstalled);
        assert_eq!(state.local_role.name(), "non_master");
        assert!(state.local_group_authority_active());
    }

    #[test]
    fn wall_clock_rollback_cannot_extend_arcum_authorization_lease() {
        let mut state = OperatingState::default();
        state.mark_arcum_installed().unwrap();
        state.mark_arcum_configured().unwrap();
        state
            .mark_arcum_connected(VerifiedArcumConnection::from_verified([3; 32], 11).unwrap())
            .unwrap();
        state
            .mark_arcum_authorized(
                VerifiedArcumAuthorization::from_verified(
                    4,
                    120_000,
                    [5; 32],
                    11,
                    ArcumManagementRole::ManagedMaster,
                )
                .unwrap(),
                100_000,
            )
            .unwrap();

        // The signed wall-clock expiry still appears valid, but the local
        // monotonic lease deadline has elapsed. A backwards clock adjustment
        // must not revive this authorization.
        assert!(state.global_management_authorized_at(100_001));
        state.arcum_authorization_deadline = Some(Instant::now() - Duration::from_millis(1));
        assert!(!state.global_management_authorized());
        assert_eq!(
            state.effective_arcum_state(),
            ArcumIntegrationState::ConnectedUnauthorized
        );
        assert_eq!(
            state.arcum_menu_visibility(),
            ArcumMenuVisibility::SetupAndStatus
        );
    }

    #[test]
    fn authorized_arcum_member_does_not_receive_managed_master_controls() {
        let mut state = OperatingState::default();
        state.mark_arcum_installed().unwrap();
        state.mark_arcum_configured().unwrap();
        state
            .mark_arcum_connected(VerifiedArcumConnection::from_verified([3; 32], 7).unwrap())
            .unwrap();
        state
            .mark_arcum_authorized(
                VerifiedArcumAuthorization::from_verified(
                    2,
                    5_000,
                    [6; 32],
                    7,
                    ArcumManagementRole::ManagedMember,
                )
                .unwrap(),
                1_000,
            )
            .unwrap();
        assert!(state.global_management_authorized_at(1_001));
        assert!(!state.arcum_managed_master_controls_enabled_at(1_001));
        assert_eq!(
            state.arcum_menu_visibility_at(1_001),
            ArcumMenuVisibility::SetupAndStatus
        );
    }
}
