//! Signed, local-only pairing invitations for Zero Horizon master/member roles.
//!
//! The master public key must be pinned out-of-band by the receiving operator.
//! A self-described key inside an invitation is never a trust anchor. This
//! module only verifies pairing identity; local actions still require the
//! existing scoped Zero Workload receipts.

use crate::auth::{AuthAuthority, LocalEd25519Authority};
use crate::operating_state::{LocalGroupBinding, LocalTopologyRole, VerifiedLocalGroupPairing};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const INVITATION_DOMAIN: &[u8] = b"ZERO-HORIZON-LOCAL-PAIRING-V1\0";
const MAX_GROUP_ID: usize = 96;
pub const MAX_LOCAL_PAIRING_INVITATION_TTL_MS: u64 = 60 * 60 * 1_000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum LocalPairingError {
    InvalidGroupId,
    InvalidNodeId,
    InvalidRevision,
    InvalidExpiry,
    InvalidNonce,
    UntrustedMaster,
    WrongMember,
    InvalidPublicKey,
    InvalidSignature,
    InvalidBinding,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalGroupInvitation {
    pub schema_version: u32,
    pub group_id: String,
    pub master_node_id: String,
    pub member_node_id: String,
    pub pairing_revision: u64,
    pub expires_unix_ms: u64,
    pub nonce: [u8; 16],
    pub master_public_key: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct VerifiedLocalPairing {
    pub role: LocalTopologyRole,
    pub proof: VerifiedLocalGroupPairing,
}

pub fn node_id_from_public_key(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key);
    let mut out = String::from("node-");
    for byte in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn valid_group_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_GROUP_ID
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn valid_node_id(value: &str) -> bool {
    value.len() == 37
        && value.starts_with("node-")
        && value[5..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl LocalGroupInvitation {
    fn signing_bytes(&self) -> Result<Vec<u8>, LocalPairingError> {
        if self.schema_version != 1 || !valid_group_id(&self.group_id) {
            return Err(LocalPairingError::InvalidGroupId);
        }
        if !valid_node_id(&self.master_node_id) || !valid_node_id(&self.member_node_id) {
            return Err(LocalPairingError::InvalidNodeId);
        }
        if self.pairing_revision == 0 {
            return Err(LocalPairingError::InvalidRevision);
        }
        if self.expires_unix_ms == 0 {
            return Err(LocalPairingError::InvalidExpiry);
        }
        if self.nonce == [0; 16] {
            return Err(LocalPairingError::InvalidNonce);
        }

        let group_len =
            u16::try_from(self.group_id.len()).map_err(|_| LocalPairingError::InvalidGroupId)?;
        let master_len = u16::try_from(self.master_node_id.len())
            .map_err(|_| LocalPairingError::InvalidNodeId)?;
        let member_len = u16::try_from(self.member_node_id.len())
            .map_err(|_| LocalPairingError::InvalidNodeId)?;

        let mut bytes = Vec::with_capacity(192);
        bytes.extend_from_slice(INVITATION_DOMAIN);
        bytes.extend_from_slice(&self.schema_version.to_be_bytes());
        bytes.extend_from_slice(&group_len.to_be_bytes());
        bytes.extend_from_slice(self.group_id.as_bytes());
        bytes.extend_from_slice(&master_len.to_be_bytes());
        bytes.extend_from_slice(self.master_node_id.as_bytes());
        bytes.extend_from_slice(&member_len.to_be_bytes());
        bytes.extend_from_slice(self.member_node_id.as_bytes());
        bytes.extend_from_slice(&self.pairing_revision.to_be_bytes());
        bytes.extend_from_slice(&self.expires_unix_ms.to_be_bytes());
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&self.master_public_key);
        Ok(bytes)
    }
}

/// Create a signed invitation from the current local master identity. The
/// caller supplies a cryptographically random nonce and a bounded expiry.
pub(crate) fn issue_invitation(
    authority: &LocalEd25519Authority,
    group_id: &str,
    member_node_id: &str,
    pairing_revision: u64,
    expires_unix_ms: u64,
    nonce: [u8; 16],
    now_unix_ms: u64,
) -> Result<LocalGroupInvitation, LocalPairingError> {
    let master_public_key = authority.public_key_bytes();
    let master_node_id = node_id_from_public_key(&master_public_key);
    let mut invitation = LocalGroupInvitation {
        schema_version: 1,
        group_id: group_id.to_owned(),
        master_node_id,
        member_node_id: member_node_id.to_owned(),
        pairing_revision,
        expires_unix_ms,
        nonce,
        master_public_key,
        signature: Vec::new(),
    };
    if expires_unix_ms <= now_unix_ms
        || expires_unix_ms > now_unix_ms.saturating_add(MAX_LOCAL_PAIRING_INVITATION_TTL_MS)
    {
        return Err(LocalPairingError::InvalidExpiry);
    }
    let bytes = invitation.signing_bytes()?;
    invitation.signature = authority.sign_local_group_pairing(&bytes).to_vec();
    Ok(invitation)
}

/// Verify an invitation using an operator-pinned master key and this node's
/// local public key. The invitation's embedded key is only a consistency
/// field; it is never trusted without the separately supplied pin.
pub(crate) fn verify_invitation(
    invitation: &LocalGroupInvitation,
    trusted_master_public_key: &[u8; 32],
    local_public_key: &[u8; 32],
    now_unix_ms: u64,
) -> Result<VerifiedLocalPairing, LocalPairingError> {
    if invitation.expires_unix_ms <= now_unix_ms
        || invitation.expires_unix_ms
            > now_unix_ms.saturating_add(MAX_LOCAL_PAIRING_INVITATION_TTL_MS)
    {
        return Err(LocalPairingError::InvalidExpiry);
    }
    let bytes = invitation.signing_bytes()?;
    let pinned_master_id = node_id_from_public_key(trusted_master_public_key);
    let local_node_id = node_id_from_public_key(local_public_key);
    if invitation.master_public_key != *trusted_master_public_key
        || invitation.master_node_id != pinned_master_id
    {
        return Err(LocalPairingError::UntrustedMaster);
    }
    if invitation.member_node_id != local_node_id {
        return Err(LocalPairingError::WrongMember);
    }

    let verifying_key = VerifyingKey::from_bytes(trusted_master_public_key)
        .map_err(|_| LocalPairingError::InvalidPublicKey)?;
    let signature = Signature::from_slice(&invitation.signature)
        .map_err(|_| LocalPairingError::InvalidSignature)?;
    verifying_key
        .verify(&bytes, &signature)
        .map_err(|_| LocalPairingError::InvalidSignature)?;

    let mut digest = Sha256::new();
    digest.update(&bytes);
    digest.update(&invitation.signature);
    let pairing_digest: [u8; 32] = digest.finalize().into();
    let binding = LocalGroupBinding {
        group_id: invitation.group_id.clone(),
        local_node_id: local_node_id.clone(),
        master_node_id: invitation.master_node_id.clone(),
        pairing_revision: invitation.pairing_revision,
        pairing_digest,
    };
    binding
        .validate()
        .map_err(|_| LocalPairingError::InvalidBinding)?;
    let proof = VerifiedLocalGroupPairing::from_verified(binding.clone())
        .map_err(|_| LocalPairingError::InvalidBinding)?;
    let role = if local_node_id == invitation.master_node_id {
        LocalTopologyRole::LocalMaster { binding }
    } else {
        LocalTopologyRole::NonMaster { binding }
    };
    Ok(VerifiedLocalPairing { role, proof })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::LocalEd25519Authority;
    use crate::operating_state::{ArcumIntegrationState, OperatingState};

    fn invitation(
        master_seed: [u8; 32],
        member_seed: [u8; 32],
    ) -> (LocalGroupInvitation, [u8; 32], [u8; 32]) {
        let master = LocalEd25519Authority::from_seed(master_seed);
        let member = LocalEd25519Authority::from_seed(member_seed);
        let master_public = master.public_key_bytes();
        let member_public = member.public_key_bytes();
        let member_id = node_id_from_public_key(&member_public);
        let issued =
            issue_invitation(&master, "lab-east", &member_id, 1, 10_000, [9; 16], 1_000).unwrap();
        (issued, master_public, member_public)
    }

    #[test]
    fn master_can_issue_a_signed_self_pairing_and_activate_only_local_master_role() {
        let master = LocalEd25519Authority::from_seed([1; 32]);
        let public = master.public_key_bytes();
        let master_id = node_id_from_public_key(&public);
        let invitation =
            issue_invitation(&master, "lab-east", &master_id, 3, 10_000, [7; 16], 1_000).unwrap();
        let verified = verify_invitation(&invitation, &public, &public, 1_001).unwrap();
        assert_eq!(verified.role.name(), "local_master");

        let mut state = OperatingState::default();
        state
            .set_local_role(verified.role, Some(verified.proof))
            .unwrap();
        assert!(state.local_group_authority_active());
        assert_eq!(state.arcum, ArcumIntegrationState::NotInstalled);
        assert!(!state.global_management_authorized());
    }

    #[test]
    fn member_accepts_only_invitation_for_its_own_identity_and_pinned_master() {
        let (invitation, master_public, member_public) = invitation([2; 32], [3; 32]);
        let verified =
            verify_invitation(&invitation, &master_public, &member_public, 1_001).unwrap();
        assert_eq!(verified.role.name(), "non_master");

        let other = LocalEd25519Authority::from_seed([4; 32]).public_key_bytes();
        assert_eq!(
            verify_invitation(&invitation, &other, &member_public, 1_001),
            Err(LocalPairingError::UntrustedMaster)
        );
        assert_eq!(
            verify_invitation(&invitation, &master_public, &other, 1_001),
            Err(LocalPairingError::WrongMember)
        );
    }

    #[test]
    fn expiry_signature_mutation_and_group_scope_tampering_are_rejected() {
        let (invitation, master_public, member_public) = invitation([5; 32], [6; 32]);
        assert_eq!(
            verify_invitation(&invitation, &master_public, &member_public, 10_000),
            Err(LocalPairingError::InvalidExpiry)
        );

        let master = LocalEd25519Authority::from_seed([5; 32]);
        let member_id =
            node_id_from_public_key(&LocalEd25519Authority::from_seed([6; 32]).public_key_bytes());
        assert_eq!(
            issue_invitation(
                &master,
                "lab-east",
                &member_id,
                1,
                1_000 + MAX_LOCAL_PAIRING_INVITATION_TTL_MS + 1,
                [8; 16],
                1_000,
            ),
            Err(LocalPairingError::InvalidExpiry)
        );

        let mut changed_signature = invitation.clone();
        changed_signature.signature[0] ^= 1;
        assert_eq!(
            verify_invitation(&changed_signature, &master_public, &member_public, 1_001),
            Err(LocalPairingError::InvalidSignature)
        );

        let mut changed_group = invitation;
        changed_group.group_id = "lab-west".into();
        assert_eq!(
            verify_invitation(&changed_group, &master_public, &member_public, 1_001),
            Err(LocalPairingError::InvalidSignature)
        );
    }
}
