//! Stage D Human Pilot invitation admission. AI work, NOT RELEASE, not
//! independently reviewed by a human specialist.
//! A proposal only: the caller must authenticate the issuer/recipient and load
//! a complete current native Ship snapshot. The native writer must CAS the
//! invitation, membership, Ship fence and audit intent in one durable commit.
//! No session or membership is granted by this module alone.

use crate::{
    same_hash,
    ship::{PilotKind, ShipContext, ShipMembership, ShipMemberships, ShipRole},
    token_hash,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub const MAX_INVITATION_TTL: u64 = 24 * 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvitationState {
    Pending,
    Consumed,
    Revoked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("Human Pilot invitation denied")]
pub struct InvitationDenied;

/// Persist only the scoped hash and metadata, never the bearer secret.
/// Only a trusted authority store may supply a deserialized invitation.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanInvitation {
    id: Uuid,
    ship: Uuid,
    issuer: Uuid,
    issuer_membership: Uuid,
    issuer_revision: u64,
    policy_revision: u64,
    recipient: Uuid,
    membership: Uuid,
    issued: u64,
    expires: u64,
    digest: [u8; 32],
    revision: u64,
    state: InvitationState,
}

#[derive(Clone, Copy)]
pub struct InvitationRequest {
    pub id: Uuid,
    pub recipient: Uuid,
    pub membership: Uuid,
    pub issued: u64,
    pub expires: u64,
}

/// Non-secret projection; never returns the protected hash or bearer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationMetadata {
    pub id: Uuid,
    pub ship: Uuid,
    pub issuer: Uuid,
    pub recipient: Uuid,
    pub membership: Uuid,
    pub policy_revision: u64,
    pub issued: u64,
    pub expires: u64,
    pub revision: u64,
    pub state: InvitationState,
}

fn scoped_hash(id: Uuid, ship: Uuid, recipient: Uuid, secret: &[u8; 32]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(112);
    preimage.extend_from_slice(b"arcum-human-invitation-v1");
    preimage.extend_from_slice(id.as_bytes());
    preimage.extend_from_slice(ship.as_bytes());
    preimage.extend_from_slice(recipient.as_bytes());
    preimage.extend_from_slice(secret);
    token_hash(&preimage)
}

impl HumanInvitation {
    pub fn issue(
        snapshot: &ShipMemberships,
        issuer: &ShipContext,
        request: InvitationRequest,
        secret: &[u8; 32],
    ) -> Result<Self, InvitationDenied> {
        snapshot.require_master(issuer).map_err(|_| InvitationDenied)?;
        if issuer.pilot_kind() != PilotKind::Human {
            return Err(InvitationDenied);
        }
        let record = Self {
            id: request.id,
            ship: issuer.ship_id(),
            issuer: issuer.user_id(),
            issuer_membership: issuer.membership_id(),
            issuer_revision: issuer.membership_revision(),
            policy_revision: issuer.policy_revision(),
            recipient: request.recipient,
            membership: request.membership,
            issued: request.issued,
            expires: request.expires,
            digest: scoped_hash(request.id, issuer.ship_id(), request.recipient, secret),
            revision: 1,
            state: InvitationState::Pending,
        };
        if *secret == [0; 32] || !record.valid_pending() || snapshot.select(record.recipient).is_ok()
            || snapshot.contains_membership_id(record.membership)
        {
            return Err(InvitationDenied);
        }
        Ok(record)
    }

    pub fn id(&self) -> Uuid {
        self.id
    }
    pub fn state(&self) -> InvitationState {
        self.state
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn metadata(&self) -> InvitationMetadata {
        InvitationMetadata {
            id: self.id,
            ship: self.ship,
            issuer: self.issuer,
            recipient: self.recipient,
            membership: self.membership,
            policy_revision: self.policy_revision,
            issued: self.issued,
            expires: self.expires,
            revision: self.revision,
            state: self.state,
        }
    }

    /// The native reader must check row metadata against this validated body.
    pub fn valid_record(&self) -> bool {
        let ids = [
            self.id,
            self.ship,
            self.issuer,
            self.issuer_membership,
            self.recipient,
            self.membership,
        ];
        ids.iter()
            .enumerate()
            .all(|(i, id)| !id.is_nil() && !ids[..i].contains(id))
            && self.issuer_revision != 0
            && self.policy_revision != 0
            && self.issued != 0
            && self.expires > self.issued
            && self.expires - self.issued <= MAX_INVITATION_TTL
            && self.digest != [0; 32]
            && matches!(
                (self.state, self.revision),
                (InvitationState::Pending, 1)
                    | (InvitationState::Consumed | InvitationState::Revoked, 2)
            )
    }

    fn valid_pending(&self) -> bool {
        self.valid_record() && self.state == InvitationState::Pending
    }

    fn current_issuer(&self, snapshot: &ShipMemberships) -> Result<ShipContext, InvitationDenied> {
        if !self.valid_pending() {
            return Err(InvitationDenied);
        }
        let issuer = snapshot.select(self.issuer).map_err(|_| InvitationDenied)?;
        snapshot.require_master(&issuer).map_err(|_| InvitationDenied)?;
        if issuer.pilot_kind() != PilotKind::Human
            || issuer.ship_id() != self.ship
            || issuer.membership_id() != self.issuer_membership
            || issuer.membership_revision() != self.issuer_revision
            || issuer.policy_revision() != self.policy_revision
        {
            return Err(InvitationDenied);
        }
        Ok(issuer)
    }

    /// Metadata projection only. An invitation listed as pending must still
    /// match the exact current issuer, recipient and unallocated membership.
    pub fn pending_for_master(
        &self,
        snapshot: &ShipMemberships,
        master: &ShipContext,
        now: u64,
    ) -> bool {
        self.current_issuer(snapshot).is_ok_and(|issuer| &issuer == master)
            && self.issued <= now
            && now < self.expires
            && snapshot.select(self.recipient).is_err()
            && !snapshot.contains_membership_id(self.membership)
    }

    /// Returns a proposed Human Crew membership and consumed record; the original
    /// is deliberately unchanged. Do not disclose a session before native CAS
    /// confirms the exact pending revision, issuer fence, and membership insert.
    /// The recipient identity argument must be independently authenticated by
    /// the caller; the invitation is not a general-purpose account credential.
    pub fn propose_accept(
        &self,
        snapshot: &ShipMemberships,
        recipient: Uuid,
        secret: &[u8; 32],
        now: u64,
    ) -> Result<(Self, ShipMembership), InvitationDenied> {
        self.current_issuer(snapshot)?;
        if recipient != self.recipient
            || *secret == [0; 32]
            || now < self.issued
            || now >= self.expires
            || snapshot.select(recipient).is_ok()
            || snapshot.contains_membership_id(self.membership)
            || !same_hash(&self.digest, &scoped_hash(self.id, self.ship, recipient, secret))
        {
            return Err(InvitationDenied);
        }
        let mut consumed = self.clone();
        consumed.state = InvitationState::Consumed;
        consumed.revision = 2;
        Ok((
            consumed,
            ShipMembership {
                id: self.membership,
                user_id: recipient,
                ship_id: self.ship,
                role: ShipRole::Crew,
                pilot_kind: PilotKind::Human,
                active: true,
                revision: 1,
                // Legacy native membership cells have no registrar columns.
                // Issuer provenance remains in the immutable invitation/audit.
                assigned_by: None,
                assigned_by_kind: None,
            },
        ))
    }

    /// Revocation also requires atomic compare-and-swap under the original
    /// current Master fence. Stale invitations already deny acceptance.
    pub fn propose_revoke(
        &self,
        snapshot: &ShipMemberships,
        actor: &ShipContext,
    ) -> Result<Self, InvitationDenied> {
        let issuer = self.current_issuer(snapshot)?;
        if &issuer != actor {
            return Err(InvitationDenied);
        }
        let mut revoked = self.clone();
        revoked.state = InvitationState::Revoked;
        revoked.revision = 2;
        Ok(revoked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(ship: Uuid, role: ShipRole) -> ShipMembership {
        ShipMembership {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            ship_id: ship,
            role,
            pilot_kind: PilotKind::Human,
            active: true,
            revision: 1,
            assigned_by: None,
            assigned_by_kind: None,
        }
    }

    struct Fixture {
        master: ShipMembership,
        crew: ShipMembership,
        snapshot: ShipMemberships,
        request: InvitationRequest,
        secret: [u8; 32],
    }

    impl Fixture {
        fn new() -> Self {
            let ship = Uuid::new_v4();
            let master = member(ship, ShipRole::Master);
            let crew = member(ship, ShipRole::Crew);
            let snapshot =
                ShipMemberships::validate(ship, 1, vec![master.clone(), crew.clone()]).unwrap();
            Self {
                master,
                crew,
                snapshot,
                request: InvitationRequest {
                    id: Uuid::new_v4(),
                    recipient: Uuid::new_v4(),
                    membership: Uuid::new_v4(),
                    issued: 10,
                    expires: 20,
                },
                secret: [9; 32],
            }
        }
        fn issue(&self) -> HumanInvitation {
            HumanInvitation::issue(
                &self.snapshot,
                &self.snapshot.select(self.master.user_id).unwrap(),
                self.request,
                &self.secret,
            )
            .unwrap()
        }
        fn accept(
            &self,
            invite: &HumanInvitation,
        ) -> Result<(HumanInvitation, ShipMembership), InvitationDenied> {
            invite.propose_accept(&self.snapshot, self.request.recipient, &self.secret, 15)
        }
    }

    #[test]
    fn accepted_proposal_contains_exact_human_crew_and_consumed_revision() {
        let f = Fixture::new();
        let invite = f.issue();
        let (next, membership) = f.accept(&invite).unwrap();
        assert_eq!(membership.ship_id, f.master.ship_id);
        assert_eq!(membership.user_id, f.request.recipient);
        assert_eq!(membership.id, f.request.membership);
        assert_eq!(membership.role, ShipRole::Crew);
        assert_eq!(membership.pilot_kind, PilotKind::Human);
        assert!(membership.active);
        assert_eq!(next.state(), InvitationState::Consumed);
        assert_eq!(next.revision(), 2);
        assert!(f.accept(&next).is_err());
        assert_eq!(invite.revision(), 1);
    }

    #[test]
    fn wrong_recipient_secret_and_time_are_denied() {
        let f = Fixture::new();
        let invite = f.issue();
        for (recipient, secret, time) in [
            (Uuid::new_v4(), f.secret, 15),
            (f.request.recipient, [1; 32], 15),
            (f.request.recipient, f.secret, 9),
            (f.request.recipient, f.secret, 20),
        ] {
            assert!(invite.propose_accept(&f.snapshot, recipient, &secret, time).is_err());
        }
    }

    #[test]
    fn revoked_invite_and_crew_or_cross_ship_revoke_are_denied() {
        let f = Fixture::new();
        let invite = f.issue();
        let crew = f.snapshot.select(f.crew.user_id).unwrap();
        assert!(invite.propose_revoke(&f.snapshot, &crew).is_err());
        let g = Fixture::new();
        let other = g.snapshot.select(g.master.user_id).unwrap();
        assert!(invite.propose_revoke(&g.snapshot, &other).is_err());
        let master = f.snapshot.select(f.master.user_id).unwrap();
        let revoked = invite.propose_revoke(&f.snapshot, &master).unwrap();
        assert_eq!(revoked.state(), InvitationState::Revoked);
        assert!(f.accept(&revoked).is_err());
    }

    #[test]
    fn crossed_ship_revised_policy_or_revised_issuer_denied() {
        let f = Fixture::new();
        let invite = f.issue();
        let g = Fixture::new();
        let revised_policy = ShipMemberships::validate(f.master.ship_id, 2, vec![f.master.clone()]).unwrap();
        let mut changed = f.master.clone();
        changed.revision = 2;
        let revised_issuer = ShipMemberships::validate(f.master.ship_id, 1, vec![changed]).unwrap();
        for snapshot in [&g.snapshot, &revised_policy, &revised_issuer] {
            assert!(invite.propose_accept(snapshot, f.request.recipient, &f.secret, 15).is_err());
        }
    }

    #[test]
    fn issue_denies_nonmaster_duplicate_ids_existing_user_and_bad_ttl() {
        let f = Fixture::new();
        let master = f.snapshot.select(f.master.user_id).unwrap();
        let crew = f.snapshot.select(f.crew.user_id).unwrap();
        assert!(HumanInvitation::issue(&f.snapshot, &crew, f.request, &f.secret).is_err());
        let mut ai_master = f.master.clone();
        ai_master.pilot_kind = PilotKind::AiAgent;
        let ai_snapshot = ShipMemberships::validate(f.master.ship_id, 1, vec![ai_master]).unwrap();
        let ai_ctx = ai_snapshot.select(f.master.user_id).unwrap();
        assert!(HumanInvitation::issue(&ai_snapshot, &ai_ctx, f.request, &f.secret).is_err());
        for request in [
            InvitationRequest { id: f.request.membership, ..f.request },
            InvitationRequest { recipient: f.crew.user_id, ..f.request },
            InvitationRequest { membership: f.crew.id, ..f.request },
            InvitationRequest { expires: f.request.issued + MAX_INVITATION_TTL + 1, ..f.request },
        ] {
            assert!(HumanInvitation::issue(&f.snapshot, &master, request, &f.secret).is_err());
        }
    }

    #[test]
    fn pending_projection_excludes_stale_or_unusable_metadata() {
        let f = Fixture::new();
        let invite = f.issue();
        let master = f.snapshot.select(f.master.user_id).unwrap();
        assert!(invite.pending_for_master(&f.snapshot, &master, 15));
        assert!(!invite.pending_for_master(&f.snapshot, &master, 20));
        let (consumed, member) = f.accept(&invite).unwrap();
        assert!(!consumed.pending_for_master(&f.snapshot, &master, 15));
        let occupied = ShipMemberships::validate(
            f.master.ship_id, 1, vec![f.master.clone(), member],
        ).unwrap();
        let master_occupied = occupied.select(f.master.user_id).unwrap();
        assert!(!invite.pending_for_master(&occupied, &master_occupied, 15));
        let mut changed = f.master.clone();
        changed.revision = 2;
        let stale = ShipMemberships::validate(f.master.ship_id, 1, vec![changed]).unwrap();
        let current = stale.select(f.master.user_id).unwrap();
        assert!(!invite.pending_for_master(&stale, &current, 15));
    }

    #[test]
    fn durable_representation_is_hash_only_and_revalidates_on_restore() {
        let f = Fixture::new();
        let invite = f.issue();
        let mut value = serde_json::to_value(&invite).unwrap();
        assert_eq!(value.get("digest").unwrap(), &serde_json::json!(scoped_hash(
            f.request.id, f.master.ship_id, f.request.recipient, &f.secret,
        )));
        assert!(value.get("secret").is_none());
        let recovered: HumanInvitation = serde_json::from_value(value.clone()).unwrap();
        assert!(f.accept(&recovered).is_ok());
        value["revision"] = serde_json::json!(2);
        let invalid: HumanInvitation = serde_json::from_value(value).unwrap();
        assert!(f.accept(&invalid).is_err());
    }
}
