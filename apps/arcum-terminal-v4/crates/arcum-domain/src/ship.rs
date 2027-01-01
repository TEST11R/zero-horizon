//! MAP-006 target domain rules, not authentication or a persistent authority store.
//! Only trusted, complete, current Ship membership snapshots may be supplied.
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShipRole {
    #[serde(alias = "MASTER", alias = "master")]
    Master,
    #[serde(alias = "Pilot", alias = "PILOT", alias = "CREW", alias = "crew")]
    Crew,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PilotKind {
    #[default]
    #[serde(alias = "human", alias = "HUMAN")]
    Human,
    #[serde(alias = "ai_agent", alias = "AI_AGENT", alias = "Ai", alias = "AI")]
    AiAgent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShipMembership {
    pub id: Uuid,
    /// Account identity (mapped 1:1 with the legacy Pilot UUID).
    #[serde(alias = "account_id")]
    pub user_id: Uuid,
    pub ship_id: Uuid,
    pub role: ShipRole,
    #[serde(default)]
    pub pilot_kind: PilotKind,
    pub active: bool,
    pub revision: u64,
    /// Registrar account that invited or assigned this member (if Crew).
    #[serde(default)]
    pub assigned_by: Option<Uuid>,
    /// Whether the registrar was Human or AI.
    #[serde(default)]
    pub assigned_by_kind: Option<PilotKind>,
}

impl ShipMembership {
    /// Returns the Zero App Client `account_id` linked to this membership.
    pub fn account_id(&self) -> Uuid {
        self.user_id
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ShipError {
    #[error("invalid or incomplete Ship membership snapshot")]
    Invalid,
    #[error("Ship membership denied")]
    Denied,
    #[error("stale membership or policy revision")]
    Stale,
    #[error("operation is restricted to the primary Master")]
    MasterOnly,
}

/// Validated in-memory view of one Ship. Not a persistence layer.
/// Construct from a complete trusted snapshot, never from a request body.
#[derive(Debug)]
pub struct ShipMemberships {
    ship_id: Uuid,
    policy_revision: u64,
    members: Vec<ShipMembership>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShipContext {
    user_id: Uuid,
    ship_id: Uuid,
    membership_id: Uuid,
    membership_revision: u64,
    policy_revision: u64,
    role: ShipRole,
    pilot_kind: PilotKind,
}
impl ShipContext {
    pub fn user_id(&self) -> Uuid {
        self.user_id
    }
    pub fn membership_id(&self) -> Uuid {
        self.membership_id
    }
    pub fn membership_revision(&self) -> u64 {
        self.membership_revision
    }
    pub fn ship_id(&self) -> Uuid {
        self.ship_id
    }
    pub fn policy_revision(&self) -> u64 {
        self.policy_revision
    }
    pub fn role(&self) -> ShipRole {
        self.role
    }
    pub fn pilot_kind(&self) -> PilotKind {
        self.pilot_kind
    }
}
impl ShipMemberships {
    pub fn validate(
        ship_id: Uuid,
        policy_revision: u64,
        members: Vec<ShipMembership>,
    ) -> Result<Self, ShipError> {
        let mut ids = HashSet::new();
        let mut active_users = HashSet::new();
        let mut masters = 0;
        if ship_id.is_nil() || policy_revision == 0 {
            return Err(ShipError::Invalid);
        }
        for m in &members {
            if m.ship_id != ship_id
                || m.id.is_nil()
                || m.user_id.is_nil()
                || m.revision == 0
                || !ids.insert(m.id)
            {
                return Err(ShipError::Invalid);
            }
            if m.active {
                if !active_users.insert(m.user_id) {
                    return Err(ShipError::Invalid);
                }
                if m.role == ShipRole::Master {
                    masters += 1;
                }
            }
        }
        if masters != 1 {
            return Err(ShipError::Invalid);
        }
        Ok(Self {
            ship_id,
            policy_revision,
            members,
        })
    }
    /// Native admission must reject reuse of active or revoked membership IDs.
    pub(crate) fn contains_membership_id(&self, id: Uuid) -> bool {
        self.members.iter().any(|member| member.id == id)
    }
    /// Caller authentication is external. Membership does not imply resource grants.
    pub fn select(&self, authenticated_user: Uuid) -> Result<ShipContext, ShipError> {
        let m = self
            .members
            .iter()
            .find(|m| m.active && m.user_id == authenticated_user)
            .ok_or(ShipError::Denied)?;
        Ok(ShipContext {
            user_id: m.user_id,
            ship_id: self.ship_id,
            membership_id: m.id,
            membership_revision: m.revision,
            policy_revision: self.policy_revision,
            role: m.role,
            pilot_kind: m.pilot_kind,
        })
    }
    /// Recheck against the current trusted snapshot, including role and revision.
    pub fn revalidate(&self, context: &ShipContext) -> Result<(), ShipError> {
        if context.ship_id != self.ship_id {
            return Err(ShipError::Denied);
        }
        let current = self.select(context.user_id)?;
        if current != *context {
            return Err(ShipError::Stale);
        }
        Ok(())
    }
    pub fn require_master(&self, context: &ShipContext) -> Result<(), ShipError> {
        self.revalidate(context)?;
        if context.role != ShipRole::Master {
            return Err(ShipError::MasterOnly);
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn m(ship: Uuid, user: Uuid, role: ShipRole) -> ShipMembership {
        ShipMembership {
            id: Uuid::new_v4(),
            user_id: user,
            ship_id: ship,
            role,
            pilot_kind: PilotKind::Human,
            active: true,
            revision: 1,
            assigned_by: None,
            assigned_by_kind: None,
        }
    }
    #[test]
    fn one_user_master_twice_crew_elsewhere() {
        let u = Uuid::new_v4();
        let other = Uuid::new_v4();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let c = Uuid::new_v4();
        let sa = ShipMemberships::validate(a, 1, vec![m(a, u, ShipRole::Master)]).unwrap();
        let sb = ShipMemberships::validate(b, 1, vec![m(b, u, ShipRole::Master)]).unwrap();
        let sc = ShipMemberships::validate(
            c,
            1,
            vec![m(c, u, ShipRole::Crew), m(c, other, ShipRole::Master)],
        )
        .unwrap();
        assert!(sa.require_master(&sa.select(u).unwrap()).is_ok());
        assert!(sb.require_master(&sb.select(u).unwrap()).is_ok());
        assert_eq!(
            sc.require_master(&sc.select(u).unwrap()),
            Err(ShipError::MasterOnly)
        );
        assert_eq!(
            sc.revalidate(&sa.select(u).unwrap()),
            Err(ShipError::Denied)
        );
        assert_eq!(sa.select(other), Err(ShipError::Denied));
    }
    #[test]
    fn duplicate_master_membership_and_foreign_rows_denied() {
        let s = Uuid::new_v4();
        let u = Uuid::new_v4();
        let owner = m(s, u, ShipRole::Master);
        assert!(ShipMemberships::validate(s, 1, vec![]).is_err());
        assert!(ShipMemberships::validate(
            s,
            1,
            vec![owner.clone(), m(s, Uuid::new_v4(), ShipRole::Master)]
        )
        .is_err());
        assert!(
            ShipMemberships::validate(s, 1, vec![owner.clone(), m(s, u, ShipRole::Crew)]).is_err()
        );
        assert!(ShipMemberships::validate(s, 1, vec![owner.clone(), owner.clone()]).is_err());
        assert!(ShipMemberships::validate(
            s,
            1,
            vec![owner, m(Uuid::new_v4(), Uuid::new_v4(), ShipRole::Crew)]
        )
        .is_err());
    }
    #[test]
    fn stale_role_policy_revision_and_revocation_denied() {
        let s = Uuid::new_v4();
        let owner = m(s, Uuid::new_v4(), ShipRole::Master);
        let mut crew = m(s, Uuid::new_v4(), ShipRole::Crew);
        let old = ShipMemberships::validate(s, 1, vec![owner.clone(), crew.clone()]).unwrap();
        let ctx = old.select(crew.user_id).unwrap();
        let newer = ShipMemberships::validate(s, 2, vec![owner.clone(), crew.clone()]).unwrap();
        assert_eq!(newer.revalidate(&ctx), Err(ShipError::Stale));
        crew.revision += 1;
        let newer = ShipMemberships::validate(s, 1, vec![owner.clone(), crew.clone()]).unwrap();
        assert_eq!(newer.revalidate(&ctx), Err(ShipError::Stale));
        crew.active = false;
        let revoked = ShipMemberships::validate(s, 3, vec![owner, crew]).unwrap();
        assert_eq!(revoked.revalidate(&ctx), Err(ShipError::Denied));
    }
    #[test]
    fn legacy_pilot_role_deserializes_to_crew_and_pilot_kind_defaults_human() {
        let role_pilot: ShipRole = serde_json::from_str(r#""Pilot""#).unwrap();
        let role_upper: ShipRole = serde_json::from_str(r#""PILOT""#).unwrap();
        let role_crew: ShipRole = serde_json::from_str(r#""Crew""#).unwrap();
        assert_eq!(role_pilot, ShipRole::Crew);
        assert_eq!(role_upper, ShipRole::Crew);
        assert_eq!(role_crew, ShipRole::Crew);

        let raw = serde_json::json!({
            "id": Uuid::new_v4(),
            "user_id": Uuid::new_v4(),
            "ship_id": Uuid::new_v4(),
            "role": "Pilot",
            "active": true,
            "revision": 1
        });
        let legacy: ShipMembership = serde_json::from_value(raw).unwrap();
        assert_eq!(legacy.role, ShipRole::Crew);
        assert_eq!(legacy.pilot_kind, PilotKind::Human);

        let s = Uuid::new_v4();
        let master = m(s, Uuid::new_v4(), ShipRole::Master);
        let mut ai_crew = m(s, Uuid::new_v4(), ShipRole::Crew);
        ai_crew.pilot_kind = PilotKind::AiAgent;
        let snap = ShipMemberships::validate(s, 1, vec![master, ai_crew.clone()]).unwrap();
        let ctx = snap.select(ai_crew.user_id).unwrap();
        assert_eq!(ctx.role(), ShipRole::Crew);
        assert_eq!(ctx.pilot_kind(), PilotKind::AiAgent);
    }
}

/// Ship classification derived from server count (Owner decision 2026-12-31).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShipType {
    /// 1–24 servers
    WaterBoat,
    /// 25–49 servers
    OrbitalShip,
    /// 50–99 servers
    SpaceShip,
    /// 100+ servers
    Intergalactic,
}

/// Configuration for deriving `ShipType`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShipTypeConfig {
    /// TBD: Owner decision 2026-12-31 left open whether rented servers count toward ShipType.
    /// Defaults to `false` (owned-only).
    pub count_rented_servers: bool,
}

/// Derive a Ship's type from its owned and rented server counts.
/// Returns `None` when the effective server count is 0.
pub fn derive_ship_type(
    owned_servers: u32,
    rented_servers: u32,
    cfg: ShipTypeConfig,
) -> Option<ShipType> {
    let count = if cfg.count_rented_servers {
        owned_servers.saturating_add(rented_servers)
    } else {
        owned_servers
    };
    match count {
        0 => None,
        1..=24 => Some(ShipType::WaterBoat),
        25..=49 => Some(ShipType::OrbitalShip),
        50..=99 => Some(ShipType::SpaceShip),
        _ => Some(ShipType::Intergalactic),
    }
}

/// Persistent Ship record owned by a single Master account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShipRecord {
    pub ship_id: Uuid,
    pub name: String,
    pub owner_account_id: Uuid,
    #[serde(default = "default_true")]
    pub can_buy: bool,
    #[serde(default)]
    pub can_sell: bool,
    #[serde(default)]
    pub storefront_enabled: bool,
    #[serde(default = "default_true")]
    pub active: bool,
    #[serde(default)]
    pub provider: bool,
    #[serde(default)]
    pub owned_server_count: u32,
    #[serde(default)]
    pub rented_server_count: u32,
    pub created_at: u64,
    pub revision: u64,
}

fn default_true() -> bool {
    true
}

impl ShipRecord {
    pub fn new(
        ship_id: Uuid,
        name: &str,
        owner_account_id: Uuid,
        created_at: u64,
    ) -> Result<Self, ShipError> {
        let trimmed = name.trim().to_string();
        if ship_id.is_nil()
            || owner_account_id.is_nil()
            || trimmed.is_empty()
            || trimmed.len() > 80
            || created_at == 0
        {
            return Err(ShipError::Invalid);
        }
        Ok(Self {
            ship_id,
            name: trimmed,
            owner_account_id,
            can_buy: true,
            can_sell: false,
            storefront_enabled: false,
            active: true,
            provider: false,
            owned_server_count: 0,
            rented_server_count: 0,
            created_at,
            revision: 1,
        })
    }

    pub fn ship_type(&self, cfg: ShipTypeConfig) -> Option<ShipType> {
        derive_ship_type(self.owned_server_count, self.rented_server_count, cfg)
    }
}

/// Lifecycle state of a Crew invitation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationState {
    Pending,
    Accepted,
    Declined,
    Expired,
    Revoked,
}

/// Default invitation TTL: 7 days (TBD: owner has not fixed exact expiry duration).
pub const DEFAULT_INVITE_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// Exact existing membership revision, never a grant or a session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrewMemberPin {
    pub membership_id: Uuid,
    pub revision: u64,
}

/// Account RACK admission state for an issued invitation. The trusted store
/// records and revalidates these pins under its current allocator fence.
/// An older invitation without this state remains inspectable/revocable but
/// cannot be accepted into the account-first membership model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrewInviteFence {
    pub policy_revision: u64,
    pub registrar_account_revision: u64,
    pub registrar_membership: CrewMemberPin,
    pub recipient_account_revision: u64,
    pub recipient_membership: Option<CrewMemberPin>,
}

/// One-use, expiring Crew invitation issued by a Ship's Master (registrar) for an existing account.
/// Invitations always grant `ShipRole::Crew` — never a second Master.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrewInvitation {
    pub invitation_id: Uuid,
    pub ship_id: Uuid,
    pub invited_account_id: Uuid,
    pub invited_by_account_id: Uuid,
    pub registrar_kind: PilotKind,
    pub rank: ShipRole,
    pub state: InvitationState,
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub decided_at: Option<u64>,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<CrewInviteFence>,
}

impl CrewInvitation {
    pub fn issue(
        invitation_id: Uuid,
        ship_id: Uuid,
        invited_account_id: Uuid,
        invited_by_account_id: Uuid,
        registrar_kind: PilotKind,
        created_at: u64,
        expires_at: u64,
    ) -> Result<Self, ShipError> {
        if invitation_id.is_nil()
            || ship_id.is_nil()
            || invited_account_id.is_nil()
            || invited_by_account_id.is_nil()
            || invited_account_id == invited_by_account_id
            || created_at == 0
            || expires_at <= created_at
        {
            return Err(ShipError::Invalid);
        }
        Ok(Self {
            invitation_id,
            ship_id,
            invited_account_id,
            invited_by_account_id,
            registrar_kind,
            rank: ShipRole::Crew,
            state: InvitationState::Pending,
            created_at,
            expires_at,
            decided_at: None,
            revision: 1,
            admission: None,
        })
    }

    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    /// Accept the invitation once, before expiry, by the exact invited account.
    pub fn accept(&mut self, actor_account_id: Uuid, now: u64) -> Result<(), ShipError> {
        if actor_account_id != self.invited_account_id {
            return Err(ShipError::Denied);
        }
        if self.rank != ShipRole::Crew {
            return Err(ShipError::Invalid);
        }
        if self.state != InvitationState::Pending || now < self.created_at {
            return Err(ShipError::Stale);
        }
        let next = self.revision.checked_add(1).ok_or(ShipError::Invalid)?;
        if self.is_expired(now) {
            self.state = InvitationState::Expired;
            self.decided_at = Some(now);
            self.revision = next;
            return Err(ShipError::Stale);
        }
        self.state = InvitationState::Accepted;
        self.decided_at = Some(now);
        self.revision = next;
        Ok(())
    }

    /// Only the trusted account RACK, after current Master admission, may
    /// persist this transition. A terminal state is never reopened.
    pub fn revoke(&mut self, now: u64) -> Result<(), ShipError> {
        if self.rank != ShipRole::Crew
            || self.state != InvitationState::Pending
            || now < self.created_at
            || self.is_expired(now)
        {
            return Err(ShipError::Stale);
        }
        self.revision = self.revision.checked_add(1).ok_or(ShipError::Invalid)?;
        self.state = InvitationState::Revoked;
        self.decided_at = Some(now);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrewAuditAction {
    ShipCreated,
    InviteIssued,
    InviteAccepted,
    InviteRevoked,
    InviteExpired,
    CrewAssigned,
    CrewRevoked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrewAuditEvent {
    pub event_id: Uuid,
    pub ship_id: Uuid,
    pub action: CrewAuditAction,
    pub target_account_id: Uuid,
    pub registrar_account_id: Uuid,
    pub registrar_kind: PilotKind,
    pub occurred_at: u64,
    #[serde(default)]
    pub invitation_id: Option<Uuid>,
}

#[cfg(test)]
mod hierarchy_tests {
    use super::*;

    #[test]
    fn ship_type_thresholds_and_rented_flag() {
        let owned_only = ShipTypeConfig::default();
        assert!(!owned_only.count_rented_servers);
        assert_eq!(derive_ship_type(0, 10, owned_only), None);
        assert_eq!(derive_ship_type(1, 0, owned_only), Some(ShipType::WaterBoat));
        assert_eq!(derive_ship_type(24, 50, owned_only), Some(ShipType::WaterBoat));
        assert_eq!(derive_ship_type(25, 0, owned_only), Some(ShipType::OrbitalShip));
        assert_eq!(derive_ship_type(49, 0, owned_only), Some(ShipType::OrbitalShip));
        assert_eq!(derive_ship_type(50, 0, owned_only), Some(ShipType::SpaceShip));
        assert_eq!(derive_ship_type(99, 0, owned_only), Some(ShipType::SpaceShip));
        assert_eq!(derive_ship_type(100, 0, owned_only), Some(ShipType::Intergalactic));
        assert_eq!(derive_ship_type(250, 0, owned_only), Some(ShipType::Intergalactic));

        let with_rented = ShipTypeConfig { count_rented_servers: true };
        assert_eq!(derive_ship_type(10, 15, with_rented), Some(ShipType::OrbitalShip));
        assert_eq!(derive_ship_type(20, 80, with_rented), Some(ShipType::Intergalactic));
    }

    #[test]
    fn invite_one_use_expiry_and_actor_check() {
        let ship = Uuid::new_v4();
        let master = Uuid::new_v4();
        let invitee = Uuid::new_v4();
        let other = Uuid::new_v4();

        let mut inv = CrewInvitation::issue(
            Uuid::new_v4(),
            ship,
            invitee,
            master,
            PilotKind::AiAgent,
            1_000,
            2_000,
        )
        .expect("issue");
        assert_eq!(inv.rank, ShipRole::Crew);
        assert_eq!(inv.registrar_kind, PilotKind::AiAgent);

        // Wrong actor denied
        assert_eq!(inv.accept(other, 1_500), Err(ShipError::Denied));
        // Invitee accepts once
        assert_eq!(inv.accept(invitee, 1_500), Ok(()));
        assert_eq!(inv.state, InvitationState::Accepted);
        // Second accept refused (one-use)
        assert_eq!(inv.accept(invitee, 1_501), Err(ShipError::Stale));

        // Expired invite refused
        let mut exp = CrewInvitation::issue(
            Uuid::new_v4(),
            ship,
            invitee,
            master,
            PilotKind::Human,
            1_000,
            2_000,
        )
        .expect("issue");
        assert_eq!(exp.accept(invitee, 2_000), Err(ShipError::Stale));
        assert_eq!(exp.state, InvitationState::Expired);
    }
}
