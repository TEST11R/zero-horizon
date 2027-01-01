//! Native Human invitation custody on the existing Ship authority table.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! No public route or session issuance. A trusted caller must authenticate the
//! recipient independently, supply trusted time, and hand over the new policy
//! scope after redemption. Unknown commits require current-scope reconciliation.
use super::{
    access::{NativeRows, Row, Stored, typed_row},
    *,
};
use arcum_domain::{
    automation::ShipEvent,
    ship_invitation::{HumanInvitation, InvitationMetadata, InvitationRequest, InvitationState},
};
use serde_json::json;
use serde::{Deserialize, Serialize};

const INVITE_KIND: &str = "HUMAN_INVITE_V1";
const INTENT_KIND: &str = "HUMAN_INVITE_INTENT_V1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvitationAction {
    Issued,
    Revoked,
    Redeemed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationIntent {
    pub request: Uuid,
    pub invitation: Uuid,
    pub ship: Uuid,
    pub actor: Uuid,
    pub issuer: Uuid,
    pub recipient: Uuid,
    pub membership: Uuid,
    pub action: InvitationAction,
    pub committed_policy_revision: u64,
    pub recorded_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvitationReceipt {
    pub new_scope: ScopeKey,
    pub invitation: InvitationMetadata,
    pub intent: InvitationIntent,
}

#[derive(Clone)]
pub struct ShipInvitationStore(NativeRows);

fn state_text(state: InvitationState) -> &'static str {
    match state {
        InvitationState::Pending => "PENDING",
        InvitationState::Consumed => "CONSUMED",
        InvitationState::Revoked => "REVOKED",
    }
}

fn invite_row(record: &HumanInvitation) -> Result<Row, StoreError> {
    let m = record.metadata();
    if !record.valid_record() {
        return Err(StoreError::Decode);
    }
    typed_row(
        format!("@human-invite/{}", m.id),
        format!("@human-invite/{}", m.ship),
        INVITE_KIND,
        state_text(m.state),
        m.revision,
        record,
    )
}

fn intent_row(intent: &InvitationIntent) -> Result<Row, StoreError> {
    typed_row(
        format!("@human-invite-intent/{}", intent.request),
        format!("@human-invite-intent/{}", intent.ship),
        INTENT_KIND,
        "COMMITTED",
        1,
        intent,
    )
}

fn make_intent(
    m: InvitationMetadata,
    request: Uuid,
    action: InvitationAction,
    actor: Uuid,
    now: u64,
    policy_revision: u64,
) -> Result<InvitationIntent, StoreError> {
    if request.is_nil() || actor.is_nil() || now < m.issued {
        return Err(StoreError::Denied);
    }
    Ok(InvitationIntent {
        request,
        invitation: m.id,
        ship: m.ship,
        actor,
        issuer: m.issuer,
        recipient: m.recipient,
        membership: m.membership,
        action,
        committed_policy_revision: policy_revision,
        recorded_at: now,
    })
}

/// Append a bounded canonical Activity row in the same Commit as the durable
/// immutable intent. Event payload is metadata only, never the scoped hash.
fn append_activity(
    reader: &ShipAuthorityReader,
    snap: &Snapshot,
    master: &ShipContext,
    intent: &InvitationIntent,
    updates: &mut Vec<(u64, u64, Row)>,
    inserts: &mut Vec<Row>,
) -> Result<(), StoreError> {
    let (topic, summary) = match intent.action {
        InvitationAction::Issued => ("pilot.invitation_issued", "Master issued a Human Pilot invitation"),
        InvitationAction::Revoked => ("pilot.invitation_revoked", "Master revoked a Human Pilot invitation"),
        InvitationAction::Redeemed => ("pilot.invitation_redeemed", "Human Pilot joined as Crew"),
    };
    let event = ShipEvent {
        id: intent.request,
        ship_id: intent.ship,
        topic: topic.into(),
        actor_pilot_id: intent.actor,
        actor_kind: PilotKind::Human,
        authorized_by_master_id: Some(intent.issuer),
        summary: summary.into(),
        payload_json: json!({
            "invitation_id": intent.invitation,
            "recipient_id": intent.recipient,
            "membership_id": intent.membership,
            "policy_revision": intent.committed_policy_revision,
        }),
        created_at: intent.recorded_at,
    };
    let (reuse, row) = super::automation::prepare_master_event(reader, snap, master, &event)?;
    if let Some((address, revision)) = reuse {
        updates.push((address, revision, row));
    } else {
        inserts.push(row);
    }
    Ok(())
}

impl ShipInvitationStore {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(NativeRows(ShipAuthorityReader::open(
            registry, scope, connection,
        )?)))
    }

    fn read_invite(
        &self,
        snap: &Snapshot,
        id: Uuid,
    ) -> Result<Option<Stored<HumanInvitation>>, StoreError> {
        if id.is_nil() {
            return Err(StoreError::Denied);
        }
        let scope = self.0.0.scope;
        let Some((stored, rev, state)) = self.0.read::<HumanInvitation>(
            snap,
            &format!("@human-invite/{id}"),
            &format!("@human-invite/{}", scope.tenant),
            INVITE_KIND,
        )? else {
            return Ok(None);
        };
        let m = stored.value.metadata();
        if !stored.value.valid_record()
            || m.id != id
            || m.ship != scope.tenant
            || m.policy_revision > scope.policy_revision
            || rev != m.revision
            || state != state_text(m.state)
        {
            return Err(StoreError::Decode);
        }
        Ok(Some(stored))
    }

    /// Issue from exact current Master; persist only a scoped hash. The
    /// invitation ID doubles as the immutable issuance request identifier.
    pub fn issue(
        &self,
        actor: &ShipContext,
        request: InvitationRequest,
        secret: &[u8; 32],
    ) -> Result<InvitationMetadata, StoreError> {
        let scope = self.0.0.scope;
        let snap = self.0.0.snapshot(scope)?;
        let record = HumanInvitation::issue(&snap.domain, actor, request, secret)
            .map_err(|_| StoreError::Denied)?;
        if self.read_invite(&snap, request.id)?.is_some() {
            return Err(StoreError::Conflict);
        }
        let metadata = record.metadata();
        let intent = make_intent(
            metadata,
            request.id,
            InvitationAction::Issued,
            actor.user_id(),
            request.issued,
            scope.policy_revision,
        )?;
        let mut updates = Vec::new();
        let mut inserts = vec![invite_row(&record)?, intent_row(&intent)?];
        append_activity(&self.0.0, &snap, actor, &intent, &mut updates, &mut inserts)?;
        self.0.commit(&snap, updates, inserts)?;
        Ok(metadata)
    }

    pub fn inspect(
        &self,
        actor: &ShipContext,
        id: Uuid,
    ) -> Result<Option<InvitationMetadata>, StoreError> {
        let snap = self.0.0.snapshot(self.0.0.scope)?;
        snap.domain.require_master(actor).map_err(|_| StoreError::Denied)?;
        let found = self.read_invite(&snap, id)?.map(|row| row.value.metadata());
        self.0.recheck(&snap)?;
        Ok(found)
    }

    pub fn revoke(
        &self,
        actor: &ShipContext,
        id: Uuid,
        request: Uuid,
        now: u64,
    ) -> Result<InvitationMetadata, StoreError> {
        let scope = self.0.0.scope;
        let snap = self.0.0.snapshot(scope)?;
        snap.domain.require_master(actor).map_err(|_| StoreError::Denied)?;
        let current = self.read_invite(&snap, id)?.ok_or(StoreError::Denied)?;
        let record = current.value.propose_revoke(&snap.domain, actor)
            .map_err(|_| StoreError::Denied)?;
        let metadata = record.metadata();
        let intent = make_intent(
            metadata,
            request,
            InvitationAction::Revoked,
            actor.user_id(),
            now,
            scope.policy_revision,
        )?;
        let mut updates = vec![(current.row, current.version, invite_row(&record)?)];
        let mut inserts = vec![intent_row(&intent)?];
        append_activity(&self.0.0, &snap, actor, &intent, &mut updates, &mut inserts)?;
        self.0.commit(&snap, updates, inserts)?;
        Ok(metadata)
    }

    /// The recipient UUID must come from independent trusted identity proof;
    /// this is not a public account login or token-issuance interface.
    pub fn redeem_authenticated(
        &self,
        id: Uuid,
        request: Uuid,
        authenticated_recipient: Uuid,
        secret: &[u8; 32],
        now: u64,
    ) -> Result<InvitationReceipt, StoreError> {
        let scope = self.0.0.scope;
        let snap = self.0.0.snapshot(scope)?;
        let current = self.read_invite(&snap, id)?.ok_or(StoreError::Denied)?;
        let (consumed, member) = current.value.propose_accept(
            &snap.domain,
            authenticated_recipient,
            secret,
            now,
        ).map_err(|_| StoreError::Denied)?;
        let metadata = consumed.metadata();
        let next_policy = scope.policy_revision.checked_add(1).ok_or(StoreError::Limit)?;
        let intent = make_intent(
            metadata,
            request,
            InvitationAction::Redeemed,
            authenticated_recipient,
            now,
            next_policy,
        )?;
        let mut updates = vec![(current.row, current.version, invite_row(&consumed)?)];
        let mut inserts = vec![intent_row(&intent)?];
        let master = snap.domain.select(metadata.issuer).map_err(|_| StoreError::Denied)?;
        append_activity(&self.0.0, &snap, &master, &intent, &mut updates, &mut inserts)?;
        let new_scope = self.0.commit_human_admission(&snap, updates, inserts, member)?;
        Ok(InvitationReceipt { new_scope, invitation: metadata, intent })
    }

    /// Immutable intent readback is Master-only under the current scope.
    /// It confirms a committed transition, never creates a new membership.
    pub fn reconcile(
        &self,
        actor: &ShipContext,
        request: Uuid,
    ) -> Result<Option<InvitationIntent>, StoreError> {
        let snap = self.0.0.snapshot(self.0.0.scope)?;
        snap.domain.require_master(actor).map_err(|_| StoreError::Denied)?;
        let found = self.read_intent(&snap, request)?;
        self.0.recheck(&snap)?;
        Ok(found)
    }

    fn read_intent(
        &self,
        snap: &Snapshot,
        request: Uuid,
    ) -> Result<Option<InvitationIntent>, StoreError> {
        let scope = self.0.0.scope;
        if request.is_nil() {
            return Err(StoreError::Denied);
        }
        let row = self.0.read::<InvitationIntent>(
            snap,
            &format!("@human-invite-intent/{request}"),
            &format!("@human-invite-intent/{}", scope.tenant),
            INTENT_KIND,
        )?;
        let found = if let Some((stored, rev, state)) = row {
            let intent = stored.value;
            let invitation = self.read_invite(snap, intent.invitation)?
                .ok_or(StoreError::Decode)?.value.metadata();
            let action_consistent = match intent.action {
                InvitationAction::Issued => intent.request == invitation.id
                    && intent.actor == invitation.issuer
                    && intent.committed_policy_revision == invitation.policy_revision
                    && intent.recorded_at == invitation.issued,
                InvitationAction::Revoked => invitation.state == InvitationState::Revoked
                    && intent.actor == invitation.issuer
                    && intent.committed_policy_revision == invitation.policy_revision,
                InvitationAction::Redeemed => invitation.state == InvitationState::Consumed
                    && intent.actor == invitation.recipient
                    && invitation.policy_revision.checked_add(1) == Some(intent.committed_policy_revision)
                    && intent.recorded_at < invitation.expires,
            };
            if rev != 1 || state != "COMMITTED" || !action_consistent
                || intent.request != request
                || intent.ship != scope.tenant
                || intent.issuer != invitation.issuer
                || intent.recipient != invitation.recipient
                || intent.membership != invitation.membership
                || intent.recorded_at < invitation.issued
                || intent.committed_policy_revision > scope.policy_revision
            {
                return Err(StoreError::Decode);
            }
            Some(intent)
        } else {
            None
        };
        Ok(found)
    }

    /// Confirm the exact committed redemption from the newly provisioned
    /// trusted scope. The old scope is not reactivated and a receipt is not
    /// itself an authentication credential. No session cookie is issued here.
    /// Trusted host composition must select the new route and reconcile all
    /// other grants and mounts before admitting new requests.
    pub fn confirm_handover(
        &self,
        current_master: &ShipContext,
        receipt: &InvitationReceipt,
    ) -> Result<ShipContext, StoreError> {
        let scope = self.0.0.scope;
        if scope != receipt.new_scope
            || receipt.intent.action != InvitationAction::Redeemed
            || receipt.invitation.state != InvitationState::Consumed
            || receipt.invitation.policy_revision.checked_add(1) != Some(scope.policy_revision)
        {
            return Err(StoreError::Denied);
        }
        let snap = self.0.0.snapshot(scope)?;
        snap.domain.require_master(current_master).map_err(|_| StoreError::Denied)?;
        if current_master.pilot_kind() != PilotKind::Human
            || self.read_intent(&snap, receipt.intent.request)? != Some(receipt.intent)
        {
            return Err(StoreError::Denied);
        }
        let stored = self.read_invite(&snap, receipt.invitation.id)?
            .ok_or(StoreError::Denied)?;
        if stored.value.metadata() != receipt.invitation
            || receipt.intent.invitation != receipt.invitation.id
        {
            return Err(StoreError::Denied);
        }
        let member = snap.domain.select(receipt.invitation.recipient).map_err(|_| StoreError::Denied)?;
        if member.membership_id() != receipt.invitation.membership
            || member.membership_revision() != 1
            || member.role() != ShipRole::Crew
            || member.pilot_kind() != PilotKind::Human
            || member.policy_revision() != scope.policy_revision
        {
            return Err(StoreError::Denied);
        }
        self.0.recheck(&snap)?;
        Ok(member)
    }
}

impl super::runtime_registry::ShipRuntimeRegistry {
    /// Authenticated Master issuance uses the same native rows and atomic
    /// audit/fence mutation as every other invitation operation.
    pub fn issue_human_invitation(
        &self,
        master: &ShipContext,
        request: InvitationRequest,
        secret: &[u8; 32],
    ) -> Result<InvitationMetadata, StoreError> {
        ShipInvitationStore(self.rows().clone()).issue(master, request, secret)
    }

    pub fn revoke_human_invitation(
        &self,
        master: &ShipContext,
        invitation: Uuid,
        request: Uuid,
        now: u64,
    ) -> Result<InvitationMetadata, StoreError> {
        ShipInvitationStore(self.rows().clone()).revoke(master, invitation, request, now)
    }

    /// The trusted caller supplies the independently authenticated Human
    /// recipient UUID, never a browser-supplied identity. The old registry
    /// is fenced after successful commitment; owner reconciliation remains
    /// required before a recipient can use the new scope.
    pub fn redeem_human_invitation(
        &self,
        expected_scope: ScopeKey,
        invitation: Uuid,
        request: Uuid,
        authenticated_recipient: Uuid,
        secret: &[u8; 32],
        now: u64,
    ) -> Result<InvitationReceipt, StoreError> {
        if expected_scope != self.reader().scope {
            return Err(StoreError::Denied);
        }
        ShipInvitationStore(self.rows().clone()).redeem_authenticated(
            invitation, request, authenticated_recipient, secret, now,
        )
    }

    /// Reconstruct a committed handover only from this registry's current
    /// native rows. Never accept a caller-supplied receipt or issue a session.
    pub fn confirmed_human_admission(
        &self,
        master: &ShipContext,
        invitation: Uuid,
        request: Uuid,
    ) -> Result<ShipContext, StoreError> {
        let store = ShipInvitationStore(self.rows().clone());
        let scope = self.reader().scope;
        let snap = self.reader().snapshot(scope)?;
        snap.domain.require_master(master).map_err(|_| StoreError::Denied)?;
        if master.pilot_kind() != PilotKind::Human || invitation.is_nil() || request.is_nil() {
            return Err(StoreError::Denied);
        }
        let intent = store.read_intent(&snap, request)?.ok_or(StoreError::Denied)?;
        if intent.action != InvitationAction::Redeemed
            || intent.invitation != invitation
            || intent.ship != master.ship_id()
            || intent.actor != intent.recipient
            || intent.committed_policy_revision != scope.policy_revision
        {
            return Err(StoreError::Denied);
        }
        let metadata = store.read_invite(&snap, invitation)?
            .ok_or(StoreError::Denied)?.value.metadata();
        store.0.recheck(&snap)?;
        store.confirm_handover(master, &InvitationReceipt {
            new_scope: scope,
            invitation: metadata,
            intent,
        })
    }
}

impl super::runtime_registry::ShipRuntimeRegistry {
    /// Recipient-side confirmation for an independently authenticated account.
    /// No invitation metadata or Master audit intent leaves this boundary.
    pub fn confirm_recipient_login(
        &self,
        user: Uuid,
        invitation: Uuid,
        request: Uuid,
        policy: u64,
    ) -> Result<(), StoreError> {
        let scope = self.reader().scope;
        if scope.policy_revision != policy || invitation.is_nil() || request.is_nil() {
            return Err(StoreError::Denied);
        }
        let snap = self.reader().snapshot(scope)?;
        let member = snap.domain.select(user).map_err(|_| StoreError::Denied)?;
        if member.role() != ShipRole::Crew
            || member.pilot_kind() != PilotKind::Human
            || member.membership_revision() != 1
            || member.policy_revision() != policy
        {
            return Err(StoreError::Denied);
        }
        // read_intent verifies the consumed invitation, issuer, recipient,
        // membership, original expiry and single policy transition.
        let intent = ShipInvitationStore(self.rows().clone())
            .read_intent(&snap, request)?
            .ok_or(StoreError::Denied)?;
        if intent.action != InvitationAction::Redeemed
            || intent.invitation != invitation
            || intent.actor != user
            || intent.recipient != user
            || intent.membership != member.membership_id()
            || intent.committed_policy_revision != policy
        {
            return Err(StoreError::Denied);
        }
        let issuer = snap.domain.select(intent.issuer).map_err(|_| StoreError::Denied)?;
        snap.domain.require_master(&issuer).map_err(|_| StoreError::Denied)?;
        if issuer.pilot_kind() != PilotKind::Human {
            return Err(StoreError::Denied);
        }
        self.rows().recheck(&snap)
    }
}

/// Human Master view. Only public membership and invitation metadata leave
/// the native snapshot. Never serialize the stored invitation record.
#[derive(Serialize)]
pub struct PilotDirectory {
    pub ship: Uuid,
    pub policy_revision: u64,
    pub fence: u64,
    pub pilots: Vec<ShipMembership>,
    /// Bounded metadata-only history. This list never authorizes a member.
    pub revoked: Vec<ShipMembership>,
    pub revoked_total: usize,
    pub pending: Vec<InvitationMetadata>,
}

impl super::runtime_registry::ShipRuntimeRegistry {
    pub fn pilot_directory(
        &self,
        master: &ShipContext,
        now: u64,
    ) -> Result<PilotDirectory, StoreError> {
        let scope = self.reader().scope;
        let snap = self.reader().snapshot(scope)?;
        snap.domain.require_master(master).map_err(|_| StoreError::Denied)?;
        if master.pilot_kind() != PilotKind::Human {
            return Err(StoreError::Denied);
        }
        let owner = format!("@human-invite/{}", scope.tenant);
        let rows = self.rows().list::<HumanInvitation>(&snap, &owner, INVITE_KIND)?;
        let mut seen = std::collections::HashSet::new();
        let mut pending = Vec::new();
        for (key, row, revision, state) in rows {
            let m = row.value.metadata();
            if !row.value.valid_record()
                || !seen.insert(m.id)
                || key != format!("@human-invite/{}", m.id)
                || m.ship != scope.tenant
                || m.policy_revision > scope.policy_revision
                || revision != m.revision
                || state != state_text(m.state)
            {
                return Err(StoreError::Decode);
            }
            if row.value.pending_for_master(&snap.domain, master, now) {
                if pending.len() == 128 {
                    return Err(StoreError::Limit);
                }
                pending.push(m);
            }
        }
        let mut pilots = Vec::new();
        let mut revoked = Vec::new();
        for row in &snap.members {
            if row.member.active {
                if pilots.len() == 256 {
                    return Err(StoreError::Limit);
                }
                pilots.push(row.member.clone());
            } else {
                // Keep only the first 256 by stable membership ID. The total
                // is explicit; no synthetic pagination or recency claim.
                revoked.push(&row.member);
            }
        }
        pilots.sort_by_key(|m| m.id);
        let revoked_total = revoked.len();
        revoked.sort_by_key(|m| m.id);
        let revoked = revoked.into_iter().take(256).cloned().collect();
        pending.sort_by_key(|m| m.id);
        self.rows().recheck(&snap)?;
        Ok(PilotDirectory {
            ship: scope.tenant,
            policy_revision: scope.policy_revision,
            fence: snap.fence_version,
            pilots,
            revoked,
            revoked_total,
            pending,
        })
    }
}
