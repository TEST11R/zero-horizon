//! Native Human invitation custody on the existing Ship authority table.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! No public route or session issuance. A trusted caller must authenticate the
//! recipient independently, supply trusted time, and hand over the new policy
//! scope after redemption. Unknown commits require current-scope reconciliation.
use super::{
    access::{NativeRows, Row, Stored, typed_row},
    *,
};
use arcum_domain::ship_invitation::{
    HumanInvitation, InvitationMetadata, InvitationRequest, InvitationState,
};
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
        self.0.commit(
            &snap,
            vec![],
            vec![invite_row(&record)?, intent_row(&intent)?],
        )?;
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
        self.0.commit(
            &snap,
            vec![(current.row, current.version, invite_row(&record)?)],
            vec![intent_row(&intent)?],
        )?;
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
        let new_scope = self.0.commit_human_admission(
            &snap,
            vec![(current.row, current.version, invite_row(&consumed)?)],
            vec![intent_row(&intent)?],
            member,
        )?;
        Ok(InvitationReceipt { new_scope, invitation: metadata, intent })
    }

    /// Immutable intent readback is Master-only under the current scope.
    /// It confirms a committed transition, never creates a new membership.
    pub fn reconcile(
        &self,
        actor: &ShipContext,
        request: Uuid,
    ) -> Result<Option<InvitationIntent>, StoreError> {
        let scope = self.0.0.scope;
        let snap = self.0.0.snapshot(scope)?;
        snap.domain.require_master(actor).map_err(|_| StoreError::Denied)?;
        if request.is_nil() {
            return Err(StoreError::Denied);
        }
        let row = self.0.read::<InvitationIntent>(
            &snap,
            &format!("@human-invite-intent/{request}"),
            &format!("@human-invite-intent/{}", scope.tenant),
            INTENT_KIND,
        )?;
        let found = if let Some((stored, rev, state)) = row {
            let intent = stored.value;
            let invitation = self.read_invite(&snap, intent.invitation)?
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
        self.0.recheck(&snap)?;
        Ok(found)
    }
}
