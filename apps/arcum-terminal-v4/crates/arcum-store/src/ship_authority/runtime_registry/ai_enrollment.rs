//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Readback only. Independent identity enrollment and grant issuance must
//! already have happened. This cannot issue a session, invitation or permit.
use super::*;
use arcum_domain::common_authority::Grant;

/// Trusted provisioning expectations, never decoded from a Pilot request.
/// Initial enrollment is limited to exactly one resource inventory grant.
pub struct AiEnrollment {
    pub user: Uuid,
    pub membership: Uuid,
    pub membership_revision: u64,
    pub resource: Uuid,
    pub resource_revision: u64,
    pub grant: Grant,
}

impl AiEnrollment {
    fn matches(
        &self,
        master: &ShipContext,
        pilot: &ShipContext,
        current: &[Grant],
        now: u64,
    ) -> bool {
        let g = &self.grant;
        master.role() == ShipRole::Master
            && master.pilot_kind() == PilotKind::Human
            && pilot.ship_id() == master.ship_id()
            && pilot.policy_revision() == master.policy_revision()
            && pilot.role() == ShipRole::Crew
            && pilot.pilot_kind() == PilotKind::AiAgent
            && pilot.user_id() == self.user
            && pilot.membership_id() == self.membership
            && pilot.membership_revision() == self.membership_revision
            && self.user != self.membership
            && [master.user_id(), master.membership_id()]
                .iter()
                .all(|id| *id != self.user && *id != self.membership)
            && !self.resource.is_nil()
            && self.resource_revision != 0
            && !g.id.is_nil()
            && g.active
            && g.revision != 0
            && g.ship == pilot.ship_id()
            && g.policy_revision == pilot.policy_revision()
            && g.subject == Subject::Member(self.membership)
            && g.subject_revision == self.membership_revision
            && g.target == Target::Resource(self.resource)
            && g.capability == Capability::InventoryRead
            && now < g.expires
            && current == std::slice::from_ref(g)
    }
}

impl ShipRuntimeRegistry {
    /// Confirm durable membership, exact direct grant set and active resource
    /// at one authority fence. Success is observational, never a login.
    pub fn confirm_ai_enrollment(
        &self,
        master: &ShipContext,
        expected_fence: u64,
        catalog: &Catalog<'_>,
        expected: &AiEnrollment,
    ) -> Result<(), StoreError> {
        self.confirm_ai_enrollment_inner(master, expected_fence, catalog, expected, None)
    }

    /// Account-first readback uses the independently current Ship authority
    /// and existing exact native grant, then confirms matching Account RACK
    /// membership on both sides of the native readback. This is not
    /// cross-RACK admission, a grant writer, or a provisioned login.
    pub fn confirm_account_ai_enrollment(
        &self,
        accounts: &crate::account_store::AccountStore,
        master: &ShipContext,
        expected_fence: u64,
        catalog: &Catalog<'_>,
        expected: &AiEnrollment,
    ) -> Result<(), StoreError> {
        self.confirm_ai_enrollment_inner(master, expected_fence, catalog, expected, Some(accounts))
    }

    fn confirm_ai_enrollment_inner(
        &self,
        master: &ShipContext,
        expected_fence: u64,
        catalog: &Catalog<'_>,
        expected: &AiEnrollment,
        accounts: Option<&crate::account_store::AccountStore>,
    ) -> Result<(), StoreError> {
        let snap = self.snapshot(expected_fence)?;
        snap.domain
            .require_master(master)
            .map_err(|_| StoreError::Denied)?;
        let pilot = snap
            .domain
            .select(expected.user)
            .map_err(|_| StoreError::Denied)?;
        if let Some(accounts) = accounts {
            accounts.confirm_current_ai_crew(master, &pilot)?;
        }
        let now = resolution_time()?;
        let grants = self.0.own_grants_at(&snap, &pilot, now)?;
        if !expected.matches(master, &pilot, &grants, now)
            || !self.resources(&snap, catalog)?.iter().any(|row| {
                row.value.active
                    && row.value.record.id == expected.resource
                    && row.value.record.revision == expected.resource_revision
            })
        {
            return Err(StoreError::Denied);
        }
        self.rows().recheck(&snap)?;
        if let Some(accounts) = accounts {
            accounts.confirm_current_ai_crew(master, &pilot)?;
            self.rows().recheck(&snap)?;
        }
        let end = resolution_time()?;
        if end < now || end >= expected.grant.expires {
            return Err(StoreError::Denied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(kind: PilotKind) -> (ShipContext, ShipContext, AiEnrollment) {
        let ship = Uuid::new_v4();
        let user = Uuid::new_v4();
        let owner = Uuid::new_v4();
        let membership = Uuid::new_v4();
        let resource = Uuid::new_v4();
        let members = ShipMemberships::validate(
            ship,
            7,
            vec![
                ShipMembership {
                    id: Uuid::new_v4(),
                    user_id: owner,
                    ship_id: ship,
                    role: ShipRole::Master,
                    pilot_kind: PilotKind::Human,
                    active: true,
                    revision: 1,
                    assigned_by: None,
                    assigned_by_kind: None,
                },
                ShipMembership {
                    id: membership,
                    user_id: user,
                    ship_id: ship,
                    role: ShipRole::Crew,
                    pilot_kind: kind,
                    active: true,
                    revision: 2,
                    assigned_by: None,
                    assigned_by_kind: None,
                },
            ],
        )
        .unwrap();
        let grant = Grant {
            id: Uuid::new_v4(),
            ship,
            subject: Subject::Member(membership),
            subject_revision: 2,
            target: Target::Resource(resource),
            capability: Capability::InventoryRead,
            revision: 3,
            policy_revision: 7,
            expires: 100,
            active: true,
        };
        (
            members.select(owner).unwrap(),
            members.select(user).unwrap(),
            AiEnrollment {
                user,
                membership,
                membership_revision: 2,
                resource,
                resource_revision: 1,
                grant,
            },
        )
    }

    #[test]
    fn only_exact_current_ai_crew_and_one_grant() {
        let (m, p, e) = fixture(PilotKind::AiAgent);
        let one = std::slice::from_ref(&e.grant);
        assert!(e.matches(&m, &p, one, 99));
        assert!(!e.matches(&m, &p, one, 100));
        assert!(!e.matches(&p, &p, one, 99));
        assert!(!e.matches(&m, &p, &[], 99));
        assert!(!e.matches(&m, &p, &[e.grant.clone(), e.grant.clone()], 99));
        let mut stale = e.grant.clone();
        stale.revision -= 1;
        assert!(!e.matches(&m, &p, &[stale], 99));
        let (foreign, _, _) = fixture(PilotKind::AiAgent);
        assert!(!e.matches(&foreign, &p, one, 99));
        let (m, p, e) = fixture(PilotKind::Human);
        assert!(!e.matches(&m, &p, std::slice::from_ref(&e.grant), 99));
    }

    #[test]
    fn even_matching_provisioning_cannot_broaden_initial_access() {
        let (m, p, mut e) = fixture(PilotKind::AiAgent);
        let denied = |e: &AiEnrollment| {
            assert!(!e.matches(&m, &p, std::slice::from_ref(&e.grant), 99));
        };
        e.grant.target = Target::Ship;
        denied(&e);
        e.grant.target = Target::Resource(e.resource);
        e.grant.capability = Capability::FilesRead;
        denied(&e);
        e.grant.capability = Capability::InventoryRead;
        e.grant.subject_revision = 1;
        denied(&e);
        e.grant.subject_revision = 2;
        e.grant.policy_revision = 6;
        denied(&e);
        e.grant.policy_revision = 7;
        e.grant.active = false;
        denied(&e);
    }
}
