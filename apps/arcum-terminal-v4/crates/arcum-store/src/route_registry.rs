//! Offline trusted descriptor validation. This is not a credential store.
//! Physical RACK aliasing is rejected even when epoch, purpose or principal differ.
use crate::{
    mapper::{Protection, Purpose, RackRoute, ScopeKey, Visibility},
    StoreError,
};

pub struct RouteRegistry {
    routes: Vec<RackRoute>,
}
impl RouteRegistry {
    pub fn validate(routes: Vec<RackRoute>) -> Result<Self, StoreError> {
        Self::validate_inner(routes, false, false, false, false, false)
    }
    /// Explicit lab-only commercial routes; the default registry stays gated.
    pub fn validate_commercial_lab(routes: Vec<RackRoute>) -> Result<Self, StoreError> {
        Self::validate_inner(routes, true, false, false, false, false)
    }
    /// Explicit lab-only vault routes (Purpose::TenantCritical + Protection::Critical).
    pub fn validate_vault_lab(routes: Vec<RackRoute>) -> Result<Self, StoreError> {
        Self::validate_inner(routes, false, false, true, false, false)
    }
    /// Explicit lab-only radio routes (Purpose::Radio + Protection::Protected).
    /// Explicit lab-only Zero App Client accounts routes (Purpose::ZeroAppAccounts + Protection::Protected).
    pub fn validate_accounts_lab(routes: Vec<RackRoute>) -> Result<Self, StoreError> {
        Self::validate_inner(routes, false, false, false, false, true)
    }
    pub fn validate_radio_lab(routes: Vec<RackRoute>) -> Result<Self, StoreError> {
        Self::validate_inner(routes, false, false, false, true, false)
    }
    /// Explicit Bridge lab routes: TenantAuthority + optional ShipCommercial + optional TenantCritical (db-vault) + optional Radio (db-radio).
    pub fn validate_bridge_lab(routes: Vec<RackRoute>) -> Result<Self, StoreError> {
        Self::validate_inner(routes, true, false, true, true, false)
    }
    /// Explicit protected laboratory profiles for platform authority, evidence,
    /// case and audit RACKs. Default and commercial-only registries stay gated.
    pub fn validate_admin_lab(routes: Vec<RackRoute>) -> Result<Self, StoreError> {
        Self::validate_inner(routes, true, true, false, false, false)
    }
    /// Explicitly combine the account RACK with the existing Bridge descriptors.
    pub fn validate_bridge_accounts_lab(routes: Vec<RackRoute>) -> Result<Self, StoreError> {
        Self::validate_inner(routes, true, false, true, true, true)
    }
    /// Explicitly combine the account RACK with existing independent admin authority.
    pub fn validate_admin_accounts_lab(routes: Vec<RackRoute>) -> Result<Self, StoreError> {
        Self::validate_inner(routes, true, true, false, false, true)
    }
    fn validate_inner(
        routes: Vec<RackRoute>,
        commercial: bool,
        admin: bool,
        vault: bool,
        radio: bool,
        accounts: bool,
    ) -> Result<Self, StoreError> {
        if routes.is_empty() {
            return Err(StoreError::Denied);
        }
        for (i, r) in routes.iter().enumerate() {
            let is_vault = vault && r.scope.purpose == Purpose::TenantCritical;
            let is_radio = radio && r.scope.purpose == Purpose::Radio;
            let is_accounts = accounts && r.scope.purpose == Purpose::ZeroAppAccounts;
            let purpose_ok = r.scope.purpose == Purpose::TenantAuthority
                || is_vault
                || is_radio
                || is_accounts
                || (commercial
                    && matches!(
                        r.scope.purpose,
                        Purpose::ShipCommercial
                            | Purpose::ProviderCapacity
                            | Purpose::PlatformAccounting
                    ))
                || (admin
                    && matches!(
                        r.scope.purpose,
                        Purpose::Platform
                            | Purpose::PlatformVerification
                            | Purpose::PlatformCases
                            | Purpose::Audit
                    ));
            let protection_ok = if is_vault {
                r.protection == Protection::Critical
            } else {
                r.protection == Protection::Protected
            };
            // At the pinned engine only the tested registration route is admitted.
            if r.scope.tenant.is_nil()
                || r.scope.policy_revision == 0
                || !purpose_ok
                || r.visibility != Visibility::Private
                || !protection_ok
                || r.identity.building == [0; 16]
                || r.identity.flat == [0; 16]
                || r.identity.principal == [0; 16]
                || r.identity.epoch == 0
                || r.identity.policy_epoch == 0
            {
                return Err(StoreError::Denied);
            }
            for other in &routes[..i] {
                if r.scope.tenant == other.scope.tenant && r.scope.purpose == other.scope.purpose
                    || (r.identity.building == other.identity.building
                        && r.identity.flat == other.identity.flat)
                    || r.identity.principal == other.identity.principal
                {
                    return Err(StoreError::Conflict);
                }
            }
        }
        Ok(Self { routes })
    }
    pub fn resolve(&self, key: ScopeKey) -> Result<RackRoute, StoreError> {
        self.routes
            .iter()
            .copied()
            .find(|r| r.scope == key)
            .ok_or(StoreError::Denied)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapper::RackIdentity;
    use uuid::Uuid;
    fn route() -> RackRoute {
        RackRoute {
            scope: ScopeKey {
                tenant: Uuid::new_v4(),
                purpose: Purpose::TenantAuthority,
                policy_revision: 1,
            },
            visibility: Visibility::Private,
            protection: Protection::Protected,
            identity: RackIdentity {
                building: [1; 16],
                flat: *Uuid::new_v4().as_bytes(),
                principal: *Uuid::new_v4().as_bytes(),
                epoch: 1,
                policy_epoch: 1,
            },
        }
    }
    #[test]
    fn distinct_racks_resolve_exact_scope() {
        let a = route();
        let b = route();
        let r = RouteRegistry::validate(vec![a, b]).unwrap();
        assert_eq!(r.resolve(a.scope).unwrap(), a);
        let mut stale = a.scope;
        stale.policy_revision = 2;
        assert!(r.resolve(stale).is_err());
    }
    #[test]
    fn rack_principal_and_logical_aliases_rejected() {
        let a = route();
        let mut b = route();
        b.identity.flat = a.identity.flat;
        b.identity.epoch = 2;
        assert!(matches!(
            RouteRegistry::validate(vec![a, b]),
            Err(StoreError::Conflict)
        ));
        b = route();
        b.identity.principal = a.identity.principal;
        assert!(matches!(
            RouteRegistry::validate(vec![a, b]),
            Err(StoreError::Conflict)
        ));
        b = route();
        b.scope.tenant = a.scope.tenant;
        b.scope.policy_revision = 2;
        assert!(matches!(
            RouteRegistry::validate(vec![a, b]),
            Err(StoreError::Conflict)
        ));
    }
    #[test]
    fn unsupported_route_denied() {
        let a = route();
        for protection in [Protection::Standard, Protection::Critical] {
            assert!(RouteRegistry::validate(vec![RackRoute { protection, ..a }]).is_err());
        }
        assert!(RouteRegistry::validate(vec![RackRoute {
            visibility: Visibility::Shared,
            ..a
        }])
        .is_err());
    }

    #[cfg(not(feature = "native-grid"))]
    #[test]
    fn distinct_local_stores_register_together_without_collision() {
        let base = std::env::temp_dir().join(format!("route-reg-local-{}", Uuid::new_v4()));
        let ship_conn = libssdb::client::provision_local(
            &base.join("db-ship"),
            "ship",
            &[("ship-memberships", 6)],
        )
        .unwrap();
        let comm_conn = libssdb::client::provision_local(
            &base.join("db-commercial"),
            "commercial",
            &[("commercial-v1", 6)],
        )
        .unwrap();
        let admin_conn = libssdb::client::provision_local(
            &base.join("db-admin"),
            "admin",
            &[("commercial-v1", 6)],
        )
        .unwrap();
        let ship_id = Uuid::new_v4();
        let platform_id = Uuid::new_v4();
        let make_route = |conn: &std::path::Path, tenant: Uuid, purpose: Purpose| {
            let ep = libssdb::client::Endpoint::read(conn).unwrap();
            RackRoute {
                scope: ScopeKey {
                    tenant,
                    purpose,
                    policy_revision: 1,
                },
                visibility: Visibility::Private,
                protection: Protection::Protected,
                identity: RackIdentity::from_endpoint(&ep),
            }
        };
        let ship_route = make_route(&ship_conn, ship_id, Purpose::TenantAuthority);
        let comm_route = make_route(&comm_conn, ship_id, Purpose::ShipCommercial);
        let admin_route = make_route(&admin_conn, platform_id, Purpose::Platform);
        let reg = RouteRegistry::validate_admin_lab(vec![ship_route, comm_route, admin_route])
            .expect("distinct local stores must register without collision");
        assert_eq!(reg.resolve(ship_route.scope).unwrap(), ship_route);
        assert_eq!(reg.resolve(comm_route.scope).unwrap(), comm_route);
        assert_eq!(reg.resolve(admin_route.scope).unwrap(), admin_route);
        let _ = std::fs::remove_dir_all(&base);
    }
}
