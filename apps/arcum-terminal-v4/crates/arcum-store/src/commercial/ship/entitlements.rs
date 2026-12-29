//! Ship subscription entitlements and usage counters persisted in db-commercial.
use super::*;
use arcum_domain::entitlements::{ExecutorMode, ShipEntitlements};
use arcum_domain::ship::ShipContext;

const KIND: &str = "ENTITLEMENTS";

impl ShipCommercial {
    fn entitlements_key(&self) -> String {
        format!("@entitlements/{}", self.0.scope.tenant)
    }

    fn entitlements_at(&self, f: &Fence) -> Result<Option<Record<ShipEntitlements>>, StoreError> {
        let key = self.entitlements_key();
        let Some(r) = self.0.get::<ShipEntitlements>(f, &key, KIND)? else {
            return Ok(None);
        };
        if r.rev == 0
            || r.value.ship_id != self.0.scope.tenant
            || r.value.validate().is_err()
        {
            return Err(StoreError::Decode);
        }
        Ok(Some(r))
    }

    /// Persist or update the Ship's entitlement record atomically under the commercial fence.
    pub fn put_entitlements(
        &self,
        entitlements: &ShipEntitlements,
    ) -> Result<ShipEntitlements, StoreError> {
        if entitlements.ship_id != self.0.scope.tenant || entitlements.validate().is_err() {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let key = self.entitlements_key();
        match self.entitlements_at(&f)? {
            Some(existing) => {
                let next_rev = existing.rev.checked_add(1).ok_or(StoreError::Limit)?;
                let row = Row::new(self.0.scope, key, KIND, entitlements, next_rev)?;
                self.0
                    .commit(&f, vec![(existing.row, existing.version, row)], vec![])?;
            }
            None => {
                let row = Row::new(self.0.scope, key, KIND, entitlements, 1)?;
                self.0.commit(&f, vec![], vec![row])?;
            }
        }
        Ok(entitlements.clone())
    }

    /// Read the Ship's entitlements from db-commercial without requiring a ShipContext
    /// (for startup migrations and authorized Admin views).
    pub fn get_entitlements(&self) -> Result<Option<ShipEntitlements>, StoreError> {
        let f = self.0.fence()?;
        let rec = self.entitlements_at(&f)?;
        self.0.check(&f)?;
        Ok(rec.map(|r| r.value))
    }

    /// Read the Ship's entitlements for an authenticated Ship member.
    pub fn read_entitlements(&self, ctx: &ShipContext) -> Result<ShipEntitlements, StoreError> {
        if ctx.ship_id() != self.0.scope.tenant
            || ctx.policy_revision() != self.0.scope.policy_revision
        {
            return Err(StoreError::Denied);
        }
        self.get_entitlements()?.ok_or(StoreError::Missing)
    }

    /// Check whether enrolling `additional_items` fits within the Ship's inventory limit.
    pub fn check_inventory_allowance(
        &self,
        additional_items: u32,
    ) -> Result<ShipEntitlements, StoreError> {
        let e = self.get_entitlements()?.ok_or(StoreError::Missing)?;
        e.check_inventory_allowance(additional_items)
            .map_err(|_| StoreError::Denied)?;
        Ok(e)
    }

    /// Check whether storing `additional_bytes` fits within the Ship's cloud storage quota.
    pub fn check_storage_allowance(
        &self,
        additional_bytes: u64,
    ) -> Result<ShipEntitlements, StoreError> {
        let e = self.get_entitlements()?.ok_or(StoreError::Missing)?;
        e.check_storage_allowance(additional_bytes)
            .map_err(|_| StoreError::Denied)?;
        Ok(e)
    }

    /// Check whether the Ship's plan allows the requested executor mode.
    pub fn check_executor_mode(
        &self,
        requested: ExecutorMode,
    ) -> Result<ShipEntitlements, StoreError> {
        let e = self.get_entitlements()?.ok_or(StoreError::Missing)?;
        e.check_executor_mode(requested)
            .map_err(|_| StoreError::Denied)?;
        Ok(e)
    }

    /// Atomically synchronize `inventory_used` to an observed count from db-ship.
    pub fn set_inventory_used(
        &self,
        inventory_used: u32,
        now: u64,
    ) -> Result<ShipEntitlements, StoreError> {
        if now == 0 {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let existing = self.entitlements_at(&f)?.ok_or(StoreError::Missing)?;
        let mut updated = existing.value;
        updated.inventory_used = inventory_used;
        updated.updated_at = now;
        let next_rev = existing.rev.checked_add(1).ok_or(StoreError::Limit)?;
        let row = Row::new(
            self.0.scope,
            self.entitlements_key(),
            KIND,
            &updated,
            next_rev,
        )?;
        self.0
            .commit(&f, vec![(existing.row, existing.version, row)], vec![])?;
        Ok(updated)
    }

    /// Atomically adjust `cloud_storage_used_bytes`, enforcing quota on positive deltas.
    pub fn record_storage_delta(
        &self,
        delta_bytes: i64,
        now: u64,
    ) -> Result<ShipEntitlements, StoreError> {
        if now == 0 {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let existing = self.entitlements_at(&f)?.ok_or(StoreError::Missing)?;
        let mut updated = existing.value;
        if delta_bytes >= 0 {
            let add = delta_bytes as u64;
            updated
                .check_storage_allowance(add)
                .map_err(|_| StoreError::Denied)?;
            updated.cloud_storage_used_bytes = updated
                .cloud_storage_used_bytes
                .checked_add(add)
                .ok_or(StoreError::Limit)?;
        } else {
            let sub = delta_bytes.unsigned_abs();
            updated.cloud_storage_used_bytes = updated.cloud_storage_used_bytes.saturating_sub(sub);
        }
        updated.updated_at = now;
        let next_rev = existing.rev.checked_add(1).ok_or(StoreError::Limit)?;
        let row = Row::new(
            self.0.scope,
            self.entitlements_key(),
            KIND,
            &updated,
            next_rev,
        )?;
        self.0
            .commit(&f, vec![(existing.row, existing.version, row)], vec![])?;
        Ok(updated)
    }

    /// Atomically adjust `inventory_used`, enforcing `inventory_limit` on positive deltas.
    pub fn record_inventory_delta(
        &self,
        delta_items: i32,
        now: u64,
    ) -> Result<ShipEntitlements, StoreError> {
        if now == 0 {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let existing = self.entitlements_at(&f)?.ok_or(StoreError::Missing)?;
        let mut updated = existing.value;
        if delta_items >= 0 {
            let add = delta_items as u32;
            updated
                .check_inventory_allowance(add)
                .map_err(|_| StoreError::Denied)?;
            updated.inventory_used = updated
                .inventory_used
                .checked_add(add)
                .ok_or(StoreError::Limit)?;
        } else {
            let sub = delta_items.unsigned_abs();
            updated.inventory_used = updated.inventory_used.saturating_sub(sub);
        }
        updated.updated_at = now;
        let next_rev = existing.rev.checked_add(1).ok_or(StoreError::Limit)?;
        let row = Row::new(
            self.0.scope,
            self.entitlements_key(),
            KIND,
            &updated,
            next_rev,
        )?;
        self.0
            .commit(&f, vec![(existing.row, existing.version, row)], vec![])?;
        Ok(updated)
    }
}

#[cfg(all(test, not(feature = "native-grid")))]
mod tests {
    use super::*;
    use crate::mapper::{Protection, Purpose, RackIdentity, RackRoute, ScopeKey, Visibility};
    use arcum_domain::entitlements::{ExecutorMode, PlanTier, GIB};

    fn open_temp_commercial() -> (std::path::PathBuf, Uuid, ShipCommercial) {
        let base = std::env::temp_dir().join(format!("comm-ent-{}", Uuid::new_v4()));
        let conn = libssdb::client::provision_local(
            &base.join("db-commercial"),
            "commercial",
            &[(TABLE, 6)],
        )
        .unwrap();
        let ep = libssdb::client::Endpoint::read(&conn).unwrap();
        let ship_id = Uuid::new_v4();
        let route = RackRoute {
            scope: ScopeKey {
                tenant: ship_id,
                purpose: Purpose::ShipCommercial,
                policy_revision: 1,
            },
            visibility: Visibility::Private,
            protection: Protection::Protected,
            identity: RackIdentity::from_endpoint(&ep),
        };
        let reg = RouteRegistry::validate_commercial_lab(vec![route]).unwrap();
        initialize_empty_lab_rack(&reg, route.scope, &conn, true).unwrap();
        let store = ShipCommercial::open(&reg, route.scope, &conn).unwrap();
        (base, ship_id, store)
    }

    #[test]
    fn commercial_store_persists_and_enforces_all_three_tiers() {
        let (base, ship_id, store) = open_temp_commercial();
        assert_eq!(store.get_entitlements().unwrap(), None);

        // 1. BaseLocal: 0 GB storage, 5 inventory, LocalDirect only.
        let base_tier = PlanTier::BaseLocal.default_entitlements(ship_id, 1_700_000_001);
        store.put_entitlements(&base_tier).unwrap();
        assert_eq!(store.get_entitlements().unwrap(), Some(base_tier));
        assert!(matches!(store.check_storage_allowance(1), Err(StoreError::Denied)));
        assert!(matches!(store.record_storage_delta(1024, 1_700_000_002), Err(StoreError::Denied)));
        assert!(matches!(store.check_executor_mode(ExecutorMode::Level3BackendExecutor), Err(StoreError::Denied)));
        assert!(store.check_executor_mode(ExecutorMode::LocalDirect).is_ok());

        // Fill inventory to cap (5) and verify 6th is rejected.
        store.set_inventory_used(5, 1_700_000_003).unwrap();
        assert!(matches!(store.check_inventory_allowance(1), Err(StoreError::Denied)));
        assert!(matches!(store.record_inventory_delta(1, 1_700_000_004), Err(StoreError::Denied)));

        // 2. Standard10G: 10 GB storage, 10 inventory, LocalDirect only.
        let mut std_tier = PlanTier::Standard10G.default_entitlements(ship_id, 1_700_000_005);
        std_tier.inventory_used = 5;
        store.put_entitlements(&std_tier).unwrap();
        assert!(store.check_inventory_allowance(5).is_ok());
        assert!(matches!(store.check_inventory_allowance(6), Err(StoreError::Denied)));
        let after_upload = store.record_storage_delta(4 * GIB as i64, 1_700_000_006).unwrap();
        assert_eq!(after_upload.cloud_storage_used_bytes, 4 * GIB);
        assert!(matches!(store.record_storage_delta(7 * GIB as i64, 1_700_000_007), Err(StoreError::Denied)));
        assert!(matches!(store.check_executor_mode(ExecutorMode::Level3BackendExecutor), Err(StoreError::Denied)));

        // 3. Level3Pro50G: 50 GB storage, 50 inventory, Level3BackendExecutor allowed.
        let mut pro_tier = PlanTier::Level3Pro50G.default_entitlements(ship_id, 1_700_000_008);
        pro_tier.cloud_storage_used_bytes = 4 * GIB;
        pro_tier.inventory_used = 5;
        store.put_entitlements(&pro_tier).unwrap();
        assert!(store.check_executor_mode(ExecutorMode::Level3BackendExecutor).is_ok());
        assert!(store.check_storage_allowance(46 * GIB).is_ok());
        assert!(matches!(store.check_storage_allowance(46 * GIB + 1), Err(StoreError::Denied)));
        let after_inv = store.record_inventory_delta(45, 1_700_000_009).unwrap();
        assert_eq!(after_inv.inventory_used, 50);
        assert!(matches!(store.check_inventory_allowance(1), Err(StoreError::Denied)));

        let _ = std::fs::remove_dir_all(&base);
    }
}
