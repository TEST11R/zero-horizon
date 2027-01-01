//! Ship subscription plans, cloud storage & inventory quotas, and executor tier entitlements.
pub use crate::zero_app_client::{Lvl4StorageConfig, MembershipLevel, MembershipType, ServerSlotLimit};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const GIB: u64 = 1024 * 1024 * 1024;

/// Allowed file copy/move and heavy-job execution mode for a Ship.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutorMode {
    /// Default: direct IP 1 -> IP 2 / local device execution with zero backend relay.
    LocalDirect,
    /// Paid Level 3: Arcum Horizon leased backend server executors (offline/resumable transfers).
    Level3BackendExecutor,
}

impl ExecutorMode {
    pub fn allows(self, requested: ExecutorMode) -> bool {
        match self {
            ExecutorMode::LocalDirect => requested == ExecutorMode::LocalDirect,
            ExecutorMode::Level3BackendExecutor => true,
        }
    }
}

/// Extensible subscription tier presets for Terminal V4 Ships.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanTier {
    /// 0 GB cloud storage, 5 inventory items, local/direct executor only.
    BaseLocal,
    /// 10 GB cloud storage, 10 inventory items, local/direct executor.
    Standard10G,
    /// 50 GB cloud storage, 50 inventory items, Level 3 backend server executors.
    Level3Pro50G,
}

impl PlanTier {
    pub fn default_entitlements(self, ship_id: Uuid, updated_at: u64) -> ShipEntitlements {
        match self {
            PlanTier::BaseLocal => ShipEntitlements {
                ship_id,
                plan_tier: self,
                membership_level: Some(self.to_membership_level()),
                cloud_storage_quota_bytes: 0,
                cloud_storage_used_bytes: 0,
                inventory_limit: 5,
                inventory_used: 0,
                executor_mode_allowed: ExecutorMode::LocalDirect,
                connector_request_limit_monthly: 1_000,
                ai_token_limit_monthly: 100_000,
                updated_at,
            },
            PlanTier::Standard10G => ShipEntitlements {
                ship_id,
                plan_tier: self,
                membership_level: Some(self.to_membership_level()),
                cloud_storage_quota_bytes: 10 * GIB,
                cloud_storage_used_bytes: 0,
                inventory_limit: 10,
                inventory_used: 0,
                executor_mode_allowed: ExecutorMode::LocalDirect,
                connector_request_limit_monthly: 25_000,
                ai_token_limit_monthly: 2_000_000,
                updated_at,
            },
            PlanTier::Level3Pro50G => ShipEntitlements {
                ship_id,
                plan_tier: self,
                membership_level: Some(self.to_membership_level()),
                cloud_storage_quota_bytes: 50 * GIB,
                cloud_storage_used_bytes: 0,
                inventory_limit: 50,
                inventory_used: 0,
                executor_mode_allowed: ExecutorMode::Level3BackendExecutor,
                connector_request_limit_monthly: 250_000,
                ai_token_limit_monthly: 25_000_000,
                updated_at,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntitlementError {
    StorageQuotaExceeded,
    InventoryLimitExceeded,
    ExecutorModeNotAllowed,
    InvalidEntitlement,
    ShipCreationNotAllowed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShipEntitlements {
    pub ship_id: Uuid,
    pub plan_tier: PlanTier,
    /// Account-level membership level (Owner decision 2026-12-31). Optional for backward-compatible reads of legacy rows.
    #[serde(default)]
    pub membership_level: Option<MembershipLevel>,
    pub cloud_storage_quota_bytes: u64,
    pub cloud_storage_used_bytes: u64,
    pub inventory_limit: u32,
    pub inventory_used: u32,
    pub executor_mode_allowed: ExecutorMode,
    pub connector_request_limit_monthly: u64,
    pub ai_token_limit_monthly: u64,
    pub updated_at: u64,
}

impl ShipEntitlements {
    // Copy only: never rebuild an existing Ship from account defaults.
    pub fn annotated_legacy_copy(&self) -> Result<Self, EntitlementError> {
        self.validate()?;
        let level = self.plan_tier.to_membership_level();
        if self.membership_level.is_some_and(|old| old != level) {
            return Err(EntitlementError::InvalidEntitlement);
        }
        let mut copy = self.clone();
        copy.membership_level = Some(level);
        Ok(copy)
    }

    pub fn validate(&self) -> Result<(), EntitlementError> {
        if self.ship_id.is_nil() || self.updated_at == 0 {
            return Err(EntitlementError::InvalidEntitlement);
        }
        Ok(())
    }

    pub fn check_storage_allowance(&self, additional_bytes: u64) -> Result<(), EntitlementError> {
        if additional_bytes == 0 {
            return Ok(());
        }
        let next = self
            .cloud_storage_used_bytes
            .checked_add(additional_bytes)
            .ok_or(EntitlementError::StorageQuotaExceeded)?;
        if next > self.cloud_storage_quota_bytes {
            return Err(EntitlementError::StorageQuotaExceeded);
        }
        Ok(())
    }

    pub fn check_inventory_allowance(&self, additional_items: u32) -> Result<(), EntitlementError> {
        if additional_items == 0 {
            return Ok(());
        }
        let next = self
            .inventory_used
            .checked_add(additional_items)
            .ok_or(EntitlementError::InventoryLimitExceeded)?;
        if next > self.inventory_limit {
            return Err(EntitlementError::InventoryLimitExceeded);
        }
        Ok(())
    }

    pub fn check_executor_mode(&self, requested: ExecutorMode) -> Result<(), EntitlementError> {
        if self.executor_mode_allowed.allows(requested) {
            Ok(())
        } else {
            Err(EntitlementError::ExecutorModeNotAllowed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_local_tier_enforces_zero_storage_inventory_and_local_executor() {
        let mut e = PlanTier::BaseLocal.default_entitlements(Uuid::new_v4(), 1_700_000_000);
        assert_eq!(e.cloud_storage_quota_bytes, 0);
        assert_eq!(e.inventory_limit, 5);
        assert_eq!(e.executor_mode_allowed, ExecutorMode::LocalDirect);

        // 0-byte (text) allowed; any cloud upload rejected on 0 GB tier.
        assert_eq!(e.check_storage_allowance(0), Ok(()));
        assert_eq!(
            e.check_storage_allowance(1),
            Err(EntitlementError::StorageQuotaExceeded)
        );

        // Inventory allowance enforces cap.
        e.inventory_used = 5;
        assert_eq!(e.check_inventory_allowance(0), Ok(()));
        assert_eq!(
            e.check_inventory_allowance(1),
            Err(EntitlementError::InventoryLimitExceeded)
        );

        // Executor mode denies Level 3 backend workers.
        assert_eq!(e.check_executor_mode(ExecutorMode::LocalDirect), Ok(()));
        assert_eq!(
            e.check_executor_mode(ExecutorMode::Level3BackendExecutor),
            Err(EntitlementError::ExecutorModeNotAllowed)
        );
    }

    #[test]
    fn standard_10g_tier_enforces_storage_inventory_and_denies_level3() {
        let mut e = PlanTier::Standard10G.default_entitlements(Uuid::new_v4(), 1_700_000_000);
        assert_eq!(e.cloud_storage_quota_bytes, 10 * GIB);
        assert_eq!(e.inventory_limit, 10);
        assert_eq!(e.executor_mode_allowed, ExecutorMode::LocalDirect);

        assert_eq!(e.check_storage_allowance(10 * GIB), Ok(()));
        assert_eq!(
            e.check_storage_allowance(10 * GIB + 1),
            Err(EntitlementError::StorageQuotaExceeded)
        );

        e.inventory_used = 9;
        assert_eq!(e.check_inventory_allowance(1), Ok(()));
        assert_eq!(
            e.check_inventory_allowance(2),
            Err(EntitlementError::InventoryLimitExceeded)
        );

        assert_eq!(e.check_executor_mode(ExecutorMode::LocalDirect), Ok(()));
        assert_eq!(
            e.check_executor_mode(ExecutorMode::Level3BackendExecutor),
            Err(EntitlementError::ExecutorModeNotAllowed)
        );
    }

    #[test]
    fn level3_pro_50g_tier_allows_50g_50_inventory_and_backend_executor() {
        let mut e = PlanTier::Level3Pro50G.default_entitlements(Uuid::new_v4(), 1_700_000_000);
        assert_eq!(e.cloud_storage_quota_bytes, 50 * GIB);
        assert_eq!(e.inventory_limit, 50);
        assert_eq!(e.executor_mode_allowed, ExecutorMode::Level3BackendExecutor);

        assert_eq!(e.check_storage_allowance(50 * GIB), Ok(()));
        assert_eq!(
            e.check_storage_allowance(50 * GIB + 1),
            Err(EntitlementError::StorageQuotaExceeded)
        );

        e.inventory_used = 50;
        assert_eq!(
            e.check_inventory_allowance(1),
            Err(EntitlementError::InventoryLimitExceeded)
        );

        assert_eq!(e.check_executor_mode(ExecutorMode::LocalDirect), Ok(()));
        assert_eq!(
            e.check_executor_mode(ExecutorMode::Level3BackendExecutor),
            Ok(())
        );
    }
}

impl PlanTier {
    /// Documented migration from legacy per-Ship `PlanTier` to account `MembershipLevel`
    /// (Owner decision 2026-12-31):
    /// - `BaseLocal` (legacy 5 servers, 0 GB) -> `Lvl2` for existing Ships so live Ships keep Ship ability
    ///   (`Lvl1` is Spectator with no Ship).
    /// - `Standard10G` (legacy 10 servers, 10 GB) -> `Lvl2` (up to 10 servers, 1 GB).
    /// - `Level3Pro50G` (legacy 50 servers, 50 GB) -> `Lvl3` (up to 50 servers, 10 GB).
    pub fn to_membership_level(self) -> MembershipLevel {
        match self {
            PlanTier::BaseLocal => MembershipLevel::Lvl2,
            PlanTier::Standard10G => MembershipLevel::Lvl2,
            PlanTier::Level3Pro50G => MembershipLevel::Lvl3,
        }
    }
}

impl ShipEntitlements {
    /// Build entitlements for a Ship from its Master's `MembershipLevel`.
    /// Refuses `Lvl1` (Spectator cannot own a Ship).
    pub fn from_membership_level(
        ship_id: Uuid,
        level: MembershipLevel,
        lvl4_cfg: Lvl4StorageConfig,
        updated_at: u64,
    ) -> Result<Self, EntitlementError> {
        if ship_id.is_nil() || updated_at == 0 {
            return Err(EntitlementError::InvalidEntitlement);
        }
        if !level.can_create_ship() {
            return Err(EntitlementError::ShipCreationNotAllowed);
        }
        let (plan_tier, inventory_limit, cloud_storage_quota_bytes, executor_mode_allowed, reqs, tokens) =
            match level {
                MembershipLevel::Lvl1 => return Err(EntitlementError::ShipCreationNotAllowed),
                MembershipLevel::Lvl2 => (
                    PlanTier::Standard10G,
                    10,
                    GIB,
                    ExecutorMode::LocalDirect,
                    25_000,
                    2_000_000,
                ),
                MembershipLevel::Lvl3 => (
                    PlanTier::Level3Pro50G,
                    50,
                    10 * GIB,
                    ExecutorMode::Level3BackendExecutor,
                    250_000,
                    25_000_000,
                ),
                MembershipLevel::Lvl4 => (
                    PlanTier::Level3Pro50G,
                    u32::MAX, // 100+ unbounded
                    lvl4_cfg.lvl4_storage_quota_bytes.unwrap_or(u64::MAX),
                    ExecutorMode::Level3BackendExecutor,
                    1_000_000,
                    100_000_000,
                ),
            };
        Ok(Self {
            ship_id,
            plan_tier,
            membership_level: Some(level),
            cloud_storage_quota_bytes,
            cloud_storage_used_bytes: 0,
            inventory_limit,
            inventory_used: 0,
            executor_mode_allowed,
            connector_request_limit_monthly: reqs,
            ai_token_limit_monthly: tokens,
            updated_at,
        })
    }

    /// Returns the effective `MembershipLevel`, migrating legacy rows without `membership_level`.
    pub fn effective_membership_level(&self) -> MembershipLevel {
        self.membership_level
            .unwrap_or_else(|| self.plan_tier.to_membership_level())
    }
}

#[cfg(test)]
mod membership_migration_tests {
    use super::*;

    #[test]
    fn legacy_json_rows_deserialize_and_migrate_cleanly() {
        let ship_id = Uuid::new_v4();
        let legacy_json = serde_json::json!({
            "ship_id": ship_id,
            "plan_tier": "base_local",
            "cloud_storage_quota_bytes": 0,
            "cloud_storage_used_bytes": 0,
            "inventory_limit": 5,
            "inventory_used": 1,
            "executor_mode_allowed": "local_direct",
            "connector_request_limit_monthly": 1000,
            "ai_token_limit_monthly": 100000,
            "updated_at": 1700000000
        });
        let parsed: ShipEntitlements = serde_json::from_value(legacy_json).expect("legacy row");
        assert_eq!(parsed.membership_level, None);
        assert_eq!(parsed.effective_membership_level(), MembershipLevel::Lvl2);
        assert_eq!(PlanTier::Standard10G.to_membership_level(), MembershipLevel::Lvl2);
        assert_eq!(PlanTier::Level3Pro50G.to_membership_level(), MembershipLevel::Lvl3);
    }

    #[test]
    fn from_membership_level_enforces_owner_decisions() {
        let ship_id = Uuid::new_v4();
        let cfg = Lvl4StorageConfig {
            lvl4_storage_quota_bytes: Some(200 * GIB),
        };
        assert_eq!(
            ShipEntitlements::from_membership_level(ship_id, MembershipLevel::Lvl1, cfg, 100),
            Err(EntitlementError::ShipCreationNotAllowed)
        );
        let l2 = ShipEntitlements::from_membership_level(ship_id, MembershipLevel::Lvl2, cfg, 100)
            .expect("lvl2");
        assert_eq!(l2.inventory_limit, 10);
        assert_eq!(l2.cloud_storage_quota_bytes, GIB);

        let l3 = ShipEntitlements::from_membership_level(ship_id, MembershipLevel::Lvl3, cfg, 100)
            .expect("lvl3");
        assert_eq!(l3.inventory_limit, 50);
        assert_eq!(l3.cloud_storage_quota_bytes, 10 * GIB);

        let l4 = ShipEntitlements::from_membership_level(ship_id, MembershipLevel::Lvl4, cfg, 100)
            .expect("lvl4");
        assert_eq!(l4.cloud_storage_quota_bytes, 200 * GIB);
        assert_eq!(l4.check_inventory_allowance(150), Ok(()));
    }
}

#[cfg(test)]
mod legacy_copy_tests {
    use super::*;

    #[test]
    fn annotations_never_shrink_or_expand_quota_or_reset_usage() {
        for (tier, level) in [
            (PlanTier::BaseLocal, MembershipLevel::Lvl2),
            (PlanTier::Standard10G, MembershipLevel::Lvl2),
            (PlanTier::Level3Pro50G, MembershipLevel::Lvl3),
        ] {
            let mut source = tier.default_entitlements(Uuid::new_v4(), 100);
            source.membership_level = None;
            source.cloud_storage_used_bytes = source.cloud_storage_quota_bytes;
            source.inventory_used = source.inventory_limit;
            source.connector_request_limit_monthly += 1;
            source.ai_token_limit_monthly += 1;
            let mut copy = source.annotated_legacy_copy().unwrap();
            assert_eq!(copy.membership_level, Some(level));
            assert_eq!(copy.annotated_legacy_copy().unwrap(), copy);
            copy.membership_level = None;
            assert_eq!(copy, source);
            copy.membership_level = Some(MembershipLevel::Lvl1);
            assert!(copy.annotated_legacy_copy().is_err());
        }
    }
}
