//! Shared Zero App Client account layer (platform-level, not Terminal-specific).
//!
//! Accounts exist independently of any Ship or client app (Terminal V4, SellXBuy, etc.).
//! An account with no active Ship memberships is a `Spectator`.

use crate::ship::ShipRole;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const GIB: u64 = 1024 * 1024 * 1024;
pub const PASSWORD_HASH_ALGO: &str = "pbkdf2-hmac-sha256-v1";
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 60_000;
pub const MIN_PBKDF2_ITERATIONS: u32 = 1_000;

/// Owner design: User Account Type is Human or AI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    #[serde(alias = "Human", alias = "HUMAN")]
    Human,
    #[serde(alias = "AI", alias = "Ai", alias = "ai_agent")]
    Ai,
}

/// Account lifecycle status. `Banned` is set by the Admin panel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    #[default]
    Active,
    Banned,
    Deleted,
}

/// How an account holds its membership level (Owner decision 2026-12-31).
/// TBD: billing mechanics for Subscription vs Purchases are an open owner decision.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipType {
    #[default]
    Subscription,
    Purchases,
}

/// Account-level membership levels replacing legacy BaseLocal / Standard10G / Level3Pro50G tiers
/// (Owner decision 2026-12-31).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipLevel {
    /// Basic Spectator: cannot create a Ship, 0 server slots, 0 cloud storage.
    #[default]
    #[serde(alias = "lvl_1", alias = "Lvl1", alias = "LVL1")]
    Lvl1,
    /// Up to 10 server slots, 1 GB cloud storage, can create a Ship.
    #[serde(alias = "lvl_2", alias = "Lvl2", alias = "LVL2")]
    Lvl2,
    /// Up to 50 server slots, 10 GB cloud storage, can create a Ship.
    #[serde(alias = "lvl_3", alias = "Lvl3", alias = "LVL3")]
    Lvl3,
    /// 100+ server slots (unbounded), cloud storage TBD (configurable).
    #[serde(alias = "lvl_4", alias = "Lvl4", alias = "LVL4")]
    Lvl4,
}

/// Configurable cloud storage quota for Lvl 4.
/// TBD: Owner decision 2026-12-31 left Lvl 4 cloud storage quota unset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lvl4StorageConfig {
    /// Storage quota in bytes for Lvl 4 accounts. `None` means TBD / uncapped until configured.
    pub lvl4_storage_quota_bytes: Option<u64>,
}

impl Default for Lvl4StorageConfig {
    fn default() -> Self {
        Self {
            // TBD: owner has not finalized Lvl 4 cloud storage quota; default 100 GiB configurable.
            lvl4_storage_quota_bytes: Some(100 * GIB),
        }
    }
}

/// Server slot limit derived from a MembershipLevel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerSlotLimit {
    Fixed(u32),
    /// 100+ server slots (Lvl 4).
    Unbounded { minimum: u32 },
}

impl ServerSlotLimit {
    pub fn allows(self, current_used: u32, additional: u32) -> bool {
        if additional == 0 {
            return true;
        }
        match self {
            ServerSlotLimit::Fixed(max) => current_used
                .checked_add(additional)
                .is_some_and(|next| next <= max),
            ServerSlotLimit::Unbounded { .. } => current_used.checked_add(additional).is_some(),
        }
    }

    pub fn numeric_cap(self) -> Option<u32> {
        match self {
            ServerSlotLimit::Fixed(max) => Some(max),
            ServerSlotLimit::Unbounded { .. } => None,
        }
    }
}

impl MembershipLevel {
    pub fn can_create_ship(self) -> bool {
        !matches!(self, MembershipLevel::Lvl1)
    }

    pub fn server_slot_limit(self) -> ServerSlotLimit {
        match self {
            MembershipLevel::Lvl1 => ServerSlotLimit::Fixed(0),
            MembershipLevel::Lvl2 => ServerSlotLimit::Fixed(10),
            MembershipLevel::Lvl3 => ServerSlotLimit::Fixed(50),
            MembershipLevel::Lvl4 => ServerSlotLimit::Unbounded { minimum: 100 },
        }
    }

    pub fn cloud_storage_quota_bytes(self, cfg: Lvl4StorageConfig) -> Option<u64> {
        match self {
            MembershipLevel::Lvl1 => Some(0),
            MembershipLevel::Lvl2 => Some(GIB),
            MembershipLevel::Lvl3 => Some(10 * GIB),
            MembershipLevel::Lvl4 => cfg.lvl4_storage_quota_bytes,
        }
    }
}

/// Derived account role from active Ship memberships.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountRole {
    Spectator,
    Crew,
    Master,
}

/// Derive an account's highest role from its active Ship memberships.
/// An account with no active Ship memberships is a `Spectator`.
pub fn derive_account_role(active_ship_roles: &[ShipRole]) -> AccountRole {
    if active_ship_roles.is_empty() {
        AccountRole::Spectator
    } else if active_ship_roles.contains(&ShipRole::Master) {
        AccountRole::Master
    } else {
        AccountRole::Crew
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum AccountError {
    #[error("invalid account field: {0}")]
    Invalid(&'static str),
    #[error("account is banned")]
    Banned,
    #[error("account is deleted")]
    Deleted,
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("membership level Lvl1 (Spectator) cannot create a Ship")]
    ShipCreationNotAllowed,
    #[error("server slot limit exceeded for membership level")]
    ServerSlotLimitExceeded,
}

/// Salted PBKDF2-HMAC-SHA256 password hash. Plaintext passwords are never stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordHash {
    pub algorithm: String,
    pub iterations: u32,
    pub salt_hex: String,
    pub hash_hex: String,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut o_key_pad = [0x5cu8; 64];
    let mut i_key_pad = [0x36u8; 64];
    for i in 0..64 {
        o_key_pad[i] ^= key_block[i];
        i_key_pad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_key_pad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_key_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    // PBKDF2 single block (INT(1)) -> 32-byte derived key.
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl PasswordHash {
    pub fn hash_password(password: &str) -> Result<Self, AccountError> {
        Self::hash_password_with_iterations(password, DEFAULT_PBKDF2_ITERATIONS)
    }

    pub fn hash_password_with_iterations(
        password: &str,
        iterations: u32,
    ) -> Result<Self, AccountError> {
        if password.len() < 8 || password.len() > 256 {
            return Err(AccountError::Invalid("password_length"));
        }
        if iterations < MIN_PBKDF2_ITERATIONS {
            return Err(AccountError::Invalid("iterations"));
        }
        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let derived = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations);
        Ok(Self {
            algorithm: PASSWORD_HASH_ALGO.to_string(),
            iterations,
            salt_hex: hex::encode(salt),
            hash_hex: hex::encode(derived),
        })
    }

    pub fn verify(&self, password: &str) -> bool {
        if self.algorithm != PASSWORD_HASH_ALGO || self.iterations < MIN_PBKDF2_ITERATIONS {
            return false;
        }
        let Ok(salt) = hex::decode(&self.salt_hex) else {
            return false;
        };
        let Ok(expected) = hex::decode(&self.hash_hex) else {
            return false;
        };
        if salt.len() < 16 || expected.len() != 32 {
            return false;
        }
        let actual = pbkdf2_hmac_sha256(password.as_bytes(), &salt, self.iterations);
        constant_time_eq(&actual, &expected)
    }

    pub fn validate(&self) -> Result<(), AccountError> {
        if self.algorithm != PASSWORD_HASH_ALGO
            || self.iterations < MIN_PBKDF2_ITERATIONS
            || hex::decode(&self.salt_hex).map(|s| s.len()).unwrap_or(0) < 16
            || hex::decode(&self.hash_hex).map(|h| h.len()).unwrap_or(0) != 32
        {
            return Err(AccountError::Invalid("credential"));
        }
        Ok(())
    }
}

/// Normalize and validate a login handle (3..=64 ASCII lowercase alphanumeric, `.`, `_`, `-`).
pub fn normalize_handle(raw: &str) -> Result<String, AccountError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() < 3
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(AccountError::Invalid("handle"));
    }
    Ok(trimmed)
}

// AI work, NOT RELEASE, not independently reviewed by a human specialist.
// Existing password objects retain their exact JSON shape. No default variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AccountCredential {
    Password(PasswordHash),
    Legacy(OperatorOnly),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperatorOnly {
    #[serde(rename = "legacy_operator_only_v1")]
    OperatorToken,
}

/// Shared Zero App Client Account entity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub account_id: Uuid,
    pub account_kind: AccountKind,
    pub handle: String,
    pub display_name: String,
    pub credential: AccountCredential,
    #[serde(default)]
    pub membership_type: MembershipType,
    #[serde(default)]
    pub membership_level: MembershipLevel,
    pub created_at: u64,
    #[serde(default)]
    pub status: AccountStatus,
    #[serde(default)]
    pub deleted_at: Option<u64>,
    #[serde(default)]
    pub ban_reason: Option<String>,
    #[serde(default)]
    pub banned_by: Option<Uuid>,
    #[serde(default)]
    pub banned_at: Option<u64>,
    pub revision: u64,
}

/// Safe public/API projection of an Account (never includes password hash or salt).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPublicView {
    pub account_id: Uuid,
    pub account_kind: AccountKind,
    pub handle: String,
    pub display_name: String,
    pub membership_type: MembershipType,
    pub membership_level: MembershipLevel,
    pub can_create_ship: bool,
    pub server_slot_limit: ServerSlotLimit,
    pub cloud_storage_quota_bytes: Option<u64>,
    pub status: AccountStatus,
    pub created_at: u64,
    pub revision: u64,
}

impl Account {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        account_id: Uuid,
        account_kind: AccountKind,
        handle: &str,
        display_name: &str,
        credential: PasswordHash,
        membership_type: MembershipType,
        membership_level: MembershipLevel,
        created_at: u64,
    ) -> Result<Self, AccountError> {
        let handle = normalize_handle(handle)?;
        let display_name = display_name.trim().to_string();
        if display_name.is_empty() || display_name.len() > 80 {
            return Err(AccountError::Invalid("display_name"));
        }
        let account = Self {
            account_id,
            account_kind,
            handle,
            display_name,
            credential: AccountCredential::Password(credential),
            membership_type,
            membership_level,
            created_at,
            status: AccountStatus::Active,
            deleted_at: None,
            ban_reason: None,
            banned_by: None,
            banned_at: None,
            revision: 1,
        };
        account.validate()?;
        Ok(account)
    }

    pub fn validate(&self) -> Result<(), AccountError> {
        if self.account_id.is_nil() {
            return Err(AccountError::Invalid("account_id"));
        }
        if normalize_handle(&self.handle)? != self.handle {
            return Err(AccountError::Invalid("handle"));
        }
        if self.display_name.trim().is_empty() || self.display_name.len() > 80 {
            return Err(AccountError::Invalid("display_name"));
        }
        if self.created_at == 0 || self.revision == 0 {
            return Err(AccountError::Invalid("timestamp_or_revision"));
        }
        if let AccountCredential::Password(hash) = &self.credential {
            hash.validate()?;
        }
        Ok(())
    }

    pub fn ensure_active(&self) -> Result<(), AccountError> {
        match self.status {
            AccountStatus::Active => Ok(()),
            AccountStatus::Banned => Err(AccountError::Banned),
            AccountStatus::Deleted => Err(AccountError::Deleted),
        }
    }

    pub fn verify_login(&self, password: &str) -> Result<(), AccountError> {
        self.ensure_active()?;
        let AccountCredential::Password(hash) = &self.credential else {
            return Err(AccountError::InvalidCredentials);
        };
        if !hash.verify(password) {
            return Err(AccountError::InvalidCredentials);
        }
        Ok(())
    }

    pub fn ensure_can_create_ship(&self) -> Result<(), AccountError> {
        self.ensure_active()?;
        if !self.membership_level.can_create_ship() {
            return Err(AccountError::ShipCreationNotAllowed);
        }
        Ok(())
    }

    pub fn check_server_slots(&self, current_used: u32, additional: u32) -> Result<(), AccountError> {
        self.ensure_active()?;
        if !self
            .membership_level
            .server_slot_limit()
            .allows(current_used, additional)
        {
            return Err(AccountError::ServerSlotLimitExceeded);
        }
        Ok(())
    }

    pub fn public_view(&self, lvl4_cfg: Lvl4StorageConfig) -> AccountPublicView {
        AccountPublicView {
            account_id: self.account_id,
            account_kind: self.account_kind,
            handle: self.handle.clone(),
            display_name: self.display_name.clone(),
            membership_type: self.membership_type,
            membership_level: self.membership_level,
            can_create_ship: self.membership_level.can_create_ship(),
            server_slot_limit: self.membership_level.server_slot_limit(),
            cloud_storage_quota_bytes: self.membership_level.cloud_storage_quota_bytes(lvl4_cfg),
            status: self.status,
            created_at: self.created_at,
            revision: self.revision,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_salted_and_verified() {
        let h1 = PasswordHash::hash_password_with_iterations("correct-horse-battery", 2_000)
            .expect("hash");
        let h2 = PasswordHash::hash_password_with_iterations("correct-horse-battery", 2_000)
            .expect("hash");
        assert_ne!(h1.salt_hex, h2.salt_hex);
        assert_ne!(h1.hash_hex, h2.hash_hex);
        assert!(h1.verify("correct-horse-battery"));
        assert!(!h1.verify("wrong-password"));
    }

    #[test]
    fn membership_levels_gate_ships_and_slots() {
        let cfg = Lvl4StorageConfig::default();
        assert!(!MembershipLevel::Lvl1.can_create_ship());
        assert_eq!(MembershipLevel::Lvl1.server_slot_limit(), ServerSlotLimit::Fixed(0));
        assert_eq!(MembershipLevel::Lvl1.cloud_storage_quota_bytes(cfg), Some(0));

        assert!(MembershipLevel::Lvl2.can_create_ship());
        assert_eq!(MembershipLevel::Lvl2.server_slot_limit(), ServerSlotLimit::Fixed(10));
        assert_eq!(MembershipLevel::Lvl2.cloud_storage_quota_bytes(cfg), Some(GIB));

        assert!(MembershipLevel::Lvl3.can_create_ship());
        assert_eq!(MembershipLevel::Lvl3.server_slot_limit(), ServerSlotLimit::Fixed(50));
        assert_eq!(MembershipLevel::Lvl3.cloud_storage_quota_bytes(cfg), Some(10 * GIB));

        assert!(MembershipLevel::Lvl4.can_create_ship());
        assert!(MembershipLevel::Lvl4.server_slot_limit().allows(100, 50));
        let custom_cfg = Lvl4StorageConfig {
            lvl4_storage_quota_bytes: Some(500 * GIB),
        };
        assert_eq!(
            MembershipLevel::Lvl4.cloud_storage_quota_bytes(custom_cfg),
            Some(500 * GIB)
        );
    }

    #[test]
    fn spectator_role_derived_when_no_ships_and_ban_blocks_login() {
        assert_eq!(derive_account_role(&[]), AccountRole::Spectator);
        assert_eq!(derive_account_role(&[ShipRole::Crew]), AccountRole::Crew);
        assert_eq!(
            derive_account_role(&[ShipRole::Crew, ShipRole::Master]),
            AccountRole::Master
        );

        let cred = PasswordHash::hash_password_with_iterations("super-secret-pass", 2_000)
            .expect("hash");
        let mut acc = Account::new(
            Uuid::new_v4(),
            AccountKind::Human,
            "Alice.Pilot",
            "Alice",
            cred,
            MembershipType::Subscription,
            MembershipLevel::Lvl1,
            1_700_000_000,
        )
        .expect("account");
        assert_eq!(acc.handle, "alice.pilot");
        assert!(acc.verify_login("super-secret-pass").is_ok());
        assert_eq!(
            acc.ensure_can_create_ship(),
            Err(AccountError::ShipCreationNotAllowed)
        );

        acc.status = AccountStatus::Banned;
        assert_eq!(
            acc.verify_login("super-secret-pass"),
            Err(AccountError::Banned)
        );
    }
}


// AI work, NOT RELEASE, not independently reviewed by a human specialist.
#[cfg(test)]
mod legacy_credential_tests {
    use super::*;

    #[test]
    fn password_encoding_remains_exact_and_operator_only_has_no_hash() {
        let hash = PasswordHash::hash_password("Synthetic-fixture-password").unwrap();
        let legacy_password_bytes = serde_json::to_vec(&hash).unwrap();
        let credential = AccountCredential::Password(hash.clone());
        assert_eq!(serde_json::to_vec(&credential).unwrap(), legacy_password_bytes);
        assert_eq!(serde_json::from_slice::<AccountCredential>(&legacy_password_bytes).unwrap(),credential);
        let operator = AccountCredential::Legacy(OperatorOnly::OperatorToken);
        assert_eq!(serde_json::to_value(&operator).unwrap(),"legacy_operator_only_v1");
        assert_eq!(serde_json::from_str::<AccountCredential>("\"legacy_operator_only_v1\"").unwrap(),operator);
        for invalid in ["null","{}", "\"unknown\""] {
            assert!(serde_json::from_str::<AccountCredential>(invalid).is_err());
        }
    }
}
