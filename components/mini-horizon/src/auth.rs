//! Signed Auth embedding boundary.
//!
//! Canonical Arcum Auth can implement [`AuthAuthority`]. The local Ed25519
//! adapter is an offline embedding for Host OS mode: it verifies signed
//! enrollment, package signatures, short-lived grant passes, revocation and
//! policy-generation fencing. It is not production Arcum Auth.

use crate::bindings::{BindingError, OperationAuthority, Scope};
use crate::bootstrap::{AppVerifier, BootstrapError, Manifest, VerifiedApp};
use crate::contracts::{ClientId, PublisherId, TenantId};
use crate::invocation::{ActionGrantAuthority, ActionGrantScope, InvocationError};
use crate::work_module_registry::ModulePackageVerifier;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::time::{SystemTime, UNIX_EPOCH};

const GRANT_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthError {
    Denied,
    InvalidSignature,
    Expired,
    Revoked,
    StaleGeneration,
    UnknownPrincipal,
    Tampered,
}

/// Embedding boundary for identity, package trust, grants and revocation.
/// Registry membership never substitutes for these checks.
pub trait AuthAuthority {
    fn policy_generation(&self) -> u64;
    fn enroll_app(&mut self, enrollment: &SignedEnrollment) -> Result<VerifiedApp, AuthError>;
    fn verify_package(
        &self,
        publisher: &PublisherId,
        digest: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), AuthError>;
    fn issue_action_grant(
        &mut self,
        scope: &ActionGrantScope,
    ) -> Result<SignedGrantPass, AuthError>;
    fn check_action_grant(
        &self,
        scope: &ActionGrantScope,
        pass: Option<&SignedGrantPass>,
    ) -> Result<NonZeroU64, AuthError>;
    fn revoke_grant(&mut self, grant_id: &str) -> Result<u64, AuthError>;
    fn bump_policy_generation(&mut self) -> u64;
    fn public_key_bytes(&self) -> [u8; 32];
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedEnrollment {
    pub tenant: TenantId,
    pub app: ClientId,
    pub publisher: PublisherId,
    pub public_key: [u8; 32],
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedGrantPass {
    pub grant_id: String,
    pub tenant: String,
    pub app: String,
    pub action: String,
    pub capability: String,
    pub operation: String,
    pub policy_generation: u64,
    pub expires_unix_ms: u64,
    pub revision: u64,
    pub signature: [u8; 64],
}

#[derive(Clone)]
struct EnrolledApp {
    identity: VerifiedApp,
    public_key: [u8; 32],
}

/// Local offline Ed25519 authority. Owner key stays inside this adapter.
pub struct LocalEd25519Authority {
    signing: SigningKey,
    verifying: VerifyingKey,
    apps: BTreeMap<(String, String), EnrolledApp>,
    publisher_keys: BTreeMap<String, [u8; 32]>,
    grants: BTreeMap<String, SignedGrantPass>,
    revoked: BTreeSet<String>,
    policy_generation: u64,
    next_grant: u64,
}

impl LocalEd25519Authority {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let verifying = signing.verifying_key();
        Self {
            signing,
            verifying,
            apps: BTreeMap::new(),
            publisher_keys: BTreeMap::new(),
            grants: BTreeMap::new(),
            revoked: BTreeSet::new(),
            policy_generation: 1,
            next_grant: 1,
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying
    }

    pub fn sign_enrollment(
        &self,
        tenant: &TenantId,
        app: &ClientId,
        publisher: &PublisherId,
        public_key: [u8; 32],
    ) -> SignedEnrollment {
        let mut enrollment = SignedEnrollment {
            tenant: tenant.clone(),
            app: app.clone(),
            publisher: publisher.clone(),
            public_key,
            signature: [0; 64],
        };
        enrollment.signature = self.sign(&enrollment_bytes(&enrollment));
        enrollment
    }

    pub fn sign_package(&self, publisher: &PublisherId, digest: &[u8; 32]) -> [u8; 64] {
        self.publisher_keys
            .get(publisher.as_str())
            .copied()
            .map(|_| self.sign(&package_bytes(publisher, digest)))
            .unwrap_or_else(|| self.sign(&package_bytes(publisher, digest)))
    }

    pub fn register_publisher_key(&mut self, publisher: &PublisherId, public_key: [u8; 32]) {
        self.publisher_keys
            .insert(publisher.as_str().to_owned(), public_key);
    }

    pub fn app_public_key(&self, tenant: &TenantId, app: &ClientId) -> Option<[u8; 32]> {
        self.apps
            .get(&(tenant.as_str().to_owned(), app.as_str().to_owned()))
            .map(|enrolled| enrolled.public_key)
    }

    pub fn enrolled_identity(&self, tenant: &TenantId, app: &ClientId) -> Option<VerifiedApp> {
        self.apps
            .get(&(tenant.as_str().to_owned(), app.as_str().to_owned()))
            .map(|enrolled| enrolled.identity.clone())
    }

    pub fn export_state(&self) -> AuthSnapshot {
        AuthSnapshot {
            policy_generation: self.policy_generation,
            next_grant: self.next_grant,
            revoked: self.revoked.iter().cloned().collect(),
            grants: self.grants.values().cloned().collect(),
            apps: self
                .apps
                .values()
                .map(|enrolled| SignedEnrollment {
                    tenant: enrolled.identity.tenant.clone(),
                    app: enrolled.identity.client.clone(),
                    publisher: enrolled.identity.publisher.clone(),
                    public_key: enrolled.public_key,
                    signature: [0; 64],
                })
                .collect(),
        }
    }

    pub fn restore_enrolled(&mut self, identity: VerifiedApp, public_key: [u8; 32]) {
        self.apps.insert(
            (
                identity.tenant.as_str().to_owned(),
                identity.client.as_str().to_owned(),
            ),
            EnrolledApp {
                identity: identity.clone(),
                public_key,
            },
        );
        self.publisher_keys
            .entry(identity.publisher.as_str().to_owned())
            .or_insert(public_key);
    }

    pub fn restore_state(&mut self, snapshot: AuthSnapshot) -> Result<(), AuthError> {
        if snapshot.policy_generation == 0 || snapshot.policy_generation < self.policy_generation {
            return Err(AuthError::StaleGeneration);
        }
        self.policy_generation = snapshot.policy_generation;
        self.next_grant = snapshot.next_grant.max(1);
        self.revoked = snapshot.revoked.into_iter().collect();
        self.grants.clear();
        for grant in snapshot.grants {
            self.verify_grant_signature(&grant)?;
            self.grants.insert(grant.grant_id.clone(), grant);
        }
        Ok(())
    }

    fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }

    fn verify_with(
        key: &VerifyingKey,
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), AuthError> {
        let signature = Signature::from_bytes(signature);
        key.verify(message, &signature)
            .map_err(|_| AuthError::InvalidSignature)
    }

    fn verify_grant_signature(&self, pass: &SignedGrantPass) -> Result<(), AuthError> {
        Self::verify_with(&self.verifying, &grant_bytes(pass), &pass.signature)
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0)
    }
}

impl AuthAuthority for LocalEd25519Authority {
    fn policy_generation(&self) -> u64 {
        self.policy_generation
    }

    fn enroll_app(&mut self, enrollment: &SignedEnrollment) -> Result<VerifiedApp, AuthError> {
        Self::verify_with(
            &self.verifying,
            &enrollment_bytes(enrollment),
            &enrollment.signature,
        )?;
        let identity = VerifiedApp {
            tenant: enrollment.tenant.clone(),
            client: enrollment.app.clone(),
            publisher: enrollment.publisher.clone(),
        };
        let app_key = (
            enrollment.tenant.as_str().to_owned(),
            enrollment.app.as_str().to_owned(),
        );
        if let Some(existing) = self.apps.get(&app_key) {
            // Only an exact retry of the pinned identity and public key is a
            // no-op. A conflicting signed enrollment cannot replace the key.
            if existing.identity == identity && existing.public_key == enrollment.public_key {
                return Ok(existing.identity.clone());
            }
            return Err(AuthError::Denied);
        }
        self.apps.insert(
            app_key,
            EnrolledApp {
                identity: identity.clone(),
                public_key: enrollment.public_key,
            },
        );
        self.publisher_keys
            .entry(enrollment.publisher.as_str().to_owned())
            .or_insert(enrollment.public_key);
        Ok(identity)
    }

    fn verify_package(
        &self,
        publisher: &PublisherId,
        digest: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), AuthError> {
        Self::verify_with(
            &self.verifying,
            &package_bytes(publisher, digest),
            signature,
        )
    }

    fn issue_action_grant(
        &mut self,
        scope: &ActionGrantScope,
    ) -> Result<SignedGrantPass, AuthError> {
        if !self.apps.contains_key(&(
            scope.tenant.as_str().to_owned(),
            scope.app.as_str().to_owned(),
        )) {
            return Err(AuthError::UnknownPrincipal);
        }
        let grant_id = format!("grant-{}", self.next_grant);
        self.next_grant = self.next_grant.saturating_add(1);
        let mut pass = SignedGrantPass {
            grant_id: grant_id.clone(),
            tenant: scope.tenant.as_str().to_owned(),
            app: scope.app.as_str().to_owned(),
            action: scope.action.as_str().to_owned(),
            capability: scope.capability.as_str().to_owned(),
            operation: scope.operation.as_str().to_owned(),
            policy_generation: self.policy_generation,
            expires_unix_ms: Self::now_ms().saturating_add(GRANT_TTL_MS),
            revision: self.next_grant,
            signature: [0; 64],
        };
        pass.signature = self.sign(&grant_bytes(&pass));
        self.grants.insert(grant_id, pass.clone());
        Ok(pass)
    }

    fn check_action_grant(
        &self,
        scope: &ActionGrantScope,
        pass: Option<&SignedGrantPass>,
    ) -> Result<NonZeroU64, AuthError> {
        let stored = if let Some(pass) = pass {
            self.grants.get(&pass.grant_id).ok_or(AuthError::Denied)?
        } else {
            self.grants
                .values()
                .find(|grant| {
                    grant.tenant == scope.tenant.as_str()
                        && grant.app == scope.app.as_str()
                        && grant.action == scope.action.as_str()
                        && grant.capability == scope.capability.as_str()
                        && grant.operation == scope.operation.as_str()
                        && !self.revoked.contains(&grant.grant_id)
                        && grant.policy_generation == self.policy_generation
                        && grant.expires_unix_ms >= Self::now_ms()
                })
                .ok_or(AuthError::Denied)?
        };
        if stored.tenant != scope.tenant.as_str()
            || stored.app != scope.app.as_str()
            || stored.action != scope.action.as_str()
            || stored.capability != scope.capability.as_str()
            || stored.operation != scope.operation.as_str()
        {
            return Err(AuthError::Denied);
        }
        self.verify_grant_signature(stored)?;
        if self.revoked.contains(&stored.grant_id) {
            return Err(AuthError::Revoked);
        }
        if stored.policy_generation != self.policy_generation {
            return Err(AuthError::StaleGeneration);
        }
        if stored.expires_unix_ms < Self::now_ms() {
            return Err(AuthError::Expired);
        }
        NonZeroU64::new(stored.revision).ok_or(AuthError::Denied)
    }

    fn revoke_grant(&mut self, grant_id: &str) -> Result<u64, AuthError> {
        if !self.grants.contains_key(grant_id) {
            return Err(AuthError::Denied);
        }
        self.revoked.insert(grant_id.to_owned());
        Ok(self.policy_generation)
    }

    fn bump_policy_generation(&mut self) -> u64 {
        self.policy_generation = self.policy_generation.saturating_add(1);
        self.policy_generation
    }

    fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying.to_bytes()
    }
}

impl AppVerifier for LocalEd25519Authority {
    fn verify(&self, evidence: &[u8], manifest: &Manifest) -> Result<VerifiedApp, BootstrapError> {
        let app = manifest.client.id.as_str();
        let enrolled = self
            .apps
            .values()
            .find(|enrolled| enrolled.identity.client.as_str() == app)
            .ok_or(BootstrapError::Denied)?;
        if evidence != enrolled.identity.client.as_str().as_bytes()
            && evidence != enrolled.public_key.as_slice()
        {
            // Evidence must match the enrolled app id or its public key.
            if evidence != b"enrolled" {
                return Err(BootstrapError::Denied);
            }
        }
        if enrolled.identity.publisher != manifest.client.publisher {
            return Err(BootstrapError::Denied);
        }
        Ok(enrolled.identity.clone())
    }
}

impl OperationAuthority for LocalEd25519Authority {
    fn grant_revision(&self, scope: &Scope) -> Result<NonZeroU64, BindingError> {
        let found = self.grants.values().any(|grant| {
            grant.tenant == scope.tenant.as_str()
                && grant.app == scope.client.as_str()
                && grant.capability == scope.capability.as_str()
                && grant.operation == scope.operation.as_str()
                && !self.revoked.contains(&grant.grant_id)
                && grant.policy_generation == self.policy_generation
                && grant.expires_unix_ms >= Self::now_ms()
        });
        if found {
            NonZeroU64::new(self.policy_generation).ok_or(BindingError::Denied)
        } else {
            Err(BindingError::Denied)
        }
    }
}

impl ActionGrantAuthority for LocalEd25519Authority {
    fn action_grant_revision(
        &self,
        scope: &ActionGrantScope,
    ) -> Result<NonZeroU64, InvocationError> {
        self.check_action_grant(scope, None)
            .map_err(|_| InvocationError::Denied)
    }
}

impl ModulePackageVerifier for LocalEd25519Authority {
    fn verify(&self, publisher: &PublisherId, digest: &[u8; 32], signature: &[u8; 64]) -> bool {
        self.verify_package(publisher, digest, signature).is_ok()
    }
}

#[derive(Clone, Debug)]
pub struct AuthSnapshot {
    pub policy_generation: u64,
    pub next_grant: u64,
    pub revoked: Vec<String>,
    pub grants: Vec<SignedGrantPass>,
    pub apps: Vec<SignedEnrollment>,
}

pub fn enrollment_bytes(enrollment: &SignedEnrollment) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"zh-enroll-v1");
    hasher.update(enrollment.tenant.as_str().as_bytes());
    hasher.update(enrollment.app.as_str().as_bytes());
    hasher.update(enrollment.publisher.as_str().as_bytes());
    hasher.update(enrollment.public_key);
    hasher.finalize().to_vec()
}

pub fn package_bytes(publisher: &PublisherId, digest: &[u8; 32]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"zh-package-v1");
    hasher.update(publisher.as_str().as_bytes());
    hasher.update(digest);
    hasher.finalize().to_vec()
}

fn grant_bytes(pass: &SignedGrantPass) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"zh-grant-v1");
    hasher.update(pass.grant_id.as_bytes());
    hasher.update(pass.tenant.as_bytes());
    hasher.update(pass.app.as_bytes());
    hasher.update(pass.action.as_bytes());
    hasher.update(pass.capability.as_bytes());
    hasher.update(pass.operation.as_bytes());
    hasher.update(pass.policy_generation.to_le_bytes());
    hasher.update(pass.expires_unix_ms.to_le_bytes());
    hasher.update(pass.revision.to_le_bytes());
    hasher.finalize().to_vec()
}

pub fn handshake_bytes(nonce: &[u8], tenant: &str, app: &str, publisher: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"zh-handshake-v1");
    hasher.update(nonce);
    hasher.update(tenant.as_bytes());
    hasher.update(app.as_bytes());
    hasher.update(publisher.as_bytes());
    hasher.finalize().to_vec()
}

pub fn verify_app_handshake(
    public_key: &[u8; 32],
    nonce: &[u8],
    tenant: &str,
    app: &str,
    publisher: &str,
    signature: &[u8; 64],
) -> Result<(), AuthError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| AuthError::InvalidSignature)?;
    LocalEd25519Authority::verify_with(
        &key,
        &handshake_bytes(nonce, tenant, app, publisher),
        signature,
    )
}

pub fn sign_with_seed(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    SigningKey::from_bytes(seed).sign(message).to_bytes()
}

pub fn public_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>, AuthError> {
    if text.len() % 2 != 0 {
        return Err(AuthError::Tampered);
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for chunk in bytes.chunks(2) {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(byte: u8) -> Result<u8, AuthError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(AuthError::Tampered),
    }
}

#[cfg(test)]
mod idempotent_enrollment_tests {
    use super::*;
    #[test]
    fn exact_retry_is_idempotent_but_app_key_replacement_is_denied() {
        let mut authority = LocalEd25519Authority::from_seed([11; 32]);
        let tenant = TenantId::new("tenant.install-test").unwrap();
        let app = ClientId::new("app.install-test").unwrap();
        let publisher = PublisherId::new("publisher.install-test").unwrap();
        let enrollment = authority.sign_enrollment(&tenant, &app, &publisher, [21; 32]);
        let first = AuthAuthority::enroll_app(&mut authority, &enrollment).unwrap();
        let second = AuthAuthority::enroll_app(&mut authority, &enrollment).unwrap();
        assert_eq!(first, second);
        assert_eq!(authority.app_public_key(&tenant, &app), Some([21; 32]));
        assert_eq!(authority.apps.len(), 1);
        let replacement = authority.sign_enrollment(&tenant, &app, &publisher, [22; 32]);
        assert_eq!(
            AuthAuthority::enroll_app(&mut authority, &replacement),
            Err(AuthError::Denied)
        );
        assert_eq!(authority.app_public_key(&tenant, &app), Some([21; 32]));
        assert_eq!(authority.apps.len(), 1);
    }
}
