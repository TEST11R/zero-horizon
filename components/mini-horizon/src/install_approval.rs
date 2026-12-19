//! State transitions for the trusted installation lifecycle controller.
//! Callers must already authenticate the installation decision and durably
//! compare-and-write the controller revision. A value made here is not
//! independent evidence of approval. This module performs no I/O and
//! grants neither app identity nor operations.

use crate::bootstrap::{
    BootstrapError, InstalledPublication, InstalledReadScope, ProtectedInstalledPin,
    RegistrationView,
};
use std::{num::NonZeroU64, time::Instant};

#[derive(Debug, Eq, PartialEq)]
pub enum InstallApprovalError {
    StaleControllerRevision,
    ChangedIdentity,
    StaleInstallation,
    InvalidPublication,
    AlreadyWithdrawn,
    RevisionExhausted,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstallApproval {
    controller_revision: NonZeroU64,
    registration: RegistrationView,
    floor: InstalledPublication,
    active: bool,
}

impl InstallApproval {
    /// Only for a never-enrolled identity in an authoritative transaction.
    /// Absence during a restore or failed read is not a never-enrolled proof.
    pub fn initial(
        registration: RegistrationView,
        floor: InstalledPublication,
    ) -> Result<Self, InstallApprovalError> {
        if floor.building == [0; 16] || floor.rack == [0; 16] {
            return Err(InstallApprovalError::InvalidPublication);
        }
        Ok(Self {
            controller_revision: NonZeroU64::MIN,
            registration,
            floor,
            active: true,
        })
    }

    pub fn controller_revision(&self) -> NonZeroU64 {
        self.controller_revision
    }

    fn successor_revision(&self, expected: NonZeroU64) -> Result<NonZeroU64, InstallApprovalError> {
        if expected != self.controller_revision {
            return Err(InstallApprovalError::StaleControllerRevision);
        }
        self.controller_revision
            .get()
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(InstallApprovalError::RevisionExhausted)
    }

    /// Propose a next state. Publish only if the protected store still has
    /// the exact expected controller revision. A new storage epoch needs
    /// the separate restore review, not this normal update path.
    pub fn advance(
        &self,
        expected: NonZeroU64,
        registration: RegistrationView,
        floor: InstalledPublication,
    ) -> Result<Self, InstallApprovalError> {
        let controller_revision = self.successor_revision(expected)?;
        if registration.identity != self.registration.identity {
            return Err(InstallApprovalError::ChangedIdentity);
        }
        if registration.deployment_revision <= self.registration.deployment_revision
            || registration.manifest_version < self.registration.manifest_version
        {
            return Err(InstallApprovalError::StaleInstallation);
        }
        if floor.building != self.floor.building
            || floor.rack != self.floor.rack
            || floor.epoch != self.floor.epoch
            || floor.generation < self.floor.generation
        {
            return Err(InstallApprovalError::InvalidPublication);
        }
        Ok(Self {
            controller_revision,
            registration,
            floor,
            active: true,
        })
    }

    /// Withdraw without erasing the highest seen installation or floor.
    pub fn withdraw(&self, expected: NonZeroU64) -> Result<Self, InstallApprovalError> {
        let controller_revision = self.successor_revision(expected)?;
        if !self.active {
            return Err(InstallApprovalError::AlreadyWithdrawn);
        }
        Ok(Self {
            controller_revision,
            active: false,
            ..self.clone()
        })
    }

    /// Project a fresh protected read, after the caller has authenticated
    /// this exact controller record and supplied its independent expiry.
    /// Never extend the expiry merely because the projection was read again.
    pub fn pin(
        &self,
        scope: &InstalledReadScope<'_>,
        valid_until: Instant,
    ) -> Result<ProtectedInstalledPin, BootstrapError> {
        let cutoff = scope.deadline.min(valid_until);
        if !self.active
            || Instant::now() >= cutoff
            || &self.registration.identity != scope.identity
            || self.registration.manifest_version != scope.manifest_version
            || self.registration.manifest_fingerprint != scope.manifest_fingerprint
        {
            return Err(BootstrapError::Denied);
        }
        Ok(ProtectedInstalledPin {
            registration: self.registration.clone(),
            floor: self.floor,
            valid_until: cutoff,
        })
    }
}
