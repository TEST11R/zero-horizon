//! State transitions for the trusted installation lifecycle controller.
//! Callers must already authenticate the installation decision and durably
//! compare-and-write the controller revision. A value made here is not
//! independent evidence of approval. This module performs no I/O and
//! grants neither app identity nor operations.

use crate::bootstrap::{
    BootstrapError, InstalledPublication, InstalledReadScope, ProtectedInstalledPin,
    ProtectedInstalledPins, RegistrationView, VerifiedApp,
};
use std::{num::NonZeroU64, time::Instant};

const RECORD_TAG: &[u8; 8] = b"MHIP0001";
pub const MAX_INSTALL_APPROVAL_RECORD_BYTES: usize = 512;

/// The read adapter has authenticated these bytes in the controller's
/// current publication. Expected fields are independently resolved, never
/// copied from an unverified record or supplied by the app.
pub struct CommittedApprovalRead {
    pub bytes: Vec<u8>,
    pub expected_revision: NonZeroU64,
    pub controller_publication: InstalledPublication,
    pub registration: RegistrationView,
    pub floor: InstalledPublication,
    pub observed_at: Instant,
    pub valid_until: Instant,
}

/// Implemented by the trusted controller connection. Read each request
/// afresh, bound the time and size before buffering, and fail closed on
/// lost or unauthenticated controller readback.
pub trait InstallationApprovalReadback {
    fn read_committed(
        &self,
        scope: &InstalledReadScope<'_>,
    ) -> Result<CommittedApprovalRead, BootstrapError>;
}

/// Independently retained per-app controller floor. The installation
/// store's own floor is separate; its key epoch cannot establish approval
/// freshness after restoring both the store and the controller together.
pub struct ControllerRecoveryFloor {
    pub identity: VerifiedApp,
    pub publication: InstalledPublication,
    pub minimum_revision: NonZeroU64,
    pub observed_at: Instant,
    pub valid_until: Instant,
}

/// Read current protected recovery state outside the restored controller
/// store. Do not mint a floor from the restored row or cache. A separately
/// authorized recovery may install a new floor only after re-establishing
/// current approvals. No floor means no app admission.
pub trait ControllerRecoveryFloorSource {
    fn read_current_floor(
        &self,
        scope: &InstalledReadScope<'_>,
    ) -> Result<ControllerRecoveryFloor, BootstrapError>;
}

/// Convert fresh controller readback to the pins used by the existing app
/// storage join. Construct with the independently authenticated controller
/// adapter, not the app storage reader, and never expose it to an app.
pub struct ControllerInstalledPins<'a> {
    readback: &'a dyn InstallationApprovalReadback,
    recovery: &'a dyn ControllerRecoveryFloorSource,
}

impl<'a> ControllerInstalledPins<'a> {
    pub fn new(
        readback: &'a dyn InstallationApprovalReadback,
        recovery: &'a dyn ControllerRecoveryFloorSource,
    ) -> Self {
        Self { readback, recovery }
    }
}

impl ProtectedInstalledPins for ControllerInstalledPins<'_> {
    fn lookup(
        &self,
        scope: &InstalledReadScope<'_>,
    ) -> Result<ProtectedInstalledPin, BootstrapError> {
        let started = Instant::now();
        if started >= scope.deadline {
            return Err(BootstrapError::Denied);
        }
        let observed = self.readback.read_committed(scope)?;
        let finished = Instant::now();
        if finished >= scope.deadline
            || observed.observed_at < started
            || observed.observed_at > finished
            || observed.valid_until <= finished
            || observed.bytes.len() > MAX_INSTALL_APPROVAL_RECORD_BYTES
        {
            return Err(BootstrapError::Denied);
        }
        // Only an exact, active candidate can reach the independent
        // recovery authority. This intermediate pin never escapes without
        // the floor check below.
        let mut pin = InstallApproval::reopen_record(
            &observed.bytes,
            observed.expected_revision,
            observed.registration,
            observed.floor,
        )
        .map_err(|_| BootstrapError::Denied)?
        .pin(scope, observed.valid_until)?;
        let floor_started = Instant::now();
        let floor_cutoff = pin.valid_until;
        if floor_started >= floor_cutoff {
            return Err(BootstrapError::Denied);
        }
        let recovery = self.recovery.read_current_floor(&InstalledReadScope {
            deadline: floor_cutoff,
            ..*scope
        })?;
        let floor_finished = Instant::now();
        let publication = observed.controller_publication;
        if floor_finished >= floor_cutoff
            || recovery.observed_at < floor_started
            || recovery.observed_at > floor_finished
            || recovery.valid_until <= floor_finished
            || &recovery.identity != scope.identity
            || recovery.publication.building == [0; 16]
            || recovery.publication.rack == [0; 16]
            || publication.building != recovery.publication.building
            || publication.rack != recovery.publication.rack
            || publication.epoch != recovery.publication.epoch
            || publication.generation < recovery.publication.generation
            || observed.expected_revision < recovery.minimum_revision
        {
            return Err(BootstrapError::Denied);
        }
        pin.valid_until = floor_cutoff.min(recovery.valid_until);
        Ok(pin)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum InstallApprovalError {
    StaleControllerRevision,
    ChangedIdentity,
    StaleInstallation,
    InvalidPublication,
    RecordMismatch,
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

    /// Encode a controller record for a trusted compare-and-write store.
    /// The bytes contain no bearer proof, key, or operation grant.
    pub fn encode_record(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(RECORD_TAG);
        bytes.push(u8::from(self.active));
        bytes.extend_from_slice(&self.controller_revision.get().to_be_bytes());
        bytes.extend_from_slice(&self.registration.deployment_revision.get().to_be_bytes());
        for id in [
            self.registration.identity.tenant.as_str(),
            self.registration.identity.client.as_str(),
            self.registration.identity.publisher.as_str(),
        ] {
            bytes.extend_from_slice(&(id.len() as u16).to_be_bytes());
            bytes.extend_from_slice(id.as_bytes());
        }
        let version = self.registration.manifest_version;
        for value in [version.major.get(), version.minor, version.patch] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        bytes.extend_from_slice(self.registration.manifest_fingerprint.as_bytes());
        bytes.extend_from_slice(&self.floor.building);
        bytes.extend_from_slice(&self.floor.rack);
        bytes.extend_from_slice(&self.floor.epoch.get().to_be_bytes());
        bytes.extend_from_slice(&self.floor.generation.get().to_be_bytes());
        bytes
    }

    /// Reopen an authenticated record against the exact independently
    /// observed current controller revision and known installation/floor.
    /// None of these expectations may be copied from the supplied bytes.
    /// The backend authenticates the complete record, including withdrawal
    /// state, and its current publication; encoding is not authentication.
    pub fn reopen_record(
        bytes: &[u8],
        expected_controller_revision: NonZeroU64,
        expected_registration: RegistrationView,
        expected_floor: InstalledPublication,
    ) -> Result<Self, InstallApprovalError> {
        let active = match bytes.get(RECORD_TAG.len()) {
            Some(0) => false,
            Some(1) => true,
            _ => return Err(InstallApprovalError::RecordMismatch),
        };
        let mut record = Self::initial(expected_registration, expected_floor)?;
        record.controller_revision = expected_controller_revision;
        record.active = active;
        if record.encode_record() != bytes {
            return Err(InstallApprovalError::RecordMismatch);
        }
        Ok(record)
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
