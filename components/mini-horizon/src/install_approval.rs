//! State transitions for the trusted installation lifecycle controller.
//! Callers must already authenticate the installation decision and durably
//! compare-and-write the controller revision. A value made here is not
//! independent evidence of approval. The writer delegates I/O and
//! grants neither app identity nor operations.

use crate::bootstrap::{
    BootstrapError, InstalledPublication, InstalledReadScope, ProtectedInstalledPin,
    ProtectedInstalledPins, RegistrationView, VerifiedApp,
};
use std::{num::NonZeroU64, time::Instant};

const IMAGE_TAG: &[u8; 8] = b"MHIP0002";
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
        self.checked(scope).map(|(pin, _)| pin)
    }
}

impl ControllerInstalledPins<'_> {
    fn checked(
        &self,
        scope: &InstalledReadScope<'_>,
    ) -> Result<(ProtectedInstalledPin, InstallApproval), BootstrapError> {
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
        let record = InstallApproval::reopen_record(
            &observed.bytes,
            observed.expected_revision,
            observed.registration,
            observed.floor,
        )
        .map_err(|_| BootstrapError::Denied)?;
        let mut pin = record.pin(scope, observed.valid_until)?;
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
        Ok((pin, record))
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
    image: Option<([u8; 32], NonZeroU64)>,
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
            image: None,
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
            image: None,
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

    /// Only the authenticated installation writer may bind a verified
    /// artifact before the initial or advancing compare-and-write.
    /// Never republish a different image at an existing revision.
    fn with_verified_image(
        mut self,
        sha256: [u8; 32],
        bytes: NonZeroU64,
    ) -> Result<Self, InstallApprovalError> {
        if !self.active || self.image.is_some() || sha256 == [0; 32] {
            return Err(InstallApprovalError::RecordMismatch);
        }
        self.image = Some((sha256, bytes));
        if self.encode_record().len() > MAX_INSTALL_APPROVAL_RECORD_BYTES {
            return Err(InstallApprovalError::RecordMismatch);
        }
        Ok(self)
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
        if let Some((digest, length)) = self.image {
            bytes[..8].copy_from_slice(IMAGE_TAG);
            bytes.extend_from_slice(&digest);
            bytes.extend_from_slice(&length.get().to_be_bytes());
        }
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
        if bytes.starts_with(IMAGE_TAG) {
            let offset = record.encode_record().len();
            if bytes.len() != offset + 40 {
                return Err(InstallApprovalError::RecordMismatch);
            }
            let mut digest = [0; 32];
            digest.copy_from_slice(&bytes[offset..offset + 32]);
            let mut length = [0; 8];
            length.copy_from_slice(&bytes[offset + 32..]);
            record = record.with_verified_image(
                digest,
                NonZeroU64::new(u64::from_be_bytes(length))
                    .ok_or(InstallApprovalError::RecordMismatch)?,
            )?;
        }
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

#[cfg(target_os = "linux")]
mod images {
    use super::*;
    use crate::bootstrap::{
        InstalledRegistrationSource, NativeInstalledReader, NativeInstalledRegistrationSource,
    };
    use crate::host_request::linux_relay::{ImageApprovals, InstalledImage};
    use std::cell::OnceCell;

    struct CheckedPins<'a> {
        controller: &'a ControllerInstalledPins<'a>,
        image: OnceCell<InstalledImage>,
    }

    impl ProtectedInstalledPins for CheckedPins<'_> {
        fn lookup(
            &self,
            scope: &InstalledReadScope<'_>,
        ) -> Result<ProtectedInstalledPin, BootstrapError> {
            let (pin, record) = self.controller.checked(scope)?;
            let (sha256, bytes) = record.image.ok_or(BootstrapError::Denied)?;
            let image = InstalledImage {
                installation: record.registration,
                generation: record.controller_revision,
                sha256,
                bytes,
            };
            if self.image.get_or_init(|| image.clone()) != &image {
                return Err(BootstrapError::Denied);
            }
            Ok(pin)
        }
    }

    impl ControllerInstalledPins<'_> {
        /// Require identical image approvals across the fenced ACTIVE read.
        pub fn read_image(
            &self,
            native: &dyn NativeInstalledReader,
            app: &RegistrationView,
            deadline: Instant,
        ) -> Option<(InstalledImage, Instant)> {
            let pins = CheckedPins {
                controller: self,
                image: OnceCell::new(),
            };
            let active = NativeInstalledRegistrationSource::new(&pins, native)
                .read_active(InstalledReadScope {
                    identity: &app.identity,
                    manifest_version: app.manifest_version,
                    manifest_fingerprint: app.manifest_fingerprint,
                    deadline,
                })
                .ok()?;
            let image = pins.image.into_inner()?;
            (active.registration == *app
                && image.installation == *app
                && Instant::now() < active.valid_until)
                .then_some((image, active.valid_until))
        }
    }

    /// Host-owned authenticated connections only. No cached decisions.
    pub struct ControllerImages<'a> {
        pub controller: &'a (dyn InstallationApprovalReadback + Sync),
        pub recovery: &'a (dyn ControllerRecoveryFloorSource + Sync),
        pub native: &'a (dyn NativeInstalledReader + Sync),
    }

    impl ImageApprovals for ControllerImages<'_> {
        fn current_image(
            &self,
            app: &RegistrationView,
            deadline: Instant,
        ) -> Option<(InstalledImage, Instant)> {
            ControllerInstalledPins::new(self.controller, self.recovery).read_image(
                self.native,
                app,
                deadline,
            )
        }
    }
}

#[cfg(target_os = "linux")]
pub use images::ControllerImages;

/// Produced only by the authenticated installation owner after checking
/// the exact released executable and current independent recovery state.
/// None means proven never enrolled, never just a missing restored row.
pub struct VerifiedDeployment {
    pub registration: RegistrationView,
    pub previous: Option<InstallApproval>,
    pub floor: InstalledPublication,
    pub digest: [u8; 32],
    pub bytes: NonZeroU64,
    pub observed_at: Instant,
    pub valid_until: Instant,
}

pub enum WriteReceipt {
    Committed,
    Conflict,
    Unknown,
}

/// Protected installer connection. Revalidate authority at commit and
/// atomically compare the per-app revision (including first-create absence).
/// Never upsert, delete history, or retry an uncertain publication.
pub trait InstallationWriter {
    fn verify(&self, app: &RegistrationView, deadline: Instant) -> Option<VerifiedDeployment>;
    fn compare_once(
        &self,
        app: &RegistrationView,
        previous: Option<NonZeroU64>,
        record: &[u8],
        deadline: Instant,
    ) -> WriteReceipt;
}

#[derive(Debug, PartialEq, Eq)]
pub enum PublicationResult {
    Refused,
    Unresolved,
    Confirmed(InstallApproval),
    /// The exact record is current. Attribution to this attempt is unknown.
    CurrentWithoutReceipt(InstallApproval),
}

impl ControllerInstalledPins<'_> {
    pub fn publish_image(
        &self,
        writer: &dyn InstallationWriter,
        native: &dyn crate::bootstrap::NativeInstalledReader,
        app: &RegistrationView,
        previous: Option<NonZeroU64>,
        deadline: Instant,
    ) -> PublicationResult {
        use crate::bootstrap::{
            InstalledRegistrationSource, NativeInstalledRegistrationSource, confirm_installed_row,
        };
        use PublicationResult::*;
        let prepare = || {
            let start = Instant::now();
            (start < deadline).then_some(())?;
            let decision = writer.verify(app, deadline)?;
            let now = Instant::now();
            let end = deadline.min(decision.valid_until);
            if decision.registration != *app
                || decision.observed_at < start
                || decision.observed_at > now
                || now >= end
            {
                return None;
            }
            let candidate = match (previous, decision.previous) {
                (None, None) => InstallApproval::initial(app.clone(), decision.floor),
                (Some(rev), Some(old)) => old.advance(rev, app.clone(), decision.floor),
                _ => return None,
            }
            .ok()?
            .with_verified_image(decision.digest, decision.bytes)
            .ok()?;
            let mut scope = InstalledReadScope {
                identity: &app.identity,
                manifest_version: app.manifest_version,
                manifest_fingerprint: app.manifest_fingerprint,
                deadline: end,
            };
            let pin = candidate.pin(&scope, end).ok()?;
            let seen = native.read(&scope, &pin).ok()?;
            scope.deadline = end.min(seen.valid_until);
            (Instant::now() < scope.deadline).then_some(())?;
            let fence = native.recheck(&scope, &pin).ok()?;
            confirm_installed_row(app, decision.floor, seen.row, fence).ok()?;
            (fence == decision.floor && Instant::now() < scope.deadline)
                .then_some((candidate, scope))
        };
        let Some((candidate, scope)) = prepare() else {
            return Refused;
        };
        let bytes = candidate.encode_record();
        if Instant::now() >= scope.deadline {
            return Refused;
        }
        let receipt = writer.compare_once(app, previous, &bytes, scope.deadline);
        if matches!(receipt, WriteReceipt::Conflict) {
            return Refused;
        }

        // Read-only reconciliation. Require exact bytes on both sides of
        // the native fence, including the independently retained floor.
        struct Exact<'a>(&'a ControllerInstalledPins<'a>, &'a InstallApproval);
        impl ProtectedInstalledPins for Exact<'_> {
            fn lookup(
                &self,
                scope: &InstalledReadScope<'_>,
            ) -> Result<ProtectedInstalledPin, BootstrapError> {
                let (pin, record) = self.0.checked(scope)?;
                if &record != self.1 {
                    return Err(BootstrapError::Denied);
                }
                Ok(pin)
            }
        }
        if NativeInstalledRegistrationSource::new(&Exact(self, &candidate), native)
            .read_active(scope)
            .is_err()
        {
            return Unresolved;
        }
        match receipt {
            WriteReceipt::Committed => Confirmed(candidate),
            WriteReceipt::Unknown => CurrentWithoutReceipt(candidate),
            WriteReceipt::Conflict => Refused,
        }
    }
}
