//! Linux host-owned relay for one already verified child launch.
//! The launcher keeps the relay endpoint private. Neither pidfd liveness
//! nor the creator's socket credentials prove which application was launched.
use super::linux_peer::{
    LaunchReadback, PendingPilotReply, PilotSubmissionError, RecoveredPilotTarget,
    SupervisedLaunch, admit_supervised_reply,
};
use crate::{
    bindings::BindingError, bootstrap::RegistrationView, local_runtime::LocalRuntime,
    native_host::connected_peer::ExpectedPeer, tasks::TaskError,
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    net::sockopt::socket_cookie,
    process::{Pid, PidfdFlags, getegid, geteuid, pidfd_open},
};
use std::{
    num::{NonZeroU32, NonZeroU64},
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::net::UnixStream,
    },
    process::Child,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Image identity from protected host records. The generation changes on
/// replacement or reapproval, including reinstalling identical bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct InstalledImage {
    pub installation: RegistrationView,
    pub generation: NonZeroU64,
    pub sha256: [u8; 32],
    pub bytes: NonZeroU64,
}

/// Resolve a current independent installation approval and its local expiry.
/// Never derive the approved digest from the child or its request.
pub trait ImageApprovals: Sync {
    fn current_image(
        &self,
        app: &RegistrationView,
        deadline: Instant,
    ) -> Option<(InstalledImage, Instant)>;
}

/// Protected launcher only. Resolve the exact pidfd under exclusive custody.
/// Report the measured executable, bound installation generation, unique
/// launch instance and local expiry. Refuse re-exec, transfer or lost custody.
pub trait LaunchCustody: Sync {
    fn measured(
        &self,
        process: BorrowedFd<'_>,
        deadline: Instant,
    ) -> Option<(InstalledImage, NonZeroU64, Instant)>;
}

struct InstalledImageOwner<'a> {
    approvals: &'a dyn ImageApprovals,
    custody: &'a dyn LaunchCustody,
    image: InstalledImage,
    expires: Instant,
}

impl<'a> InstalledImageOwner<'a> {
    fn bind(
        runtime: &mut LocalRuntime<'_>,
        app: crate::host_startup::RecoveredAppInput<'_>,
        approvals: &'a dyn ImageApprovals,
        custody: &'a dyn LaunchCustody,
        deadline: Instant,
    ) -> Option<Self> {
        let end = deadline.min(Instant::now().checked_add(Duration::from_secs(5))?);
        (Instant::now() < end).then_some(())?;
        let registration = runtime
            .client_for_recovered_installation(app.manifest, app.evidence, app.expected)
            .ok()?
            .registration()
            .ok()?;
        (registration == *app.expected && Instant::now() < end).then_some(())?;
        let (image, expiry) = approvals.current_image(&registration, end)?;
        let expires = end.min(expiry);
        (image.installation == registration && image.sha256 != [0; 32] && Instant::now() < expires)
            .then_some(Self {
                approvals,
                custody,
                image,
                expires,
            })
    }

    fn recheck(&self, end: Instant) -> Option<Instant> {
        (Instant::now() < end).then_some(())?;
        let (image, expiry) = self
            .approvals
            .current_image(&self.image.installation, end)?;
        let end = end.min(expiry);
        (image == self.image && Instant::now() < end).then_some(end)
    }

    fn approved(
        &self,
        process: BorrowedFd<'_>,
        deadline: Instant,
    ) -> Option<(NonZeroU64, RegistrationView, Instant)> {
        let end = self.recheck(deadline.min(self.expires))?;
        let (measured, instance, expiry) = self.custody.measured(process, end)?;
        (measured == self.image).then_some(())?;
        let end = self.recheck(end.min(expiry))?;
        Some((instance, measured.installation, end))
    }
}

pub struct LinuxRelay<'a> {
    owner: InstalledImageOwner<'a>,
    process: OwnedFd,
    host: Mutex<Option<UnixStream>>,
    cookie: NonZeroU64,
    launch: SupervisedLaunch,
    expires: Mutex<Instant>,
    retired: AtomicBool,
}

fn live(process: &OwnedFd) -> bool {
    let mut events = [PollFd::new(process, PollFlags::IN)];
    matches!(poll(&mut events, Some(&Timespec::default())), Ok(0))
}

impl<'a> LinuxRelay<'a> {
    /// The launcher exclusively owns wait/reap and preserves confinement.
    /// Return the relay end only to that launcher, never to the app.
    /// Each connection owns a fresh, single-use installation handoff.
    pub fn open(
        child: &mut Child,
        runtime: &mut LocalRuntime<'_>,
        app: crate::host_startup::RecoveredAppInput<'_>,
        approvals: &'a dyn ImageApprovals,
        custody: &'a dyn LaunchCustody,
        deadline: Instant,
    ) -> Option<(Self, UnixStream)> {
        let owner = InstalledImageOwner::bind(runtime, app, approvals, custody, deadline)?;
        let expires = owner.expires;
        if Instant::now() >= expires || child.try_wait().ok()?.is_some() {
            return None;
        }
        let process = pidfd_open(Pid::from_child(child), PidfdFlags::empty()).ok()?;
        if child.try_wait().ok()?.is_some() || !live(&process) {
            return None;
        }
        let peer = ExpectedPeer {
            pid: NonZeroU32::new(std::process::id())?,
            uid: NonZeroU32::new(geteuid().as_raw())?,
            gid: NonZeroU32::new(getegid().as_raw())?,
        };
        let (instance, installation, expires) = owner.approved(process.as_fd(), expires)?;
        let (host, relay) = UnixStream::pair().ok()?;
        let cookie = NonZeroU64::new(socket_cookie(&host).ok()?)?;
        if !live(&process) || Instant::now() >= expires {
            return None;
        }
        Some((
            Self {
                owner,
                process,
                host: Mutex::new(Some(host)),
                cookie,
                launch: SupervisedLaunch {
                    instance,
                    peer,
                    installation,
                },
                expires: Mutex::new(expires),
                retired: AtomicBool::new(false),
            },
            relay,
        ))
    }

    pub fn withdraw(&self) {
        self.retired.store(true, Ordering::Release);
    }

    pub fn admit<'r>(
        &'r self,
        runtime: &mut LocalRuntime<'_>,
        mut target: RecoveredPilotTarget<'r>,
    ) -> Result<PendingPilotReply<'r>, PilotSubmissionError> {
        let host = self
            .host
            .try_lock()
            .ok()
            .and_then(|mut slot| slot.take())
            .ok_or(PilotSubmissionError::Task(TaskError::Binding(
                BindingError::Denied,
            )))?;
        target.deadline =
            target.deadline.min(*self.expires.try_lock().map_err(|_| {
                PilotSubmissionError::Task(TaskError::Binding(BindingError::Denied))
            })?);
        admit_supervised_reply(runtime, host, self, target)
    }
}

impl LaunchReadback for LinuxRelay<'_> {
    fn current(&self, stream: BorrowedFd<'_>, deadline: Instant) -> Option<SupervisedLaunch> {
        let mut cutoff = self.expires.try_lock().ok()?;
        let end = deadline.min(*cutoff);
        if self.retired.load(Ordering::Acquire)
            || Instant::now() >= end
            || socket_cookie(stream).ok()? != self.cookie.get()
            || !live(&self.process)
        {
            return None;
        }
        let approved = self.owner.approved(self.process.as_fd(), end);
        let Some((_, _, end)) = approved.filter(|(instance, app, _)| {
            *instance == self.launch.instance && app == &self.launch.installation
        }) else {
            self.withdraw();
            return None;
        };
        *cutoff = end;
        if !live(&self.process) || Instant::now() >= end || self.retired.load(Ordering::Acquire) {
            return None;
        }
        Some(self.launch.clone())
    }
}

/// Host-side supervisor only. Consume one bounded frame from the exclusive
/// channel for this exact live handle and launch. Never wait past deadline.
pub trait PilotSupervisor: LaunchCustody {
    fn take_request(
        &self,
        process: BorrowedFd<'_>,
        instance: NonZeroU64,
        deadline: Instant,
    ) -> Option<super::CheckedAddRequest>;
}

use crate::host_startup::{
    HostStartupConfig, ManagedInstallations, RecoveredAppInput, RecoveredHostError,
    RecoveredHostInputs,
};
use crate::install_approval::{ControllerImages, ControllerInstalledPins};
use crate::tasks::{ConfirmedRequestHistory, RequestHistoryError};

pub struct NativePilot<'host, 'trust, S> {
    supervisor: &'host S,
    runtime: &'host mut LocalRuntime<'trust>,
    images: &'host ControllerImages<'host>,
}

impl ControllerImages<'_> {
    /// One recovered runtime for the lifetime of the trusted supervisor.
    /// All connections use the same installation and recovery authorities.
    pub fn with_native_pilot<R, S: PilotSupervisor>(
        &self,
        config: HostStartupConfig,
        trusted: RecoveredHostInputs<'_>,
        apps: &[RecoveredAppInput<'_>],
        history: impl FnMut(&RegistrationView) -> Result<ConfirmedRequestHistory, RequestHistoryError>,
        supervisor: &S,
        supervise: impl FnOnce(NativePilot<'_, '_, S>) -> R,
    ) -> Result<R, RecoveredHostError> {
        ManagedInstallations {
            controller: ControllerInstalledPins::new(self.controller, self.recovery),
            native: self.native,
        }
        .with_host(config, trusted, apps, history, |runtime| {
            supervise(NativePilot {
                supervisor,
                runtime,
                images: self,
            })
        })
    }
}

#[derive(Debug)]
pub enum PilotFailure {
    Handoff,
    Submission(PilotSubmissionError),
    Delivery(super::linux_peer::PilotDeliveryError),
    Channel(super::linux_client::PilotClientError),
}

impl<S: PilotSupervisor> NativePilot<'_, '_, S> {
    /// Trusted catalogue and provider observations only, never app input.
    pub fn configure(
        &mut self,
    ) -> (
        &mut crate::registry::Catalogues,
        &mut crate::bindings::BindingManager,
    ) {
        self.runtime.configure()
    }

    /// The supervisor keeps exclusive child custody and selects the target.
    /// Return the response only to that supervisor. Failure never means retry.
    pub fn serve_one(
        &mut self,
        child: &mut Child,
        target: RecoveredPilotTarget<'_>,
    ) -> Result<super::CheckedAddReply, PilotFailure> {
        let app = RecoveredAppInput {
            manifest: target.app.manifest,
            evidence: target.app.evidence,
            expected: target.app.expected,
        };
        let (relay, stream) = LinuxRelay::open(
            child,
            self.runtime,
            app,
            self.images,
            self.supervisor,
            target.deadline,
        )
        .ok_or(PilotFailure::Handoff)?;
        let deadline = *relay
            .expires
            .try_lock()
            .map_err(|_| PilotFailure::Handoff)?;
        let request = self
            .supervisor
            .take_request(relay.process.as_fd(), relay.launch.instance, deadline)
            .ok_or(PilotFailure::Handoff)?;
        let reply =
            super::linux_client::send_checked_add(stream, relay.launch.peer, request, deadline)
                .map_err(PilotFailure::Channel)?;
        relay
            .admit(self.runtime, target)
            .map_err(PilotFailure::Submission)?
            .complete_and_reply(self.runtime)
            .map_err(PilotFailure::Delivery)?;
        reply.receive().map_err(PilotFailure::Channel)
    }
}
