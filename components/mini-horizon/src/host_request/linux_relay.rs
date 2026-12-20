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

/// Trusted launcher only. Resolve this exact process handle against live
/// protected launch custody, never a numeric PID/fd or the request. Compare
/// the verified executable and deployment, return a never-reused launch ID,
/// and refuse retirement, transfer, missing evidence or timeout.
pub trait ChildLaunchOwner: Sync {
    fn approved(
        &self,
        process: BorrowedFd<'_>,
        deadline: Instant,
    ) -> Option<(NonZeroU64, RegistrationView)>;
}

pub struct LinuxRelay<'a> {
    owner: &'a dyn ChildLaunchOwner,
    process: OwnedFd,
    host: Mutex<Option<UnixStream>>,
    cookie: NonZeroU64,
    launch: SupervisedLaunch,
    expires: Instant,
    retired: AtomicBool,
}

fn live(process: &OwnedFd) -> bool {
    let mut events = [PollFd::new(process, PollFlags::IN)];
    matches!(poll(&mut events, Some(&Timespec::default())), Ok(0))
}

impl<'a> LinuxRelay<'a> {
    /// The launcher exclusively owns wait/reap and preserves confinement.
    /// Return the relay end only to that launcher, never to the app.
    pub fn open(
        child: &mut Child,
        owner: &'a dyn ChildLaunchOwner,
        deadline: Instant,
    ) -> Option<(Self, UnixStream)> {
        let expires = deadline.min(Instant::now().checked_add(Duration::from_secs(5))?);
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
        let (instance, installation) = owner.approved(process.as_fd(), expires)?;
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
                expires,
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
        target.deadline = target.deadline.min(self.expires);
        admit_supervised_reply(runtime, host, self, target)
    }
}

impl LaunchReadback for LinuxRelay<'_> {
    fn current(&self, stream: BorrowedFd<'_>, deadline: Instant) -> Option<SupervisedLaunch> {
        let end = deadline.min(self.expires);
        if self.retired.load(Ordering::Acquire)
            || Instant::now() >= end
            || socket_cookie(stream).ok()? != self.cookie.get()
            || !live(&self.process)
        {
            return None;
        }
        let approved = self.owner.approved(self.process.as_fd(), end);
        if !matches!(approved, Some((instance, ref app))
            if instance == self.launch.instance && app == &self.launch.installation)
        {
            self.withdraw();
            return None;
        }
        if !live(&self.process) || Instant::now() >= end || self.retired.load(Ordering::Acquire) {
            return None;
        }
        Some(self.launch.clone())
    }
}
