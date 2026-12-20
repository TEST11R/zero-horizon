//! Local arithmetic pilot boundary on a fresh stream supplied by a supervisor.
//! Connection custody and valid bytes do not authorize an app or operation.

use super::{CHECKED_ADD_REQUEST_BYTES, CheckedAddReply, CheckedAddRequest, HostRequestError};
use crate::{
    bindings::ResourceScope,
    host_startup::RecoveredAppInput,
    local_runtime::LocalRuntime,
    native_host::connected_peer::{ExpectedPeer, PeerError, verify_connected_peer},
    tasks::{TaskError, TaskState, Ticket},
};
use std::io::{self, Read, Write};
use std::num::NonZeroU64;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

const MAX_RECEIVE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PilotReceiveError {
    Peer(PeerError),
    Deadline,
    Io(io::ErrorKind),
    Payload(HostRequestError),
}

/// Receive one existing arithmetic pilot payload and require write-side EOF
/// immediately after it. Consume a fresh, exclusively held descriptor; do
/// not call this on a clone or a descriptor shared with another reader.
/// The supervisor supplies the peer pin and deadline independently. This
/// opens no listener, writes no response, executes nothing and supplies no
/// installation proof, provider selection or grant.
pub fn receive_pilot_request(
    mut stream: UnixStream,
    peer: ExpectedPeer,
    deadline: Instant,
) -> Result<CheckedAddRequest, PilotReceiveError> {
    receive(&mut stream, peer, deadline)
}

fn receive(
    stream: &mut UnixStream,
    peer: ExpectedPeer,
    deadline: Instant,
) -> Result<CheckedAddRequest, PilotReceiveError> {
    let now = Instant::now();
    let end = deadline.min(
        now.checked_add(MAX_RECEIVE)
            .ok_or(PilotReceiveError::Deadline)?,
    );
    remaining(end)?;
    verify_connected_peer(stream, peer).map_err(PilotReceiveError::Peer)?;
    stream.set_nonblocking(false).map_err(io_error)?;

    // One extra byte distinguishes exactly one request from a valid prefix.
    let mut bytes = [0; CHECKED_ADD_REQUEST_BYTES + 1];
    let mut used = 0;
    loop {
        stream
            .set_read_timeout(Some(remaining(end)?))
            .map_err(io_error)?;
        match stream.read(&mut bytes[used..]) {
            Ok(0) => {
                remaining(end)?;
                return CheckedAddRequest::decode(&bytes[..used])
                    .map_err(PilotReceiveError::Payload);
            }
            Ok(n) => {
                used += n;
                if used == bytes.len() {
                    return Err(PilotReceiveError::Payload(HostRequestError::Length));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(io_error(error)),
        }
    }
}

/// The host, not the connected peer, supplies the installed app proof and
/// exact allowed resource target. A peer pin never authenticates the app.
pub struct RecoveredPilotTarget<'a> {
    pub app: RecoveredAppInput<'a>,
    pub resource: &'a ResourceScope,
    pub deadline: Instant,
}

#[derive(Debug, Eq, PartialEq)]
pub enum PilotSubmissionError {
    Receive(PilotReceiveError),
    Task(TaskError),
}

// Reject a stale app before consuming any frame. The ordinary receive
// path checks the peer again and submission rechecks the exact grant.
fn check_handoff(
    runtime: &mut LocalRuntime<'_>,
    stream: &UnixStream,
    peer: ExpectedPeer,
    target: &RecoveredPilotTarget<'_>,
) -> Result<(), PilotSubmissionError> {
    remaining(target.deadline).map_err(PilotSubmissionError::Receive)?;
    verify_connected_peer(stream, peer)
        .map_err(|e| PilotSubmissionError::Receive(PilotReceiveError::Peer(e)))?;
    let app = &target.app;
    runtime
        .client_for_recovered_installation(app.manifest, app.evidence, app.expected)
        .map_err(|error| {
            PilotSubmissionError::Task(TaskError::Binding(crate::bindings::BindingError::Client(
                error,
            )))
        })?;
    Ok(())
}

/// Hand a bounded request to the existing recovered-runtime admission checks.
/// Return only a host-held ticket. Starting, observing, and returning results
/// require their own checks and are not done here.
pub fn submit_pilot_request(
    runtime: &mut LocalRuntime<'_>,
    stream: UnixStream,
    peer: ExpectedPeer,
    target: RecoveredPilotTarget<'_>,
) -> Result<Ticket, PilotSubmissionError> {
    check_handoff(runtime, &stream, peer, &target)?;
    let request = receive_pilot_request(stream, peer, target.deadline)
        .map_err(PilotSubmissionError::Receive)?;
    runtime
        .submit_recovered_checked_add(
            target.app.manifest,
            target.app.evidence,
            target.app.expected,
            request.with_host_scope(target.resource, target.deadline),
        )
        .map_err(PilotSubmissionError::Task)
}

/// Host-held pending response. The exact stream and target are bound at
/// admission, so the caller cannot substitute a destination at completion.
/// The supervisor must supply an exclusive stream already tied to this
/// installed app; operating-system peer credentials alone do not do that.
pub struct PendingPilotReply<'a> {
    stream: UnixStream,
    target: RecoveredPilotTarget<'a>,
    ticket: Ticket,
    request_id: NonZeroU64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum PilotDeliveryError {
    Task(TaskError),
    NoCompletedResult,
    Deadline,
    Io(io::ErrorKind),
}

pub fn admit_pilot_reply<'a>(
    runtime: &mut LocalRuntime<'_>,
    mut stream: UnixStream,
    peer: ExpectedPeer,
    target: RecoveredPilotTarget<'a>,
) -> Result<PendingPilotReply<'a>, PilotSubmissionError> {
    check_handoff(runtime, &stream, peer, &target)?;
    let request =
        receive(&mut stream, peer, target.deadline).map_err(PilotSubmissionError::Receive)?;
    let ticket = runtime
        .submit_recovered_checked_add(
            target.app.manifest,
            target.app.evidence,
            target.app.expected,
            request.with_host_scope(target.resource, target.deadline),
        )
        .map_err(PilotSubmissionError::Task)?;
    Ok(PendingPilotReply {
        stream,
        target,
        ticket,
        request_id: request.request_id,
    })
}

impl PendingPilotReply<'_> {
    /// Status stays bound to the admitted target and never releases output.
    pub fn state(&self, runtime: &mut LocalRuntime<'_>) -> Result<TaskState, PilotDeliveryError> {
        remaining(self.target.deadline).map_err(|_| PilotDeliveryError::Deadline)?;
        let app = &self.target.app;
        let mut client = runtime
            .client_for_recovered_installation(app.manifest, app.evidence, app.expected)
            .map_err(|error| {
                PilotDeliveryError::Task(TaskError::Binding(crate::bindings::BindingError::Client(
                    error,
                )))
            })?;
        let snapshot = client
            .snapshot_for_resource(self.target.resource, &self.ticket)
            .map_err(PilotDeliveryError::Task)?;
        remaining(self.target.deadline).map_err(|_| PilotDeliveryError::Deadline)?;
        Ok(snapshot.state)
    }

    /// Finish only through the existing journal and fresh exact authority
    /// checks, then send only to the originating stream. The caller ends its
    /// request with a write-half close; dropping this handle ends the reply.
    /// Failure to send is not a cancellation, a retry, or durable replay.
    pub fn complete_and_reply(
        mut self,
        runtime: &mut LocalRuntime<'_>,
    ) -> Result<(), PilotDeliveryError> {
        remaining(self.target.deadline).map_err(|_| PilotDeliveryError::Deadline)?;
        let app = self.target.app;
        let snapshot = runtime
            .drive_recovered_installed_task(
                app.manifest,
                app.evidence,
                app.expected,
                self.target.resource,
                &self.ticket,
            )
            .map_err(PilotDeliveryError::Task)?;
        let (TaskState::Completed, Some(value)) = (snapshot.state, snapshot.result) else {
            return Err(PilotDeliveryError::NoCompletedResult);
        };
        let bytes = CheckedAddReply {
            request_id: self.request_id,
            value,
        }
        .encode();
        let end = self.target.deadline.min(
            Instant::now()
                .checked_add(MAX_RECEIVE)
                .ok_or(PilotDeliveryError::Deadline)?,
        );
        let mut pending = bytes.as_slice();
        while !pending.is_empty() {
            let timeout = remaining(end).map_err(|_| PilotDeliveryError::Deadline)?;
            self.stream
                .set_write_timeout(Some(timeout))
                .map_err(|e| PilotDeliveryError::Io(e.kind()))?;
            match self.stream.write(pending) {
                Ok(0) => return Err(PilotDeliveryError::Io(io::ErrorKind::WriteZero)),
                Ok(n) => pending = &pending[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(PilotDeliveryError::Deadline);
                }
                Err(e) => return Err(PilotDeliveryError::Io(e.kind())),
            }
        }
        Ok(())
    }
}

fn remaining(end: Instant) -> Result<Duration, PilotReceiveError> {
    let span = end.saturating_duration_since(Instant::now());
    if span.is_zero() {
        return Err(PilotReceiveError::Deadline);
    }
    Ok(span)
}

fn io_error(error: io::Error) -> PilotReceiveError {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => PilotReceiveError::Deadline,
        kind => PilotReceiveError::Io(kind),
    }
}
