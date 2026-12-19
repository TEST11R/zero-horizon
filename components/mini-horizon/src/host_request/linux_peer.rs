//! Input-only fixture boundary on a fresh stream supplied by a supervisor.
//! Connection custody and valid bytes do not authorize an app or operation.

use super::{CHECKED_ADD_REQUEST_BYTES, CheckedAddRequest, HostRequestError};
use crate::{
    bindings::ResourceScope,
    host_startup::RecoveredAppInput,
    local_runtime::LocalRuntime,
    native_host::connected_peer::{ExpectedPeer, PeerError, verify_connected_peer},
    tasks::{TaskError, Ticket},
};
use std::io::{self, Read};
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
    let now = Instant::now();
    let end = deadline.min(
        now.checked_add(MAX_RECEIVE)
            .ok_or(PilotReceiveError::Deadline)?,
    );
    remaining(end)?;
    verify_connected_peer(&stream, peer).map_err(PilotReceiveError::Peer)?;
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

/// Hand a bounded request to the existing recovered-runtime admission checks.
/// Return only a host-held ticket. Starting, observing, and returning results
/// require their own checks and are not done here.
pub fn submit_pilot_request(
    runtime: &mut LocalRuntime<'_>,
    stream: UnixStream,
    peer: ExpectedPeer,
    target: RecoveredPilotTarget<'_>,
) -> Result<Ticket, PilotSubmissionError> {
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
