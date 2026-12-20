//! SDK arithmetic pilot client for an externally provisioned exclusive
//! connection. This does not discover hosts or provision app authority.

use super::{CHECKED_ADD_REPLY_BYTES, CheckedAddReply, CheckedAddRequest, HostReplyError};
use crate::native_host::connected_peer::{ExpectedPeer, PeerError, verify_connected_peer};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::num::NonZeroU64;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

const MAX_CALL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PilotClientError {
    Peer(PeerError),
    Deadline,
    Io(io::ErrorKind),
    Reply(HostReplyError),
}

/// The SDK owns the exclusive stream until the reply is read or the handle
/// is dropped. A failed read says nothing about whether the host executed.
pub struct PendingCheckedAdd {
    stream: UnixStream,
    request: NonZeroU64,
    deadline: Instant,
}

/// Submit exactly one typed request on an externally provisioned stream.
/// Independently supplied host peer credentials are checked before writes.
/// Never provide a clone or choose the host pin from the stream itself.
pub fn send_checked_add(
    mut stream: UnixStream,
    host: ExpectedPeer,
    request: CheckedAddRequest,
    deadline: Instant,
) -> Result<PendingCheckedAdd, PilotClientError> {
    let deadline = deadline.min(
        Instant::now()
            .checked_add(MAX_CALL)
            .ok_or(PilotClientError::Deadline)?,
    );
    remaining(deadline)?;
    verify_connected_peer(&stream, host).map_err(PilotClientError::Peer)?;
    stream.set_nonblocking(false).map_err(io_error)?;
    let bytes = request.encode();
    let mut pending = bytes.as_slice();
    while !pending.is_empty() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(io_error)?;
        match stream.write(pending) {
            Ok(0) => return Err(PilotClientError::Io(io::ErrorKind::WriteZero)),
            Ok(n) => pending = &pending[n..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => return Err(io_error(error)),
        }
    }
    remaining(deadline)?;
    stream.shutdown(Shutdown::Write).map_err(io_error)?;
    Ok(PendingCheckedAdd {
        stream,
        request: request.request_id,
        deadline,
    })
}

impl PendingCheckedAdd {
    /// Consume one complete reply and require EOF, rather than accepting a
    /// valid prefix or a message for another request. This never resubmits.
    pub fn receive(mut self) -> Result<CheckedAddReply, PilotClientError> {
        let mut bytes = [0; CHECKED_ADD_REPLY_BYTES + 1];
        let mut used = 0;
        loop {
            self.stream
                .set_read_timeout(Some(remaining(self.deadline)?))
                .map_err(io_error)?;
            match self.stream.read(&mut bytes[used..]) {
                Ok(0) => {
                    remaining(self.deadline)?;
                    return CheckedAddReply::decode(&bytes[..used], self.request)
                        .map_err(PilotClientError::Reply);
                }
                Ok(n) => {
                    used += n;
                    if used == bytes.len() {
                        return Err(PilotClientError::Reply(HostReplyError::Length));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                Err(error) => return Err(io_error(error)),
            }
        }
    }
}

fn remaining(end: Instant) -> Result<Duration, PilotClientError> {
    let duration = end.saturating_duration_since(Instant::now());
    if duration.is_zero() {
        Err(PilotClientError::Deadline)
    } else {
        Ok(duration)
    }
}

fn io_error(error: io::Error) -> PilotClientError {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => PilotClientError::Deadline,
        kind => PilotClientError::Io(kind),
    }
}
