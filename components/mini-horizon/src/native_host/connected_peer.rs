//! Check provenance of an already connected local stream before reading
//! anything. This is supplementary connection custody: a UID, GID or PID
//! does not establish app identity, approval, liveness, executable identity
//! or custody after a descriptor transfer.

use rustix::net::{
    AddressFamily, SocketType,
    sockopt::{socket_domain, socket_peercred, socket_type},
};
use std::{io, num::NonZeroU32, os::unix::net::UnixStream};

/// Pin an expected non-root supervised peer. The trusted supervisor
/// supplies these values and a fresh connection, never request bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedPeer {
    pub pid: NonZeroU32,
    pub uid: NonZeroU32,
    pub gid: NonZeroU32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerError {
    CredentialUnavailable,
    Mismatch,
    Io(io::ErrorKind),
}

/// Verify the connection type, connected state and kernel credential
/// snapshot without reading, writing or changing the descriptor.
pub fn verify_connected_peer(stream: &UnixStream, expected: ExpectedPeer) -> Result<(), PeerError> {
    let io_error = |error: io::Error| PeerError::Io(error.kind());
    if socket_type(stream).map_err(|error| io_error(error.into()))? != SocketType::STREAM
        || socket_domain(stream).map_err(|error| io_error(error.into()))? != AddressFamily::UNIX
    {
        return Err(PeerError::Io(io::ErrorKind::InvalidInput));
    }
    stream.peer_addr().map_err(io_error)?;
    let peer = socket_peercred(stream).map_err(|_| PeerError::CredentialUnavailable)?;
    if u32::try_from(peer.pid.as_raw_nonzero().get()).ok() != Some(expected.pid.get())
        || peer.uid.as_raw() != expected.uid.get()
        || peer.gid.as_raw() != expected.gid.get()
    {
        return Err(PeerError::Mismatch);
    }
    Ok(())
}
