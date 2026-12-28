//! Host OS private-stream adapter for a single already claimed Arcum file read.
//! No listener, stream discovery, issuer, process launcher or fallback.
//! The host supplies the authenticated platform channel and durable custody.
//! An enrolled polling connection cannot supply either.
#![forbid(unsafe_code)]
#![cfg(unix)]

#[cfg(target_os = "linux")]
pub mod platform;

use arcum_domain::{
    execution_authority::{CurrentAuthority, operation_digest, verify_exact_lease},
    read_wire::{self, SignedDispatch, SignedReply},
    typed_read::ReadRequest,
    verify_execution_outcome,
};
use std::{
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Unbound,
    Denied,
    /// The durable claim may already have been consumed. Never retry.
    Uncertain,
}

/// Derived by trusted host code from the current enrollment and supervisor,
/// independently of the signed frame. Connector UUID alone is insufficient.
#[derive(Clone, PartialEq, Eq)]
pub struct Peer {
    pub ship: [u8; 16],
    pub resource: [u8; 16],
    pub connector: [u8; 16],
    pub generation: u64,
    pub device_key: [u8; 32],
}
pub struct Snapshot {
    pub authority: CurrentAuthority,
    pub dispatch_key: [u8; 32],
    pub peer: Peer,
}

/// Implement only on the host side. All methods must fail closed on stale
/// storage or missing current authority. Never infer closure from EOF.
pub trait Custody {
    /// Resolve the current exact job, enrollment, grant and generation.
    /// Also read back the exact completed attempt before disclosure: a
    /// committed outcome does not make its grant reusable or override
    /// revocation. Return None on any unavailable or stale authority.
    fn current(&self, request: &SignedDispatch) -> Option<Snapshot>;
    /// Atomically compare the live snapshot and exact claimed request/revision,
    /// consume the lease nonce once durably, and bind the independent observer.
    /// Return false on replay, revocation or any uncertainty. No reset on failure.
    fn consume_once(&mut self, request: &SignedDispatch, expected: &Snapshot) -> bool;
    /// Check independent process closure, revalidate current authority and
    /// expiry, and durably commit this exact signed outcome before disclosure.
    fn commit_closed(
        &mut self,
        request: &SignedDispatch,
        expected: &Snapshot,
        reply: &SignedReply,
    ) -> bool;
}

pub struct BoundStream(Channel);
struct Channel {
    stream: UnixStream,
    peer: Peer,
    deadline: Instant,
}
impl BoundStream {
    /// The caller owns peer authentication. Use only the dedicated, already
    /// authenticated host stream for this exact enrollment, never a client FD.
    pub fn new(stream: UnixStream, peer: Peer, budget: Duration) -> Result<Self, Failure> {
        if budget.is_zero() || budget > Duration::from_secs(10) {
            return Err(Failure::Denied);
        }
        Ok(Self(Channel {
            stream,
            peer,
            deadline: Instant::now() + budget,
        }))
    }
}
impl Channel {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(io::ErrorKind::TimedOut.into())
    }
}
impl Read for Channel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}
impl Write for Channel {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}
fn checked(
    request: &SignedDispatch,
    s: &Snapshot,
    channel: &Channel,
    expected_digest: [u8; 32],
) -> Option<()> {
    verify_for_peer(request, s, &channel.peer, expected_digest)?;
    channel.remaining().ok()?;
    Some(())
}

fn verify_for_peer(
    request: &SignedDispatch,
    s: &Snapshot,
    peer: &Peer,
    expected_digest: [u8; 32],
) -> Option<()> {
    let d = &request.dispatch;
    let b = &d.lease.binding;
    let p = &s.peer;
    let n = now()?;
    if !matches!(d.operation, ReadRequest::FileRead { .. })
        || !request.payload.is_empty()
        || p != peer
        || p.ship != *b.ship.as_bytes()
        || p.resource != *b.resource.as_bytes()
        || p.connector != *b.connector.as_bytes()
        || p.generation != b.connector_generation
        || p.device_key == [0; 32]
        || p.device_key == s.dispatch_key
        || p.device_key == s.authority.issuer_public_key
        || d.claimed_at > n
        || expected_digest != b.operation_digest
    {
        return None;
    }
    let (lease, dispatch) = request.signatures().ok()?;
    verify_exact_lease(&d.lease, &lease, &s.authority, n).ok()?;
    verify_execution_outcome(&s.dispatch_key, &d.signing_bytes().ok()?, &dispatch).ok()?;
    Some(())
}

/// Consume the stream even on failure. No automatic retries or output on
/// ambiguous completion. Visibility policy still applies to the returned bytes.
pub fn exchange(
    custody: &mut impl Custody,
    channel: Option<BoundStream>,
    request: &SignedDispatch,
) -> Result<SignedReply, Failure> {
    let channel = channel.ok_or(Failure::Unbound)?;
    let parameters = request
        .dispatch
        .operation
        .canonical_bytes()
        .map_err(|_| Failure::Denied)?;
    exchange_checked(custody, channel, request, operation_digest(&parameters))
}

fn exchange_checked(
    custody: &mut impl Custody,
    channel: BoundStream,
    request: &SignedDispatch,
    expected_digest: [u8; 32],
) -> Result<SignedReply, Failure> {
    let BoundStream(mut io) = channel;
    let initial = custody.current(request).ok_or(Failure::Denied)?;
    checked(request, &initial, &io, expected_digest).ok_or(Failure::Denied)?;
    let mut frame = Vec::new();
    read_wire::send_dispatch(&mut frame, request).map_err(|_| Failure::Denied)?;
    let ttl = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(request.dispatch.lease.expires_at))
        .and_then(|end| end.duration_since(SystemTime::now()).ok())
        .ok_or(Failure::Denied)?;
    io.deadline = io
        .deadline
        .min(Instant::now() + ttl.min(Duration::from_secs(10)));
    if !custody.consume_once(request, &initial) {
        return Err(Failure::Uncertain);
    }
    let before = current_same(custody, request, &initial).ok_or(Failure::Uncertain)?;
    checked(request, &before, &io, expected_digest).ok_or(Failure::Uncertain)?;
    io.write_all(&frame).map_err(|_| Failure::Uncertain)?;
    io.stream
        .shutdown(Shutdown::Write)
        .map_err(|_| Failure::Uncertain)?;
    let reply = read_wire::receive_reply(&mut io).map_err(|_| Failure::Uncertain)?;
    if !matches!(io.read(&mut [0]), Ok(0)) {
        return Err(Failure::Uncertain);
    }
    let after = current_same(custody, request, &initial).ok_or(Failure::Uncertain)?;
    checked(request, &after, &io, expected_digest).ok_or(Failure::Uncertain)?;
    reply
        .verify(
            &request.dispatch,
            &after.peer.device_key,
            now().ok_or(Failure::Uncertain)?,
        )
        .map_err(|_| Failure::Uncertain)?;
    if io.remaining().is_err() || !custody.commit_closed(request, &after, &reply) {
        return Err(Failure::Uncertain);
    }
    // A durable closure is not a release grant. Exact current authorization
    // can change during the commit even when socket provenance is unchanged.
    // Revalidate once at disclosure, never retry the consumed operation.
    let disclosure = current_same(custody, request, &initial).ok_or(Failure::Uncertain)?;
    checked(request, &disclosure, &io, expected_digest).ok_or(Failure::Uncertain)?;
    if io.remaining().is_err() || now().is_none_or(|n| n >= request.dispatch.lease.expires_at) {
        return Err(Failure::Uncertain);
    }
    Ok(reply)
}

fn current_same(
    custody: &impl Custody,
    request: &SignedDispatch,
    initial: &Snapshot,
) -> Option<Snapshot> {
    let current = custody.current(request)?;
    if current.peer != initial.peer
        || current.dispatch_key != initial.dispatch_key
        || current.authority.issuer_public_key != initial.authority.issuer_public_key
    {
        return None;
    }
    Some(current)
}

#[cfg(test)]
mod tests;
