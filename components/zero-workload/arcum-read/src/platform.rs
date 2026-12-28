//! One-shot handoff from the trusted platform. No open/connect/listen API.
//! The embedding owns the authenticated channel, live enrollment, Guard
//! authorization, replay fence and independent closure. A poll is not a grant.
use super::*;
use arcum_domain::{
    common_authority::{Connection, ExecutionPolicy, Tool, request_digest},
    enrollment::Generation,
    execution_authority::Capability,
    inventory::InventoryResource,
};
use rustix::net::sockopt::{socket_cookie, socket_peercred};

/// Kernel identity captured by the owner at authenticated handoff. Never
/// accept these fields from a device, app, or untrusted descriptor sender.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SocketIdentity {
    pub cookie: u64,
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}
impl SocketIdentity {
    pub fn inspect(stream: &UnixStream) -> Option<Self> {
        let c = socket_peercred(stream).ok()?;
        let cookie = socket_cookie(stream).ok()?;
        let pid = u32::try_from(c.pid.as_raw_nonzero().get()).ok()?;
        (cookie != 0 && pid != 0).then_some(Self {
            cookie,
            pid,
            uid: c.uid.as_raw(),
            gid: c.gid.as_raw(),
        })
    }
}

/// Host-only view of the live authorization for this specific stream. The
/// owner obtains the enrollment, connection and policy from its native
/// resolver and the dispatch digest from the committed signed request.
#[derive(Clone, PartialEq, Eq)]
pub struct Provenance {
    pub socket: SocketIdentity,
    pub enrollment: Generation,
    pub connection: Connection,
    pub resource: InventoryResource,
    pub policy: ExecutionPolicy,
    pub tool: Tool,
    pub dispatch_digest: [u8; 32],
    pub valid_until: u64,
}

/// Implement only at the platform owner. Resolve the exact current signed-in
/// principal, AMF admission, and independently authenticated endpoint each
/// time. Return None on unavailable, ambiguous, expired or revoked state.
/// The existing custody CAS must check these same pins at consumption and
/// completion. Never issue a replacement connection for an uncertain send.
pub trait Owner: Custody {
    fn provenance(&self, request: &SignedDispatch) -> Option<Provenance>;
    fn take_stream(&mut self, expected: &Provenance) -> Option<UnixStream>;
}

impl Provenance {
    fn peer(&self) -> Peer {
        let g = &self.enrollment;
        Peer {
            ship: *g.ship.as_bytes(),
            resource: *g.resource.as_bytes(),
            connector: *g.connector.as_bytes(),
            generation: g.generation,
            device_key: g.public_key,
        }
    }
    fn digest(&self, r: &SignedDispatch) -> Option<[u8; 32]> {
        let d = &r.dispatch;
        let b = &d.lease.binding;
        let (g, c, x, t, p) = (
            &self.enrollment,
            &self.connection,
            &self.resource,
            &self.tool,
            &self.policy,
        );
        let n = now()?;
        if !matches!(d.operation, ReadRequest::FileRead { .. })
            || !r.payload.is_empty()
            || self.valid_until <= n
            || self.valid_until < d.lease.expires_at
            || !g.active
            || g.id.is_nil()
            || g.revision == 0
            || g.generation == 0
            || g.public_key == [0; 32]
            || g.expires_at.is_some_and(|exp| exp < d.lease.expires_at)
            || !g.ceiling.valid()
            || !g.ceiling.capabilities.contains(&Capability::FilesRead)
            || g.ship != b.ship
            || g.resource != b.resource
            || g.connector != b.connector
            || g.generation != b.connector_generation
            || !c.active
            || c.id.is_nil()
            || c.revision == 0
            || c.ship != g.ship
            || c.resource != g.resource
            || c.connector != g.connector
            || c.generation != g.generation
            || c.host_identity == [0; 32]
            || c.host_identity != c.observed_host_identity
            || c.allocation.is_some()
            || x.id != g.resource
            || x.ship_id != g.ship
            || x.revision != b.resource_revision
            || !t.active
            || t.resource_type != x.resource_type
            || t.id != b.tool
            || t.version != b.tool_version
            || t.adapter != b.adapter
            || t.adapter_version != b.adapter_version
            || t.capability != Capability::FilesRead
            || !p.active
            || p.ship != g.ship
            || p.resource != g.resource
            || p.policy_revision != b.policy_revision
            || p.capability != t.capability
            || p.revision == 0
            || p.concurrency_limit == 0
            || d.lease.expires_at.checked_sub(d.lease.issued_at)? > p.max_lease_seconds
            || operation_digest(&d.signing_bytes().ok()?) != self.dispatch_digest
        {
            return None;
        }
        let digest = request_digest(
            x,
            t,
            c,
            p,
            b.grant,
            b.job,
            &d.operation.canonical_bytes().ok()?,
        );
        (digest == b.operation_digest).then_some(digest)
    }
}

struct Pinned<'a, T> {
    owner: &'a mut T,
    pin: Provenance,
}
impl<T: Owner> Pinned<'_, T> {
    fn current_pin(&self, r: &SignedDispatch) -> bool {
        now().is_some_and(|t| t < self.pin.valid_until)
            && self.owner.provenance(r).as_ref() == Some(&self.pin)
    }
}
impl<T: Owner> Custody for Pinned<'_, T> {
    fn current(&self, r: &SignedDispatch) -> Option<Snapshot> {
        let s = self.owner.current(r)?;
        (self.current_pin(r)
            && s.dispatch_key != s.authority.issuer_public_key
            && s.peer == self.pin.peer())
        .then_some(s)
    }
    fn consume_once(&mut self, r: &SignedDispatch, s: &Snapshot) -> bool {
        self.current_pin(r) && self.owner.consume_once(r, s)
    }
    fn commit_closed(&mut self, r: &SignedDispatch, s: &Snapshot, reply: &SignedReply) -> bool {
        self.current_pin(r) && self.owner.commit_closed(r, s, reply) && self.current_pin(r)
    }
}

/// One bounded native file read. A descriptor is consumed even when its
/// credentials differ. No lookup by path or automatic reconnect.
pub fn read(
    owner: &mut impl Owner,
    r: &SignedDispatch,
    budget: Duration,
) -> Result<SignedReply, Failure> {
    if budget.is_zero() || budget > Duration::from_secs(10) {
        return Err(Failure::Denied);
    }
    let start = Instant::now();
    let pin = owner.provenance(r).ok_or(Failure::Unbound)?;
    let digest = pin.digest(r).ok_or(Failure::Denied)?;
    // Reject malformed signatures before consuming a provisioned descriptor.
    let mut pinned = Pinned { owner, pin };
    let snapshot = pinned.current(r).ok_or(Failure::Denied)?;
    let peer = pinned.pin.peer();
    verify_for_peer(r, &snapshot, &peer, digest).ok_or(Failure::Denied)?;
    if start.elapsed() >= budget {
        return Err(Failure::Denied);
    }
    let socket = pinned
        .owner
        .take_stream(&pinned.pin)
        .ok_or(Failure::Unbound)?;
    if SocketIdentity::inspect(&socket) != Some(pinned.pin.socket) {
        return Err(Failure::Denied);
    }
    let mut bound = BoundStream::new(socket, peer, budget)?;
    bound.0.deadline = start + budget;
    exchange_checked(&mut pinned, bound, r, digest)
}
