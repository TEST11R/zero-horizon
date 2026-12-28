use super::*;
use crate::platform::{Owner, Provenance, SocketIdentity, read};
use arcum_domain::{
    common_authority::{Connection, ExecutionPolicy, Tool, request_digest},
    enrollment::{Ceiling, Generation},
    inventory::{InventoryResource, ResourceType},
};

struct Host {
    lab: Lab,
    socket: Option<UnixStream>,
    pin: Option<Provenance>,
    rotate: bool,
    withdraw: bool,
}
impl Owner for Host {
    fn provenance(&self, _: &SignedDispatch) -> Option<Provenance> {
        self.pin.clone()
    }
    fn take_stream(&mut self, expected: &Provenance) -> Option<UnixStream> {
        if self.pin.as_ref() != Some(expected) {
            return None;
        }
        self.socket.take()
    }
}
impl Custody for Host {
    fn current(&self, r: &SignedDispatch) -> Option<Snapshot> {
        self.lab.current(r)
    }
    fn consume_once(&mut self, r: &SignedDispatch, s: &Snapshot) -> bool {
        if self.rotate {
            self.pin.as_mut().unwrap().enrollment.revision += 1;
        }
        self.lab.consume_once(r, s)
    }
    fn commit_closed(&mut self, r: &SignedDispatch, s: &Snapshot, reply: &SignedReply) -> bool {
        if self.withdraw {
            self.pin = None;
        }
        self.lab.commit_closed(r, s, reply)
    }
}

fn provision() -> (Host, SignedDispatch, UnixStream) {
    let (mut lab, mut r) = fixture();
    let (socket, other) = UnixStream::pair().unwrap();
    let b = &mut r.dispatch.lease.binding;
    let t = ResourceType {
        id: "server".into(),
        version: 1,
    };
    let generation = Generation {
        id: Uuid::new_v4(),
        ship: b.ship,
        resource: b.resource,
        connector: b.connector,
        public_key: lab.snapshot.peer.device_key,
        generation: b.connector_generation,
        revision: 1,
        ceiling: Ceiling {
            read_only: true,
            capabilities: vec![Capability::FilesRead],
        },
        active: true,
        expires_at: Some(now().unwrap() + 60),
        install_token: None,
    };
    let connection = Connection {
        id: Uuid::new_v4(),
        ship: b.ship,
        resource: b.resource,
        connector: b.connector,
        generation: b.connector_generation,
        host_identity: [42; 32],
        observed_host_identity: [42; 32],
        allocation: None,
        revision: 1,
        active: true,
    };
    let resource = InventoryResource {
        id: b.resource,
        ship_id: b.ship,
        resource_type: t.clone(),
        name: "fixture".into(),
        revision: b.resource_revision,
    };
    let policy = ExecutionPolicy {
        ship: b.ship,
        resource: b.resource,
        capability: b.capability,
        revision: 1,
        policy_revision: b.policy_revision,
        max_lease_seconds: 30,
        concurrency_limit: 1,
        maintenance_allowed: false,
        active: true,
    };
    let tool = Tool {
        id: b.tool,
        resource_type: t,
        version: b.tool_version,
        adapter: b.adapter,
        adapter_version: b.adapter_version,
        capability: b.capability,
        active: true,
    };
    b.operation_digest = request_digest(
        &resource,
        &tool,
        &connection,
        &policy,
        b.grant,
        b.job,
        &r.dispatch.operation.canonical_bytes().unwrap(),
    );
    lab.snapshot.authority.binding = b.clone();
    r.lease_signature = SigningKey::from_bytes(&[7; 32])
        .sign(&r.dispatch.lease.signing_bytes())
        .to_bytes()
        .to_vec();
    let bytes = r.dispatch.signing_bytes().unwrap();
    r.dispatch_signature = SigningKey::from_bytes(&[8; 32])
        .sign(&bytes)
        .to_bytes()
        .to_vec();
    let pin = Provenance {
        socket: SocketIdentity::inspect(&socket).unwrap(),
        enrollment: generation,
        connection,
        resource,
        policy,
        tool,
        dispatch_digest: operation_digest(&bytes),
        valid_until: now().unwrap() + 60,
    };
    (
        Host {
            lab,
            socket: Some(socket),
            pin: Some(pin),
            rotate: false,
            withdraw: false,
        },
        r,
        other,
    )
}
const BUDGET: Duration = Duration::from_secs(3);

#[test]
fn exact_owner_handoff_and_one_shot() {
    let (mut h, r, other) = provision();
    let device = std::thread::spawn(move || respond(other, ""));
    let reply = read(&mut h, &r, BUDGET).unwrap();
    assert_eq!(reply.output, b"fixture");
    device.join().unwrap();
    assert!(h.lab.committed);
    assert!(matches!(read(&mut h, &r, BUDGET), Err(Failure::Unbound)));
}

#[test]
fn another_socket_with_same_credentials_is_not_the_channel() {
    let (mut h, r, _other) = provision();
    let (socket, mut other) = UnixStream::pair().unwrap();
    let a = h.pin.as_ref().unwrap().socket;
    let b = SocketIdentity::inspect(&socket).unwrap();
    assert_eq!((a.pid, a.uid, a.gid), (b.pid, b.uid, b.gid));
    assert_ne!(a.cookie, b.cookie);
    h.socket = Some(socket);
    assert!(matches!(read(&mut h, &r, BUDGET), Err(Failure::Denied)));
    assert_eq!(other.read(&mut [0]).unwrap(), 0);
    assert!(!h.lab.used);
}

#[test]
fn bad_pins_never_consume_authority() {
    for fault in 0..16 {
        let (mut h, mut r, _other) = provision();
        let p = h.pin.as_mut().unwrap();
        match fault {
            0 => p.enrollment.active = false,
            1 => p.enrollment.expires_at = Some(1),
            2 => p.enrollment.generation += 1,
            3 => p.enrollment.public_key = [3; 32],
            4 => p.enrollment.ceiling.capabilities.clear(),
            5 => p.connection.observed_host_identity = [9; 32],
            6 => p.connection.revision += 1,
            7 => p.tool.version += 1,
            8 => p.policy.active = false,
            9 => p.dispatch_digest[0] ^= 1,
            10 => p.socket.pid += 1,
            11 => p.valid_until = 1,
            12 => p.resource.ship_id = Uuid::new_v4(),
            13 => r.dispatch_signature[0] ^= 1,
            14 => r.lease_signature[0] ^= 1,
            _ => h.pin = None,
        }
        assert!(read(&mut h, &r, BUDGET).is_err(), "fault {fault}");
        assert!(!h.lab.used);
        if fault != 10 {
            assert!(h.socket.is_some());
        }
    }
}

#[test]
fn rotation_after_claim_stops_the_write() {
    let (mut h, r, mut other) = provision();
    h.rotate = true;
    assert!(matches!(read(&mut h, &r, BUDGET), Err(Failure::Uncertain)));
    assert_eq!(other.read(&mut [0]).unwrap(), 0);
    assert!(h.lab.used && !h.lab.committed);
}

#[test]
fn no_disclosure_on_missing_closure_or_lost_readback() {
    for withdraw in [false, true] {
        let (mut h, r, other) = provision();
        h.lab.closed = withdraw;
        h.withdraw = withdraw;
        let device = std::thread::spawn(move || respond(other, ""));
        assert!(matches!(read(&mut h, &r, BUDGET), Err(Failure::Uncertain)));
        device.join().unwrap();
        assert_eq!(h.lab.committed, withdraw);
    }
}

#[test]
fn current_grant_lost_after_commit_even_when_provenance_unchanged() {
    let (mut host, request, remote) = provision();
    host.lab.revoke_at_commit = true;
    let original = host.pin.clone();
    let worker = std::thread::spawn(move || respond(remote, ""));
    let result = read(&mut host, &request, BUDGET);
    worker.join().unwrap();
    assert!(host.lab.used && host.lab.committed);
    assert!(host.pin == original);
    assert!(matches!(result, Err(Failure::Uncertain)));
    assert!(host.socket.is_none(), "one-shot stream consumed");
    assert!(matches!(
        read(&mut host, &request, BUDGET),
        Err(Failure::Denied)
    ));
}
