use super::*;
use arcum_domain::{
    execution_authority::*,
    read_wire::{Receipt, ResultState},
    typed_read::ReadDispatch,
};
use ed25519_dalek::{Signer, SigningKey};
use uuid::Uuid;
struct Lab {
    snapshot: Snapshot,
    used: bool,
    closed: bool,
    committed: bool,
    revoke: bool,
    revoke_at_commit: bool,
}
impl Custody for Lab {
    fn current(&self, _: &SignedDispatch) -> Option<Snapshot> {
        let s = &self.snapshot;
        Some(Snapshot {
            authority: s.authority.clone(),
            peer: s.peer.clone(),
            dispatch_key: s.dispatch_key,
        })
    }
    fn consume_once(&mut self, _: &SignedDispatch, _: &Snapshot) -> bool {
        if self.used {
            return false;
        }
        self.used = true;
        if self.revoke {
            self.snapshot.authority.active = false;
        }
        true
    }
    fn commit_closed(&mut self, _: &SignedDispatch, _: &Snapshot, _: &SignedReply) -> bool {
        self.committed = self.closed;
        if self.committed && self.revoke_at_commit {
            self.snapshot.authority.active = false;
        }
        self.committed
    }
}
fn fixture() -> (Lab, SignedDispatch) {
    let key = SigningKey::from_bytes(&[7; 32]);
    let dispatch_key = SigningKey::from_bytes(&[8; 32]);
    let n = now().unwrap();
    let operation = ReadRequest::FileRead {
        path: "docs/a".into(),
        offset: 0,
        length: 7,
    };
    let id = Uuid::new_v4;
    let binding = Binding {
        ship: id(),
        actor_kind: Actor::McpClient,
        actor: id(),
        membership_or_delegation: id(),
        authority_revision: 2,
        grant: id(),
        grant_revision: 3,
        policy_revision: 4,
        resource: id(),
        resource_revision: 5,
        connector: id(),
        connector_generation: 6,
        issuer: id(),
        issuer_generation: 7,
        tool: id(),
        tool_version: 8,
        adapter: id(),
        adapter_version: 9,
        capability: Capability::FilesRead,
        operation_digest: operation_digest(&operation.canonical_bytes().unwrap()),
        job: id(),
    };
    let lease = Lease {
        binding: binding.clone(),
        nonce: id(),
        issued_at: n,
        expires_at: n + 30,
    };
    let current = CurrentAuthority {
        binding,
        issuer_public_key: key.verifying_key().to_bytes(),
        active: true,
        mode: Mode::Ready,
        read_only: true,
        maintenance_allowed: false,
        valid_until: n + 40,
        max_lease_seconds: 30,
    };

    let peer = Peer {
        ship: *current.binding.ship.as_bytes(),
        resource: *current.binding.resource.as_bytes(),
        connector: *current.binding.connector.as_bytes(),
        generation: 6,
        device_key: SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes(),
    };
    let lease_signature = key.sign(&lease.signing_bytes()).to_bytes().to_vec();
    let dispatch = ReadDispatch {
        lease,
        operation,
        request: id(),
        job_revision: 2,
        claimed_at: n,
    };
    let dispatch_signature = dispatch_key
        .sign(&dispatch.signing_bytes().unwrap())
        .to_bytes()
        .to_vec();
    (
        Lab {
            snapshot: Snapshot {
                authority: current,
                peer,
                dispatch_key: dispatch_key.verifying_key().to_bytes(),
            },
            used: false,
            closed: true,
            committed: false,
            revoke: false,
            revoke_at_commit: false,
        },
        SignedDispatch {
            dispatch,
            lease_signature,
            dispatch_signature,
            payload: vec![],
        },
    )
}
fn pair(l: &Lab) -> (BoundStream, UnixStream) {
    let (a, b) = UnixStream::pair().unwrap();
    (
        BoundStream::new(a, l.snapshot.peer.clone(), Duration::from_secs(3)).unwrap(),
        b,
    )
}
fn respond(mut remote: UnixStream, fault: &str) {
    let req = read_wire::receive_dispatch(&mut remote).unwrap();
    let mut output = b"fixture".to_vec();
    let mut receipt = Receipt::new(
        &req.dispatch,
        ResultState::Succeeded,
        &output,
        now().unwrap(),
    )
    .unwrap();
    if fault == "mismatch" {
        receipt.request = Uuid::new_v4()
    }
    let key = SigningKey::from_bytes(&[if fault == "wrong key" { 10 } else { 9 }; 32]);
    let receipt_signature = key.sign(&receipt.signing_bytes()).to_bytes().to_vec();
    let outcome_signature = key
        .sign(&receipt.outcome_signing_bytes())
        .to_bytes()
        .to_vec();
    if fault == "corrupt" {
        output[0] ^= 1;
    }
    read_wire::send_reply(
        &mut remote,
        &SignedReply {
            receipt,
            output,
            receipt_signature,
            outcome_signature,
        },
    )
    .unwrap();
    if fault == "extra" {
        remote.write_all(&[1]).unwrap()
    }
}
#[test]
fn signed_read_consumed_once() {
    let (mut l, r) = fixture();
    let (io, b) = pair(&l);
    let worker = std::thread::spawn(move || respond(b, ""));
    let reply = exchange(&mut l, Some(io), &r).unwrap();
    worker.join().unwrap();
    assert_eq!(reply.output, b"fixture");
    assert!(l.committed);
    let (io, mut b) = pair(&l);
    assert!(exchange(&mut l, Some(io), &r).is_err());
    assert_eq!(b.read(&mut [0]).unwrap(), 0);
}
#[test]
fn refuse_before_write() {
    for fault in 0..10 {
        let (mut l, mut r) = fixture();
        let (mut io, mut b) = pair(&l);
        match fault {
            0 => io.0.peer.ship = [0; 16],
            1 => io.0.peer.generation += 1,
            2 => io.0.peer.resource = [0; 16],
            3 => l.snapshot.authority.active = false,
            4 => l.snapshot.authority.valid_until = 1,
            5 => r.dispatch_signature[0] ^= 1,
            6 => r.lease_signature[0] ^= 1,
            7 => l.revoke = true,
            8 => r.payload.push(1),
            _ => io.0.peer.device_key = [0; 32],
        }
        assert!(exchange(&mut l, Some(io), &r).is_err());
        assert_eq!(b.read(&mut [0]).unwrap(), 0);
        assert_eq!(l.used, fault == 7);
    }
}
#[test]
fn no_disclosure_without_both_proofs_and_clean_end() {
    for fault in ["mismatch", "wrong key", "extra", "corrupt", "not closed"] {
        let (mut l, r) = fixture();
        l.closed = fault != "not closed";
        let (io, b) = pair(&l);
        let worker = std::thread::spawn(move || respond(b, fault));
        assert!(matches!(
            exchange(&mut l, Some(io), &r),
            Err(Failure::Uncertain)
        ));
        worker.join().unwrap();
        assert!(l.used && !l.committed);
    }
}
#[test]
fn absent_or_stalled_channel() {
    let (mut l, r) = fixture();
    assert!(matches!(exchange(&mut l, None, &r), Err(Failure::Unbound)));
    assert!(!l.used);
    let (mut io, _b) = pair(&l);
    io.0.deadline = Instant::now() + Duration::from_millis(700);
    assert!(matches!(
        exchange(&mut l, Some(io), &r),
        Err(Failure::Uncertain)
    ));
    assert!(l.used && !l.committed);
}
#[test]
fn valid_frame_without_eof_stays_unresolved() {
    let (mut l, r) = fixture();
    let (mut io, b) = pair(&l);
    let _kept_open = b.try_clone().unwrap();
    io.0.deadline = Instant::now() + Duration::from_secs(2);
    let worker = std::thread::spawn(move || respond(b, ""));
    assert!(matches!(
        exchange(&mut l, Some(io), &r),
        Err(Failure::Uncertain)
    ));
    worker.join().unwrap();
    assert!(l.used && !l.committed);
}

#[cfg(target_os = "linux")]
mod platform;

#[test]
fn current_grant_lost_after_durable_commit_withholds_result() {
    let (mut lab, request) = fixture();
    lab.revoke_at_commit = true;
    let (channel, remote) = pair(&lab);
    let worker = std::thread::spawn(move || respond(remote, ""));
    let result = exchange(&mut lab, Some(channel), &request);
    worker.join().unwrap();
    assert!(lab.used && lab.committed);
    assert!(matches!(result, Err(Failure::Uncertain)));
}
