#![cfg(target_os = "linux")]
use anp_core::{
    control::{
        AdvertCandidate, DiscoveryRecord, SuiteAllowList, discovery_destination, encode_discovery,
    },
    control_lifecycle::Event,
    envelope::{DISCOVERY_RECORD, EnvelopeParts, SignerEnrollment, SignerSet, sign},
    framing::{Frame, FrameType, Suite},
    local::{
        Clock, ObjectId, SCHEMA_VERSION, Validity,
        authorization::{
            AccessRequest, Authentication, Capability, LocalAuthentication, LocalPolicy, Scope,
        },
        keys::{KeyAlgorithm, KeyHandle, KeyProvider},
    },
};
use anp_keys_aws_lc::{AwsLcProofVerifier, VolatileKeyProvider};
use anp_transport_quic::{DraftIdentity, TlsCredentials};
use mini_horizon_anp_adapter::{
    draft_quic::{self, DraftProvisioning, DraftReceiver, ReceiverMode},
    peer_control::{CustodyUnavailable, InstalledPeer, PeerControl, PeerInstallation},
    *,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::{RootCertStore, pki_types::PrivatePkcs8KeyDer};
use std::{net::SocketAddr, sync::Arc, time::Duration};

struct At(u64);
impl Clock for At {
    fn now(&self) -> ClockReading {
        ClockReading::Trusted(self.0)
    }
}
fn oid(v: u8) -> ObjectId {
    ObjectId::new([v; 16]).unwrap()
}
fn bind() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}
struct Identity {
    keys: Arc<VolatileKeyProvider>,
    c: KeyHandle,
    p: KeyHandle,
    draft: Arc<DraftIdentity<VolatileKeyProvider>>,
}
impl Identity {
    fn new() -> Self {
        let mut keys = VolatileKeyProvider::new();
        let c = keys.generate(KeyAlgorithm::Ed25519).unwrap();
        let p = keys.generate(KeyAlgorithm::MlDsa65).unwrap();
        let keys = Arc::new(keys);
        let draft = Arc::new(DraftIdentity::new(keys.clone(), c, p).unwrap());
        Self { keys, c, p, draft }
    }
    fn id(&self) -> EndpointId {
        EndpointId::from_pinned_bytes(self.draft.pin())
    }
}
fn tls() -> (TlsCredentials, TlsCredentials) {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let issuer = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let make = |name: &str, usage| {
        let mut p = CertificateParams::new(vec![name.into()]).unwrap();
        p.extended_key_usages = vec![usage];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let key = KeyPair::generate().unwrap();
        let cert = p.signed_by(&key, &issuer).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(issuer.der().clone()).unwrap();
        TlsCredentials {
            certificate_chain: vec![cert.der().clone()],
            private_key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            peer_roots: roots,
        }
    };
    (
        make("localhost", ExtendedKeyUsagePurpose::ServerAuth),
        make("lab-client.invalid", ExtendedKeyUsagePurpose::ClientAuth),
    )
}
fn open(id: u32) -> Frame {
    let mut payload = Vec::new();
    for field in [b"service".as_slice(), b"inspect", b"destination"] {
        payload.extend_from_slice(&(field.len() as u16).to_be_bytes());
        payload.extend_from_slice(field);
    }
    payload.extend_from_slice(&1u32.to_be_bytes());
    payload.push(1);
    Frame::new(FrameType::Open, id, &payload).unwrap()
}

use anp_core::local::keys::PublicKey;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use zero_horizon_anp_upstream::{
    checkpoint::*,
    owner::{ActivePeer, OwnerActivation},
};
use zero_workload::OperatingMode;
use zh_platform::{
    anp_topology::DraftTopologyFence,
    durable::{DurableStore, FileDurableStore, PublisherBoundWitness},
    host_runtime::HostRuntime,
};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
fn hex(id: EndpointId) -> String {
    id.as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

// Only public enrollment material and signed advertisements cross process boundaries.
#[derive(Serialize, Deserialize)]
struct Boot {
    dir: PathBuf,
    local: Vec<u8>,
    remote: Vec<u8>,
    classical: Vec<u8>,
    pq: Vec<u8>,
    address: SocketAddr,
    master: bool,
    first: Vec<u8>,
    second: Vec<u8>,
}
impl Boot {
    fn new(local: &Identity, other: &Identity, address: SocketAddr, master: bool) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "zero-exchange-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let endpoint = other.id();
        let advert = |seq| {
            let r = DiscoveryRecord::try_new(
                endpoint,
                seq,
                95,
                150,
                &[Suite::Primary as u16],
                vec![AdvertCandidate {
                    priority: 1,
                    transport: TransportKind::Quic,
                    address,
                }],
            )
            .unwrap();
            sign(
                other.keys.as_ref(),
                other.c,
                other.p,
                &EnvelopeParts {
                    object_type: DISCOVERY_RECORD,
                    signer_key_id: oid(2),
                    sequence: seq,
                    issued_at: 95,
                    expires: 150,
                    payload: encode_discovery(&r).unwrap(),
                },
            )
            .unwrap()
        };
        Self {
            dir: dir.canonicalize().unwrap(),
            local: local.id().as_bytes().to_vec(),
            remote: endpoint.as_bytes().to_vec(),
            classical: other.keys.public_key(other.c).unwrap().as_bytes().to_vec(),
            pq: other.keys.public_key(other.p).unwrap().as_bytes().to_vec(),
            address,
            master,
            first: advert(1),
            second: advert(2),
        }
    }
    fn local(&self) -> EndpointId {
        EndpointId::from_pinned_bytes(self.local.as_slice().try_into().unwrap())
    }
    fn remote(&self) -> EndpointId {
        EndpointId::from_pinned_bytes(self.remote.as_slice().try_into().unwrap())
    }
    fn inputs(&self) -> (SignerEnrollment, SignerSet, LocalPolicy, AccessRequest) {
        let local = self.local();
        let endpoint = self.remote();
        let n = 2;
        let enrollment = SignerEnrollment {
            id: oid(n),
            endpoint,
            classical: PublicKey::new(KeyAlgorithm::Ed25519, self.classical.clone()).unwrap(),
            post_quantum: PublicKey::new(KeyAlgorithm::MlDsa65, self.pq.clone()).unwrap(),
            not_before: 90,
            expires: 180,
        };
        let mut signers = SignerSet::new();
        signers.enroll(enrollment.clone()).unwrap();
        let mut policy = LocalPolicy::new();
        policy.trust_local_issuer(local, 1).unwrap();
        let scope = Scope::new("discovery", "inspect", &discovery_destination(endpoint)).unwrap();
        policy.allow_scope(scope.clone()).unwrap();
        let id = oid(n + 10);
        policy
            .grant_from_local_operator(
                Capability {
                    schema_version: SCHEMA_VERSION,
                    id,
                    issuer: local,
                    subject: local,
                    audience: endpoint,
                    scope: scope.clone(),
                    validity: Validity::new(90, 180).unwrap(),
                    policy_epoch: 1,
                    extensions: vec![],
                },
                At(100).now(),
            )
            .unwrap();

        (
            enrollment,
            signers,
            policy,
            AccessRequest {
                capability_id: id,
                audience: endpoint,
                scope,
            },
        )
    }
    fn prepared(
        &self,
    ) -> mini_horizon_anp_adapter::peer_control::CustodiedInstallation<AwsLcProofVerifier> {
        let (enrollment, signers, policy, request) = self.inputs();
        let endpoint = self.remote();
        let peer = PeerDefinition {
            endpoint,
            candidates: vec![Candidate {
                priority: 1,
                transport: TransportKind::Quic,
                address: self.address,
            }],
        };
        let (role, peers, master) = if self.master {
            (Destination::ArcumHorizon, vec![], Some(peer))
        } else {
            (Destination::Node(endpoint), vec![peer], None)
        };
        PeerInstallation {
            topology: NodeFabric::new(self.local(), peers, master).unwrap(),
            peers: vec![InstalledPeer {
                role,
                request,
                enrollment,
                last_sequence: 0,
            }],
        }
        .prepare_custody(
            signers,
            AwsLcProofVerifier,
            policy,
            SuiteAllowList::closed_registry(),
            &At(100),
            &[9; 32],
        )
        .unwrap()
    }
    fn enroll(&self) -> Lab {
        let mut store = FileDurableStore::open(&self.dir).unwrap();
        let row = store
            .put(SLOT, 1, &self.prepared().enrollment_row().unwrap())
            .unwrap();
        store.checkpoint().unwrap();
        Lab::new(PublisherBoundWitness {
            publisher: "test".into(),
            generation: 1,
            sequence: 1,
            digest: row.digest,
        })
    }
    fn controls(&self, lab: &Lab) -> PeerControl<AwsLcProofVerifier> {
        lab.slot(self).restore(self.prepared()).unwrap()
    }
    fn activate(
        &self,
        lab: &Lab,
        host: HostRuntime,
        fence: DraftTopologyFence,
        accept: bool,
    ) -> ActivePeer {
        let profile = self.dir.join("profile.json");
        let slot = lab.slot(self);
        let cfg = serde_json::json!({"version":1,"accept_paired_control":accept,"local_node":host.local_node_id(),"destination":fence.peer_node_id().unwrap_or("arcum-master"),
 "local_pin":hex(self.local()),"remote_pin":hex(self.remote()),"signer":oid(2).as_bytes(),"capability":oid(12).as_bytes(),"address":self.address,"minimum_sequence":0,"publisher":slot.publisher,"generation":slot.generation,"witness_public_key":slot.witness_public_key,"valid_from_ms":now(),"expires_ms":now()+60000});
        fs::write(&profile, cfg.to_string()).unwrap();
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o600)).unwrap();
        let (enrollment, signers, policy, _) = self.inputs();
        let auth = LocalAuthentication::from_authenticated_local_operator(self.local());
        OwnerActivation {
            runtime: Arc::new(Mutex::new(host)),
            fence,
            profile,
            local: self.local(),
            enrollment,
            signers,
            policy,
            slot,
        }
        .activate(
            &[9; 32],
            &self.first,
            Authentication::LocalOperator(&auth),
            &At(100),
        )
        .unwrap()
    }
}

// Separate synthetic authority, with no production keys or hardware claims.
struct Lab {
    head: Arc<Mutex<PublisherBoundWitness>>,
    online: Arc<AtomicBool>,
}
impl Lab {
    fn new(w: PublisherBoundWitness) -> Self {
        Self {
            head: Arc::new(Mutex::new(w)),
            online: Arc::new(AtomicBool::new(true)),
        }
    }
    fn slot(&self, b: &Boot) -> OwnerSlot {
        let key = Ed25519KeyPair::from_seed_unchecked(&[41; 32]).unwrap();
        let state = self.head.clone();
        let online = self.online.clone();
        OwnerSlot {
            root: b.dir.clone(),
            publisher: "test".into(),
            generation: 1,
            witness_public_key: key.public_key().as_ref().try_into().unwrap(),
            authority: Box::new(move |prev, current, challenge| {
                if !online.load(Ordering::SeqCst) {
                    return Err(CustodyUnavailable);
                }
                let mut h = state.lock().unwrap();
                if let Some(old) = prev {
                    if old != &*h
                        || current.sequence != old.sequence + 1
                        || current.publisher != old.publisher
                        || current.generation != old.generation
                    {
                        return Err(CustodyUnavailable);
                    }
                    *h = current.clone();
                } else if &*h != current {
                    return Err(CustodyUnavailable);
                }
                Ok(key
                    .sign(&witness_message(prev, current, challenge))
                    .as_ref()
                    .try_into()
                    .unwrap())
            }),
        }
    }
}

fn recover_in_child() {
    let (b, head): (Boot, PublisherBoundWitness) =
        serde_json::from_reader(std::io::stdin()).unwrap();
    let lab = Lab::new(head);
    let mut control = b.controls(&lab);
    let operator = LocalAuthentication::from_authenticated_local_operator(b.local());
    let auth = Authentication::LocalOperator(&operator);
    let role = if b.master {
        Destination::ArcumHorizon
    } else {
        Destination::Node(b.remote())
    };
    assert!(matches!(
        control.admit(role, &b.first, auth, &At(100)),
        Err(anp_core::envelope::EnvelopeError::Replay)
    ));
    control.admit(role, &b.second, auth, &At(100)).unwrap();
    assert_eq!(control.observe(role, auth, &At(100)).unwrap().sequence, 2);
    println!("recovery-verified");
}
fn fresh_process(b: &Boot, lab: &Lab) {
    use std::process::{Command, Stdio};
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "owner_exchange", "--nocapture"])
        .env("ZH_TEST_PEER_CHILD", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(
        child.stdin.take().unwrap(),
        &(b, &*lab.head.lock().unwrap()),
    )
    .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("recovery-verified")
    );
}
async fn exchange(master: bool) {
    let a = Identity::new();
    let b = Identity::new();
    let actor = LocalAuthentication::from_authenticated_local_operator(a.id());
    let caller = Authentication::LocalOperator(&actor);
    let responder = LocalAuthentication::from_authenticated_local_operator(b.id());
    let local = Authentication::LocalOperator(&responder);
    let at = At(100);
    // The inbound source is authenticated by its identity pin, never by its
    // ephemeral port. Its synthetic advertised candidate is not dialed.
    let back = Boot::new(&b, &a, ([127, 0, 0, 1], 32011).into(), false);
    let server_lab = back.enroll();
    let worker = std::env::current_exe().unwrap();
    let mut host = HostRuntime::create(
        back.dir.join("sender"),
        &worker,
        [51; 32],
        OperatingMode::HostOs,
    )
    .unwrap();
    let (st, ct) = tls();
    let t = now();
    let node;
    let coordinator;
    let (paired, central, fence, address) = if master {
        host.record_arcum_installation_detected().unwrap();
        host.record_arcum_configuration_validated().unwrap();
        let fence = DraftTopologyFence::arcum_master(&host, t, t + 60000).unwrap();
        // Independent canonical master. Zero has only the outgoing master fence.
        let mut controls = back.controls(&server_lab);
        controls
            .admit(Destination::Node(a.id()), &back.first, local, &at)
            .unwrap();
        coordinator = controls;
        let r = DraftReceiver::bind(
            ReceiverMode::ArcumHorizon,
            &coordinator,
            a.id(),
            local,
            &at,
            b.draft.clone(),
            st,
        )
        .unwrap();
        let status = r.status(&coordinator, local, &at).unwrap();
        assert_eq!(status.mode, ReceiverMode::ArcumHorizon);
        (None, Some((r, &coordinator)), fence, status.bound)
    } else {
        let mut other = HostRuntime::create(
            back.dir.join("receiver"),
            &worker,
            [52; 32],
            OperatingMode::HostOs,
        )
        .unwrap();
        let key = host.local_node_public_key();
        let peer = other.local_node_public_key();
        let first = host
            .issue_local_group_invitation("lab-group", &host.local_node_id(), 1, t + 120000)
            .unwrap();
        host.apply_local_group_invitation(&first, key).unwrap();
        let second = host
            .issue_local_group_invitation("lab-group", &other.local_node_id(), 1, t + 120000)
            .unwrap();
        other.apply_local_group_invitation(&second, key).unwrap();
        let fence = DraftTopologyFence::local_peer(&host, &second, key, peer, t).unwrap();
        let reverse = DraftTopologyFence::local_peer(&other, &first, key, key, t).unwrap();
        node = back.activate(&server_lab, other, reverse, true);
        let r = node.bind_paired(local, &at, b.draft.clone(), st).unwrap();
        let addr = r.address(local, &at).unwrap();
        (Some(r), None, fence, addr)
    };
    let forward = Boot::new(&a, &b, address, master);
    let client_lab = forward.enroll();
    let client = forward.activate(&client_lab, host, fence, false);
    assert!(
        client
            .bind_paired(caller, &at, a.draft.clone(), tls().0)
            .is_err()
    );
    let (tx, rx) = tokio::sync::oneshot::channel();
    let decision = Frame::new(FrameType::Decision, 1, &[0, 0, 0, 1]).unwrap();
    let server = async {
        if let Some(r) = paired {
            let mut session = r.accept(local, &at).await.unwrap();
            assert_eq!(
                session.receive(local, &at).await.unwrap().1,
                Event::OpenRecorded { request_id: 1 }
            );
            session.send(local, &at, &decision).await.unwrap();
            rx.await.unwrap();
            // A different owner handle advances the durable veto while connected.
            back.controls(&server_lab)
                .revoke_capability(oid(12))
                .unwrap();
            assert!(matches!(
                session.receive(local, &at).await,
                Err(zero_horizon_anp_upstream::ControlError::Backend(
                    draft_quic::DraftPeerError::Discovery(_)
                ))
            ));
        } else {
            let (r, controls) = central.unwrap();
            let mut session = r.accept(controls, local, &at).await.unwrap();
            assert_eq!(
                session.receive(controls, local, &at).await.unwrap().1,
                Event::OpenRecorded { request_id: 1 }
            );
            session.send(controls, local, &at, &decision).await.unwrap();
            rx.await.unwrap();
            server_lab.online.store(false, Ordering::SeqCst);
            assert!(matches!(
                session.receive(controls, local, &at).await,
                Err(draft_quic::DraftPeerError::Discovery(_))
            ));
            assert!(session.is_closed());
        }
    };
    let sender = async {
        let mut session = client
            .connect(
                caller,
                &at,
                DraftProvisioning {
                    identity: a.draft.clone(),
                    tls: ct,
                    bind: bind(),
                    server_name: "localhost".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            session.send(caller, &at, &open(1)).await.unwrap(),
            Event::OpenRecorded { request_id: 1 }
        );
        assert_eq!(
            session.receive(caller, &at).await.unwrap().1,
            Event::DecisionRecorded {
                request_id: 1,
                allowed: false,
                reason: 1
            }
        );
        if !master {
            assert!(matches!(
                session.send(caller, &at, &open(1)).await,
                Err(zero_horizon_anp_upstream::ControlError::Backend(
                    draft_quic::DraftPeerError::Transport(
                        anp_core::transport::TransportError::UnexpectedFrame
                    )
                ))
            ));
        } else {
            client_lab.online.store(false, Ordering::SeqCst);
            assert!(matches!(
                session.send(caller, &at, &open(2)).await,
                Err(zero_horizon_anp_upstream::ControlError::Backend(
                    draft_quic::DraftPeerError::Discovery(_)
                ))
            ));
        }
        tx.send(()).unwrap();
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(server, sender);
    })
    .await
    .unwrap();
    drop(client);
    client_lab.online.store(true, Ordering::SeqCst);
    fresh_process(&forward, &client_lab);
    fs::remove_dir_all(forward.dir).unwrap();
    fs::remove_dir_all(back.dir).unwrap();
}
#[tokio::test]
async fn owner_exchange() {
    if std::env::var_os("ZH_TEST_PEER_CHILD").is_some() {
        recover_in_child();
        return;
    }
    exchange(false).await;
    exchange(true).await;
    assert!(remote_transport().is_err());
}
