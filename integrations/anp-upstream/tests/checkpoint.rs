#![cfg(unix)]
use anp_core::{
    control::{
        AdvertCandidate, DiscoveryRecord, SuiteAllowList, discovery_destination, encode_discovery,
    },
    envelope::{DISCOVERY_RECORD, EnvelopeParts, SignerEnrollment, SignerSet, sign},
    framing::Suite,
    identity::construction2_endpoint_pin,
    local::{
        Clock, ObjectId, SCHEMA_VERSION, Validity,
        authorization::{
            AccessRequest, Authentication, Capability, LocalAuthentication, LocalPolicy, Scope,
        },
        keys::{KeyAlgorithm, KeyProvider},
    },
};
use anp_keys_aws_lc::{AwsLcProofVerifier, VolatileKeyProvider};
use mini_horizon_anp_adapter::{
    peer_control::{InstalledPeer, PeerInstallation},
    *,
};

struct At(u64);
impl Clock for At {
    fn now(&self) -> ClockReading {
        ClockReading::Trusted(self.0)
    }
}
fn oid(n: u8) -> ObjectId {
    ObjectId::new([n; 16]).unwrap()
}

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use mini_horizon_anp_adapter::peer_control::CustodyUnavailable;
use std::{
    fs,
    sync::{Arc, Mutex},
};
use zero_horizon_anp_upstream::checkpoint::*;
use zh_platform::durable::{DurableStore, FileDurableStore, PublisherBoundWitness};
#[test]
fn restore_signed_peers_through_zero_store() {
    exercise(None);
}
#[cfg(target_os = "linux")]
#[test]
fn owner_activation_checks_live_node_and_master() {
    exercise(Some(false));
    exercise(Some(true));
}
fn exercise(owner: Option<bool>) {
    let local = EndpointId::from_pinned_bytes([8; 48]);
    let auth = LocalAuthentication::from_authenticated_local_operator(local);
    let operator = Authentication::LocalOperator(&auth);

    let n = 2;
    let mut keys = VolatileKeyProvider::new();
    let a = keys.generate(KeyAlgorithm::Ed25519).unwrap();
    let b = keys.generate(KeyAlgorithm::MlDsa65).unwrap();
    let classical = keys.public_key(a).unwrap();
    let post_quantum = keys.public_key(b).unwrap();
    let endpoint = EndpointId::from_pinned_bytes(
        construction2_endpoint_pin(&classical, &post_quantum).unwrap(),
    );
    let enrollment = SignerEnrollment {
        id: oid(n),
        endpoint,
        classical,
        post_quantum,
        not_before: 90,
        expires: 180,
    };

    let addr = |port| std::net::SocketAddr::from(([127, 0, 0, n], port));
    let peer = PeerDefinition {
        endpoint,
        candidates: vec![Candidate {
            priority: 1,
            transport: TransportKind::Quic,
            address: addr(443),
        }],
    };
    let record = |seq, port, a, b, id| {
        let r = DiscoveryRecord::try_new(
            endpoint,
            seq,
            95,
            150,
            &[Suite::Primary as u16],
            vec![AdvertCandidate {
                priority: 1,
                transport: TransportKind::Quic,
                address: addr(port),
            }],
        )
        .unwrap();
        sign(
            &keys,
            a,
            b,
            &EnvelopeParts {
                object_type: DISCOVERY_RECORD,
                signer_key_id: oid(id),
                sequence: seq,
                issued_at: 95,
                expires: 150,
                payload: encode_discovery(&r).unwrap(),
            },
        )
        .unwrap()
    };

    let role = Destination::Node(endpoint);
    let at = At(100);
    let inputs = || {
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
        (signers, policy, scope, id)
    };
    let prepare = |key: u8, floor: u64, master: bool| {
        let (signers, policy, scope, id) = inputs();
        let request = AccessRequest {
            capability_id: id,
            audience: endpoint,
            scope,
        };

        let (nodes, uplink, role) = if master {
            (vec![], Some(peer.clone()), Destination::ArcumHorizon)
        } else {
            (vec![peer.clone()], None, role)
        };
        PeerInstallation {
            topology: NodeFabric::new(local, nodes, uplink).unwrap(),
            peers: vec![InstalledPeer {
                role,
                request,
                enrollment: enrollment.clone(),
                last_sequence: floor,
            }],
        }
        .prepare_custody(
            signers,
            AwsLcProofVerifier,
            policy,
            SuiteAllowList::closed_registry(),
            &at,
            &[key; 32],
        )
        .unwrap()
    };
    let dir = std::env::temp_dir().join(format!(
        "zh-owner-slot-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();

    let dir = dir.canonicalize().unwrap();
    // Synthetic external authority owns a key and independent current head.
    // The actual host gets only its public key and conditional callback.
    let authority = Arc::new(Ed25519KeyPair::generate().unwrap());
    let state = Arc::new(Mutex::new(None::<PublisherBoundWitness>));
    let replay = Arc::new(Mutex::new(None::<[u8; 64]>));
    let slot = |repeat: bool, deny_commit: bool| {
        let authority = authority.clone();
        let state = state.clone();
        let replay = replay.clone();
        OwnerSlot {
            root: dir.clone(),
            publisher: "lab-node".into(),
            generation: 3,
            witness_public_key: authority.public_key().as_ref().try_into().unwrap(),
            authority: Box::new(move |prev, current, challenge| {
                if repeat {
                    return replay.lock().unwrap().ok_or(CustodyUnavailable);
                }
                let mut head = state.lock().unwrap();
                let h = head.as_mut().ok_or(CustodyUnavailable)?;
                if let Some(old) = prev {
                    if deny_commit
                        || h != old
                        || current.sequence != old.sequence + 1
                        || current.publisher != old.publisher
                        || current.generation != old.generation
                    {
                        return Err(CustodyUnavailable);
                    }
                    *h = current.clone();
                } else if h != current {
                    return Err(CustodyUnavailable);
                }
                let sig = authority
                    .sign(&witness_message(prev, current, challenge))
                    .as_ref()
                    .try_into()
                    .unwrap();
                *replay.lock().unwrap() = Some(sig);
                Ok(sig)
            }),
        }
    };
    let open = || slot(false, false).restore(prepare(9, 0, false));
    assert!(open().is_err());
    let mut store = FileDurableStore::open(&dir).unwrap();
    let initial = prepare(9, 0, owner.unwrap_or(false))
        .enrollment_row()
        .unwrap();
    let row = store.put(SLOT, 1, &initial).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    assert!(open().is_err());
    *state.lock().unwrap() = Some(PublisherBoundWitness {
        publisher: "lab-node".into(),
        generation: 3,
        sequence: 1,
        digest: row.digest,
    });
    #[cfg(target_os = "linux")]
    if let Some(master) = owner {
        use std::os::unix::fs::PermissionsExt;
        use zero_horizon_anp_upstream::owner::OwnerActivation;
        use zero_workload::OperatingMode;
        use zh_platform::{anp_topology::DraftTopologyFence, host_runtime::HostRuntime};
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let worker = std::env::current_exe().unwrap();
        let mut host =
            HostRuntime::create(dir.join("host"), &worker, [91; 32], OperatingMode::HostOs)
                .unwrap();
        let local_node = host.local_node_id();
        let (fence, destination) = if master {
            host.record_arcum_installation_detected().unwrap();
            host.record_arcum_configuration_validated().unwrap();
            (
                DraftTopologyFence::arcum_master(&host, now, now + 60000).unwrap(),
                "arcum-master".to_owned(),
            )
        } else {
            let other =
                HostRuntime::create(dir.join("other"), &worker, [92; 32], OperatingMode::HostOs)
                    .unwrap();
            let key = host.local_node_public_key();
            let invitation = host
                .issue_local_group_invitation("lab-group", &local_node, 1, now + 120000)
                .unwrap();
            host.apply_local_group_invitation(&invitation, key).unwrap();
            let signed = host
                .issue_local_group_invitation("lab-group", &other.local_node_id(), 1, now + 120000)
                .unwrap();
            (
                DraftTopologyFence::local_peer(
                    &host,
                    &signed,
                    key,
                    other.local_node_public_key(),
                    now,
                )
                .unwrap(),
                other.local_node_id(),
            )
        };
        let runtime = Arc::new(Mutex::new(host));
        let profile = dir.join("owner.json");
        let activate = |advert: &[u8], revoked: bool| {
            let (mut signers, policy, _, _) = inputs();
            if revoked {
                signers.revoke(oid(n)).unwrap();
            }
            OwnerActivation {
                runtime: runtime.clone(),
                fence: fence.clone(),
                profile: profile.clone(),
                local,
                enrollment: enrollment.clone(),
                signers,
                policy,
                slot: slot(false, false),
            }
            .activate(&[9; 32], advert, operator, &at)
        };
        let hex = |id: EndpointId| {
            id.as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join("")
        };
        let cfg = serde_json::json!({"version":1,"local_node":local_node,"destination":destination,
    "local_pin":hex(local),"remote_pin":hex(endpoint),"signer":oid(n).as_bytes(),"capability":oid(n+10).as_bytes(),
    "address":addr(443),"minimum_sequence":0,"publisher":"lab-node","generation":3,
    "witness_public_key":slot(false,false).witness_public_key,"valid_from_ms":now,"expires_ms":now+60000});
        let one = record(1, 443, a, b, n);
        assert!(activate(&one, false).is_err());
        fs::write(&profile, cfg.to_string()).unwrap();
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(activate(&one, false).is_err());
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o600)).unwrap();
        for (field, value) in [
            ("destination", serde_json::json!("other")),
            ("generation", serde_json::json!(4)),
            ("expires_ms", serde_json::json!(now)),
            ("witness_public_key", serde_json::json!(vec![1; 32])),
            ("ready", serde_json::json!(true)),
        ] {
            let mut bad = cfg.clone();
            bad[field] = value;
            fs::write(&profile, bad.to_string()).unwrap();
            assert!(activate(&one, false).is_err());
        }
        fs::write(&profile, cfg.to_string()).unwrap();
        assert!(activate(&one, true).is_err());
        let mut bad = one.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(activate(&bad, false).is_err());
        let active = activate(&one, false).unwrap();
        assert_eq!(active.observe(operator, &at).unwrap().sequence, 1);
        fs::remove_file(&profile).unwrap();
        assert!(active.observe(operator, &at).is_err());
        fs::write(&profile, cfg.to_string()).unwrap();
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(activate(&one, false).is_err());
        let mut next = activate(&record(2, 443, a, b, n), false).unwrap();
        assert_eq!(next.observe(operator, &at).unwrap().sequence, 2);
        if !master {
            runtime
                .lock()
                .unwrap()
                .record_arcum_installation_detected()
                .unwrap();
            assert!(next.observe(operator, &at).is_err());
        } else {
            next.revoke_capability(oid(n + 10)).unwrap();
            assert!(next.observe(operator, &at).is_err());
            assert!(activate(&record(3, 443, a, b, n), false).is_err());
        }
        assert!(remote_transport().is_err());
        fs::remove_dir_all(dir).unwrap();
        return;
    }
    let mut live = open().unwrap();
    assert!(slot(true, false).restore(prepare(9, 0, false)).is_err());
    let mut wrong = slot(false, false);
    wrong.witness_public_key = Ed25519KeyPair::generate()
        .unwrap()
        .public_key()
        .as_ref()
        .try_into()
        .unwrap();
    assert!(wrong.restore(prepare(9, 0, false)).is_err());
    assert!(slot(false, false).restore(prepare(9, 0, true)).is_err());
    let one = record(1, 443, a, b, n);
    let two = record(2, 443, a, b, n);
    live.admit(role, &one, operator, &at).unwrap();
    let files = ["snapshot", "floor", "append.log"];
    let backed = files.map(|p| fs::read(dir.join(p)).unwrap());
    let mut restarted = open().unwrap();
    assert!(restarted.admit(role, &one, operator, &at).is_err());
    restarted.admit(role, &two, operator, &at).unwrap();
    assert!(live.observe(role, operator, &at).is_err());
    drop(live);
    let torn = dir.join("interrupted");
    fs::DirBuilder::new().mode(0o700).create(&torn).unwrap();
    for p in files {
        fs::copy(dir.join(p), torn.join(p)).unwrap();
    }
    let interrupted = || {
        let mut x = slot(false, true);
        x.root = torn.clone();
        x.restore(prepare(9, 0, false))
    };
    let mut writer = interrupted().unwrap();
    assert!(
        writer
            .admit(role, &record(3, 443, a, b, n), operator, &at)
            .is_err()
    );
    assert!(writer.observe(role, operator, &at).is_err());
    assert!(interrupted().is_err());
    restarted.revoke_signer(oid(n)).unwrap();
    drop(restarted);
    let mut restored = open().unwrap();
    assert!(matches!(
        restored.admit(role, &record(3, 443, a, b, n), operator, &at),
        Err(anp_core::envelope::EnvelopeError::Revoked)
    ));
    let current = files.map(|p| fs::read(dir.join(p)).unwrap());
    for (p, data) in files.into_iter().zip(backed) {
        fs::write(dir.join(p), data).unwrap()
    }
    assert!(open().is_err());
    for (p, data) in files.into_iter().zip(current) {
        fs::write(dir.join(p), data).unwrap()
    }
    assert!(open().is_ok());
    fs::remove_dir_all(dir).unwrap();
}
