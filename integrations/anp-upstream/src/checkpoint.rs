//! Host OS only. Dedicated, already enrolled Zero durable store under an
//! owner-private root. No initialization, witness signing or recovery here.
//! This does not attest hardware rollback resistance or enable ANP traffic.
use anp_core::local::keys::ProofVerifier;
use aws_lc_rs::{
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, UnparsedPublicKey},
};
use mini_horizon_anp_adapter::peer_control::{
    CustodiedInstallation, CustodyUnavailable, HostCheckpoint, PeerControl,
};
use std::{
    fs::{self, OpenOptions},
    path::PathBuf,
    sync::Mutex,
};
use zh_platform::durable::{DurableRecord, DurableStore, FileDurableStore, PublisherBoundWitness};

pub const SLOT: &str = "anp.peer.custody.v1";
type Result<T> = std::result::Result<T, CustodyUnavailable>;

/// Provision this callback and pinned public key outside the application.
/// None means require the exact current witness. Some requires a durable
/// atomic transition from that predecessor to the proposed current value.
/// The authority checks the authenticated owner, publisher, generation and
/// sequence independently before signing. Never use an unrestricted signer.
pub type WitnessAuthority = Box<
    dyn Fn(Option<&PublisherBoundWitness>, &PublisherBoundWitness, [u8; 32]) -> Result<[u8; 64]>
        + Send
        + Sync,
>;

/// Canonical bytes for the independent authority after its current-state
/// check or conditional commit. The nonce is generated fresh on each call.
pub fn witness_message(
    previous: Option<&PublisherBoundWitness>,
    current: &PublisherBoundWitness,
    nonce: [u8; 32],
) -> Vec<u8> {
    let mut bytes = b"zero-horizon/anp.peer.custody.v1/witness\0".to_vec();
    bytes.extend_from_slice(&nonce);
    bytes.push(u8::from(previous.is_some()));
    for w in previous.into_iter().chain(std::iter::once(current)) {
        bytes.extend_from_slice(&(w.publisher.len() as u64).to_be_bytes());
        bytes.extend_from_slice(w.publisher.as_bytes());
        bytes.extend_from_slice(&w.generation.to_be_bytes());
        bytes.extend_from_slice(&w.sequence.to_be_bytes());
        bytes.extend_from_slice(&w.digest);
    }
    bytes
}

pub struct OwnerSlot {
    pub root: PathBuf,
    pub publisher: String,
    pub generation: u64,
    pub witness_public_key: [u8; 32],
    pub authority: WitnessAuthority,
}

struct Host {
    owner: OwnerSlot,
    serial: Mutex<()>,
}
struct Lease(PathBuf);
impl Drop for Lease {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl OwnerSlot {
    /// V2 authenticates the entire restored row, including topology and
    /// binding order. The application never receives a raw write port.
    pub fn restore<V: ProofVerifier>(
        self,
        prepared: CustodiedInstallation<V>,
    ) -> Result<PeerControl<V>> {
        prepared
            .restore(Box::new(Host {
                owner: self,
                serial: Mutex::new(()),
            }))
            .map_err(|_| CustodyUnavailable)
    }
}
impl Host {
    // Cooperative exclusive access. A crash leaves a stale lease for
    // independent operator reconciliation. Never break a lease automatically.
    fn lease(&self) -> Result<Lease> {
        let root = &self.owner.root;
        if self.owner.generation == 0
            || self.owner.publisher.trim().is_empty()
            || self.owner.publisher.len() > 128
            || self.owner.witness_public_key == [0; 32]
            || root.canonicalize().map_err(|_| CustodyUnavailable)? != *root
        {
            return Err(CustodyUnavailable);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = root.metadata().map_err(|_| CustodyUnavailable)?;
            if meta.mode() & 0o077 != 0 {
                return Err(CustodyUnavailable);
            }
            for name in ["snapshot", "floor", "append.log"] {
                let f = root
                    .join(name)
                    .symlink_metadata()
                    .map_err(|_| CustodyUnavailable)?;
                if !f.is_file() || f.nlink() != 1 || f.uid() != meta.uid() {
                    return Err(CustodyUnavailable);
                }
            }
        }
        let path = root.join("anp-custody.lease");
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(|_| CustodyUnavailable)?;
        Ok(Lease(path))
    }
    fn verify(
        &self,
        prev: Option<&PublisherBoundWitness>,
        current: &PublisherBoundWitness,
    ) -> Result<()> {
        let mut nonce = [0; 32];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| CustodyUnavailable)?;
        let sig = (self.owner.authority)(prev, current, nonce)?;
        UnparsedPublicKey::new(&ED25519, self.owner.witness_public_key)
            .verify(&witness_message(prev, current, nonce), &sig)
            .map_err(|_| CustodyUnavailable)
    }
    fn witness(&self, r: &DurableRecord) -> PublisherBoundWitness {
        PublisherBoundWitness {
            publisher: self.owner.publisher.clone(),
            generation: self.owner.generation,
            sequence: r.sequence,
            digest: r.digest,
        }
    }
    fn load(&self) -> Result<(FileDurableStore, DurableRecord)> {
        let store = FileDurableStore::open(&self.owner.root).map_err(|_| CustodyUnavailable)?;
        let row = store
            .get(SLOT)
            .map_err(|_| CustodyUnavailable)?
            .ok_or(CustodyUnavailable)?;
        if row.key != SLOT
            || row.revision == 0
            || row.sequence != row.revision
            || row.sequence != store.sequence()
            || store.floor() != row.sequence
            || row.payload.len() < 32
        {
            return Err(CustodyUnavailable);
        }
        self.verify(None, &self.witness(&row))?;
        Ok((store, row))
    }
}
impl HostCheckpoint for Host {
    fn read(&self) -> Result<(Vec<u8>, [u8; 32])> {
        let _serial = self.serial.lock().map_err(|_| CustodyUnavailable)?;
        let _lease = self.lease()?;
        let (_, record) = self.load()?;
        // The independently signed record digest covers this exact V2 tag.
        // V2 also verifies the MAC with its separate custody secret.
        let row = record.payload;
        let tag = row[row.len() - 32..]
            .try_into()
            .map_err(|_| CustodyUnavailable)?;
        Ok((row, tag))
    }
    fn compare_put(&self, expected: &[u8], replacement: &[u8]) -> Result<()> {
        let _serial = self.serial.lock().map_err(|_| CustodyUnavailable)?;
        let _lease = self.lease()?;
        let (mut store, old) = self.load()?;
        if expected != old.payload || replacement.len() != expected.len() || expected == replacement
        {
            return Err(CustodyUnavailable);
        }
        let next = old.revision.checked_add(1).ok_or(CustodyUnavailable)?;
        let new = store
            .put(SLOT, next, replacement)
            .map_err(|_| CustodyUnavailable)?;
        if new.sequence != next || store.checkpoint().map_err(|_| CustodyUnavailable)? != next {
            return Err(CustodyUnavailable);
        }
        // A torn write cannot be read without the independent current proof.
        self.verify(Some(&self.witness(&old)), &self.witness(&new))?;
        if self.load()?.1 != new {
            return Err(CustodyUnavailable);
        }
        Ok(())
    }
}
