//! Static server details (MAPT-007), independently bound to the exact
//! enrolled device. This is a recorded description, not a heartbeat.
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerDetails {
    pub resource: Uuid,
    pub ship: Uuid,
    pub resource_revision: u64,
    pub revision: u64,
    pub connector: Uuid,
    pub generation: u64,
    pub host_identity: [u8; 32],
    pub os_name: String,
    pub os_version: String,
    pub architecture: String,
    pub cpu_count: u32,
    pub ram_bytes: u64,
    pub observed_at: u64,
}
fn text(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}
impl ServerDetails {
    pub fn valid(&self) -> bool {
        !self.resource.is_nil()
            && !self.ship.is_nil()
            && !self.connector.is_nil()
            && self.resource_revision > 0
            && self.revision > 0
            && self.generation > 0
            && self.host_identity != [0; 32]
            && text(&self.os_name, 80)
            && text(&self.os_version, 100)
            && text(&self.architecture, 32)
            && self.cpu_count > 0
            && self.cpu_count <= 65536
            && self.ram_bytes > 0
            && self.observed_at > 0
    }
    pub fn signing_bytes(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let mut b = b"arcum-v4/server-details/v1\0".to_vec();
        for id in [self.resource, self.ship, self.connector] {
            b.extend_from_slice(id.as_bytes());
        }
        for n in [
            self.resource_revision,
            self.revision,
            self.generation,
            self.ram_bytes,
            self.observed_at,
        ] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.extend_from_slice(&self.cpu_count.to_be_bytes());
        b.extend_from_slice(&self.host_identity);
        for s in [&self.os_name, &self.os_version, &self.architecture] {
            b.extend_from_slice(&(s.len() as u32).to_be_bytes());
            b.extend_from_slice(s.as_bytes());
        }
        Some(b)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerMetrics {
    pub uptime_seconds: u64,
    pub logical_cpu_count: u32,
    pub memory_total_bytes: u64,
    pub memory_available_bytes: u64,
    /// Kernel CPU counters, not percentages; deltas require two samples.
    pub cpu_total_ticks: u64,
    pub cpu_idle_ticks: u64,
    /// Load averages scaled by 1000; not CPU utilization.
    pub load_milli: [u64; 3],
}
impl ServerMetrics {
    pub fn valid(&self) -> bool {
        self.logical_cpu_count > 0
            && self.logical_cpu_count <= 65536
            && self.memory_total_bytes > 0
            && self.memory_available_bytes <= self.memory_total_bytes
            && self.cpu_total_ticks > 0
            && self.cpu_idle_ticks <= self.cpu_total_ticks
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedServerDetails {
    pub details: ServerDetails,
    pub signature: Vec<u8>,
}
impl SignedServerDetails {
    pub fn verify(&self, key: &[u8; 32]) -> bool {
        let Some(bytes) = self.details.signing_bytes() else {
            return false;
        };
        let Ok(signature) = self.signature.as_slice().try_into() else {
            return false;
        };
        crate::verify_execution_outcome(key, &bytes, &signature).is_ok()
    }
}

/// Device-signed passive observations. Independent from command admission.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub ship: Uuid,
    pub resource: Uuid,
    pub connector: Uuid,
    pub generation: u64,
    pub observed_at: u64,
    pub kernel: String,
    pub architecture: String,
    pub metrics: ServerMetrics,
    pub signature: Vec<u8>,
}
impl Observation {
    pub fn signing_bytes(&self) -> Option<Vec<u8>> {
        if [self.ship, self.resource, self.connector]
            .iter()
            .any(Uuid::is_nil)
            || self.generation == 0
            || self.observed_at == 0
            || !text(&self.kernel, 160)
            || !text(&self.architecture, 32)
            || !self.metrics.valid()
        {
            return None;
        }
        let mut b = b"arcum-v4/server-observation/v1\0".to_vec();
        for id in [self.ship, self.resource, self.connector] {
            b.extend_from_slice(id.as_bytes());
        }
        for n in [
            self.generation,
            self.observed_at,
            self.metrics.uptime_seconds,
            self.metrics.memory_total_bytes,
            self.metrics.memory_available_bytes,
            self.metrics.cpu_total_ticks,
            self.metrics.cpu_idle_ticks,
        ] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.extend_from_slice(&self.metrics.logical_cpu_count.to_be_bytes());
        for n in self.metrics.load_milli {
            b.extend_from_slice(&n.to_be_bytes());
        }
        for s in [&self.kernel, &self.architecture] {
            b.extend_from_slice(&(s.len() as u32).to_be_bytes());
            b.extend_from_slice(s.as_bytes());
        }
        Some(b)
    }
    pub fn verifies(&self, g: &crate::enrollment::Generation, now: u64) -> bool {
        g.active
            && g.ship == self.ship
            && g.resource == self.resource
            && g.connector == self.connector
            && g.generation == self.generation
            && g.ceiling
                .capabilities
                .contains(&crate::execution_authority::Capability::InventoryRead)
            && self.observed_at <= now.saturating_add(5)
            && now.saturating_sub(self.observed_at) <= 120
            && self.signing_bytes().is_some_and(|b| {
                self.signature
                    .as_slice()
                    .try_into()
                    .ok()
                    .is_some_and(|s| crate::verify_execution_outcome(&g.public_key, &b, s).is_ok())
            })
    }
}

// Phase 8 passive root-filesystem capacity is separately signed alongside
// the exact existing observation. Legacy v1 signing bytes stay unchanged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskMetrics {
    pub total_bytes: u64,
    pub available_bytes: u64,
}
impl DiskMetrics {
    pub fn valid(&self) -> bool {
        self.total_bytes > 0 && self.available_bytes <= self.total_bytes
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentHeartbeat {
    pub observation: Observation,
    pub disk: DiskMetrics,
    pub signature: Vec<u8>,
}
impl AgentHeartbeat {
    pub fn signing_bytes(&self) -> Option<Vec<u8>> {
        if !self.disk.valid() {
            return None;
        }
        let bytes = self.observation.signing_bytes()?;
        let mut b = b"arcum-v4/agent-heartbeat/v1\0".to_vec();
        b.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        b.extend_from_slice(&bytes);
        b.extend_from_slice(&self.disk.total_bytes.to_be_bytes());
        b.extend_from_slice(&self.disk.available_bytes.to_be_bytes());
        Some(b)
    }
    pub fn verifies(&self, g: &crate::enrollment::Generation, now: u64) -> bool {
        self.observation.verifies(g, now)
            && self.signing_bytes().is_some_and(|b| {
                self.signature
                    .as_slice()
                    .try_into()
                    .ok()
                    .is_some_and(|s| crate::verify_execution_outcome(&g.public_key, &b, s).is_ok())
            })
    }
}

#[cfg(test)]
mod phase8_heartbeat_tests {
    use super::*;
    use crate::{
        enrollment::{Ceiling, Generation},
        generate_connector_key, sign_connector,
    };
    #[test]
    fn exact_disk_heartbeat_requires_current_read_only_identity_and_both_signatures() {
        let key = generate_connector_key();
        let mut generation = Generation {
            id: Uuid::new_v4(),
            ship: Uuid::new_v4(),
            resource: Uuid::new_v4(),
            connector: Uuid::new_v4(),
            public_key: key.verifying_key().to_bytes(),
            generation: 1,
            revision: 1,
            ceiling: Ceiling::from_permissions(true, false).unwrap(),
            active: true,
            expires_at: Some(1000),
            install_token: None,
        };
        let mut observation = Observation {
            ship: generation.ship,
            resource: generation.resource,
            connector: generation.connector,
            generation: 1,
            observed_at: 100,
            kernel: "fixture".into(),
            architecture: "fixture".into(),
            metrics: ServerMetrics {
                uptime_seconds: 10,
                logical_cpu_count: 2,
                memory_total_bytes: 100,
                memory_available_bytes: 40,
                cpu_total_ticks: 100,
                cpu_idle_ticks: 50,
                load_milli: [0; 3],
            },
            signature: vec![],
        };
        observation.signature =
            sign_connector(&key, &observation.signing_bytes().unwrap()).to_vec();
        let mut heartbeat = AgentHeartbeat {
            observation,
            disk: DiskMetrics {
                total_bytes: 500,
                available_bytes: 200,
            },
            signature: vec![],
        };
        heartbeat.signature = sign_connector(&key, &heartbeat.signing_bytes().unwrap()).to_vec();
        assert!(heartbeat.verifies(&generation, 100));
        let mut altered = heartbeat.clone();
        altered.disk.available_bytes = 201;
        assert!(!altered.verifies(&generation, 100));
        altered.disk.available_bytes = 501;
        assert!(altered.signing_bytes().is_none());
        let mut crossed = heartbeat.clone();
        crossed.observation.ship = Uuid::new_v4();
        assert!(!crossed.verifies(&generation, 100));
        assert!(!heartbeat.verifies(&generation, 221));
        generation.active = false;
        assert!(!heartbeat.verifies(&generation, 100));
    }
}

// Bounded signed device audit evidence, not user-supplied job completion or
// authority. Status and log codes are structured; optional details are
// represented by a digest, not arbitrary potentially secret plaintext.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentEventKind {
    Online,
    Offline,
    Audit,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentAuditEvent {
    pub id: Uuid,
    pub ship: Uuid,
    pub resource: Uuid,
    pub connector: Uuid,
    pub generation: u64,
    pub observed_at: u64,
    pub kind: AgentEventKind,
    pub code: String,
    pub detail_digest: Option<[u8; 32]>,
    pub signature: Vec<u8>,
}
pub const AGENT_EVIDENCE_FRESH_SECONDS: u64 = 120;

fn agent_scope(
    g: &crate::enrollment::Generation,
    ship: Uuid,
    resource: Uuid,
    connector: Uuid,
    generation: u64,
    observed_at: u64,
    now: u64,
) -> bool {
    g.active
        && g.ship == ship
        && g.resource == resource
        && g.connector == connector
        && g.generation == generation
        && g.expires_at.is_none_or(|n| now < n)
        && g.ceiling
            .capabilities
            .contains(&crate::execution_authority::Capability::InventoryRead)
        && observed_at <= now.saturating_add(5)
        && now.saturating_sub(observed_at) <= AGENT_EVIDENCE_FRESH_SECONDS
}
fn agent_scope_bytes(
    id: Uuid,
    ship: Uuid,
    resource: Uuid,
    connector: Uuid,
    generation: u64,
    observed_at: u64,
    domain: &[u8],
) -> Option<Vec<u8>> {
    if [id, ship, resource, connector].iter().any(Uuid::is_nil)
        || generation == 0
        || observed_at == 0
    {
        return None;
    }
    let mut b = domain.to_vec();
    for id in [id, ship, resource, connector] {
        b.extend_from_slice(id.as_bytes());
    }
    for n in [generation, observed_at] {
        b.extend_from_slice(&n.to_be_bytes());
    }
    Some(b)
}
impl AgentAuditEvent {
    pub fn signing_bytes(&self) -> Option<Vec<u8>> {
        if self.code.is_empty()
            || self.code.len() > 64
            || !self.code.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
        {
            return None;
        }
        let mut b = agent_scope_bytes(
            self.id,
            self.ship,
            self.resource,
            self.connector,
            self.generation,
            self.observed_at,
            b"arcum-v4/agent-audit/v1\0",
        )?;
        b.push(match self.kind {
            AgentEventKind::Online => 1,
            AgentEventKind::Offline => 2,
            AgentEventKind::Audit => 3,
        });
        b.extend_from_slice(&(self.code.len() as u32).to_be_bytes());
        b.extend_from_slice(self.code.as_bytes());
        match self.detail_digest {
            Some(d) => {
                b.push(1);
                b.extend_from_slice(&d);
            }
            None => b.push(0),
        }
        Some(b)
    }
    pub fn verifies(&self, g: &crate::enrollment::Generation, now: u64) -> bool {
        agent_scope(
            g,
            self.ship,
            self.resource,
            self.connector,
            self.generation,
            self.observed_at,
            now,
        ) && self.signing_bytes().is_some_and(|b| {
            self.signature
                .as_slice()
                .try_into()
                .ok()
                .is_some_and(|s| crate::verify_execution_outcome(&g.public_key, &b, s).is_ok())
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPoll {
    pub id: Uuid,
    pub ship: Uuid,
    pub resource: Uuid,
    pub connector: Uuid,
    pub generation: u64,
    pub observed_at: u64,
    pub signature: Vec<u8>,
}
impl AgentPoll {
    pub fn signing_bytes(&self) -> Option<Vec<u8>> {
        agent_scope_bytes(
            self.id,
            self.ship,
            self.resource,
            self.connector,
            self.generation,
            self.observed_at,
            b"arcum-v4/agent-uplink/v1\0",
        )
    }
    pub fn verifies(&self, g: &crate::enrollment::Generation, now: u64) -> bool {
        agent_scope(
            g,
            self.ship,
            self.resource,
            self.connector,
            self.generation,
            self.observed_at,
            now,
        ) && self.signing_bytes().is_some_and(|b| {
            self.signature
                .as_slice()
                .try_into()
                .ok()
                .is_some_and(|s| crate::verify_execution_outcome(&g.public_key, &b, s).is_ok())
        })
    }
}
