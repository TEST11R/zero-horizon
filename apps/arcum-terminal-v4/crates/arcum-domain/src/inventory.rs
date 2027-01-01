//! MAP-006 typed Inventory validation. No execution, authority or persistence.
//! Only trusted scoped records may be passed to the validator.
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceType {
    pub id: String,
    pub version: u32,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryResource {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub resource_type: ResourceType,
    pub name: String,
    pub revision: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RelationKind {
    Hosts,
    Runs,
    AttachedTo,
    DependsOn,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRelation {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub source: Uuid,
    pub target: Uuid,
    pub kind: RelationKind,
    pub revision: u64,
}
/// Adapter registry policy: allowed source/target type and relation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelationRule {
    pub source: ResourceType,
    pub target: ResourceType,
    pub kind: RelationKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum InventoryError {
    #[error("invalid Inventory identity or relation")]
    Invalid,
    #[error("resource is outside the Ship or missing")]
    Scope,
    #[error("unknown resource type or unqualified relation")]
    Unsupported,
    #[error("duplicate resource or relation")]
    Duplicate,
    #[error("containment cycle")]
    Cycle,
}
fn valid_type(t: &ResourceType) -> bool {
    t.version > 0
        && !t.id.is_empty()
        && t.id.len() <= 64
        && t.id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}
/// Full trusted per-Ship snapshot validation. Containment edges Hosts/Runs
/// are directed parent->child. AttachedTo/DependsOn are not containment.
pub fn validate_inventory(
    ship: Uuid,
    registered: &HashSet<ResourceType>,
    rules: &HashSet<RelationRule>,
    resources: &[InventoryResource],
    relations: &[ResourceRelation],
) -> Result<(), InventoryError> {
    if ship.is_nil() {
        return Err(InventoryError::Invalid);
    }
    let mut by_id = HashMap::new();
    for r in resources {
        if r.ship_id != ship {
            return Err(InventoryError::Scope);
        }
        if r.id.is_nil()
            || r.revision == 0
            || r.name.trim().is_empty()
            || r.name.len() > 256
            || r.name.chars().any(char::is_control)
        {
            return Err(InventoryError::Invalid);
        }
        if !valid_type(&r.resource_type) || !registered.contains(&r.resource_type) {
            return Err(InventoryError::Unsupported);
        }
        if by_id.insert(r.id, &r.resource_type).is_some() {
            return Err(InventoryError::Duplicate);
        }
    }
    let mut ids = HashSet::new();
    let mut edges = HashSet::new();
    let mut children: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    let mut incoming: HashMap<Uuid, usize> = by_id.keys().map(|id| (*id, 0)).collect();
    for e in relations {
        if e.ship_id != ship {
            return Err(InventoryError::Scope);
        }
        if e.id.is_nil() || e.revision == 0 || e.source == e.target {
            return Err(InventoryError::Invalid);
        }
        let source = by_id.get(&e.source).ok_or(InventoryError::Scope)?;
        let target = by_id.get(&e.target).ok_or(InventoryError::Scope)?;
        if !rules.contains(&RelationRule {
            source: (**source).clone(),
            target: (**target).clone(),
            kind: e.kind,
        }) {
            return Err(InventoryError::Unsupported);
        }
        if !ids.insert(e.id) || !edges.insert((e.source, e.target, e.kind)) {
            return Err(InventoryError::Duplicate);
        }
        if matches!(e.kind, RelationKind::Hosts | RelationKind::Runs) {
            children.entry(e.source).or_default().push(e.target);
            *incoming.get_mut(&e.target).ok_or(InventoryError::Scope)? += 1;
        }
    }
    // Iterative topological walk, no recursion on a user-controlled graph.
    let mut ready: Vec<Uuid> = incoming
        .iter()
        .filter_map(|(id, n)| (*n == 0).then_some(*id))
        .collect();
    let mut seen = 0;
    while let Some(id) = ready.pop() {
        seen += 1;
        if let Some(list) = children.get(&id) {
            for child in list {
                let n = incoming.get_mut(child).ok_or(InventoryError::Scope)?;
                *n -= 1;
                if *n == 0 {
                    ready.push(*child);
                }
            }
        }
    }
    if seen != resources.len() {
        return Err(InventoryError::Cycle);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ty(id: &str) -> ResourceType {
        ResourceType {
            id: id.into(),
            version: 1,
        }
    }
    fn r(s: Uuid, t: ResourceType) -> InventoryResource {
        InventoryResource {
            id: Uuid::new_v4(),
            ship_id: s,
            resource_type: t,
            name: "lab".into(),
            revision: 1,
        }
    }
    fn e(s: Uuid, a: Uuid, b: Uuid, k: RelationKind) -> ResourceRelation {
        ResourceRelation {
            id: Uuid::new_v4(),
            ship_id: s,
            source: a,
            target: b,
            kind: k,
            revision: 1,
        }
    }
    #[test]
    fn extensible_types_and_nested_resources() {
        let s = Uuid::new_v4();
        let a = r(s, ty("server"));
        let b = r(s, ty("database"));
        let c = r(s, ty("new-adapter"));
        let reg = HashSet::from([
            a.resource_type.clone(),
            b.resource_type.clone(),
            c.resource_type.clone(),
        ]);
        let rules = HashSet::from([RelationRule {
            source: a.resource_type.clone(),
            target: b.resource_type.clone(),
            kind: RelationKind::Hosts,
        }]);
        let edge = e(s, a.id, b.id, RelationKind::Hosts);
        assert!(validate_inventory(s, &reg, &rules, &[a, b, c], &[edge]).is_ok());
    }
    #[test]
    fn unknown_type_wrong_scope_and_unqualified_relation_denied() {
        let s = Uuid::new_v4();
        let a = r(s, ty("server"));
        let b = r(s, ty("database"));
        let reg = HashSet::from([a.resource_type.clone()]);
        assert_eq!(
            validate_inventory(
                s,
                &reg,
                &HashSet::new(),
                std::slice::from_ref(&b),
                &[]
            ),
            Err(InventoryError::Unsupported)
        );
        let reg = HashSet::from([a.resource_type.clone(), b.resource_type.clone()]);
        assert_eq!(
            validate_inventory(
                s,
                &reg,
                &HashSet::new(),
                &[a.clone(), b.clone()],
                &[e(s, a.id, b.id, RelationKind::Hosts)]
            ),
            Err(InventoryError::Unsupported)
        );
        let mut foreign = b.clone();
        foreign.ship_id = Uuid::new_v4();
        assert_eq!(
            validate_inventory(s, &reg, &HashSet::new(), &[a.clone(), foreign], &[]),
            Err(InventoryError::Scope)
        );
        assert_eq!(
            validate_inventory(
                s,
                &reg,
                &HashSet::new(),
                std::slice::from_ref(&a),
                &[e(s, a.id, b.id, RelationKind::Hosts)]
            ),
            Err(InventoryError::Scope)
        );
    }
    #[test]
    fn cycles_and_duplicate_edges_denied() {
        let s = Uuid::new_v4();
        let a = r(s, ty("server"));
        let b = r(s, ty("server"));
        let reg = HashSet::from([a.resource_type.clone()]);
        let rules = HashSet::from([RelationRule {
            source: a.resource_type.clone(),
            target: b.resource_type.clone(),
            kind: RelationKind::Hosts,
        }]);
        let ab = e(s, a.id, b.id, RelationKind::Hosts);
        let ba = e(s, b.id, a.id, RelationKind::Hosts);
        assert_eq!(
            validate_inventory(s, &reg, &rules, &[a.clone(), b.clone()], &[ab.clone(), ba]),
            Err(InventoryError::Cycle)
        );
        assert_eq!(
            validate_inventory(
                s,
                &reg,
                &rules,
                &[a.clone(), b.clone()],
                &[ab.clone(), e(s, a.id, b.id, RelationKind::Hosts)]
            ),
            Err(InventoryError::Duplicate)
        );
        assert_eq!(
            validate_inventory(s, &reg, &rules, &[a.clone(), a], &[]),
            Err(InventoryError::Duplicate)
        );
    }
}

/// Extendable Inventory Type Registry entry (Owner decision 2026-12-31).
/// Data-driven, not a closed enum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryTypeEntry {
    pub inventory_type_id: Uuid,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub is_seed: bool,
    #[serde(default)]
    pub created_by: Option<Uuid>,
    pub active: bool,
    pub created_at: u64,
}

/// Extendable Network Type Registry entry (Owner decision 2026-12-31).
/// Seeded with CGNAT (dynamic IP) and Dedicated IP (preferred by buyers).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkTypeEntry {
    pub network_type_id: Uuid,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub preferred: bool,
    pub is_seed: bool,
    #[serde(default)]
    pub created_by: Option<Uuid>,
    pub active: bool,
    pub created_at: u64,
}

// Stable deterministic seed UUIDs for the owner-specified seed entries.
pub const SEED_INVENTORY_BARE_METAL_ID: Uuid =
    Uuid::from_u128(0x0000_0001_0000_4000_8000_0000_0000_0001);
pub const SEED_INVENTORY_VIRTUAL_ID: Uuid =
    Uuid::from_u128(0x0000_0001_0000_4000_8000_0000_0000_0002);
pub const SEED_INVENTORY_DESKTOP_ID: Uuid =
    Uuid::from_u128(0x0000_0001_0000_4000_8000_0000_0000_0003);

pub const SEED_NETWORK_CGNAT_ID: Uuid =
    Uuid::from_u128(0x0000_0002_0000_4000_8000_0000_0000_0001);
pub const SEED_NETWORK_DEDICATED_IP_ID: Uuid =
    Uuid::from_u128(0x0000_0002_0000_4000_8000_0000_0000_0002);

pub fn seed_inventory_types(now: u64) -> Vec<InventoryTypeEntry> {
    vec![
        InventoryTypeEntry {
            inventory_type_id: SEED_INVENTORY_BARE_METAL_ID,
            name: "Bare metal".into(),
            description: Some("Dedicated physical hardware server".into()),
            is_seed: true,
            created_by: None,
            active: true,
            created_at: now,
        },
        InventoryTypeEntry {
            inventory_type_id: SEED_INVENTORY_VIRTUAL_ID,
            name: "Virtual".into(),
            description: Some("Virtual private server or VM instance".into()),
            is_seed: true,
            created_by: None,
            active: true,
            created_at: now,
        },
        InventoryTypeEntry {
            inventory_type_id: SEED_INVENTORY_DESKTOP_ID,
            name: "Desktop".into(),
            description: Some("Workstation or desktop host".into()),
            is_seed: true,
            created_by: None,
            active: true,
            created_at: now,
        },
    ]
}

pub fn seed_network_types(now: u64) -> Vec<NetworkTypeEntry> {
    vec![
        NetworkTypeEntry {
            network_type_id: SEED_NETWORK_CGNAT_ID,
            name: "CGNAT".into(),
            description: Some("Carrier-grade NAT / dynamic IP address".into()),
            preferred: false,
            is_seed: true,
            created_by: None,
            active: true,
            created_at: now,
        },
        NetworkTypeEntry {
            network_type_id: SEED_NETWORK_DEDICATED_IP_ID,
            name: "Dedicated IP".into(),
            description: Some("Dedicated static IP address (preferred by buyers)".into()),
            preferred: true,
            is_seed: true,
            created_by: None,
            active: true,
            created_at: now,
        },
    ]
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryTypeRegistry {
    pub entries: Vec<InventoryTypeEntry>,
}

impl InventoryTypeRegistry {
    pub fn seeded(now: u64) -> Self {
        Self {
            entries: seed_inventory_types(now),
        }
    }

    pub fn add_custom(
        &mut self,
        id: Uuid,
        name: &str,
        description: Option<String>,
        admin_id: Uuid,
        now: u64,
    ) -> Result<InventoryTypeEntry, InventoryError> {
        let trimmed = name.trim();
        if id.is_nil() || admin_id.is_nil() || trimmed.is_empty() || trimmed.len() > 64 || now == 0 {
            return Err(InventoryError::Invalid);
        }
        if self
            .entries
            .iter()
            .any(|e| e.inventory_type_id == id || e.name.eq_ignore_ascii_case(trimmed))
        {
            return Err(InventoryError::Duplicate);
        }
        let entry = InventoryTypeEntry {
            inventory_type_id: id,
            name: trimmed.to_string(),
            description: description.map(|d| d.trim().to_string()).filter(|d| !d.is_empty()),
            is_seed: false,
            created_by: Some(admin_id),
            active: true,
            created_at: now,
        };
        self.entries.push(entry.clone());
        Ok(entry)
    }

    pub fn find_by_name(&self, name: &str) -> Option<&InventoryTypeEntry> {
        self.entries
            .iter()
            .find(|e| e.active && e.name.eq_ignore_ascii_case(name.trim()))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkTypeRegistry {
    pub entries: Vec<NetworkTypeEntry>,
}

impl NetworkTypeRegistry {
    pub fn seeded(now: u64) -> Self {
        Self {
            entries: seed_network_types(now),
        }
    }

    pub fn preferred(&self) -> Option<&NetworkTypeEntry> {
        self.entries.iter().find(|e| e.active && e.preferred)
    }

    pub fn add_custom(
        &mut self,
        id: Uuid,
        name: &str,
        description: Option<String>,
        preferred: bool,
        admin_id: Uuid,
        now: u64,
    ) -> Result<NetworkTypeEntry, InventoryError> {
        let trimmed = name.trim();
        if id.is_nil() || admin_id.is_nil() || trimmed.is_empty() || trimmed.len() > 64 || now == 0 {
            return Err(InventoryError::Invalid);
        }
        if self
            .entries
            .iter()
            .any(|e| e.network_type_id == id || e.name.eq_ignore_ascii_case(trimmed))
        {
            return Err(InventoryError::Duplicate);
        }
        let entry = NetworkTypeEntry {
            network_type_id: id,
            name: trimmed.to_string(),
            description: description.map(|d| d.trim().to_string()).filter(|d| !d.is_empty()),
            preferred,
            is_seed: false,
            created_by: Some(admin_id),
            active: true,
            created_at: now,
        };
        self.entries.push(entry.clone());
        Ok(entry)
    }
}

#[cfg(test)]
mod registry_tests {
    use super::*;

    #[test]
    fn inventory_and_network_registries_are_seeded_and_extendable() {
        let mut inv = InventoryTypeRegistry::seeded(1_700_000_000);
        assert_eq!(inv.entries.len(), 3);
        assert!(inv.find_by_name("Bare metal").is_some());
        assert!(inv.find_by_name("virtual").is_some());
        assert!(inv.find_by_name("Desktop").is_some());

        let admin = Uuid::new_v4();
        let added = inv
            .add_custom(Uuid::new_v4(), "GPU Cluster", Some("Multi-GPU node".into()), admin, 1_700_000_010)
            .expect("add custom");
        assert!(!added.is_seed);
        assert_eq!(inv.entries.len(), 4);
        assert_eq!(
            inv.add_custom(Uuid::new_v4(), "gpu cluster", None, admin, 1_700_000_020),
            Err(InventoryError::Duplicate)
        );

        let net = NetworkTypeRegistry::seeded(1_700_000_000);
        assert_eq!(net.entries.len(), 2);
        assert_eq!(net.preferred().map(|e| e.name.as_str()), Some("Dedicated IP"));
    }
}
