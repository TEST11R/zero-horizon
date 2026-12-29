//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Exact read-only native ordinary recovery readback, before a new host config
//! exists. Caller pins must be independently current. No Vault session, no
//! authority issuance, no service activation.
use super::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinaryMount {
    pub connection: PathBuf,
    pub pin: StorePin,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinaryMounts {
    pub ship: OrdinaryMount,
    pub admin: OrdinaryMount,
    pub commercial: OrdinaryMount,
    pub radio: OrdinaryMount,
}
#[derive(Debug, Serialize)]
pub struct OrdinaryTableContracts {
    pub ship: Vec<TableContract>,
    pub admin: Vec<TableContract>,
    pub commercial: Vec<TableContract>,
    pub radio: Vec<TableContract>,
}
#[derive(Debug, Serialize)]
pub struct Readback {
    pub mounts: OrdinaryMounts,
    pub ordinary: OrdinaryRecoveryWitness,
    pub tables: OrdinaryTableContracts,
    pub serving_authorized: bool,
    pub vault_session_opened: bool,
}

fn read_mount(mount: &OrdinaryMount) -> Result<(OrdinaryMount, Endpoint)> {
    let raw = owner_private_pinned(&mount.connection, mount.pin.descriptor, 1048576)?;
    let ep = descriptor(&mount.connection, &mount.pin, false)?;
    if endpoint_identity(&ep) != mount.pin.route_identity {
        return Err(Refusal::Route);
    }
    let observed = OrdinaryMount {
        connection: mount.connection.clone(),
        pin: StorePin {
            descriptor: Sha256::digest(raw).into(),
            route_identity: endpoint_identity(&ep),
            epoch: ep.epoch,
            policy_epoch: ep.policy_epoch,
        },
    };
    Ok((observed, ep))
}
fn tables(ep: &Endpoint) -> Vec<TableContract> {
    let mut result: Vec<_> = ep
        .tables
        .iter()
        .map(|t| TableContract {
            name: t.name.clone(),
            id: t.id,
            columns: usize::from(t.columns),
            revision: t.revision,
        })
        .collect();
    result.sort_by_key(|t| t.id);
    result
}

/// Authenticate the exact four ordinary descriptors through native Session::open.
/// Compare each table observation twice to the separately supplied current
/// witness. Only observed metadata is exported; no row or caller key is returned.
/// The enrollment generation is the separately provided application generation,
/// not a native table value. Quiescence and approved external pins are required.
pub fn read_ordinary_mounts(
    mounts: &OrdinaryMounts,
    witness: &OrdinaryRecoveryWitness,
    mut request_id: impl FnMut() -> [u8; 16],
) -> Result<Readback> {
    if witness.enrollment_generation == 0 {
        return Err(Refusal::Recovery);
    }
    let expected = [
        (&mounts.ship, &witness.ship),
        (&mounts.admin, &witness.admin),
        (&mounts.commercial, &witness.commercial),
        (&mounts.radio, &witness.radio),
    ];
    let mut routes = std::collections::HashSet::new();
    let mut paths = std::collections::HashSet::new();
    let mut endpoints = Vec::with_capacity(4);
    for (mount, pins) in expected {
        let observed = read_mount(mount)?;
        if !paths.insert(mount.connection.as_path())
            || !routes.insert((observed.1.building, observed.1.flat))
        {
            return Err(Refusal::Route);
        }
        check_endpoint_table_pins(&observed.1, pins)?;
        endpoints.push(observed);
    }

    let mut sessions = Vec::with_capacity(4);
    for (mount, endpoint) in &endpoints {
        let session = Session::open(&mount.connection).map_err(|_| Refusal::Session)?;
        same_endpoint(endpoint, session.endpoint())?;
        sessions.push(session);
    }

    let mut observed_stamps = Vec::with_capacity(4);
    let mut requests = std::collections::HashSet::new();
    for pass in 0..2 {
        for (index, ((_, pins), session)) in expected.iter().zip(&sessions).enumerate() {
            check_table_pins(session, pins)?;
            let mut observed = Vec::with_capacity(pins.len());
            for pin in pins.iter() {
                let id = request_id();
                if id == [0; 16] || !requests.insert(id) {
                    return Err(Refusal::Recovery);
                }
                let table = session.bind(&pin.name).map_err(|_| Refusal::Recovery)?;
                let snapshot = table
                    .projection_snapshot(id)
                    .map_err(|_| Refusal::Recovery)?;
                let stamp = TableGeneration {
                    name: pin.name.clone(),
                    generation: snapshot.generation(),
                    schema_revision: snapshot.schema_revision(),
                };
                if stamp != *pin {
                    return Err(Refusal::Recovery);
                }
                observed.push(stamp);
            }
            if pass == 0 {
                observed_stamps.push(observed);
            } else if observed_stamps[index] != observed {
                return Err(Refusal::Recovery);
            }
        }
    }
    for ((mount, _), ((_, endpoint), session)) in
        expected.iter().zip(endpoints.iter().zip(&sessions))
    {
        let (_, actual) = read_mount(mount)?;
        same_endpoint(endpoint, &actual)?;
        same_endpoint(endpoint, session.endpoint())?;
    }
    let [(ship, ship_ep), (admin, admin_ep), (commercial, commercial_ep), (radio, radio_ep)] =
        endpoints.try_into().map_err(|_| Refusal::Route)?;
    let [ship_generation, admin_generation, commercial_generation, radio_generation] =
        observed_stamps.try_into().map_err(|_| Refusal::Recovery)?;
    Ok(Readback {
        mounts: OrdinaryMounts {
            ship,
            admin,
            commercial,
            radio,
        },
        ordinary: OrdinaryRecoveryWitness {
            enrollment_generation: witness.enrollment_generation,
            ship: ship_generation,
            admin: admin_generation,
            commercial: commercial_generation,
            radio: radio_generation,
        },
        tables: OrdinaryTableContracts {
            ship: tables(&ship_ep),
            admin: tables(&admin_ep),
            commercial: tables(&commercial_ep),
            radio: tables(&radio_ep),
        },
        serving_authorized: false,
        vault_session_opened: false,
    })
}
