//! Optional composition of the existing Terminal host with canonical AMF.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! No destination effect authority is provisioned here. Discovery is scoped
//! to the enrolled Ship. Only the explicit disposable CPU lab has a synthetic destination.
#[cfg(feature = "cpu-lab")]
mod cpu_lab;
#[path = "../../../../apps/arcum-terminal-v4/crates/arcum-zh-host/src/host_run.rs"]
mod host_run;
#[path = "../../../../apps/arcum-terminal-v4/crates/arcum-zh-host/src/provision.rs"]
mod provision;
#[path = "../../../../apps/arcum-terminal-v4/crates/arcum-zh-host/src/runtime.rs"]
mod runtime;
#[path = "../../../../apps/arcum-terminal-v4/crates/arcum-zh-host/src/zhip.rs"]
mod zhip;

use mini_horizon_canonical_runtime::SsdbCanonicalAmfPort;
use std::{env, fs, os::unix::fs::MetadataExt, path::PathBuf, sync::Arc};
use uuid::Uuid;

fn required(name: &str) -> Result<String, String> {
    env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("missing {name}"))
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

fn prepare() -> Result<host_run::HostAmfBuilder, String> {
    let cpu = env::var_os("ZH_AMF_CPU_LAB_ROOT");
    #[cfg(not(feature = "cpu-lab"))]
    if cpu.is_some() {
        return Err("CPU lab disabled in this host build".into());
    }
    let tenant = required("ZH_AMF_TENANT")?;
    let configured_tenant = env::var("ZH_TENANT").unwrap_or_else(|_| "default.tenant".into());
    if configured_tenant != tenant {
        return Err("AMF tenant and Terminal host tenant do not match".into());
    }
    let router = required("ZH_AMF_ROUTER")?;
    let ship = required("ZH_AMF_SHIP")?
        .parse::<Uuid>()
        .map_err(|_| "invalid AMF Ship")?;
    let table = required("ZH_AMF_TABLE")?;
    let connection = PathBuf::from(required("ZH_AMF_CONNECTION_FILE")?);
    if !identifier(&tenant)
        || !identifier(&router)
        || table.len() > 64
        || !table
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        || !connection.is_absolute()
    {
        return Err("invalid AMF configuration".into());
    }
    let meta =
        fs::symlink_metadata(&connection).map_err(|_| "canonical AMF connection unavailable")?;
    if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o777 != 0o600 {
        return Err("AMF connection file must be a private regular file".into());
    }
    // The canonical reader opens a pre-enrolled table; it never provisions it
    // or creates a replacement Guard. No connection data is logged.
    let port = Arc::new(
        SsdbCanonicalAmfPort::open(&connection, &table)
            .map_err(|_| "canonical AMF storage unavailable")?,
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "clock unavailable")?
        .as_secs();
    let expiry = now.checked_add(60).ok_or("clock unavailable")?;
    let _snapshot = port
        .load_catalogue_snapshot(&tenant, &router, 1, now, expiry)
        .map_err(|_| "canonical AMF catalogue unavailable")?;
    #[cfg(feature = "cpu-lab")]
    let cpu_factory = cpu
        .map(|root| {
            cpu_lab::prepare(
                root.into(),
                &connection,
                &table,
                ship,
                &_snapshot,
                port.clone(),
            )
        })
        .transpose()?;
    Ok(Box::new(move |enrolled_tenant, enrolled_ship| {
        if enrolled_tenant != tenant || enrolled_ship != ship {
            return Err("AMF deployment and enrolled Ship do not match".into());
        }
        #[cfg(feature = "cpu-lab")]
        if let Some(factory) = cpu_factory {
            return Ok(factory);
        }
        // No production destination policy has been supplied by this host
        // binary. Guard authorization alone is insufficient to invoke a tool.
        let factory = zero_horizon_amf_upstream::terminal_factory(
            port,
            tenant,
            router,
            ship.to_string(),
            None,
        );
        Ok(Box::new(move |resolver| {
            arcum_control::native_bridge::legacy_amf_upstream(factory(resolver))
        }))
    }))
}

fn run() -> Result<(), String> {
    let check = match env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => false,
        [flag] if flag == "--check-amf" => true,
        _ => return Err("usage: arcum-zh-host [--check-amf]".into()),
    };
    // Before provisioning or opening listeners, require all explicit
    // configuration and a fresh canonical catalogue. Never silently serve a
    // different authority if the requested AMF startup fails.
    let factory = prepare()?;
    if check {
        println!(
            "Canonical AMF catalogue preflight passed; destination invocation remains closed."
        );
        return Ok(());
    }
    host_run::run(Some(factory))
}

fn main() {
    if let Err(error) = run() {
        eprintln!("arcum-zh-host AMF: {error}");
        std::process::exit(1);
    }
}
