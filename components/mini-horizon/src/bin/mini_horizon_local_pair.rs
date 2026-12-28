//! Runtime-owner CLI for local Zero Horizon pairing.
//!
//! Commands use Unix peer UID admission. Run as the same OS user as the
//! Mini Horizon runtime. Master public keys must be pinned out-of-band.

use mini_horizon_v2::auth::hex_decode;
use mini_horizon_v2::ipc_client::{OwnerIpcClient, empty_request};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const INVITATION_TTL_MS: u64 = 30 * 60 * 1_000;
const MAX_INVITATION_FILE_BYTES: u64 = 16 * 1024;

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  mini-horizon-local-pair <socket> identity|status|unpair|amf-status\n  mini-horizon-local-pair <socket> amf-toggle <endpoint|local-llm|r2d2> <enable|disable> <revision>\n  mini-horizon-local-pair <socket> master-init <group-id> <revision> <invitation-file>\n  mini-horizon-local-pair <socket> issue-member <group-id> <member-node-id> <revision> <invitation-file>\n  mini-horizon-local-pair <socket> pin-master <group-id> <public-key-hex>\n  mini-horizon-local-pair <socket> replace-master-pin <group-id> <public-key-hex>\n  mini-horizon-local-pair <socket> list-pins|unpin-master <group-id>\n  mini-horizon-local-pair <socket> apply-pinned <invitation-file>\n  mini-horizon-local-pair <socket> apply <invitation-file> <trusted-master-public-key-hex>"
    );
    ExitCode::from(2)
}

fn now_unix_ms() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .map_err(|_| "system clock is before Unix epoch".to_owned())
}

fn parse_revision(value: &str) -> Result<u64, String> {
    let revision = value
        .parse::<u64>()
        .map_err(|_| "invalid pairing revision".to_owned())?;
    if revision == 0 {
        return Err("pairing revision must be nonzero".into());
    }
    Ok(revision)
}

fn call(
    client: &mut OwnerIpcClient,
    request: mini_horizon_v2::ipc::IpcRequest,
) -> Result<String, String> {
    let response = client
        .call(request)
        .map_err(|_| "runtime IPC unavailable".to_owned())?;
    if !response.ok {
        return Err(if response.error.is_empty() {
            "runtime operation denied".into()
        } else {
            response.error
        });
    }
    Ok(response.body)
}

fn read_identity(client: &mut OwnerIpcClient) -> Result<Value, String> {
    let body = call(client, empty_request("local_identity"))?;
    serde_json::from_str(&body).map_err(|_| "invalid identity response".into())
}

fn write_invitation(path: &Path, body: &str) -> Result<(), String> {
    let _: Value =
        serde_json::from_str(body).map_err(|_| "runtime returned invalid invitation".to_owned())?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "cannot create invitation file (refusing to overwrite)".to_owned())?;
    if file
        .write_all(body.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.sync_all())
        .is_err()
    {
        drop(file);
        let _ = fs::remove_file(path);
        return Err("cannot persist invitation file".into());
    }
    Ok(())
}

fn read_invitation(path: &Path) -> Result<String, String> {
    let metadata = fs::metadata(path).map_err(|_| "cannot read invitation file".to_owned())?;
    if metadata.len() == 0 || metadata.len() > MAX_INVITATION_FILE_BYTES {
        return Err("invitation file size is invalid".into());
    }
    let file = fs::File::open(path).map_err(|_| "cannot open invitation file".to_owned())?;
    let mut body = String::new();
    file.take(MAX_INVITATION_FILE_BYTES + 1)
        .read_to_string(&mut body)
        .map_err(|_| "cannot read invitation file".to_owned())?;
    let _: Value =
        serde_json::from_str(&body).map_err(|_| "invitation file is not valid JSON".to_owned())?;
    Ok(body)
}

fn decode_public_key(value: &str) -> Result<String, String> {
    let bytes = hex_decode(value).map_err(|_| "invalid pinned master public key".to_owned())?;
    if bytes.len() != 32 {
        return Err("pinned master public key must be 32 bytes".into());
    }
    Ok(value.to_ascii_lowercase())
}

type TrustStore = BTreeMap<String, String>;

fn valid_group_id(group_id: &str) -> bool {
    !group_id.is_empty()
        && group_id.len() <= 96
        && group_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn trust_store_path() -> Result<std::path::PathBuf, String> {
    if let Some(data_dir) = std::env::var_os("ZERO_HORIZON_DATA_DIR") {
        let data_dir = Path::new(&data_dir);
        let data_meta = fs::symlink_metadata(data_dir)
            .map_err(|_| "cannot inspect Zero Horizon data directory".to_owned())?;
        if !data_meta.file_type().is_dir() {
            return Err("Zero Horizon data directory must be a real directory".into());
        }
        let directory = data_dir.join("local-pairing");
        match fs::symlink_metadata(&directory) {
            Ok(meta) => {
                if !meta.file_type().is_dir() || meta.permissions().mode() & 0o077 != 0 {
                    return Err(
                        "local-pairing directory must be a real directory with mode 0700".into(),
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&directory)
                    .map_err(|_| "cannot create local-pairing directory".to_owned())?;
                fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                    .map_err(|_| "cannot secure local-pairing directory".to_owned())?;
            }
            Err(_) => return Err("cannot inspect local-pairing directory".into()),
        }
        return Ok(directory.join("trusted-masters.json"));
    }

    let home = std::env::var_os("HOME")
        .ok_or_else(|| "HOME is not set; cannot locate local pairing trust store".to_owned())?;
    let home = Path::new(&home);
    let home_meta = fs::symlink_metadata(home)
        .map_err(|_| "cannot inspect the runtime user's home directory".to_owned())?;
    if !home_meta.file_type().is_dir() {
        return Err("runtime user's home directory must not be a symlink".into());
    }
    let config = home.join(".config");
    match fs::symlink_metadata(&config) {
        Ok(meta) => {
            if !meta.file_type().is_dir() || meta.permissions().mode() & 0o022 != 0 {
                return Err(
                    "HOME/.config must be a real directory not writable by group/other".into(),
                );
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&config).map_err(|_| "cannot create HOME/.config".to_owned())?;
        }
        Err(_) => return Err("cannot inspect HOME/.config".into()),
    }
    let directory = config.join("zero-horizon");
    match fs::symlink_metadata(&directory) {
        Ok(meta) => {
            if !meta.file_type().is_dir() || meta.permissions().mode() & 0o077 != 0 {
                return Err("trust-store directory must be a real directory with mode 0700".into());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&directory)
                .map_err(|_| "cannot create trust-store directory".to_owned())?;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                .map_err(|_| "cannot secure trust-store directory".to_owned())?;
        }
        Err(_) => return Err("cannot inspect trust-store directory".into()),
    }
    Ok(directory.join("trusted-masters.json"))
}

fn read_trust_store() -> Result<TrustStore, String> {
    let path = trust_store_path()?;
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(_) => return Err("cannot inspect trust store".into()),
    };
    if !metadata.file_type().is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err("trust store must be a regular file with mode 0600".into());
    }
    if metadata.len() > 64 * 1024 {
        return Err("trust store exceeds 64 KiB".into());
    }
    let bytes = fs::read(&path).map_err(|_| "cannot read trust store".to_owned())?;
    let store: TrustStore =
        serde_json::from_slice(&bytes).map_err(|_| "trust store is malformed".to_owned())?;
    for (group, key) in &store {
        if !valid_group_id(group) {
            return Err("trust store contains an invalid group id".into());
        }
        decode_public_key(key)?;
    }
    Ok(store)
}

fn write_trust_store(store: &TrustStore) -> Result<(), String> {
    let path = trust_store_path()?;
    let parent = path
        .parent()
        .ok_or_else(|| "invalid trust-store path".to_owned())?;
    fs::create_dir_all(parent).map_err(|_| "cannot create trust-store directory".to_owned())?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
        .map_err(|_| "cannot secure trust-store directory".to_owned())?;
    let temp = parent.join(format!(".trusted-masters-{}.tmp", std::process::id()));
    let bytes =
        serde_json::to_vec_pretty(store).map_err(|_| "cannot encode trust store".to_owned())?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(|_| "cannot create trust-store temporary file".to_owned())?;
    if file
        .write_all(&bytes)
        .and_then(|_| file.sync_all())
        .is_err()
    {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err("cannot persist trust store".into());
    }
    drop(file);
    if fs::rename(&temp, &path).is_err() {
        let _ = fs::remove_file(&temp);
        return Err("cannot atomically replace trust store".into());
    }
    let directory =
        fs::File::open(parent).map_err(|_| "cannot open trust-store directory".to_owned())?;
    directory
        .sync_all()
        .map_err(|_| "cannot sync trust-store directory".to_owned())?;
    Ok(())
}

fn pin_master(group_id: &str, key: &str, replace: bool) -> Result<(), String> {
    if !valid_group_id(group_id) {
        return Err("invalid group id".into());
    }
    let key = decode_public_key(key)?;
    let mut store = read_trust_store()?;
    match store.get(group_id) {
        Some(existing) if existing == &key => return Ok(()),
        Some(_) if !replace => {
            return Err(
                "a different master key is already pinned; use replace-master-pin explicitly"
                    .into(),
            );
        }
        _ => {}
    }
    store.insert(group_id.to_owned(), key);
    write_trust_store(&store)
}

fn pinned_master(group_id: &str) -> Result<String, String> {
    read_trust_store()?
        .remove(group_id)
        .ok_or_else(|| format!("no master key is pinned for group '{group_id}'"))
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let socket = args
        .next()
        .ok_or_else(|| "missing runtime socket".to_owned())?;
    let command = args.next().ok_or_else(|| "missing command".to_owned())?;
    let mut client = OwnerIpcClient::connect(&socket)
        .map_err(|_| "runtime owner access denied or socket unavailable".to_owned())?;

    match command.as_str() {
        "identity" if args.next().is_none() => {
            let identity = read_identity(&mut client)?;
            println!("{}", serde_json::to_string_pretty(&identity).unwrap());
        }
        "status" if args.next().is_none() => {
            let body = call(&mut client, empty_request("local_pair_status"))?;
            let status: Value =
                serde_json::from_str(&body).map_err(|_| "invalid status response".to_owned())?;
            println!("{}", serde_json::to_string_pretty(&status).unwrap());
        }
        "amf-status" if args.next().is_none() => {
            let body = call(&mut client, empty_request("local_amf_status"))?;
            let status: Value =
                serde_json::from_str(&body).map_err(|_| "invalid AMF status".to_owned())?;
            println!("{}", serde_json::to_string_pretty(&status).unwrap());
        }
        "amf-toggle" => {
            let target = args.next().ok_or("missing control target")?;
            if !matches!(target.as_str(), "endpoint" | "local-llm" | "r2d2") {
                return Err("unknown native control".into());
            }
            let enabled = match args.next().as_deref() {
                Some("enable") => true,
                Some("disable") => false,
                _ => return Err("expected enable or disable".into()),
            };
            let revision = args
                .next()
                .ok_or("missing revision")?
                .parse::<u64>()
                .map_err(|_| "invalid control revision")?;
            if revision == 0 || args.next().is_some() {
                return Err("invalid native control arguments".into());
            }
            let mut request = empty_request("local_amf_toggle");
            request.input =
                serde_json::json!({"target":target,"enabled":enabled,"expected_revision":revision})
                    .to_string();
            let body = call(&mut client, request)?;
            let status: Value =
                serde_json::from_str(&body).map_err(|_| "invalid AMF status".to_owned())?;
            println!("{}", serde_json::to_string_pretty(&status).unwrap());
        }
        "unpair" if args.next().is_none() => {
            let body = call(&mut client, empty_request("local_pair_unpair"))?;
            let status: Value =
                serde_json::from_str(&body).map_err(|_| "invalid status response".to_owned())?;
            println!("{}", serde_json::to_string_pretty(&status).unwrap());
        }
        "master-init" => {
            let group_id = args.next().ok_or_else(|| "missing group id".to_owned())?;
            let revision =
                parse_revision(&args.next().ok_or_else(|| "missing revision".to_owned())?)?;
            let output = args
                .next()
                .ok_or_else(|| "missing invitation output path".to_owned())?;
            if args.next().is_some() {
                return Err("unexpected arguments".into());
            }
            let identity = read_identity(&mut client)?;
            let node_id = identity["node_id"]
                .as_str()
                .ok_or_else(|| "invalid local node identity".to_owned())?;
            let public_key = identity["public_key"]
                .as_str()
                .ok_or_else(|| "invalid local public key".to_owned())?;
            pin_master(&group_id, public_key, false)?;
            let mut request = empty_request("local_pair_issue");
            request.group_id = group_id;
            request.member_node_id = node_id.to_owned();
            request.pairing_revision = revision;
            request.expires_unix_ms = now_unix_ms()?.saturating_add(INVITATION_TTL_MS);
            let invitation = call(&mut client, request)?;
            write_invitation(Path::new(&output), &invitation)?;
            let mut apply = empty_request("local_pair_apply");
            apply.input = invitation;
            apply.public_key = public_key.to_owned();
            let status = call(&mut client, apply)?;
            let status: Value =
                serde_json::from_str(&status).map_err(|_| "invalid status response".to_owned())?;
            println!("{}", serde_json::to_string_pretty(&status).unwrap());
        }
        "issue-member" => {
            let group_id = args.next().ok_or_else(|| "missing group id".to_owned())?;
            let member_node_id = args
                .next()
                .ok_or_else(|| "missing member node id".to_owned())?;
            let revision =
                parse_revision(&args.next().ok_or_else(|| "missing revision".to_owned())?)?;
            let output = args
                .next()
                .ok_or_else(|| "missing invitation output path".to_owned())?;
            if args.next().is_some() {
                return Err("unexpected arguments".into());
            }
            let mut request = empty_request("local_pair_issue");
            request.group_id = group_id;
            request.member_node_id = member_node_id;
            request.pairing_revision = revision;
            request.expires_unix_ms = now_unix_ms()?.saturating_add(INVITATION_TTL_MS);
            let invitation = call(&mut client, request)?;
            write_invitation(Path::new(&output), &invitation)?;
            println!("signed invitation written to {output}");
        }
        "pin-master" | "replace-master-pin" => {
            let group_id = args.next().ok_or_else(|| "missing group id".to_owned())?;
            let key = args
                .next()
                .ok_or_else(|| "missing master public key".to_owned())?;
            if args.next().is_some() {
                return Err("unexpected arguments".into());
            }
            pin_master(&group_id, &key, command == "replace-master-pin")?;
            println!("pinned master key for group '{group_id}'");
        }
        "list-pins" if args.next().is_none() => {
            let store = read_trust_store()?;
            println!("{}", serde_json::to_string_pretty(&store).unwrap());
        }
        "unpin-master" => {
            let group_id = args.next().ok_or_else(|| "missing group id".to_owned())?;
            if args.next().is_some() || !valid_group_id(&group_id) {
                return Err("invalid group id or extra arguments".into());
            }
            let mut store = read_trust_store()?;
            if store.remove(&group_id).is_none() {
                return Err(format!("no master key is pinned for group '{group_id}'"));
            }
            write_trust_store(&store)?;
            println!("removed pinned master key for group '{group_id}'");
        }
        "apply-pinned" => {
            let invitation_path = args
                .next()
                .ok_or_else(|| "missing invitation file".to_owned())?;
            if args.next().is_some() {
                return Err("unexpected arguments".into());
            }
            let input = read_invitation(Path::new(&invitation_path))?;
            let invitation: Value =
                serde_json::from_str(&input).map_err(|_| "invalid invitation JSON".to_owned())?;
            let group_id = invitation["group_id"]
                .as_str()
                .ok_or_else(|| "invitation has no group id".to_owned())?;
            if !valid_group_id(group_id) {
                return Err("invitation has an invalid group id".into());
            }
            let trusted_key = pinned_master(group_id)?;
            let mut request = empty_request("local_pair_apply");
            request.input = input;
            request.public_key = trusted_key;
            let body = call(&mut client, request)?;
            let status: Value =
                serde_json::from_str(&body).map_err(|_| "invalid status response".to_owned())?;
            println!("{}", serde_json::to_string_pretty(&status).unwrap());
        }
        "apply" => {
            let invitation_path = args
                .next()
                .ok_or_else(|| "missing invitation file".to_owned())?;
            let trusted_key = decode_public_key(
                &args
                    .next()
                    .ok_or_else(|| "missing pinned master public key".to_owned())?,
            )?;
            if args.next().is_some() {
                return Err("unexpected arguments".into());
            }
            let mut request = empty_request("local_pair_apply");
            request.input = read_invitation(Path::new(&invitation_path))?;
            request.public_key = trusted_key;
            let body = call(&mut client, request)?;
            let status: Value =
                serde_json::from_str(&body).map_err(|_| "invalid status response".to_owned())?;
            println!("{}", serde_json::to_string_pretty(&status).unwrap());
        }
        _ => return Err("invalid command or arguments".into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            usage()
        }
    }
}
