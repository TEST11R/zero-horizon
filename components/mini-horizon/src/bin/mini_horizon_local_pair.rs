//! Runtime-owner CLI for local Zero Horizon pairing.
//!
//! Commands use Unix peer UID admission. Run as the same OS user as the
//! Mini Horizon runtime. Master public keys must be pinned out-of-band.

use mini_horizon_v2::auth::hex_decode;
use mini_horizon_v2::ipc_client::{OwnerIpcClient, empty_request};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const INVITATION_TTL_MS: u64 = 30 * 60 * 1_000;
const MAX_INVITATION_FILE_BYTES: u64 = 16 * 1024;

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  mini-horizon-local-pair <socket> identity|status|unpair\n  mini-horizon-local-pair <socket> master-init <group-id> <revision> <invitation-file>\n  mini-horizon-local-pair <socket> issue-member <group-id> <member-node-id> <revision> <invitation-file>\n  mini-horizon-local-pair <socket> apply <invitation-file> <trusted-master-public-key-hex>"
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
            println!("signed invitation written to {}", output);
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
