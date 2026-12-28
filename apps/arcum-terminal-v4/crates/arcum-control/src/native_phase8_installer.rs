//! Operator-provisioned, signed installer artifact, not a remote execution
//! endpoint. No binary is served unless its exact manifest and bytes verify.
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{io, path::PathBuf, sync::Arc};

const MAX_ARTIFACT: u64 = 64 * 1024 * 1024;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstallerConfig {
    pub artifact: PathBuf,
    pub architecture: String,
    pub sha256: String,
    pub signer_public_key: String,
    pub signature: String,
}
#[derive(Clone)]
pub(crate) struct Installer {
    bytes: Bytes,
    script: Arc<str>,
}
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "unverified Phase 8 installer artifact",
    )
}
fn valid_origin(origin: &str) -> bool {
    origin.strip_prefix("https://").is_some_and(|host| {
        !host.is_empty()
            && host.len() <= 253
            && !host.starts_with('-')
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    })
}
fn manifest(origin: &str, arch: &str, hash: &str, size: u64) -> io::Result<Vec<u8>> {
    if !valid_origin(origin)
        || !matches!(arch, "aarch64" | "x86_64")
        || hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        || size == 0
        || size > MAX_ARTIFACT
    {
        return Err(bad());
    }
    Ok(format!("arcum-v4/phase8-installer/v1\0{origin}\n{arch}\n{hash}\n{size}\narcum-enroll\n/v4/enroll/exchange\n/v4/agent/heartbeat\n").into_bytes())
}
fn verify(config: &InstallerConfig, origin: &str, bytes: &[u8]) -> io::Result<()> {
    if hex::encode(Sha256::digest(bytes)) != config.sha256 {
        return Err(bad());
    }
    let key: [u8; 32] = hex::decode(&config.signer_public_key)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(bad)?;
    let signature: [u8; 64] = hex::decode(&config.signature)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(bad)?;
    let manifest = manifest(
        origin,
        &config.architecture,
        &config.sha256,
        bytes.len() as u64,
    )?;
    arcum_domain::verify_execution_outcome(&key, &manifest, &signature).map_err(|_| bad())
}
const SCRIPT: &str = r#"#!/bin/sh
# Arcum Terminal Phase 8 installer. Read-only initial device authority.
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
set -eu
umask 077
origin='@ORIGIN@'
expected='@SHA@'
arch='@ARCH@'
[ "$(uname -m)" = "$arch" ] || { echo 'Installer architecture does not match this host.' >&2; exit 1; }
mode=enroll
case "$#" in
    0) ;;
    1) [ "$1" = "--update" ] || { echo 'Use --update or enter enrollment token on stdin.' >&2; exit 2; }; mode=update ;;
    *) echo 'Do not pass enrollment tokens on the command line.' >&2; exit 2 ;;
esac
state="${XDG_STATE_HOME:-$HOME/.local/state}/arcum-terminal-v4"
case "$state" in /*) ;; *) exit 2;; esac
case "$state" in *[!a-zA-Z0-9_./-]*|*'/../'*|*'/./'*) echo 'Unsafe agent state directory.' >&2; exit 2;; esac
[ ! -L "$state" ] || exit 2
mkdir -p -m 700 -- "$state"
chmod 700 -- "$state"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
curl --disable --proto '=https' --noproxy '*' --fail --silent --show-error --connect-timeout 5 --max-time 120 --max-filesize 67108864 --output "$tmp/arcum-enroll" "$origin/v4/enroll/agent-binary"
printf '%s  %s\n' "$expected" "$tmp/arcum-enroll" | sha256sum -c - >/dev/null
if [ "$mode" = update ]; then
    [ -f "$state/enrolled.json" ] && [ ! -L "$state/enrolled.json" ] || { echo 'No current enrollment to update.' >&2; exit 2; }
    chmod 700 "$tmp/arcum-enroll"
    "$tmp/arcum-enroll" update-self "$state" "$origin" "$expected"
    exit 0
fi
if [ -e "$state/arcum-enroll" ]; then
    [ ! -L "$state/arcum-enroll" ] && [ -f "$state/arcum-enroll" ] || exit 2
    [ "$(sha256sum < "$state/arcum-enroll" | cut -d' ' -f1)" = "$expected" ] || { echo 'Existing agent binary differs; use an authorized update.' >&2; exit 2; }
else
    install -m 700 "$tmp/arcum-enroll" "$state/arcum-enroll"
fi
if [ -t 0 ]; then
    tty_hidden=0
    restore_input() { if [ "$tty_hidden" = 1 ]; then stty echo <&0 || :; fi; }
    trap 'restore_input; rm -rf -- "$tmp"' EXIT HUP INT TERM
    printf 'Enrollment token: ' >&2
    stty -echo <&0
    tty_hidden=1
    if ! IFS= read -r token; then restore_input; exit 2; fi
    restore_input
    tty_hidden=0
    printf '\n' >&2
    printf '%s\n' "$token" | "$state/arcum-enroll" enroll-phase8 "$state" "$origin"
    unset token
else
    "$state/arcum-enroll" enroll-phase8 "$state" "$origin"
fi
"$state/arcum-enroll" heartbeat "$state"
echo 'Enrollment and initial signed heartbeat verified.'
# Do not promote a read-only enrollment into root authority. A user-owned
# timer gives recurring telemetry when this user's service manager is active.
if command -v systemctl >/dev/null && systemctl --user show-environment >/dev/null 2>&1; then
    units="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
    case "$units" in /*) ;; *) exit 2;; esac
    case "$units" in *[!a-zA-Z0-9_./-]*|*'/../'*|*'/./'*) exit 2;; esac
    mkdir -p -m 700 "$units"
    service="$units/arcum-phase8-heartbeat.service"
    timer="$units/arcum-phase8-heartbeat.timer"
    [ ! -e "$service" ] && [ ! -L "$service" ] && [ ! -e "$timer" ] && [ ! -L "$timer" ] || { echo 'Existing heartbeat service retained; no automatic overwrite.'; exit 0; }
    (set -C; printf '[Unit]\nDescription=Arcum signed read-only heartbeat\n[Service]\nType=oneshot\nExecStart=%s/arcum-enroll heartbeat %s\nNoNewPrivileges=true\n' "$state" "$state" > "$service")
    (set -C; printf '[Unit]\nDescription=Arcum heartbeat timer\n[Timer]\nOnBootSec=10s\nOnUnitActiveSec=30s\nUnit=arcum-phase8-heartbeat.service\n[Install]\nWantedBy=timers.target\n' > "$timer")
    systemctl --user daemon-reload
    systemctl --user enable --now arcum-phase8-heartbeat.timer
    echo 'User heartbeat timer enabled.'
else
    echo 'Enrollment succeeded; no active user service manager. Recurring heartbeat not started.' >&2
fi
"#;
impl Installer {
    pub(crate) fn load(config: &InstallerConfig, origin: &str) -> io::Result<Self> {
        let bytes = crate::native_runtime::read_private_bytes(&config.artifact, MAX_ARTIFACT)?;
        verify(config, origin, &bytes)?;
        let script = SCRIPT
            .replace("@ORIGIN@", origin)
            .replace("@SHA@", &config.sha256)
            .replace("@ARCH@", &config.architecture);
        Ok(Self {
            bytes: Bytes::from(bytes),
            script: script.into(),
        })
    }
}
pub(crate) fn router(installer: Option<Installer>) -> Router {
    Router::new()
        .route("/v4/enroll/install.sh", get(script))
        .route("/v4/enroll/agent-binary", get(binary))
        .with_state(installer)
}
async fn script(
    State(installer): State<Option<Installer>>,
) -> Result<impl IntoResponse, StatusCode> {
    let i = installer.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    Ok((
        [
            (header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        i.script.to_string(),
    ))
}
async fn binary(
    State(installer): State<Option<Installer>>,
) -> Result<impl IntoResponse, StatusCode> {
    let i = installer.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        i.bytes,
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    // Run with an actual locally built connector and a private disposable
    // fixture parent. The signer is generated in-process and never deployed.
    #[tokio::test]
    #[ignore = "requires a built connector artifact and private fixture directory"]
    async fn actual_signed_installer_http_artifact_and_fail_closed() {
        use axum::{
            body::{Body, to_bytes},
            http::Request,
        };
        use std::{
            fs,
            io::Write,
            os::unix::fs::PermissionsExt,
            process::{Command, Stdio},
        };
        use tower::ServiceExt;
        let source = PathBuf::from(std::env::var_os("PHASE8_TEST_ARTIFACT").unwrap());
        let parent = PathBuf::from(std::env::var_os("PHASE8_TEST_PRIVATE").unwrap());
        let bytes = fs::read(source).unwrap();
        assert_eq!(&bytes[..4], b"\x7fELF");
        let artifact = parent.join("connector-fixture");
        assert!(!artifact.exists());
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&artifact)
            .unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let origin = "https://lab.invalid:39444";
        let key = arcum_domain::generate_connector_key();
        let mut config = InstallerConfig {
            artifact: artifact.clone(),
            architecture: std::env::consts::ARCH.into(),
            sha256: hex::encode(Sha256::digest(&bytes)),
            signer_public_key: hex::encode(key.verifying_key().to_bytes()),
            signature: String::new(),
        };
        config.signature = hex::encode(arcum_domain::sign_connector(
            &key,
            &manifest(
                origin,
                &config.architecture,
                &config.sha256,
                bytes.len() as u64,
            )
            .unwrap(),
        ));
        let loaded = Installer::load(&config, origin).unwrap();
        let app = router(Some(loaded));
        for path in ["/v4/enroll/install.sh", "/v4/enroll/agent-binary"] {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let body = to_bytes(response.into_body(), MAX_ARTIFACT as usize)
                .await
                .unwrap();
            if path.ends_with("agent-binary") {
                assert_eq!(body.as_ref(), bytes.as_slice());
            } else {
                let script = std::str::from_utf8(&body).unwrap();
                assert!(script.contains(&config.sha256));
                assert!(script.contains(origin));
                assert!(script.contains("enroll-phase8"));
                assert!(script.contains("heartbeat"));
                assert!(!script.contains("@SHA@"));
                let mut child = Command::new("sh")
                    .arg("-n")
                    .stdin(Stdio::piped())
                    .spawn()
                    .unwrap();
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(script.as_bytes())
                    .unwrap();
                assert!(child.wait().unwrap().success());
            }
            let denied = router(None)
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(denied.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        let mut tampered = bytes.clone();
        tampered[4] ^= 1;
        fs::write(&artifact, &tampered).unwrap();
        assert!(Installer::load(&config, origin).is_err());
        fs::write(&artifact, &bytes).unwrap();
        fs::set_permissions(&artifact, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Installer::load(&config, origin).is_err());
        fs::remove_file(artifact).unwrap();
        println!("PHASE8-ACTUAL-SIGNED-INSTALLER-HTTP-PASS");
    }

    #[test]
    fn exact_signature_origin_arch_and_artifact_required() {
        let bytes = b"synthetic-artifact";
        let key = arcum_domain::generate_connector_key();
        let mut config = InstallerConfig {
            artifact: "/private/fixture".into(),
            architecture: "aarch64".into(),
            sha256: hex::encode(Sha256::digest(bytes)),
            signer_public_key: hex::encode(key.verifying_key().to_bytes()),
            signature: String::new(),
        };
        config.signature = hex::encode(arcum_domain::sign_connector(
            &key,
            &manifest(
                "https://lab.invalid:39444",
                "aarch64",
                &config.sha256,
                bytes.len() as u64,
            )
            .unwrap(),
        ));
        assert!(verify(&config, "https://lab.invalid:39444", bytes).is_ok());
        assert!(verify(&config, "https://other.invalid:39444", bytes).is_err());
        assert!(verify(&config, "https://lab.invalid:39444", b"other-bytes").is_err());
        config.architecture = "x86_64".into();
        assert!(verify(&config, "https://lab.invalid:39444", bytes).is_err());
    }
}
