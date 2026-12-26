//! Zero OS startup auto-detection and activation state.
//!
//! A raw CP167 Unix socket is not an authenticated owner channel. Until a
//! mutually authenticated owner-side proxy is implemented and qualified,
//! socket reachability alone never activates Zero-native mode. `Auto` stays
//! on Host OS, while a forced `zero-os` request fails closed.

use crate::contract::OperatingMode;
use std::fmt;
use std::path::{Path, PathBuf};

/// Default legacy CP167 socket path; reachability is not activation evidence.
pub const DEFAULT_CP167_SOCKET: &str = "/run/zero-core/supervisor.sock";
/// Environment variable that overrides the default CP167 broker socket path.
pub const CP167_SOCKET_ENV: &str = "ZERO_HORIZON_CP167_SOCKET";

/// Mode requested by the operator at startup.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RequestedMode {
    /// Detect Zero OS at startup (default).
    #[default]
    Auto,
    /// Require Zero OS. Missing Zero OS fails closed.
    ZeroOs,
    /// Force Host OS mode, reported as not fully Zero-activated.
    HostOs,
}

impl RequestedMode {
    /// Parse `auto`, `zero-os` or `host-os` (also `zero_os`/`host_os`).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "zero-os" | "zero_os" | "zero" => Some(Self::ZeroOs),
            "host-os" | "host_os" | "host" => Some(Self::HostOs),
            _ => None,
        }
    }

    /// Stable lowercase name used in status output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::ZeroOs => "zero-os",
            Self::HostOs => "host-os",
        }
    }
}

/// Honest activation state of a running Zero Horizon instance.
/// A reachable CP167 socket is not live Zero OS kernel qualification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActivationState {
    /// Reserved for a future mutually authenticated owner-proxy connection.
    /// Raw CP167 socket reachability never produces this state.
    ZeroNativeOwnerProxyVerified,
    /// Running on the Host OS backend. Zero protections are NOT claimed.
    HostManagedNotFullyActivated,
}

impl ActivationState {
    /// Stable snake_case name used in status JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZeroNativeOwnerProxyVerified => "zero_native_owner_proxy_verified",
            Self::HostManagedNotFullyActivated => "host_managed_not_fully_activated",
        }
    }

    /// Human-readable banner text.
    pub fn banner(self) -> &'static str {
        match self {
            Self::ZeroNativeOwnerProxyVerified => {
                "ZERO-NATIVE MODE (authenticated owner proxy verified; live Zero OS kernel boot not claimed)"
            }
            Self::HostManagedNotFullyActivated => {
                "HOST OS MODE (Zero OS not found - NOT fully Zero-activated)"
            }
        }
    }
}

/// Result of inspecting the configured endpoint; a raw socket is never trusted as proof of Zero OS activation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZeroOsDetection {
    pub socket: PathBuf,
    pub detected: bool,
    pub reason: String,
}

/// Startup decision after applying the requested mode to the probe result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationDecision {
    pub requested: RequestedMode,
    pub mode: OperatingMode,
    pub state: ActivationState,
    pub detection: ZeroOsDetection,
}

impl ActivationDecision {
    /// One-line human-readable activation message.
    pub fn message(&self) -> String {
        match self.state {
            ActivationState::ZeroNativeOwnerProxyVerified => format!(
                "ZERO-NATIVE MODE (authenticated Zero Core owner proxy verified for {}; live Zero OS kernel boot not claimed)",
                self.detection.socket.display()
            ),
            ActivationState::HostManagedNotFullyActivated => {
                if self.requested == RequestedMode::HostOs {
                    format!(
                        "HOST OS MODE (forced by --mode host-os) - NOT fully Zero-activated; {}",
                        self.detection.reason
                    )
                } else {
                    format!(
                        "HOST OS MODE (Zero OS not found - NOT fully Zero-activated): {}",
                        self.detection.reason
                    )
                }
            }
        }
    }

    /// Mode name written to status JSON.
    pub fn mode_str(&self) -> &'static str {
        match self.mode {
            OperatingMode::HostOs => "host-os",
            OperatingMode::ZeroNative => "zero-os",
        }
    }
}

/// Forced Zero OS mode could not be activated. There is no Host OS fallback.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationError {
    pub detection: ZeroOsDetection,
}

impl fmt::Display for ActivationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "--mode zero-os requested but Zero OS is not available ({}); refusing to start and not falling back to Host OS mode",
            self.detection.reason
        )
    }
}

impl std::error::Error for ActivationError {}

/// Resolve the CP167 socket path: explicit override, then
/// `ZERO_HORIZON_CP167_SOCKET`, then `/run/zero-core/supervisor.sock`.
pub fn resolve_cp167_socket(socket_override: Option<&Path>) -> PathBuf {
    if let Some(path) = socket_override {
        return path.to_path_buf();
    }
    match std::env::var_os(CP167_SOCKET_ENV) {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => PathBuf::from(DEFAULT_CP167_SOCKET),
    }
}

/// Inspect the configured endpoint without treating raw socket reachability as
/// authenticated Zero OS activation. No connection is opened: the plaintext
/// APP_* transport is test-only until an owner-side proxy is qualified.
pub fn detect_zero_os(socket_override: Option<&Path>) -> ZeroOsDetection {
    let socket = resolve_cp167_socket(socket_override);
    let (_, reason) = probe_socket(&socket);
    ZeroOsDetection {
        socket,
        detected: false,
        reason,
    }
}

#[cfg(unix)]
fn probe_socket(socket: &Path) -> (bool, String) {
    use std::os::unix::fs::FileTypeExt;
    let display = socket.display();
    match std::fs::metadata(socket) {
        Ok(meta) if meta.file_type().is_socket() => (
            false,
            format!(
                "CP167 socket {display} exists, but it is not an authenticated owner proxy; plaintext APP_* transport is test-only"
            ),
        ),
        Ok(_) => (false, format!("{display} exists but is not a Unix socket")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            (false, format!("CP167 broker socket {display} not found"))
        }
        Err(error) => (
            false,
            format!("CP167 broker socket {display} cannot be inspected: {error}"),
        ),
    }
}

#[cfg(not(unix))]
fn probe_socket(socket: &Path) -> (bool, String) {
    (
        false,
        format!(
            "Unix sockets are unavailable on this platform; CP167 broker {} cannot be probed",
            socket.display()
        ),
    )
}

/// Apply the requested mode to a detection result. Pure and deterministic.
pub fn decide_activation(
    requested: RequestedMode,
    detection: ZeroOsDetection,
) -> Result<ActivationDecision, ActivationError> {
    let (mode, state) = match (requested, detection.detected) {
        (RequestedMode::HostOs, _) => (
            OperatingMode::HostOs,
            ActivationState::HostManagedNotFullyActivated,
        ),
        (_, true) => (
            OperatingMode::ZeroNative,
            ActivationState::ZeroNativeOwnerProxyVerified,
        ),
        (RequestedMode::Auto, false) => (
            OperatingMode::HostOs,
            ActivationState::HostManagedNotFullyActivated,
        ),
        (RequestedMode::ZeroOs, false) => return Err(ActivationError { detection }),
    };
    Ok(ActivationDecision {
        requested,
        mode,
        state,
        detection,
    })
}

/// Detect Zero OS and decide the startup mode. `ZeroOs` fails closed.
pub fn select_activation(
    requested: RequestedMode,
    socket_override: Option<&Path>,
) -> Result<ActivationDecision, ActivationError> {
    decide_activation(requested, detect_zero_os(socket_override))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zw-activation-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_requested_modes() {
        assert_eq!(RequestedMode::parse("auto"), Some(RequestedMode::Auto));
        assert_eq!(RequestedMode::parse("zero-os"), Some(RequestedMode::ZeroOs));
        assert_eq!(RequestedMode::parse("host-os"), Some(RequestedMode::HostOs));
        assert_eq!(RequestedMode::parse("bogus"), None);
        assert_eq!(RequestedMode::default(), RequestedMode::Auto);
    }

    #[test]
    fn auto_without_zero_os_is_host_os_not_fully_activated() {
        let dir = temp_dir("missing");
        let socket = dir.join("absent.sock");
        let decision = select_activation(RequestedMode::Auto, Some(&socket)).unwrap();
        assert_eq!(decision.mode, OperatingMode::HostOs);
        assert_eq!(
            decision.state,
            ActivationState::HostManagedNotFullyActivated
        );
        assert!(!decision.detection.detected);
        assert!(decision.message().contains("NOT fully Zero-activated"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn raw_live_cp167_socket_does_not_activate_zero_native() {
        let dir = temp_dir("live");
        let socket = dir.join("supervisor.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        let decision = select_activation(RequestedMode::Auto, Some(&socket)).unwrap();
        assert_eq!(decision.mode, OperatingMode::HostOs);
        assert_eq!(
            decision.state,
            ActivationState::HostManagedNotFullyActivated
        );
        assert!(!decision.detection.detected);
        assert!(
            decision
                .detection
                .reason
                .contains("not an authenticated owner proxy")
        );
        assert!(decision.message().contains("NOT fully Zero-activated"));
        assert!(select_activation(RequestedMode::ZeroOs, Some(&socket)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_socket_file_is_not_detected() {
        let dir = temp_dir("stale");
        let socket = dir.join("stale.sock");
        drop(UnixListener::bind(&socket).unwrap());
        assert!(socket.exists());
        let detection = detect_zero_os(Some(&socket));
        assert!(!detection.detected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forced_zero_os_without_broker_fails_closed() {
        let dir = temp_dir("forced");
        let socket = dir.join("absent.sock");
        let error = select_activation(RequestedMode::ZeroOs, Some(&socket)).unwrap_err();
        assert!(!error.detection.detected);
        assert!(error.to_string().contains("not falling back"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forced_host_os_never_claims_zero_even_with_live_socket() {
        let dir = temp_dir("hostforced");
        let socket = dir.join("supervisor.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        let decision = select_activation(RequestedMode::HostOs, Some(&socket)).unwrap();
        assert_eq!(decision.mode, OperatingMode::HostOs);
        assert_eq!(
            decision.state,
            ActivationState::HostManagedNotFullyActivated
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
