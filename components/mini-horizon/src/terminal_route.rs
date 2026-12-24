//! Bind the installed Terminal helper to the already-authorized action route.
//! The application payload can select parameters, never a different provider
//! operation or the runtime's helper executable.
use serde::Deserialize;

#[derive(Deserialize)]
struct TerminalInput<'a> {
    zh_op: &'a str,
}

pub(crate) fn helper_operation<'a>(
    app: &str,
    publisher: &str,
    action: &str,
    capability: &str,
    operation: &str,
    module: Option<&str>,
    input: &'a [u8],
) -> Result<Option<&'a str>, ()> {
    // Other applications retain their registered generic worker path. Merely
    // installing the Terminal helper cannot make it every app's provider.
    if app != "arcum.terminal.v4" {
        return Ok(None);
    }
    if publisher != "arcum.official" {
        return Err(());
    }
    // Typed parsing rejects duplicate zh_op keys and malformed JSON. The
    // fixed helper route is checked before any workdir, launch or reservation.
    let payload: TerminalInput<'_> = serde_json::from_slice(input).map_err(|_| ())?;
    let allowed = match payload.zh_op {
        "file.list" => (
            "terminal.file.list",
            "arcum.workload.fs",
            "list",
            "terminal.workload.fs",
        ),
        "file.stat" | "file.read" => (
            "terminal.file.read",
            "arcum.workload.fs",
            "read",
            "terminal.workload.fs",
        ),
        "file.write" | "file.replace" | "file.move" => (
            "terminal.file.write",
            "arcum.workload.fs",
            "write",
            "terminal.workload.fs",
        ),
        "file.mkdir" => (
            "terminal.file.mkdir",
            "arcum.workload.fs",
            "mkdir",
            "terminal.workload.fs",
        ),
        "file.delete" => (
            "terminal.file.delete",
            "arcum.workload.fs",
            "delete",
            "terminal.workload.fs",
        ),
        "system.status" => (
            "terminal.system.status",
            "arcum.workload.sys",
            "read",
            "terminal.workload.sys",
        ),
        "pty.open" => (
            "terminal.shell.exec",
            "arcum.workload.pty",
            "exec",
            "terminal.workload.pty",
        ),
        _ => return Err(()),
    };
    if (action, capability, operation, module) != (allowed.0, allowed.1, allowed.2, Some(allowed.3))
    {
        return Err(());
    }
    Ok(Some(payload.zh_op))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn helper_route_is_exact_and_not_payload_authority() {
        let allowed = helper_operation(
            "arcum.terminal.v4",
            "arcum.official",
            "terminal.file.read",
            "arcum.workload.fs",
            "read",
            Some("terminal.workload.fs"),
            br#"{"zh_op":"file.stat"}"#,
        );
        assert_eq!(allowed, Ok(Some("file.stat")));
        for denied in [
            br#"{"zh_op":"file.delete"}"#.as_slice(),
            br#"{"zh_op":"pty.open"}"#,
            br#"{"zh_op":"file.read","zh_op":"file.delete"}"#,
            br#"{"zh_op":"shell.exec"}"#,
        ] {
            assert!(
                helper_operation(
                    "arcum.terminal.v4",
                    "arcum.official",
                    "terminal.file.read",
                    "arcum.workload.fs",
                    "read",
                    Some("terminal.workload.fs"),
                    denied
                )
                .is_err()
            );
        }
        assert_eq!(
            helper_operation(
                "other.app",
                "other.publisher",
                "sales.read",
                "other.cap",
                "read",
                None,
                br#"{"zh_op":"pty.open"}"#
            ),
            Ok(None)
        );
        assert!(
            helper_operation(
                "arcum.terminal.v4",
                "other.publisher",
                "terminal.file.read",
                "arcum.workload.fs",
                "read",
                Some("terminal.workload.fs"),
                br#"{"zh_op":"file.read"}"#
            )
            .is_err()
        );
    }
}
