//! Bind the installed Terminal helper to the already-authorized action route.
//! The application payload can select parameters, never a different provider
//! operation or the runtime's helper executable.
use serde::Deserialize;
use std::path::{Component, Path};

#[derive(Deserialize)]
struct TerminalInput<'a> {
    zh_op: &'a str,
    workspace: &'a str,
}

#[derive(Clone, Copy)]
pub(crate) struct HelperOperationContext<'a> {
    pub app: &'a str,
    pub publisher: &'a str,
    pub action: &'a str,
    pub capability: &'a str,
    pub operation: &'a str,
    pub module: Option<&'a str>,
    pub workspace: &'a Path,
}

pub(crate) fn helper_operation<'a>(
    context: HelperOperationContext<'_>,
    input: &'a [u8],
) -> Result<Option<&'a str>, ()> {
    let HelperOperationContext {
        app,
        publisher,
        action,
        capability,
        operation,
        module,
        workspace,
    } = context;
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
    let requested = Path::new(payload.workspace);
    if !valid_workspace(workspace) || !valid_workspace(requested) || requested != workspace {
        return Err(());
    }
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

/// Lexical admission fence. The helper independently pins each directory with
/// O_NOFOLLOW; this does not assert containment against a hostile host UID.
pub(crate) fn valid_workspace(path: &Path) -> bool {
    path.is_absolute()
        && path != Path::new("/")
        && !path.components().any(|part| part == Component::ParentDir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terminal_context() -> HelperOperationContext<'static> {
        HelperOperationContext {
            app: "arcum.terminal.v4",
            publisher: "arcum.official",
            action: "terminal.file.read",
            capability: "arcum.workload.fs",
            operation: "read",
            module: Some("terminal.workload.fs"),
            workspace: Path::new("/lab/workspace"),
        }
    }

    #[test]
    fn helper_route_is_exact_and_not_payload_authority() {
        let context = terminal_context();
        let allowed = helper_operation(
            context,
            br#"{"zh_op":"file.stat","workspace":"/lab/workspace"}"#,
        );
        assert_eq!(allowed, Ok(Some("file.stat")));
        for denied in [
            br#"{"zh_op":"file.delete","workspace":"/lab/workspace"}"#.as_slice(),
            br#"{"zh_op":"pty.open","workspace":"/lab/workspace"}"#,
            br#"{"zh_op":"file.read","zh_op":"file.delete","workspace":"/lab/workspace"}"#,
            br#"{"zh_op":"shell.exec","workspace":"/lab/workspace"}"#,
            br#"{"zh_op":"file.read","workspace":"/lab/other"}"#,
            br#"{"zh_op":"file.read","workspace":"/lab/other/../workspace"}"#,
            br#"{"zh_op":"file.read","workspace":"/lab/workspace","workspace":"/lab/other"}"#,
        ] {
            assert!(helper_operation(context, denied).is_err());
        }

        assert_eq!(
            helper_operation(
                HelperOperationContext {
                    app: "other.app",
                    publisher: "other.publisher",
                    action: "sales.read",
                    capability: "other.cap",
                    operation: "read",
                    module: None,
                    workspace: Path::new("/lab/workspace"),
                },
                br#"{"zh_op":"pty.open","workspace":"/lab/workspace"}"#,
            ),
            Ok(None)
        );
        assert!(
            helper_operation(
                HelperOperationContext {
                    publisher: "other.publisher",
                    ..context
                },
                br#"{"zh_op":"file.read","workspace":"/lab/workspace"}"#,
            )
            .is_err()
        );
    }
}
