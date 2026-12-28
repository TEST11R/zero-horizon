//! Mini Horizon V2's initial execution vocabulary. No operation is executed by
//! this foundation; a target is not an authorization decision.

/// A requested placement. Remote requests are not actionable in Build 0.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Placement {
    /// The runtime's own host, not a worker catalogue entry.
    #[default]
    NativeHost,
}

#[cfg(test)]
mod tests {
    use super::Placement;

    #[test]
    fn default_placement_is_native_host() {
        assert_eq!(Placement::default(), Placement::NativeHost);
    }
}

pub mod action_registry;
pub mod anp_topology;
pub mod app_install;
pub mod auth;
pub mod bindings;
pub mod bootstrap;
pub mod contracts;
pub mod durable;
pub mod host_request;
pub mod host_runtime;
pub mod host_startup;
pub mod install_approval;
pub mod invocation;
pub mod ipc;
pub mod ipc_client;
pub mod local_pairing;
pub mod local_runtime;
pub mod mcp;
pub mod module_exec;
pub mod native_host;
pub mod operating_state;
pub mod owned_exit;
pub mod platform_amf;
pub mod provider_package;
pub mod provider_wire;
pub mod recovery;
pub mod registry;
pub mod runtime_startup;
pub mod sdk;
pub mod tasks;
mod terminal_route;
pub mod work_module_registry;
pub mod workload;
