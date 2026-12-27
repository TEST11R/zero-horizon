# Optional canonical AMF composition of the Terminal host

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This builds the existing arcum-zh-host executable with the canonical Mini
Horizon V2 AMF consumer. The standard Terminal build is unchanged in scope:
it does not resolve the private AMF graph and has no AMF upstream.

## Trusted configuration

Build with Rust 1.89 and authenticated access to the pinned dependencies:

```sh
cargo build --locked --release
cargo test --locked -- --test-threads=1
```

An operator must provision the canonical SSDB connection and catalogue
externally. This composition does not create a table, mint authority or
configure a destination. In addition to existing host configuration, set:

- ZH_AMF_TENANT (exactly matches ZH_TENANT)
- ZH_AMF_ROUTER (canonical router identifier)
- ZH_AMF_SHIP (existing enrolled Ship UUID)
- ZH_AMF_TABLE (pre-enrolled canonical table name)
- ZH_AMF_CONNECTION_FILE (absolute path to a private, regular, single-link
  mode 0600 connection file)

The connection descriptor belongs to the trusted operator, not the client.
`arcum-zh-host --check-amf` opens the descriptor and reads a fresh canonical
catalogue; it does not start listeners or confirm the enrolled Ship.
Normal startup additionally checks the enrolled tenant and Ship and attaches
the factory to the existing host before starting its listeners. Startup
errors never fall back to the default host authority.

This is a scoped discovery-only composition. It uses the existing native
session/Ship identity resolver and preserves both existing native runtimes.
Destination is absent; invocation remains denied even with a valid Guard
grant. ANP remains closed. Neither preference settings nor this binary
constitute provider qualification or authorization to deploy.

## Evidence and remaining gates

On a disposable x86-64 Linux workspace, Rust 1.89, locked offline builds with
local source replacement for the exact Git revisions of canonical AMF
a71d5aa57d01c752aba6074050e9cb1c13415643 and V2
c296b5dc87684bd14bf000923942dccf0661e3c6: the standard host compiled,
the optional host passed 12 existing host tests and two binary startup
refusal tests. Missing/unsafe/invalid connection descriptors failed before
provisioning or listening; restarting without canonical storage stayed
closed. Three consumer tests passed, including independent factory
construction and replay refusal using the same in-memory canonical Guard.
The separate actual HTTP fixture passed authenticated discovery, wrong
Ship/pilot, revoked/expired session, spoof and replay rejection.
The AI workload consumer passed its three existing tests. Consumer and AI
workload passed strict Clippy. These results are not live SSDB, actual
process-restart authority persistence, ARM64, protected native or production
qualification.

A positive startup on real, enrolled canonical storage; independent
destination authority, live browser acceptance, canonical ANP transport,
actual model/provider qualification, installer/signature and live recovery
remain open. No deployed service or panel was changed.

The optimized optional host build also passed (SHA-256
6b3793a42cc15e853a138a5bbe0e208f3b3fff318de94aac18d57f2a88734269).
The optional host strict Clippy command remains non-green: existing shared
provision/runtime/ZHIP code triggers two clone-to-slice warnings, a
nine-argument invocation warning and a test initializer warning. Those
unchanged modules are not modified by this composition checkpoint.
