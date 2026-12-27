# Zero Horizon client-company contract

## Boundary

Zero Horizon is the platform host. Its panel on **39443** manages the host OS,
Mini Horizon, workload executors, Security Core, backups, and the registry of
client applications. It enrolls each client identity and grants only the
capabilities approved for that client.

Each client company owns its User application, its separate Company Admin
portal, its users and sessions, and its isolated data. Terminal V4 is the live
reference: User on **39444**, Company Admin on **39445**, data in
`/var/lib/zero-horizon/terminal-v4/`. SellXBuy and later companies use the same
contract. A client does not receive host administration, and Zero Horizon does
not implement a client's marketplace, billing, or company administration.
Credentials, cookies, signing keys, and stores are never shared between
companies or between a company's User and Admin portals.

## Client descriptor

Every client has an `app.manifest.toml`, which is the enrollment manifest read
by `zero-horizon app install`. Put a public `client-app.json` beside it for the
company's panel metadata. Neither file contains secrets. Declaring a capability
does not grant it.

| Field | Required value | Terminal V4 reference |
| --- | --- | --- |
| `app_id` | Unique stable ID, identical to `[app].id` in `app.manifest.toml` | `arcum.terminal.v4` |
| `display_name` | Company/application name; also set `[app].name` for the panel heading | Terminal V4 |
| `domains` | Array of hostnames or `host:port` values; unique across companies | `terminal-v4-domains.json`, or the panel host fallback |
| `user_endpoint` | HTTPS URL of the company's User app | `https://<host>:39444/` |
| `admin_endpoint` | Distinct HTTPS origin for the company's Admin portal | `https://<host>:39445/` |
| `data_dir` | Private directory `/var/lib/zero-horizon/<app-slug>/`, mode 0700 | `/var/lib/zero-horizon/terminal-v4/` |
| `capabilities` | Requested capability IDs, consistent with `[capabilities]` in the manifest | `arcum.workload.fs`, `arcum.workload.pty`, `arcum.workload.sys` |
| `service_unit` | Dedicated systemd service for this company | `zero-horizon-terminal-v4.service` |

The enrollment manifest must also declare `[surfaces]` with `user` and `admin`
paths beginning with `/`; the panel groups an app as a client card when it has
these surfaces. Terminal V4's manifest is
`components/mini-horizon/apps/terminal-v4/app.manifest.toml`.

SellXBuy example (replace the example domains before deployment):

```json
{
  "app_id": "app.sellxbuy",
  "display_name": "SellXBuy",
  "domains": ["sellxbuy.example", "admin.sellxbuy.example"],
  "user_endpoint": "https://sellxbuy.example:39444/",
  "admin_endpoint": "https://admin.sellxbuy.example:39445/",
  "data_dir": "/var/lib/zero-horizon/sellxbuy",
  "capabilities": [],
  "service_unit": "zero-horizon-sellxbuy.service"
}
```

`scripts/zero-horizon-panel` reads this optional descriptor only as display
metadata. It ignores a malformed descriptor or one whose `app_id` differs from
the enrolled app. It displays valid domains and HTTPS endpoints on the existing
ports. Terminal V4 keeps its existing domain storage and links. The authoritative
capability enrollment remains the manifest and the runtime policy; the
descriptor's `data_dir`, `capabilities`, and `service_unit` do not create
directories, grant permissions, or start services.

## Onboarding

1. Create the package from `components/mini-horizon/templates/client-app` with
   `components/mini-horizon/tools/create_client_app.py`, or use the panel's
   Create from Template action. Add the two surfaces and `client-app.json`.
   Keep actions and work modules in the package's action and work-module
   catalogs.
2. Create the company's private data directory, separate User and Admin
   sessions, and a dedicated service. Preserve existing data on reinstall.
3. Enroll through the generic runtime command, as the Zero Horizon service user:
   `zero-horizon app install /absolute/path/to/app --ensure-enrolled`.
   The authenticated panel uses the same CLI through `POST /api/apps/install`
   and records the source directory in `panel-app-index.json`.
4. Zero Horizon assigns the app identity seed under
   `/var/lib/zero-horizon/apps/<app_id>.seed` and applies scoped capability
   policy. Grant only approved operations.
5. Start the company service and verify both portals, cross-company isolation,
   and the panel card: **App → Domains (count), Admin, User**.

`install.sh` copies every built-in package under `components/mini-horizon/apps/`
into `<prefix>/share/zero-horizon/apps/` and installs the template engine.
Its automatic service and enrollment sequence is currently specific to
Terminal V4. The panel discovers apps generically from its index, workspaces,
the apps directory, and the built-in catalog, and lists enrolled or indexed
apps without requiring a new panel branch per company.

## Routing

Only existing public ports **39443** (Zero Horizon), **39444** (client User), and
**39445** (client Admin) are used. Do not open additional firewall ports.
Application backends bind to loopback or private local sockets.

The current `scripts/zero-horizon-tls-proxy` is a TLS terminator that forwards
39444 and 39445 exclusively to Terminal V4. Before SellXBuy can be served
alongside Terminal V4, the shared proxy must add hostname-based routing on those
same ports, reject unknown hosts, and preserve separate User and Admin origins.
Adding a descriptor alone does not create that route. Each company must enforce
its own origin checks and session cookies.

## Terminal V4 Company Admin commercial sources

Ship Manager reads the local Ship directory from the `Platform` authority in
`db-admin`. One-click provisioning creates that directory record and its exact
read grant, and startup migrates older installations without restoring revoked
grants.

The other eight modules read `sources` in `admin.json`. Each entry is
`{ "route": <RackRoute>, "connection": "/absolute/private/connection" }`.

| Source purpose | Admin modules | Tenant |
| --- | --- | --- |
| `ProviderCapacity` | Provider Manager | Exact provider Ship ID |
| `PlatformVerification` | Verification, Metering | Same as the Admin authority |
| `PlatformCases` | Anti-Cheat, Disputes | Same as the Admin authority |
| `PlatformAccounting` | Billing, Settlement | Same as the Admin authority |
| `Audit` | Audit | Same as the Admin authority |

A fresh standalone installation keeps `sources: []`, and existing installations
retain their configured sources. These stores are independent commercial
authorities with their own writers. The existing local `db-commercial` store
has purpose `ShipCommercial`, which Admin does not accept as a source.
`libssdb::provision_local` also gives every local database the same building,
flat, and principal identity. `RouteRegistry::validate_admin_lab` rejects
duplicate tenant/purpose pairs, duplicate building/flat pairs, and duplicate
principals. Creating more empty local databases would neither ingest company
activity nor create valid record grants.

To attach a real source:

1. Provision a fresh private, protected RACK for the responsible authority with
   a distinct routing identity and the six-column `commercial-v1` table.
   Initialize it once under exclusive custody with
   `arcum-schema native-admin-init --fresh-exclusive CONNECTION SCOPE PURPOSE`.
   `PURPOSE` is `capacity`, `verification`, `cases`, `accounting`, or `audit`.
   Do not retry an uncertain initialization.
2. Add the returned route and connection to that company's private `admin.json`.
   Non-provider sources must match the Admin authority's tenant and policy
   revision. At most 32 sources are allowed. Restart the company service.
3. The responsible authority writes real records. The issuer then signs an exact
   `Read` grant for the operator, module, subject, and object. Import it with
   `ARCUM_NATIVE_ADMIN_CONFIG=<admin.json> arcum-admin import-grant <signed-grant.json>`
   and attach that grant ID to the operator's private session. There are no
   wildcard grants.
4. Verify the module and record through the authenticated Admin portal.

Until then, each module remains selectable and explains which Terminal V4
authority and activity populate it. Empty states do not create records or grants.
