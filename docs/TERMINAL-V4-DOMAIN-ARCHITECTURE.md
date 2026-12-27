# Terminal V4 Domain, Gateway & Database Alignment

> **Status:** Owner-confirmed architecture reference (`2026-12-27`), expanded into the Terminal V4 master architecture and database blueprint. AI-authored doc; not independently audited by a human specialist.
>
> **Reading rule:** Every section separates **Live Today** (verified on `era` on `2026-12-27`) from **Planned Target** (design only, not built). Nothing marked *Planned* exists in code or data yet. Section 9 lists the verified gaps.

**Zero Horizon** is the platform host (`39443`). **Terminal V4** is a standalone client company running on Zero Horizon (using the same client-company contract as **SellXBuy** and future companies — see `docs/CLIENT-APP-CONTRACT.md`).

## 1. Core Domain Hierarchy (Locked Model)

```mermaid
flowchart TD
    ZH["Zero Horizon (Platform Host · 39443)<br/>Mini Horizon V2 · Workload Executors · Security Core"]
    ZH --> TV4["Terminal V4 (Client Company)"]
    ZH --> SXB["SellXBuy & Future Companies<br/>(Same Client-App Contract)"]

    TV4 --> ADM["Company Admin (39445)<br/>Operators + Scoped Read Grants"]
    TV4 --> USER["User / Pilot (Human or AI Agent)<br/>1 Identity Across Multiple Ships"]

    ADM --> DBADM["db-admin<br/>Verified Metadata Only (No Ship Content)"]
    ADM --> DBCOM5["5 Commercial Authority DBs<br/>Provider · Verification · Cases · Accounting · Audit"]

    USER -->|"Master (Owner Rank)"| S1["Ship A (db-ship-A + db-commercial-A)"]
    USER -->|"Master (Owner Rank)"| S2["Ship B (db-ship-B + db-commercial-B)"]
    USER -->|"Crew (Team Member Rank)"| S3["Ship C (db-ship-C + db-commercial-C)"]

    S1 --> BR["Bridge (39444)<br/>User Dashboard + Gateway (MCP · API · Model/Tool Gateway)"]
    BR --> INV["Inventory: Servers (Engine / Fuel)<br/>+ Connectors · Device Key · Tool Grants"]
    BR --> RAD["Radio (Communications Deck)<br/>Timeline · Chats · Inbox"]
```

## 2. Core Concepts

- **Zero Horizon:** Platform host (`39443`). Client-agnostic. Owns Host OS / Zero OS mode, Mini Horizon V2, Zero Workload (Native + Remote Leased Executors), Zero Security Core, backups, and the Client-App registry. Hosts Terminal V4, SellXBuy, and future companies. Never reads or mixes with client-company databases.
- **Terminal V4:** Client company running on Zero Horizon (same pattern as SellXBuy). Owns its own isolated data directory (`/var/lib/zero-horizon/terminal-v4/`), its User/Bridge surface (`39444`), and its Company Admin portal (`39445`).
- **Ship:** An isolated space/vessel (`TenantAuthority` boundary). Each Ship has its own operational store (`db-ship`) and commercial store (`db-commercial`).
- **User / Pilot:** An operator identity that can be a **human** or an **AI agent**. Relationship with Ships is many-to-many: one User can own multiple Ships (`Master`) and be assigned to multiple other Ships (`Crew`), and one Ship can have many Pilots.
- **Ranks (`Master` / `Crew`):** Roles assigned to a User/Pilot via Ship membership (`ship-memberships`). `Master` = owner/leader of a Ship; `Crew` = assigned team-member rank.
- **Bridge:** Both the User's **dashboard inside a specific Ship** and that Ship's **Gateway / connecting point** exposing **MCP** and **API** endpoints and a model/tool gateway (similar to OpenRouter / Hugging Face). Every human, AI agent, or external client connects through the Ship's Bridge, authenticates against `db-ship` (`Master`/`Crew` + scoped tool grants), and operates only that Ship's inventory.
- **Server (Inventory):** Compute inventory powering a Ship (the engine/fuel of the Ship; `inventory::ResourceType::server`). Each server enrolls into a Ship via a signed `InstallClaim` with its own `resource` UUID, `connector` UUID, Ed25519 device key, and scoped tool grants (`DirectoryList`, `FileRead/Write`, `TerminalOpen`, `HostFacts`).
- **Connectors (Inventory, Planned):** Beyond servers, a Ship's inventory will also hold **pre-built connector templates** and **custom connectors** (MCP servers, AI/LLM providers, HTTP APIs, databases, Docker, SSH). See Section 4.
- **Radio (Planned):** The Ship's communications deck: **Radio Timeline** (social / broadcasts), **Chats** (Ship and group comms), and **Inbox** (User-scoped DMs, invites, alerts, approvals). See Section 6.
- **Company Admin (`39445`):** Terminal V4's company-level operator console (`db-admin` + 5 optional commercial authority stores). Sees only verified directory metadata and explicitly granted commercial records — never Ship content.

## 3. Five-Store Database Topology (Target vs. Live Today)

| Store | Purpose | Holds (Planned Target) | Live on `era` Today |
| --- | --- | --- | --- |
| **`db-admin`** | Company Admin & Global Directory | Users/Pilots (`human` \| `ai`), User-to-Ships membership index (`Master` \| `Crew`), Ship directory, global policies | Exists, `private` profile. Holds `ADMIN_GRANT` / `ADMIN_GRANT_EVENT` rows and `1` `SHIP_DIRECTORY` record. No Pilot directory, no User-to-Ships index, no human/AI flag |
| **`db-commercial`** | Plans, Entitlements, Quotas & Billing | Subscription tiers (`cloud_storage_quota_bytes`, `inventory_limit`, `executor_mode_allowed`, `connector_quotas`), live usage counters, orders / invoices / metering | Exists, `private` profile, provisioned empty (only the `@commercial-fence-v1` row). No plan, quota, or usage fields |
| **`db-ship`** | Per-Ship Inventory, Connectors & Execution | Servers, pre-built templates + custom connectors, dynamic tool/model registry, per-Pilot grants & limits, jobs, leases, signed receipts | Exists, `private` profile, `66` rows in `ship-memberships`: 1 `MASTER`, 1 resource, 1 runtime binding, grants, 7 lease jobs, receipts. No connector, template, or tool-registry records |
| **`db-vault`** | Encrypted Secrets & Credentials | API keys, OAuth tokens + refresh rotation, SSH keys/certs, webhook signing secrets; runtime-only injection into executors | **Does not exist.** All 3 live stores use the `private` profile. `libssdb` defines a `Vault` profile, but `ship_authority` rejects `Vault` routes (`StoreError::Vault`) |
| **`db-radio`** | Comms, Social & Inbox | Radio Timeline, Ship/Group Chats, Pilot Inbox, attachment ledger | **Does not exist.** No Radio, chat, or inbox code found in `apps/arcum-terminal-v4` |

**Isolation rules (Planned Target):**
- `db-vault` is a separate `VAULT` profile store. `db-ship` stores only opaque `secret_ref` handles, never plaintext credentials.
- `db-radio` is isolated from the execution store so high message volume never collides with inventory, jobs, or receipts (and never consumes the `db-ship` record budget).
- The existing **5 Commercial Authority DBs** (`ProviderCapacity`, `PlatformVerification`, `PlatformCases`, `PlatformAccounting`, `Audit`) remain Company-Admin-level authorities and are distinct from the per-Ship `db-commercial`.

### 3.1 Target Record Shapes (Planned, not implemented)

| Store | Record | Key fields |
| --- | --- | --- |
| `db-admin` | `pilot` | `pilot_id`, `kind` (`human` \| `ai`), `owner_pilot_id` (for AI Pilots), `status` |
| `db-admin` | `pilot_ship_membership` | `pilot_id`, `ship_id`, `rank` (`Master` \| `Crew`), `state`, `invited_by` |
| `db-admin` | `ship_directory` | `ship_id`, `display_name`, `owner_pilot_id`, `plan_ref`, `state` |
| `db-commercial` | `plan` / `entitlement` | `ship_id`, `tier`, `cloud_storage_quota_bytes`, `inventory_limit`, `executor_mode_allowed`, `connector_quotas`, `valid_from`, `valid_to` |
| `db-commercial` | `usage_counter` | `ship_id`, `metric` (`storage_bytes`, `inventory_count`, `requests`, `ai_tokens`, `executor_seconds`, `transfer_bytes`), `value`, `period` |
| `db-commercial` | `order` / `invoice` / `metering_event` | `ship_id`, `amount`, `currency`, `status`, `receipt_ref` |
| `db-ship` | `connector` | `connector_id`, `ship_id`, `source` (`template` \| `custom`), `template_id`, `kind` (`mcp` \| `ai_llm` \| `http_api` \| `database` \| `docker` \| `ssh` \| `server`), `endpoint`, `transport` (`stdio` \| `http` \| `sse` \| `ws`), `secret_ref`, `state` |
| `db-ship` | `tool_registry` / `model_registry` | `tool_id`, `connector_id`, `name`, `input_schema`, `output_schema`, `destructive` flag, `version` |
| `db-ship` | `pilot_grant` | `grant_id`, `pilot_id`, `scope` (connector/tool/resource), `expires`, `lease_seconds`, `max_concurrency`, `rate_limit`, `token_quota`, `spend_cap` |
| `db-ship` | `job` / `lease` / `receipt` | existing job, lease-slot, and signed receipt records, extended with `acted_by_pilot_id`, `approved_by_pilot_id`, `executor_mode` |
| `db-vault` | `secret` | `secret_ref`, `ship_id`, `connector_id`, `kind` (`api_key` \| `oauth` \| `ssh_key` \| `webhook_secret`), `ciphertext`, `key_version`, `rotates_at` |
| `db-radio` | `timeline_post`, `chat_message`, `inbox_item`, `attachment` | see Section 6 |

## 4. Connectors & Bridge Gateway: Logical Storage Model (5 Buckets)

Logical walkthrough: when a user adds an MCP server, an AI provider, or a custom API connector, five buckets of data must be stored. **None of the five is fully ready today.**

| # | Bucket | Planned Target | Live Today |
| --- | --- | --- | --- |
| 1 | **Config / metadata** (URL, transport, provider, template vs. custom) | `connector` records in `db-ship` | **No.** `db-ship` stores resource/connector UUIDs and bindings for servers, but no endpoint URL, transport, provider, or template fields |
| 2 | **Secrets / credentials** (API keys, OAuth tokens, SSH creds) | `db-vault`, referenced by `secret_ref` | **No.** Only Ed25519 public keys and hashed enrollment tokens are stored; no secret table |
| 3 | **Tools / models / schemas** | Dynamic `tool_registry` / `model_registry` in `db-ship`, discovered from the connector | **No.** Live `bridge.json` loads a fixed list of **10 server tool entries** (`DirectoryList`, `FileRead`, `FileStat`, `FileCreate`, `DirectoryCreate`, `FileMove`, `FileReplace`, `FileRemove`, `TerminalOpen`, `HostFacts`) for the single type `server` |
| 4 | **Per-Pilot grants & limits** | Scoped grants with expiry, lease, concurrency, plus rate / token / spend caps | **Partial.** Scoped grants with expiry exist in `db-ship`; no rate limits, token quotas, or spend caps |
| 5 | **Invocation / audit / metering logs** (requests, AI tokens, seconds, bytes) | Per-invocation log with metering units, linked to signed receipts | **Partial.** Jobs, job events, and signed read receipts exist; metering is not request- or token-based; Admin has no audit/metering source attached |

### 4.1 Pre-built Templates vs. Custom Connectors (Planned Flow)

```mermaid
flowchart LR
    U["Pilot (Master or granted Crew)"] --> B["Ship Bridge (39444)"]
    B --> C{"Template or Custom?"}
    C -->|Template| T["Pick pre-built template<br/>(known endpoint, transport, schema)"]
    C -->|Custom| X["Enter custom MCP / AI / API / DB / Docker / SSH config"]
    T --> Q{"Inventory limit and<br/>connector quota allow?"}
    X --> Q
    Q -->|No| D["Deny with quota reason"]
    Q -->|Yes| M["Write connector metadata to db-ship"]
    M --> V["Write credentials to db-vault<br/>(store secret_ref only in db-ship)"]
    V --> R["Discover tools / models<br/>-> tool_registry"]
    R --> G["Master assigns per-Pilot grants and limits"]
    G --> L["Invocations logged + metered"]
```

## 5. Subscription Tiers & Executor Matrix

Tier sizes below are **owner examples**, not final pricing.

| Tier (example) | Cloud Storage | Inventory Allowance | File Copy / Move Executor |
| --- | --- | --- | --- |
| **Base / Local** | `0 GB` | Base cap | **Local / Direct**: `IP 1 -> IP 2` directly from the user's device; no backend relay |
| **Standard** | `10 GB` | `10` items (servers, connectors, etc.) | **Local / Direct** (`IP 1 -> IP 2`) + cloud storage |
| **Level 3 / Pro** | `50 GB` | `50` items | **Backend Server Executors**: Arcum Horizon leased workers run server-to-server `IP 1 -> IP 2` transfers and heavy jobs, even while the user is offline |

**Entitlement fields `db-commercial` must enforce before Bridge allows an action (Planned):**
- `cloud_storage_quota_bytes` + `cloud_storage_used_bytes` (block cloud uploads at `0 GB` or when full)
- `inventory_limit` + `inventory_used` (cap servers/connectors enrolled in a Ship)
- `executor_mode_allowed` (`local_direct` by default; `level3_backend_executor` only on entitled plans)
- `connector_quotas` (MCP/AI request or token limits, connector vault access)

**Level 3 backend executor requirements (Planned):** resumable chunked copy/move, checksum verification (`sha256`) on both ends, lease-bound workers, retry/resume after failure, and bandwidth/compute metering recorded to `db-commercial`.

**Live Today:** `db-commercial` holds only its fence row; no tier or entitlement fields exist. The Bridge config has an optional `commercial` section, but live `bridge.json` does not set it, so no entitlement checks run. Local/direct file operations on the enrolled server exist through the file tools; Level 3 server-to-server transfer orchestration is not wired to Terminal V4.

## 6. Radio (Timeline, Chats, Inbox) & Cloud Storage Quota Coupling

| Radio Module | Scope | Holds | Live Today |
| --- | --- | --- | --- |
| **Radio Timeline (Social)** | Cross-Ship / public, or Ship-wide | Broadcasts, status updates, posts, reactions, Ship activity feed | Not built |
| **Chats (Comms)** | Ship-scoped (Master + Crew + AI Pilots) or group rooms | Real-time channels, threads, ops chatter, job/alert cards | Not built |
| **Inbox** | User / Pilot-scoped across all their Ships | 1:1 DMs, Crew invites, system alerts, approval requests, unread/read state | Not built |

**AI Pilot participation (Planned):** AI Pilots can post, reply, and be mentioned under the same grant model as humans; every AI message carries `acted_by_pilot_id`, and actions needing approval create an Inbox approval item for a human `Master`.

**Attachment / blob quota enforcement (Planned):**
- Text messages are lightweight and do not consume storage quota.
- Attachments and media are stored as blobs (Section 7.1) and counted against the Ship's `cloud_storage_quota_bytes`.
- `0 GB` tier: text and external links only; uploads rejected.
- Paid tiers: upload allowed only while `cloud_storage_used_bytes + blob_size <= cloud_storage_quota_bytes`; deleting the last reference releases the bytes.

## 7. Additional Production Foundations (Planned)

### 7.1 Content-Addressed Object / Cloud Storage Layer
Shared by file transfers and Radio attachments. Blob metadata: `sha256`, `size_bytes`, `owner_ship_id`, `ref_count`, `backend` (`local` \| `s3` \| `arcum-sharded`). Content addressing deduplicates identical blobs; `ref_count` drives quota release. Not built.

### 7.2 Internal & External Event / Webhook Bus
Routes server alerts, job completions, connector webhooks, and approval requests into Ship Chats, the Pilot Inbox, or AI Pilot triggers. Inbound webhooks are authenticated with signing secrets held in `db-vault`; delivery is retried and recorded. Not built.

### 7.3 AI Pilot Safety & Budget Guardrails
- Per-AI-Pilot spend and token ceilings, enforced alongside Ship connector quotas.
- Tool allowlists per AI Pilot.
- Human `Master` approval gates, delivered through Inbox / Bridge, before destructive operations or paid Level 3 transfers.
- Dual attribution on every job and receipt: `acted_by_pilot_id` and `approved_by_pilot_id`.
Not built.

### 7.4 Identity & Multi-Ship Routing Fixes
- **Distinct per-store routing identities:** the three live store seeds (`db-ship`, `db-admin`, `db-commercial`) are byte-identical today (same SHA-256), so each store needs its own identity.
- **Multi-Ship sessions:** `auth/sessions.json` holds `1` session for `1` Ship; Bridge session verification rejects the whole file if any session names a different Ship (`native_runtime.rs`). Needs per-Ship token routing plus the `db-admin` User-to-Ships index.
- **Ceilings:** `RECORD_BUDGET = 4,096` records per store and `LIST_LIMIT = 256` (`arcum-store/src/schema.rs`) must be lifted or paginated before hundreds of servers, connectors, and jobs per Ship.
- **`Crew` rank and human/AI flag:** live `db-ship` has `1` `MASTER` membership and no `Crew` records.

## 8. Alignment Table (Current State vs. Open Work)

| Layer | Entity | Database / Store | Live on `era` Today | Open Alignment Work |
| --- | --- | --- | --- | --- |
| **Platform Host** | Zero Horizon (`39443`) | `/var/lib/zero-horizon/durable/` (local snapshots -> canonical SSDB) | Live; Executors view (`#executors`) and Client-App Contract in place | Wire canonical SSDB witness publishing; add hostname routing in TLS proxy / `install.sh` for 2nd client company (SellXBuy) |
| **Client Company** | Terminal V4 (`39444` / `39445`) | Isolated under `/var/lib/zero-horizon/terminal-v4/` | Live; served by `arcum-zh-host` behind the TLS proxy on `39444` / `39445` | Multi-Ship, multi-Pilot foundations below |
| **Company Admin** | Operators (`39445`) | `db-admin` (`libssdb`) + 5 independent commercial authorities (`ProviderCapacity`, `PlatformVerification`, `PlatformCases`, `PlatformAccounting`, `Audit`) | `Ship Manager` live (`1` `SHIP_DIRECTORY` record); commercial modules show clean empty states | Assign distinct routing identities per store/authority DB; add Pilot directory and User-to-Ships index; wire commercial writers & signed grants when enabled |
| **User / Pilot** | Human or AI Agent (many-to-many with Ships) | `ship-memberships` inside each `db-ship`; session tokens in `auth/sessions.json` | 1 `Master` user; `1` session bound to `1` Ship | Add multi-Ship User membership index & Ship switcher so 1 User (human or AI agent) can switch across all owned (`Master`) and assigned (`Crew`) Ships |
| **Ranks** | `Master` (owner/lead) · `Crew` (team member) | `ship-memberships` inside `db-ship` | `1` `MASTER` membership; no `Crew` | Add turnkey `Crew` & AI-agent Pilot invite, rank assignment, and scoped grant management inside each Ship |
| **Ship** | Isolated Space / Vessel (`TenantAuthority`) | `db-ship` + `db-commercial` (`libssdb`) | 1 local Ship provisioned | Add turnkey multi-Ship creation & provisioning flow |
| **Bridge (Gateway)** | User Dashboard + MCP / API Gateway (`39444`) | Reads/enforces `db-ship` grants & routes to Ship inventory | Web Bridge live for 1 local Ship; `/mcp` and `/v4/mcp` on `39444` return `404` | Expose unified per-Ship **MCP** and **API** gateway endpoints (OpenRouter/Hugging Face style) gated by Pilot rank (`Master`/`Crew`) and scoped tool grants |
| **Inventory** | Servers (Engine / Fuel of Ship) + Connectors | `inventory` + `runtime_registry` inside `db-ship` | `era` local server enrolled; `bridge.json` lists 10 fixed server tools | Streamline enrolling hundreds of remote servers and connectors with per-connector keys and scoped tool grants |
| **Secrets** | Connector credentials | `db-vault` (Planned) | Not present | Build `VAULT`-profile store and `secret_ref` handling |
| **Radio** | Timeline · Chats · Inbox | `db-radio` (Planned) | Not present | Build comms store, attachment ledger, quota coupling |
| **Plans** | Subscription tiers & executors | `db-commercial` | Empty (fence row only) | Add entitlement fields, usage counters, executor-mode enforcement |

## 9. Verified Reality Check (Live on `era`, 2026-12-27)

| Check | Verified Result |
| --- | --- |
| Stores present | `db-admin`, `db-ship`, `db-commercial` only. No `db-vault`, no `db-radio` |
| Store profiles | All three `connection` files say `"profile": "private"` |
| Store seeds | `db-ship`, `db-admin`, `db-commercial` seeds are identical (same SHA-256) |
| `db-commercial` content | `1` row: `@commercial-fence-v1` |
| `db-admin` content | `10` rows: fence, `3` admin grants, `5` grant events, `1` `SHIP_DIRECTORY` |
| `db-ship` content | `66` rows; membership kinds include `1` `MASTER`, `0` `Crew`; `1` `RESOURCE_V1`, `1` `RUNTIME_BINDING_V1`, `7` lease jobs, `4` read receipts |
| Bridge tools | `bridge.json`: `10` tool entries, all server adapter; `types` = `server` only |
| Bridge commercial | `bridge.json` has no `commercial` section, so Bridge runs without `db-commercial` |
| Sessions | `auth/sessions.json`: `1` session, `1` user, `1` Ship; verifier rejects sessions for any other Ship |
| MCP over HTTP | `GET https://127.0.0.1:39444/mcp`, `/v4/mcp`, `/api/mcp` -> `404` |
| MCP stdio | `arcum-mcp` exposes `2` tools: `list_servers`, `get_server_status` |
| Store ceilings | `RECORD_BUDGET = 4,096`, `LIST_LIMIT = 256` |
| Vault | `Profile::Vault` exists in `libssdb`; `ship_authority` returns `StoreError::Vault` for Vault routes |
| Listeners | `39443`, `39444`, `39445` listening (`39444`/`39445` via the TLS proxy to `arcum-zh-host`) |

## 10. Suggested Build Order (Planned)

1. Distinct per-store identities, multi-Ship sessions, `Crew` + human/AI Pilot model, `db-admin` User-to-Ships index.
2. `db-commercial` entitlement fields and usage counters; Bridge entitlement checks.
3. `db-vault` and connector metadata + dynamic tool/model registry in `db-ship`.
4. Bridge MCP / API gateway on `39444` with per-Pilot grants and limits.
5. Object storage layer, then `db-radio` (Timeline, Chats, Inbox) with attachment quotas.
6. Event/webhook bus, AI Pilot guardrails, Level 3 backend executor transfers.
7. Lift or paginate the `4,096` / `256` store ceilings before scale testing.
