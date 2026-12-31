# Terminal V4 Data Hierarchy and SSDB Mapping

AI work, NOT RELEASE, not independently reviewed by a human specialist. Owner design source: owner/ChatGPT design conversation 2026-12-30/31 and owner instructions to Grok.

**Status:** design specification for developers. It is not implemented, not activated and not a release.
**Code checked:** `TEST11R/zero-horizon`, branch `work/zh052-three-axis-mode`, commit `ac2c5d2fc037e83fb162158cde8fdc829c823fa1`, folder `apps/arcum-terminal-v4/`.
**SSDB checked:** `TEST11R/ssdb-grid`, branch `build/canonical-grid`, commit `64f88a68bbcb7e0bab2aea554db7c74f8fea8e82`.

## How to read this document

- **Owner design** means the owner said it in the design conversation or in instructions to Grok. These are the authority.
- **Existing code** means the field or rule exists in the Terminal V4 code at the commit above.
- **Proposed** means Grok's design suggestion to make the owner's model storable. A developer may change it, but should not treat it as an owner decision.
- **TBD** means the owner has not decided. Do not fill a TBD with a guessed value.
- Times in stored records are Unix seconds unless stated otherwise (existing code convention).
- IDs are UUIDs unless stated otherwise (existing code convention).

---

## 1. Overview

Terminal V4 is **its own application**. It is a **client app of the Zero Horizon platform**, not a part of Zero Horizon. SellXBuy is another client app of the same platform. Accounts, enrollment, SSDB storage, Vault and audit are shared services that Zero Horizon provides to its client apps through a shared **Zero App Client** layer (platform framing, owner-locked). Terminal V4 uses those shared services; it does not own them.

Terminal V4 has **two domains**: the **User panel** and the **Admin panel**. The Admin panel is a separate domain with different features, such as banning users (owner design).

```mermaid
flowchart TD
    ZH["Zero Horizon platform"]
    ZH --> ZAC["Zero App Client layer (shared)<br/>Accounts · Enrollment · SSDB storage · Vault · Audit"]
    ZAC --> T4["Terminal V4<br/>(client app)"]
    ZAC --> SXB["SellXBuy<br/>(client app)"]
    ZAC --> FUT["Future client apps"]
    T4 --> UP["Terminal V4 · User panel"]
    T4 --> AP["Terminal V4 · Admin panel<br/>(separate domain)"]
```

Inside the User panel, the owner named these areas (locked tab split from earlier owner decisions):

| Area (tab) | What it is |
|---|---|
| **Bridge** | The Ship's dashboard / Ship overview. |
| **Ships** | The user's Ships, Crew and memberships. |
| **Servers / Inventory** | Inventory, transfers and bulk enrollment. |
| **Terminal** | Strictly the Marketplace for servers. Items listed by Ships and by Hangers appear mixed together. |
| **Hanger** | A seller's shop for monthly deals (hosting companies). A starter sub-domain of the User panel. |
| **Gateway** | Connectors and Vault, MCP Gateway and Pilot Grants, Webhooks, AI Pilot Approvals and AI providers. |
| **Radio** | Timeline, Chats, Inbox and Cloud Blobs (messaging and chat). |
| **Activity** | Audit and the Ship Event Bus. |

Note on one earlier statement: in the design conversation the owner first wrote "Terminal is Hangers dashboard". Later the owner corrected this: "Hanger = Shop, sellers shop" and "Terminal = market place.. where items are listed mixed with ships + hanger". This document follows the later statement.

---

## 2. Full hierarchy tree, top to bottom

```text
TERMINAL V4 (client app of Zero Horizon)
│
├── DOMAIN 1: USER PANEL
│   │
│   ├── USER ACCOUNTS (shared Zero App Client layer; accounts come first)
│   │   ├── Account
│   │   │   ├── Account Type: Human | AI
│   │   │   ├── Membership Type: Subscription | Purchases
│   │   │   ├── Login / credentials                      (TBD: login method)
│   │   │   └── Profile                                  (TBD: fields)
│   │   ├── Account Role (derived from Ships):
│   │   │   ├── Spectator  = registered account with no Ship
│   │   │   ├── Crew       = pilot assigned to a Ship
│   │   │   └── Master     = owner of a Ship it created
│   │   └── Account status: active | banned (set by Admin panel)
│   │
│   ├── SHIPS (starter sub-domain)
│   │   ├── Ship
│   │   │   ├── Ship Type (decided by loaded inventory):
│   │   │   │   ├── Water Boat     = at least 1 server
│   │   │   │   ├── Orbital Ship   = threshold TBD
│   │   │   │   ├── Space Ship     = threshold TBD
│   │   │   │   └── Intergalactic  = 100+ inventory
│   │   │   ├── Ship roles it can perform: Buyer | Seller | both
│   │   │   ├── Ship Storefront (a Ship is also a storefront on Terminal)
│   │   │   ├── Commercial Tier: Base/Local | Standard | Level 3/Pro
│   │   │   └── Operating mode (existing code): Ready | Locked | Maintenance
│   │   ├── Membership (Account + Ship + rank)
│   │   │   ├── Rank: Master | Crew
│   │   │   ├── Pilot kind: Human | AI agent
│   │   │   └── Invitation / assignment by the Master (registrar Human or AI)
│   │   └── Bridge (Ship dashboard)
│   │       └── Ship overview, members, inventory summary, rented resources
│   │
│   ├── SERVERS / INVENTORY
│   │   ├── Inventory Item
│   │   │   ├── Inventory Type: Server (other enrollable types: owner asked, TBD)
│   │   │   │   └── Server classification: Bare metal | VPS | ... (owner wrote "such as"; rest TBD)
│   │   │   ├── Enrolled Privilege: Root | Non-root
│   │   │   ├── Network: CGNAT | Port forwarding | ... (owner wrote "etc"; rest TBD)
│   │   │   ├── Custom Fields (extensible, for later additions)
│   │   │   ├── Server details and telemetry (existing code)
│   │   │   ├── Groups and labels (existing code)
│   │   │   ├── Listing choice: not for rent by default; Master decides to list on Terminal
│   │   │   ├── Origin: Owned/enrolled | Rented (hourly) | Leased (monthly from Hanger)
│   │   │   └── Ratings and Audits (shown on the inventory)
│   │   ├── Enrollment
│   │   │   ├── Enrollment ID
│   │   │   ├── Device ID and IP (stored permanently)
│   │   │   ├── Install token / ticket (existing code)
│   │   │   └── Enrollment generation and agent identity (existing code)
│   │   ├── Bulk enrollment and Transfers between servers (existing code)
│   │   └── Device Identity and Abuse History (permanent; survives account deletion)
│   │
│   ├── RATINGS AND AUDITS
│   │   ├── Rating Report (buyer reports after about 1 hour: as promised = boost, not = very bad)
│   │   ├── Rental History per inventory item:
│   │   │   ├── Rented count
│   │   │   ├── Total rental hours
│   │   │   ├── Rental quality
│   │   │   └── Manual reported Good or Bad
│   │   └── Audit records of the inventory item
│   │
│   ├── TERMINAL (Marketplace for servers)
│   │   ├── Listings (mixed from Ship storefronts and Hangers)
│   │   │   ├── Hourly listing (from a Ship's enrolled inventory; enrollment-based; no KYC)
│   │   │   └── Monthly listing (from a Hanger; hosting companies; OS/cPanel activation)
│   │   ├── Ship Storefront (seller Ship)
│   │   ├── Hanger (seller's shop, monthly deals)
│   │   │   ├── Seller eligibility: KYC | accepted seller Terms & Conditions
│   │   │   ├── Hanger catalog / monthly offers
│   │   │   └── Seller panel API connection (OS install / cPanel activation without leaving the site)
│   │   ├── Quote and Order
│   │   ├── Rental
│   │   │   ├── Hourly rental (metered)
│   │   │   └── Monthly lease
│   │   ├── Delivery into the buyer Ship's inventory
│   │   ├── Settlement and Payouts (owner pays Hanger sellers after 1 month, on terms the owner sets)
│   │   ├── Terms versions (owner decides terms)
│   │   └── Budget and spending grants (existing code)
│   │
│   ├── GATEWAY
│   │   ├── Connector (AI operator attached to a Ship: Grok, ChatGPT, Gemini, any MCP, ...)
│   │   │   ├── Connector scope granted by the Master: whole Ship | selected inventory items
│   │   │   ├── Capabilities (what it may do)
│   │   │   ├── Limits (tools, rate, tokens, spend, expiry)
│   │   │   ├── Revocation
│   │   │   └── Invocation audit
│   │   ├── Vault (stored credentials; secrets referenced, never shown)
│   │   ├── MCP Gateway and Pilot Grants
│   │   ├── Webhooks
│   │   ├── AI Pilot Approvals
│   │   └── AI providers
│   │
│   ├── RADIO
│   │   ├── Timeline (posts; Ship scope or Public scope)
│   │   ├── Chats (channels)
│   │   ├── Inbox (DM, Invite, Alert, Approval request)
│   │   └── Cloud Blobs (attachments)
│   │
│   └── ACTIVITY
│       ├── Audit log
│       └── Ship Event Bus (Ship events, webhook deliveries)
│
└── DOMAIN 2: ADMIN PANEL (separate domain, different features)
    ├── Admin operators and Admin grants
    ├── Account administration: ban users, unban (owner design)
    ├── Ship directory and Pilot-to-Ship index
    ├── Seller approvals: Hanger KYC / seller T&C review
    ├── Marketplace moderation: listings, fraud signals, verification
    ├── Disputes
    ├── Settlement approval and payouts
    ├── Enrollment / device abuse review
    └── Admin audit
```

```mermaid
flowchart TD
    T4["Terminal V4"] --> UP["User panel"]
    T4 --> AP["Admin panel"]

    UP --> ACC["User Accounts"]
    ACC --> AT["Account Type: Human / AI"]
    ACC --> MT["Membership Type: Subscription / Purchases"]
    ACC --> AR["Roles: Spectator / Crew / Master"]

    UP --> SH["Ships"]
    SH --> ST["Ship Types: Water Boat / Orbital / Space Ship / Intergalactic"]
    SH --> MEM["Memberships: Master / Crew"]
    SH --> BR["Bridge: Ship dashboard"]

    UP --> INV["Servers / Inventory"]
    INV --> IT["Server: Bare metal / VPS"]
    INV --> PR["Privilege: Root / Non-root"]
    INV --> NW["Network: CGNAT / Port forwarding"]
    INV --> CF["Custom fields"]
    INV --> EN["Enrollment: ID, device ID, IP"]
    INV --> RT["Ratings, audits, rental history"]
    EN --> DEV["Permanent device identity and abuse history"]

    UP --> TM["Terminal: Marketplace"]
    TM --> LS["Listings: hourly / monthly"]
    TM --> SF["Ship storefronts"]
    TM --> HG["Hangers: monthly deals"]
    HG --> KYC["Seller eligibility: KYC / seller T&C"]
    TM --> OR["Quotes, orders, rentals"]
    TM --> PO["Settlement and payouts"]

    UP --> GW["Gateway"]
    GW --> CN["Connectors: AI operators"]
    GW --> VL["Vault"]
    GW --> PG["MCP Gateway and Pilot Grants"]
    GW --> WH["Webhooks"]
    GW --> AA["AI Pilot Approvals"]

    UP --> RD["Radio"]
    RD --> TL["Timeline"]
    RD --> CH["Chats"]
    RD --> IB["Inbox"]
    RD --> BL["Cloud Blobs"]

    UP --> AC["Activity: audit and Ship Event Bus"]

    AP --> BAN["Bans"]
    AP --> SA["Seller approvals"]
    AP --> MOD["Moderation and fraud signals"]
    AP --> DIS["Disputes"]
    AP --> PAY["Settlement approval"]
    AP --> AAU["Admin audit"]
```

---

## 3. Entity reference

Column meanings: **Req** = required (R) or optional (O). **Source** = Owner design, Existing code, or Proposed. **Class** = Public (may be shown on Terminal or to other users), Ship (visible inside the owning Ship), Sensitive (private personal or operational data), or Critical (high-credential data, offline by default).

### 3.1 User Account

There is no global user account in the current code (see section 7). This entity is proposed for the shared Zero App Client layer.

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| account_id | UUID | R | Stable account identity. | Proposed | Ship |
| account_type | enum: Human, AI | R | Owner: "User Account Type - AI, Human". | Owner design | Ship |
| membership_type | enum: Subscription, Purchases | R | Owner: "User Account Membership Type (Subscription/Purchases)". Exact meaning of each value TBD. | Owner design | Sensitive |
| display_name | text | O | Profile name. | Proposed | Public |
| login_identity | text | R | Email, username or other login. Method TBD. | Proposed | Sensitive |
| credential_ref | UUID | R | Reference to login secret (password hash, key). Never stored in plain form. | Proposed | Critical |
| status | enum: active, banned, deleted | R | Banned is set by the Admin panel. | Owner design (ban) + Proposed | Sensitive |
| created_at | timestamp | R | Registration time. | Proposed | Sensitive |
| deleted_at | timestamp | O | Account deletion time. Deletion must not erase device abuse history. | Owner design (history survives deletion) | Sensitive |

### 3.2 Account Role (derived)

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| account_id | UUID | R | The account. | Proposed | Ship |
| role | enum: Spectator, Crew, Master | R | Spectator = no Ship. Master = created a Ship (owner). Crew = assigned to a Ship. | Owner design | Ship |
| ship_id | UUID | O | Empty for Spectator. An account may be Master of one Ship and Crew of another (existing code allows one user to be Master in several Ships). | Owner design + Existing code | Ship |

The role is derived from Membership rows, not stored as a single fixed value, because one account can hold different ranks in different Ships.

### 3.3 Ship

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| ship_id | UUID | R | Ship identity. | Existing code (`ship_id`) | Ship |
| name | text | R | Ship name. | Proposed | Public (if storefront) |
| owner_account_id | UUID | R | The Master who created the Ship. | Owner design | Ship |
| ship_type | enum: Water Boat, Orbital Ship, Space Ship, Intergalactic | R | Decided by loaded inventory. Water Boat = at least 1 server. Intergalactic = 100+ inventory. Orbital and Space Ship thresholds TBD. | Owner design | Public |
| loaded_inventory_count | integer | R | Count used to decide ship_type. Whether rented items count is TBD. | Owner design + Proposed | Ship |
| can_buy | boolean | R | Ship acts as buyer. | Owner design (Buyer/Seller are roles a Ship performs) | Ship |
| can_sell | boolean | R | Ship acts as seller and has a storefront. | Owner design | Ship |
| storefront_enabled | boolean | R | Whether the Ship storefront is visible on Terminal. | Proposed | Public |
| plan_tier | enum | R | Commercial tier (see 3.20). | Existing code | Ship |
| active | boolean | R | Directory flag. | Existing code (`ShipDirectory.active`) | Ship |
| provider | boolean | R | Directory flag: Ship is a provider. | Existing code (`ShipDirectory.provider`) | Ship |

### 3.4 Membership

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| id | UUID | R | Membership identity. | Existing code | Ship |
| user_id / account_id | UUID | R | The account (today a Pilot UUID with no account record). | Existing code | Ship |
| ship_id | UUID | R | The Ship. | Existing code | Ship |
| role | enum: Master, Crew | R | Rank in this Ship. | Existing code + Owner design | Ship |
| pilot_kind | enum: Human, AiAgent | R | Human or AI pilot. | Existing code | Ship |
| active | boolean | R | Membership active. | Existing code | Ship |
| revision | u64 | R | Change counter. | Existing code | Ship |
| assigned_by | UUID | O | Registrar (Master, Human or AI) who invited or assigned the account. | Owner design (registrar) + Proposed | Ship |

Rule in existing code: each Ship has exactly one active Master (`arcum-domain/src/ship.rs`, `masters != 1` is rejected). Whether several Masters are allowed is an open owner decision.

### 3.5 Invitation / Assignment

Owner model: a user first has an account; then a registrar (Human or AI) invites or assigns that existing account to a Ship as Crew.

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| invitation_id | UUID | R | Invitation identity. | Proposed | Ship |
| ship_id | UUID | R | Target Ship. | Proposed | Ship |
| invited_account_id | UUID | R | Existing account being invited or assigned. | Owner design | Sensitive |
| invited_by_account_id | UUID | R | Registrar. | Owner design | Ship |
| rank | enum: Crew (Master TBD) | R | Rank offered. | Owner design | Ship |
| state | enum: pending, accepted, declined, expired, revoked | R | Lifecycle. | Proposed | Ship |
| expires_at | timestamp | O | Expiry. Duration TBD. | Proposed | Ship |

### 3.6 Inventory Item (Server)

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| id | UUID | R | Inventory item identity. | Existing code (`InventoryResource.id`) | Ship |
| ship_id | UUID | R | Owning Ship (or buyer Ship while rented). | Existing code | Ship |
| resource_type | text + version | R | Existing code uses type id `"server"`. | Existing code | Ship |
| name | text | R | Display name. | Existing code | Ship |
| inventory_type | enum: Server | R | Owner named Servers and asked what others could be enrolled. Other types TBD. | Owner design | Public (if listed) |
| server_class | enum: Bare metal, VPS, ... | R | Owner: "classifications such as Baremetal". Full list TBD. | Owner design | Public (if listed) |
| enrolled_privilege | enum: Root, Non-root | R | Privilege the enrollment has on the server. | Owner design | Ship |
| network_type | enum: CGNAT, Port forwarding, ... | R | Owner: "CGNAT, Or Port forwarding etc". Full list TBD. | Owner design | Public (if listed) |
| origin | enum: enrolled, rented_hourly, leased_monthly | R | How the item came into this Ship's inventory. | Owner design (rented resources are added to buyer inventory) + Proposed | Ship |
| listed_on_terminal | boolean | R | Default **false**. The Master decides whether the item goes to Terminal. | Owner design | Ship |
| custom_fields | list of Custom Field values | O | Owner: "additional custom field+ for later". | Owner design | Ship |
| revision | u64 | R | Change counter. | Existing code | Ship |
| os_name, os_version, architecture, cpu_count, ram_bytes | text / integer | O | Server details reported by the agent. | Existing code (`ServerDetails`) | Ship |
| host_identity | 32 bytes | O | Agent host identity. | Existing code (`ServerDetails.host_identity`) | Sensitive |

### 3.7 Custom Field

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| field_id | UUID | R | Definition identity. | Proposed | Ship |
| ship_id | UUID | O | Ship that defined it; empty if platform-defined. | Proposed | Ship |
| name | text | R | Field name. | Owner design (custom fields) | Ship |
| value_type | enum: text, integer, boolean, ... | R | Type. Allowed types TBD. | Proposed | Ship |
| value | typed | O | Value on one inventory item. | Proposed | Ship |
| visibility | enum: Ship, Public | R | Whether buyers see it on the listing. | Proposed | Ship |

### 3.8 Enrollment

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| enrollment_id | UUID | R | Owner: "Enrollment id". | Owner design | Sensitive |
| ship_id | UUID | R | Ship that enrolled the server. | Existing code | Ship |
| inventory_item_id | UUID | R | The enrolled server. | Existing code (`resource`) | Ship |
| device_id | text | R | Device identity, stored permanently. | Owner design | Critical |
| ip_address | text | R | IP recorded at enrollment, stored permanently. Which IP (public, observed) TBD. | Owner design | Critical |
| enrolled_privilege | enum: Root, Non-root | R | Privilege granted at enrollment. | Owner design | Sensitive |
| generation | u64 | R | Enrollment generation; re-enrollment creates a new generation. | Existing code (`Generation`) | Sensitive |
| device_public_key | 32 bytes | R | Device key. | Existing code (`Ticket.device_public_key`) | Sensitive |
| ceiling | read_only + capabilities | R | Maximum rights the agent gets. | Existing code (`Ceiling`) | Sensitive |
| state | enum: open, active, retired, revoked | R | Lifecycle. | Existing code | Sensitive |
| enrolled_at | timestamp | R | Time. | Proposed | Sensitive |

### 3.9 Enrollment Token / Ticket (existing code)

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| id | UUID | R | Token identity. | Existing code (`InstallToken`, `Ticket`) | Critical |
| ship, resource | UUID | R | Ship and target resource. | Existing code | Sensitive |
| hash / token_hash | 32 bytes | R | Hash of the one-time token. | Existing code | Critical |
| issuer, membership, membership_revision, policy_revision | UUID / u64 | R | Who issued it and under which authority. | Existing code | Sensitive |
| expires_at | timestamp | R | Expiry. | Existing code | Sensitive |
| ceiling | struct | R | Rights ceiling. | Existing code | Sensitive |
| state | enum: Open, Revoked, Spent | R | One-time use. | Existing code | Sensitive |

Phase 8 bulk enrollment stores `PHASE8_TOKEN_V1` and `PHASE8_IDENTITY_V1` rows (token, ship, resource, generation, connector, public key, request, claim digest, credential expiry).

### 3.10 Device Identity and Abuse History (permanent ledger)

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| device_identity_id | UUID | R | Permanent identity of the physical/virtual device. | Owner design | Critical |
| device_id | text | R | Permanent device ID. | Owner design | Critical |
| known_ips | list of text | R | IPs seen, kept permanently. | Owner design | Critical |
| enrollment_history | list | R | Every enrollment and re-enrollment, with Ship and account at that time. | Owner design | Critical |
| account_history | list of UUID | R | Accounts that enrolled this device, kept after account deletion and re-creation. | Owner design | Critical |
| rating_history_ref | list | R | Past ratings attached to the device, so re-enrollment cannot reset them. | Owner design | Critical |
| abuse_flags | list | O | Duplicate enrollment or re-enrollment abuse marks. | Owner design | Critical |

### 3.11 Rating Report

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| rating_id | UUID | R | Report identity. | Proposed | Public (aggregate) |
| rental_id | UUID | R | The rental being rated. | Proposed | Ship |
| inventory_item_id | UUID | R | Rated item. | Owner design | Public |
| device_identity_id | UUID | R | Permanent device, so history follows the device. | Owner design | Critical |
| reporter_account_id | UUID | R | Buyer who reports. | Owner design | Sensitive |
| reported_at | timestamp | R | Owner: "after 1 hour or so". Exact minimum delay TBD. | Owner design | Ship |
| connectivity_as_promised | boolean | O | Connectivity as promised? | Owner design | Public |
| compute_as_promised | boolean | O | Compute as promised? | Owner design | Public |
| result | enum: boost, very_bad | R | As promised gives a boost; not as promised gives "very bad". | Owner design | Public |
| manual_report | enum: Good, Bad | O | Manual reported Good or Bad. | Owner design | Public |

### 3.12 Rental History (per inventory item and per device)

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| inventory_item_id | UUID | R | Item. | Owner design | Public |
| device_identity_id | UUID | R | Permanent device. | Owner design | Critical |
| rented_count | integer | R | "has been rented x". | Owner design | Public |
| total_rental_hours | number | R | "Total rental hours". | Owner design | Public |
| rental_quality | number or enum | R | "Rental Quality". Scale TBD. | Owner design | Public |
| manual_good_count | integer | R | Manual reported Good. | Owner design | Public |
| manual_bad_count | integer | R | Manual reported Bad. | Owner design | Public |
| very_bad_count | integer | R | Count of "very bad" results. | Owner design | Public |
| previous_history_shown | boolean | R | Show previous history to renters to prevent rating reset abuse. | Owner design | Public |

### 3.13 Inventory Audit

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| audit_id | UUID | R | Audit identity. | Proposed | Ship |
| inventory_item_id | UUID | R | Audited item. | Owner design (inventory includes ratings and audits) | Ship |
| auditor | UUID | R | Who audited (platform, verifier). | Proposed | Ship |
| result | enum | R | Outcome. Values TBD. | Proposed | Ship |
| evidence | 32-byte digest | O | Evidence digest. | Existing code pattern (`Verification.evidence`) | Sensitive |
| audited_at | timestamp | R | Time. | Proposed | Ship |

Existing code has `Verification` (provider, resource, verifier, reviewer, passed, measured_at, expires, evidence) for marketplace resource verification.

### 3.14 Listing (Terminal marketplace)

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| listing_id | UUID | R | Listing identity. Existing code: `Offer.id`. | Existing code | Public |
| seller_kind | enum: Ship storefront, Hanger | R | Where the listing comes from. Terminal mixes both. | Owner design | Public |
| seller_ship_id | UUID | O | Seller Ship, for hourly listings. | Owner design + Existing code (`provider_ship`) | Public |
| hanger_id | UUID | O | Hanger, for monthly listings. | Owner design | Public |
| inventory_item_id | UUID | O | Listed enrolled server (hourly). | Owner design + Existing code (`underlying`) | Public |
| rental_style | enum: Hourly, Monthly | R | Owner: two rental styles. Existing code `Term::Hourly`, `Term::Monthly`. | Owner design + Existing code | Public |
| currency | 3 letters | R | Currency. | Existing code | Public |
| unit_price | integer (minor units) | R | Price per hour or per month. | Existing code | Public |
| capacity | integer | R | Available units. | Existing code | Public |
| terms_version | integer | R | Terms version accepted with this listing. | Owner design (owner decides terms) + Proposed | Public |
| active | boolean | R | Listed or not. | Existing code | Public |
| verified_until | timestamp | O | Verification validity. | Existing code | Public |

### 3.15 Ship Storefront

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| ship_id | UUID | R | The Ship. A Ship is also a storefront. | Owner design | Public |
| public_name | text | R | Storefront name. | Proposed | Public |
| listings | list of listing_id | R | Hourly listings the Master chose to publish. | Owner design | Public |
| rating_summary | struct | O | Public rating summary. | Proposed | Public |

### 3.16 Hanger (seller's shop)

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| hanger_id | UUID | R | Hanger identity. | Owner design | Public |
| owner_account_id | UUID | R | Seller account (for example a hosting company). | Owner design | Sensitive |
| shop_name | text | R | Shop name. | Owner design | Public |
| eligibility | enum: KYC, seller_T&C_accepted | R | Only KYC-verified or seller-T&C-accepting sellers may create a Hanger and list. | Owner design | Sensitive |
| eligibility_status | enum: pending, approved, rejected | R | Admin approval. | Proposed | Sensitive |
| seller_terms_version | integer | R | Seller T&C version accepted. | Owner design | Sensitive |
| panel_api_connector_ref | UUID | O | Connection to the seller's panel API for OS install / cPanel activation. | Owner design | Critical |
| payout_details_ref | UUID | O | Where payouts go. | Proposed | Critical |
| created_at | timestamp | R | Time. | Proposed | Ship |

### 3.17 KYC / Seller Eligibility

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| eligibility_id | UUID | R | Record identity. | Proposed | Critical |
| account_id | UUID | R | Seller. | Owner design | Critical |
| method | enum: KYC, seller_T&C_accepted | R | Owner's two options. | Owner design | Sensitive |
| kyc_documents_ref | UUID | O | KYC evidence in Vault. Required documents TBD. | Proposed | Critical |
| jurisdiction | text | O | Country rules TBD. Owner noted KYC may be dropped where a country requires it for hourly rental. | Owner design | Sensitive |
| reviewed_by | UUID | O | Admin reviewer. | Proposed | Sensitive |
| status | enum: pending, approved, rejected, revoked | R | Lifecycle. | Proposed | Sensitive |

Hourly rental is enrollment-based and does not need KYC (owner design).

### 3.18 Quote, Order, Rental

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| quote.id | UUID | R | Quote identity. | Existing code (`Quote`) | Ship |
| quote.ship | UUID | R | Buyer Ship. | Existing code | Ship |
| quote.offer | UUID | R | Listing. | Existing code | Ship |
| quote.units, periods | integer | R | Amount and duration. | Existing code | Ship |
| quote.amount_minor | integer | R | Price. | Existing code | Ship |
| quote.starts, ends, expires | timestamp | R | Period and quote expiry. | Existing code | Ship |
| quote.terms_digest | 32 bytes | R | Terms fixed at quote time. | Existing code | Ship |
| order.id | UUID | R | Order identity. | Existing code (`Order`) | Ship |
| order.state | enum | R | Reserved, Submitted, Unknown, Allocated, Rejected, ReleasePending, ReleaseUnknown, Released. | Existing code | Ship |
| order.allocation | UUID | O | Delivered allocation. | Existing code | Ship |
| rental.kind | enum: Hourly, Monthly | R | Rental style. | Owner design | Ship |
| rental.buyer_ship_id | UUID | R | Buyer Ship that receives the resource. | Owner design | Ship |
| rental.delivered_inventory_item_id | UUID | O | Item added to the buyer Ship's inventory. | Owner design | Ship |
| rental.activation | enum: none, os_install, cpanel_activation, ... | O | Monthly Hanger activation through the seller panel API. Full list TBD. | Owner design | Sensitive |
| rental.metering | struct | O | Hourly usage and service state. | Existing code (`metering.rs`, `economy.rs`) | Ship |

### 3.19 Settlement, Payout, Terms Version

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| settlement.id | UUID | R | Settlement identity. | Existing code (`Settlement`) | Critical |
| settlement.provider_ship | UUID | R | Seller. For Hangers, the Hanger seller. | Existing code + Owner design | Critical |
| settlement.amount_minor, currency | integer, text | R | Amount. | Existing code | Critical |
| settlement.state | enum | R | Proposed, Approved, Submitted, Unknown, Confirmed, Failed. | Existing code | Critical |
| payout.due_at | timestamp | R | Hanger sellers are paid after 1 month. | Owner design | Critical |
| payout.terms_version | integer | R | Owner-decided payout terms in force. | Owner design | Sensitive |
| terms.version | integer | R | Terms version. | Owner design + Proposed | Public |
| terms.text_digest | 32 bytes | R | Fixed terms text. | Proposed | Public |
| terms.commission, refund rules | TBD | O | Owner decides; values TBD. | Owner design | Public |
| ledger accounts | enum | R | CustomerFunds, ProviderPayable, PlatformRevenue, RefundClearing, ProcessorClearing, DisputeHold. | Existing code (`finance.rs`) | Critical |

### 3.20 Commercial Tier (per Ship)

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| ship_id | UUID | R | Ship. | Existing code | Ship |
| plan_tier | enum: BaseLocal, Standard10G, Level3Pro50G | R | Base/Local: 0 GB cloud storage, local executor. Standard: 10 GB + 10 inventory. Level 3/Pro: 50 GB + 50 inventory + backend executors via Arcum Horizon. | Owner design + Existing code | Ship |
| inventory_limit | u32 | R | Code defaults: Base 5, Standard 10, Level 3/Pro 50. Base inventory limit not stated by owner: TBD. | Existing code | Ship |
| cloud_storage_quota_bytes, cloud_storage_used_bytes | u64 | R | Storage quota and use. | Existing code | Ship |
| executor_mode_allowed | enum: LocalDirect, Level3BackendExecutor | R | Executor. | Existing code | Ship |
| connector_request_limit_monthly, ai_token_limit_monthly | u64 | R | AI limits. | Existing code | Ship |

Relation between commercial tiers and Ship types (Water Boat ... Intergalactic) is TBD.

### 3.21 Connector (AI operator attached to a Ship)

Owner clarification (2026-12-31): when something like Grok, ChatGPT, Gemini or any MCP is connected, it can control the Ship or a chosen mix of inventory, and it can use servers.

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| id | UUID | R | Connector identity. | Existing code (`ConnectorRecord`) | Ship |
| ship_id | UUID | R | Ship it is attached to. | Existing code | Ship |
| name | text | R | Display name. | Existing code | Ship |
| source | enum: Template, Custom | R | From a template or custom. | Existing code | Ship |
| provider | text | R | For example openai, anthropic, mcp. | Existing code | Ship |
| transport | enum | R | McpHttp, McpSse, McpStdio, OpenAiCompatible, HttpApi, Database, Ssh, NativeServer. | Existing code | Ship |
| endpoint_url | text | R | Endpoint. | Existing code | Sensitive |
| secret_ref_id | UUID | O | Reference into Vault. | Existing code | Critical |
| enabled | boolean | R | Enabled. | Existing code | Ship |
| operator_kind | enum: AI operator | R | Connector acts as an AI operator of the Ship. | Owner design (2026-12-31) | Ship |
| scope_kind | enum: whole_ship, selected_inventory | R | Master-granted reach. | Owner design (2026-12-31) | Ship |
| scope_inventory_ids | list of UUID | O | Chosen mix of inventory items when scope is selected_inventory. | Owner design (2026-12-31) | Ship |
| capabilities | list | R | What it may do, for example InventoryRead, TerminalOpen, ScriptsRun (existing capability list). | Existing code (`Capability`) + Owner design | Ship |
| granted_by_master_id | UUID | R | Master who granted the scope. | Owner design | Ship |
| revoked_at | timestamp | O | Revocation. | Owner design (revocation) | Ship |

### 3.22 Connector Pilot Grant, Tools, Invocation Log

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| ConnectorPilotGrant.pilot_id, connector_id | UUID | R | Which pilot may use which connector. | Existing code | Ship |
| allowed_tools | list | O | Empty means all tools. | Existing code | Ship |
| rate_limit_per_min | u32 | R | 0 = unlimited. | Existing code | Ship |
| token_limit_monthly, spend_limit_cents_monthly | u64 | R | Limits. | Existing code | Ship |
| expires_at, active | timestamp, boolean | R | Expiry and state. | Existing code | Ship |
| DynamicToolRecord | struct | R | Tool or model attached to a connector. | Existing code | Ship |
| ConnectorInvocationLog | struct | R | Audit: pilot, tool, status (ok, denied, rate_limited, quota_exceeded, error), latency, tokens, spend. | Existing code | Sensitive |
| GatewayProviderBinding | struct | R | AI provider binding: OpenAi, HuggingFace, LocalLlm. | Existing code | Ship |

### 3.23 Vault Secret

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| secret_id | UUID | R | Secret identity. | Existing code (`SecretMetadata`) | Critical |
| ship_id | UUID | R | Owning Ship. | Existing code | Critical |
| label | text | R | Name. | Existing code | Sensitive |
| kind | enum: ApiKey, OAuthToken, SshKey, WebhookSecret, Custom | R | Secret type. | Existing code | Sensitive |
| fingerprint | text | R | Fingerprint. | Existing code | Sensitive |
| masked_hint | text | R | Masked hint for display. | Existing code | Sensitive |
| ciphertext | bytes | R | Encrypted secret in db-vault (PRIVATE/CRITICAL). Plaintext is never stored or listed. | Existing code (`vault.rs`) | Critical |

### 3.24 Webhooks and AI Pilot Approvals

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| WebhookSubscription | struct | R | ship_id, name, url, topics, secret_ref, enabled. | Existing code | Sensitive |
| WebhookDelivery | struct | R | subscription_id, event_id, status (Pending, Delivered, Failed), http_status, attempts, last_error. | Existing code | Sensitive |
| ApprovalRequest | struct | R | AI pilot action awaiting Master decision: requested_by, action_kind, target_summary, status (Pending, Approved, Denied, Expired), decided_by_master_id. | Existing code | Ship |

### 3.25 Radio

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| RadioPost | struct | R | Timeline post: ship_id, author_pilot_id, author_kind, scope (Ship or Public), body, attachment_blob_ids, created_at. | Existing code | Ship / Public |
| RadioChatMessage | struct | R | Chat: ship_id, channel, sender_pilot_id, sender_kind, body, attachments. | Existing code | Ship |
| RadioInboxItem | struct | R | Inbox: recipient, ship_id, kind (Dm, Invite, Alert, ApprovalRequest), sender, subject, body, read. | Existing code | Sensitive |
| BlobRecord | struct | R | Cloud blob: sha256, filename, content_type, size_bytes (max 8 MiB), owner_pilot_id, ref_count. | Existing code | Ship |
| direct message between accounts | TBD | O | DM across Ships / accounts without a Ship: TBD. | Proposed | Sensitive |

### 3.26 Activity and Audit

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| ShipEvent | struct | R | Ship Event Bus: ship_id, topic, actor_pilot_id, actor_kind, authorized_by_master_id, summary, payload_json. | Existing code | Ship |
| AuditRecord (admin) | struct | R | subject, source_event, module, actor, committed_at, digest. | Existing code | Sensitive |
| AuditRecord (basic) | struct | R | tenant_id, actor, action, target. | Existing code (`lib.rs`) | Sensitive |
| AgentAuditEvent | struct | R | Server agent online/offline/audit events, signed. | Existing code | Sensitive |

### 3.27 Admin Panel

| Field | Type | Req | Description | Source | Class |
|---|---|---|---|---|---|
| Admin Grant | struct | R | operator, platform, module, action, subject, object, revision, expires, active. Modules: ShipManager, ProviderManager, Verification, AntiCheat, Metering, Billing, Settlement, Disputes, Audit. Actions: Read, Record, Review, Approve, Reconcile. | Existing code (`administration.rs`) | Sensitive |
| Ban | record | R | account_id, reason, banned_by, starts_at, ends_at (optional), lifted_at. | Owner design (admin can ban users) + Proposed | Sensitive |
| ShipDirectory | struct | R | ship, active, provider, revision, verified_at. | Existing code | Sensitive |
| PilotShipMembership | struct | R | Admin copy of pilot-to-Ship links: pilot_id, pilot_kind, ship_id, rank, active. | Existing code | Sensitive |
| Fraud Signal | struct | R | observer, subject, allocation, rule_version, evidence; with review, decision and appeal. | Existing code | Sensitive |
| Dispute | struct | R | claimant, respondent, invoice, contested amount, evidence, state (Open, UnderReview, Upheld, Dismissed, Appealed, Resolved). | Existing code | Sensitive |
| Seller approval | record | R | Hanger eligibility review. | Owner design + Proposed | Critical |
| Moderation action on listing | record | O | Remove or hide a listing. Rules TBD. | Proposed | Sensitive |

---

## 4. Relationships

```mermaid
erDiagram
    USER_ACCOUNT ||--o{ MEMBERSHIP : "joins Ships through"
    SHIP ||--o{ MEMBERSHIP : "has"
    USER_ACCOUNT ||--o{ INVITATION : "receives"
    SHIP ||--o{ INVITATION : "issues"
    USER_ACCOUNT ||--o{ SHIP : "creates as Master"
    SHIP ||--|| COMMERCIAL_TIER : "has"
    SHIP ||--o{ INVENTORY_ITEM : "holds"
    INVENTORY_ITEM ||--o{ CUSTOM_FIELD_VALUE : "has"
    INVENTORY_ITEM ||--o{ ENROLLMENT : "enrolled by"
    ENROLLMENT }o--|| DEVICE_IDENTITY : "records permanently"
    DEVICE_IDENTITY ||--o{ ABUSE_HISTORY : "keeps"
    INVENTORY_ITEM ||--o{ RENTAL_HISTORY : "accumulates"
    DEVICE_IDENTITY ||--o{ RENTAL_HISTORY : "keeps across re-enrollment"
    INVENTORY_ITEM ||--o{ INVENTORY_AUDIT : "audited by"
    SHIP ||--o| SHIP_STOREFRONT : "may present"
    USER_ACCOUNT ||--o{ HANGER : "owns if eligible"
    HANGER ||--|| SELLER_ELIGIBILITY : "requires"
    SHIP_STOREFRONT ||--o{ LISTING : "publishes hourly"
    HANGER ||--o{ LISTING : "publishes monthly"
    LISTING ||--o{ QUOTE : "quoted as"
    QUOTE ||--o| ORDER : "becomes"
    ORDER ||--o| RENTAL : "creates"
    RENTAL }o--|| SHIP : "delivered to buyer Ship inventory"
    RENTAL ||--o{ RATING_REPORT : "rated by buyer"
    RENTAL ||--o{ SETTLEMENT : "settled by"
    SETTLEMENT ||--o{ PAYOUT : "pays seller"
    TERMS_VERSION ||--o{ LISTING : "governs"
    TERMS_VERSION ||--o{ PAYOUT : "governs"
    SHIP ||--o{ CONNECTOR : "attaches AI operator"
    CONNECTOR }o--o{ INVENTORY_ITEM : "scoped to selected items"
    CONNECTOR ||--o{ CONNECTOR_PILOT_GRANT : "granted to pilots"
    CONNECTOR }o--o| VAULT_SECRET : "uses credential"
    CONNECTOR ||--o{ INVOCATION_LOG : "audited by"
    SHIP ||--o{ WEBHOOK_SUBSCRIPTION : "subscribes"
    SHIP ||--o{ APPROVAL_REQUEST : "AI pilot approvals"
    SHIP ||--o{ RADIO_POST : "timeline"
    SHIP ||--o{ RADIO_CHAT_MESSAGE : "chats"
    USER_ACCOUNT ||--o{ RADIO_INBOX_ITEM : "inbox"
    SHIP ||--o{ BLOB : "cloud blobs"
    SHIP ||--o{ SHIP_EVENT : "event bus"
    ADMIN_GRANT }o--|| USER_ACCOUNT : "admin operator"
    USER_ACCOUNT ||--o{ BAN : "may be banned"
    DISPUTE }o--|| ORDER : "about"
```

---

## 5. Lifecycle flows

### 5.1 Register, Spectator, Ship, Master or Crew

```mermaid
flowchart TD
    A["Person or AI registers"] --> B["User Account created<br/>Type: Human or AI"]
    B --> C{"Has a Ship?"}
    C -- "No" --> D["Spectator"]
    D -- "Creates a Ship" --> E["Master (owner of that Ship)"]
    D -- "Invited or assigned by a registrar<br/>(Human or AI Master)" --> F["Accepts"]
    F --> G["Crew (pilot assigned to the Ship)"]
    E --> H["Same account can also be Crew in another Ship"]
```

### 5.2 Enroll a server, list it, rent it hourly

```mermaid
flowchart TD
    A["Master creates enrollment token"] --> B["Server agent enrolls"]
    B --> C["Enrollment ID created<br/>Device ID and IP stored permanently"]
    C --> D{"Device known before?"}
    D -- "Yes" --> E["Link to permanent device identity<br/>show previous rating and abuse history"]
    D -- "No" --> F["Create permanent device identity"]
    E --> G["Inventory item in Ship<br/>NOT listed by default"]
    F --> G
    G --> H{"Master decides to list on Terminal?"}
    H -- "No" --> I["Stays private to the Ship"]
    H -- "Yes" --> J["Hourly listing on Ship storefront<br/>appears in Terminal marketplace"]
    J --> K["Buyer Ship gets quote and orders<br/>no KYC for hourly"]
    K --> L["Rental runs, metered hourly"]
    L --> M["Resource added to buyer Ship inventory"]
    M --> N["After about 1 hour buyer may report"]
```

### 5.3 Hanger monthly purchase, activation, buyer inventory, payout

```mermaid
flowchart TD
    A["Seller account"] --> B{"KYC or seller T&C accepted?"}
    B -- "No" --> C["Cannot create a Hanger"]
    B -- "Yes" --> D["Admin approval (proposed)"]
    D --> E["Hanger created: seller's shop"]
    E --> F["Monthly listings published<br/>mixed into Terminal"]
    F --> G["Buyer Ship leases for 1 month"]
    G --> H["Activation through seller panel API<br/>OS install / cPanel, buyer stays on site"]
    H --> I["Resource added to buyer Ship inventory"]
    I --> J["After 1 month owner pays seller<br/>on terms the owner decides"]
```

### 5.4 Rating report to score

```mermaid
flowchart TD
    A["Rental started"] --> B["About 1 hour passes"]
    B --> C["Buyer reports connectivity / compute"]
    C --> D{"As promised?"}
    D -- "Yes" --> E["Boost"]
    D -- "No" --> F["Very bad"]
    E --> G["Update rental history of item and device:<br/>rented count, total hours, quality, manual good/bad"]
    F --> G
    G --> H["History stays on permanent device identity<br/>even if account is deleted and recreated"]
```

### 5.5 Connector attach, scope, actions, revoke

```mermaid
flowchart TD
    A["Master connects Grok, ChatGPT, Gemini or any MCP"] --> B["Connector attached to Ship as AI operator"]
    B --> C{"Master grants scope"}
    C -- "Whole Ship" --> D["May control the Ship and its inventory"]
    C -- "Selected inventory" --> E["May control only the chosen mix of items"]
    D --> F["Actions on servers within capabilities and limits<br/>AI Pilot Approval when required"]
    E --> F
    F --> G["Every call written to invocation audit"]
    G --> H{"Master revokes?"}
    H -- "Yes" --> I["Connector access ends"]
    H -- "No" --> F
```

---

## 6. SSDB mapping

### 6.1 SSDB vocabulary (current, from `ssdb-grid` `build/canonical-grid`)

```text
GRID
 └── REGION
      └── STATION
           └── SECTOR
                └── RACK
                     ├── RECORD
                     └── UNIT (optional)
                          └── RECORD
```

Legacy names kept only for compatibility: City, Colony, Building, Floor, Flat = GRID, REGION, STATION, SECTOR, RACK. Today's Terminal V4 local store files still show the old names in places; new documents use the canonical names.

From `docs/GLOSSARY.md` and `docs/architecture/01-GRID-TOPOLOGY.md`:
- A **RACK** is the encrypted native store for one enrolled application's records.
- A **UNIT** is an optional policy grouping inside a RACK, not an independent key boundary.
- A **RECORD** is one stored row in a native table.
- Physical placement is not an application schema. Each application defines its own logical catalog (tables, records, relationships, policies), mapped onto RACKs.
- **VAULT** is the critical protection profile; CRITICAL is never PUBLIC.
- GRID distribution is optional and off by default (standalone is the default).

RACK policy fields (`crates/ssdb-authority/src/rack_policy.rs`):

| Field | Values |
|---|---|
| type | RECORD, CONVERSATION, DOCUMENT, MEDIA, CREDENTIAL, CUSTOM |
| visibility | PUBLIC, SHARED, PRIVATE |
| availability | ALWAYS_ON, HIBERNATE, ON_DEMAND |
| protection | STANDARD, PROTECTED, CRITICAL |
| isolation | LIGHTWEIGHT, ISOLATED |
| supervision | CODE_ONLY, CODE_AND_AI, CODE_THEN_AI, AI_THEN_CODE |

Rules stated in `docs/GRID-COMPATIBILITY.md`: defaults are RECORD, PRIVATE, ON_DEMAND, PROTECTED, LIGHTWEIGHT, CODE_ONLY. ALWAYS_ON is limited to PUBLIC. CRITICAL requires ISOLATED Droids, ON_DEMAND and non-public visibility. A CREDENTIAL-type RACK also requires CRITICAL and disables indexing. The same document says the policy codec "has no runtime effect yet", so these policies are a contract to design against, not yet enforced behaviour.

"CREDENTIAL" is therefore a RACK **type** in current SSDB, not a protection level. In the tables below, "CREDENTIAL" means type CREDENTIAL with protection CRITICAL.

### 6.2 App templates and labels

The owner wants **custom app templates**: the app defines which hierarchy levels it uses (for example REGION → STATION → RECORD) and its own terminology labels (for example RECORD = "post"). The owner also said SSDB is "semi featured", meaning off by default: very high-credential data sits in critical RACKs that are offline by default, while public data stays online.

Checked: no app-template or custom-label feature was found in `ssdb-grid` `build/canonical-grid` docs or in the newer `work/phase8-*` branches' file names. The closest existing concept is the "application-defined logical catalog". **App templates and custom labels are therefore PROPOSED**, not existing SSDB features.

### 6.3 Proposed Terminal V4 app template

Proposed. Terminal V4 uses five levels and skips UNIT where it is not needed:

```text
REGION   "terminal-v4"            (the Terminal V4 client app)
 └── STATION  <domain>            labels: "User panel", "Admin panel", "Shared"
      └── SECTOR  <area>          labels: "Accounts", "Ships", "Inventory", "Terminal", "Gateway", "Radio", "Activity", "Admin"
           └── RACK  <data group> policy: visibility / availability / protection / type
                └── RECORD  <entity row>   labels: record = entity name, e.g. "listing", "post", "enrollment"
```

Proposed labels: RECORD is labelled with the entity name ("account", "ship", "inventory item", "listing", "post", "message"). UNIT is used only inside the Radio RACK (one UNIT per Ship timeline/channel) and inside the Inventory RACK (one UNIT per Ship), as optional grouping.

```mermaid
flowchart TD
    R["REGION: terminal-v4"] --> S1["STATION: Shared"]
    R --> S2["STATION: User panel"]
    R --> S3["STATION: Admin panel"]
    S1 --> A1["SECTOR: Accounts"]
    S2 --> A2["SECTOR: Ships"]
    S2 --> A3["SECTOR: Inventory"]
    S2 --> A4["SECTOR: Terminal marketplace"]
    S2 --> A5["SECTOR: Gateway"]
    S2 --> A6["SECTOR: Radio"]
    S2 --> A7["SECTOR: Activity"]
    S3 --> A8["SECTOR: Admin"]
    A4 --> P1["RACK: public listings and ratings<br/>PUBLIC · ALWAYS_ON · STANDARD"]
    A5 --> P2["RACK: Vault secrets<br/>PRIVATE · ON_DEMAND · CRITICAL · CREDENTIAL"]
    A3 --> P3["RACK: device identity and abuse history<br/>PRIVATE · ON_DEMAND · CRITICAL · CREDENTIAL"]
```

### 6.4 Entity to SECTOR to RACK mapping (all rows proposed)

| Entity | STATION | SECTOR | RACK | UNIT | Visibility | Availability | Protection / type | Status |
|---|---|---|---|---|---|---|---|---|
| User Account (profile) | Shared | Accounts | accounts | – | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Login credentials / sessions | Shared | Accounts | account-credentials | – | PRIVATE | ON_DEMAND | CRITICAL / CREDENTIAL | Proposed |
| Account role (derived) | Shared | Accounts | accounts | – | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Ship | User panel | Ships | ships | – | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Membership, Invitation | User panel | Ships | ships | – | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Commercial tier | User panel | Ships | commercial | – | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Inventory item, custom fields | User panel | Inventory | inventory | per Ship | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Enrollment records and tokens | User panel | Inventory | enrollment | per Ship | PRIVATE | ON_DEMAND | CRITICAL | Proposed |
| Device identity, device ID, IP, abuse history | Shared | Inventory | device-ledger | – | PRIVATE | ON_DEMAND | CRITICAL / CREDENTIAL | Proposed |
| Rating reports (aggregate), rental history (public part) | User panel | Terminal marketplace | public-ratings | – | PUBLIC | ALWAYS_ON | STANDARD | Proposed |
| Rating reporter identity | User panel | Terminal marketplace | ratings-private | – | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Inventory audit | User panel | Inventory | inventory | per Ship | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Listing, Ship storefront, Hanger public profile | User panel | Terminal marketplace | public-listings | – | PUBLIC | ALWAYS_ON | STANDARD | Proposed |
| Hanger private settings, panel API reference | User panel | Terminal marketplace | hanger-private | – | PRIVATE | ON_DEMAND | CRITICAL | Proposed |
| KYC / seller eligibility | Admin panel | Admin | kyc | – | PRIVATE | ON_DEMAND | CRITICAL / CREDENTIAL | Proposed |
| Quote, Order, Rental | User panel | Terminal marketplace | orders | per Ship | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Settlement, Payout, ledger | User panel | Terminal marketplace | payouts | – | PRIVATE | ON_DEMAND | CRITICAL | Proposed |
| Terms versions | User panel | Terminal marketplace | public-listings | – | PUBLIC | ALWAYS_ON | STANDARD | Proposed |
| Connector config, grants, scope | User panel | Gateway | connectors | per Ship | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Vault secrets | User panel | Gateway | vault | per Ship | PRIVATE | ON_DEMAND | CRITICAL / CREDENTIAL | Proposed |
| Connector invocation log | User panel | Gateway | gateway-audit | – | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Webhooks (secret ref), approvals | User panel | Gateway | connectors | per Ship | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Radio public timeline posts | User panel | Radio | radio-public | – | PUBLIC | ALWAYS_ON | STANDARD | Proposed |
| Radio Ship timeline, chats | User panel | Radio | radio-ship | per Ship | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Radio inbox, DM | User panel | Radio | radio-inbox | – | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Cloud blobs | User panel | Radio | radio-blobs | per Ship | PRIVATE | HIBERNATE | PROTECTED / MEDIA | Proposed |
| Ship events, audit | User panel | Activity | activity-audit | per Ship | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Admin grants, bans, moderation | Admin panel | Admin | admin | – | PRIVATE | ON_DEMAND | CRITICAL | Proposed |
| Disputes, fraud signals | Admin panel | Admin | admin-cases | – | PRIVATE | ON_DEMAND | PROTECTED | Proposed |
| Admin audit | Admin panel | Admin | admin-audit | – | PRIVATE | ON_DEMAND | CRITICAL | Proposed |

Notes:
- Public marketplace listings and public ratings go in PUBLIC, ALWAYS_ON RACKs so Terminal can be browsed without waking private RACKs.
- Vault secrets, login credentials and sessions, KYC, device fingerprints and abuse history, and payouts go in CRITICAL or CREDENTIAL RACKs, which are ON_DEMAND and offline by default, matching the owner's "semi featured / off by default" rule.
- Today the live Terminal V4 data is in five local stores: `db-ship`, `db-admin`, `db-commercial`, `db-radio`, `db-vault` (provisioned in `arcum-zh-host/src/provision.rs`). `db-vault` is already created with the Vault profile. The mapping above is the proposed native layout, not the current layout.

---

## 7. Gap list versus current code, and open owner decisions

### 7.1 Gaps (code at `ac2c5d2f`)

| # | Owner design | Current code | Gap |
|---|---|---|---|
| 1 | User accounts come first; account type Human or AI. | No global account record. A Pilot is a UUID plus a `ShipMembership` row in db-ship. Login uses operator-issued session tokens (`auth/sessions.json`, `SessionRecord`). | Add shared Account entity with registration and login. |
| 2 | Spectator role for an account with no Ship. | Roles are only `ShipRole::Master` and `ShipRole::Crew`. | Add Spectator as a derived account role. |
| 3 | Membership Type: Subscription or Purchases. | `subscriptions` table exists in the native table catalog (`plan`, `seats`, `renews`). | Link to accounts; define meaning. |
| 4 | Registrar (Human or AI) invites or assigns an existing account as Crew. | `ADD_PILOT` exists in store records; no account-first invite flow in the checked code. Stage D invitation work exists on separate work branches, not verified here. | Build account-first invite/assign. |
| 5 | Ship types by loaded inventory. | No ship type field. | Add ship_type and loaded inventory count. |
| 6 | Inventory shows classification, root/non-root, CGNAT/port forwarding, custom fields, ratings and audits. | `InventoryResource` has id, ship_id, resource_type, name, revision. `ServerDetails` has OS, architecture, CPU, RAM. | Add the owner fields and custom fields. |
| 7 | Enrolled servers not for rent by default; Master decides listing. | No listing flag on inventory. `Offer` exists for marketplace. | Add `listed_on_terminal`, default false. |
| 8 | Enrollment ID with permanent device ID and IP; abuse history survives deletion. | Enrollment stores generations, device public key, tickets, tokens. `host_identity` is a 32-byte value. No permanent device/IP ledger found. | Add permanent device identity and abuse ledger. |
| 9 | Ratings after about 1 hour; boost or very bad; rental history. | No rating entity found. `Verification` and fraud `Signal` exist for admin. | Add ratings and rental history. |
| 10 | Terminal mixes Ship and Hanger listings; Hanger, KYC, seller T&C, monthly activation, payout after 1 month. | `marketplace.rs` has Offer with Hourly/Monthly terms, quotes, orders, allocations. `finance.rs` has settlement and ledger. No Hanger, KYC or storefront entity found. | Add Hanger, storefront, eligibility, payout schedule. |
| 11 | Connector as AI operator with Master-granted scope: whole Ship or selected inventory. | Connectors, pilot grants, limits, logs and MCP delegation exist. Grants target Ship, Resource or Group (`common_authority::Target`). | Add explicit connector scope (whole Ship / selected inventory) for AI operators. |
| 12 | Admin panel can ban users. | Admin grants, directory, fraud signals, disputes, audit exist. No ban found. | Add bans. |
| 13 | SSDB app templates and custom labels. | Not found in ssdb-grid. | Proposed; needs SSDB support or an app-side template file. |
| 14 | Native SSDB storage. | Live data is in local stores db-ship, db-admin, db-commercial, db-radio, db-vault. | Migration to native SSDB is separate ongoing work. |

### 7.2 Open owner decisions

1. Can a Ship have more than one Master? Code enforces exactly one.
2. Exact inventory thresholds for Orbital Ship and Space Ship. Only Water Boat (at least 1 server) and Intergalactic (100+) are stated. Do rented items count toward loaded inventory?
3. Full lists: other enrollable inventory types besides Servers; server classifications besides Bare metal and VPS; network types besides CGNAT and Port forwarding.
4. KYC: which documents, which jurisdictions, and how the owner's note about countries asking for KYC applies. Also whether Hanger approval is manual by Admin.
5. Meaning of Membership Type "Subscription" versus "Purchases", and how commercial tiers relate to Ship types. Base/Local inventory limit (code says 5) is not stated by the owner.
6. Rating rules: exact delay before a report, scoring scale for "Rental Quality", and how boosts and "very bad" marks change ranking.
7. Payout terms for Hanger sellers (commission, refunds, disputes), and hourly settlement timing.
8. Login method for accounts, and whether AI accounts register themselves or are created by a Human.

---

## Appendix A. Existing fields in code

Paths are relative to `apps/arcum-terminal-v4/crates/` at commit `ac2c5d2f`.

| Area | Type | Fields | Path |
|---|---|---|---|
| Ships | `ShipRole` | Master, Crew | `arcum-domain/src/ship.rs` |
| Ships | `PilotKind` | Human, AiAgent | `arcum-domain/src/ship.rs` |
| Ships | `ShipMembership` | id, user_id, ship_id, role, pilot_kind, active, revision | `arcum-domain/src/ship.rs` |
| Ships | `ShipMemberships::validate` | rejects a Ship unless it has exactly one active Master | `arcum-domain/src/ship.rs` |
| Ships | `MEMBERSHIP_TABLE` | "ship-memberships" | `arcum-store/src/ship_authority.rs` |
| Login | `SessionRecord` | user, ship, active_ship_id, ship_ids, hash, expires, active | `arcum-control/src/native_runtime.rs` |
| Login | `VerifiedAccount` | user, expires, session_pin, active_ship_id, ships | `arcum-control/src/native_bridge.rs` |
| Basic catalog | `Role` | TenantOwner, TenantViewer, PlatformAdmin, PlatformAuditor | `arcum-domain/src/lib.rs` |
| Basic catalog | tables | tenants, users (role, name, hash), sessions, enrollments, servers, monitoring, jobs, scripts, deployments, modules, artifacts, subscriptions, invoices, audit | `arcum-store/src/schema.rs` |
| Inventory | `InventoryResource` | id, ship_id, resource_type, name, revision | `arcum-domain/src/inventory.rs` |
| Inventory | `ResourceRelation` | source, target, kind (Hosts, Runs, AttachedTo, DependsOn) | `arcum-domain/src/inventory.rs` |
| Inventory | `Collection`, `Assignment`, `LayoutEntry` | groups and labels, personal or shared layout | `arcum-domain/src/organization.rs` |
| Inventory | `ServerDetails` | resource, ship, connector, generation, host_identity, os_name, os_version, architecture, cpu_count, ram_bytes, observed_at | `arcum-domain/src/server.rs` |
| Inventory | `ServerMetrics`, `AgentHeartbeat`, `AgentAuditEvent` | uptime, CPU, memory, disk, online/offline/audit events | `arcum-domain/src/server.rs` |
| Inventory | `InventorySample` | Heartbeat, UptimeSeconds, AvailableMemoryKib, PackageCount, ServiceUnitFileCount | `arcum-domain/src/inventory_telemetry.rs` |
| Inventory | `ServerTransferJob` | source/dest server and path, executor_mode, status (Queued, PendingApproval, Running, Completed, Failed, BlockedByTier) | `arcum-domain/src/automation.rs` |
| Enrollment | `Generation` | id, ship, resource, connector, public_key, generation, ceiling, active, expires_at, install_token | `arcum-domain/src/enrollment.rs` |
| Enrollment | `Ticket` | token_hash, device_public_key, expires, ceiling, state (Open, Revoked, Spent) | `arcum-domain/src/enrollment.rs` |
| Enrollment | `InstallToken` | id, ship, resource, hash, issuer, membership, expires_at, ceiling | `arcum-store/src/ship_authority/enrollment.rs` |
| Enrollment | `Phase8Identity` | token, ship, resource, generation, connector, public_key, request, claim_digest, credential_expires | `arcum-store/src/ship_authority/enrollment.rs` |
| Enrollment | `EnrollmentToken`, `ServerRecord` | token_hash, capabilities, spent; connector_public_key, revoked | `arcum-domain/src/lib.rs` |
| Marketplace | `Term` | Hourly, Monthly | `arcum-domain/src/marketplace.rs` |
| Marketplace | `Offer` | provider, provider_ship, underlying, term, currency, unit_price, capacity, verifier, verified_until, active | `arcum-domain/src/marketplace.rs` |
| Marketplace | `Quote`, `Order`, `VerifiedAllocation` | buyer ship, price, period, terms_digest; order state; allocation to customer_resource | `arcum-domain/src/marketplace.rs` |
| Marketplace | `SpendingGrant`, `Budget`, `Capacity` | member spending limit, ship budget, provider capacity pool | `arcum-domain/src/marketplace.rs` |
| Finance | `Account`, `Transaction`, `Settlement`, `Dispute` | ledger accounts and postings; settlement states; dispute states | `arcum-domain/src/finance.rs` |
| Finance | `Allocation`, `MeterReport`, `Charge` | hourly metering, service state, downtime credits | `arcum-domain/src/metering.rs`, `arcum-domain/src/economy.rs` |
| Commercial | `PlanTier`, `ShipEntitlements` | BaseLocal, Standard10G, Level3Pro50G; storage, inventory, executor, AI limits | `arcum-domain/src/entitlements.rs` |
| Gateway | `ConnectorRecord` | ship_id, name, source, provider, transport, endpoint_url, secret_ref_id, enabled | `arcum-domain/src/connectors.rs` |
| Gateway | `ConnectorTemplate` | mcp-remote, openai-api, anthropic-api, openrouter, huggingface, http-api, postgres, ssh-server | `arcum-domain/src/connectors.rs` |
| Gateway | `ConnectorPilotGrant`, `DynamicToolRecord`, `ConnectorInvocationLog` | tool, rate, token and spend limits; tools/models; call audit | `arcum-domain/src/connectors.rs` |
| Gateway | `SecretMetadata` | secret_id, ship_id, label, kind, fingerprint, masked_hint | `arcum-domain/src/connectors.rs` |
| Gateway | `GatewayProviderBinding` | OpenAi, HuggingFace, LocalLlm | `arcum-store/src/ship_authority/connectors.rs` |
| Gateway | `Client`, `Delegation`, `McpSession`, `Grant` | MCP client identity, delegation, session, scoped grants (Ship, Resource, Group) | `arcum-domain/src/common_authority.rs` |
| Gateway | `Capability` | InventoryRead, FilesRead, FilesWrite, TerminalOpen, ServicesManage, PackagesManage, ContainersManage, ScriptsRun, DeployRun | `arcum-domain/src/execution_authority.rs` |
| Gateway | `OperatingPolicy` | Ready, Locked, Maintenance | `arcum-domain/src/common_authority.rs` |
| Vault | vault store | table "vault-v1", SECRET_V1, PRIVATE/CRITICAL, max plaintext 1024 bytes | `arcum-store/src/vault.rs` |
| Automation | `WebhookSubscription`, `WebhookDelivery`, `ApprovalRequest`, `ShipEvent` | webhooks, AI pilot approvals, event bus | `arcum-domain/src/automation.rs` |
| Radio | `RadioPost` | scope Ship or Public, body, attachments | `arcum-domain/src/radio.rs` |
| Radio | `RadioChatMessage` | channel, sender, body, attachments | `arcum-domain/src/radio.rs` |
| Radio | `RadioInboxItem` | Dm, Invite, Alert, ApprovalRequest; read flag | `arcum-domain/src/radio.rs` |
| Radio | `BlobRecord` | sha256, filename, content_type, size_bytes (max 8 MiB), ref_count | `arcum-domain/src/radio.rs` |
| Radio | store kinds | BLOB_V1, POST_V1, CHAT_V1, INBOX_V1 in table "radio-v1" | `arcum-store/src/radio.rs` |
| Admin | `administration::Grant` | operator, platform, module, action, subject, object, expires, active | `arcum-domain/src/administration.rs` |
| Admin | `ShipDirectory`, `PilotShipMembership`, `Verification`, `Signal`, `AuditRecord` | directory, pilot index, resource verification, fraud signals, admin audit | `arcum-store/src/commercial/administration.rs` |
| Storage | mapper | Visibility Public/Shared/Private; Protection Standard/Protected/Critical; Purpose incl. PublicCatalog, Audit, TenantCritical | `arcum-store/src/mapper.rs` |
| Storage | stores | db-ship, db-admin, db-commercial, db-radio, db-vault | `arcum-zh-host/src/provision.rs` |

Not found in the checked code: global User Account, Spectator, Ship type, server classification, root/non-root privilege, CGNAT/port forwarding, custom inventory fields, ratings, permanent device ID/IP ledger, Hanger, KYC, Ship storefront, bans.
