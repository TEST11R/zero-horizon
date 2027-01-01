#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Prepare an UNSIGNED Account projection from an independently signed frozen
Terminal replica and independently pinned private seeded account placement.
No token, password, live source, account mutation, signature, or activation.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import time
from pathlib import Path
import uuid

_spec = importlib.util.spec_from_file_location(
    "copy_legacy", Path(__file__).with_name("copy-phase8-legacy-replica.py"))
C = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(C)
L = C.L
ORIGIN = Path("/var/lib/zero-horizon/terminal-v4")
LEVEL = {"base_local": "lvl2", "standard10_g": "lvl2", "level3_pro50_g": "lvl3"}
ROLE = {"MASTER": ("Master", "Human"), "MASTER:HUMAN": ("Master", "Human"),
        "MASTER:AI": ("Master", "AiAgent"), "CREW": ("Crew", "Human"),
        "CREW:HUMAN": ("Crew", "Human"), "PILOT": ("Crew", "Human"),
        "PILOT:HUMAN": ("Crew", "Human"), "CREW:AI": ("Crew", "AiAgent"),
        "PILOT:AI": ("Crew", "AiAgent")}


def typed_rows(exported, lane, table):
    matches = [t for t in exported["lanes"][lane]["tables"] if t["name"] == table]
    L.require(len(matches) == 1)
    for raw in matches[0]["rows"]:
        values = raw["values"]
        L.require(len(values) == 6 and all(set(v) == {"Text"} for v in values[:5])
                  and set(values[5]) == {"Integer"} and L.uint(values[5]["Integer"]))
        yield (*(v["Text"] for v in values[:5]), values[5]["Integer"])


def one(items):
    matches = list(items)
    L.require(len(matches) == 1)
    return matches[0]


def projection(exported, ids):
    """Legacy source has no Account password/handle or commerce account flags.
    Use deterministic labelled projection aliases; no inferred credentials,
    grants, account ban state or commercial authority. The original native
    IDs/revisions/state/categorical rows remain byte-exact and untouched.
    """
    ship, master, platform = (ids[k] for k in ("ship", "master", "platform"))
    L.require(all(C.nonzero_uuid(x) for x in (ship, master, platform, ids["membership"])))
    ship_rows = list(typed_rows(exported, "ship", "ship-memberships"))
    members = []
    for key, owner, user, role, state, revision in ship_rows:
        if C.nonzero_uuid(key) and C.nonzero_uuid(owner) and C.nonzero_uuid(user):
            L.require(role in ROLE and owner == ship and state in ("ACTIVE", "REVOKED"))
            rank, kind = ROLE[role]
            members.append({"id": key, "user_id": user, "ship_id": ship, "role": rank,
                            "pilot_kind": kind, "active": state == "ACTIVE", "revision": revision,
                            "assigned_by": None, "assigned_by_kind": None})
    L.require(len({m["id"] for m in members}) == len(members)
              and len({m["user_id"] for m in members}) == len(members))
    owning = one(m for m in members if m["active"] and m["role"] == "Master")
    L.require(owning["user_id"] == master and owning["id"] == ids["membership"])
    bootstrap = one(C.body(body) for _, _, body, kind, state, _ in ship_rows
                    if kind == "BOOTSTRAP_V1" and state == "COMMITTED")
    L.require(bootstrap["ship"] == ship and bootstrap["master"] == master
              and bootstrap["membership"] == ids["membership"]
              and L.uint(bootstrap["created_at"]))
    created = bootstrap["created_at"]
    admin_rows = list(typed_rows(exported, "admin", "commercial-v1"))
    directory = one(C.body(body) for key, owner, kind, body, state, revision in admin_rows
                    if key == "@ship-directory/" + ship and owner == platform
                    and kind == "SHIP_DIRECTORY" and state == "V1")
    L.exact(directory, ("ship", "active", "provider", "revision", "verified_at"))
    L.require(directory["ship"] == ship and directory["active"] is True
              and type(directory["provider"]) is bool and L.uint(directory["revision"])
              and L.uint(directory["verified_at"]))
    # Cross-corroborate actual native membership records. A missing Crew
    # observation cannot manufacture a registration timestamp.
    observed = {}
    for key, owner, kind, body, state, revision in admin_rows:
        if kind != "PILOT_SHIP_MEMBERSHIP":
            continue
        v = C.body(body)
        L.require(owner == platform and state == "V1" and v["ship_id"] == ship
                  and v["revision"] == revision and C.nonzero_uuid(v["pilot_id"])
                  and v["pilot_id"] not in observed and L.uint(v["verified_at"]))
        observed[v["pilot_id"]] = v
    by_user = {m["user_id"]: m for m in members}
    L.require(all(p in by_user for p in observed))
    for pilot, v in observed.items():
        m = by_user[pilot]
        L.require(v["rank"] == m["role"] and v.get("pilot_kind", "Human") == m["pilot_kind"]
                  and v["active"] == m["active"])
    entitlement_row = one((key, owner, body, revision)
                          for key, owner, kind, body, state, revision
                          in typed_rows(exported, "commercial", "commercial-v1")
                          if kind == "ENTITLEMENTS" and state == "V1")
    key, owner, raw_ent, revision = entitlement_row
    L.require(key == "@entitlements/" + ship and owner == ship and L.uint(revision))
    ent = C.body(raw_ent)
    fields = {"ship_id", "plan_tier", "cloud_storage_quota_bytes", "cloud_storage_used_bytes",
              "inventory_limit", "inventory_used", "executor_mode_allowed",
              "connector_request_limit_monthly", "ai_token_limit_monthly", "updated_at"}
    L.require(set(ent) in (fields, fields | {"membership_level"}) and ent["ship_id"] == ship
              and ent["plan_tier"] in LEVEL and L.uint(ent["updated_at"]))
    level = LEVEL[ent["plan_tier"]]
    L.require(ent.get("membership_level") in (None, level))
    # Validate actual resources rather than equate an entitlement counter with
    # the number of provisioned servers. Keep both counts independently.
    owned, rented = 0, 0
    for key, owner, body, kind, state, revision in ship_rows:
        if kind != "RESOURCE_V1":
            continue
        resource = C.body(body)
        record = resource["record"]
        L.require(record["ship_id"] == ship and record["revision"] == revision
                  and key == "@resource/" + record["id"]
                  and owner == "@resource/" + ship
                  and type(resource["active"]) is bool
                  and state == ("ACTIVE" if resource["active"] else "INACTIVE"))
        if resource["active"] and record["resource_type"]["id"] == "server":
            if resource["origin"] == "BroughtIn":
                owned += 1
            else:
                L.require(type(resource["origin"]) is dict
                          and set(resource["origin"]) == {"Rental"}
                          and C.nonzero_uuid(resource["origin"]["Rental"]["allocation"]))
                rented += 1
    accounts = []
    for member in sorted(members, key=lambda m: m["user_id"]):
        user = member["user_id"]
        if user == master:
            seen_at = created
        else:
            L.require(user in observed)
            seen_at = observed[user]["verified_at"]
        # Legacy source had no account-level banned/deleted field. Do not
        # infer one from a revoked membership. Operator-only credential plus
        # exact current native membership still gate every operator request.
        accounts.append({"account_id": user,
                         "account_kind": "human" if member["pilot_kind"] == "Human" else "ai",
                         "handle": "legacy." + uuid.UUID(user).hex,
                         "display_name": "Legacy Pilot " + user,
                         "credential": "legacy_operator_only_v1",
                         "membership_type": "subscription",
                         "membership_level": level if user == master else "lvl1",
                         "created_at": seen_at, "status": "active", "deleted_at": None,
                         "ban_reason": None, "banned_by": None, "banned_at": None,
                         "revision": member["revision"]})
    record = {"ship_id": ship, "name": "Legacy Ship " + ship, "owner_account_id": master,
              "can_buy": False, "can_sell": False, "storefront_enabled": False,
              "active": directory["active"], "provider": directory["provider"],
              "owned_server_count": owned, "rented_server_count": rented,
              "created_at": created, "revision": directory["revision"]}
    # Two rows per Ship (record and immutable entitlement annotation).
    # Do not silently split or enlarge the canonical 16-change transaction.
    L.require(len(accounts) + len(members) + 2 <= 14)
    return accounts, [[record, ent]], sorted(members, key=lambda m: m["id"])


def read_ids(replica, raw):
    manifest = L.strict_json(raw)
    fd = L.directory(replica)
    try:
        L.private_directory(fd)
        return L.strict_json(L.read_pinned(fd, "ids.json", manifest["files"]["ids.json"]))
    finally:
        os.close(fd)


def prepare(replica, raw, signature, public, key_pin, witness, *, now_ms=None):
    now = int(time.time() * 1000) if now_ms is None else now_ms
    exported = L.verify_replica(replica, raw, signature, public, key_pin, now_ms=now)
    manifest = L.strict_json(raw)
    ids = read_ids(replica, raw)
    source = Path(manifest["origin_root"])
    L.exact(witness, ("format", "destination_root", "destination_connection", "connection_sha256",
                     "destination", "seed_version", "seed_next", "seed_created_at",
                     "exclusive_seeded_placement", "source_manifest_sha256"))
    L.require(witness["format"] == "zh-t4-account-placement-witness-v1"
              and witness["exclusive_seeded_placement"] is True
              and witness["source_manifest_sha256"] == exported["manifest_sha256"]
              and witness["seed_version"] == 1 and witness["seed_next"] == 7
              and L.uint(witness["seed_created_at"]) and L.pin(witness["connection_sha256"]))
    root = Path(witness["destination_root"])
    connection = Path(witness["destination_connection"])
    L.require(root in connection.parents and C.disjoint(root, replica, source)
              and C.disjoint(root, Path("/var/lib/zero-horizon"), Path("/var/lib/zero-ssdb")))
    L.path_parts(str(connection))
    fd = L.directory(root)
    try:
        L.private_directory(fd)
        descriptor = L.read_pinned(fd, str(connection.relative_to(root)), witness["connection_sha256"])
    finally:
        os.close(fd)
    route = witness["destination"]
    L.exact(route, ("scope", "visibility", "protection", "identity"))
    scope = route["scope"]
    L.exact(scope, ("tenant", "purpose", "policy_revision"))
    L.require(scope["tenant"] == ids["platform"] and scope["purpose"] == "ZeroAppAccounts"
              and scope["policy_revision"] == 1 and route["visibility"] == "Private"
              and route["protection"] == "Protected")
    # Canonical Endpoint::read and exact Rack identity are checked again by
    # Rust. Destination descriptor is independently pinned, not manufactured.
    accounts, ships, members = projection(exported, ids)
    evidence = C.category_evidence(exported)
    plan = {"format": "zh-t4-account-copy-v1",
            "source_manifest_sha256": list(bytes.fromhex(exported["manifest_sha256"])),
            "source_category_digest": list(hashlib.sha256(C.encode(evidence)).digest()),
            "source_generation": exported["enrollment_generation"],
            "source_expiry_ms": exported["expires_ms"], "issued_ms": now,
            "expires_ms": min(exported["expires_ms"], now + 900000),
            "source_replica": str(replica), "source_origin": str(source),
            "destination_root": str(root), "destination_connection": str(connection),
            "connection_sha256": list(bytes.fromhex(witness["connection_sha256"])),
            "destination": route, "seed_version": witness["seed_version"],
            "seed_next": witness["seed_next"], "seed_created_at": witness["seed_created_at"],
            "accounts": accounts, "ships": ships, "members": members}
    # Full re-read, including unchanged original category commitments, before
    # offering the new exact plan for independent lab signature.
    L.require(L.verify_replica(replica, raw, signature, public, key_pin, now_ms=now) == exported
              and read_ids(replica, raw) == ids)
    fd = L.directory(root)
    try:
        L.private_directory(fd)
        L.require(L.read_pinned(fd, str(connection.relative_to(root)), witness["connection_sha256"]) == descriptor)
    finally:
        os.close(fd)
    return C.encode(plan)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("replica", "manifest", "manifest-sha256", "signature", "witness",
                 "witness-sha256", "output"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        os.umask(0o077)
        replica = Path(args.replica)
        output = Path(args.output)
        L.require(C.disjoint(replica, ORIGIN, output))
        raw = L.read_external(args.manifest, L.MAX_FILE)
        L.require(L.pin(args.manifest_sha256) and L.digest(raw) == args.manifest_sha256
                  and L.strict_json(raw)["origin_root"] == str(ORIGIN))
        witness_raw = L.read_external(args.witness, 65536)
        L.require(L.pin(args.witness_sha256) and L.digest(witness_raw) == args.witness_sha256)
        witness = L.strict_json(witness_raw)
        plan = prepare(replica, raw, L.read_external(args.signature, 64),
                       L.read_external(L.PUBLIC, 4096), L.RAW_KEY, witness)
        L.require(C.disjoint(output, Path(witness["destination_root"]), replica, ORIGIN))
        L.write_private_bytes(str(output), plan, replica, ORIGIN)
        print(json.dumps({"status": "unsigned-account-copy-plan",
                          "plan_sha256": L.digest(plan), "source_manifest_sha256": L.digest(raw),
                          "owner_signature_required": True, "activation_authorized": False}))
    except (ValueError, KeyError, TypeError, OSError, AttributeError, UnicodeError):
        raise SystemExit("offline account projection refused") from None


if __name__ == "__main__":
    main()
