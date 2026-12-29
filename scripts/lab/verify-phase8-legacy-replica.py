#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Verify an independently signed, quiescent Terminal legacy replica and export
exact ordinary current-state rows for canonical offline import. No live
connections, credential values, native authority, placement or activation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import time

PUBLIC = "/var/lib/zeromium-lab/checkpoints/grok/owner-key-LAB/owner-ed25519.pub"
RAW_KEY = "0f9442f3f967dd995eaf787556c345c46a605da3ed67ec325f4eefa08e126700"
LANES = {"ship": "ship-memberships", "admin": "commercial-v1", "commercial": "commercial-v1",
         "radio": "radio-v1", "vault": "vault-v1"}
ROOT_FILES = {"ids.json", "bridge.json", "admin.json", "host-identity", "vault.key"}
ROW_SCHEMA = ["!text", "text", "text", "text", "text", "integer"]
MAX_FILE = 1 << 20
MAX_ROWS = 1024
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def require(condition):
    if not condition:
        raise ValueError("legacy replica refused")


def digest(value):
    return hashlib.sha256(value).hexdigest()


def pin(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def uint(value):
    return type(value) is int and 0 < value < 1 << 64


def path_parts(value):
    require(isinstance(value, str) and value.startswith("/") and str(Path(value)) == value and ".." not in Path(value).parts)
    return Path(value).parts


def directory(value):
    parts = path_parts(str(value))
    fd = os.open("/", DIR)
    try:
        for name in parts[1:]:
            child = os.open(name, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def private_directory(fd):
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and info.st_mode & 0o7777 == 0o700)


def stamp(s):
    return s.st_dev, s.st_ino, s.st_uid, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def read_pinned(root, name, expected, limit=MAX_FILE):
    require(expected is None or pin(expected))
    parts = name.split("/")
    require(all(p not in ("", ".", "..") for p in parts))
    fd = os.dup(root)
    try:
        for component in parts[:-1]:
            child = os.open(component, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
            private_directory(fd)
        raw = os.open(parts[-1], FILE, dir_fd=fd)
        with os.fdopen(raw, "rb") as f:
            before = os.fstat(raw)
            require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                    and before.st_mode & 0o7777 == 0o600 and before.st_nlink == 1
                    and 0 < before.st_size <= limit)
            data = f.read(limit + 1)
            require(len(data) == before.st_size and stamp(os.fstat(raw)) == stamp(before)
                    and stamp(os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)) == stamp(before)
                    and (expected is None or digest(data) == expected))
            return data
    finally:
        os.close(fd)


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result)
            result[key] = value
        return result

    def constant(_):
        raise ValueError("invalid JSON constant")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def exact(obj, keys):
    require(type(obj) is dict and set(obj) == set(keys))


def id16(value):
    return isinstance(value, list) and len(value) == 16 and all(type(x) is int and 0 <= x <= 255 for x in value) and any(value)


def verify_signature(raw, sig, public_bytes, expected_raw_key):
    require(0 < len(raw) <= MAX_FILE and len(sig) == 64 and pin(expected_raw_key))
    with tempfile.TemporaryDirectory(prefix="zh-legacy-signature-") as name:
        work = Path(name)
        (work / "public").write_bytes(public_bytes)
        (work / "manifest").write_bytes(raw)
        (work / "sig").write_bytes(sig)
        der = subprocess.check_output(["/usr/bin/openssl", "pkey", "-pubin", "-in", "public", "-outform", "DER"],
                                      cwd=work, env={}, timeout=5, stderr=subprocess.DEVNULL)
        require(len(der) == 44 and der[:12] == bytes.fromhex("302a300506032b6570032100")
                and digest(der[12:]) == expected_raw_key)
        subprocess.run(["/usr/bin/openssl", "pkeyutl", "-verify", "-pubin", "-inkey", "public",
                        "-rawin", "-in", "manifest", "-sigfile", "sig"], cwd=work, env={},
                       check=True, timeout=5, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def lane_dir(lane):
    return f"db-{lane}/apps/{lane}"


def exact_table_directory(root, base, expected):
    fd = os.dup(root)
    try:
        for component in (base + "/tables").split("/"):
            child = os.open(component, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
            private_directory(fd)
        require(set(os.listdir(fd)) == expected)
    finally:
        os.close(fd)


def required_files():
    paths = set(ROOT_FILES)
    for lane, name in LANES.items():
        base = lane_dir(lane)
        paths.update((base + "/connection", base + "/tables/records.json", base + f"/tables/{name}.json"))
    return paths


def parse_rows(raw, columns):
    value = strict_json(raw)
    exact(value, ("rows",))
    require(type(value["rows"]) is dict and len(value["rows"]) <= MAX_ROWS)
    rows = []
    unique = [set() if schema.startswith("!") else None for schema in columns]
    for string_id, row in value["rows"].items():
        require(type(string_id) is str and string_id.isascii() and string_id.isdigit()
                and len(string_id) <= 20 and str(int(string_id)) == string_id and uint(int(string_id)))
        exact(row, ("version", "values"))
        require(uint(row["version"]) and isinstance(row["values"], list) and len(row["values"]) == len(columns))
        for i, (cell, schema) in enumerate(zip(row["values"], columns)):
            require(type(cell) is dict and len(cell) == 1)
            if schema.lstrip("!") == "text":
                require(set(cell) == {"Text"} and isinstance(cell["Text"], str)
                        and len(cell["Text"].encode("utf-8")) <= 65536)
                val = cell["Text"]
            else:
                require(schema == "integer" and set(cell) == {"Integer"} and type(cell["Integer"]) is int
                        and -(1 << 63) <= cell["Integer"] < 1 << 63)
                val = cell["Integer"]
            if unique[i] is not None:
                require(val not in unique[i])
                unique[i].add(val)
        rows.append({"id": int(string_id), "version": row["version"], "values": row["values"]})
    return sorted(rows, key=lambda row: row["id"])


def _inspect_replica(replica, raw, now_ms=None):
    manifest = strict_json(raw)
    exact(manifest, ("format", "origin_root", "generation", "issued_ms", "expires_ms", "files"))
    require(manifest["format"] == "zh-terminal-legacy-replica-v1" and uint(manifest["generation"])
            and uint(manifest["issued_ms"]) and uint(manifest["expires_ms"]))
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    require(manifest["issued_ms"] <= now_ms < manifest["expires_ms"] <= manifest["issued_ms"] + 900000)
    origin = manifest["origin_root"]
    path_parts(origin)
    path_parts(str(replica))
    require(Path(replica) != Path(origin) and Path(origin) not in Path(replica).parents
            and Path(replica) not in Path(origin).parents)
    files = manifest["files"]
    exact(files, required_files())
    require(all(pin(v) for v in files.values()))
    fd = directory(replica)
    try:
        private_directory(fd)
        # Read custody-only key bytes solely for pin/length verification.
        for name in ("host-identity", "vault.key"):
            value = read_pinned(fd, name, files[name], 32)
            require(len(value) == 32 and any(value))
        ids = strict_json(read_pinned(fd, "ids.json", files["ids.json"]))
        bridge = strict_json(read_pinned(fd, "bridge.json", files["bridge.json"]))
        admin = strict_json(read_pinned(fd, "admin.json", files["admin.json"]))
        require(ids.get("generation") == manifest["generation"] and all(isinstance(ids.get(k), str)
                and ids[k] for k in ("ship", "master", "resource", "connector", "platform"))
                and bridge.get("observation_master") == ids["master"])
        if "host_identity" in ids:
            identity = ids["host_identity"]
            require(isinstance(identity, list) and len(identity) == 32 and all(type(x) is int and 0 <= x <= 255 for x in identity)
                    and digest(bytes(identity)) == files["host-identity"])
        require(bridge["vault"]["key_path"] == origin + "/vault.key" and isinstance(admin["sources"], list)
                and len(admin["sources"]) == 1 and admin["sources"][0]["connection"] == bridge["commercial"]["connection"]
                and admin["sources"][0]["route"] == bridge["commercial"]["route"])
        mounts = {"ship": bridge, "admin": admin["authority"], "commercial": bridge["commercial"],
                  "radio": bridge["radio"], "vault": bridge["vault"]}
        result = {}
        seen = set()
        for lane, name in LANES.items():
            base = lane_dir(lane)
            connection = strict_json(read_pinned(fd, base + "/connection", files[base + "/connection"]))
            exact(connection, ("building", "data_dir", "epoch", "flat", "format", "output_bytes", "policy_epoch",
                               "principal", "profile", "reception", "records", "request_bytes", "tables"))
            require(connection["format"] == "ZH-LOCAL-SSDB-1" and connection["profile"] == ("vault" if lane == "vault" else "private")
                    and connection["data_dir"] == origin + "/" + base
                    and all(id16(connection[k]) for k in ("building", "flat", "principal"))
                    and all(uint(connection[k]) for k in ("epoch", "policy_epoch", "request_bytes", "output_bytes", "records")))
            identity = {k: connection[k] for k in ("building", "flat", "principal", "epoch", "policy_epoch")}
            key = (bytes(identity["building"]), bytes(identity["flat"]))
            require(key not in seen and mounts[lane]["connection"] == origin + "/" + base + "/connection"
                    and mounts[lane]["route"]["identity"] == identity)
            seen.add(key)
            require(isinstance(connection["tables"], list) and len(connection["tables"]) == 2)
            exact_table_directory(fd, base, {"records.json", name + ".json"})
            table_names = set()
            table_ids = set()
            tables = []
            for table in connection["tables"]:
                exact(table, ("name", "id", "columns", "revision"))
                require(table["name"] in ("records", name) and table["name"] not in table_names
                        and uint(table["id"]) and table["id"] not in table_ids and uint(table["revision"]))
                table_names.add(table["name"])
                table_ids.add(table["id"])
                columns = ["text", "integer"] if table["name"] == "records" else ROW_SCHEMA
                require(table["columns"] == len(columns))
                path = base + "/tables/" + table["name"] + ".json"
                rows = parse_rows(read_pinned(fd, path, files[path]), columns)
                tables.append({"name": table["name"], "id": table["id"], "revision": table["revision"],
                               "columns": columns, "rows": rows})
            require(table_names == {"records", name} and sum(len(t["rows"]) for t in tables) <= MAX_ROWS)
            if lane == "vault":
                records = next(t for t in tables if t["name"] == "records")
                vault = next(t for t in tables if t["name"] == name)
                require(not records["rows"] and len(vault["rows"]) == 1)
                row = vault["rows"][0]
                require(row["id"] == 1 and row["values"][0] == {"Text": "@vault-fence-v1"}
                        and row["values"][1] == {"Text": ids["ship"]}
                        and row["values"][2] == {"Text": "FENCE"}
                        and row["values"][4] == {"Text": "V1"}
                        and uint(row["values"][5]["Integer"]))
                next_row = row["values"][3]["Text"]
                require(next_row.isascii() and next_row.isdigit() and len(next_row) <= 20
                        and str(int(next_row)) == next_row and uint(int(next_row)) and int(next_row) >= 2)
                # This exact non-secret fence is retained separately, never
                # passed to the generic ordinary typed importer.
                result[lane] = {"identity": identity, "fence_only": True, "row_count": 1,
                                "fence": row, "schema_revision": vault["revision"]}
            else:
                result[lane] = {"identity": identity, "tables": sorted(tables, key=lambda t: t["id"]),
                                "source_version_floor": max([t["revision"] for t in tables]
                                    + [r["version"] for t in tables for r in t["rows"]])}
        # Whole-manifest re-read detects cross-file mutation, even if a file
        # was changed after initial parsing. Quiescence is external custody.
        for name, expected in files.items():
            read_pinned(fd, name, expected)
        return {"format": "zh-terminal-legacy-offline-export-v1", "manifest_sha256": digest(raw),
                "enrollment_generation": manifest["generation"], "expires_ms": manifest["expires_ms"], "host_identity_sha256": files["host-identity"],
                "host_identity_was_embedded": "host_identity" in ids,
                "lanes": result, "serving_authorized": False}
    finally:
        os.close(fd)


def verify_replica(replica, raw, sig, public_bytes, key_pin, now_ms=None):
    verify_signature(raw, sig, public_bytes, key_pin)
    return _inspect_replica(replica, raw, now_ms=now_ms)


def prepare_unsigned_manifest(replica, origin, generation, *, ttl_seconds=900, now_ms=None):
    """Build a signable proposal from an already quiescent private replica.
    No signature, normalized data export or serving authority is issued.
    """
    path_parts(origin)
    path_parts(str(replica))
    require(Path(replica) != Path(origin) and Path(origin) not in Path(replica).parents
            and Path(replica) not in Path(origin).parents
            and uint(generation) and type(ttl_seconds) is int and 1 <= ttl_seconds <= 900)
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    fd = directory(replica)
    try:
        private_directory(fd)
        files = {name: digest(read_pinned(fd, name, None)) for name in sorted(required_files())}
    finally:
        os.close(fd)
    manifest = {"format": "zh-terminal-legacy-replica-v1", "origin_root": origin, "generation": generation,
                "issued_ms": now_ms, "expires_ms": now_ms + ttl_seconds * 1000, "files": files}
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    # Refuse bad/partial/crossed replica before seeking the independent owner
    # signature. The inspected data is discarded; unsigned helpers never
    # write a normalized native wire or permit any activation.
    checked = _inspect_replica(replica, raw, now_ms=now_ms)
    counts = {lane: data["row_count"] if lane == "vault" else sum(len(t["rows"]) for t in data["tables"])
              for lane, data in checked["lanes"].items()}
    return raw, counts


def read_external(path, limit):
    path = Path(path)
    root = directory(path.parent)
    try:
        fd = os.open(path.name, FILE, dir_fd=root)
        with os.fdopen(fd, "rb") as f:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= limit)
            data = f.read(limit + 1)
            require(len(data) == before.st_size and stamp(before) == stamp(os.fstat(fd)))
            return data
    finally:
        os.close(root)


def write_private_bytes(path, raw, replica, origin):
    path = Path(path)
    path_parts(str(path))
    require(all(path != root and root not in path.parents for root in (Path(replica), Path(origin))))
    parent = directory(path.parent)
    try:
        private_directory(parent)
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(fd)
        os.fsync(parent)
    finally:
        os.close(parent)


def encode_wire(export, lane, destination_epoch):
    """Produce the exact canonical offline staging proposal; not a signature."""
    require(lane in ("ship", "admin", "commercial", "radio") and uint(destination_epoch)
            and export.get("format") == "zh-terminal-legacy-offline-export-v1"
            and export.get("serving_authorized") is False and pin(export["manifest_sha256"]))
    data = export["lanes"][lane]
    origin = data["identity"]
    require(id16(origin["building"]) and id16(origin["flat"]) and uint(origin["epoch"])
            and destination_epoch > origin["epoch"] and uint(data["source_version_floor"])
            and uint(export["expires_ms"]))
    out = bytearray(b"SSDBLX\x01\x00")
    out.extend(bytes(origin["building"]))
    out.extend(bytes(origin["flat"]))
    out.extend(struct.pack(">QQQ", origin["epoch"], destination_epoch, data["source_version_floor"]))
    out.extend(bytes.fromhex(export["manifest_sha256"]))
    out.extend(struct.pack(">QH", export["expires_ms"], len(data["tables"])))
    for table in data["tables"]:
        out.extend(struct.pack(">QQB", table["id"], table["revision"], len(table["columns"])))
        out.extend(bytes({"text": 1, "!text": 0x81, "integer": 2}[col] for col in table["columns"]))
        out.extend(struct.pack(">H", len(table["rows"])))
        for row in table["rows"]:
            out.extend(struct.pack(">QQ", row["id"], row["version"]))
            for col, cell in zip(table["columns"], row["values"]):
                if col == "integer":
                    out.extend(struct.pack(">q", cell["Integer"]))
                else:
                    value = cell["Text"].encode("utf-8")
                    out.extend(struct.pack(">I", len(value)))
                    out.extend(value)
    require(len(out) <= 8 << 20)
    return bytes(out)


def write_export(path, export, replica, origin):
    raw = json.dumps(export, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    write_private_bytes(path, raw, replica, origin)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--replica", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--signature", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--wire-lane", choices=("ship", "admin", "commercial", "radio"))
    parser.add_argument("--wire-epoch", type=int)
    parser.add_argument("--wire-output")
    args = parser.parse_args()
    try:
        raw = read_external(args.manifest, MAX_FILE)
        result = verify_replica(args.replica, raw, read_external(args.signature, 64),
                                read_external(PUBLIC, 512), RAW_KEY)
        origin = strict_json(raw)["origin_root"]
        wire_requested = [args.wire_lane is not None, args.wire_epoch is not None, args.wire_output is not None]
        require(not any(wire_requested) or all(wire_requested))
        if all(wire_requested):
            wire = encode_wire(result, args.wire_lane, args.wire_epoch)
            require(args.output != args.wire_output)
            write_private_bytes(args.wire_output, wire, args.replica, origin)
        write_export(args.output, result, args.replica, origin)
        counts = {lane: data["row_count"] if lane == "vault" else sum(len(t["rows"]) for t in data["tables"])
                  for lane, data in result["lanes"].items()}
        print(json.dumps({"status": "verified-offline-export", "manifest_sha256": result["manifest_sha256"],
                          "row_counts": counts, "serving_authorized": False}, sort_keys=True))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError, UnicodeError):
        raise SystemExit("legacy replica refused") from None


if __name__ == "__main__":
    main()
