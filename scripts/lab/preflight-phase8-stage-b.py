#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Read-only Stage B gate for a freshly authenticated *private copy*. A source
preview is not a destination witness; neither result authorizes serving,
publication, account creation, migration or activation. Post-adoption mount
and readback qualification remain separate. This file never invokes a mutating
native command, opens the live origin, or generates any authority signature.
"""
import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import time


def module(name, file):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(file))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


P = module("accounts", "prepare-phase8-account-copy.py")
L, C = P.L, P.C
V = module("critical", "prepare-phase8-critical-fence-wire.py")
ORDINARY = ("ship", "admin", "commercial", "radio")
LANES = (*ORDINARY, "vault")
ORIGIN = P.ORIGIN
SSDB_GRID_COMMIT = "49eeda6d5db60f32b241da6681eedbe7fb88b185"
NATIVE_PIN = "a755e75bf66b18188cc1b3f1ccca5d031b489a4b0c25949660ceb0ea9e1864db"
ACCOUNT_PIN = "a03ef2caf4b5e278899ade3e92d223ed9f0b308e3f377c4bffcd9e66ee06d76d"
PROTECTED = (Path("/var/lib/zero-horizon"), Path("/var/lib/zero-ssdb"),
             Path("/home/ubuntu/zeromium-owner-keys"), Path("/data/gpt-zero"), Path("/www"))
MAX_WIRE = 8 << 20
CRITICAL_EXTRA = ("approver_one_signature", "approver_two_signature", "roster_witness",
                  "roster_owner_signature", "roster_recorder_signature")


def require(ok):
    if not ok:
        raise ValueError("Stage B preflight refused")


def now_ms():
    return time.time_ns() // 1000000


def strict_members(replica):
    """No unlisted files, directories, symlinks or non-private members.

    The existing v1 manifest format describes exactly 20 files. New account
    files must receive a new independently enumerated, qualified format, never
    silently ignore or infer them.
    """
    tree = {}
    for member in L.required_files():
        current = tree
        parts = member.split("/")
        for part in parts[:-1]:
            current = current.setdefault(part, {})
        current[parts[-1]] = None

    def visit(fd, expected):
        L.private_directory(fd)
        require(set(os.listdir(fd)) == set(expected))
        for name, nested in expected.items():
            if nested is None:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                        and info.st_mode & 0o7777 == 0o600 and info.st_nlink == 1)
            else:
                child = os.open(name, L.DIR, dir_fd=fd)
                try:
                    visit(child, nested)
                finally:
                    os.close(child)

    root = L.directory(replica)
    try:
        visit(root, tree)
    finally:
        os.close(root)


def source_preview(replica, raw, sig, public, pub_pin, *, at=None):
    """Verify complete signed source, all lane commitments and account bounds."""
    at = now_ms() if at is None else at
    strict_members(replica)
    export = L.verify_replica(replica, raw, sig, public, pub_pin, now_ms=at)
    ids = P.read_ids(replica, raw)
    accounts, ships, members = P.projection(export, ids)
    payload_rows = len(accounts) + 2 * len(ships) + len(members)
    require(payload_rows <= 14)
    lanes = {}
    for name in ORDINARY:
        data = export["lanes"][name]
        table_rows = [dict(name=t["name"], id=t["id"], revision=t["revision"],
                           count=len(t["rows"]), sha256=L.digest(C.encode(t)))
                      for t in data["tables"]]
        lanes[name] = {
            "row_count": sum(t["count"] for t in table_rows),
            "source_version_floor": data["source_version_floor"],
            "tables": table_rows,
            "lane_sha256": L.digest(C.encode(data)),
        }
    _, floor, tables, fence = V.C.source_contract(replica, raw, export)
    lanes["vault"] = {"row_count": 1, "source_version_floor": floor, "tables": tables,
                       "fence_only": True, "normal_credential_rows": 0,
                       "fence_sha256": L.digest(C.encode(fence)),
                       "lane_sha256": L.digest(C.encode(export["lanes"]["vault"]))}
    summary = {"format": "zh-t4-stage-b-source-preview-v1",
               "source_manifest_sha256": L.digest(raw),
               "generation": export["enrollment_generation"],
               "expires_ms": export["expires_ms"],
               "exact_members": len(L.required_files()), "lanes": lanes,
               "categories": C.category_evidence(export),
               "account_projection": {
                   "accounts": len(accounts), "ships": len(ships), "members": len(members),
                   "payload_rows": payload_rows,
                   "sha256": L.digest(C.encode({"accounts": accounts, "ships": ships, "members": members})),
               },
               "destination_verified": False, "serving_authorized": False,
               "activation_authorized": False}
    strict_members(replica)
    require(L.verify_replica(replica, raw, sig, public, pub_pin, now_ms=at) == export)
    return summary, export


def private_root(root, *outside):
    L.path_parts(str(root))
    require(C.disjoint(root, *outside, *PROTECTED))
    fd = L.directory(root)
    try:
        L.private_directory(fd)
    finally:
        os.close(fd)


def local_path(root, name):
    require(type(name) is str and name and not name.startswith("/")
            and all(p not in ("", ".", "..") for p in name.split("/")))
    path = root / name
    require(root in path.parents and path.resolve(strict=False) == path)
    return path


def member(root, ref, limit):
    L.exact(ref, ("name", "sha256"))
    p = local_path(root, ref["name"])
    require(L.pin(ref["sha256"]))
    fd = L.directory(root)
    try:
        L.private_directory(fd)
        return p, L.read_pinned(fd, ref["name"], ref["sha256"], limit)
    finally:
        os.close(fd)


def read_private_absolute(root, path, pin, limit):
    p = Path(path)
    require(root in p.parents and local_path(root, str(p.relative_to(root))) == p)
    return member(root, {"name": str(p.relative_to(root)), "sha256": pin}, limit)[1]


def stable_command(binary, expected, args):
    """Read-only subcommands execute the same open, pinned binary inode."""
    require(L.pin(expected) and Path(binary).resolve(strict=True) == Path(binary))
    parent = L.directory(Path(binary).parent)
    fd = None
    try:
        fd = os.open(Path(binary).name, L.FILE, dir_fd=parent)
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_size <= 64 << 20 and before.st_uid == os.geteuid()
                and before.st_mode & 0o022 == 0 and before.st_mode & 0o100)
        raw = b""
        while len(raw) < before.st_size:
            part = os.read(fd, min(1 << 20, before.st_size - len(raw)))
            require(part)
            raw += part
        require(L.digest(raw) == expected and L.stamp(os.fstat(fd)) == L.stamp(before))
        result = subprocess.run([f"/proc/self/fd/{fd}", *args], pass_fds=(fd,), env={},
                                check=True, timeout=60, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)
        require(0 < len(result.stdout) <= 65536 and L.stamp(os.fstat(fd)) == L.stamp(before)
                and L.stamp(os.stat(Path(binary).name, dir_fd=parent, follow_symlinks=False)) == L.stamp(before))
        return result.stdout
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


def native_message(binary, verb, args):
    require(verb in ("message", "adoption-message", "critical-fence-adoption-message"))
    out = stable_command(binary, NATIVE_PIN, [verb, *map(str, args)]).decode("ascii").strip()
    if verb != "critical-fence-adoption-message":
        require(L.pin(out))
        return {"message": out}
    fields = {}
    for line in out.splitlines():
        field, value = line.split("=", 1)
        require(field not in fields and L.pin(value))
        fields[field] = value
    L.exact(fields, ("binding", "message", "approval_message"))
    return fields


def verify_raw_signature(message, sig, raw_key, pin):
    require(L.pin(message) and len(raw_key) == 32 and len(sig) == 64
            and L.digest(raw_key) == pin)
    der = bytes.fromhex("302a300506032b6570032100") + raw_key
    pem = b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der) + b"\n-----END PUBLIC KEY-----\n"
    L.verify_signature(bytes.fromhex(message), sig, pem, pin)


def config_fields(raw, root, critical, origin, stage_epoch, expiry, at):
    """Validate path custody and scoped identity before handing config to CLI."""
    text = raw.decode("utf-8")
    require(text.endswith("\n") and "\r" not in text)
    fields = {}
    for line in text.splitlines():
        key, value = line.split("=", 1)
        require(key not in fields and value and len(value) <= 4096)
        fields[key] = value
    common = ("owner_id", "owner_pub", "owner_pub_sha256", "registry_building",
              "registry_flat", "registry_epoch", "registry_path", "registry_key",
              "registry_key_sha256", "release_fence", "recorder_path", "recorder_id",
              "recorder_pub", "recorder_pub_sha256", "source_path", "source_key",
              "source_key_sha256", "source_signature", "target_path", "destination_epoch",
              "policy_epoch", "expires_ms", "format")
    extra = (("approver_one_pub", "approver_one_pub_sha256", "approver_two_pub",
              "approver_two_pub_sha256", "target_building", "target_flat", "wrapped_target",
              "wrapped_target_sha256", "guardian_wrapper_key", "guardian_wrapper_key_sha256",
              "records_table", "vault_table", "ship") if critical else
             ("ledger_path", "ledger_building", "ledger_flat", "ledger_epoch", "ledger_key",
              "ledger_key_sha256", "issuer_id", "issuer_pub", "issuer_pub_sha256",
              "target_key", "target_key_sha256", "placement_epoch"))
    L.exact(fields, (*common, *extra))
    require(fields["format"] == ("ssdb-legacy-critical-fence-config-v1" if critical else
                                  "ssdb-legacy-adoption-config-v1"))
    require(fields["registry_building"] == bytes(origin["building"]).hex())

    def number(key):
        s = fields[key]
        require(s.isascii() and s.isdigit() and len(s) <= 20)
        n = int(s)
        require(L.uint(n) and str(n) == s)
        return n

    require(number("destination_epoch") > stage_epoch > origin["epoch"]
            and number("policy_epoch") >= origin["policy_epoch"]
            and at < number("expires_ms") <= expiry)
    if critical:
        require(fields["target_building"] == bytes(origin["building"]).hex()
                and fields["target_flat"] == bytes(origin["flat"]).hex())
    else:
        require(number("placement_epoch") == number("destination_epoch"))
    path_names = ("owner_pub", "registry_path", "registry_key", "release_fence",
                  "recorder_path", "recorder_pub", "source_path", "source_key",
                  "source_signature", "target_path")
    path_names += (("approver_one_pub", "approver_two_pub", "wrapped_target", "guardian_wrapper_key")
                   if critical else ("ledger_path", "ledger_key", "issuer_pub", "target_key"))
    paths = {}
    for key in path_names:
        p = Path(fields[key])
        require(root in p.parents and local_path(root, str(p.relative_to(root))) == p)
        paths[key] = p
    require(len(set(paths.values())) == len(paths)
            and not os.path.lexists(paths["target_path"])
            and (critical or not os.path.lexists(paths["ledger_path"])))
    return fields, paths


def lane_wire(replica, raw, sig, public, key_pin, export, lane, stage_epoch, at):
    if lane in ORDINARY:
        return L.encode_wire(export, lane, stage_epoch)
    require(lane == "vault")
    return V.prepare(replica, raw, sig, public, key_pin, stage_epoch, now_ms=at)[0]


def lane_preflight(root, lane, spec, binary, replica, raw, sig, public, key_pin, export, at):
    critical = lane == "vault"
    fields = ("stage_epoch", "wire", "config", "source_signature", "owner_signature",
              "recorder_signature")
    L.exact(spec, (*fields, *(CRITICAL_EXTRA if critical else ())))
    require(L.uint(spec["stage_epoch"]))
    lane_root = local_path(root, lane)
    private_root(lane_root, replica, Path(L.strict_json(raw)["origin_root"]))
    wp, wire = member(lane_root, spec["wire"], MAX_WIRE)
    require(wire == lane_wire(replica, raw, sig, public, key_pin, export, lane,
                              spec["stage_epoch"], at))
    cp, cfg = member(lane_root, spec["config"], 65536)
    origin = export["lanes"][lane]["identity"]
    f, paths = config_fields(cfg, lane_root, critical, origin, spec["stage_epoch"],
                             export["expires_ms"], at)
    public_keys = {}
    for signer in ("owner", "recorder", *(("approver_one", "approver_two") if critical else ())):
        public_keys[signer] = read_private_absolute(lane_root, f[signer + "_pub"],
                                                   f[signer + "_pub_sha256"], 32)
    require(len(set(public_keys.values())) == len(public_keys))
    sp, source_signature = member(lane_root, spec["source_signature"], 64)
    require(sp == paths["source_signature"])
    source = native_message(binary, "message", [wp])
    verify_raw_signature(source["message"], source_signature, public_keys["owner"], f["owner_pub_sha256"])
    # This command additionally checks the complete pre-staged source, signed
    # native registry SWITCH/release fence and current RECORDER witness.
    msg = native_message(binary, "critical-fence-adoption-message" if critical else "adoption-message",
                         [wp, cp, spec["config"]["sha256"]])
    signed = {}
    for signer in public_keys:
        _, signature = member(lane_root, spec[signer + "_signature"], 64)
        signed[signer] = signature
        verify_raw_signature(msg["approval_message"] if signer.startswith("approver_") else msg["message"],
                             signature, public_keys[signer], f[signer + "_pub_sha256"])
    expires = int(f["expires_ms"])
    if critical:
        # Canonical binding checks that a current role roster exists, but the
        # message API does not disclose its keys. Do not infer the keys from
        # config. Require separate current owner+RECORDER roster custody,
        # scoped to this actual canonical binding and exact approved config.
        _, roster_raw = member(lane_root, spec["roster_witness"], 65536)
        roster = L.strict_json(roster_raw)
        L.exact(roster, ("format", "source_manifest_sha256", "config_sha256", "binding",
                         "policy_epoch", "destination_epoch", "approvers", "issued_ms", "expires_ms"))
        require(roster["format"] == "zh-t4-critical-roster-preflight-v1"
                and roster["source_manifest_sha256"] == L.digest(raw)
                and roster["config_sha256"] == L.digest(cfg)
                and roster["binding"] == msg["binding"]
                and roster["policy_epoch"] == int(f["policy_epoch"])
                and roster["destination_epoch"] == int(f["destination_epoch"])
                and roster["approvers"] == [f["approver_one_pub_sha256"], f["approver_two_pub_sha256"]]
                and L.uint(roster["issued_ms"]) and L.uint(roster["expires_ms"])
                and roster["issued_ms"] <= at < roster["expires_ms"] <= min(int(f["expires_ms"]), roster["issued_ms"] + 30000))
        for signer in ("owner", "recorder"):
            _, proof = member(lane_root, spec["roster_" + signer + "_signature"], 64)
            verify_raw_signature(L.digest(b"ZH-stage-b-critical-roster-v1\0" + roster_raw), proof, public_keys[signer], f[signer + "_pub_sha256"])
        expires = min(expires, roster["expires_ms"])
        # The native adoption command must still compare actual roster keys
        # and both approvals during its separate later authorization step.
    # Confirm pinned inputs did not change and canonical current message
    # remains identical. The actual later adoption must repeat native checks.
    require(member(lane_root, spec["wire"], MAX_WIRE)[1] == wire
            and member(lane_root, spec["config"], 65536)[1] == cfg
            and member(lane_root, spec["source_signature"], 64)[1] == source_signature
            and all(member(lane_root, spec[s + "_signature"], 64)[1] == v for s, v in signed.items())
            and native_message(binary, "critical-fence-adoption-message" if critical else "adoption-message",
                               [wp, cp, spec["config"]["sha256"]]) == msg
            and not os.path.lexists(paths["target_path"]))
    return {"lane": lane, "wire_sha256": L.digest(wire), "config_sha256": L.digest(cfg),
            "canonical_message_checked": True, "independent_signatures_checked": len(signed),
            "expires_ms": expires,
            "serving_authorized": False}


def verified_bundle(replica, raw, sig, public, key_pin, root, bundle_raw, bundle_sig, at):
    summary, exported = source_preview(replica, raw, sig, public, key_pin, at=at)
    origin = Path(L.strict_json(raw)["origin_root"])
    private_root(root, replica, origin)
    L.verify_signature(bundle_raw, bundle_sig, public, key_pin)
    bundle = L.strict_json(bundle_raw)
    L.exact(bundle, ("format", "source_summary", "issued_ms", "expires_ms", "lanes", "account"))
    require(bundle["format"] == "zh-t4-stage-b-preflight-bundle-v1"
            and bundle["source_summary"] == summary
            and L.uint(bundle["issued_ms"]) and L.uint(bundle["expires_ms"])
            and bundle["issued_ms"] <= at < bundle["expires_ms"] <= min(summary["expires_ms"], bundle["issued_ms"] + 900000))
    L.exact(bundle["lanes"], LANES)
    for lane, spec in bundle["lanes"].items():
        common = ("stage_epoch", "wire", "config", "source_signature", "owner_signature", "recorder_signature")
        L.exact(spec, (*common, *(CRITICAL_EXTRA if lane == "vault" else ())))
        require(L.uint(spec["stage_epoch"]) and spec["stage_epoch"] > exported["lanes"][lane]["identity"]["epoch"])
        for k in common[1:] + (CRITICAL_EXTRA if lane == "vault" else ()):
            member(local_path(root, lane), spec[k], MAX_WIRE if k == "wire" else 65536 if k in ("config", "roster_witness") else 64)
    L.exact(bundle["account"], ("witness", "witness_signature", "plan", "plan_signature", "public_raw"))
    account_root = local_path(root, "account")
    private_root(account_root, replica, origin)
    spec = bundle["account"]
    _, witness_raw = member(account_root, spec["witness"], 65536)
    _, witness_signature = member(account_root, spec["witness_signature"], 64)
    L.verify_signature(witness_raw, witness_signature, public, key_pin)
    witness = L.strict_json(witness_raw)
    pp, plan_raw = member(account_root, spec["plan"], 65536)
    ps, plan_sig = member(account_root, spec["plan_signature"], 64)
    pk, public_raw = member(account_root, spec["public_raw"], 32)
    require(len(public_raw) == 32 and L.digest(public_raw) == key_pin)
    L.verify_signature(plan_raw, plan_sig, public, key_pin)
    plan = L.strict_json(plan_raw)
    require(plan["issued_ms"] <= at < plan["expires_ms"] <= summary["expires_ms"]
            and P.prepare(replica, raw, sig, public, key_pin, witness, now_ms=plan["issued_ms"]) == plan_raw)
    destination = Path(plan["destination_root"])
    private_root(destination, replica, origin, root)
    return summary, exported, bundle, (pp, ps, pk, plan, plan_raw)


def full_preflight(replica, raw, sig, public, key_pin, root, bundle_raw, bundle_sig,
                   native, host, *, require_era_guard=True):
    start = now_ms()
    summary, exported, bundle, acc = verified_bundle(replica, raw, sig, public, key_pin,
                                                     root, bundle_raw, bundle_sig, start)
    pp, ps, pk, plan, plan_raw = acc
    require(all(C.disjoint(Path(b), root, replica, Path(plan["destination_root"]), *PROTECTED) for b in (native, host)))
    # Guard the entire private evidence root and separate account destination
    # before the first native command. No live or protected path is accepted.
    if require_era_guard:
        subprocess.run(["/usr/bin/python3", "-I", str(Path(__file__).with_name("guard-unit-paths.py")),
                        str(root), plan["destination_root"]], check=True, timeout=30,
                       env={}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    reports = [lane_preflight(root, lane, bundle["lanes"][lane], native, replica, raw, sig,
                             public, key_pin, exported, start) for lane in LANES]
    validity = min(bundle["expires_ms"], plan["expires_ms"], *(r["expires_ms"] for r in reports))
    require(now_ms() < validity)
    # Reconcile is read-only. 'ready' means exact empty seeded Rack plus the
    # current fence, not an accepted mutation. An already-applied or uncertain
    # result is refused for this NEW preflight; separate reconciliation needed.
    receipt = L.strict_json(stable_command(host, ACCOUNT_PIN, ["legacy-account-copy", "reconcile",
                                       str(pp), L.digest(plan_raw), str(ps), str(pk)]))
    require(receipt["format"] == "zh-t4-account-copy-result-v1"
            and receipt["outcome"] == "ready" and receipt["plan_sha256"] == L.digest(plan_raw)
            and receipt["source_manifest_sha256"] == L.digest(raw)
            and receipt["source_generation"] == summary["generation"]
            and receipt["source_category_digest"] == bytes(plan["source_category_digest"]).hex()
            and receipt["accounts"] == summary["account_projection"]["accounts"]
            and receipt["ships"] == summary["account_projection"]["ships"]
            and receipt["members"] == summary["account_projection"]["members"]
            and receipt["commercial_rows_changed"] is False
            and receipt["serving_authorized"] is False and receipt["activation_authorized"] is False)
    end = now_ms()
    require(end < validity)
    require(verified_bundle(replica, raw, sig, public, key_pin, root,
                            bundle_raw, bundle_sig, end)[:3] == (summary, exported, bundle))
    # Recheck every independently pinned native message after the Account
    # readback, so a changed current authority view invalidates this receipt.
    require([lane_preflight(root, lane, bundle["lanes"][lane], native, replica, raw, sig,
                           public, key_pin, exported, end) for lane in LANES] == reports)
    end = now_ms()
    require(end < validity)
    # Neither this receipt nor prior signed origin authenticates a future
    # serving route or allows skipping fresh per-adoption native checks.
    return {"format": "zh-t4-stage-b-preflight-result-v1", "source_manifest_sha256": L.digest(raw),
            "bundle_sha256": L.digest(bundle_raw), "lanes": reports,
            "account_seed_ready": True, "completed_ms": end, "expires_ms": validity,
            "native_reauthorization_required": True,
            "migration_executed": False, "serving_authorized": False,
            "activation_authorized": False, "post_adoption_readback_required": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("preview", "preflight"))
    for name in ("replica", "manifest", "manifest-sha256", "signature"):
        parser.add_argument("--" + name, required=True)
    for name in ("bundle-root", "bundle", "bundle-sha256", "bundle-signature", "native", "account-host"):
        parser.add_argument("--" + name)
    a = parser.parse_args()
    try:
        os.umask(0o077)
        raw = L.read_external(a.manifest, L.MAX_FILE)
        sig = L.read_external(a.signature, 64)
        require(L.pin(a.manifest_sha256) and L.digest(raw) == a.manifest_sha256
                and L.strict_json(raw)["origin_root"] == str(ORIGIN))
        replica = Path(a.replica)
        private_root(replica, ORIGIN)
        public = L.read_external(L.PUBLIC, 4096)
        if a.mode == "preview":
            require(not any((a.bundle_root, a.bundle, a.bundle_sha256, a.bundle_signature, a.native, a.account_host)))
            report, _ = source_preview(replica, raw, sig, public, L.RAW_KEY)
        else:
            require(all((a.bundle_root, a.bundle, a.bundle_sha256, a.bundle_signature, a.native, a.account_host)))
            br = L.read_external(a.bundle, L.MAX_FILE)
            require(L.pin(a.bundle_sha256) and L.digest(br) == a.bundle_sha256)
            report = full_preflight(replica, raw, sig, public, L.RAW_KEY, Path(a.bundle_root),
                                    br, L.read_external(a.bundle_signature, 64),
                                    Path(a.native), Path(a.account_host))
        print(json.dumps(report, sort_keys=True))
    except (ValueError, OSError, KeyError, TypeError, AttributeError, UnicodeError,
            OverflowError, subprocess.SubprocessError):
        raise SystemExit("Stage B preflight refused; no migration or activation authorized") from None


if __name__ == "__main__":
    main()
