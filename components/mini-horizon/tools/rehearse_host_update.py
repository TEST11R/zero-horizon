#!/usr/bin/env python3
"""Rehearse inactive host version changes in a disposable private prefix.

Pins refer to trusted builds. This never activates a real host, executes an
ELF, signs a release, or reads or restores installation/SSDB state.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
from unittest.mock import patch

import check_host_candidate as verifier

PRIOR_CONFIG = b"mini-horizon-host/1\ncpu_slots=1\nmemory_bytes=4096\nstorage_bytes=8192\n"
UPDATE_CONFIG = b"mini-horizon-host/1\ncpu_slots=1\nmemory_bytes=8192\nstorage_bytes=16384\n"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def prepare(path, source, config_bytes):
    path.mkdir(mode=0o700)
    executable = path / "mini-horizon-host"
    shutil.copyfile(source, executable)
    executable.chmod(0o500)
    config = path / "host.conf"
    config.write_bytes(config_bytes)
    config.chmod(0o400)


def checked(directory, pin, target, config_pin, *, destination=None,
            reference=None, reference_pin=None, reference_config_pin=None):
    return verifier.inspect(argparse.Namespace(
        directory=directory, target=target, host_sha256=pin, config_sha256=config_pin,
        stage_to=destination, pipe_verified_config=False, current_reference=reference,
        current_host_sha256=reference_pin,
        current_config_sha256=reference_config_pin,
    ))


def select_for_rehearsal(selection, name):
    # Only a marker in the disposable test prefix; no consumer can serve it.
    pending = selection.with_name("selection-new")
    with pending.open("xb") as stream:
        stream.write((name + "\n").encode("ascii"))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(pending, selection)
    fd = os.open(selection.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def rehearse(prior, prior_pin, update, update_pin, target):
    require(prior_pin != update_pin, "expected two distinct host binary pins")
    prior_config_pin = hashlib.sha256(PRIOR_CONFIG).hexdigest()
    update_config_pin = hashlib.sha256(UPDATE_CONFIG).hexdigest()
    with tempfile.TemporaryDirectory(prefix="v2-inactive-update-") as tmp:
        root = Path(tmp).resolve()
        old_source, new_source = root / "old-source", root / "new-source"
        old_stage, new_stage = root / "release-old", root / "release-new"
        prepare(old_source, prior, PRIOR_CONFIG)
        prepare(new_source, update, UPDATE_CONFIG)
        checked(old_source, prior_pin, target, prior_config_pin, destination=old_stage)
        selection, data = root / "selection", root / "application-state"
        select_for_rehearsal(selection, old_stage.name)
        data.write_bytes(b"deployment-revision=9\ntask-journal=retained\n")
        def data_snapshot():
            status = data.stat()
            return status.st_ino, status.st_mtime_ns, data.read_bytes()

        original_data = data_snapshot()

        for failure in ("wrong-host-pin", "wrong-config-pin", "pre-publication-refusal"):
            expected = prior_pin if failure == "wrong-host-pin" else update_pin
            config_pin = prior_config_pin if failure == "wrong-config-pin" else update_config_pin
            real_publish = verifier.publish_noreplace
            if failure == "pre-publication-refusal":
                publisher = lambda: lambda *args: -1
                expected_error = "atomic stage publication refused"
            else:
                publisher = real_publish
                expected_error = "candidate digest mismatch"
            with patch.object(verifier, "publish_noreplace", publisher):
                try:
                    checked(new_source, expected, target, config_pin, destination=new_stage)
                except verifier.Refusal as error:
                    require(expected_error in str(error), "unexpected refusal reason")
                else:
                    raise ValueError("update unexpectedly accepted")
            require(not new_stage.exists(), "refused update left a release")
            require(not list(root.glob(".host-stage-*")), "refused update left staging files")
            require(selection.read_text() == old_stage.name + "\n", "prior selection changed")
            require(data_snapshot() == original_data, "state changed after refusal")
            checked(old_stage, prior_pin, target, prior_config_pin)

        update_receipt = checked(new_source, update_pin, target, update_config_pin, destination=new_stage)
        require(not update_receipt["service_started"], "unexpected service start")
        require(selection.read_text() == old_stage.name + "\n", "staging changed selection")
        select_for_rehearsal(selection, new_stage.name)
        require(selection.read_text() == new_stage.name + "\n", "test selection did not change")
        checked(new_stage, update_pin, target, update_config_pin)
        require(data_snapshot() == original_data, "test upgrade changed state")

        uncertain = root / "rollback-unconfirmed"
        root_stat = root.stat()
        real_sync = os.fsync
        failed_parent_syncs = []

        def fail_published_parent_sync(fd):
            if os.path.samestat(os.fstat(fd), root_stat) and uncertain.is_dir():
                failed_parent_syncs.append(True)
                raise OSError("injected failure confirming directory durability")
            return real_sync(fd)

        with patch.object(verifier.os, "fsync", fail_published_parent_sync):
            try:
                checked(old_stage, prior_pin, target, prior_config_pin, destination=uncertain,
                        reference=new_stage, reference_pin=update_pin,
                        reference_config_pin=update_config_pin)
            except verifier.Refusal as error:
                require("publication durability is uncertain" in str(error),
                        "unexpected post-publication refusal")
            else:
                raise ValueError("stage reported success without confirming parent sync")
        require(len(failed_parent_syncs) == 1, "expected one post-publication sync failure")
        require(selection.read_text() == new_stage.name + "\n", "uncertain stage changed selection")
        require(data_snapshot() == original_data, "uncertain stage changed state")
        # Inspect and retain published bytes, but never select this path or
        # mistake a digest match for proof of durability after a crash.
        checked(uncertain, prior_pin, target, prior_config_pin)

        prepared_prior = root / "rollback-verified"
        try:
            checked(old_stage, prior_pin, target, prior_config_pin, destination=prepared_prior,
                    reference=new_stage, reference_pin=update_pin,
                    reference_config_pin=prior_config_pin)
        except verifier.Refusal as error:
            require(str(error) == "candidate digest mismatch", "unexpected reference refusal")
        else:
            raise ValueError("rollback accepted a mismatched reference configuration")
        require(not prepared_prior.exists(), "mismatched reference published a rollback")
        require(not list(root.glob(".host-stage-*")), "mismatched reference left staging files")
        require(selection.read_text() == new_stage.name + "\n", "mismatched reference changed selection")
        require(data_snapshot() == original_data, "mismatched reference changed state")
        rollback = checked(old_stage, prior_pin, target, prior_config_pin,
                           destination=prepared_prior, reference=new_stage,
                           reference_pin=update_pin, reference_config_pin=update_config_pin)
        require(not rollback["active_pointer_changed"], "staging changed selection")
        require(selection.read_text() == new_stage.name + "\n", "prior staging changed selection")
        checked(prepared_prior, prior_pin, target, prior_config_pin)
        retained = [prepared_prior, prepared_prior / "mini-horizon-host",
                    prepared_prior / "host.conf"]
        original_inodes = [(entry.stat().st_dev, entry.stat().st_ino) for entry in retained]
        try:
            checked(old_stage, prior_pin, target, prior_config_pin,
                    destination=prepared_prior, reference=new_stage,
                    reference_pin=update_pin, reference_config_pin=update_config_pin)
        except verifier.Refusal as error:
            require(str(error) == "atomic stage publication refused", "unexpected repeat-stage refusal")
        else:
            raise ValueError("repeat rollback staging overwrote the prior copy")
        require([(entry.stat().st_dev, entry.stat().st_ino) for entry in retained] == original_inodes,
                "repeat rollback staging replaced verified inodes")
        require(not list(root.glob(".host-stage-*")), "repeat rollback staging left temporary files")
        require(selection.read_text() == new_stage.name + "\n", "repeat staging changed selection")
        require(data_snapshot() == original_data, "repeat rollback staging changed state")
        checked(prepared_prior, prior_pin, target, prior_config_pin)
        select_for_rehearsal(selection, prepared_prior.name)
        require(selection.read_text() == prepared_prior.name + "\n", "test rollback not selected")
        require(data_snapshot() == original_data, "test rollback changed state")
        checked(old_stage, prior_pin, target, prior_config_pin)
        checked(new_stage, update_pin, target, update_config_pin)
        return dict(scope="inactive-host-update-rehearsal-only", prior_sha256=prior_pin,
                    update_sha256=update_pin, prior_config_sha256=prior_config_pin,
                    update_config_sha256=update_config_pin, prior_and_update_retained=True,
                    mismatched_config_refused=True, repeat_rollback_stage_refused=True,
                    uncertain_rollback_not_selected=True,
                    rejected_update_preserved_selection=True, rehearsal_rollback_preserved_state=True,
                    host_executed=False, service_started=False, signature_verified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("prior", "update"):
        parser.add_argument(f"--{name}", type=Path, required=True)
        parser.add_argument(f"--{name}-sha256", required=True)
    parser.add_argument("--target", required=True, choices=sorted(verifier.MACHINES))
    args = parser.parse_args()
    try:
        result = rehearse(args.prior, args.prior_sha256, args.update, args.update_sha256, args.target)
    except (OSError, ValueError, verifier.Refusal) as error:
        parser.exit(1, f"rehearsal refused: {error}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
