#!/usr/bin/env python3
"""Regression tests for Terminal V4 proxy loopback pair selection.

AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""
from __future__ import annotations
import importlib.machinery
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "zero-horizon-tls-proxy"
LOADER = importlib.machinery.SourceFileLoader("zh_tls_proxy_test_module", str(SCRIPT))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ChooseBindTests(unittest.TestCase):
    def test_primary_known_pair_is_selected_when_free(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(MODULE.choose_binds(Path(td), {}, set()), [18792, 18793])

    def test_legacy_known_pair_is_selected_when_primary_is_occupied(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(
                MODULE.choose_binds(Path(td), {}, {18792}),
                [18790, 18791],
            )

    def test_refuses_when_both_known_pairs_are_occupied(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(SystemExit):
                MODULE.choose_binds(Path(td), {}, {18790, 18792})

    def test_explicit_occupied_pair_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = {
                "ZH_T4_USER_BIND": "127.0.0.1:18792",
                "ZH_T4_ADMIN_BIND": "127.0.0.1:18793",
            }
            with self.assertRaises(SystemExit):
                MODULE.choose_binds(Path(td), env, {18792})

    def test_existing_state_keeps_its_exact_binds_and_rejects_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            (state / "ids.json").write_text("{}")
            for name, port in (("bridge.json", 18790), ("admin.json", 18791)):
                (state / name).write_text(json.dumps({"bind": f"127.0.0.1:{port}"}))
            self.assertEqual(MODULE.choose_binds(state, {}, set()), [18790, 18791])
            with self.assertRaises(SystemExit):
                MODULE.choose_binds(
                    state,
                    {"ZH_T4_USER_BIND": "127.0.0.1:18792"},
                    set(),
                )


if __name__ == "__main__":
    unittest.main()
