"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import copy
import unittest

from panel_owner_browser import cpu_diagnostics, cpu_slots, cpu_target


def sample():
    active = dict(bound=True, enabled=True, effective=True, revision=1)
    return {
        "authority": "runtime_owner_only",
        "effect_authority": "independent_canonical_guard_required",
        "anp_ready": False,
        "routing": {"mode": "local_standalone", "remote_data_plane_ready": False},
        "endpoint": active.copy(),
        "local-llm": active.copy(),
        "r2d2": dict(active, bound=False, effective=False),
        "diagnostics": {
            "local_llm": dict(context_tokens=512, threads=1, artifact_integrity_verified=True,
                              execution_target="local_zero_workload",
                              effect_authority="independent_canonical_guard_required"),
            "r2d2": None,
            "catalogue": dict(within_observed_expiry=True, services=[
                dict(service="ai.local-inference", provider="ai.local-llm", operations=["ai.infer"])
            ]),
        },
    }


class CpuOnly(unittest.TestCase):
    def test_selection(self):
        for target in ("endpoint", "local-llm"):
            self.assertEqual(cpu_target(target), target)
        for target in ("r2d2", "", "anp"):
            with self.assertRaises(ValueError):
                cpu_target(target)

    def test_unbound_preference_is_immutable(self):
        status = sample()
        start = copy.deepcopy(cpu_slots(status))
        status["endpoint"].update(enabled=False, effective=False, revision=2)
        status["local-llm"]["effective"] = False
        self.assertEqual(cpu_slots(status, start)["r2d2"], start["r2d2"])
        for key, value in (("bound", True), ("revision", 2), ("enabled", False)):
            crossed = copy.deepcopy(status)
            crossed["r2d2"][key] = value
            with self.assertRaises(AssertionError):
                cpu_slots(crossed, start)

    def test_refuse_wrong_topology(self):
        for target in ("endpoint", "local-llm", "r2d2"):
            s = sample()
            s[target]["bound"] = not s[target]["bound"]
            with self.assertRaises(AssertionError):
                cpu_slots(s)
        for key in ("anp_ready", "remote_data_plane_ready"):
            s = sample()
            parent = s if key == "anp_ready" else s["routing"]
            parent[key] = True
            with self.assertRaises(AssertionError):
                cpu_slots(s)

    def test_reject_stale_or_wrong_provider(self):
        self.assertEqual(cpu_diagnostics(sample())["context_tokens"], 512)
        for section, key, value in (
            ("local_llm", "threads", 2), ("local_llm", "context_tokens", 128),
            ("local_llm", "artifact_integrity_verified", False),
            ("catalogue", "within_observed_expiry", False), ("catalogue", "services", []),
        ):
            s = sample()
            s["diagnostics"][section][key] = value
            with self.assertRaises(AssertionError):
                cpu_diagnostics(s)
        s = sample()
        s["diagnostics"]["r2d2"] = {"mode": "embedded"}
        with self.assertRaises(AssertionError):
            cpu_diagnostics(s)


if __name__ == "__main__":
    unittest.main()
