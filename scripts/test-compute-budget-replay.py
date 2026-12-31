"""Pure offline sensitivity-replay checks."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

path = Path(__file__).with_name("compute-budget-replay.py")
spec = importlib.util.spec_from_file_location("budget_replay", path)
replay = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = replay
spec.loader.exec_module(replay)


class BudgetReplayTests(unittest.TestCase):
    def test_observed_remains_unknown_and_exact_cancel_zero(self):
        doc = json.loads((replay.ROOT / "docs/fixtures/compute-budget-pilot-samples.json").read_text())
        result = replay.observed_report(doc)
        self.assertEqual(result["alpha"]["allocated_minutes"]["observed_sum"], 6.692)
        self.assertEqual(result["beta"]["allocated_minutes"]["observed_sum"], 8.801)
        self.assertEqual(result["alpha"]["cpu_seconds"], {"known": 0, "total": 3, "observed_sum": None})
        self.assertIsNone(result["beta"]["actual_weighted_minutes"])
        self.assertEqual(result["alpha"]["non_agent_observed_seconds"], 386.537)
        doc["cases"][0]["allocated_us"] = None
        doc["cases"][0]["agent_runtime_us"] = None
        partial = replay.observed_report(doc)["alpha"]
        self.assertEqual(partial["allocated_minutes"]["known"], 2)
        self.assertIsNone(partial["hypothetical_weight_1x_minutes"])

    def test_warning_is_advisory_strict_disproportionately_rejects_builds(self):
        jobs = replay.illustrative_month()
        report, warn, strict = (replay.replay(jobs, p) for p in ("report", "warn", "strict"))
        for team in report:
            self.assertEqual(report[team], {**warn[team], "warning_at_weighted_minutes": None})
        self.assertEqual(report["build-mix"]["weighted_minutes"], 1300)
        self.assertEqual(report["model-mix"]["weighted_minutes"], 700)
        self.assertEqual(strict["build-mix"]["weighted_minutes"], 800)
        self.assertEqual(strict["build-mix"]["denied_by_profile"], {"build": 23, "model": 8})
        self.assertEqual(strict["model-mix"]["denied"], 0)

    def test_concurrent_projected_reservations_cannot_overspend_simulated_cap(self):
        jobs = [replay.Job(i, "one-team", 0, 300, 30, 1000, "model") for i in range(2)]
        got = replay.replay(jobs, "strict", cap_minutes=5, slots=2)["one-team"]
        self.assertEqual(got["completed"], 1)
        self.assertEqual(got["denied"], 1)
        self.assertEqual(got["weighted_minutes"], 5)
        self.assertEqual(got["admitted_queue_p95_seconds"], 0)
        rejected = replay.replay(jobs, "strict", cap_minutes=0, slots=2)["one-team"]
        self.assertEqual(rejected["denied"], 2)
        self.assertIsNone(rejected["admitted_queue_p95_seconds"])

    def test_stated_fixture_not_invalid_values(self):
        with self.assertRaises(ValueError):
            replay.replay([replay.Job(0,"x",0,0,0,1000,"model")], "warn")
        with self.assertRaises(ValueError):
            replay.replay([replay.Job(0,"x",0,10,0,1000,"m")]*2, "warn")


if __name__ == "__main__":
    unittest.main()
