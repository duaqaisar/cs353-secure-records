"""Tests for the analysis engine. Run from the project root:  python -m unittest -v"""

from __future__ import annotations

import csv
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from engine import correlate, ingest, optimizer
from engine.run_analysis import run

ROOT = Path(__file__).resolve().parents[1]
NORMAL = ROOT / "data" / "normal"
ALTERED = ROOT / "data" / "altered"


def _run_to_tmp(data_dir: Path):
    tmp = tempfile.TemporaryDirectory()
    results = run(data_dir, Path(tmp.name) / "out", [6, 10])
    return tmp, results


class DataQualityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp, cls.results = _run_to_tmp(NORMAL)
        cls.issues = ingest.load_dataset(NORMAL).issues

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_malformed_rows_are_reported_not_fatal(self):
        kinds = [(i.file, i.kind, i.action) for i in self.issues]
        self.assertIn(("events.csv", "missing_field", "rejected"), kinds)
        self.assertIn(("events.csv", "bad_timestamp", "rejected"), kinds)
        self.assertIn(
            ("events.csv", "invalid_value", "rejected"), kinds
        )  # bad outcome and bad severity
        self.assertEqual(sum(1 for i in self.issues if i.kind == "invalid_value"), 2)

    def test_duplicate_event_id_is_dropped_keeping_first(self):
        dups = [i for i in self.issues if i.kind == "duplicate"]
        self.assertEqual(len(dups), 2)
        ds = ingest.load_dataset(NORMAL)
        e0001 = [e for e in ds.events if e["event_id"] == "E0001"]
        self.assertEqual(len(e0001), 1)
        self.assertNotEqual(e0001[0]["account"], "duplicate.test")

    def test_naive_timestamps_are_flagged_as_utc(self):
        assumed = [i for i in self.issues if i.kind == "timezone_assumed"]
        self.assertEqual(len(assumed), 2)  # one event and one check in the normal dataset

    def test_offset_timestamp_normalised_to_utc(self):
        ts, assumed = ingest.normalize_timestamp("2026-12-30T14:30:00+05:00")
        self.assertEqual(ts, datetime(2026, 12, 30, 9, 30, tzinfo=timezone.utc))
        self.assertFalse(assumed)

    def test_naive_timestamp_treated_as_utc(self):
        ts, assumed = ingest.normalize_timestamp("2026-12-30T10:30:00")
        self.assertEqual(ts, datetime(2026, 12, 30, 10, 30, tzinfo=timezone.utc))
        self.assertTrue(assumed)

    def test_event_order_is_utc_nondecreasing(self):
        times = [e["timestamp_utc"] for e in ingest.load_dataset(NORMAL).events]
        self.assertEqual(times, sorted(times))

    def test_events_meet_minimum_count(self):
        self.assertGreaterEqual(self.results["inputs"]["events_loaded"], 100)
        self.assertGreaterEqual(self.results["inputs"]["checks_loaded"], 12)
        self.assertGreaterEqual(self.results["inputs"]["risks_loaded"], 6)
        self.assertGreaterEqual(self.results["inputs"]["controls_loaded"], 8)


class RiskInputTests(unittest.TestCase):
    def _load_with_risk(self, likelihood: str, impact: str, evidence: str = "EV-01"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        (d / "risks.csv").write_text(
            "risk_id,asset_id,finding,likelihood,impact,evidence\n"
            f"RX,A1,test finding,{likelihood},{impact},{evidence}\n",
            encoding="utf-8",
        )
        return ingest.load_dataset(d)

    def test_score_is_likelihood_times_impact(self):
        ds = self._load_with_risk("4", "4")
        self.assertEqual(ds.risks[0]["score"], 16)

    def test_out_of_range_likelihood_rejected_not_invented(self):
        ds = self._load_with_risk("6", "4")
        self.assertEqual(ds.risks, [])
        self.assertTrue(any(i.kind == "invalid_value" for i in ds.issues))

    def test_non_integer_impact_rejected(self):
        ds = self._load_with_risk("3", "high")
        self.assertEqual(ds.risks, [])


class CorrelationTests(unittest.TestCase):
    def _login(self, n, minute_offset_seconds, outcome="failure", account="u1"):
        base = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
        from datetime import timedelta

        return {
            "event_id": f"X{n}",
            "timestamp_utc": base + timedelta(seconds=minute_offset_seconds),
            "type": "login",
            "outcome": outcome,
            "account": account,
            "source": "h",
            "resource": "",
        }

    def test_ten_failures_in_one_minute_give_one_alert(self):
        events = [self._login(i, i * 6) for i in range(10)]
        alerts = correlate.run_rules(events)
        self.assertEqual([a.rule for a in alerts], ["failed_login_burst"])
        self.assertEqual(len(alerts[0].event_ids), 10)

    def test_spaced_failures_below_window_threshold_no_alert(self):
        # Five failures, each 11 minutes apart: never 5 inside any 10-minute window.
        events = [self._login(i, i * 660) for i in range(5)]
        self.assertEqual(correlate.run_rules(events), [])

    def test_successes_never_count_as_failures(self):
        events = [self._login(i, i, outcome="success") for i in range(20)]
        self.assertEqual(correlate.run_rules(events), [])


class ManifestAndAlertTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp, cls.results = _run_to_tmp(ALTERED)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_normal_dataset_produces_no_alerts(self):
        tmp, results = _run_to_tmp(NORMAL)
        self.addCleanup(tmp.cleanup)
        self.assertEqual(results["alerts"], [])
        self.assertEqual(results["alert_evaluation"]["false_alerts"], [])

    def test_altered_dataset_detects_all_injected_attacks(self):
        ev = self.results["alert_evaluation"]
        self.assertTrue(ev["evaluated"])
        self.assertEqual(len(ev["true_detections"]), 3)
        self.assertEqual(ev["missed_event_ids"], [])
        self.assertEqual(ev["false_alerts"], [])

    def test_look_alike_failures_do_not_alert(self):
        subjects = {a["subject"] for a in self.results["alerts"]}
        self.assertNotIn("frank.student", subjects)

    def test_changed_evidence_is_flagged_not_accepted(self):
        mismatches = [r for r in self.results["evidence_verification"] if r["status"] == "mismatch"]
        self.assertEqual([r["path"] for r in mismatches], ["EV-06.txt"])

    def test_check_linked_to_changed_evidence_is_marked_invalid(self):
        out_csv = self.tmp.name + "/out/checks_with_evidence_status.csv"
        with open(out_csv, newline="", encoding="utf-8") as handle:
            rows = {r["check_id"]: r["evidence_valid"] for r in csv.DictReader(handle)}
        self.assertEqual(rows["CHK-06"], "no")
        self.assertEqual(rows["CHK-07"], "yes")

    def test_every_alert_traces_to_event_ids(self):
        for alert in self.results["alerts"]:
            self.assertTrue(alert["event_ids"])
            self.assertTrue(alert["alert_id"].startswith("ALR-"))


class OptimiserTests(unittest.TestCase):
    def test_max_benefit_rule_example_from_brief(self):
        # R = 20; controls reduce it by 6 and 9. Residual must be 11, not 5.
        c1 = optimizer.Control("X1", 1, (("R", 6),), (), ())
        c2 = optimizer.Control("X2", 1, (("R", 9),), (), ())
        self.assertEqual(optimizer.residual_total({"R": 20}, [c1, c2]), 11)

    def test_budget_six_optimum(self):
        ds = ingest.load_dataset(NORMAL)
        scores = {r["risk_id"]: r["score"] for r in ds.risks}
        controls, rejected = optimizer.build_problem(ds.controls, scores)
        self.assertEqual(rejected, [])
        res = optimizer.optimise(scores, controls, 6)
        self.assertEqual(res["selected"], ["C01", "C02", "C03", "C05"])
        self.assertEqual(res["cost"], 6)
        self.assertEqual(res["residual_total_risk"], 20)

    def test_budget_ten_optimum_and_constraints(self):
        ds = ingest.load_dataset(NORMAL)
        scores = {r["risk_id"]: r["score"] for r in ds.risks}
        controls, _ = optimizer.build_problem(ds.controls, scores)
        res = optimizer.optimise(scores, controls, 10)
        self.assertEqual(res["selected"], ["C01", "C02", "C03", "C04", "C06", "C08"])
        self.assertEqual(res["residual_total_risk"], 8)
        self.assertLessEqual(res["cost"], 10)
        self.assertIsNone(
            optimizer.feasibility([c for c in controls if c.control_id in res["selected"]], 10)
        )

    def test_dependency_and_conflict_enforced_in_search(self):
        ds = ingest.load_dataset(NORMAL)
        scores = {r["risk_id"]: r["score"] for r in ds.risks}
        controls, _ = optimizer.build_problem(ds.controls, scores)
        by_id = {c.control_id: c for c in controls}
        # C07 needs C06: selecting C07 alone is infeasible.
        self.assertEqual(optimizer.feasibility([by_id["C07"]], 10), "C07 needs ['C06']")
        # C04 and C05 conflict.
        reason = optimizer.feasibility([by_id["C04"], by_id["C05"]], 10)
        self.assertIsNotNone(reason)
        # The exhaustive optimum never breaks either rule, at any budget.
        for budget in (6, 10):
            sel = optimizer.optimise(scores, controls, budget)["selected"]
            chosen = [by_id[c] for c in sel]
            self.assertIsNone(optimizer.feasibility(chosen, budget))

    def test_baselines_never_beat_optimum(self):
        ds = ingest.load_dataset(NORMAL)
        scores = {r["risk_id"]: r["score"] for r in ds.risks}
        controls, _ = optimizer.build_problem(ds.controls, scores)
        for budget in (6, 10):
            comp = optimizer.compare(scores, controls, budget)
            best = comp["optimal"]["residual_total_risk"]
            self.assertLessEqual(best, comp["baseline_lowest_cost"]["residual_total_risk"])
            self.assertLessEqual(best, comp["baseline_benefit_per_credit"]["residual_total_risk"])

    def test_control_with_benefit_above_risk_is_rejected(self):
        rows = [
            {"control_id": "CX", "cost": 1, "benefits": "R1=7", "dependencies": [], "conflicts": []}
        ]
        controls, rejected = optimizer.build_problem(rows, {"R1": 6})
        self.assertEqual(controls, [])
        self.assertIn("CX", [c for c, _ in rejected])


class ManifestSignatureTests(unittest.TestCase):
    """Lab 05 integration: the engine must reject evidence under a bad manifest signature."""

    def setUp(self):
        import shutil

        from portal import crypto_tools

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.data = self.root / "data"
        shutil.copytree(NORMAL, self.data)
        self.priv, self.pub = self.root / "sign.pem", self.root / "sign.pub"
        crypto_tools.generate_signing_keypair(self.priv, self.pub)
        self.sig = self.root / "manifest.sig"
        crypto_tools.sign_file(self.priv, self.data / "evidence_manifest.csv", self.sig)

    def _run(self, **kwargs):
        from engine.run_analysis import run

        return run(self.data, self.root / "out", [6, 10], **kwargs)

    def test_valid_signature_accepted(self):
        res = self._run(public_key=self.pub, manifest_sig=self.sig)
        self.assertEqual(res["manifest_signature"], "valid")
        self.assertEqual(res["alerts"], [])

    def test_changed_manifest_rejected_and_all_evidence_untrusted(self):
        manifest_path = self.data / "evidence_manifest.csv"
        manifest_path.write_text(manifest_path.read_text() + "\n", encoding="utf-8")
        res = self._run(public_key=self.pub, manifest_sig=self.sig)
        self.assertEqual(res["manifest_signature"], "invalid")
        with open(self.root / "out" / "checks_with_evidence_status.csv", encoding="utf-8") as h:
            flags = {r["check_id"]: r["evidence_valid"] for r in csv.DictReader(h)}
        self.assertTrue(all(v == "no" for v in flags.values()), flags)

    def test_missing_signature_treated_as_untrusted(self):
        res = self._run(public_key=self.pub, manifest_sig=None)
        self.assertEqual(res["manifest_signature"], "missing_signature")

    def test_no_key_means_signature_not_checked(self):
        res = self._run()
        self.assertEqual(res["manifest_signature"], "not_checked")


class TraceabilityTests(unittest.TestCase):
    """Every recommendation must trace to a risk and an evidence file."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / "out"
        measured = ROOT / "out" / "improvements_measured.csv"
        from engine.run_analysis import run

        self.results = run(NORMAL, self.out, [6, 10], measured=measured)

    def test_control_trace_rows_cite_evidence(self):
        with (self.out / "control_trace.csv").open(newline="", encoding="utf-8") as h:
            rows = list(csv.DictReader(h))
        self.assertTrue(rows)
        self.assertTrue(all(r["risk_evidence"] for r in rows))
        self.assertTrue(all(r["risk_id"].startswith("R") for r in rows))

    def test_measured_controls_labelled_measured(self):
        with (self.out / "control_trace.csv").open(newline="", encoding="utf-8") as h:
            basis = {(r["control_id"]): r["basis"] for r in csv.DictReader(h)}
        self.assertEqual(basis["C02"], "measured")
        self.assertEqual(basis["C03"], "measured")
        self.assertEqual(basis["C01"], "estimate")

    def test_measured_results_included_in_results(self):
        ids = {r["control_id"] for r in self.results["measured_improvements"]}
        self.assertEqual(ids, {"C02", "C03"})


if __name__ == "__main__":
    unittest.main()
