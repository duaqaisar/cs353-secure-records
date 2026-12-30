"""Checks that the measured before/after results (scripts/before_after.py) hold.

These tests protect the evidence in out/improvements_measured.csv: the unsafe 'before'
versions must actually be unsafe, and the 'after' portal code must be safe.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import before_after as ba  # noqa: E402


class SqlInjectionControlC02(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.rows = {r["input"]: r for r in ba.run_sql_tests(Path(cls.tmp.name))}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_tautology_returns_every_row_before_and_none_after(self):
        row = self.rows["' OR '1'='1"]
        self.assertIn("Sara Malik", row["before_result"])
        self.assertEqual(row["after_result"], "[]")

    def test_malformed_input_errors_before_and_is_handled_after(self):
        row = self.rows["Ayesha'"]
        self.assertTrue(row["before_result"].startswith("ERROR"))
        self.assertEqual(row["after_result"], "[]")

    def test_wildcard_is_literal_after_fix(self):
        self.assertEqual(self.rows["%"]["after_result"], "[]")

    def test_normal_input_unchanged_by_fix(self):
        row = self.rows["Ayesha"]
        self.assertEqual(row["before_result"], row["after_result"])


class OutputEscapingControlC03(unittest.TestCase):
    def setUp(self):
        self.rows = {r["input"]: r for r in ba.run_xss_tests()}

    def test_harmless_tag_is_markup_before_and_text_after(self):
        row = self.rows["<b>bold</b>"]
        self.assertEqual(row["before_result"], "markup active")
        self.assertEqual(row["after_result"], "text (escaped)")

    def test_script_text_is_escaped_after(self):
        rendered = ba.render_after("<script>x</script>")
        self.assertNotIn("<script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)

    def test_plain_text_no_difference(self):
        self.assertEqual(self.rows["Ayesha Khan"]["verdict"], "no difference")


if __name__ == "__main__":
    unittest.main()
