import json
import tempfile
import unittest
from pathlib import Path

from ast_guard.baseline import BaselineError, load_baseline
from ast_guard.cli import main
from ast_guard.engine import ScannerEngine
from ast_guard.formatters.sarif import FINGERPRINT_KEY, format_sarif
from ast_guard.formatters import format_json

VULN = "import os\n\n\ndef f(cmd):\n    os.system(cmd)\n"


class FingerprintTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.file = self.dir / "app.py"

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, source, **kw):
        self.file.write_text(source, encoding="utf-8")
        return ScannerEngine(**kw).scan_path(self.dir)

    def test_fingerprint_survives_line_shifts_and_reindent(self):
        a = self.scan(VULN).findings[0].fingerprint
        b = self.scan("# header\n\n" + VULN.replace("    os.system", "        os.system")).findings[0]
        self.assertEqual(len(a), 16)
        self.assertEqual(a, b.fingerprint)
        self.assertEqual(b.location.line_number, 7)

    def test_fingerprint_changes_when_the_flagged_line_changes(self):
        a = self.scan(VULN).findings[0].fingerprint
        b = self.scan(VULN.replace("os.system(cmd)", "os.system(cmd + ' -v')")).findings[0].fingerprint
        self.assertNotEqual(a, b)

    def test_identical_lines_get_distinct_fingerprints(self):
        r = self.scan(VULN + "    os.system(cmd)\n")
        self.assertEqual(len({f.fingerprint for f in r.findings}), 2)

    def test_same_line_in_two_files_is_distinct(self):
        (self.dir / "other.py").write_text(VULN, encoding="utf-8")
        r = self.scan(VULN)
        self.assertEqual(len({f.fingerprint for f in r.findings}), 2)

    def test_fingerprint_does_not_depend_on_checkout_location(self):
        a = self.scan(VULN).findings[0].fingerprint
        with tempfile.TemporaryDirectory() as other:
            Path(other, "app.py").write_text(VULN, encoding="utf-8")
            b = ScannerEngine().scan_path(other).findings[0].fingerprint
        self.assertEqual(a, b)


class BaselineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        (self.dir / "src").mkdir()
        (self.dir / "src" / "app.py").write_text(VULN, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_sarif_and_json_baselines_hide_known_findings_only(self):
        src = str(self.dir / "src")
        result = ScannerEngine().scan_path(src)
        sarif = self.dir / "base.sarif"
        sarif.write_text(format_sarif(result), encoding="utf-8")
        js = self.dir / "base.json"
        js.write_text(format_json(result), encoding="utf-8")
        self.assertEqual(load_baseline(sarif), load_baseline(js))

        # Known finding: baselined, run passes.
        self.assertEqual(main([src, "--baseline", str(sarif), "--no-color"]), 0)
        # A new finding fails the run even with the baseline.
        with open(self.dir / "src" / "app.py", "a", encoding="utf-8") as fh:
            fh.write("    eval(cmd)\n")
        r = ScannerEngine(baseline=load_baseline(sarif)).scan_path(src)
        self.assertEqual([f.rule_id for f in r.findings], ["AG-105"])
        self.assertEqual(r.baselined_count, 1)
        self.assertEqual(main([src, "--baseline", str(js), "--no-color"]), 1)

    def test_bad_baselines_are_usage_errors(self):
        bad = self.dir / "bad.json"
        bad.write_text("{\"hello\": 1}", encoding="utf-8")
        with self.assertRaises(BaselineError):
            load_baseline(bad)
        with self.assertRaises(BaselineError):
            load_baseline(self.dir / "missing.sarif")
        self.assertEqual(main([str(self.dir), "--baseline", str(bad)]), 2)


class SarifMetadataTest(unittest.TestCase):
    def test_security_severity_and_fingerprints_are_emitted(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "app.py").write_text(VULN + "    eval(cmd)\n", encoding="utf-8")
            doc = json.loads(format_sarif(ScannerEngine().scan_path(d)))
        run = doc["runs"][0]
        for rule in run["tool"]["driver"]["rules"]:
            score = float(rule["properties"]["security-severity"])
            self.assertTrue(0.0 <= score <= 10.0)
            self.assertIn(rule["defaultConfiguration"]["level"], {"error", "warning", "note"})
        for res in run["results"]:
            self.assertRegex(res["partialFingerprints"][FINGERPRINT_KEY], r"^[0-9a-f]{16}$")
        by_id = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(by_id["AG-103"]["properties"]["security-severity"], "9.5")  # CRITICAL


if __name__ == "__main__":
    unittest.main()
