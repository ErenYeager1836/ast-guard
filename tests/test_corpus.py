"""
Labelled corpus: each file in tests/corpus marks the lines that must be
reported with "# expect: RULE". The scanner must report exactly those
(rule, line) pairs: anything missing is a false negative, anything extra a
false positive.
"""

import re
import unittest
from pathlib import Path

from ast_guard.engine import ScannerEngine

CORPUS = Path(__file__).parent / "corpus"
EXPECT = re.compile(r"#\s*expect:\s*(AG-\d+)")


def expected_pairs(path: Path):
    pairs = set()
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        for rule in EXPECT.findall(line):
            pairs.add((rule, lineno))
    return pairs


class CorpusTest(unittest.TestCase):
    def test_each_file_reports_exactly_the_marked_lines(self):
        files = sorted(CORPUS.glob("*.py"))
        self.assertGreaterEqual(len(files), 3)
        engine = ScannerEngine(include_tests=True)
        for path in files:
            with self.subTest(file=path.name):
                result = engine.scan_path(path)
                got = {(f.rule_id, f.location.line_number) for f in result.findings}
                want = expected_pairs(path)
                self.assertEqual(sorted(want - got), [], "missed (false negatives)")
                self.assertEqual(sorted(got - want), [], "unexpected (false positives)")


if __name__ == "__main__":
    unittest.main()
