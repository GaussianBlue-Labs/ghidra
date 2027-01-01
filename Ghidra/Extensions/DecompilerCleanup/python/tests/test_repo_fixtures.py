"""Self-contained regression tests using the fixtures under tests/fixtures.

These mirror the full-sample tests in test_rules.py (which reference the external
research-workspace artifact path and are skipped when it is absent) so the forked
repository can verify the rule engine and CLI on its own fixtures.

Run from the python/ directory:
    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PYTHON_ROOT = os.path.dirname(HERE)
EXT_ROOT = os.path.dirname(PYTHON_ROOT)
FIXTURES = os.path.join(EXT_ROOT, "tests", "fixtures")
GOLDEN = os.path.join(FIXTURES, "golden")
if PYTHON_ROOT not in sys.path:
    sys.path.insert(0, PYTHON_ROOT)

from ghidra_cleanup.rules import Cleaner  # noqa: E402


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


def _o2_main_record() -> dict:
    path = os.path.join(FIXTURES, "ghidra_export_O2_main.jsonl")
    with open(path, encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            if rec.get("func_name") == "main":
                return rec
    raise AssertionError("main record not found in " + path)


class TestSampleFixtures(unittest.TestCase):
    def test_o0_clean_matches_golden(self):
        src = _read(os.path.join(FIXTURES, "pseudo_O0_main.c"))
        cleaner = Cleaner()
        out = cleaner.run(src)
        self.assertEqual(out, _read(os.path.join(GOLDEN, "cleaned_O0_main.cpp")))
        self.assertEqual(sum(s["fired"] for s in cleaner.stats), 121)

    def test_o2_clean_with_export_metadata_matches_golden(self):
        rec = _o2_main_record()
        metadata = {k: rec.get(k) for k in
                    ("stack_layout", "rodata", "param_regs", "entry", "arch")}
        cleaner = Cleaner(metadata=metadata)
        out = cleaner.run(rec["ghidra_pseudo"])
        self.assertEqual(out, _read(os.path.join(GOLDEN, "cleaned_O2_main.cpp")))
        self.assertEqual(sum(s["fired"] for s in cleaner.stats), 206)

    def test_o2_clean_without_metadata_matches_golden(self):
        # R16 falls back to access-width inference and must stay byte-identical.
        src = _read(os.path.join(FIXTURES, "pseudo_O2_main.c"))
        out = Cleaner().run(src)
        self.assertEqual(out, _read(os.path.join(GOLDEN, "cleaned_O2_main.cpp")))

    def test_cli_plain_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = os.path.join(tmp, "cleaned.cpp")
            cp = subprocess.run(
                [sys.executable, "-m", "ghidra_cleanup",
                 os.path.join(FIXTURES, "pseudo_O0_main.c"), "-o", dst, "--quiet"],
                cwd=PYTHON_ROOT, capture_output=True, text=True)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertEqual(_read(dst),
                             _read(os.path.join(GOLDEN, "cleaned_O0_main.cpp")))

    def test_cli_export_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = os.path.join(tmp, "cleaned.cpp")
            report = os.path.join(tmp, "report.json")
            cp = subprocess.run(
                [sys.executable, "-m", "ghidra_cleanup",
                 "--export-jsonl", os.path.join(FIXTURES, "ghidra_export_O2_main.jsonl"),
                 "--func", "main", "-o", dst, "--report", report, "--quiet"],
                cwd=PYTHON_ROOT, capture_output=True, text=True)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertEqual(_read(dst),
                             _read(os.path.join(GOLDEN, "cleaned_O2_main.cpp")))
            with open(report, encoding="utf-8") as f:
                rep = json.load(f)
            self.assertEqual(rep["total_fired"], 206)


if __name__ == "__main__":
    unittest.main()
