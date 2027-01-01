#!/usr/bin/env python3
"""Compile a cleaned C/C++ file and compare its behaviour with the reference
binary on the randomized test cases from the prior run.

Usage:
    python3 verify_cleaned.py CLEANED.cpp --cases testcases/cases.json \
        [--cxxflags "-O2 -Wall -Wextra"] [--binary original_solution_O0]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cleaned")
    ap.add_argument("--cases", required=True)
    ap.add_argument("--cxxflags", default="-O2 -Wall -Wextra")
    ap.add_argument("--compiler", default="g++")
    ap.add_argument("--binary", default=None,
                    help="also compile the output to this path")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()

    binary = args.binary or str(Path(tempfile.mkdtemp(prefix="gc_verify_")) / "prog")
    cmd = [args.compiler] + args.cxxflags.split() + [args.cleaned, "-o", binary]
    cp = subprocess.run(cmd, capture_output=True, text=True)
    if cp.returncode != 0:
        print("COMPILE FAILED:", " ".join(cmd))
        print(cp.stderr)
        return 2
    warnings = [l for l in cp.stderr.splitlines() if "warning:" in l]
    print(f"COMPILE OK: {' '.join(cmd)}  (warnings: {len(warnings)})")
    for w in warnings[:20]:
        print("  ", w)

    cases = json.load(open(args.cases))
    ok = 0
    bad = []
    for c in cases:
        p = subprocess.run([binary], input=c["input"], capture_output=True, text=True, timeout=10)
        if p.returncode == c["rc"] and p.stdout == c["expected"]:
            ok += 1
        else:
            bad.append(c["case"])
    print(f"BEHAVIOR: {ok}/{len(cases)} cases identical to reference; mismatches={bad}")
    return 0 if ok == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
