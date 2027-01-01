"""Command-line interface for ghidra_cleanup.

Examples:
    python3 -m ghidra_cleanup pseudo_O0_main.c -o cleaned_O0_main.cpp --report report.json
    python3 -m ghidra_cleanup --export-jsonl ghidra_export_O0_main.jsonl --func main \
        -o cleaned_O0_main.cpp --report report.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .rules import Cleaner


def load_input(args) -> tuple[str, dict]:
    metadata: dict = {}
    if args.export_jsonl:
        rec = None
        with open(args.export_jsonl, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                d = json.loads(line)
                if d.get("func_name") == args.func:
                    rec = d
                    break
        if rec is None:
            raise SystemExit(f"function {args.func!r} not found in {args.export_jsonl}")
        metadata = {
            "rodata": rec.get("rodata"),
            "stack_layout": rec.get("stack_layout"),
            "param_regs": rec.get("param_regs"),
            "entry": rec.get("entry"),
            "arch": rec.get("arch"),
        }
        return rec["ghidra_pseudo"], metadata
    src = Path(args.input).read_text(encoding="utf-8")
    return src, metadata


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="ghidra_cleanup",
        description="Deterministic rule-based cleanup of Ghidra pseudo-C "
                    "(rules distilled from the Rosetta cleanup behavior).",
    )
    ap.add_argument("input", nargs="?", help="Ghidra pseudo-C file (.c)")
    ap.add_argument("--export-jsonl", help="GhidraExport.java JSONL file (instead of a .c file)")
    ap.add_argument("--func", default="main", help="function name to pick from --export-jsonl")
    ap.add_argument("-o", "--output", help="write cleaned code here (default: stdout)")
    ap.add_argument("--report", help="write a JSON report of fired rules here")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    if not args.input and not args.export_jsonl:
        ap.error("provide INPUT or --export-jsonl")
    src, metadata = load_input(args)

    cleaner = Cleaner(metadata=metadata)
    out = cleaner.run(src)

    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)

    report = {
        "input_chars": len(src),
        "output_chars": len(out),
        "includes": cleaner.includes,
        "rules": cleaner.stats,
        "total_fired": sum(s["fired"] for s in cleaner.stats),
    }
    if args.report:
        Path(args.report).write_text(json.dumps(report, indent=1), encoding="utf-8")

    if not args.quiet:
        for s in cleaner.stats:
            line = f"{s['id']} {s['name']}: {s['fired']}"
            if s["notes"]:
                line += f"  [{'; '.join(s['notes'][:2])}]"
            sys.stderr.write(line + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
