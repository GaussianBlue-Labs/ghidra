"""Quantitative artifact metrics for comparing Ghidra pseudo-C, cleaned output,
Rosetta output and the original source.

Usage:
    python3 evaluate.py LABEL=FILE [LABEL=FILE ...] [--json out.json]
"""
from __future__ import annotations

import json
import re
import sys

PATTERNS = [
    ("undefined_types", r"\bundefined\d*\b"),
    ("ghidra_int_types", r"\b(?:ulong|uint|ushort|uchar|byte)\b"),
    ("local_names", r"\blocal_[0-9a-fA-F]+\b"),
    ("temp_names", r"\b(?:iVar|uVar|lVar|dVar|pvVar|piVar|puVar|plVar|pcVar)\d+\b"),
    ("goto_stmts", r"\bgoto\s+LAB_"),
    ("labels", r"^\s*LAB_[0-9a-fA-F]+:", ),
    ("shift_masks", r"&\s*0x1f\b"),
    ("cast_long", r"\(long\)"),
    ("raw_deref_casts", r"\*\(\s*(?:undefined\d+|int|long|void|char|ulong|uint)\s*\*+\s*\)"),
    ("operator_new_delete", r"\boperator_(?:new|delete)__\b"),
    ("stream_operator_calls", r"std::(?:istream|ostream)::operator(?:>>|<<)"),
    ("array_new_length_throw", r"__cxa_throw_bad_array_new_length"),
    ("null_delete_checks", r"!=\s*\(void \*\)0x0"),
    ("minmax_pointer_calls", r"std::(?:min|max)<int>\("),
    ("minmax_value_calls", r"std::(?:min|max)\("),
    ("hex_literals", r"\b0x[0-9a-fA-F]+\b"),
    ("pointer_arith_with_long", r"\(long\)\s*\w+\s*[+*]"),
    # -O2 / BADSPACEBASE artifacts (new rules R16-R21)
    ("register_frame_refs", r"register0x[0-9a-fA-F]+"),
    ("badspacebase_refs", r"BADSPACEBASE"),
    ("unaff_regs", r"\bunaff_\w+"),
    ("goto_any", r"\bgoto\b"),
    ("do_while_true", r"while\s*\(\s*true\s*\)"),
    ("inlined_endl_helpers", r"_M_widen_init|__throw_bad_cast|__libc_start_main|std::ostream::(?:put|flush)"),
    ("dec_shift_masks", r"&\s*31\b"),
    ("tvar_names", r"\btVar\d+\b"),
]

COMPILED = [(name, re.compile(pat, re.M)) for name, pat in PATTERNS]


def metrics(path: str) -> dict:
    text = open(path, encoding="utf-8").read()
    out = {
        "path": path,
        "chars": len(text),
        "lines": len(text.splitlines()),
        "nonblank_lines": sum(1 for l in text.splitlines() if l.strip()),
    }
    for name, rx in COMPILED:
        out[name] = len(rx.findall(text))
    return out


def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    json_out = None
    if "--json" in argv:
        json_out = argv[argv.index("--json") + 1]
    results = {}
    for a in args:
        if a == json_out or "=" not in a:
            continue
        label, path = a.split("=", 1)
        results[label] = metrics(path)
    cols = ["chars", "lines"] + [n for n, _ in PATTERNS]
    header = f"{'metric':28s}" + "".join(f"{l:>14s}" for l in results)
    print(header)
    for c in cols:
        print(f"{c:28s}" + "".join(f"{results[l][c]:>14}" for l in results))
    if json_out:
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=1)


if __name__ == "__main__":
    main(sys.argv[1:])
