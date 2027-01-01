# ghidra_cleanup — deterministic rule engine for Ghidra pseudo-C

A deterministic Python post-processor over Ghidra pseudo-C that implements 21 cleanup rules
(R01–R21) — no LLM, no Ghidra project, no network. It was distilled from a study of Rosetta's
decompilation cleanup on the attached sparse-table C++ sample at `-O0` and `-O2`, and is
validated on that sample (warning-free compile and 25/25 behavioral parity at both levels).

- Rule index and firing counts: [`../../docs/RULES.md`](../../docs/RULES.md)
- Full rule specifications: [`../../docs/rule-catalog-R01-R15.md`](../../docs/rule-catalog-R01-R15.md),
  [`../../docs/rule-catalog-R16-R21.md`](../../docs/rule-catalog-R16-R21.md)
- Integration design: [`../../docs/INTEGRATION_DESIGN.md`](../../docs/INTEGRATION_DESIGN.md)

## Usage

Run from this directory (`python/`):

```bash
# from a saved pseudo-C file (no metadata: O2 frame slots inferred from access widths)
python3 -m ghidra_cleanup ../tests/fixtures/pseudo_O0_main.c -o /tmp/cleaned.cpp --report /tmp/report.json

# directly from a GhidraExport.java JSONL (supplies stack_layout metadata)
python3 -m ghidra_cleanup --export-jsonl ../tests/fixtures/ghidra_export_O2_main.jsonl --func main \
    -o /tmp/cleaned.cpp --report /tmp/report.json

# stdout only
python3 -m ghidra_cleanup ../tests/fixtures/pseudo_O0_main.c --quiet
```

The CLI prints the per-rule firing summary to stderr and optionally writes a JSON report
(`rules: [{id, name, fired, notes}]`, `includes`, char counts, `total_fired`).

From a live Ghidra program, use the bridge script
[`../ghidra_scripts/RunDecompilerCleanupScript.java`](../ghidra_scripts/RunDecompilerCleanupScript.java)
(see [`../README.md`](../README.md)).

## Architecture

```
source text
  -> lexer.py      tokens (Ghidra dialect: undefined4, operator>>, LAB_x:, templates)
  -> parser.py     AST (Decl/Block/If/For/While/DoWhile/Return/Goto/Label/New/Delete/IoChain)
  -> rules.py      R16..R21 (O2 frame/CFG/endl/dataflow) + R01..R15, AST rewrites with
                   preconditions, liveness/reaching-def analysis and firing counters
  -> emitter.py    precedence-aware C/C++ pretty-printer
```

Pipeline order: R16 frame-promotion → R17 inverted-guard-unwrap → R18 control-flow-structuring
→ R19 inlined-endl-recovery → R01 → R02 → R03 → R20 loop-induction-offset-normalization →
R21 dataflow-type-recovery → R04 → R05 → R06 → R07 → R08 → R09 → R10 → R11 → R12 → R13 →
R14 → R15. The O2 rules are no-ops on O0 input, preserving the O0 output byte-for-byte.

## Tests

```bash
python3 -m unittest discover -s tests -v            # 30 tests (25 rule tests + 5 fixture tests)
python3 evaluate.py A=file1 B=file2                  # artifact metrics
```

`tests/test_rules.py` covers each rule on small synthetic Ghidra-style snippets, including
negative cases (non-overflow throwing left intact; unprovable shift mask kept; unlisted frame
offset left with note; non-guard throw untouched; plain `<<` not turned into `endl`; live
offset blocks induction normalization; conflicting web types not split) and the full O0/O2
sample smoke tests (which reference the external research artifact path and are skipped when
it is absent). `tests/test_repo_fixtures.py` runs the same sample against the fixtures under
`../tests/fixtures/` (golden cleaned outputs + CLI checks).

`tests/verify_cleaned.py` (in `../tests/`) compiles a cleaned file with
`g++ -O2 -Wall -Wextra` and compares its behavior with the reference outputs in
`../tests/fixtures/cases.json`.
