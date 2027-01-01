# DecompilerCleanup

Ghidra extension scaffold for **deterministic cleanup of Ghidra decompiler pseudo-C**.
It bundles the `ghidra_cleanup` rule engine (rules R01–R21: guards/labels, temp copies, type and
signature recovery, pointer arithmetic → indexing, `new`/`delete` and I/O idioms, shift-mask
range proofs, loop/constant normalization, scope/naming, includes; plus the O2 rules for
`register0x…`/`BADSPACEBASE` frame promotion, inverted guards, CFG structuring, inlined
`std::endl`, loop induction offsets and reaching-definition type recovery) and a runnable
Ghidra bridge script.

- **Design and roadmap:** [`docs/INTEGRATION_DESIGN.md`](docs/INTEGRATION_DESIGN.md)
- **Rule catalog:** [`docs/RULES.md`](docs/RULES.md), full specs in
  [`docs/rule-catalog-R01-R15.md`](docs/rule-catalog-R01-R15.md) and
  [`docs/rule-catalog-R16-R21.md`](docs/rule-catalog-R16-R21.md)

Status: Phase 1 (bridge + scaffolding) is implemented and verified; no GitHub push/PR yet.

## Layout

```
Ghidra/Extensions/DecompilerCleanup/
├── ghidra_scripts/RunDecompilerCleanupScript.java   Ghidra <-> rule-engine bridge (GUI + headless)
├── python/ghidra_cleanup/                           the rule engine (unchanged behaviour)
├── python/tests/                                    rule unit tests + fixture tests
├── python/evaluate.py                               artifact metrics (Ghidra vs cleaned)
├── tests/run_headless_bridge_test.sh                end-to-end headless bridge test
├── tests/verify_cleaned.py                          compile + behavioral parity harness
├── tests/fixtures/                                  sample source/binaries, exports, cases, goldens
└── docs/                                            design/roadmap + rule catalogs
```

## Headless usage

`RunDecompilerCleanupScript.java` decompiles the selected function(s), exports the
GhidraExport-compatible record (`ghidra_pseudo` + `stack_layout` from `StackFrame`), runs
`python3 -m ghidra_cleanup` on it, and writes cleaned C++ plus the per-rule report.

```bash
EXT=/home/xiao/program/rosseta/ghidra/Ghidra/Extensions/DecompilerCleanup
GHIDRA=/home/xiao/tools/ghidra_12.2_PUBLIC          # any Ghidra 12.2+ install (read-only)
WORK=/home/xiao/program/rosseta/ghidra_work         # must not contain '.'-prefixed path elements

$GHIDRA/support/analyzeHeadless "$WORK/proj" proj \
    -import "$EXT/tests/fixtures/solution_O2" \
    -scriptPath "$EXT/ghidra_scripts" \
    -postScript RunDecompilerCleanupScript.java \
        -out "$WORK/out" -function main \
        -python /usr/bin/python3 -engine "$EXT/python" \
    -deleteProject
```

Outputs under `$WORK/out`:

| File | Contents |
|---|---|
| `<safe>_<entry>.cpp` | cleaned C++ for the function |
| `<safe>_<entry>.report.json` | per-rule firing report (`rules`, `notes`, `total_fired`) |
| `raw/<safe>_<entry>.jsonl` | pseudo-C + `stack_layout` metadata sent to the engine |
| `summary.json` | index of the run: per-function status/output/report/total_fired |

`<safe>` is the function name with characters outside `[A-Za-z0-9_]` replaced by `_`.

Script options:

| Option | Meaning |
|---|---|
| `-out <dir>` | output directory (required headless; env `GHIDRA_CLEANUP_OUT`; GUI prompts) |
| `-function <name\|regex>` | exact function name or regex (exact wins, so `main` does not match `__libc_start_main`); default: all non-external functions |
| `-engine <dir>` | directory containing the `ghidra_cleanup` package (default: env `GHIDRA_CLEANUP_HOME`, else `<extension>/python`) |
| `-python <exe>` | Python 3 interpreter (default: env `GHIDRA_CLEANUP_PYTHON`, else `python3`) |
| `-timeout <sec>` | per-function decompile timeout (default 30) |
| `-engine-timeout <sec>` | per-call rule-engine timeout (default 120) |

In the GUI, run the script from the Script Manager (`Tools > Decompiler Cleanup`); it asks for
an output directory when `-out` is not supplied. Functions the engine cannot parse (some
exotic CRT/STL signature forms) are recorded as `status: "error"` in `summary.json`; the run
continues.

## Rule engine CLI (no Ghidra)

```bash
cd Ghidra/Extensions/DecompilerCleanup/python

# saved pseudo-C text (no metadata; stack slots inferred from access widths)
python3 -m ghidra_cleanup ../tests/fixtures/pseudo_O0_main.c -o /tmp/cleaned.cpp --report /tmp/report.json

# from a GhidraExport-style JSONL record (supplies stack_layout metadata)
python3 -m ghidra_cleanup --export-jsonl ../tests/fixtures/ghidra_export_O2_main.jsonl \
    --func main -o /tmp/cleaned.cpp --report /tmp/report.json
```

The CLI prints the per-rule firing summary to stderr and optionally writes a JSON report.

## Tests

```bash
cd Ghidra/Extensions/DecompilerCleanup

# 1. Rule-engine unit + fixture tests (30 tests)
(cd python && python3 -m unittest discover -s tests -v)

# 2. End-to-end headless bridge test (Ghidra -> bridge -> engine -> g++ -> 25 cases)
tests/run_headless_bridge_test.sh /home/xiao/tools/ghidra_12.2_PUBLIC /usr/bin/python3
```

Test 2 imports `tests/fixtures/solution_O0` and `solution_O2`, runs the bridge with
`-function main`, checks each output is byte-identical to the golden
`tests/fixtures/golden/cleaned_<O>_main.cpp`, compiles with `g++ -O2 -Wall -Wextra` (expects
0 warnings) and compares behavior on the 25 randomized cases in `tests/fixtures/cases.json`.
It needs a Ghidra 12.2+ installation (`$GHIDRA_HOME` or argument 1) and a temporary project
directory without `.`-prefixed path elements (default `<repo parent>/ghidra_work`, removed on
exit).

## Extension build (Gradle, not yet exercised in this branch)

```bash
./gradlew :DecompilerCleanup:build
./gradlew zipExtensions      # produces the extension zip under build/distributions
```

`build.gradle` depends on `:Base` and `:Decompiler`; `settings.gradle` auto-includes all
directories under `Ghidra/Extensions`. See `docs/INTEGRATION_DESIGN.md` §8 for caveats.

## License

Apache License 2.0 (see `LICENSE` in the repository root).
