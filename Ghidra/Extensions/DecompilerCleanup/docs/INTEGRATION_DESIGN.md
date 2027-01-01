# Decompiler Cleanup — Integration Design and Roadmap

Status: **Phase 1 implemented and verified** (bridge script + engine + fixtures in this branch).
Scope: bring the deterministic cleanup-rule engine (R01–R21) into this Ghidra fork, then evolve
it from a post-processing bridge into a native decompiler improvement project.

---

## 1. Recommendation in one paragraph

Keep the Python rule engine as the single source of truth for now and drive it from a thin
**Ghidra script bridge** (`ghidra_scripts/RunDecompilerCleanupScript.java`), which works both in
the GUI (Script Manager) and headless (`analyzeHeadless -postScript`) without a Gradle build,
and which was validated byte-for-byte against the prior artifacts. In parallel, package the
extension and add a Decompiler-window action plus a PyGhidra (in-process) entry point. Once the
rules are stable over a corpus, **migrate the rules with the highest leverage into the
decompiler itself** — syntactic/type-text rules into `PrintC`/`PrintLanguage`
(`Ghidra/Features/Decompiler/src/decompile/cpp/printc.cc`), and dataflow rules (frame
promotion, type recovery, range proofs) into the decompiler's own analysis passes, where real
varnode/stack/CFG information is available instead of text heuristics. The Python engine stays
as the reference oracle and regression test for the native implementations. Do not start by
porting the engine to Java: two implementations of 21 rules will drift before they pay off.

---

## 2. Fork baseline

| Item | Value |
|---|---|
| Fork | `https://github.com/GaussianBlue-Labs/ghidra` (reachable via `git ls-remote`) |
| Local clone | `/home/xiao/program/rosseta/ghidra` (811 MB, full history) |
| Default branch | `master` @ `270101150d4e0ae0995150d39705fab7b7aae3cb` (2026-12-31) |
| Version | `Ghidra/application.properties`: `application.version=12.3`, `application.release.name=DEV` |
| Toolchain required | Java 25 (`application.java.min=25`), Gradle 9.1+ via wrapper, Python 3.9–3.15 for PyGhidra |
| Working branch | `feature/decompiler-cleanup-rules` (local only, not pushed) |
| Existing installed Ghidra (left untouched) | `/home/xiao/tools/ghidra_12.2_PUBLIC` (12.2 PUBLIC 20261016) + Temurin JDK 25.0.5.1+2 |

The fork is a current upstream `master` snapshot (12.3-DEV), one minor version ahead of the
installed 12.2 used to produce the original decompilation artifacts. The bridge uses only the
stable public decompiler API (`DecompInterface`, `DecompileResults.getDecompiledFunction()`,
`Function.getStackFrame()`), confirmed present by source inspection in this fork and by
`javap` on the 12.2 jars, so the same script source runs on both.

---

## 3. What the rule engine is, and what it needs from Ghidra

Location in the fork: `python/ghidra_cleanup/` (package `ghidra_cleanup`; 5,946 lines,
25 unit tests + 5 fixture tests). Full rule specifications: [`RULES.md`](RULES.md),
[`rule-catalog-R01-R15.md`](rule-catalog-R01-R15.md),
[`rule-catalog-R16-R21.md`](rule-catalog-R16-R21.md).

Pipeline: `lexer → parser (AST) → rules R16,R17,R18,R19,R01,R02,R03,R20,R21,R04..R15 →
precedence-aware emitter`. Each rule has preconditions; anything it cannot prove is left
untouched and noted in the JSON report. The engine is deterministic, offline, and needs no
LLM or Ghidra project.

Input contract (what the integration must supply):

| Input | Used by | Notes |
|---|---|---|
| Ghidra pseudo-C text of one function | all rules | from `DecompileResults.getDecompiledFunction().getC()` |
| `stack_layout`: list of `"<off> (<size>B) <type> <name>"` from `Function.getStackFrame().getStackVariables()` | R16 frame promotion | same format as the research `GhidraExport.java` (positive offsets omit the `+` so the engine regex parses them); optional — fallback infers slots from access widths (byte-identical on the sample) |
| `func_name`, `entry`, `arch`, `rodata`, `param_regs` | carried in the JSONL record | only `func_name` is needed to select the record; others are schema-compatible placeholders |

Output: cleaned C++ text (with inferred `#include`s and `using namespace std;` when needed),
plus a per-rule report `{rules: [{id, name, fired, notes}], total_fired, ...}`.

Known limit found while testing all 32 functions of the sample (see §7): the parser handles
standard C/C++ function definitions, but not every exotic Ghidra signature form
(`void __thiscall std::istream::operator>>(…)`, `void processEntry entry(…)`,
template-id functions `ostream * std::endl<char,…>(…)`). It raises `SyntaxError` on those.
These are CRT/STL stubs in the sample; the bridge records the failure per function and
continues. Corpus measurement and parser hardening is Roadmap item M2.4.

---

## 4. Integration options evaluated

### A. Java Ghidra script bridge (implemented in this branch)
`GhidraScript` (`RunDecompilerCleanupScript.java`) decompiles via `DecompInterface`, builds the
export record (pseudo-C + `stack_layout`), runs `python3 -m ghidra_cleanup --export-jsonl …`
per function, writes `<out>/<fn>_<entry>.cpp` + `.report.json` + `summary.json`.
- **Build:** none for the script itself — Ghidra compiles `.java` scripts on demand; works on an
  installed Ghidra distribution (verified on 12.2) and is also compiled by the module's
  `scripts` source set in this fork.
- **Headless:** yes (`analyzeHeadless … -scriptPath …/ghidra_scripts -postScript
  RunDecompilerCleanupScript.java -out <dir> -function main -python <py> -engine <python_dir>`).
- **GUI:** yes, Script Manager (script blocks on `askDirectory` only when `-out` is omitted).
- **Rule reuse:** 100% — the engine is invoked unchanged; one place to edit rules.
- **Runtime requirement:** Python 3 on the machine (`-python` / `GHIDRA_CLEANUP_PYTHON`,
  default `python3`). One subprocess per function (interpreter start-up dominates; the engine
  itself is ~0.04 s/function).
- **Limits:** text-level metadata only (no `HighFunction`); no editor integration.

### B. PyGhidra Python script (in-process)
A `.py` Ghidra script marked `# @runtime PyGhidra` (pattern in
`Ghidra/Features/PyGhidra/ghidra_scripts/PyGhidraBasics.py:18`) can `import ghidra_cleanup` directly,
call it on the decompiled C string, and read `StackFrame` through the `ghidra` Python API.
- **Build:** none (12.3 ships PyGhidra in-tree under `Ghidra/Features/PyGhidra`;
  12.2 needs the separate PyGhidra add-on, which is not installed here).
- **Headless/GUI:** yes via `pyghidraRun` / the PyGhidra script provider.
- **Rule reuse:** in-process, no subprocess and no JSONL round-trip.
- **Assessment:** strictly better than A on 12.3+ once PyGhidra is present; recommended as the
  default Python entry point in Phase 2, with A kept as the zero-dependency fallback. Not
  testable in this environment yet (no PyGhidra installed with 12.2), so it is not shipped
  untested.

### C. Java extension / plugin (Gradle build)
The extension shell already exists at `Ghidra/Extensions/DecompilerCleanup` (auto-included by
`settings.gradle` `includeProjects('Ghidra/Extensions')`; packaged by
`gradle/distributableGhidraExtension.gradle` `zipExtensions`). Phase 2 adds a plugin/action in
the Decompiler provider (show cleaned C++ in a new provider or export it) and a program-wide
headless script entry point.
- **Build:** `./gradlew :DecompilerCleanup:build` / `./gradlew zipExtensions` — full Ghidra
  build infrastructure; the extension depends only on `:Base` and `:Decompiler`. Needs the Gradle
  dependency download on first build (not exercised in this step; see §8).
- **Headless/GUI:** both, via the bundled script and the plugin action.
- **Rule reuse:** either shells out to Python (A) or embeds a port. A Java port is only worth it
  if Python at runtime becomes unacceptable; it doubles maintenance and risks semantic drift.
- **Value:** real UI integration (action on the Decompiler window), discoverability, one-artifact
  distribution. This is the Phase 2 productivity step.

### D. Decompiler-output hook (Java side, inside Ghidra)
Post-process the C string inside `DecompInterface`/`DecompileResults` (`getDecompiledFunction()`
at `Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/DecompileResults.java:202`);
the GUI actually renders from `getCCodeMarkup()`/`ClangTokenGroup` via `PrettyPrinter`
(`…/PrettyPrinter.java:30`), where token offsets are used for highlighting/navigation.
- **Assessment:** changing the shared result path would force a Python dependency into every
  Ghidra decompilation and break token/line mapping if done before markup. Better to expose
  cleanup as an explicit action/provider (C) and, for automatic clean output, do it in the
  decompiler itself (E). Not recommended as an interception hook.

### E. Native decompiler changes (C++, upstream-quality)
Implement the rules at the layer that actually has the information:
- **Syntactic / type-text rules** (R03, R04, R05, R06, R07, R08, R09, R11, R13, R14, R15,
  parts of R01/R02) → `PrintC`/`PrintLanguage` in
  `Ghidra/Features/Decompiler/src/decompile/cpp/printc.cc` (3,556 lines) and the C++ AST
  (`*_op`/`BlockGraph` in `printlanguage.cc`), where operator chains, casts and types are
  already structured and a token stream is produced.
- **Dataflow / type / range rules** (R16 frame promotion, R17 guard unwrap, R18 CFG
  structuring, R19 inlined `endl`, R20 induction offsets, R21 reaching-def type recovery, R10
  range proof) → the decompiler's own analysis: stack/type recovery and simplification passes
  operating on `Funcdata`/`Varnode`/`HighFunction`, where the "register frame" and type webs
  are not guessed from text. Several of these rules are compensating for gaps that a real
  decompiler fix removes at the root (e.g. `BADSPACEBASE`/`register0x…` stack slots).
- **Build/test:** native C++ build via `gradlew buildNatives` /
  `Ghidra/Features/Decompiler/buildNatives.gradle`; decompiler tests live in
  `Ghidra/Features/Decompiler/src/decompile/unittests` and `.…/datatests` (plus slow Java
  integration tests under `src/test.slow`). Datatests encode expected pseudo-C, so output
  changes must be accompanied by reviewed datatest updates — a deliberate, reviewable change.
- **Assessment:** highest cost and highest value; benefits every user automatically; the right
  long-term destination. Gate each ported rule on differential testing against the Python
  oracle and on a corpus.

### Comparison matrix

| Option | Build needed | Headless | GUI | Rule reuse | Maintenance | Coverage today |
|---|---|---|---|---|---|---|
| A Java script bridge | none (script), extension build optional | yes | Script Manager | 100% | low | validated O0/O2 sample |
| B PyGhidra script | none | yes | yes (PyGhidra) | 100% in-process | low | blocked: PyGhidra not installed for 12.2 here |
| C Extension + plugin action | Gradle build | yes | first-class action/provider | 100% (A) or port | medium | shell in place |
| D Output hook | Ghidra build | yes | yes | 100% | medium-high, invasive | not recommended |
| E Native C++ | native/Ghidra build | yes | yes | ported (Python = oracle) | high, upstream-quality | roadmap |

---

## 5. Roadmap (phased, with gates)

**Phase 1 — Bridge and scaffolding (done in this branch).**
Engine moved into the extension, catalogs and fixtures committed, Java bridge script,
self-contained fixture tests, end-to-end headless test script, this document.
Gate met: output byte-identical to the validated golden files at `-O0` and `-O2`; compiles
warning-free; 25/25 behavioral parity; 30/30 unit tests.

**Phase 2 — Extension productization (next; days–weeks).**
- M2.1 Add a Decompiler-window plugin action ("Decompile and clean…") plus a cleaned-C++
  provider tab, reusing the bridge logic in
  `src/main/java/ghidra/app/decompiler/cleanup/` (package reserved by this scaffold).
- M2.2 Add a PyGhidra variant (`ghidra_scripts/DecompilerCleanup.py`, `# @runtime PyGhidra`)
  calling the engine in-process; keep the Java bridge as fallback.
- M2.3 Build wiring: run `./gradlew :DecompilerCleanup:build` and `zipExtensions` in this fork,
  install the zip into Ghidra, test GUI + headless on 12.3.
- M2.4 Corpus hardening: run the bridge over a compiled C/C++ corpus at `-O0/-O2/-O3`
  (including stripped binaries), tabulate per-function engine failures (currently 9/32 sample
  functions fail on exotic signature forms), warnings, and rule firings; extend the parser
  grammar (pointer-return/`__thiscall`/`processEntry`/template-id signatures, `halt_baddata`,
  `WARNING` comment-only bodies) and add tests. Gate: ≥95% of user (non-CRT) functions parse
  and produce warning-free output on the corpus.
- M2.5 Emit a combined multi-function translation unit option and a `.cpp`/`.h` export.

**Phase 3 — Native migration with differential testing (weeks–months).**
- M3.1 Stand up the oracle harness: for every corpus function, compare native decompiler
  output vs the Python-cleaned output on normalized metrics (artifact counters in
  `python/evaluate.py`) and behavior (compile + test parity where binaries are available).
- M3.2 Port the syntactic / type-text rules into `PrintC`/`PrintLanguage` first (lowest risk,
  visible output quality): R14 type-text normalization, R05 min/max lowering, R06 IO-idiom
  reconstruction, R08/R07 new/delete forms, R04 pointer-arith→index, R09 branch→select, R13
  naming. Each port lands with decompiler unit/datatest coverage and no regressions in
  `decompile/unittests` + `datatests`.
- M3.3 Address root causes behind the dataflow rules in the decompiler's analysis passes
  (stack/`register0x…` frame promotion, guard/`BADSPACEBASE` handling, type propagation,
  range proofs) rather than replicating text heuristics; retire the Python rule once the
  native behavior matches the oracle on the corpus.
- M3.4 Keep rules that are Ghidra-version or dialect specific in the extension; keep the Python
  engine in-tree as the executable specification and regression oracle.

**Phase 4 — Upstreaming.**
- Split the native improvements into focused commits/PRs to upstream Ghidra (one decompiler
  behavior per PR, with datatests). Keep fork-only experimental rules in
  `Ghidra/Extensions/DecompilerCleanup`.

---

## 6. What this branch contains

```
Ghidra/Extensions/DecompilerCleanup/
├── Module.manifest, extension.properties, build.gradle   extension metadata (auto-discovered)
├── README.md                                             usage and layout
├── docs/
│   ├── INTEGRATION_DESIGN.md                             this document
│   ├── RULES.md                                          all 21 rules: table, pipeline, firing counts
│   ├── rule-catalog-R01-R15.md                           O0 rule specifications (imported)
│   └── rule-catalog-R16-R21.md                           O2 rule specifications (imported)
├── ghidra_scripts/
│   └── RunDecompilerCleanupScript.java                   runnable Ghidra <-> engine bridge
├── python/
│   ├── ghidra_cleanup/                                   rule engine (unchanged behaviour)
│   ├── evaluate.py                                       artifact metrics
│   └── tests/
│       ├── test_rules.py                                 25 original unit tests (preserved)
│       └── test_repo_fixtures.py                         5 self-contained fixture tests (new)
└── tests/
    ├── run_headless_bridge_test.sh                       end-to-end headless test (new)
    ├── verify_cleaned.py                                 compile + behavioral parity harness
    └── fixtures/                                         sample source, binaries, exports,
                                                          cases.json, golden cleaned outputs
```

Bridge behaviour (`RunDecompilerCleanupScript.java`):
1. selects non-external functions (`-function <name|regex>`; exact name wins over regex so
   `-function main` does not also pick `__libc_start_main`; default all);
2. decompiles each with `DecompInterface` (same options as the research exporter);
3. writes `raw/<safe>_<entry>.jsonl` with `func_name`, `entry`, `arch`, `ghidra_pseudo`,
   `stack_layout` (from `StackFrame`), and schema-compatible `rodata`/`param_regs`;
4. runs the engine per function (`python -m ghidra_cleanup --export-jsonl … --func …`);
5. writes `<safe>_<entry>.cpp`, `<safe>_<entry>.report.json`, and `summary.json`, and prints
   each function's rule-firing summary. Per-function failures (decompile or engine errors) are
   recorded in `summary.json` and do not abort the run.

---

## 7. Verification evidence (this branch)

Run on the installed Ghidra 12.2 distribution (does not modify it) with the fixtures now in
`tests/fixtures`:

- `python/tests`: **30/30 tests pass** (`test_rules.py` 25 preserved + `test_repo_fixtures.py`
  5 new: golden match for O0, O2-with-metadata, O2-without-metadata, CLI plain input, CLI
  `--export-jsonl`).
- `tests/run_headless_bridge_test.sh /home/xiao/tools/ghidra_12.2_PUBLIC /usr/bin/python3`:
  - O0: bridge output `main_00101209.cpp` **byte-identical** to golden `cleaned_O0_main.cpp`
    (121 rule applications); `g++ -O2 -Wall -Wextra` **0 warnings**; **25/25** cases identical.
  - O2: bridge output `main_00101190.cpp` **byte-identical** to golden `cleaned_O2_main.cpp`
    (206 rule applications); **0 warnings**; **25/25** cases identical.
  - Raw pseudo-C extracted by the bridge is byte-identical to the prior `pseudo_O0_main.c`
    (5,171 chars) and `pseudo_O2_main.c` (9,423 chars); O2 `stack_layout` matches the research
    metadata exactly.
- All-functions smoke run on O0 (32 non-external functions): 23 cleaned, 9 failed in the rule
  engine on exotic CRT/STL signature forms (documented above; `summary.json` records each
  error). This is the input to M2.4.

Commands are in the extension [`README.md`](../README.md).

---

## 8. Risks, limitations, open questions

- **Build not exercised here:** the extension's Gradle build (`./gradlew
  :DecompilerCleanup:build`, `zipExtensions`) and a full 12.3 build were not run in this
  environment (time/network against the shared Gradle cache); the Java script was compiled and
  run by the installed 12.2 headless distribution instead, and APIs were checked against the
  fork source. First Phase 2 task is to run the Gradle build.
- **Text-only rules:** rules see pseudo-C + `stack_layout`, not p-code/`HighFunction`. R16
  depends on `stack_layout` (access-width fallback exists and is validated on the sample, but
  is not a general stack-variable recovery). Native analysis (Phase 3) should supersede it.
- **Parser coverage:** limited function-signature forms (see §3/§7); needs corpus-driven
  hardening before "clean all functions" is dependable.
- **Python runtime dependency:** the Java bridge needs a Python 3 interpreter; PyGhidra in
  12.3 removes that friction for the Python script path.
- **Per-function output:** each cleaned function is a standalone snippet (with includes). A
  combined translation unit and cross-function naming are not done yet (M2.5).
- **Decompiler datatests:** any Phase 3 output change interacts with expected-output datatests;
  plan for reviewed datatest updates per change.
- **Installed Ghidra untouched:** all runs used the existing
  `/home/xiao/tools/ghidra_12.2_PUBLIC` read-only with temporary projects under
  `ghidra_work/` (removed after tests).

---

## 9. Exact next steps

1. **Build the extension in the fork:** `./gradlew :DecompilerCleanup:build` (first run
   downloads Gradle dependencies into the configured cache; check `gradle.properties` heap).
   Fix any compile issues in `RunDecompilerCleanupScript.java` against 12.3 APIs (it only uses
   `DecompInterface`, `DecompileOptions`, `StackFrame`, `GhidraScript` — stable).
2. **Add the PyGhidra script** `ghidra_scripts/DecompilerCleanup.py` (`# @runtime PyGhidra`)
   that imports `ghidra_cleanup` in-process and runs on the current function or whole program.
3. **Add the Decompiler plugin action/provider** under
   `src/main/java/ghidra/app/decompiler/cleanup/` (extension point used by
   `SampleTablePlugin`/`FunctionGraphDecompilerExtension`) to show cleaned C++ next to the
   decompiler.
4. **Corpus run:** extend `tests/run_headless_bridge_test.sh` (or a corpus script) to process a
   set of binaries at `-O0/-O2/-O3`, collect `summary.json` + reports, and record parse-failure
   rate, warnings, and rule-firing distribution; harden `parser.py` for the signature forms
   found (add unit tests in `test_rules.py`/`test_repo_fixtures.py`).
5. **Start Phase 3** with the oracle harness (`evaluate.py` metrics + `verify_cleaned.py`), then
   port R14/R05/R06/R08/R04/R09 into `PrintC`/`PrintLanguage` with datatest coverage.
6. Only after the user approves: push `feature/decompiler-cleanup-rules` and open a PR (none
   pushed so far).
