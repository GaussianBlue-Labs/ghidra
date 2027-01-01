# Cleanup Rule Catalog (R01–R21)

Index and summary of the deterministic rules implemented in
[`python/ghidra_cleanup/rules.py`](../python/ghidra_cleanup/rules.py). Full specifications
(preconditions, transformations, motivation, failure modes) are in the two catalogs:

- [`rule-catalog-R01-R15.md`](rule-catalog-R01-R15.md) — O0 rules, distilled from the
  Rosetta cleanup behaviour study.
- [`rule-catalog-R16-R21.md`](rule-catalog-R16-R21.md) — O2 rules (frame promotion, CFG,
  inlined `std::endl`, loop offsets, dataflow type recovery) and extensions to R01–R15.

Class column: **S** = purely syntactic; **T** = syntactic + local type/range/dataflow
reasoning; **M** = model-only (not implemented; see catalog R01–R15 for the boundary).
Fired columns are the counts reported by the bridge on the attached sample
(`tests/fixtures`, Ghidra 12.2 output; 121 total at `-O0`, 206 total at `-O2`).

| ID | Rule | Class | What it does | O0 | O2 |
|---|---|---|---|---:|---:|
| R16 | frame-promotion | T | promotes `register0x…`/`BADSPACEBASE` frame accesses to stack locals via `stack_layout` (access-width fallback), drops spill/marker stores | 0 | 58 |
| R17 | inverted-guard-unwrap | S + const | strips `__cxa_throw_bad_array_new_length` tails + `BADSPACEBASE` rebase inside `do { … } while(true)` wrappers and unwraps positive-size guards | 0 | 4 |
| R18 | control-flow-structuring | S + liveness | dead counter-stub rewrite, labeled-segment inlining, fall-through goto/label cleanup | 0 | 5 |
| R19 | inlined-endl-recovery | T | inlined libstdc++ `endl` facet/widen/put/flush sequence → `<< std::endl` | 0 | 1 |
| R01 | array-new-guard-removal | S | removes `__cxa_throw_bad_array_new_length` guards and dangling labels/gotos | 6 | 0 |
| R02 | temp-copy-propagation | S | folds single-use Ghidra/`unaff` temporaries into their uses | 12 | 4 |
| R03 | type-and-signature-recovery | T | recovers `int`/`int *` types and function signature from access widths/returns | 5 | 15 |
| R20 | loop-induction-offset-normalization | T | rotated byte-offset induction → counter-affine index expression (dead-after-loop proof) | 0 | 1 |
| R21 | dataflow-type-recovery | T | reaching-def webs: address-of-local folding, live-range splitting, pointer refinement | 0 | 13 |
| R04 | pointer-arith-to-index | T | linear address algebra / opaque `void *` loads → array indexing | 24 | 27 |
| R05 | minmax-reference-lowering | T | `*std::min<int>(&a,&b)` → `std::min(a,b)` | 4 | 0 |
| R06 | io-idiom-reconstruction | T | flattens `std::istream::operator>>`/`ostream::operator<<` chains to `>>`/`<<` | 4 | 3 |
| R07 | null-delete-unwrap | S | `if (p != 0) delete p;` → `delete p;` | 5 | 2 |
| R08 | allocation-idiom-recovery | T | `operator_new__`/`operator_delete__` → `new`/`delete[]` | 10 | 10 |
| R09 | branch-to-select-lowering | S | `if (a<b) b=a;` → `std::min` (and max) | 0 | 4 |
| R10 | masked-shift-cleanup | T | `(1 << (k & 0x1f))` → `1 << k` when the range is provable | 5 | 3 |
| R11 | constant-and-loop-normalization | S | `+ -1` → `- 1`, `k++`, `< 0x11` → `<= 16`, decimals | 14 | 1 |
| R12 | scope-local-declarations | S/T | splits for-headers, declares with initialisers, drops dead declarations | 16 | 21 |
| R13 | local-naming-heuristics | T + conv. | scope-aware role names (`n q a k l r mn mx …`), generic `vN` fallback | 13 | 29 |
| R14 | type-text-normalization | S | Ghidra pseudo-types (`undefined4`, `ulong`, …) → C types | 0 | 2 |
| R15 | include-inference | S | infers `<iostream>`, `<cmath>`, `<algorithm>` and `using namespace std;` | 3 | 3 |
| — | **total** | | | **121** | **206** |

## Pipeline order

```
R16 frame-promotion
R17 inverted-guard-unwrap
R18 control-flow-structuring
R19 inlined-endl-recovery
R01 array-new-guard-removal
R02 temp-copy-propagation
R03 type-and-signature-recovery
R20 loop-induction-offset-normalization
R21 dataflow-type-recovery
R04 pointer-arith-to-index
R05 minmax-reference-lowering
R06 io-idiom-reconstruction
R07 null-delete-unwrap
R08 allocation-idiom-recovery
R09 branch-to-select-lowering
R10 masked-shift-cleanup
R11 constant-and-loop-normalization
R12 scope-local-declarations
R13 local-naming-heuristics
R14 type-text-normalization
R15 include-inference
```

The O2 rules (R16–R21) are no-ops on O0 input; the O0 output is byte-identical before/after
their introduction.

## Safety model

Every rule is an AST rewrite guarded by preconditions; when a precondition cannot be proven
(unknown range, live offset after loop, unlisted frame offset, non-guard throw, plain `<<`
not part of the `endl` sequence, conflicting web types, …) the construct is left untouched and
— where applicable — a note is recorded in the rule report. Negative cases are covered in
`python/tests/test_rules.py`.

## Engine interface

```bash
cd python
# from saved pseudo-C text (no metadata; frame slots inferred from access widths)
python3 -m ghidra_cleanup ../../tests/fixtures/pseudo_O0_main.c -o /tmp/cleaned.cpp --report /tmp/report.json

# from a GhidraExport-style JSONL record (supplies stack_layout metadata)
python3 -m ghidra_cleanup --export-jsonl ../../tests/fixtures/ghidra_export_O2_main.jsonl \
    --func main -o /tmp/cleaned.cpp --report /tmp/report.json
```

The CLI prints the per-rule firing summary to stderr and writes a JSON report
(`rules: [{id, name, fired, notes}]`, `includes`, char counts, `total_fired`).

## Effect on the sample (metrics from the research evaluation)

| Metric | Ghidra O0 → cleaned O0 | Ghidra O2 → cleaned O2 |
|---|---:|---:|
| chars / lines | 5171/125 → 1353/58 | 9423/241 → 3248/150 |
| `undefined*` types | 8 → 0 | 43 → 0 |
| Ghidra int types (`ulong/uint/…`) | 7 → 0 | 14 → 0 |
| `local_*` / temp vars | 137/27 → 0/0 | 0/220 → 0/0 |
| `goto` / `LAB_` labels | 3/3 → 0/0 | 3/2 → 0/0 (incl. 2 `while(true)` wrappers) |
| `(long)` casts / raw deref casts | 58/20 → 0/0 | 92/81 → 5/0 |
| `operator_new__`/`delete__` | 10 → 0 | 10 → 0 |
| stream operator calls / inlined endl helpers | 7 → 0 | 6/5 → 0/0 |
| `& 0x1f` shift masks | 5 → 0 | 3 → 0 |
| `register0x…` / `BADSPACEBASE` / `unaff_R*` | — | 60/1/35 → 0/0/0 |
| hex literals | 14 → 0 | 101 → 0 |
| **compile `g++ -O2 -Wall -Wextra`** | **0 warnings** | **0 warnings** |
| **behavioral parity (25 cases)** | **25/25** | **25/25** |

Remaining artifacts at O2 are deliberate, behaviourally exact renderings of real loops
(one-based `do { … } while (idx <= n)` loops, redundant `if (0 < v5)` copies, one spill
assignment); see `rule-catalog-R16-R21.md` and the research report for the documented limits.
