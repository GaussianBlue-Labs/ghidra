# O2 rule specifications (R16–R21) and extensions to R01–R15

> **Provenance.** Imported into the Ghidra fork from the Rosetta cleanup-rules research
> workspace (`outputs/extend-cleanup-rules-to-o2/RULES_O2.md`). The rule implementation lives in
> [`python/ghidra_cleanup/rules.py`](../python/ghidra_cleanup/rules.py).
> Paths under `/home/xiao/...` refer to the research workspace and are kept for provenance.


All rules live in `/home/xiao/program/rosseta/ghidra_cleanup/ghidra_cleanup/rules.py`.
They are deterministic AST rewrites over the Ghidra pseudo-C parser (`parser.py`) with
precedence-aware re-emission (`emitter.py`). Each rule records `fired` and `notes` in the
JSON report. Anything a rule cannot prove is left untouched (and, where applicable, noted)
so that a later `g++` diagnostic points at the unsupported construct rather than at silently
corrupted code.

Pipeline order (`Cleaner.run`):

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

The new rules (R16–R21) are ordered before the O0-era rules because they recover the
structured program and typed locals that R01–R15 assume. On an O0 function (no
`register0x…`, no inverted guards, no labels/gotos, no inlined `std::endl`, no offset
induction) every new rule is a no-op, which is how O0 byte-identical output is preserved.

---

## R16 `frame-promotion` — Class T

**Input pattern.** Expressions of a Ghidra `BADSPACEBASE` frame variable
(`register0x00000020`) in the two forms Ghidra emits:

* dereference/minus-lvalue: `*(T *)((long)reg + -0xNN)` (loads and stores)
* address: `(T *)((long)reg + -0xNN)` (address passed to a callee, e.g. `operator>>`)

Metadata `stack_layout` (from `GhidraExport.java`, `--export-jsonl` input) lists real stack
slots as `"-0x58 (8B) undefined8 local_58"`.

**Preconditions.**

* The function uses exactly one `register0x…` name; offsets are compile-time constants.
* With `stack_layout`: offsets listed in the layout are slots. Offsets that are only ever
  store targets (saved-register spills `= unaff_R*` and call-site return-address markers
  `= 0x10xxxx`) are bookkeeping and deleted. An offset that is read but absent from the
  layout is **unsupported**: it is left untouched and reported in `notes`
  (`frame offset +0xNN read but absent from stack_layout; left unchanged`).
* Without `stack_layout` (plain `.c` input): an offset is a slot iff it is read or
  address-taken; store-only offsets are bookkeeping. Slot width is the max pointee width of
  its accesses; slot type is `undefined1/2/4/8` (normalised by R03/R14).

**Transformation.** Dereference → `Name(slot)`; address cast → `&Name(slot)`. Bookkeeping
store statements are deleted. Slot declarations are inserted after existing top-level
declarations, grouped by type. The frame-register rebase statement
`register0x… = (BADSPACEBASE *)(…)` and the `(long)reg` base component inside it are not
treated as accesses (left for R17).

**Failure modes / limits.**

* Multiple frame registers in one function → rule skipped with a note.
* A read from an offset not described by `stack_layout` is not promoted (note emitted;
  output keeps a reference the compiler will flag).
* Slot access width is not cross-checked against `stack_layout` size (Ghidra re-uses a slot
  with pointer-width casts; e.g. slot `-0x58` is accessed as `int **`, `long *`, `void **`).
* No support for variable-indexed frame accesses (`reg + idx`).

On the O2 sample: 58 frame accesses promoted, 6 slots declared, 7 bookkeeping offsets removed.

---

## R17 `inverted-guard-unwrap` — Class S + constant test

**Input pattern.** A top-level frame wrapper

```c
do {
  <prologue statements, guards, ...>
  *(frame slot) = 0x101185;           // call-site marker
  __cxa_throw_bad_array_new_length(); // throw tail
  register0x00000020 = (BADSPACEBASE *)((long)register0x00000020 + -0x58);
} while (true);
```

where the throw path is taken when an array-new length check **fails**. The O2 guards are
positive ("size is fine") forms:

* `((ulong)(long)(x + 1)) < 0x1fffffffffffffff` (comparison against a huge bound ≥ 2^32 with
  the huge constant on the RHS for `<`/`<=`, or on the LHS for `>`/`>=`)
* `((ulong)(long)(x + 1)) >> 0x3c == 0` (right-shift by 48…63 compared with zero)

**Preconditions.** Wrapper condition is `true`; the body ends (ignoring comments/empties)
in the throw tail: a throw call (`__cxa_throw_bad_array_new_length`, `__cxa_throw`,
`__throw_length_error`) and/or a frame-rebase assignment. After trimming the tail, the body
must end in an `If` with no `else` whose condition is a positive size check; unwrapping
splices its then-branch and repeats (so nested guard chains collapse). The final unwrapped
body must end in an unconditional terminator (`goto` or `return`).

**Transformation.** Delete the throw tail; replace each trailing `if (ok) { ... }` with its
then-branch (nested guards become flat statements); remove the `do … while (true)` wrapper
and splice the body.

**Failure modes / semantics.** Same policy as R01: the exception for absurd sizes
(`n+1 > 2^61-1`) is dropped (observable behaviour is identical for every allocatable input).
A non-size condition (`if (n < 0) throw`) is **not** unwrapped. If the unwrapped body does
not end in `goto`/`return` the transformation is reverted and a note
(`inverted guard wrapper found but unwrapped body does not end in goto/return; left
unchanged (unsupported)`) is emitted. If there is no throw tail the rule is a no-op.

On the O2 sample: 1 throw tail + 3 nested guards unwrapped.

---

## R18 `control-flow-structuring` — Class S + liveness

Three sub-transformations on structured AST blocks, iterated to a fixpoint (bounded 40
iterations):

### R18a dead counter-stub rewrite

* **Pattern.** A `do { ... } while (c != K)` whose body consists of exactly one
  `if (COND) goto L;` plus pure counter assignments (`v = v + const`, `v += const`, `v++`).
* **Preconditions.** `c` is updated by `+1`; `COND` does not mention any updated variable
  (loop-invariant); every updated variable is **dead after the loop** under a conservative
  read-before-write liveness scan of the enclosing block's following siblings and outer
  siblings (branches require both paths, loops do not count as exits).
* **Transformation.** Replace the loop with the `if (COND) goto L;` statement (the loop's
  else-path only mutates dead counters). This recovers Ghidra's rendering of the loop-entry
  test `if (n <= 0) goto after_loop` that was split by overlapping-instruction analysis
  (the stub `do { if (0 < n) goto body; k++; off += 4; } while (k != 17);`).
* **Failure.** Any non-counter statement, a `COND` using counters, or a live updated
  variable → loop left unchanged.

### R18b labeled-segment inlining

* **Pattern.** Top-level `Label(L, stmt)` segments of a function body.
* **Preconditions.** The segment is **not fall-through reachable** (the previous segment's
  last statement is an unconditional `goto`/`return`, or the segment is preceded by a
  terminator) and label `L` is referenced by exactly one `Goto` in the function, which is
  outside the segment itself.
* **Transformation.** Replace that `Goto` with the segment body (splicing into a block or
  wrapping a single-statement parent in a block); delete the original segment. Identity of
  unchanged statements is preserved.
* **Failure.** Loop back-edges (multiple/label-internal jumps), fall-through-reachable
  labels, and labels with zero references are not inlined; any remaining `goto` is reported
  in `notes` as `goto(s) remain after structuring (not reducible)`.

### R18c fall-through goto cleanup and label removal

* Strip a trailing `goto L` from a block / `if` branch (recursively) when the next sibling
  of the enclosing statement is `Label(L, ...)`. Loops are not entered (a trailing goto in a
  loop body is an exit, not fall-through).
* Unwrap any `Label` that no remaining `Goto` targets (splicing its statement).
* After R17+R18 on the O2 sample: the counter stub is replaced, the build-loop segment
  `LAB_00101318` is inlined into `if (0 < n) { ... }`, `goto code_r0x…` / `goto LAB_00101398`
  become fall-through and are removed, all three `LAB_`/`code_r0x…` labels disappear, and
  zero `goto`s remain.

**Limits.** `do/while` loops that Ghidra emitted as real loops are preserved as structured
`do … while` loops (not rewritten to `for`); only the `while(true)` frame wrapper and the
spurious counter-stub loop are removed. Sibling-reordering beyond the two patterns above is
not attempted.

---

## R19 `inlined-endl-recovery` — Class T

**Input pattern.** The inlined libstdc++ `operator<<(ostream&, endl<char, char_traits<char>>)`
sequence:

```c
v = (long *)std::ostream::operator<<((ostream *)std::cout, EXPR);
facet = *(long **)((long)v + *(long *)(v[0] + -0x18) + 0xf0);   // widen facet
if (facet == 0) { auVar = std::__throw_bad_cast(); /* spurious libc_start_main + infinite loop */ }
if ((char)facet[7] == '\0') {
  std::ctype<char>::_M_widen_init();
  w = *(code **)(facet[0] + 0x30);
  if (w != std::ctype<char>::do_widen) { (*w)(facet, 10); }
}
<0 or more simple statements not mentioning v/facet>   // e.g. loop counter increment
std::ostream::put((char)v);
std::ostream::flush();
```

**Preconditions (all checked).** Statement 0 is a plain assignment of
`std::ostream::operator<<((ostream *)std::cout, EXPR)` (casts ignored); the next non-empty
statement loads `facet` through a dereference whose only used variable is `v`; the next is
`if (facet == (T *)0) { … std::__throw_bad_cast … }`; the next is an `If` whose condition
mentions `facet` and whose then-branch contains `std::ctype<char>::_M_widen_init`, a
`std::ctype<char>::do_widen` reference, and a call with argument constant `10` and `facet`;
after that, only `ExprStmt`s that do not mention `v`/`facet` may intervene before
`std::ostream::put(...)` immediately followed by `std::ostream::flush()`; and the total
number of occurrences of `v` and of `facet` in the function equals the occurrences inside
the consumed statements (so no use escapes).

**Transformation.** Emit `A.IoChain("out", [EXPR, std::endl])` (printed as
`std::cout << EXPR << std::endl;`), keep the intervening statements, delete the facet load,
the bad-cast branch (including the spurious `__libc_start_main` and dead loop), the widen
branch, `put` and `flush`. Dead helper variables/declarations (`plVar6`, `pcVar7`, `auVar24`,
`code *`) are removed later by R12.

**Failure modes.** Any mismatch, an escaped use of `v`/`facet`, intervening control flow, or
a missing `put`/`flush` pair leaves the sequence untouched (conservative no-op).

---

## R20 `loop-induction-offset-normalization` — Class T + range/deadness

**Input pattern.** Ghidra's rotated byte-offset induction in a `do` loop:

```c
off = 0; k = 1;            // constants in the enclosing straight-line block
if (0 < n) {
  do {
    next = off + 4;        // wi: w = v + C
    ... uses of off/next as byte offsets ...
    k = k + 1;             // counter update
    off = next;            // vi: v = w
  } while (k != 17);
}
```

**Preconditions.**

* Loop is `do … while (c != K)` with `c` initialized to constant `K0` (constants propagated
  into nested blocks through `if`/`{}`), and `v = off` initialized to constant `A` in the
  same enclosing block.
* Body contains exactly one assignment `w = v + C` (const `C > 0`), one assignment `v = w`,
  and one `c = c + 1` (or `c += 1` / `c++`); `v`, `w`, `c` each assigned exactly once in the
  body; `v ≠ w`.
* Uses of `v` (other than the rotation statements) occur before `vi` and before the counter
  update; uses of `w` occur after `wi` and before the counter update (so the per-iteration
  value equals the affine function of the iteration's `c`).
* `v` and `w` are **dead after the loop** (same read-before-write liveness as R18a), since
  their rotation updates are removed.

**Transformation.** Substitute every remaining read of `v` with the affine expression
`C * (c - (K0 - A/C))` and `w` with that plus `C` (e.g. `4 * (k - 1)` and `4 * k`), delete
the two rotation assignments, and keep the counter increment. Downstream R04 linearisation
turns `ptr + 4 * (k - 1)` into `ptr[k - 1]`.

**Failure modes.** Any violated precondition (unknown initial constant, non-constant stride,
extra writes, use-after-update ordering, live-after-loop variable, condition not `!= const`)
leaves the loop unchanged.

---

## R21 `dataflow-type-recovery` — Class T + reaching definitions

Runs iteratively (max 8 passes) until no type/rename change remains. Each pass:

1. **Reaching-definitions analysis** over the structured AST (kill/gen per statement,
   union at branches, iterative union fixpoint at loops; sentinel def `0` = initial value).
   Def-use webs are union-find classes of definitions sharing a use.
2. **Expression type inference** (`_expr_ctype`): literals, variables from the current
   declaration environment, casts, `*`/`[]`, `&`, pointer arithmetic, integer arithmetic
   (widening to `long` if an operand is `long`), `operator_new__`/`_Znwm` sizes (4-byte
   array → `int *`, 8-byte array → `int **` pointer table, constant 68 bytes → `int *`),
   `new`, `min/max`, math calls (`double`). For an opaque load
   `*(void **)(ptr + idx * 8)` the semantic element type of the linearised pointer table is
   used instead of `void`.
3. **Transforms:**
   * **Address-of-local folding** — a web with a single `v = &x` definition (`x` a simple
     local) and only read uses is replaced by `&x` at every use and the assignment is
     deleted (Ghidra's spill of `&local_3c` into slot `local_58`).
   * **Live-range splitting** — webs of a variable are grouped by type key
     (`("ptr", base, depth)` vs `("scalar",)`). Same-key webs are merged (type-safe);
     distinct keys are split: one group keeps the variable name (matching the declared type
     if possible, else largest group) and gets the corresponding declaration type; each
     other group is renamed to a fresh `tVarN` (renamed later by R13) with its own
     declaration; `allocs` facts follow the group containing the allocation definition.
     This resolves Ghidra register/slot reuse, e.g. `pvVar10` as `int *` row pointer vs
     `int **` table, `lVar11` as offset/counter vs `int **` cleanup pointer.
   * **Pointer refinement** — a single-type web with a pointer type upgrades a generic
     scalar declaration (`long`, `void *`, `unsigned long`) to the inferred pointer type
     (`lVar4`/`lVar5` row-pointer loads → `int *`, `local_50` spill of `a` → `int *`).

**Failure modes / limits.**

* A single web whose definitions disagree on type is left unchanged (cannot split within a
  web).
* Unknown (`None`) types are wildcards and do not force a split.
* Splitting renames plain `=` assignment targets and read uses; compound-assign/inc targets
  are not renamed by the splitter (Ghidra O2 uses `=` for the reused register/slot values
  handled here).
* Declaration rebuilding is only performed when a change was planned, which is why O0
  output stays byte-identical.

On the O2 sample: 13 type/split/fold actions (2 live-range splits, address-of-local fold,
pointer refinements).

---

## Extensions to existing rules needed for O2

* **R02 `temp-copy-propagation`** — (a) `unaff_*` register names are accepted as single-use
  temporaries (folds `unaff_R12 = &t[i]; *unaff_R12 = row;`); (b) a pure RHS may be folded
  past intervening straight-line statements that do not reference the temp, provided the
  RHS is side-effect-free and none of its inputs are written in between (lets the
  `operator>>` chain temps be folded across marker-free statements). Call RHS is still
  allowed when adjacent.
* **R03 `type-and-signature-recovery`** — unchanged logic; now sees R16-promoted slot
  declarations and still infers allocation types (`unaff_RBX → int *`, `unaff_R15 → int **`,
  `pvVar10 → int **`, `pvVar12 → int *`).
* **R04 `pointer-arith-to-index`** — (a) an opaque load `*(void **)(addr)` is treated as an
  8-byte pointer load for stride matching, so `*(void **)(t2 + i*8)` indexes as `t2[i]`;
  (b) a pointer-typed `Name` argument to `operator>>` lowers to `p[0]` (the stream operator
  takes `int &`; Ghidra passes `int *`).
* **R10 `masked-shift-cleanup`** — (a) variables whose definitions are all `log(...)` calls
  are recognised as log values inside `log(x) / ln 2` expressions (O2 keeps the log result
  in a separate `double d` read twice, so R02 cannot fold it); (b) loop-init constants are
  propagated into nested blocks/ifs, so the `k != 17` build-loop counter inside
  `if (0 < n) { do … }` gets range `1..16` and its `& 0x1f` masks are provably removable.
* **R13 `local-naming-heuristics`** — the placeholder regex also accepts the fresh `tVarN`
  names produced by R21 splitting.

All other O0 rules (R01, R05–R09, R11, R12, R14, R15) are unchanged.
