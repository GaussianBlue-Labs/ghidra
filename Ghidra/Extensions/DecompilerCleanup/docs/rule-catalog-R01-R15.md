# Phase 2 — Rule catalog distilled from Rosetta's cleanup behaviour

> **Provenance.** Imported into the Ghidra fork from the Rosetta cleanup-rules research
> workspace (`outputs/distill-rosetta-cleanup-rules-in/02_rule_catalog.md`). The rule
> implementation lives in [`python/ghidra_cleanup/rules.py`](../python/ghidra_cleanup/rules.py).
> Paths under `/home/xiao/...` refer to the research workspace and are kept for provenance.


Each rule is specified so it could be implemented in any decompiler post-processor (Ghidra
script, ClangAST pass, or a source rewriter). The **Class** field separates:

* **S** — purely syntactic (pattern + shape match on pseudo-C text/AST, no types needed);
* **T** — syntactic + local type/range reasoning (needs the small type model or loop-range
  analysis that the tool computes from the same function);
* **M** — model-only (semantic intent / global priors); listed at the end so the boundary of
  what deterministic rules can cover is explicit.

The 15 implemented rules are marked **[impl]** and map 1:1 to methods in
`ghidra_cleanup/rules.py`; fired counts on the sample are in §4.

---

## 1. Implemented rules (deterministic)

### R01 `array-new-guard-removal` — [impl] — Class S

* **Input pattern.** `If` with no `else` whose entire then-branch is
  `__cxa_throw_bad_array_new_length();` plus optional `goto LAB_x;`, and whose condition is an
  overflow check: a comparison against an integer constant ≥ 2^32 (`0xfffffffffffffff < x`,
  `0x1ffffffffffffffe < x`, `x < 0x1fffffffffffffff`) or `(x >> k) == 0` with k ∈ [48,63].
  Follow-up: labels `LAB_x:` that no longer have any remaining `goto`, and `goto L; L:` fall
  through pairs.
* **Preconditions.** Condition matches `_is_overflow_cond`; then-branch contains only the
  throw call / goto / comments; no `else`.
* **Transformation.** Delete the `If`; delete now-unreferenced labels (unwrap their statement);
  drop fall-through gotos.
* **Motivation / evidence.** GCC emits the length overflow check for `new T[n]`
  (`pseudo_O0_main.c` L27–30, L36–39, L47–50) with gotos that jump into the following loop
  body (labels L33, L42, L53). Rosetta drops all three and computes the constants
  (`2^61−2`, `2^60−1`) as "just allocation size checks".
* **Failure modes / FP risks.** Removing it changes behaviour for huge `n` (throws
  `std::bad_array_new_length` instead of an allocation failure/UB). The shape check prevents
  deleting unrelated throwing ifs (unit test covers `if (x < 0) throw`). It does **not**
  handle the O2 inverted form (`if (size < 2^60) { …alloc… } throw;`, `size >> 60 == 0`),
  which would need path restructuring (see §2 D1).

### R02 `temp-copy-propagation` — [impl] — Class S

* **Input pattern.** A Ghidra temporary (`iVar*`, `uVar*`, `lVar*`, `dVar*`, `pvVar*`,
  `piVar*`, `puVar*`, `plVar*`, `pcVar*`, `this`) assigned in a block and read exactly once in
  the immediately following `ExprStmt`; every read of the temp in the function is covered this
  way.
* **Preconditions.** All reads live in single-read `ExprStmt`s following an assignment to the
  temp; the temp is never address-taken, has no initializer, and the RHS does not reference
  the temp. Only Ghidra-named temporaries are folded (not user locals such as `local_48`).
* **Transformation.** Substitute the RHS into the single use and delete the assignment.
  Iterated to a fixpoint (`pvVar3 = operator_new__(0x44); *puVar1 = pvVar3;` then
  `puVar1 = …;`).
* **Motivation / evidence.** Stream temporaries (`piVar2`, `this`, `poVar2`), min/max result
  pointers (`piVar4`) and row-allocation temporaries (`puVar1`, `pvVar3`) in both O0 and the
  synthetic Ghidra outputs exist only because the decompiler names intermediate values.
* **Failure modes.** None observed; the "all uses covered" guard prevents changing evaluation
  order/count for values used in loops or branches. If a temp is written in one branch and
  read in another it is left alone (falls back to R13 renaming).

### R03 `type-and-signature-recovery` — [impl] — Class T

* **Input pattern.**
  (a) Function with return type `undefined8`/`undefined4` whose `return` statements are all
  integer constants (`undefined8 main(void){…return 0;}` → `int main()`); `(void)` parameter
  list → `()`.
  (b) Local declarations with Ghidra pseudo-types.
  (c) Pointer locals assigned `operator_new__(size)` where `size` is `(expr) << k`, `(expr) *
  2^k` (k ≤ 4), or a constant byte count.
* **Preconditions.** (a) all returns are int constants and at least one exists. (c) allocation
  size is one of the recognised linear shapes. Pointer table element type comes from a
  `T **` cast in the function body (`*(undefined4 **)(v + …)` / `*(void **)(v + …)`), default
  `int **`; 4-byte stride defaults to `int *`; constant size `c > 4` and `c % 4 == 0` →
  `int[c/4]`; `c == 4` → scalar `int`.
* **Transformation.** Normalise signature; map Ghidra scalar types (`undefined4→int`,
  `undefined1→char`, `byte→unsigned char`, `ulong→unsigned long`, …); set pointer locals to
  `int *`, `int **`, or the inferred element pointer; rewrite the `Decl` type strings.
  (Every individual change is counted and, for pointer inference, noted.)
* **Motivation / evidence.** C1/C2/C3 in the study: `<< 2` / `<< 3` / `0x44` / `0x11`; Ghidra
  declares the heap objects `void *`. Rosetta's trace: "Each row allocated 0x44 = 68 bytes = 17
  ints".
* **Failure modes / FP risks.** Assumes stride 4 = `int` and stride 8 = pointer-to-int; an
  `array of double` (`<< 3` with `double` loads) would be mis-typed unless the `**` cast
  disagrees (precondition checks casts). Constant-size scalars of 8 bytes are typed `int[2]`
  unless the target's type is known; `new T` vs `new T[n]` is not distinguishable at the call
  site (see R08). No inter-procedural type propagation; function parameters stay untyped (they
  keep their C declaration if a signature was supplied).

### R04 `pointer-arith-to-index` — [impl] — Class T

* **Input pattern.** `*(T *)(addr)` where `addr` linearises to `base + Σ(coef_i · idx_i) +
  const` with a pointer-typed base: variable of pointer type, or a nested table load
  (`*(long *)(tbl + i*8)` = load of an 8-byte pointer element). Also `*(p + i)` where `p` is
  pointer-typed and the addition is already scaled, and `*(row)` on a pointer-typed value.
* **Preconditions.** All non-constant terms have coefficient equal to the element size
  (`elem_size(base_type)`), the constant is divisible by it, and `size(T) == elem_size(base)`
  (so `*(long *)(tbl + i*8)` on an `int **` table is accepted as an 8-byte pointer load, while
  `int` access on `int *` needs stride 4). `void *` bases are not converted.
* **Transformation.** `*(T *)(base + i*4) → base[i]`; nesting composes:
  `*(int *)(*(long *)(tbl + i*8) + k*4)` → `tbl[i][k]`; `**tbl_row` → `tbl[i][0]`; scaled
  pointer arithmetic `p + i` in lvalue position → `p[i]` (also used by R05/R06 argument
  conversion).
* **Motivation / evidence.** C3; 24 rewrites on O0, 88 in the O2 attempt, 10 in s2. Rosetta's
  whole array notation.
* **Failure modes.** Multi-base sums are rejected; a stride mismatch (e.g. `char *` with
  `int *` cast) leaves the expression untouched rather than guessing; untyped bases (e.g.
  O2 `register0x00000020`) are left alone. An optimization level that pre-scales pointer
  arithmetic (`local_18 + local_c` with no `*4`) is handled only for the `+` form.

### R05 `minmax-reference-lowering` — [impl] — Class T

* **Input pattern.** `*(std::min<int>(A, B))` / `*(std::max<int>(A, B))` (after R02 folds the
  result pointer temporary), where the arguments are pointers to `T`:
  `(T *)(addr)`, `&lvalue`, or `ptr + i`. Also `p = std::min<int>(…); *p` is handled by R02
  first.
* **Preconditions.** Both arguments convert to lvalues of the same element type via R04's
  address algebra; exactly two arguments.
* **Transformation.** `std::min(lvalue(A), lvalue(B))` / `std::max(…)` (template args dropped;
  `<algorithm>` added by R15). For tie behaviour: libstdc++ `std::min(a,b)` returns `a` when
  `!(b < a)`, identical to value comparison for lvalues; no side effects in address
  expressions in the patterns seen.
* **Motivation / evidence.** C4; 4 rewrites on O0 (table build ×2, query ×2), 2 on s1
  (`std::min(lo, a[i])`). Rosetta lowers to ternaries and states the header-budget reason in
  its trace; our rule emits `std::min` (closer to the original's `min(...)`) and adds
  `<algorithm>`.
* **Failure modes.** Calls whose arguments are not simple address expressions are left as
  pointer calls (still valid C++ if `<algorithm>` included). If the original code compared
  objects with overloaded `<`, value lowering would change semantics; this rule is therefore
  restricted to scalar integer element types seen via casts/addressing (no struct knowledge).

### R06 `io-idiom-reconstruction` — [impl] — Class T

* **Input pattern.**
  (a) Nested `operator>>`/`operator<<` call chains (`f(g(cin, a), b)`), including free-function
  overloads `std::operator<<`.
  (b) A run of statements reusing a temporary stream variable:
  `v = op(cout, a); v = op(v, b); …; op(v, endl);` (observed in s1/s2 Ghidra output).
  (c) Input target arguments: `&local`, `(T *)(addr)`, `ptr + i`, `*(int **)(…)` → converted
  with `_addr_to_lvalue`.
* **Preconditions.** Chain is rooted at `std::cin`/`std::cout` (casts stripped); for (b) every
  use of the temp in the function is inside the matched run; input targets must convert to
  lvalues; `std::endl<char, std::char_traits<char>>` is normalised to `std::endl`.
* **Transformation.** Single `IoChain` statement: `std::cin >> a >> b;` /
  `std::cout << x << y << std::endl;`. The stream temp becomes dead and is removed by R12.
* **Motivation / evidence.** C8; 4 rewrites in O0 (2 input chains, 2 output chains), 3 in s1,
  3 in s2 (mixed `std::ostream::operator<<` + `std::operator<<` char overloads).
* **Failure modes.** Non-`std` streams (files, custom streams), `getline`, manipulators other
  than `std::endl`, and chains split across branches are not folded. `<<` chains containing
  calls with side effects are preserved in order, so evaluation order is unchanged.

### R07 `null-delete-unwrap` — [impl] — Class S

* **Input pattern.** `if (p != 0) { operator_delete__(p); }` (zero may be `(void *)0x0` or
  `(int *)0x0`, `p` may be `*(void **)(tbl + i*8)` which R04 has already made `tbl[i]`).
* **Preconditions.** Single-statement then-branch which is a delete call (or an already
  converted `Delete`), no `else`, condition is `!=` against a zero constant, and the argument
  equals the tested expression structurally (ignoring casts).
* **Transformation.** Replace the `If` with the delete statement.
* **Motivation / evidence.** C7; 5 rewrites in O0, 1 in s1, 2 in s2. C++ `delete`/`delete[]`
  accepts null, so the check is dead.
* **Failure modes.** Only valid for C++ deallocation or `free`; the rule is restricted to
  `operator_delete__`/`_ZdlPv`/`_ZdaPv`. `if (p == 0) … else { delete p; }` is not matched.
  If the body had extra statements the rule does not fire.

### R08 `allocation-idiom-recovery` — [impl] — Class T

* **Input pattern.** `x = operator_new__(size)` (assignment to a variable or table element),
  and `operator_delete__(expr)` statements.
* **Preconditions.** Size must classify as `(expr) << k` / `(expr) * 2^k` (element size
  1/2/4/8/16) or a constant byte count divisible by 4 (or ≥16 divisible by 8). Element type
  comes from the assignment target's recovered type (`int *` target → `int`, `int **` target →
  `int *`) else from the stride.
* **Transformation.** `new int[expr]`, `new int *[expr]` for tables, `new int[c/4]` for
  constant sizes (`0x44` → `new int[17]`), `new int` for 4 bytes; `operator_delete__(x)` →
  `delete[] x` (or `delete x` for scalar allocations).
* **Motivation / evidence.** C2/C7; 10 rewrites in O0 (3 allocations + row allocs + 6 frees),
  4 in s2 (`new int *[n]`, `new int[3]`, deletes), 2 in s1.
* **Failure modes.** Ghidra resolves both `operator new` and `operator new[]` (and both
  deletes) to the same symbol, so `new[]` vs `new` is inferred: computed size or table-element
  target → array, 4-byte constant → scalar, unknown pointer → `delete[]` (documented
  heuristic; wrong for a scalar `new` from a non-allocation variable). Non-`operator_new__`
  allocators (`malloc`, `calloc`, custom) are left untouched. Unrecognised size shapes are
  counted and reported as skipped.

### R09 `branch-to-select-lowering` — [impl] — Class S

* **Input pattern.** `if (a < b) { b = a; }` and the `<`/`<=`/`>`/`>=` variants where the
  assignment writes one operand of the comparison with the other (the shape `std::min`/`max`
  inline at `-O2` or `-O0` template inlining).
* **Preconditions.** Single-statement then-branch, no `else`, comparison operands and
  assignment target/value structurally equal.
* **Transformation.** `b = std::min(a, b);` (or `std::max`); e.g. O2
  `if (iVar16 <= iVar21) iVar16 = iVar21;` → `iVar16 = std::min(iVar16, iVar21);`.
* **Motivation / evidence.** C12 (O2 inlines min/max); 4 rewrites on O2, 1 on s2
  (`best = std::max(best, row)`).
* **Failure modes.** Ties evaluate to equal values so the lowering is value-exact; if `<` were
  overloaded with side effects it would not be. It does not fuse multi-statement then-branches.

### R10 `masked-shift-cleanup` — [impl] — Class T (range analysis)

* **Input pattern.** `L << (X & 0x1f)` where `X` is `(byte)v`, `(char)v - 1U`,
  `(byte)v - 1`, `(int)(log(…) / 0.693…)`, or a small induction variable.
* **Preconditions (range proof).** Counter/loop ranges are collected only from recognised
  induction loops (`for (v = A; v <= B; v = v + 1)`, `< B` literal, do/while with `v != K` and
  `v = v + 1` in the body) and from variables whose only definitions are `(int)(log(e) /
  0.6931471805599453)` (a length `≤ 2^31` gives `k ∈ [0, 31]`). The stripped count expression
  (including `- 1`) must be provably inside `[0, 31]`. Integer casts are stripped only when
  the proven range fits the cast type. Otherwise the mask is kept and counted as skipped.
* **Transformation.** `1 << ((byte)k & 0x1f)` → `1 << k`; `1 << ((char)k - 1U & 0x1f)` /
  `(byte)k - 1 & 0x1f` → `1 << (k - 1)`; O2 `1 << ((byte)(int)(d / 0.693…) & 0x1f)` →
  `1 << (int)(d / 0.693…)`.
* **Motivation / evidence.** C6; 5 rewrites in O0, 2 in O2 (1 skipped: range not provable —
  `lVar13` loop bound is register-relative), 0 in s1/s2 (no shifts). Rosetta drops the same
  masks; the trace reasons about `k = 1..16`.
* **Failure modes.** For an unprovable variable the masked form stays (safe but less clean).
  The log2 rule assumes a valid positive interval length, matching the source semantics; for
  negative lengths the original shift would be UB in C and masked in the binary (we note this
  assumption in the output report). Signed `v - 1` with `v = 0` would be `-1 & 0x1f = 31`, so
  the range proof requires `lo(v) ≥ 1` for the `-1` form.

### R11 `constant-and-loop-normalization` — [impl] — Class S

* **Input pattern.** `for (v = A; v < 0xK; v = v + 1)`, `x + -1` (parser gives
  `x + Unary('-', 1)`), small hex literals (`0x3c`, `0x11`).
* **Preconditions.** For the `< 0xK` → `<= K−1` rewrite the bound literal must have been
  printed in hex by Ghidra (values ≥ 10) so it matches Rosetta's `k <= 16` style while leaving
  human-style small decimal bounds (`i < 3`) alone. `v = v + 1` / `v = v - 1` update with the
  same variable on both sides.
* **Transformation.** `v = v + 1` → `v++`; `< 0x11` → `<= 16`; `x + -1` → `x - 1`;
  `-1` literal normalisation; hex literals ≤ 0xFFFF → decimal (keeps large address-like
  constants and overflow bounds in hex).
* **Motivation / evidence.** C9/C11; 14 rewrites on O0, 131 on O2 (mostly `+ -1` and decimal
  constants in register arithmetic), 2 in s1, 5 in s2.
* **Failure modes.** Purely value-preserving for integer types; hex decimalisation is
  cosmetic (large constants intentionally excluded). It does not reorder expressions.

### R12 `scope-local-declarations` — [impl] — Class S/T (scope + liveness-lite)

* **Input pattern.** Ghidra's block of top-of-function `Decl`s followed by assignments and
  uses.
* **Preconditions.** Simple scalar/pointer declarations without array dimensions or
  initializers. Placement decisions:
  * dead declarations (no remaining uses, no initializer) are deleted;
  * **For-header split**: all uses of `v` lie inside a set of disjoint `for (v = A; …)` loops
    and every use lies in exactly one such loop (handles `local_1c` reused by six loops);
  * **in-place declare-with-initializer**: in the innermost block containing all uses, the
    first item mentioning `v` is `ExprStmt(v = rhs)` with `v` not in `rhs` → the assignment
    statement itself becomes `T v = rhs;` (preserves evaluation order, including inside loops);
  * **block placement**: otherwise the innermost block containing all uses; inside a loop
    body only if the first use is a direct definition (`std::cin >> v` chain), else fall back
    to function top;
  * collapsed declarations of the same type without initializers are grouped (`int n, q;`).
* **Transformation.** Declarations moved/split as above, in first-use order; dead
  declarations removed.
* **Motivation / evidence.** C9; 16 transformations on O0 (6 For-header splits, 5 in-place
  inits, l/r block placement, grouping; 6 dead temps removed), 9 on s2, 5 on s1.
* **Failure modes.** The containment test is conservative: a variable declared in the
  function and assigned before an `if` stays at top. For-loop placement requires disjoint
  loops with a single owner per use; nested loops reusing the same counter are left at top
  (safe). In-place init conversion is only done when the RHS does not mention the variable, so
  no self-reference semantics change.

### R13 `local-naming-heuristics` — [impl] — Class T + convention heuristics

* **Input pattern.** Declared names matching Ghidra placeholders (`local_<hex>`,
  `iVarN/uVarN/…`, `unaff_*`, `register0x…`, `extraout_*`) or C++ keywords (`this`).
* **Preconditions / role rules (in priority order).**
  1. `std::cin` inputs at loop-depth 0 → `n`, then `q`; inputs inside a loop → `l`, then `r`.
  2. loop induction variable used as a shift count (`1 << k`) → `k`; compared with an `n`-like
     bound (`n` input or `n` parameter) → `i`; with a `q`-like bound → `qi`.
  3. allocation-typed `T *` → `a`; allocation-typed `T **` whose uses flow into
     `std::min` → `mn`, into `std::max` → `mx`, otherwise `t`.
  4. variables whose definitions include `std::min`/`std::max` → `mnv`/`mxv`; log2-only
     definitions → `k`; `log` definitions → `d`.
  5. everything else → `v1, v2, …` in first-use order.
  Collision check is scope-aware (scope tree built from blocks and `for` headers): the same
  name may be reused in disjoint scopes (hence table-loop `k` and query `k`), never in
  ancestor/descendant scopes; non-renamed declared names and keywords are reserved.
* **Transformation.** Rename all declarations and plain identifier references; update the
  type/allocation maps.
* **Motivation / evidence.** C10; 13 renames on O0 reproduce Rosetta's names exactly
  (`n q a mn mx i k qi l r k mnv mxv`); s1 → `n a i mnv mxv`; s2 → `n t i v1 v2 mxv v3`;
  30 on O2 (including register-named variables → `vN`/`aN`/`t`).
* **Failure modes.** The vocabulary (`n/q/l/r/i/k/mn/mx/…`) is a convention matching
  competitive-programming style; for other code it yields readable but generic `vN` names.
  Role detection of min/max tables works when table references appear directly inside min/max
  calls (O0, s1) and degrades to `t` when values are first copied to temporaries (O2). It never
  invents names from semantics like `cow`, `Fmin`, `low`, `high` (model-only, see M1).

### R14 `type-text-normalization` — [impl] — Class S

* **Input pattern.** Remaining Ghidra pseudo-types in `Decl`/`Cast`/return types.
* **Preconditions.** Only a fixed type map (`undefined4→int`, `undefined8→unsigned long`,
  `undefined2→short`, `undefined1→char`, `byte→unsigned char`, `uint`, `ulong`, `ushort`,
  `uchar`); `istream`/`ostream` → `std::istream`/`std::ostream`.
* **Transformation.** Rewrite type names.
* **Motivation / evidence.** C1 (O0 already had none left; 47 rewrites on O2's register code).
* **Failure modes.** `undefined8` → `unsigned long` may still be invalid when the value is
  actually a pointer in a context we could not type (O2 residual); O0 is clean.

### R15 `include-inference` — [impl] — Class S

* **Input pattern.** Use of `std::cin/cout/endl/istream/ostream`, math calls (`log`, `exp`, …),
  `std::min/max`.
* **Preconditions.** Presence in the transformed AST.
* **Transformation.** Qualify `log(...)` → `std::log(...)`; prepend `#include <iostream>`,
  `<cmath>`, `<algorithm>` as needed (deduplicated, fixed order).
* **Motivation / evidence.** C8/C11; 3 includes in O0; 2 in s1/s2 (iostream + algorithm).
* **Failure modes.** Header set is inferred from symbol use only; if the host environment
  already provides headers the list is harmless; no other headers are invented.

### Cross-cutting helper: `R04`/`R05`/`R06` lvalue conversion (`_addr_to_lvalue`) — [impl] — Class T

Converts pointer-typed argument expressions to value/lvalue expressions: `&x → x`,
`(T *)(base + i*E) → base[i]`, `ptr + i → ptr[i]`, and `*(T *)(addr)` already handled by
R04. It is the shared bridge that lets min/max lowering and stream reconstruction consume the
same normalised address form.

---

## 2. Deterministic rules catalogued but **not implemented** (higher complexity)

| ID | Rule | Why deterministic in principle | Why not implemented here |
|---|---|---|---|
| D1 | **O2 inverted overflow-guard unwrap** — `if ((ulong)(long)(x+1) >> 0x3c == 0) { BODY }` / `if (x+1 < 0x1fffffffffffffff) { BODY }` followed by `__cxa_throw_bad_array_new_length(); <restart do-while>` → unwrap `BODY`, delete the throw tail | Shape + constant test recognised (`_is_overflow_cond` already exists) | Needs path/throw-tail restructuring across the `do { … } while(true)` frame-restart wrapper; removing the guard in O2 as-is would leave unreachable-looking throw statements. Not needed for O0. |
| D2 | **BADSPACEBASE / register frame promotion** — `*(T *)((long)register0x00000020 + -0x48)` → named stack variable from `stack_layout`; `unaff_R*` saved-register prelude/epilogue removal; return-address stores `= 0x1011b3` deletion | The stack layout is in the export metadata; offsets are constants | Requires dataflow promotion of ~60 typed slots, aliasing with `register0x00000020` rebasing (`register0x… += -0x58`), and recognising call-setup stores; a decompiler-pass-scale job, not a post-pass. |
| D3 | **Inlined `std::endl` reconstruction** — `std::ostream::operator<<(stream, expr)` then `ctype<char>::_M_widen_init` / `do_widen` / `put(10)` / `flush()` → `<< std::endl` | Symbol pattern (`_M_widen_init`, `ostream::put`, `ostream::flush`) identifies the inlined libstdc++ `endl` | The pseudo-C path contains a real branch with `__throw_bad_cast` and a spurious `__libc_start_main`; matching it safely needs CFG pattern matching. |
| D4 | **`std::min/max` inline branch folding** — `if (a < b) { t = a; }` and multi-statement or temporary forms | Same family as R09 | R09 covers the single-assignment form only; O2's build-loop versions overwrite temporaries loaded from tables, which R04 has not normalised yet. |
| D5 | **do-while/for reconstruction** — `v = A; do { … v = v + 1; } while (v != K)` → `for (v = A; v < K; v++)` and `iVar22 + 1 <= n` loop-bound form | Local counter analysis (R10 already collects these ranges) | Requires CFG/loop normalization to preserve goto targets; deferred to a Ghidra side pass. |
| D6 | **`floor(log(x)/log(2))` / constant-folded `log(2.0)`** — replace `0.6931471805599453` with `std::log(2.0)` or `std::log2(x)`; drop `(int)` where floor is equivalent | Recognised constant table (already used by R10's log2 range rule) | Deliberately left faithful: the binary has no `log(2.0)` call; the original source formula can only be recovered by assuming intent (see M4). |
| D7 | **Fortified/ctype/vector-loop idiom lifting** — `__*_chk` argument strip, `__ctype_b_loc` bitmask → `isdigit`, SIMD-loop scalarisation | Rosetta's system prompt lists these as its own cleanup rules | Outside this sample's scope; each is a separate pattern library. |

---

## 3. Model-only parts (should not be hard-coded as rules)

| ID | Capability | Why a model is needed |
|---|---|---|
| M1 | **True semantic naming** (`cow`, `Fmin/Fmax`, `low/high`, algorithm nouns) | Names are not evidence-bearing; recovering the original author's words is impossible in general and Rosetta's `mn/mx` are themselves a convention. Our R13 only imitates conventional names. |
| M2 | **Algorithm identification & restructuring** — recognising a sparse table, fusing the two row-allocation loops, introducing `step`/`half`/`j` temporaries, choosing ternaries vs `std::min`, choosing `'\n'` vs `std::endl`, choosing `new[]` vs `std::vector` given a header budget | Global semantic intent plus stylistic trade-offs; Rosetta's trace shows the header-budget reasoning ("Available headers only iostream/cmath … I'll use ternaries to be safe"). |
| M3 | **Disambiguation by priors when the pseudo-C looks inconsistent** — Rosetta doubted `1 << k` vs `1 << (k-1)`, re-read the disassembly and the sparse-table prior to resolve it; O2 table min/max roles were resolved by reading the query loop | Requires hypotheses about the program's purpose and cross-checking asm; a rule that guessed would be unsound. |
| M4 | **Formula/intent recovery** — `log(floor(high-low+1.0))/log(2.0)`, `j = r - (1 << k) + 1`, proving `floor` redundant | Source-intent equivalence choices validated only by behaviour testing. |
| M5 | **Observer-behaviour policy** — which compiler guards/leaks to drop, whether to preserve faults on invalid input, how to treat UB | Rosetta is trained with a behaviour reward (fuzz/ASan/UBSan) and the prompt rule "preserve exact observable behavior"; deciding what "observable" means is a policy judgement. |
| M6 | **O2-level control-flow and register reconstruction** — turning `do/while(true)` + `goto` + `unaff_R*` + `register0x…` into structured loops and locals | Large-scale dataflow/structuring with many interacting decisions; Rosetta took 6,144+ thinking tokens and needed budget forcing, and even then made an aliasing slip in its trace. |

---

## 4. Coverage summary (sample O0, `report_O0.json`)

| Rule | Fired | Notes |
|---|---|---|
| R01 guard removal | 6 | 3 guards + 3 labels |
| R02 temp propagation | 12 | `piVar2`, `piVar4`×4, `puVar1`×2, `pvVar3`×2, `this`, `dVar5`, … |
| R03 types/signature | 5 | `main`→`int`, `local_30→int *`, `local_38/40→int **` |
| R04 pointer→index | 24 | all table/array accesses |
| R05 min/max lowering | 4 | build ×2, query ×2 |
| R06 I/O chains | 4 | cin ×2, cout ×2 |
| R07 null-delete unwrap | 5 | `a`, `mn[i]`, `mx[i]`, `mn`, `mx` |
| R08 new/delete idioms | 10 | 3 top allocations + 2 row allocations + 5 deletes |
| R09 branch select | 0 | not present in O0 (fires 4× in O2, 1× in s2) |
| R10 masked shifts | 5 | 5/5 provable ranges |
| R11 constants/loops | 14 | `+ -1`, `k = k + 1`, `< 0x11`, hex→dec |
| R12 scope decls | 16 | 6 For-header splits, 5 in-place inits, block l/r, grouping; 6 dead temps |
| R13 naming | 13 | exact Rosetta names |
| R14 type text | 0 | already clean after R03 |
| R15 includes | 3 | iostream, cmath, algorithm |
| **Total** | **121** | |

On the O2 pseudo-C the same rules fire 269 times (R11 131, R14 47, R13 30, R04 23, R03 15,
R08 10, R09 4, R12 3, R15 3, R10 2, R06 1) but the output is **not** compilable (25 g++
errors) because the O2-only constructs in D1/D2/D3 (register frame, goto/do-while, inlined
endl, inverted guards) remain — consistent with the study's conclusion that O2 needs full
decompiler dataflow or a model.
