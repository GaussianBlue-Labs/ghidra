"""Rule implementations for ghidra_cleanup.

Each rule is a method `_rNN_name` on Cleaner. Rules are deterministic AST
rewrites; each records how many rewrites it performed and any notes/skips.
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import ast_nodes as A
from . import utils as U
from .types import (CType, GHIDRA_TYPE_MAP, base_size, elem_size, format_ctype,
                    is_float_type, is_int_type, parse_ctype, type_size)


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #

_TEMP_NAME_RE = re.compile(
    r"^(?:ii?Var|ui?Var|ll?Var|ulongVar|dVar|fVar|bVar|pvVar|piVar|puVar|plVar|pcVar|ppVar|"
    r"u?longVar|sl?Var|sVar|cVar|auVar|tVar)\d+$"
)


def is_ghidra_temp(name: str) -> bool:
    return bool(_TEMP_NAME_RE.match(name)) or name == "this"


def is_named_call(e, bases: set[str]) -> bool:
    return (isinstance(e, A.Call) and isinstance(e.func, A.Name)
            and e.func.base in bases)


def call_name(e) -> Optional[str]:
    if isinstance(e, A.Call) and isinstance(e.func, A.Name):
        return e.func.base
    return None


def strip_int_casts(e: A.Expr) -> A.Expr:
    while isinstance(e, A.Cast):
        t = parse_ctype(e.type)
        if t.ptr == 0 and is_int_type(t):
            e = e.expr
        else:
            break
    return e


def single_stmt(stmt: A.Stmt) -> Optional[A.Stmt]:
    if isinstance(stmt, A.Block):
        real = [s for s in stmt.items if not isinstance(s, (A.Comment, A.Empty))]
        if len(real) == 1:
            return real[0]
        return None
    return stmt


def contains_call_named(node, name: str) -> bool:
    for e in U.iter_exprs(node):
        if call_name(e) == name:
            return True
    return False


def map_statements(node, fn: Callable[[A.Stmt], Optional[A.Stmt]]):
    """Post-order statement rewrite; fn returns a replacement or None to keep."""
    if node is None:
        return None
    if isinstance(node, A.Block):
        node = A.Block([map_statements(it, fn) for it in node.items])
    elif isinstance(node, A.If):
        node = A.If(node.cond, map_statements(node.then, fn),
                    map_statements(node.other, fn) if node.other is not None else None)
    elif isinstance(node, A.For):
        node = A.For(map_statements(node.init, fn) if node.init is not None else None,
                     node.cond, node.update, map_statements(node.body, fn))
    elif isinstance(node, A.While):
        node = A.While(node.cond, map_statements(node.body, fn))
    elif isinstance(node, A.DoWhile):
        node = A.DoWhile(map_statements(node.body, fn), node.cond)
    elif isinstance(node, A.Label):
        node = A.Label(node.name, map_statements(node.stmt, fn) if node.stmt is not None else None)
    out = fn(node)
    return node if out is None else out


def replace_exprs_in_stmt(node, expr_fn, stmt_fn=None):
    """Rewrite every expression field in a statement tree using expr_fn.

    expr_fn is a full expression rewriter (it is responsible for recursing into
    children of the expressions it receives).  stmt_fn, if given, is called on
    each statement post-order and may return a replacement statement.
    """
    if node is None:
        return None
    if isinstance(node, A.Block):
        out = []
        for it in node.items:
            r = replace_exprs_in_stmt(it, expr_fn, stmt_fn)
            if r is None:
                continue
            out.append(r)
        node = A.Block(out)
    elif isinstance(node, A.Decl):
        for it in node.items:
            if it.init is not None:
                it.init = expr_fn(it.init)
    elif isinstance(node, A.ExprStmt):
        node.expr = expr_fn(node.expr)
    elif isinstance(node, A.If):
        node.cond = expr_fn(node.cond)
        node.then = replace_exprs_in_stmt(node.then, expr_fn, stmt_fn)
        if node.other is not None:
            node.other = replace_exprs_in_stmt(node.other, expr_fn, stmt_fn)
    elif isinstance(node, A.For):
        if node.init is not None:
            node.init = replace_exprs_in_stmt(node.init, expr_fn, stmt_fn)
        if node.cond is not None:
            node.cond = expr_fn(node.cond)
        if node.update is not None:
            node.update = expr_fn(node.update)
        node.body = replace_exprs_in_stmt(node.body, expr_fn, stmt_fn)
    elif isinstance(node, A.While):
        node.cond = expr_fn(node.cond)
        node.body = replace_exprs_in_stmt(node.body, expr_fn, stmt_fn)
    elif isinstance(node, A.DoWhile):
        node.body = replace_exprs_in_stmt(node.body, expr_fn, stmt_fn)
        node.cond = expr_fn(node.cond)
    elif isinstance(node, A.Return):
        if node.expr is not None:
            node.expr = expr_fn(node.expr)
    elif isinstance(node, A.Label):
        if node.stmt is not None:
            node.stmt = replace_exprs_in_stmt(node.stmt, expr_fn, stmt_fn)
    elif isinstance(node, A.Delete):
        node.expr = expr_fn(node.expr)
    elif isinstance(node, A.IoChain):
        node.operands = [expr_fn(o) for o in node.operands]
    if stmt_fn is not None:
        node = stmt_fn(node)
    return node


def is_true_cond(e: A.Expr) -> bool:
    if isinstance(e, A.Name) and not e.scope and e.name in ("true", "1"):
        return True
    if isinstance(e, A.Num) and isinstance(e.value, int) and e.value == 1:
        return True
    return False


def is_false_cond(e: A.Expr) -> bool:
    if isinstance(e, A.Name) and not e.scope and e.name in ("false", "0"):
        return True
    if isinstance(e, A.Num) and isinstance(e.value, int) and e.value == 0:
        return True
    return False


# --------------------------------------------------------------------------- #
# linear address algebra
# --------------------------------------------------------------------------- #

@dataclass
class Lin:
    base: Optional[A.Expr] = None
    terms: list[tuple[int, A.Expr]] = field(default_factory=list)
    const: int = 0


def _combine(a: Lin, b: Lin) -> Optional[Lin]:
    if a.base is not None and b.base is not None:
        return None
    return Lin(a.base if a.base is not None else b.base,
               a.terms + b.terms, a.const + b.const)


class Cleaner:
    def __init__(self, metadata: Optional[dict] = None, options: Optional[dict] = None):
        self.metadata = metadata or {}
        self.options = options or {}
        self.funcs: list[A.FunctionDef] = []
        self.stats: list[dict] = []
        self.envs: dict[str, dict[str, CType]] = {}
        self.allocs: dict[str, dict[str, dict]] = {}
        self.includes: list[str] = []
        self.source = ""

    # ------------------------------------------------------------------ #
    # driver
    # ------------------------------------------------------------------ #
    def run(self, src: str) -> str:
        from .parser import parse
        from .emitter import render

        self.source = src
        self.funcs = parse(src)
        self._reset_per_run_state()
        self._execute([
            ("R16", "frame-promotion", self._r16_frame_promotion),
            ("R17", "inverted-guard-unwrap", self._r17_inverted_guard_unwrap),
            ("R18", "control-flow-structuring", self._r18_control_flow_structuring),
            ("R19", "inlined-endl-recovery", self._r19_inlined_endl_recovery),
            ("R01", "array-new-guard-removal", self._r01_array_new_guard_removal),
            ("R02", "temp-copy-propagation", self._r02_temp_copy_propagation),
            ("R03", "type-and-signature-recovery", self._r03_type_and_signature_recovery),
            ("R20", "loop-induction-offset-normalization", self._r20_loop_induction_offset_normalization),
            ("R21", "dataflow-type-recovery", self._r21_dataflow_type_recovery),
            ("R04", "pointer-arith-to-index", self._r04_pointer_arith_to_index),
            ("R05", "minmax-reference-lowering", self._r05_minmax_reference_lowering),
            ("R06", "io-idiom-reconstruction", self._r06_io_idiom_reconstruction),
            ("R07", "null-delete-unwrap", self._r07_null_delete_unwrap),
            ("R08", "allocation-idiom-recovery", self._r08_allocation_idiom_recovery),
            ("R09", "branch-to-select-lowering", self._r09_branch_to_select_lowering),
            ("R10", "masked-shift-cleanup", self._r10_masked_shift_cleanup),
            ("R11", "constant-and-loop-normalization", self._r11_constant_and_loop_normalization),
            ("R12", "scope-local-declarations", self._r12_scope_local_declarations),
            ("R13", "local-naming-heuristics", self._r13_local_naming_heuristics),
            ("R14", "type-text-normalization", self._r14_type_text_normalization),
            ("R15", "include-inference", self._r15_include_inference),
        ])
        return render(self.funcs, self.includes)

    def _reset_per_run_state(self) -> None:
        self.stats = []
        self.envs = {}
        self.allocs = {}
        self.includes = []

    def _execute(self, rules) -> None:
        for rid, name, fn in rules:
            fired, notes = fn()
            self.stats.append({"id": rid, "name": name, "fired": fired, "notes": notes})

    # ================================================================== #
    # shared: BADSPACEBASE frame helpers
    # ================================================================== #
    _FRAME_REG_RE = re.compile(r"^register0x[0-9a-fA-F]+$")

    @staticmethod
    def _frame_addr_offset(e: A.Expr, reg: str) -> Optional[int]:
        """Return the constant byte offset if e is `(long)reg` or `reg +/- const`."""
        if isinstance(e, A.Cast):
            return Cleaner._frame_addr_offset(e.expr, reg)
        if isinstance(e, A.Name) and not e.scope and e.name == reg:
            return 0
        if isinstance(e, A.Binary) and e.op in ("+", "-"):
            loff = Cleaner._frame_addr_offset(e.left, reg)
            c = U.is_int_const(e.right)
            if loff is not None and c is not None:
                return loff + c if e.op == "+" else loff - c
        return None

    def _is_frame_base_part(self, e: A.Cast, reg: str) -> bool:
        """True for `(long)reg` (integral cast of the bare frame base) and for
        the BADSPACEBASE* rebase cast; neither is a stack-slot access."""
        ct = parse_ctype(e.type)
        if ct.base == "BADSPACEBASE":
            return True
        if ct.ptr == 0 and isinstance(e.expr, A.Name) and e.expr.name == reg:
            return True
        return False

    @staticmethod
    def _frame_access_width(type_text: str) -> Optional[int]:
        ct = parse_ctype(type_text)
        if ct.ptr >= 1:
            return type_size(ct.deref())
        return type_size(ct)

    def _parse_stack_layout(self) -> dict[int, dict]:
        out: dict[int, dict] = {}
        sl = self.metadata.get("stack_layout") if isinstance(self.metadata, dict) else None
        if not sl:
            return out
        for line in sl:
            if not isinstance(line, str):
                continue
            m = re.match(r"^\s*(-?(?:0x[0-9a-fA-F]+|\d+))\s+\((\d+)B\)\s+(.+?)\s+(\w+)\s*$", line)
            if not m:
                continue
            off = int(m.group(1), 0)
            out[off] = {"name": m.group(4), "size": int(m.group(2)), "type": m.group(3).strip()}
        return out

    # ================================================================== #
    # R16 frame-promotion (BADSPACEBASE / register frame -> locals)
    # ================================================================== #
    def _r16_frame_promotion(self):
        """Promote `*(T *)((long)register0x... + K)` to stack locals.

        Uses `stack_layout` metadata when available (offset -> declared slot
        name/size/type); otherwise derives slots from the access pattern.
        Stores into frame offsets that are only ever written (saved-register
        spills, call-site return-address markers) are deleted.  Any frame
        offset that is read but not described by the layout is left untouched
        and reported."""
        fired = 0
        notes: list[str] = []
        layout = self._parse_stack_layout()
        for fn in self.funcs:
            regs = {e.name for e in U.iter_exprs(fn.body)
                    if isinstance(e, A.Name) and not e.scope and self._FRAME_REG_RE.match(e.name)}
            if not regs:
                continue
            if len(regs) > 1:
                notes.append(f"{fn.name}: multiple frame registers {sorted(regs)}; R16 skipped")
                continue
            reg = next(iter(regs))

            stores: dict[int, list] = {}
            read_offsets: set[int] = set()
            used_types: dict[int, list[str]] = {}
            store_unary_ids: set[int] = set()
            store_cast_ids: set[int] = set()
            for s in U.iter_stmts(fn):
                if isinstance(s, A.ExprStmt) and isinstance(s.expr, A.Assign) and s.expr.op == "=":
                    t = s.expr.target
                    if isinstance(t, A.Unary) and t.op == "*" and isinstance(t.operand, A.Cast):
                        off = self._frame_addr_offset(t.operand.expr, reg)
                        if off is not None:
                            stores.setdefault(off, []).append(s)
                            store_unary_ids.add(id(t))
                            store_cast_ids.add(id(t.operand))
                            used_types.setdefault(off, []).append(t.operand.type)
            for e in U.iter_exprs(fn.body):
                if isinstance(e, A.Unary) and e.op == "*" and isinstance(e.operand, A.Cast):
                    off = self._frame_addr_offset(e.operand.expr, reg)
                    if off is not None:
                        used_types.setdefault(off, []).append(e.operand.type)
                        if id(e) not in store_unary_ids:
                            read_offsets.add(off)
                elif isinstance(e, A.Cast) and id(e) not in store_cast_ids:
                    if self._is_frame_base_part(e, reg):
                        continue
                    off = self._frame_addr_offset(e.expr, reg)
                    if off is not None:
                        used_types.setdefault(off, []).append(e.type)
                        read_offsets.add(off)

            all_offsets = set(stores) | read_offsets
            slots: dict[int, dict] = {}
            bookkeeping: set[int] = set()
            unsupported: set[int] = set()
            if layout:
                for off in sorted(all_offsets):
                    if off in layout:
                        slots[off] = dict(layout[off])
                    elif off in read_offsets:
                        unsupported.add(off)
                        notes.append(f"{fn.name}: frame offset {off:+#x} read but absent from stack_layout; left unchanged")
                    else:
                        bookkeeping.add(off)
            else:
                for off in sorted(all_offsets):
                    if off in read_offsets:
                        sizes = [self._frame_access_width(t) for t in used_types.get(off, [])]
                        sizes = [x for x in sizes if x]
                        size = max(sizes) if sizes else 4
                        ttext = {1: "undefined1", 2: "undefined2", 4: "undefined4",
                                 8: "undefined8"}.get(size, "undefined8")
                        slots[off] = {"name": f"local_{abs(off):x}", "size": size, "type": ttext}
                    else:
                        bookkeeping.add(off)

            if not slots and not bookkeeping:
                continue

            def rw_expr(e):
                nonlocal fired
                if isinstance(e, A.Unary) and e.op == "*" and isinstance(e.operand, A.Cast):
                    off = self._frame_addr_offset(e.operand.expr, reg)
                    if off is not None:
                        if off in slots:
                            fired += 1
                            return A.Name([], slots[off]["name"])
                        return e
                if isinstance(e, A.Cast):
                    if self._is_frame_base_part(e, reg):
                        return e
                    off = self._frame_addr_offset(e.expr, reg)
                    if off is not None:
                        if off in slots:
                            fired += 1
                            return A.Unary("&", A.Name([], slots[off]["name"]))
                        return e
                children = [rw_expr(c) for c in U.expr_children(e)]
                return U.rebuild_expr(e, children)

            def stmt_fn(s):
                nonlocal fired
                if isinstance(s, A.ExprStmt) and isinstance(s.expr, A.Assign) and s.expr.op == "=":
                    t = s.expr.target
                    if isinstance(t, A.Name) and not t.scope and t.name == reg:
                        return s
                    if isinstance(t, A.Unary) and t.op == "*" and isinstance(t.operand, A.Cast):
                        off = self._frame_addr_offset(t.operand.expr, reg)
                        if off is not None and off in bookkeeping:
                            fired += 1
                            return None
                return s

            fn.body = replace_exprs_in_stmt(fn.body, rw_expr, stmt_fn)

            # declare the promoted stack slots (grouped by declared type)
            if slots:
                decl_items = [(slots[off]["name"], self._normalize_type_text(slots[off]["type"]))
                              for off in sorted(slots)]
                decls = self._group_decls(decl_items)
                items = fn.body.items
                idx = 0
                while idx < len(items) and isinstance(items[idx], A.Decl):
                    idx += 1
                fn.body = A.Block(items[:idx] + decls + items[idx:])
                notes.append(f"{fn.name}: promoted {len(slots)} stack slot(s) via "
                             + ("stack_layout" if layout else "access inference")
                             + f" ({', '.join(n for n, _ in decl_items)})")
            if bookkeeping:
                notes.append(f"{fn.name}: removed bookkeeping frame store(s) "
                             f"at offsets {', '.join(f'{o:+#x}' for o in sorted(bookkeeping))}")
        return fired, notes

    # ================================================================== #
    # R17 inverted-overflow-guard-unwrap
    # ================================================================== #
    @staticmethod
    def _is_throw_stmt(s: A.Stmt) -> bool:
        return (isinstance(s, A.ExprStmt)
                and is_named_call(s.expr, {"__cxa_throw_bad_array_new_length", "__cxa_throw",
                                           "__throw_length_error"}))

    def _is_size_ok_cond(self, cond: A.Expr) -> bool:
        """Positive (non-overflow) array-new length check."""
        if not isinstance(cond, A.Binary):
            return False
        if cond.op in ("<", "<="):
            c = U.is_int_const(cond.right)
            if c is not None and c >= (1 << 32):
                return True
        if cond.op in (">", ">="):
            c = U.is_int_const(cond.left)
            if c is not None and c >= (1 << 32):
                return True
        if cond.op == "==":
            for side in (cond.left, cond.right):
                s = strip_int_casts(side)
                if isinstance(s, A.Binary) and s.op == ">>":
                    k = U.is_int_const(s.right)
                    if k is not None and 48 <= k <= 63:
                        return True
                if U.is_zero_expr(s):
                    other = cond.left if side is cond.right else cond.right
                    other = strip_int_casts(other)
                    if isinstance(other, A.Binary) and other.op == ">>":
                        k = U.is_int_const(other.right)
                        if k is not None and 48 <= k <= 63:
                            return True
        return False

    def _is_frame_rebase_stmt(self, s: A.Stmt) -> bool:
        return (isinstance(s, A.ExprStmt) and isinstance(s.expr, A.Assign)
                and s.expr.op == "=" and isinstance(s.expr.target, A.Name)
                and not s.expr.target.scope
                and bool(self._FRAME_REG_RE.match(s.expr.target.name)))

    @staticmethod
    def _ends_unconditional(stmt: A.Stmt) -> bool:
        if isinstance(stmt, A.Goto) or isinstance(stmt, A.Return):
            return True
        if isinstance(stmt, A.Block):
            for it in reversed(stmt.items):
                if isinstance(it, (A.Empty, A.Comment)):
                    continue
                return Cleaner._ends_unconditional(it)
            return False
        if isinstance(stmt, A.Label):
            return stmt.stmt is not None and Cleaner._ends_unconditional(stmt.stmt)
        return False

    def _r17_inverted_guard_unwrap(self):
        """Unwrap inverted overflow guards inside the do { ... throw ... } while(1)
        frame wrapper and drop the throw tail + wrapper."""
        fired = 0
        notes: list[str] = []
        for fn in self.funcs:
            items = fn.body.items
            # locate a top-level `do { ... } while (true)` wrapper
            idx = None
            for i, it in enumerate(items):
                if isinstance(it, A.DoWhile) and is_true_cond(it.cond):
                    idx = i
                    break
            if idx is None:
                continue
            wrapper = items[idx]
            body = wrapper.body
            work = list(body.items) if isinstance(body, A.Block) else [body]

            # 1) strip trailing throw tail: throw call, frame rebase assignment
            k = len(work)
            has_throw = False
            while k > 0:
                it = work[k - 1]
                if isinstance(it, (A.Empty, A.Comment)):
                    k -= 1
                    continue
                if self._is_throw_stmt(it):
                    has_throw = True
                    k -= 1
                    continue
                if self._is_frame_rebase_stmt(it):
                    k -= 1
                    continue
                break
            if not has_throw:
                continue
            work = work[:k]

            # 2) unwrap trailing positive-size `if (ok) { ... }` guards
            unwrapped = 0
            while work:
                last = work[-1]
                if isinstance(last, (A.Empty, A.Comment)):
                    work.pop()
                    continue
                if (isinstance(last, A.If) and last.other is None
                        and self._is_size_ok_cond(last.cond)):
                    work.pop()
                    then = last.then
                    if isinstance(then, A.Block):
                        work.extend(then.items)
                    else:
                        work.append(then)
                    unwrapped += 1
                    continue
                break

            # 3) wrapper can only be dropped when the unwrapped body exits
            #    unconditionally (otherwise the while(true) loop becomes live)
            probe = A.Block(work)
            if not work or not self._ends_unconditional(work[-1]):
                notes.append(f"{fn.name}: inverted guard wrapper found but unwrapped body "
                             "does not end in goto/return; left unchanged (unsupported)")
                continue
            new_items = items[:idx] + work + items[idx + 1:]
            fn.body = A.Block(new_items)
            fired += 1 + unwrapped
            notes.append(f"{fn.name}: removed throw tail and unwrapped {unwrapped} "
                         "inverted overflow guard(s)")
        return fired, notes

    # ================================================================== #
    # shared: conservative read-before-write liveness
    # ================================================================== #
    @staticmethod
    def _live_scan_expr(e: A.Expr, v: str, defined: bool) -> tuple[bool, bool]:
        """Scan an expression statement for reads of v before a write of v."""
        if isinstance(e, A.Assign) and isinstance(e.target, A.Name) and not e.target.scope:
            x = e.target.name
            live = (not defined) and (v in U.used_names(e.value))
            if e.op != "=":
                live = live or ((not defined) and x == v)
            d = True if x == v else defined
            return live, d
        if isinstance(e, (A.Unary, A.Postfix)) and e.op in ("++", "--"):
            n = U.simple_ident(e.operand)
            live = (not defined) and (v in U.used_names(e))
            d = True if n == v else defined
            return live, d
        live = (not defined) and (v in U.used_names(e))
        return live, defined

    @staticmethod
    def _live_scan_stmt(s: A.Stmt, v: str, defined: bool) -> tuple[bool, bool]:
        if s is None or isinstance(s, (A.Empty, A.Comment, A.Goto, A.Break, A.Continue, A.InitList)):
            return False, defined
        if isinstance(s, A.Block):
            live = False
            d = defined
            for it in s.items:
                l2, d = Cleaner._live_scan_stmt(it, v, d)
                live = live or l2
            return live, d
        if isinstance(s, A.Decl):
            live = False
            d = defined
            for it in s.items:
                if it.init is not None:
                    if (not d) and v in U.used_names(it.init):
                        live = True
                    if it.name == v:
                        d = True
            return live, d
        if isinstance(s, A.ExprStmt):
            return Cleaner._live_scan_expr(s.expr, v, defined)
        if isinstance(s, A.If):
            live = (not defined) and (v in U.used_names(s.cond))
            l1, d1 = Cleaner._live_scan_stmt(s.then, v, defined)
            if s.other is not None:
                l2, d2 = Cleaner._live_scan_stmt(s.other, v, defined)
            else:
                l2, d2 = False, defined
            return live or l1 or l2, (d1 and d2)
        if isinstance(s, A.For):
            live = False
            d = defined
            if s.init is not None:
                l0, d = Cleaner._live_scan_stmt(s.init, v, d)
                live = live or l0
            if s.cond is not None and (not d) and v in U.used_names(s.cond):
                live = True
            lb, db = Cleaner._live_scan_stmt(s.body, v, d)
            live = live or lb
            if s.update is not None and (not db) and v in U.used_names(s.update):
                live = True
            return live, d
        if isinstance(s, A.While):
            live = False
            if (not defined) and v in U.used_names(s.cond):
                live = True
            lb, _db = Cleaner._live_scan_stmt(s.body, v, defined)
            return live or lb, defined
        if isinstance(s, A.DoWhile):
            lb, db = Cleaner._live_scan_stmt(s.body, v, defined)
            live = lb or ((not db) and v in U.used_names(s.cond))
            return live, db
        if isinstance(s, A.Label):
            return Cleaner._live_scan_stmt(s.stmt, v, defined) if s.stmt is not None else (False, defined)
        if isinstance(s, A.Return):
            live = s.expr is not None and (not defined) and v in U.used_names(s.expr)
            return live, defined
        if isinstance(s, A.Delete):
            return (not defined) and v in U.used_names(s.expr), defined
        if isinstance(s, A.IoChain):
            live = (not defined) and any(v in U.used_names(o) for o in s.operands)
            return live, defined
        return False, defined

    @staticmethod
    def _live_scan_list(stmts, v: str, defined: bool) -> tuple[bool, bool]:
        live = False
        d = defined
        for st in stmts:
            l2, d = Cleaner._live_scan_stmt(st, v, d)
            live = live or l2
        return live, d

    @staticmethod
    def _find_following_lists(node, target_id: int, acc: list) -> bool:
        if node is None:
            return False
        if isinstance(node, A.Block):
            for i, it in enumerate(node.items):
                if id(it) == target_id:
                    acc.append(node.items[i + 1:])
                    return True
                if Cleaner._find_following_lists(it, target_id, acc):
                    acc.append(node.items[i + 1:])
                    return True
            return False
        if isinstance(node, A.If):
            if Cleaner._find_following_lists(node.then, target_id, acc):
                return True
            if node.other is not None and Cleaner._find_following_lists(node.other, target_id, acc):
                return True
            return False
        if isinstance(node, A.For):
            if node.init is not None and Cleaner._find_following_lists(node.init, target_id, acc):
                return True
            return Cleaner._find_following_lists(node.body, target_id, acc)
        if isinstance(node, A.While):
            return Cleaner._find_following_lists(node.body, target_id, acc)
        if isinstance(node, A.DoWhile):
            return Cleaner._find_following_lists(node.body, target_id, acc)
        if isinstance(node, A.Label):
            return node.stmt is not None and Cleaner._find_following_lists(node.stmt, target_id, acc)
        return False

    @staticmethod
    def _dead_after(fn: A.FunctionDef, target: A.Stmt, v: str) -> bool:
        """True when v is not read before being redefined on any path after target."""
        lists: list = []
        if not Cleaner._find_following_lists(fn.body, id(target), lists):
            return False
        defined = False
        for lst in lists:
            live, defined = Cleaner._live_scan_list(lst, v, defined)
            if live:
                return False
        return True

    # ================================================================== #
    # R18 control-flow-structuring
    # ================================================================== #
    @staticmethod
    def _is_counter_update(st: A.Stmt) -> Optional[tuple[str, int]]:
        """Recognise `v = v + c` / `v += c` / `v++` → (v, c)."""
        if isinstance(st, A.ExprStmt):
            e = st.expr
            if isinstance(e, A.Assign) and isinstance(e.target, A.Name) and not e.target.scope:
                v = e.target.name
                if e.op == "+=":
                    c = U.is_int_const(e.value)
                    return (v, c) if c is not None else None
                if e.op == "=" and isinstance(e.value, A.Binary) and e.value.op == "+":
                    if U.simple_ident(e.value.left) == v:
                        c = U.is_int_const(e.value.right)
                        return (v, c) if c is not None else None
                    if U.simple_ident(e.value.right) == v:
                        c = U.is_int_const(e.value.left)
                        return (v, c) if c is not None else None
            if isinstance(e, A.Postfix) and e.op in ("++", "--"):
                v = U.simple_ident(e.operand)
                if v is not None:
                    return (v, 1 if e.op == "++" else -1)
            if isinstance(e, A.Unary) and e.op in ("++", "--"):
                v = U.simple_ident(e.operand)
                if v is not None:
                    return (v, 1 if e.op == "++" else -1)
        return None

    def _r18_try_stub(self, fn: A.FunctionDef, loop: A.DoWhile) -> Optional[A.Stmt]:
        cond = loop.cond
        if not (isinstance(cond, A.Binary) and cond.op == "!="):
            return None
        c = U.simple_ident(cond.left)
        K = U.is_int_const(cond.right)
        if c is None or K is None:
            c = U.simple_ident(cond.right)
            K = U.is_int_const(cond.left)
        if c is None or K is None:
            return None
        body_items = loop.body.items if isinstance(loop.body, A.Block) else [loop.body]
        real = [s for s in body_items if not isinstance(s, (A.Empty, A.Comment))]
        goto_if = None
        updates: dict[str, int] = {}
        for s in real:
            if isinstance(s, A.If) and s.other is None:
                inner = single_stmt(s.then)
                if isinstance(inner, A.Goto) and goto_if is None:
                    goto_if = (s, inner.label)
                    continue
                return None
            u = self._is_counter_update(s)
            if u is None:
                return None
            v, dv = u
            if v in updates:
                return None
            updates[v] = dv
        if goto_if is None or not updates:
            return None
        if c not in updates or updates[c] != 1:
            return None
        if_upd_names = set(updates)
        if if_upd_names & U.used_names(goto_if[0].cond):
            return None
        # every variable updated by the stub must be dead after it
        if not all(self._dead_after(fn, loop, v) for v in if_upd_names):
            return None
        return goto_if[0]

    def _r18_rewrite_stubs(self, fn: A.FunctionDef) -> int:
        fired = 0

        def visit(node):
            nonlocal fired
            if node is None:
                return None
            if isinstance(node, A.Block):
                items = []
                for it in node.items:
                    r = visit(it)
                    if r is None:
                        continue
                    items.append(r)
                return A.Block(items)
            if isinstance(node, A.DoWhile):
                r = self._r18_try_stub(fn, node)
                if r is not None:
                    fired += 1
                    return r
                return A.DoWhile(visit(node.body), node.cond)
            if isinstance(node, A.If):
                return A.If(node.cond, visit(node.then),
                            visit(node.other) if node.other is not None else None)
            if isinstance(node, A.For):
                return A.For(node.init, node.cond, node.update, visit(node.body))
            if isinstance(node, A.While):
                return A.While(node.cond, visit(node.body))
            if isinstance(node, A.Label):
                return A.Label(node.name, visit(node.stmt) if node.stmt is not None else None)
            return node

        fn.body = visit(fn.body)
        return fired

    def _r18_segments(self, items):
        segs = []
        cur = None
        for it in items:
            if isinstance(it, A.Label):
                cur = {"label": it.name, "raw": [it], "body": []}
                if it.stmt is not None and not isinstance(it.stmt, (A.Empty, A.Comment)):
                    cur["body"].append(it.stmt)
                segs.append(cur)
            else:
                if cur is None:
                    cur = {"label": None, "raw": [], "body": []}
                    segs.append(cur)
                cur["raw"].append(it)
                if not isinstance(it, (A.Empty, A.Comment)):
                    cur["body"].append(it)
        return segs

    @staticmethod
    def _replace_goto_with_body(node, g: A.Goto, body: list):
        """Return (new_node, changed); unchanged nodes keep their identity."""
        if node is g:
            return A.Block(list(body)), True
        if isinstance(node, A.Block):
            out = []
            changed = False
            for it in node.items:
                if it is g:
                    out.extend(body)
                    changed = True
                else:
                    r, c = Cleaner._replace_goto_with_body(it, g, body)
                    out.append(r)
                    changed = changed or c
            return (A.Block(out), True) if changed else (node, False)
        if isinstance(node, A.If):
            t, ct = Cleaner._replace_goto_with_body(node.then, g, body)
            if node.other is not None:
                o, co = Cleaner._replace_goto_with_body(node.other, g, body)
            else:
                o, co = None, False
            if ct or co:
                return A.If(node.cond, t, o if node.other is not None else None), True
            return node, False
        if isinstance(node, A.For):
            r, c = Cleaner._replace_goto_with_body(node.body, g, body)
            if c:
                return A.For(node.init, node.cond, node.update, r), True
            return node, False
        if isinstance(node, A.While):
            r, c = Cleaner._replace_goto_with_body(node.body, g, body)
            if c:
                return A.While(node.cond, r), True
            return node, False
        if isinstance(node, A.DoWhile):
            r, c = Cleaner._replace_goto_with_body(node.body, g, body)
            if c:
                return A.DoWhile(r, node.cond), True
            return node, False
        if isinstance(node, A.Label):
            if node.stmt is None:
                return node, False
            r, c = Cleaner._replace_goto_with_body(node.stmt, g, body)
            if c:
                return A.Label(node.name, r), True
            return node, False
        return node, False

    def _r18_inline_one(self, fn: A.FunctionDef) -> bool:
        items = fn.body.items
        segs = self._r18_segments(items)
        if len(segs) <= 1:
            return False
        refs: dict[str, list] = {}
        for s in U.iter_stmts(fn):
            if isinstance(s, A.Goto):
                refs.setdefault(s.label, []).append(s)
        seg_ft = []
        for si, seg in enumerate(segs):
            if si == 0:
                seg_ft.append(True)
            else:
                prev_last = segs[si - 1]["body"][-1] if segs[si - 1]["body"] else None
                seg_ft.append(not (prev_last is not None and self._ends_unconditional(prev_last)))
        for si, seg in enumerate(segs):
            L = seg["label"]
            if L is None or seg_ft[si]:
                continue
            ref = refs.get(L, [])
            if len(ref) != 1:
                continue
            g = ref[0]
            body_nodes = seg["body"]
            if any(s is g for st in body_nodes for s in U.iter_stmts(st)):
                continue
            remove_ids = {id(x) for x in seg["raw"]}
            new_items = []
            changed = False
            for it in fn.body.items:
                if id(it) in remove_ids:
                    continue
                if it is g:
                    new_items.extend(body_nodes)
                    changed = True
                    continue
                r, c = self._replace_goto_with_body(it, g, body_nodes)
                new_items.append(r)
                changed = changed or c
            if not changed:
                continue
            fn.body = A.Block(new_items)
            return True
        return False

    def _strip_trailing_goto_to(self, stmt: A.Stmt, label: str):
        if stmt is None:
            return None, False
        if isinstance(stmt, A.Goto) and stmt.label == label:
            return None, True
        if isinstance(stmt, A.Block):
            items = list(stmt.items)
            k = len(items) - 1
            while k >= 0 and isinstance(items[k], (A.Empty, A.Comment)):
                k -= 1
            if k < 0:
                return stmt, False
            new, stripped = self._strip_trailing_goto_to(items[k], label)
            if not stripped:
                return stmt, False
            if new is None:
                del items[k]
            else:
                items[k] = new
            return A.Block(items), True
        if isinstance(stmt, A.If):
            t_new, t_st = self._strip_trailing_goto_to(stmt.then, label)
            o_new, o_st = (None, False)
            if stmt.other is not None:
                o_new, o_st = self._strip_trailing_goto_to(stmt.other, label)
            if not (t_st or o_st):
                return stmt, False
            return A.If(stmt.cond, t_new if t_st else stmt.then,
                        (o_new if o_st else stmt.other) if stmt.other is not None else None), True
        if isinstance(stmt, A.Label):
            if stmt.stmt is None:
                return stmt, False
            new, stripped = self._strip_trailing_goto_to(stmt.stmt, label)
            if not stripped:
                return stmt, False
            return A.Label(stmt.name, new), True
        return stmt, False

    def _r18_strip_trailing_gotos(self, fn: A.FunctionDef) -> int:
        count = 0

        def visit(node):
            nonlocal count
            if node is None:
                return None
            if isinstance(node, A.Block):
                items = [visit(it) for it in node.items]
                out = []
                i = 0
                while i < len(items):
                    it = items[i]
                    if i + 1 < len(items) and isinstance(items[i + 1], A.Label):
                        new, stripped = self._strip_trailing_goto_to(it, items[i + 1].name)
                        if stripped:
                            count += 1
                            if new is not None:
                                out.append(new)
                            i += 1
                            continue
                    out.append(it)
                    i += 1
                return A.Block(out)
            if isinstance(node, A.If):
                return A.If(node.cond, visit(node.then),
                            visit(node.other) if node.other is not None else None)
            if isinstance(node, A.For):
                return A.For(visit(node.init) if node.init is not None else None,
                             node.cond, node.update, visit(node.body))
            if isinstance(node, A.While):
                return A.While(node.cond, visit(node.body))
            if isinstance(node, A.DoWhile):
                return A.DoWhile(visit(node.body), node.cond)
            if isinstance(node, A.Label):
                return A.Label(node.name, visit(node.stmt) if node.stmt is not None else None)
            return node

        fn.body = visit(fn.body)
        return count

    def _r18_unwrap_dead_labels(self, fn: A.FunctionDef) -> int:
        targets = {s.label for s in U.iter_stmts(fn) if isinstance(s, A.Goto)}
        count = 0

        def visit(node):
            nonlocal count
            if node is None:
                return None
            if isinstance(node, A.Block):
                out = []
                for it in node.items:
                    if isinstance(it, A.Label) and it.name not in targets:
                        count += 1
                        if it.stmt is not None and not isinstance(it.stmt, A.Empty):
                            r = visit(it.stmt)
                            if isinstance(r, A.Block):
                                out.extend(r.items)
                            elif r is not None:
                                out.append(r)
                        continue
                    out.append(visit(it))
                return A.Block(out)
            if isinstance(node, A.Label):
                if node.name not in targets:
                    count += 1
                    r = visit(node.stmt) if node.stmt is not None else None
                    return r if r is not None else A.Empty()
                return A.Label(node.name, visit(node.stmt) if node.stmt is not None else None)
            if isinstance(node, A.If):
                return A.If(node.cond, visit(node.then),
                            visit(node.other) if node.other is not None else None)
            if isinstance(node, A.For):
                return A.For(visit(node.init) if node.init is not None else None,
                             node.cond, node.update, visit(node.body))
            if isinstance(node, A.While):
                return A.While(node.cond, visit(node.body))
            if isinstance(node, A.DoWhile):
                return A.DoWhile(visit(node.body), node.cond)
            return node

        fn.body = visit(fn.body)
        return count

    def _r18_control_flow_structuring(self):
        fired = 0
        notes: list[str] = []
        for fn in self.funcs:
            stubs = self._r18_rewrite_stubs(fn)
            if stubs:
                fired += stubs
                notes.append(f"{fn.name}: replaced {stubs} dead counter-stub goto loop(s) with `if (cond) goto L`")
            for _ in range(40):
                if self._r18_inline_one(fn):
                    fired += 1
                    continue
                c = self._r18_strip_trailing_gotos(fn)
                if c:
                    fired += c
                    continue
                c = self._r18_unwrap_dead_labels(fn)
                if c:
                    fired += c
                    continue
                break
            n_goto = sum(1 for s in U.iter_stmts(fn) if isinstance(s, A.Goto))
            if n_goto:
                notes.append(f"{fn.name}: {n_goto} goto(s) remain after structuring (not reducible)")
        return fired, notes

    # ================================================================== #
    # R19 inlined-std-endl-recovery
    # ================================================================== #
    @staticmethod
    def _unwrap_casts(e: A.Expr) -> A.Expr:
        while isinstance(e, A.Cast):
            e = e.expr
        return e

    def _is_ostream_cout(self, e: A.Expr) -> bool:
        e = self._unwrap_casts(e)
        return isinstance(e, A.Name) and e.scope == ["std"] and e.name == "cout"

    @staticmethod
    def _count_name_nodes(stmts, name: str) -> int:
        n = 0
        for st in stmts:
            for e in U.iter_exprs(st):
                if isinstance(e, A.Name) and not e.scope and e.name == name:
                    n += 1
        return n

    def _r19_match_endl(self, items, i, fn):
        it = items[i]
        if not (isinstance(it, A.ExprStmt) and isinstance(it.expr, A.Assign)
                and it.expr.op == "="):
            return None
        v = U.simple_ident(it.expr.target)
        if v is None:
            return None
        call = self._unwrap_casts(it.expr.value)
        if not (isinstance(call, A.Call) and isinstance(call.func, A.Name)
                and call.func.base == "std::ostream::operator<<" and len(call.args) == 2):
            return None
        if not self._is_ostream_cout(call.args[0]):
            return None
        expr = call.args[1]

        def next_nonempty(j):
            while j < len(items) and isinstance(items[j], (A.Empty, A.Comment)):
                j += 1
            return j

        j1 = next_nonempty(i + 1)
        if j1 >= len(items):
            return None
        s1 = items[j1]
        if not (isinstance(s1, A.ExprStmt) and isinstance(s1.expr, A.Assign)
                and s1.expr.op == "="):
            return None
        facet = U.simple_ident(s1.expr.target)
        if facet is None or facet == v:
            return None
        if not (isinstance(s1.expr.value, A.Unary) and s1.expr.value.op == "*"
                and U.used_names(s1.expr.value) == {v}):
            return None

        j2 = next_nonempty(j1 + 1)
        if j2 >= len(items) or not isinstance(items[j2], A.If):
            return None
        s2 = items[j2]
        if s2.other is not None or not isinstance(s2.cond, A.Binary):
            return None
        ok_zero = False
        if s2.cond.op == "==":
            for a, b in ((s2.cond.left, s2.cond.right), (s2.cond.right, s2.cond.left)):
                if U.simple_ident(a) == facet and U.is_zero_expr(b):
                    ok_zero = True
        if not ok_zero or not contains_call_named(s2.then, "std::__throw_bad_cast"):
            return None

        j3 = next_nonempty(j2 + 1)
        if j3 >= len(items) or not isinstance(items[j3], A.If):
            return None
        s3 = items[j3]
        if s3.other is not None or facet not in U.used_names(s3.cond):
            return None
        widen_ok = contains_call_named(s3.then, "std::ctype<char>::_M_widen_init")
        has_do_widen = any(isinstance(e, A.Name) and e.base == "std::ctype<char>::do_widen"
                           for e in U.iter_exprs(s3.then))
        has_10_call = any(isinstance(e, A.Call) and facet in U.used_names(e)
                          and any(U.is_int_const(a) == 10 for a in e.args)
                          for e in U.iter_exprs(s3.then))
        if not (widen_ok and has_do_widen and has_10_call):
            return None

        # scan forward for ostream::put + ostream::flush, allowing simple
        # intervening statements that do not touch v/facet
        k = next_nonempty(j3 + 1)
        intervening = []
        put_idx = None
        while k < len(items):
            st = items[k]
            if isinstance(st, (A.Empty, A.Comment)):
                k = next_nonempty(k + 1)
                continue
            if isinstance(st, A.ExprStmt) and call_name(st.expr) == "std::ostream::put":
                put_idx = k
                break
            if not isinstance(st, A.ExprStmt):
                return None
            if v in U.used_names(st) or facet in U.used_names(st):
                return None
            intervening.append(st)
            k = next_nonempty(k + 1)
        if put_idx is None:
            return None
        kf = next_nonempty(put_idx + 1)
        if kf >= len(items) or not (isinstance(items[kf], A.ExprStmt)
                                    and call_name(items[kf].expr) == "std::ostream::flush"):
            return None
        consumed = [it, s1, s2, s3, items[put_idx], items[kf]]
        if self._count_name_nodes(consumed, v) != U.count_name(fn.body, v):
            return None
        if self._count_name_nodes(consumed, facet) != U.count_name(fn.body, facet):
            return None
        chain = A.IoChain("out", [self._normalize_out_operand(expr), A.Name(["std"], "endl")])
        return chain, kf + 1, intervening

    def _r19_inlined_endl_recovery(self):
        fired = 0
        notes: list[str] = []
        for fn in self.funcs:
            fn_fired = 0

            def visit(node):
                nonlocal fn_fired
                if node is None:
                    return None
                if isinstance(node, A.Block):
                    out = []
                    src = node.items
                    i = 0
                    while i < len(src):
                        m = self._r19_match_endl(src, i, fn)
                        if m is not None:
                            chain, nxt, intervening = m
                            out.append(chain)
                            out.extend(visit(x) for x in intervening)
                            fn_fired += 1
                            i = nxt
                            continue
                        r = visit(src[i])
                        if r is not None:
                            out.append(r)
                        i += 1
                    return A.Block(out)
                if isinstance(node, A.If):
                    return A.If(node.cond, visit(node.then),
                                visit(node.other) if node.other is not None else None)
                if isinstance(node, A.For):
                    return A.For(node.init, node.cond, node.update, visit(node.body))
                if isinstance(node, A.While):
                    return A.While(node.cond, visit(node.body))
                if isinstance(node, A.DoWhile):
                    return A.DoWhile(visit(node.body), node.cond)
                if isinstance(node, A.Label):
                    return A.Label(node.name, visit(node.stmt) if node.stmt is not None else None)
                return node

            fn.body = visit(fn.body)
            if fn_fired:
                fired += fn_fired
                notes.append(f"{fn.name}: reconstructed {fn_fired} inlined std::endl output chain(s)")
        return fired, notes

    # ================================================================== #
    # R20 loop-induction-offset-normalization
    # ================================================================== #
    @staticmethod
    def _affine_expr(C: int, cname: str, const: int) -> A.Expr:
        c = A.Name([], cname)
        if const == 0:
            return A.Binary("*", A.Num(str(C), C), c)
        if const < 0 and (-const) % C == 0:
            q = (-const) // C
            return A.Binary("*", A.Num(str(C), C), A.Binary("-", c, A.Num(str(q), q)))
        if const > 0 and const % C == 0:
            q = const // C
            return A.Binary("*", A.Num(str(C), C), A.Binary("+", c, A.Num(str(q), q)))
        return A.Binary("+", A.Binary("*", A.Num(str(C), C), c), A.Num(str(const), const))

    def _r20_try_induction(self, fn, loop: A.DoWhile, consts: dict):
        cond = loop.cond
        if not (isinstance(cond, A.Binary) and cond.op == "!="):
            return None
        c = U.simple_ident(cond.left)
        K = U.is_int_const(cond.right)
        if c is None or K is None:
            c = U.simple_ident(cond.right)
            K = U.is_int_const(cond.left)
        if c is None or K is None or c not in consts:
            return None
        K0 = consts[c]
        body = loop.body
        items = list(body.items) if isinstance(body, A.Block) else [body]
        real_idx = [i for i, s in enumerate(items) if not isinstance(s, (A.Empty, A.Comment))]

        cnt_idx = None
        inc_c = None
        for i in real_idx:
            u = self._is_counter_update(items[i])
            if u is not None and u[0] == c:
                if cnt_idx is not None:
                    return None
                cnt_idx, inc_c = i, u[1]
        if cnt_idx is None or inc_c != 1:
            return None

        # find rotation pair: w = v + C (wi) and v = w (vi)
        rot = None
        for wi in real_idx:
            st = items[wi]
            if not (isinstance(st, A.ExprStmt) and isinstance(st.expr, A.Assign)
                    and st.expr.op == "=" and isinstance(st.expr.target, A.Name)):
                continue
            w = st.expr.target.name
            val = st.expr.value
            if not (isinstance(val, A.Binary) and val.op == "+"):
                continue
            v = None
            C = None
            if U.simple_ident(val.left) is not None:
                v = U.simple_ident(val.left)
                C = U.is_int_const(val.right)
            elif U.simple_ident(val.right) is not None:
                v = U.simple_ident(val.right)
                C = U.is_int_const(val.left)
            if v is None or C is None or C <= 0 or v == w or v not in consts:
                continue
            for vi in real_idx:
                if vi == wi:
                    continue
                st2 = items[vi]
                if (isinstance(st2, A.ExprStmt) and isinstance(st2.expr, A.Assign)
                        and st2.expr.op == "=" and U.simple_ident(st2.expr.target) == v
                        and U.simple_ident(st2.expr.value) == w):
                    rot = (v, w, C, wi, vi)
                    break
            if rot:
                break
        if rot is None:
            return None
        v, w, C, wi, vi = rot
        # v and w must each be defined exactly once in the body
        def count_assigns(name):
            n = 0
            for i in real_idx:
                st = items[i]
                if isinstance(st, A.ExprStmt):
                    ex = st.expr
                    if isinstance(ex, A.Assign) and U.simple_ident(ex.target) == name:
                        n += 1
                    elif isinstance(ex, (A.Unary, A.Postfix)) and ex.op in ("++", "--") \
                            and U.simple_ident(ex.operand) == name:
                        n += 1
            return n
        if count_assigns(v) != 1 or count_assigns(w) != 1 or count_assigns(c) != 1:
            return None
        # reads of v must occur before vi and before the counter update;
        # reads of w must occur after wi and before the counter update
        for i in real_idx:
            if i in (wi, vi, cnt_idx):
                continue
            st = items[i]
            if v in U.used_names(st):
                if not (i < vi and i < cnt_idx):
                    return None
            if w in U.used_names(st):
                if not (wi < i < cnt_idx):
                    return None
        # v and w must be dead after the loop (we drop their rotation updates)
        if not self._dead_after(fn, loop, v) or not self._dead_after(fn, loop, w):
            return None

        A0 = consts[v]
        v_const = A0 - C * K0
        w_const = v_const + C
        v_expr = self._affine_expr(C, c, v_const)
        w_expr = self._affine_expr(C, c, w_const)

        def repl(e):
            if isinstance(e, A.Name) and not e.scope and not e.template:
                if e.name == v:
                    return copy.deepcopy(v_expr)
                if e.name == w:
                    return copy.deepcopy(w_expr)
            return None

        def _repl_stmt(node, fn_repl):
            if node is None:
                return None
            if isinstance(node, A.Block):
                return A.Block([_repl_stmt(x, fn_repl) for x in node.items])
            if isinstance(node, A.ExprStmt):
                return A.ExprStmt(U.transform_expr(node.expr, fn_repl))
            if isinstance(node, A.Decl):
                return A.Decl(node.type, [A.DeclItem(it.name, list(it.dims),
                                                      U.transform_expr(it.init, fn_repl) if it.init is not None else None)
                                          for it in node.items])
            if isinstance(node, A.If):
                return A.If(U.transform_expr(node.cond, fn_repl), _repl_stmt(node.then, fn_repl),
                            _repl_stmt(node.other, fn_repl) if node.other is not None else None)
            if isinstance(node, A.For):
                return A.For(node.init, U.transform_expr(node.cond, fn_repl) if node.cond is not None else None,
                             U.transform_expr(node.update, fn_repl) if node.update is not None else None,
                             _repl_stmt(node.body, fn_repl))
            if isinstance(node, A.While):
                return A.While(U.transform_expr(node.cond, fn_repl), _repl_stmt(node.body, fn_repl))
            if isinstance(node, A.DoWhile):
                return A.DoWhile(_repl_stmt(node.body, fn_repl), U.transform_expr(node.cond, fn_repl))
            if isinstance(node, A.Label):
                return A.Label(node.name, _repl_stmt(node.stmt, fn_repl) if node.stmt is not None else None)
            if isinstance(node, A.Return):
                return A.Return(U.transform_expr(node.expr, fn_repl) if node.expr is not None else None)
            if isinstance(node, A.Delete):
                return A.Delete(U.transform_expr(node.expr, fn_repl), node.is_array)
            if isinstance(node, A.IoChain):
                return A.IoChain(node.direction, [U.transform_expr(o, fn_repl) for o in node.operands])
            return node

        new_items = []
        for i, st in enumerate(items):
            if i in (wi, vi):
                continue
            new_items.append(_repl_stmt(st, repl))

        loop.body = A.Block(new_items)
        return loop

    def _r20_loop_induction_offset_normalization(self):
        fired = 0
        notes: list[str] = []
        for fn in self.funcs:
            fn_fired = 0

            def assigned_inside(node) -> set[str]:
                out = set()
                for s in U.iter_stmts(node):
                    if isinstance(s, A.ExprStmt):
                        if isinstance(s.expr, A.Assign) and isinstance(s.expr.target, A.Name):
                            if not s.expr.target.scope:
                                out.add(s.expr.target.name)
                        elif isinstance(s.expr, (A.Unary, A.Postfix)) and s.expr.op in ("++", "--"):
                            n = U.simple_ident(s.expr.operand)
                            if n:
                                out.add(n)
                return out

            def update_consts(cur: dict, st):
                if isinstance(st, A.ExprStmt) and isinstance(st.expr, A.Assign):
                    tgt = st.expr.target
                    if isinstance(tgt, A.Name) and not tgt.scope:
                        if st.expr.op == "=":
                            k = U.is_int_const(st.expr.value)
                            if k is not None:
                                cur[tgt.name] = k
                            else:
                                cur.pop(tgt.name, None)
                        else:
                            cur.pop(tgt.name, None)
                elif isinstance(st, A.Decl):
                    for it in st.items:
                        cur.pop(it.name, None)
                elif isinstance(st, (A.If, A.For, A.While, A.DoWhile, A.Label)):
                    for nm in assigned_inside(st):
                        cur.pop(nm, None)

            def process_stmt(st, consts):
                nonlocal fn_fired
                if isinstance(st, A.DoWhile):
                    r = self._r20_try_induction(fn, st, consts)
                    if r is not None:
                        fn_fired += 1
                        return r, True
                    return A.DoWhile(process_stmt(st.body, consts)[0], st.cond), False
                if isinstance(st, A.Block):
                    return process_block(st, consts), False
                if isinstance(st, A.If):
                    t, _ = process_stmt(st.then, consts)
                    o = process_stmt(st.other, consts)[0] if st.other is not None else None
                    return A.If(st.cond, t, o), False
                if isinstance(st, A.For):
                    b, _ = process_stmt(st.body, {})
                    return A.For(st.init, st.cond, st.update, b), False
                if isinstance(st, A.While):
                    b, _ = process_stmt(st.body, {})
                    return A.While(st.cond, b), False
                if isinstance(st, A.Label):
                    r, _ = process_stmt(st.stmt, consts) if st.stmt is not None else (None, False)
                    return A.Label(st.name, r), False
                return st, False

            def process_block(block, consts):
                cur = dict(consts)
                out = []
                for it in block.items:
                    it2, _fired = process_stmt(it, cur)
                    out.append(it2)
                    update_consts(cur, it2)
                return A.Block(out)

            fn.body = process_block(fn.body, {})
            if fn_fired:
                fired += fn_fired
                notes.append(f"{fn.name}: normalized {fn_fired} byte-offset induction loop(s) "
                             "to counter-affine index expressions")
        return fired, notes

    # ================================================================== #
    # R21 dataflow-type-recovery
    # ================================================================== #
    @staticmethod
    def _normalize_ctype(t: CType) -> CType:
        return CType(GHIDRA_TYPE_MAP.get(t.base, t.base), t.ptr)

    def _alloc_ctype(self, size_expr: A.Expr, fn) -> Optional[CType]:
        info = self._classify_size_expr(size_expr)
        if info is None:
            return None
        kind, size, count = info
        if kind == "array":
            if size == 4:
                return CType("int", 1)
            if size == 8:
                return CType("int", 2)
            if size == 1:
                return CType("char", 1)
            if size == 2:
                return CType("short", 1)
            return None
        if kind == "const":
            if size == 4:
                return CType("int", 1)
            if size > 4 and size % 4 == 0:
                return CType("int", 1)
            if size % 8 == 0 and size >= 16:
                return CType("long", 1)
        return None

    def _expr_ctype(self, e: A.Expr, env: dict[str, CType], fn) -> Optional[CType]:
        if isinstance(e, A.Num):
            return CType("int") if isinstance(e.value, int) else CType("double")
        if isinstance(e, A.Str):
            return CType("char", 1)
        if isinstance(e, A.CharLit):
            return CType("char")
        if isinstance(e, A.Name):
            if e.scope:
                return None
            return env.get(e.name)
        if isinstance(e, A.Cast):
            return self._normalize_ctype(parse_ctype(e.type))
        if isinstance(e, A.Index):
            bt = self._expr_ctype(e.base, env, fn)
            return self._normalize_ctype(bt.deref()) if bt is not None and bt.ptr >= 1 else None
        if isinstance(e, A.Unary):
            if e.op == "*":
                if isinstance(e.operand, A.Cast):
                    ct = parse_ctype(e.operand.type)
                    if ct.ptr >= 1:
                        if not (ct.ptr == 1 and ct.base == "void"):
                            lin = self._linearize(e.operand.expr, env)
                            if lin is not None and lin.base is not None:
                                bt = self._expr_ctype(lin.base, env, fn)
                                if bt is not None and bt.ptr >= 1 and not (bt.ptr == 1 and bt.base == "void"):
                                    return self._normalize_ctype(bt.deref())
                            d = ct.deref()
                            if not (d.ptr == 0 and d.base == "void"):
                                return self._normalize_ctype(d)
                        else:
                            lin = self._linearize(e.operand.expr, env)
                            if lin is not None and lin.base is not None:
                                bt = self._expr_ctype(lin.base, env, fn)
                                if bt is not None and bt.ptr >= 1 and not (bt.ptr == 1 and bt.base == "void"):
                                    return self._normalize_ctype(bt.deref())
                        return None
                t = self._expr_ctype(e.operand, env, fn)
                return self._normalize_ctype(t.deref()) if t is not None and t.ptr >= 1 else None
            if e.op == "&":
                t = self._expr_ctype(e.operand, env, fn)
                return t.addr_of() if t is not None else None
            return self._expr_ctype(e.operand, env, fn)
        if isinstance(e, A.Postfix):
            return self._expr_ctype(e.operand, env, fn)
        if isinstance(e, A.Binary):
            if e.op in ("<", "<=", ">", ">=", "==", "!=", "&&", "||"):
                return CType("int")
            lt = self._expr_ctype(e.left, env, fn)
            rt = self._expr_ctype(e.right, env, fn)
            if e.op in ("+", "-"):
                if lt is not None and lt.ptr >= 1 and (rt is None or rt.ptr == 0):
                    return lt
                if e.op == "+" and rt is not None and rt.ptr >= 1 and (lt is None or lt.ptr == 0):
                    return rt
            if is_float_type(lt) or is_float_type(rt):
                return CType("double")
            for t in (lt, rt):
                if t is not None and t.ptr == 0 and t.base in ("long", "unsigned long",
                                                               "long long", "unsigned long long"):
                    return CType(t.base)
            return CType("int")
        if isinstance(e, A.Ternary):
            return self._expr_ctype(e.then, env, fn) or self._expr_ctype(e.other, env, fn)
        if isinstance(e, A.Assign):
            return self._expr_ctype(e.target, env, fn)
        if isinstance(e, A.Call):
            if isinstance(e.func, A.Name):
                b = e.func.base
                if b in ("operator_new__", "operator_new_arr__", "_Znwm", "_Znam") and e.args:
                    return self._alloc_ctype(e.args[0], fn)
                if b in ("std::min", "std::max") and e.args:
                    return self._expr_ctype(e.args[0], env, fn)
                nm = e.func.name
                if nm in self.C_MATH_FUNCS or b in ("std::log", "std::log2", "std::log10",
                                                     "std::exp", "std::pow", "std::sqrt",
                                                     "std::floor", "std::ceil"):
                    return CType("double")
            return None
        if isinstance(e, A.New):
            ct = parse_ctype(e.elem_type)
            return CType(GHIDRA_TYPE_MAP.get(ct.base, ct.base), ct.ptr + 1)
        return None

    @staticmethod
    def _ctype_key(t: Optional[CType]):
        if t is None:
            return None
        if t.ptr > 0:
            return ("ptr", GHIDRA_TYPE_MAP.get(t.base, t.base), t.ptr)
        return ("scalar",)

    def _decl_env(self, fn: A.FunctionDef) -> dict[str, CType]:
        env: dict[str, CType] = {}
        for d in fn.body.items:
            if isinstance(d, A.Decl):
                ct = parse_ctype(d.type)
                for it in d.items:
                    if it.dims:
                        env[it.name] = CType(ct.base, ct.ptr + 1)
                    else:
                        env[it.name] = CType(ct.base, ct.ptr)
        return env

    def _r21_rebuild_decls(self, fn: A.FunctionDef, overrides: dict[str, str],
                            additions: list[tuple[str, str]]):
        plain: list[tuple[str, str]] = []
        special: list[A.Decl] = []
        rest: list[A.Stmt] = []
        for it in fn.body.items:
            if isinstance(it, A.Decl):
                for item in it.items:
                    if item.dims or item.init is not None:
                        special.append(A.Decl(overrides.get(item.name, it.type), [item]))
                    else:
                        plain.append((item.name, overrides.get(item.name, it.type)))
            else:
                rest.append(it)
        names = {n for n, _ in plain}
        for n, t in additions:
            if n not in names:
                plain.append((n, t))
                names.add(n)
        decls = self._group_decls(plain)
        fn.body = A.Block(decls + special + rest)

    def _r21_dataflow_type_recovery(self):
        fired = 0
        notes: list[str] = []
        for fn in self.funcs:
            allocs = dict(self.allocs.get(fn.name, {}))
            for _iteration in range(8):
                env = self._decl_env(fn)
                changed, f = self._r21_iteration(fn, env, allocs)
                fired += f
                if not changed:
                    break
            self.envs[fn.name] = self._decl_env(fn)
            self.allocs[fn.name] = allocs
        return fired, notes

    def _r21_iteration(self, fn: A.FunctionDef, env: dict[str, CType], allocs: dict):
        tracked = set(env)
        if not tracked:
            return False, 0

        # ---- 1) collect definition sites -------------------------------------
        defs: dict[int, dict] = {}          # def_id -> info
        def_id_of_node: dict[int, int] = {}
        next_id = [1]

        def own_exprs(s):
            if isinstance(s, A.ExprStmt):
                return [s.expr]
            if isinstance(s, A.If):
                return [s.cond]
            if isinstance(s, A.For):
                return [e for e in (s.cond, s.update) if e is not None]
            if isinstance(s, (A.While, A.DoWhile)):
                return [s.cond]
            if isinstance(s, A.Return) and s.expr is not None:
                return [s.expr]
            if isinstance(s, A.Delete):
                return [s.expr]
            if isinstance(s, A.IoChain):
                return list(s.operands)
            return []

        for st in U.iter_stmts(fn):
            if isinstance(st, A.Decl):
                for item in st.items:
                    if item.init is not None and item.name in tracked:
                        did = next_id[0]; next_id[0] += 1
                        def_id_of_node[id(item)] = did
                        defs[did] = {"var": item.name, "kind": "decl", "op": "=",
                                     "target_node": None, "rhs": item.init, "stmt": st}
            for e in own_exprs(st):
                for x in U.iter_exprs(e):
                    if isinstance(x, A.Assign) and isinstance(x.target, A.Name) \
                            and not x.target.scope and x.target.name in tracked:
                        did = next_id[0]; next_id[0] += 1
                        def_id_of_node[id(x)] = did
                        defs[did] = {"var": x.target.name,
                                     "kind": "assign" if x.op == "=" else "compound",
                                     "op": x.op, "target_node": x.target,
                                     "rhs": x.value if x.op == "=" else None, "stmt": st}
                    elif isinstance(x, (A.Unary, A.Postfix)) and x.op in ("++", "--") \
                            and isinstance(x.operand, A.Name) and x.operand.name in tracked \
                            and not x.operand.scope:
                        did = next_id[0]; next_id[0] += 1
                        def_id_of_node[id(x)] = did
                        defs[did] = {"var": x.operand.name, "kind": "compound", "op": x.op,
                                     "target_node": None, "rhs": None, "stmt": st}

        # ---- 2) reaching-definitions dataflow --------------------------------
        INIT = 0
        init_env = {v: frozenset([INIT]) for v in tracked}
        uses_rec: dict[int, tuple[A.Name, frozenset]] = {}

        def merge_env(e1, e2):
            out = {}
            for v in tracked:
                s1 = e1.get(v, frozenset([INIT]))
                s2 = e2.get(v, frozenset([INIT]))
                out[v] = s1 | s2
            return out

        def rec_use(node, cur):
            uses_rec[id(node)] = (node, cur.get(node.name, frozenset([INIT])))

        def run_expr(e, cur):
            if isinstance(e, A.Assign):
                if isinstance(e.target, A.Name) and not e.target.scope and e.target.name in tracked:
                    v = e.target.name
                    did = def_id_of_node.get(id(e))
                    if e.op == "=":
                        c2 = run_expr(e.value, cur)
                        if did is not None:
                            c2 = dict(c2); c2[v] = frozenset([did])
                        return c2
                    rec_use(e.target, cur)
                    c2 = run_expr(e.value, cur)
                    c3 = dict(c2)
                    if did is not None:
                        c3[v] = frozenset([did])
                    return c3
                c2 = run_expr(e.target, cur)
                return run_expr(e.value, c2)
            if isinstance(e, (A.Unary, A.Postfix)) and e.op in ("++", "--") \
                    and isinstance(e.operand, A.Name) and e.operand.name in tracked \
                    and not e.operand.scope:
                rec_use(e.operand, cur)
                c2 = dict(cur)
                did = def_id_of_node.get(id(e))
                if did is not None:
                    c2[e.operand.name] = frozenset([did])
                return c2
            if isinstance(e, A.Name):
                if not e.scope and not e.template and e.name in tracked:
                    rec_use(e, cur)
                return cur
            c = cur
            for ch in U.expr_children(e):
                c = run_expr(ch, c)
            return c

        def run_loop(e0, step):
            e_in = dict(e0)
            for _ in range(8):
                e_out = step(dict(e_in))
                e_next = merge_env(e0, e_out)
                if e_next == e_in:
                    break
                e_in = e_next
            return e_in

        def run_stmt(s, cur):
            if s is None:
                return cur
            if isinstance(s, A.Block):
                c = cur
                for it in s.items:
                    c = run_stmt(it, c)
                return c
            if isinstance(s, A.Decl):
                c = cur
                for it in s.items:
                    if it.init is not None:
                        c = run_expr(it.init, c)
                        if it.name in tracked and id(it) in def_id_of_node:
                            c = dict(c); c[it.name] = frozenset([def_id_of_node[id(it)]])
                return c
            if isinstance(s, A.ExprStmt):
                return run_expr(s.expr, cur)
            if isinstance(s, A.If):
                c = run_expr(s.cond, cur)
                c1 = run_stmt(s.then, dict(c))
                c2 = run_stmt(s.other, dict(c)) if s.other is not None else dict(c)
                return merge_env(c1, c2)
            if isinstance(s, A.For):
                c0 = run_stmt(s.init, dict(cur)) if s.init is not None else dict(cur)
                def step(ci):
                    cc = run_expr(s.cond, ci) if s.cond is not None else ci
                    cc = run_stmt(s.body, dict(cc))
                    if s.update is not None:
                        cc = run_expr(s.update, cc)
                    return cc
                return run_loop(c0, step)
            if isinstance(s, A.While):
                def step(ci):
                    cc = run_expr(s.cond, dict(ci))
                    return run_stmt(s.body, cc)
                return run_loop(dict(cur), step)
            if isinstance(s, A.DoWhile):
                def step(ci):
                    cc = run_stmt(s.body, dict(ci))
                    return run_expr(s.cond, cc)
                return run_loop(dict(cur), step)
            if isinstance(s, A.Label):
                return run_stmt(s.stmt, cur) if s.stmt is not None else cur
            if isinstance(s, A.Return):
                return run_expr(s.expr, cur) if s.expr is not None else cur
            if isinstance(s, A.Delete):
                return run_expr(s.expr, cur)
            if isinstance(s, A.IoChain):
                c = cur
                for o in s.operands:
                    c = run_expr(o, c)
                return c
            return cur

        prev_uses = None
        prev_out = None
        for _ in range(12):
            uses_rec = {}
            out = run_stmt(fn.body, dict(init_env))
            if prev_out is not None and out == prev_out:
                break
            prev_out = out

        # ---- 3) union-find webs ----------------------------------------------
        parent: dict[int, int] = {}

        def find(x):
            parent.setdefault(x, x)
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(a, b):
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        for name_node, reaching in uses_rec.values():
            ids = list(reaching)
            for a in ids[1:]:
                union(ids[0], a)
        for did in defs:
            find(did)
        find(INIT)

        web_defs: dict[tuple[str, int], list[int]] = {}
        for did, info in defs.items():
            web_defs.setdefault((info["var"], find(did)), []).append(did)
        web_uses: dict[tuple[str, int], list[A.Name]] = {}
        for node, reaching in uses_rec.values():
            var = node.name
            if var not in tracked:
                continue
            root = find(next(iter(reaching))) if reaching else find(INIT)
            web_uses.setdefault((var, root), []).append(node)

        # ---- 4) plan transformations -----------------------------------------
        def web_type_key(var, root):
            keys = set()
            reps = {}
            for did in web_defs.get((var, root), []):
                d = defs[did]
                if d["kind"] == "assign":
                    ct = self._expr_ctype(d["rhs"], env, fn)
                elif d["kind"] == "decl":
                    ct = self._expr_ctype(d["rhs"], env, fn)
                else:
                    ct = env.get(var)
                k = self._ctype_key(ct)
                if k is not None:
                    keys.add(k)
                    reps.setdefault(k, ct)
            return keys, reps

        def expr_addr_of_local(e) -> Optional[str]:
            if isinstance(e, A.Unary) and e.op == "&":
                return U.simple_ident(e.operand)
            return None

        replace_map: dict[int, A.Expr] = {}
        del_stmt_ids: set[int] = set()
        renames: list[tuple[A.Name, str]] = []
        overrides: dict[str, str] = {}
        additions: list[tuple[str, str]] = []
        per_var_changes = 0

        def fresh_name(base: str, used: set[str]) -> str:
            k = 1
            while True:
                cand = f"tVar{k}"
                if cand not in used:
                    used.add(cand)
                    return cand
                k += 1

        used_names_all = set(tracked) | U.used_names(fn.body)

        for var in sorted(tracked):
            roots = sorted({r for (v, r) in list(web_defs) + list(web_uses) if v == var})
            if not roots:
                continue
            # --- address-of-local folding ------------------------------------
            folded_roots = set()
            for root in roots:
                wdefs = web_defs.get((var, root), [])
                wuses = web_uses.get((var, root), [])
                if len(wdefs) != 1:
                    continue
                d = defs[wdefs[0]]
                if d["kind"] != "assign" or d["op"] != "=":
                    continue
                x = expr_addr_of_local(d["rhs"])
                if x is None or x == var:
                    continue
                st = d["stmt"]
                if not (isinstance(st, A.ExprStmt) and isinstance(st.expr, A.Assign)):
                    continue
                if not wuses:
                    folded_roots.add(root)
                    del_stmt_ids.add(id(st))
                    per_var_changes += 1
                    continue
                for un in wuses:
                    replace_map[id(un)] = A.Unary("&", A.Name([], x))
                del_stmt_ids.add(id(st))
                folded_roots.add(root)
                per_var_changes += 1
            # --- group remaining webs by type key -----------------------------
            remainder = [r for r in roots if r not in folded_roots]
            if not remainder:
                continue
            web_keys = {}
            bad = False
            for root in remainder:
                keys, reps = web_type_key(var, root)
                if len(keys) > 1:
                    bad = True
                    break
                web_keys[root] = (next(iter(keys)) if keys else None, reps)
            if bad:
                continue
            non_none = [k for k, _ in web_keys.values() if k is not None]
            if not non_none:
                continue
            distinct = []
            for k in non_none:
                if k not in distinct:
                    distinct.append(k)
            decl_type = env.get(var, parse_ctype("int"))
            decl_key = self._ctype_key(decl_type)
            if len(distinct) == 1:
                key = distinct[0]
                rep = next(rep for kk, (k, reps) in web_keys.items() if k == key for rep in [reps[key]])
                if key[0] == "ptr":
                    new_type = self._normalize_ctype(rep)
                    if self._ctype_key(decl_type) != key or decl_type.ptr != new_type.ptr or decl_type.base != new_type.base:
                        overrides[var] = format_ctype(new_type)
                        env[var] = new_type
                        per_var_changes += 1
                continue
            # split: choose primary group
            groups: dict = {}
            for root, (k, reps) in web_keys.items():
                gk = k if k is not None else distinct[0]
                groups.setdefault(gk, {"roots": [], "reps": reps})
                groups[gk]["roots"].append(root)
            if decl_key in groups:
                primary_key = decl_key
            else:
                primary_key = max(groups, key=lambda gk: sum(
                    len(web_defs.get((var, r), [])) + len(web_uses.get((var, r), []))
                    for r in groups[gk]["roots"]))
            for gk, ginfo in groups.items():
                rep = ginfo["reps"].get(gk)
                if gk[0] == "ptr":
                    type_str = format_ctype(self._normalize_ctype(rep))
                    cty = self._normalize_ctype(rep)
                else:
                    if decl_type.ptr == 0:
                        type_str = format_ctype(decl_type)
                        cty = decl_type
                    else:
                        type_str = "long"
                        cty = CType("long")
                g_roots = ginfo["roots"]
                if gk == primary_key:
                    overrides[var] = type_str
                    env[var] = cty
                    per_var_changes += 1
                    # update allocs if this group has an alloc def
                    alloc_info = None
                    for r in g_roots:
                        for did in web_defs.get((var, r), []):
                            d = defs[did]
                            if d["kind"] == "assign" and isinstance(d["rhs"], A.Call):
                                alloc_info = self._alloc_info_from_call(d["rhs"], fn)
                                if alloc_info is not None:
                                    break
                        if alloc_info is not None:
                            break
                    if alloc_info is not None:
                        allocs[var] = alloc_info
                    elif var in allocs:
                        allocs.pop(var, None)
                else:
                    nname = fresh_name(var, used_names_all)
                    additions.append((nname, type_str))
                    env[nname] = cty
                    per_var_changes += 1
                    for r in g_roots:
                        for did in web_defs.get((var, r), []):
                            d = defs[did]
                            if d["target_node"] is not None:
                                renames.append((d["target_node"], nname))
                            if d["kind"] == "assign" and isinstance(d["rhs"], A.Call) \
                                    and nname not in allocs:
                                ai = self._alloc_info_from_call(d["rhs"], fn)
                                if ai is not None:
                                    allocs[nname] = ai
                        for un in web_uses.get((var, r), []):
                            renames.append((un, nname))

        if per_var_changes == 0 and not replace_map and not del_stmt_ids:
            return False, 0

        # ---- 5) apply --------------------------------------------------------
        for node, nname in renames:
            node.name = nname
        if del_stmt_ids:
            fn.body = map_statements(
                fn.body,
                lambda s: A.Empty() if id(s) in del_stmt_ids else None)
        if replace_map:
            fn.body = U.map_stmt_exprs(
                fn.body,
                lambda e: copy.deepcopy(replace_map[id(e)]) if id(e) in replace_map else None)
        if overrides or additions:
            self._r21_rebuild_decls(fn, overrides, additions)
        return True, per_var_changes

    def _alloc_info_from_call(self, call: A.Call, fn) -> Optional[dict]:
        if not (isinstance(call.func, A.Name)
                and call.func.base in ("operator_new__", "operator_new_arr__", "_Znwm", "_Znam")):
            return None
        if not call.args:
            return None
        return self._classify_alloc_info(call.args[0])

    def _classify_alloc_info(self, sz: A.Expr) -> Optional[dict]:
        info = self._classify_size_expr(sz)
        if info is None:
            return None
        kind, size, count = info
        if kind == "array":
            if size == 8:
                return {"kind": "table8", "elem_size": 8, "count": count, "elem_base": "int"}
            if size in (1, 2, 4):
                return {"kind": "array", "elem_size": size, "count": count}
            return None
        if kind == "const":
            if size == 4:
                return {"kind": "const", "elem_size": 4, "count": None, "bytes": size}
            if size > 4 and size % 4 == 0:
                return {"kind": "const", "elem_size": 4,
                        "count": A.Num(str(size // 4), size // 4), "bytes": size}
            if size % 8 == 0 and size >= 16:
                return {"kind": "const", "elem_size": 8,
                        "count": A.Num(str(size // 8), size // 8), "bytes": size}
        return None

    # ================================================================== #
    # R01 array-new-guard-removal
    # ================================================================== #
    def _is_throw_guard(self, stmt: A.If) -> bool:
        if stmt.other is not None:
            return False
        if not self._is_overflow_cond(stmt.cond):
            return False
        if not contains_call_named(stmt.then, "__cxa_throw_bad_array_new_length"):
            return False
        body = stmt.then.items if isinstance(stmt.then, A.Block) else [stmt.then]
        for s in body:
            if isinstance(s, (A.Comment, A.Empty)):
                continue
            if isinstance(s, A.Goto):
                continue
            if (isinstance(s, A.ExprStmt) and is_named_call(s.expr, {"__cxa_throw_bad_array_new_length"})):
                continue
            return False
        return True

    @staticmethod
    def _is_overflow_cond(cond: A.Expr) -> bool:
        """Recognise GCC/libstdc++ array-new length checks: comparison against a
        huge bound (2^60 / 2^61 / 2^63) or `x >> 60 == 0`."""
        if not isinstance(cond, A.Binary):
            return False
        if cond.op in ("<", "<=", ">", ">="):
            for side in (cond.left, cond.right):
                c = U.is_int_const(side)
                if c is not None and c >= (1 << 32):
                    return True
        if cond.op == "==":
            for side in (cond.left, cond.right):
                s = strip_int_casts(side)
                if isinstance(s, A.Binary) and s.op == ">>":
                    k = U.is_int_const(s.right)
                    if k is not None and 48 <= k <= 63:
                        return True
        return False

    def _r01_array_new_guard_removal(self):
        fired = 0
        notes: list[str] = []
        for fn in self.funcs:
            def strip(node):
                nonlocal fired
                if isinstance(node, A.Block):
                    new_items = []
                    for it in node.items:
                        if isinstance(it, A.If) and self._is_throw_guard(it):
                            fired += 1
                            continue
                        new_items.append(strip(it))
                    return A.Block(new_items)
                return node
            # walk all statements, stripping guard Ifs wherever they appear
            def walk(node):
                nonlocal fired
                if node is None:
                    return None
                if isinstance(node, A.Block):
                    items = []
                    for it in node.items:
                        if isinstance(it, A.If) and self._is_throw_guard(it):
                            fired += 1
                            continue
                        items.append(walk(it))
                    return A.Block(items)
                if isinstance(node, A.If):
                    return A.If(node.cond, walk(node.then), walk(node.other) if node.other is not None else None)
                if isinstance(node, A.For):
                    return A.For(node.init, node.cond, node.update, walk(node.body))
                if isinstance(node, A.While):
                    return A.While(node.cond, walk(node.body))
                if isinstance(node, A.DoWhile):
                    return A.DoWhile(walk(node.body), node.cond)
                if isinstance(node, A.Label):
                    return A.Label(node.name, walk(node.stmt))
                return node
            fn.body = walk(fn.body)
            # label cleanup: drop labels that no remaining goto targets
            targets = {s.label for s in U.iter_stmts(fn) if isinstance(s, A.Goto)}
            def clean_labels(node):
                nonlocal fired
                if isinstance(node, A.Block):
                    items = []
                    for it in node.items:
                        it = clean_labels(it)
                        if isinstance(it, A.Label) and it.name not in targets:
                            fired += 1
                            if it.stmt is not None:
                                items.append(it.stmt)
                            continue
                        items.append(it)
                    # drop fallthrough goto: goto L; L: ...
                    out = []
                    i = 0
                    while i < len(items):
                        it = items[i]
                        if (isinstance(it, A.Goto) and i + 1 < len(items)
                                and isinstance(items[i + 1], A.Label) and items[i + 1].name == it.label):
                            fired += 1
                            nxt = items[i + 1]
                            if nxt.stmt is not None:
                                out.append(nxt.stmt)
                            i += 2
                            continue
                        out.append(it)
                        i += 1
                    return A.Block(out)
                if isinstance(node, A.If):
                    return A.If(node.cond, clean_labels(node.then),
                                clean_labels(node.other) if node.other is not None else None)
                if isinstance(node, A.For):
                    return A.For(node.init, node.cond, node.update, clean_labels(node.body))
                if isinstance(node, A.While):
                    return A.While(node.cond, clean_labels(node.body))
                if isinstance(node, A.DoWhile):
                    return A.DoWhile(clean_labels(node.body), node.cond)
                if isinstance(node, A.Label):
                    return A.Label(node.name, clean_labels(node.stmt) if node.stmt is not None else None)
                return node
            fn.body = clean_labels(fn.body)
        return fired, notes

    # ================================================================== #
    # R02 temp-copy-propagation
    # ================================================================== #
    @staticmethod
    def _expr_is_pure(e: A.Expr) -> bool:
        """True when e has no side effects and cannot fault (safe to sink past
        unrelated straight-line statements)."""
        if isinstance(e, (A.Num, A.Str, A.CharLit, A.Name)):
            return True
        if isinstance(e, A.Cast):
            return Cleaner._expr_is_pure(e.expr)
        if isinstance(e, A.Unary):
            return e.op in ("-", "+", "~", "!", "*", "&") and Cleaner._expr_is_pure(e.operand)
        if isinstance(e, A.Binary):
            return Cleaner._expr_is_pure(e.left) and Cleaner._expr_is_pure(e.right)
        if isinstance(e, A.Ternary):
            return (Cleaner._expr_is_pure(e.cond) and Cleaner._expr_is_pure(e.then)
                    and Cleaner._expr_is_pure(e.other))
        if isinstance(e, A.Index):
            return Cleaner._expr_is_pure(e.base) and Cleaner._expr_is_pure(e.index)
        if isinstance(e, A.Member):
            return Cleaner._expr_is_pure(e.base)
        return False

    @staticmethod
    def _written_names_stmt(st) -> set[str]:
        out: set[str] = set()
        if isinstance(st, A.ExprStmt):
            ex = st.expr
            if isinstance(ex, A.Assign):
                if isinstance(ex.target, A.Name) and not ex.target.scope:
                    out.add(ex.target.name)
            elif isinstance(ex, (A.Unary, A.Postfix)) and ex.op in ("++", "--"):
                n = U.simple_ident(ex.operand)
                if n:
                    out.add(n)
        return out

    def _fold_temps_in_function(self, fn: A.FunctionDef) -> int:
        env = self.envs.get(fn.name, {})
        fired = 0
        # declared plain local names
        declared = {it.name for d in U.iter_stmts(fn) if isinstance(d, A.Decl) for it in d.items}

        def assign_target(e):
            if isinstance(e, A.ExprStmt) and isinstance(e.expr, A.Assign) and e.expr.op == "=":
                return U.simple_ident(e.expr.target)
            return None

        def read_occurrences(node, name):
            """(count of read occurrences, node-holder) using expr traversal."""
            out = []
            def visit_expr(e, is_target=False):
                if isinstance(e, A.Name) and not e.scope and not e.template and e.name == name:
                    out.append(is_target)
                if isinstance(e, A.Assign):
                    visit_expr(e.target, True)
                    visit_expr(e.value, False)
                else:
                    for c in U.expr_children(e):
                        visit_expr(c, is_target)
            if isinstance(node, A.ExprStmt):
                visit_expr(node.expr)
            else:
                for e in U.iter_exprs(node):
                    pass
                # generic fallback: re-walk through iter_exprs loses target info; use direct
                out = self._read_name_positions(node, name)
            return out

        def count_reads_and_targets(node, name):
            reads = 0
            targets = 0
            def walk_expr(e, inside_target=False):
                nonlocal reads, targets
                if isinstance(e, A.Name) and not e.scope and not e.template and e.name == name:
                    if inside_target:
                        targets += 1
                    else:
                        reads += 1
                    return
                if isinstance(e, A.Assign):
                    if isinstance(e.target, A.Name):
                        walk_expr(e.target, True)
                    else:
                        # deref/index target: the pointer operands are reads
                        walk_expr(e.target, False)
                    walk_expr(e.value, False)
                    return
                if isinstance(e, (A.Unary,)) and e.op in ("++", "--"):
                    # inc/dec reads and writes
                    walk_expr(e.operand, False)
                    return
                for c in U.expr_children(e):
                    walk_expr(c, inside_target)
            def walk_stmt(s):
                nonlocal targets
                if s is None:
                    return
                if isinstance(s, A.Block):
                    for it in s.items:
                        walk_stmt(it)
                elif isinstance(s, A.Decl):
                    for it in s.items:
                        if it.init is not None:
                            walk_expr(it.init, False)
                elif isinstance(s, A.ExprStmt):
                    walk_expr(s.expr, False)
                elif isinstance(s, A.If):
                    walk_expr(s.cond, False); walk_stmt(s.then); walk_stmt(s.other)
                elif isinstance(s, A.For):
                    walk_stmt(s.init)
                    if s.cond is not None: walk_expr(s.cond, False)
                    if s.update is not None: walk_expr(s.update, False)
                    walk_stmt(s.body)
                elif isinstance(s, A.While):
                    walk_expr(s.cond, False); walk_stmt(s.body)
                elif isinstance(s, A.DoWhile):
                    walk_stmt(s.body); walk_expr(s.cond, False)
                elif isinstance(s, A.Return) and s.expr is not None:
                    walk_expr(s.expr, False)
                elif isinstance(s, A.Label):
                    walk_stmt(s.stmt)
                elif isinstance(s, A.Delete):
                    walk_expr(s.expr, False)
                elif isinstance(s, A.IoChain):
                    for o in s.operands:
                        walk_expr(o, False)
            walk_stmt(node)
            return reads, targets

        def substitute(e, name, repl):
            def fn(x):
                if isinstance(x, A.Name) and not x.scope and not x.template and x.name == name:
                    return repl
                return None
            return U.transform_expr(e, fn)

        changed = True
        while changed:
            changed = False

            def process_block(block: A.Block) -> A.Block:
                nonlocal changed, fired
                items = list(block.items)
                for i, it in enumerate(items):
                    a = assign_target(it)
                    if a is None or a not in declared:
                        continue
                    p = a
                    if not is_ghidra_temp(p) and not p.startswith("unaff_"):
                        continue
                    rhs = it.expr.value
                    if p in U.used_names(rhs):
                        continue
                    # every assignment to p must be followed by a single-read ExprStmt
                    # (possibly after unrelated straight-line statements that do not
                    # touch p or anything rhs reads)
                    j = i + 1
                    while j < len(items):
                        st = items[j]
                        if isinstance(st, (A.Empty, A.Comment)):
                            j += 1
                            continue
                        if not isinstance(st, A.ExprStmt):
                            break
                        if p in U.used_names(st):
                            break
                        j += 1
                    if j >= len(items) or not isinstance(items[j], A.ExprStmt):
                        continue
                    intervening = [st for st in items[i + 1:j]
                                   if not isinstance(st, (A.Empty, A.Comment))]
                    if intervening:
                        if not self._expr_is_pure(rhs):
                            continue
                        written: set[str] = set()
                        for st in intervening:
                            written |= self._written_names_stmt(st)
                        if U.used_names(rhs) & written:
                            continue
                    nxt = items[j]
                    nreads, ntargets = count_reads_and_targets(nxt, p)
                    if nreads != 1 or ntargets != 0:
                        continue
                    # global counts: all reads of p in the function must be covered
                    total_reads, total_targets = count_reads_and_targets(fn.body, p)
                    # each assignment to p must sit in a pair (assignment, single-read stmt)
                    # count assignment statements to p in the whole function
                    n_assigns = 0
                    for s in U.iter_stmts(fn):
                        if isinstance(s, A.ExprStmt) and isinstance(s.expr, A.Assign) and s.expr.op == "=":
                            if U.simple_ident(s.expr.target) == p:
                                n_assigns += 1
                    if n_assigns == 0 or total_reads != n_assigns:
                        continue
                    # p must not be address-taken
                    addr_taken = any(isinstance(e, A.Unary) and e.op == "&"
                                     and isinstance(e.operand, A.Name) and e.operand.name == p
                                     for e in U.iter_exprs(fn.body))
                    if addr_taken:
                        continue
                    # p's declaration must not have an initializer
                    has_init = any(it2.name == p and it2.init is not None
                                   for d in U.iter_stmts(fn) if isinstance(d, A.Decl)
                                   for it2 in d.items)
                    if has_init:
                        continue
                    # fold: substitute rhs into the single read in nxt
                    new_expr = substitute(nxt.expr, p, rhs)
                    new_items = list(items)
                    new_items = (items[:i] + intervening
                                 + [A.ExprStmt(new_expr)] + items[j + 1:])
                    changed = True
                    fired += 1
                    return process_block(A.Block(new_items))
                return A.Block(items)

            def walk(node):
                if isinstance(node, A.Block):
                    return process_block(A.Block([walk(it) for it in node.items]))
                if isinstance(node, A.If):
                    return A.If(node.cond, walk(node.then), walk(node.other) if node.other is not None else None)
                if isinstance(node, A.For):
                    return A.For(node.init, node.cond, node.update, walk(node.body))
                if isinstance(node, A.While):
                    return A.While(node.cond, walk(node.body))
                if isinstance(node, A.DoWhile):
                    return A.DoWhile(walk(node.body), node.cond)
                if isinstance(node, A.Label):
                    return A.Label(node.name, walk(node.stmt) if node.stmt is not None else None)
                return node

            # walk nested blocks bottom-up too
            def walk_post(node):
                if isinstance(node, A.Block):
                    return process_block(A.Block([walk_post(it) for it in node.items]))
                if isinstance(node, A.If):
                    return A.If(node.cond, walk_post(node.then), walk_post(node.other) if node.other is not None else None)
                if isinstance(node, A.For):
                    return A.For(node.init, node.cond, node.update, walk_post(node.body))
                if isinstance(node, A.While):
                    return A.While(node.cond, walk_post(node.body))
                if isinstance(node, A.DoWhile):
                    return A.DoWhile(walk_post(node.body), node.cond)
                if isinstance(node, A.Label):
                    return A.Label(node.name, walk_post(node.stmt) if node.stmt is not None else None)
                return node

            fn.body = walk_post(fn.body)
        return fired

    def _read_name_positions(self, node, name):
        return []

    def _r02_temp_copy_propagation(self):
        fired = 0
        for fn in self.funcs:
            fired += self._fold_temps_in_function(fn)
        return fired, []

    # ================================================================== #
    # R03 type-and-signature-recovery
    # ================================================================== #
    def _classify_size_expr(self, e: A.Expr) -> Optional[tuple[str, int, Optional[A.Expr]]]:
        """Return (kind, elem_or_byte_size, count_expr).

        kind: 'array' (scaled size expression) or 'const' (constant byte size).
        """
        e = strip_int_casts(e)
        if isinstance(e, A.Binary) and e.op == "<<":
            k = U.is_int_const(e.right)
            if k is not None and 0 <= k <= 6:
                return ("array", 1 << k, strip_int_casts(e.left))
        if isinstance(e, A.Binary) and e.op == "*":
            cl = U.is_int_const(e.left)
            cr = U.is_int_const(e.right)
            if cr is not None and cr in (1, 2, 4, 8, 16):
                return ("array", cr, strip_int_casts(e.left))
            if cl is not None and cl in (1, 2, 4, 8, 16):
                return ("array", cl, strip_int_casts(e.right))
        if isinstance(e, A.Binary) and e.op == "+":
            pass
        c = U.is_int_const(e)
        if c is not None:
            return ("const", c, None)
        return None

    def _r03_type_and_signature_recovery(self):
        fired = 0
        notes: list[str] = []
        for fn in self.funcs:
            env: dict[str, CType] = {}
            allocs: dict[str, dict] = {}
            # 1) function signature
            rets = [s for s in U.iter_stmts(fn) if isinstance(s, A.Return)]
            if fn.return_type in ("undefined8", "undefined4"):
                if rets and all(r.expr is None or U.is_int_const(r.expr) is not None for r in rets) \
                        and any(r.expr is not None for r in rets):
                    fn.return_type = "int"
                    fired += 1
            if fn.params == ["void"]:
                fn.params = []
            # 2) collect top-level declarations and normalize their base types
            top = fn.body.items
            for idx, d in enumerate(top):
                if not isinstance(d, A.Decl):
                    continue
                new_type = self._normalize_type_text(d.type)
                if new_type != d.type:
                    d.type = new_type
                    fired += 1
                ct = parse_ctype(d.type)
                for it in d.items:
                    if it.dims:
                        env[it.name] = CType(ct.base, ct.ptr + 1)
                    else:
                        env[it.name] = ct
            # 3) allocation observations:  var = operator_new__(size)
            alloc_obs: dict[str, list] = {}
            for s in U.iter_stmts(fn):
                if isinstance(s, A.ExprStmt) and isinstance(s.expr, A.Assign) and s.expr.op == "=":
                    v = U.simple_ident(s.expr.target)
                    if v is None:
                        continue
                    if is_named_call(s.expr.value, {"operator_new__", "operator_new_arr__", "_Znwm", "_Znam"}):
                        info = self._classify_size_expr(s.expr.value.args[0]) if s.expr.value.args else None
                        alloc_obs.setdefault(v, []).append(info)
            # 4) infer pointer types for allocation variables
            for v, obs in alloc_obs.items():
                if v not in env:
                    continue
                ct = env[v]
                if ct.ptr == 0:
                    continue
                inferred = None
                info0 = next((o for o in obs if o is not None and o[0] == "array"), None) \
                    or next((o for o in obs if o is not None), None)
                if info0 is not None:
                    kind, size, count = info0
                    if kind == "array" and size == 4:
                        inferred = CType("int", 1)
                        allocs[v] = {"kind": "array", "elem_size": 4, "count": count}
                    elif kind == "array" and size == 8:
                        # pointer table: does any use dereference the table with
                        # a pointer-to-pointer cast (undefined4 ** / void **)?
                        elem_base = self._table_elem_base(fn, v, env)
                        inferred = CType(elem_base, 2)
                        allocs[v] = {"kind": "table8", "elem_size": 8, "count": count,
                                     "elem_base": elem_base}
                    elif kind == "array" and size in (1, 2):
                        inferred = CType({1: "char", 2: "short"}[size], 1)
                        allocs[v] = {"kind": "array", "elem_size": size, "count": count}
                    elif kind == "const":
                        if size == 4:
                            inferred = CType("int", 1)
                            allocs[v] = {"kind": "const", "elem_size": 4, "count": None, "bytes": size}
                        elif size > 4 and size % 4 == 0:
                            inferred = CType("int", 1)
                            allocs[v] = {"kind": "const", "elem_size": 4,
                                         "count": A.Num(str(size // 4), size // 4), "bytes": size}
                        elif size % 8 == 0 and size >= 16:
                            inferred = CType("long", 1)
                            allocs[v] = {"kind": "const", "elem_size": 8,
                                         "count": A.Num(str(size // 8), size // 8), "bytes": size}
                if inferred is not None and inferred != ct:
                    old = str(ct)
                    env[v] = inferred
                    fired += 1
                    notes.append(f"{fn.name}: {v}: {old} -> {inferred} (from allocation size)")
            # 5) rewrite declarations with inferred types
            new_top = []
            for d in top:
                if not isinstance(d, A.Decl):
                    new_top.append(d)
                    continue
                groups: dict[str, list[A.DeclItem]] = {}
                order: list[str] = []
                for it in d.items:
                    if it.dims:
                        ts = format_ctype(env.get(it.name, parse_ctype(d.type)).deref()) \
                            if env.get(it.name, parse_ctype(d.type)).ptr > 0 else d.type
                    else:
                        ts = format_ctype(env.get(it.name, parse_ctype(d.type)))
                    if ts not in groups:
                        groups[ts] = []
                        order.append(ts)
                    groups[ts].append(it)
                for ts in order:
                    new_top.append(A.Decl(ts, groups[ts]))
            fn.body = A.Block(new_top)
            self.envs[fn.name] = env
            self.allocs[fn.name] = allocs
        return fired, notes

    def _table_elem_base(self, fn: A.FunctionDef, v: str, env: dict[str, CType]) -> str:
        """For an 8-byte-stride table variable, infer the base type of its elements."""
        # look for casts of the form *(undefined4 **)(v + i*8) / *(int **)(...) / *(void **)(...)
        for e in U.iter_exprs(fn.body):
            if isinstance(e, A.Cast):
                ct = parse_ctype(e.type)
                if ct.ptr >= 2 and v in U.used_names(e.expr):
                    if ct.base in ("undefined4", "int"):
                        return "int"
                    if ct.base in ("undefined8", "long", "void"):
                        return "int"
            if isinstance(e, A.Assign) and is_named_call(e.value, {"operator_new__", "operator_new_arr__"}):
                pass
        return "int"

    @staticmethod
    def _normalize_type_text(text: str) -> str:
        ct = parse_ctype(text)
        nb = GHIDRA_TYPE_MAP.get(ct.base, ct.base)
        return format_ctype(CType(nb, ct.ptr))

    # ------------------------------------------------------------------ #
    # expression type inference
    # ------------------------------------------------------------------ #
    def _infer_type(self, e: A.Expr, env: dict[str, CType]) -> Optional[CType]:
        if isinstance(e, A.Name):
            if not e.scope:
                return env.get(e.name)
            return None
        if isinstance(e, A.Num):
            return CType("int") if isinstance(e.value, int) else CType("double")
        if isinstance(e, A.Cast):
            return parse_ctype(e.type)
        if isinstance(e, A.Index):
            bt = self._infer_type(e.base, env)
            if bt is not None and bt.ptr >= 1:
                return bt.deref()
            return None
        if isinstance(e, A.Unary):
            if e.op == "*":
                t = self._infer_type(e.operand, env)
                if t is not None and t.ptr >= 1:
                    return t.deref()
                return None
            if e.op == "&":
                t = self._infer_type(e.operand, env)
                return t.addr_of() if t is not None else None
            return self._infer_type(e.operand, env)
        if isinstance(e, A.Postfix):
            return self._infer_type(e.operand, env)
        if isinstance(e, A.Binary):
            if e.op in ("<", "<=", ">", ">=", "==", "!=", "&&", "||"):
                return CType("int")
            lt = self._infer_type(e.left, env)
            rt = self._infer_type(e.right, env)
            if is_float_type(lt) or is_float_type(rt):
                return CType("double")
            return CType("int")
        if isinstance(e, A.Ternary):
            return self._infer_type(e.then, env) or self._infer_type(e.other, env)
        if isinstance(e, A.Assign):
            return self._infer_type(e.target, env)
        if isinstance(e, A.Call):
            if isinstance(e.func, A.Name):
                base = e.func.base
                if base in ("std::min", "std::max") and e.args:
                    inner = self._infer_type(e.args[0], env)
                    return inner
                if base in ("operator_new__", "operator_new_arr__", "malloc", "calloc"):
                    return CType("void", 1)
            return None
        if isinstance(e, A.New):
            ct = parse_ctype(e.elem_type)
            return CType(ct.base, ct.ptr + 1)
        if isinstance(e, A.Member):
            return None
        return None

    # ------------------------------------------------------------------ #
    # address linearization / indexing
    # ------------------------------------------------------------------ #
    def _linearize(self, e: A.Expr, env: dict[str, CType]) -> Optional[Lin]:
        e = strip_int_casts(e)
        if isinstance(e, A.Num):
            if isinstance(e.value, int):
                return Lin(const=e.value)
            return None
        t = self._infer_type(e, env)
        if not isinstance(e, A.Cast) and t is not None and t.ptr >= 1:
            return Lin(base=e)
        if isinstance(e, A.Binary):
            if e.op == "+":
                la = self._linearize(e.left, env)
                lb = self._linearize(e.right, env)
                if la is None or lb is None:
                    return None
                return _combine(la, lb)
            if e.op == "-":
                la = self._linearize(e.left, env)
                lb = self._linearize(e.right, env)
                if la is None or lb is None:
                    return None
                if lb.base is not None or lb.terms:
                    return None
                la.const -= lb.const
                return la
            if e.op == "*":
                cl = U.is_int_const(e.left)
                cr = U.is_int_const(e.right)
                if cl is not None:
                    return self._scaled(e.right, cl, env)
                if cr is not None:
                    return self._scaled(e.left, cr, env)
                return None
            if e.op == "<<":
                cr = U.is_int_const(e.right)
                if cr is not None and 0 <= cr <= 12:
                    return self._scaled(e.left, 1 << cr, env)
                return None
        if t is not None and t.ptr == 0 and is_int_type(t):
            return Lin(terms=[(1, e)])
        return None

    def _scaled(self, other: A.Expr, c: int, env: dict[str, CType]) -> Optional[Lin]:
        other = strip_int_casts(other)
        ot = self._infer_type(other, env)
        if ot is not None and ot.ptr >= 1:
            return None
        if c == 0:
            return Lin(const=0)
        return Lin(terms=[(c, other)])

    def _build_index(self, lin: Lin, elem_sz: int) -> Optional[A.Expr]:
        if lin.const % elem_sz != 0:
            return None
        parts: list[A.Expr] = []
        for coeff, expr in lin.terms:
            if coeff % elem_sz != 0:
                return None
            k = coeff // elem_sz
            if k == 0:
                continue
            if k == 1:
                parts.append(expr)
            else:
                parts.append(A.Binary("*", A.Num(str(k), k), expr))
        c = lin.const // elem_sz
        if c != 0:
            parts.append(A.Num(str(c), c))
        if not parts:
            return A.Num("0", 0)
        out = parts[0]
        for p in parts[1:]:
            out = A.Binary("+", out, p)
        return out

    def _try_index(self, addr: A.Expr, load_type: CType, env: dict[str, CType]) -> Optional[A.Expr]:
        lin = self._linearize(addr, env)
        if lin is None or lin.base is None:
            return None
        bt = self._infer_type(lin.base, env)
        if bt is None or bt.ptr < 1:
            return None
        if bt.ptr == 1 and bt.base == "void":
            return None
        et = bt.deref()
        sz_e = type_size(et)
        if load_type.ptr == 0 and load_type.base == "void":
            # opaque `*(void **)addr` pointer load: size is one machine pointer
            sz_l = 8
        else:
            sz_l = type_size(load_type)
        if sz_e is None or sz_l is None or sz_e != sz_l or sz_e <= 0:
            return None
        idx = self._build_index(lin, sz_e)
        if idx is None:
            return None
        return A.Index(lin.base, idx)

    def _addr_to_lvalue(self, e: A.Expr, env: dict[str, CType]) -> Optional[A.Expr]:
        if isinstance(e, A.Unary) and e.op == "&":
            inner = e.operand
            if isinstance(inner, (A.Name, A.Index)):
                return inner
            return None
        if isinstance(e, A.Cast):
            t = parse_ctype(e.type)
            if t.ptr >= 1:
                return self._try_index(e.expr, t.deref(), env)
            return None
        if isinstance(e, (A.Name, A.Index)):
            if isinstance(e, A.Name):
                t = env.get(e.name)
                if t is not None and t.ptr >= 1:
                    return A.Index(e, A.Num("0", 0))
            return e
        # already-scaled C pointer arithmetic: ptr + i  ->  ptr[i]
        if isinstance(e, A.Binary) and e.op == "+":
            lt = self._infer_type(e.left, env)
            rt = self._infer_type(e.right, env)
            if lt is not None and lt.ptr >= 1 and rt is not None and rt.ptr == 0 and is_int_type(rt):
                return A.Index(e.left, e.right)
            if rt is not None and rt.ptr >= 1 and lt is not None and lt.ptr == 0 and is_int_type(lt):
                return A.Index(e.right, e.left)
        return None

    # ================================================================== #
    # R04 pointer-arith-to-index
    # ================================================================== #
    def _r04_pointer_arith_to_index(self):
        fired = 0
        notes: list[str] = []
        for fn in self.funcs:
            env = self.envs.get(fn.name, {})

            def fn_expr(e):
                nonlocal fired
                if isinstance(e, A.Unary) and e.op == "*" and isinstance(e.operand, A.Cast):
                    t = parse_ctype(e.operand.type)
                    if t.ptr >= 1:
                        res = self._try_index(e.operand.expr, t.deref(), env)
                        if res is not None:
                            fired += 1
                            return res
                if isinstance(e, A.Unary) and e.op == "*" and not isinstance(e.operand, A.Cast):
                    if isinstance(e.operand, A.Call):
                        return None   # e.g. *std::min<int>(...) is handled by R05
                    if isinstance(e.operand, A.Binary):
                        lv = self._addr_to_lvalue(e.operand, env)
                        if lv is not None and isinstance(lv, A.Index):
                            fired += 1
                            return lv
                        return None
                    t = self._infer_type(e.operand, env)
                    if t is not None and t.ptr >= 1 and not (t.ptr == 1 and t.base == "void"):
                        fired += 1
                        return A.Index(e.operand, A.Num("0", 0))
                return None

            fn.body = U.map_stmt_exprs(fn.body, fn_expr)
        return fired, notes

    # ================================================================== #
    # R05 minmax-reference-lowering
    # ================================================================== #
    def _r05_minmax_reference_lowering(self):
        fired = 0
        notes: list[str] = []
        for fn in self.funcs:
            env = self.envs.get(fn.name, {})

            def fn_expr(e):
                nonlocal fired
                if isinstance(e, A.Unary) and e.op == "*" and isinstance(e.operand, A.Call):
                    call = e.operand
                    if isinstance(call.func, A.Name) and call.func.base in ("std::min", "std::max") \
                            and len(call.args) == 2:
                        vals = []
                        for a in call.args:
                            lv = self._addr_to_lvalue(a, env)
                            if lv is None:
                                return None
                            vals.append(lv)
                        fired += 1
                        op = call.func.name  # min or max
                        return A.Call(A.Name(["std"], op), vals)
                return None

            fn.body = U.map_stmt_exprs(fn.body, fn_expr)
        return fired, notes

    # ================================================================== #
    # R06 io-idiom-reconstruction
    # ================================================================== #
    def _io_stream_base(self, e: A.Expr, op: str) -> Optional[str]:
        """Return 'cin'/'cout' if e is the stream operand root, else None."""
        while isinstance(e, A.Cast):
            e = e.expr
        if isinstance(e, A.Name):
            if e.scope == ["std"] and e.name == ("cin" if op == ">>" else "cout"):
                return "cin" if op == ">>" else "cout"
            return None
        if isinstance(e, A.Call) and isinstance(e.func, A.Name):
            if e.func.base in ("std::istream::operator>>", "std::ostream::operator<<"):
                return self._io_stream_base(e.args[0], op)
        return None

    def _flatten_io(self, e: A.Expr) -> Optional[tuple[str, list[A.Expr]]]:
        while isinstance(e, A.Cast):
            e = e.expr
        if not (isinstance(e, A.Call) and isinstance(e.func, A.Name)):
            return None
        base = e.func.base
        if base in ("std::istream::operator>>", "std::operator>>") and len(e.args) == 2:
            op = ">>"
        elif base in ("std::ostream::operator<<", "std::operator<<") and len(e.args) == 2:
            op = "<<"
        else:
            return None
        stream = e.args[0]
        target = e.args[1]
        if self._is_plain_stream(stream, op):
            return (op, [target])
        inner = self._flatten_io(stream)
        if inner is None:
            return None
        return (inner[0], inner[1] + [target])

    def _is_plain_stream(self, e: A.Expr, op: str) -> bool:
        while isinstance(e, A.Cast):
            e = e.expr
        return (isinstance(e, A.Name) and e.scope == ["std"]
                and e.name == ("cin" if op == ">>" else "cout"))

    def _io_arg_lvalue(self, arg: A.Expr, env: dict[str, CType]) -> Optional[A.Expr]:
        lv = self._addr_to_lvalue(arg, env)
        if lv is not None:
            return lv
        return None

    def _normalize_out_operand(self, e: A.Expr) -> A.Expr:
        if isinstance(e, A.Name) and e.base == "std::endl":
            return A.Name(["std"], "endl")
        return e

    def _r06_io_idiom_reconstruction(self):
        fired = 0
        notes: list[str] = []
        out_bases = ("std::ostream::operator<<", "std::operator<<")
        in_bases = ("std::istream::operator>>", "std::operator>>")

        for fn in self.funcs:
            env = self.envs.get(fn.name, {})

            def stream_root(e: A.Expr, op: str) -> Optional[str]:
                while isinstance(e, A.Cast):
                    e = e.expr
                if isinstance(e, A.Name) and e.scope == ["std"] \
                        and e.name == ("cin" if op == ">>" else "cout"):
                    return "cin" if op == ">>" else "cout"
                return None

            def match_chain_run(items, i):
                """Match a run of statements building a stream chain through a
                reassigned temporary: v = op(cout, a); v = op(v, b); ..."""
                it = items[i]
                if not (isinstance(it, A.ExprStmt) and isinstance(it.expr, A.Assign)
                        and it.expr.op == "="):
                    return None
                v = U.simple_ident(it.expr.target)
                if v is None:
                    return None
                v = v  # temp variable
                rhs = it.expr.value
                while isinstance(rhs, A.Cast):
                    rhs = rhs.expr
                if not (isinstance(rhs, A.Call) and isinstance(rhs.func, A.Name) and len(rhs.args) == 2):
                    return None
                base = rhs.func.base
                if base in out_bases:
                    op, direction = "<<", "out"
                    continue_bases = out_bases
                elif base in in_bases:
                    op, direction = ">>", "in"
                    continue_bases = in_bases
                else:
                    return None
                if stream_root(rhs.args[0], op) is None:
                    return None
                operands = [rhs.args[1]]
                j = i + 1
                consumed_occ = 1   # target occurrence
                while j < len(items):
                    st = items[j]
                    if not isinstance(st, A.ExprStmt):
                        break
                    ex = st.expr
                    nxt_v = None
                    call = None
                    if isinstance(ex, A.Assign) and ex.op == "=":
                        nxt_v = U.simple_ident(ex.target)
                        if nxt_v != v:
                            break
                        rhs2 = ex.value
                        while isinstance(rhs2, A.Cast):
                            rhs2 = rhs2.expr
                        call = rhs2
                        consumed_occ += 1   # target
                    else:
                        call = ex
                    if not (isinstance(call, A.Call) and isinstance(call.func, A.Name)
                            and call.func.base in continue_bases and len(call.args) == 2):
                        break
                    if U.simple_ident(call.args[0]) != v:
                        break
                    operands.append(call.args[1])
                    consumed_occ += 1   # stream argument occurrence
                    j += 1
                    if nxt_v is None:
                        break   # a non-assigning final call ends the run
                if j == i + 1:
                    return None
                # all uses of v in the function must be inside this run
                if U.count_name(fn.body, v) != consumed_occ:
                    return None
                if direction == "in":
                    lvs = []
                    for t in operands:
                        lv = self._io_arg_lvalue(t, env)
                        if lv is None:
                            return None
                        lvs.append(lv)
                    return A.IoChain("in", lvs), j
                return A.IoChain("out", [self._normalize_out_operand(t) for t in operands]), j

            def process_block(block: A.Block) -> A.Block:
                nonlocal fired
                items = []
                src_items = block.items
                i = 0
                while i < len(src_items):
                    it = rewrite_stmt_children(src_items[i])
                    # 1) run of reassignments through a stream temp
                    chain_run = match_chain_run(src_items, i)
                    if chain_run is not None:
                        chain, nxt = chain_run
                        fired += 1
                        items.append(chain)
                        i = nxt
                        continue
                    if isinstance(it, A.ExprStmt):
                        chain = self._flatten_io(it.expr)
                        if chain is not None:
                            op, targets = chain
                            if op == ">>":
                                lvs = []
                                ok = True
                                for t in targets:
                                    lv = self._io_arg_lvalue(t, env)
                                    if lv is None:
                                        ok = False
                                        break
                                    lvs.append(lv)
                                if ok:
                                    fired += 1
                                    items.append(A.IoChain("in", lvs))
                                    i += 1
                                    continue
                            else:
                                fired += 1
                                items.append(A.IoChain("out", [self._normalize_out_operand(t) for t in targets]))
                                i += 1
                                continue
                    items.append(it)
                    i += 1
                return A.Block(items)

            def rewrite_stmt_children(node):
                if isinstance(node, A.Block):
                    return process_block(node)
                if isinstance(node, A.If):
                    return A.If(node.cond, rewrite_stmt_children(node.then),
                                rewrite_stmt_children(node.other) if node.other is not None else None)
                if isinstance(node, A.For):
                    return A.For(node.init, node.cond, node.update, rewrite_stmt_children(node.body))
                if isinstance(node, A.While):
                    return A.While(node.cond, rewrite_stmt_children(node.body))
                if isinstance(node, A.DoWhile):
                    return A.DoWhile(rewrite_stmt_children(node.body), node.cond)
                if isinstance(node, A.Label):
                    return A.Label(node.name, rewrite_stmt_children(node.stmt) if node.stmt is not None else None)
                return node

            fn.body = rewrite_stmt_children(fn.body)
        return fired, notes

    # ================================================================== #
    # R07 null-delete-unwrap
    # ================================================================== #
    def _r07_null_delete_unwrap(self):
        fired = 0
        notes: list[str] = []
        for fn in self.funcs:
            def fn_stmt(s):
                nonlocal fired
                if isinstance(s, A.If) and s.other is None and isinstance(s.cond, A.Binary) \
                        and s.cond.op == "!=":
                    a, b = s.cond.left, s.cond.right
                    ptr = None
                    if U.is_zero_expr(b):
                        ptr = a
                    elif U.is_zero_expr(a):
                        ptr = b
                    if ptr is None:
                        return None
                    inner = single_stmt(s.then)
                    if inner is None:
                        return None
                    # delete call (before R08) or Delete statement (after R08)
                    arg = None
                    repl = None
                    if isinstance(inner, A.ExprStmt) and is_named_call(
                            inner.expr, {"operator_delete__", "operator_delete", "_ZdlPv", "_ZdaPv"}) \
                            and inner.expr.args:
                        arg = inner.expr.args[0]
                        repl = inner
                    elif isinstance(inner, A.Delete):
                        arg = inner.expr
                        repl = inner
                    if arg is None:
                        return None
                    if U.expr_equal(strip_int_casts(arg), strip_int_casts(ptr)):
                        fired += 1
                        return repl
                return None
            fn.body = map_statements(fn.body, fn_stmt)
        return fired, notes

    # ================================================================== #
    # R08 allocation-idiom-recovery
    # ================================================================== #
    def _new_expr_for_size(self, sz: A.Expr, target_type: Optional[CType]) -> Optional[A.New]:
        info = self._classify_size_expr(sz)
        if info is None:
            return None
        kind, size, count = info
        if kind == "array":
            if target_type is not None and target_type.ptr >= 2:
                elem = format_ctype(target_type.deref())
            elif target_type is not None and target_type.ptr == 1:
                elem = target_type.base
            else:
                elem = {1: "char", 2: "short", 4: "int", 8: "long"}.get(size, "int")
            return A.New(elem, count)
        # constant byte size
        if size == 4:
            return A.New("int", None)
        if size > 4 and size % 4 == 0:
            elem = target_type.base if (target_type is not None and target_type.ptr == 1) else "int"
            return A.New(elem, A.Num(str(size // 4), size // 4))
        if size % 8 == 0 and size >= 16:
            elem = target_type.base if (target_type is not None and target_type.ptr == 1) else "long"
            return A.New(elem, A.Num(str(size // 8), size // 8))
        return None

    def _r08_allocation_idiom_recovery(self):
        fired = 0
        notes: list[str] = []
        skipped = 0
        for fn in self.funcs:
            env = self.envs.get(fn.name, {})
            allocs = self.allocs.get(fn.name, {})

            def fn_expr(e):
                nonlocal fired, skipped
                if isinstance(e, A.Assign) and e.op == "=":
                    if is_named_call(e.value, {"operator_new__", "operator_new_arr__"}):
                        if e.value.args:
                            tt = self._infer_type(e.target, env)
                            new = self._new_expr_for_size(e.value.args[0], tt)
                            if new is not None:
                                fired += 1
                                return A.Assign("=", e.target, new)
                            skipped += 1
                        return None
                return None

            fn.body = U.map_stmt_exprs(fn.body, fn_expr)
            for e in U.iter_exprs(fn.body):
                if is_named_call(e, {"operator_new__", "operator_new_arr__"}):
                    skipped += 1

            def is_array_delete(arg: A.Expr) -> bool:
                if isinstance(arg, A.Index):
                    return True
                v = U.simple_ident(arg)
                if v is not None and v in allocs:
                    info = allocs[v]
                    if info["kind"] in ("array", "table8"):
                        return True
                    if info["kind"] == "const" and info.get("bytes", 0) > 4:
                        return True
                    return False
                return True   # conservative: Ghidra names both new[] and new the same

            def fn_stmt(s):
                nonlocal fired
                if isinstance(s, A.ExprStmt) and is_named_call(
                        s.expr, {"operator_delete__", "operator_delete", "_ZdlPv", "_ZdaPv"}) and s.expr.args:
                    fired += 1
                    return A.Delete(s.expr.args[0], is_array_delete(s.expr.args[0]))
                return None

            fn.body = map_statements(fn.body, fn_stmt)
        if skipped:
            notes.append(f"left {skipped} operator_new__ call(s) unconverted (size pattern not recognised)")
        return fired, notes

    # ================================================================== #
    # R09 branch-to-select-lowering
    # ================================================================== #
    def _r09_branch_to_select_lowering(self):
        fired = 0
        notes: list[str] = []
        for fn in self.funcs:
            env = self.envs.get(fn.name, {})

            def fn_stmt(s):
                nonlocal fired
                if not (isinstance(s, A.If) and s.other is None and isinstance(s.cond, A.Binary)):
                    return None
                if s.cond.op not in ("<", "<=", ">", ">="):
                    return None
                inner = single_stmt(s.then)
                if not (isinstance(inner, A.ExprStmt) and isinstance(inner.expr, A.Assign)
                        and inner.expr.op == "="):
                    return None
                a, b = s.cond.left, s.cond.right
                target, value = inner.expr.target, inner.expr.value
                op_min = s.cond.op in ("<", "<=")
                pick = None
                if U.expr_equal(target, b) and U.expr_equal(value, a):
                    pick = "min" if op_min else "max"
                elif U.expr_equal(target, a) and U.expr_equal(value, b):
                    pick = "max" if op_min else "min"
                if pick is None:
                    return None
                fired += 1
                return A.ExprStmt(A.Assign("=", target,
                                           A.Call(A.Name(["std"], pick), [a, b])))

            fn.body = map_statements(fn.body, fn_stmt)
        return fired, notes

    # ================================================================== #
    # R10 masked-shift-cleanup
    # ================================================================== #
    def _is_log2_expr(self, e: A.Expr, log_vars: Optional[set] = None) -> bool:
        e = strip_int_casts(e)
        if isinstance(e, A.Binary) and e.op == "/":
            r = e.right
            if isinstance(r, A.Num) and isinstance(r.value, (int, float)) \
                    and abs(float(r.value) - 0.6931471805599453) < 1e-9:
                num = strip_int_casts(e.left)
                if isinstance(num, A.Call) and isinstance(num.func, A.Name) \
                        and (num.func.name == "log" or num.func.base == "std::log"):
                    return True
                if log_vars and isinstance(num, A.Name) and not num.scope and num.name in log_vars:
                    return True
        return False

    def _collect_ranges(self, fn: A.FunctionDef):
        ranges: dict[str, tuple[int, int]] = {}
        defs: dict[str, list[A.Expr]] = {}
        for s in U.iter_stmts(fn):
            if isinstance(s, A.Decl):
                for it in s.items:
                    if it.init is not None:
                        defs.setdefault(it.name, []).append(it.init)
            elif isinstance(s, A.ExprStmt) and isinstance(s.expr, A.Assign) and s.expr.op == "=":
                v = U.simple_ident(s.expr.target)
                if v is not None:
                    defs.setdefault(v, []).append(s.expr.value)

        def is_log_call(d) -> bool:
            d = strip_int_casts(d)
            return (isinstance(d, A.Call) and isinstance(d.func, A.Name)
                    and (d.func.name == "log" or d.func.base == "std::log"))
        log_vars = {v for v, ds in defs.items() if ds and all(is_log_call(d) for d in ds)}

        def is_inc_update(update: Optional[A.Expr], v: str) -> bool:
            if update is None:
                return False
            if isinstance(update, A.Postfix) and update.op == "++" and U.simple_ident(update.operand) == v:
                return True
            if isinstance(update, A.Assign):
                t = U.simple_ident(update.target)
                if t != v:
                    return False
                if update.op == "+=" and U.is_int_const(update.value) == 1:
                    return True
                if update.op == "=" and isinstance(update.value, A.Binary) and update.value.op == "+":
                    if U.simple_ident(update.value.left) == v and U.is_int_const(update.value.right) == 1:
                        return True
                    if U.simple_ident(update.value.right) == v and U.is_int_const(update.value.left) == 1:
                        return True
            return False

        def block_inc_vars(block) -> set[str]:
            out: set[str] = set()
            if not isinstance(block, A.Block):
                return out
            for it in block.items:
                if isinstance(it, A.ExprStmt) and isinstance(it.expr, A.Assign) and it.expr.op == "=":
                    v = U.simple_ident(it.expr.target)
                    if v is not None and is_inc_update(it.expr, v):
                        out.add(v)
            return out

        def walk(node, outer_consts=None):
            if node is None:
                return
            if isinstance(node, A.Block):
                last_const: dict[str, int] = dict(outer_consts or {})
                for it in node.items:
                    if isinstance(it, A.ExprStmt) and isinstance(it.expr, A.Assign) and it.expr.op == "=":
                        v = U.simple_ident(it.expr.target)
                        k = U.is_int_const(it.expr.value)
                        if v is not None:
                            if k is not None:
                                last_const[v] = k
                            else:
                                last_const.pop(v, None)
                    if isinstance(it, A.For) and isinstance(it.cond, A.Binary):
                        init = it.init
                        v = None
                        a = None
                        if isinstance(init, A.ExprStmt) and isinstance(init.expr, A.Assign) and init.expr.op == "=":
                            v = U.simple_ident(init.expr.target)
                            a = U.is_int_const(init.expr.value)
                        elif isinstance(init, A.Decl) and len(init.items) == 1 and init.items[0].init is not None:
                            v = init.items[0].name
                            a = U.is_int_const(init.items[0].init)
                        c = it.cond
                        if v is not None and a is not None:
                            if c.op in ("<=", "<") and U.simple_ident(c.left) == v and U.is_int_const(c.right) is not None:
                                b = U.is_int_const(c.right)
                                hi = b if c.op == "<=" else b - 1
                                if is_inc_update(it.update, v) and a <= hi:
                                    ranges[v] = (a, hi)
                            elif c.op in (">=", ">") and U.simple_ident(c.right) == v and U.is_int_const(c.left) is not None:
                                b = U.is_int_const(c.left)
                                lo = b if c.op == ">=" else b + 1
                                if is_inc_update(it.update, v) and lo <= a:
                                    ranges[v] = (lo, a)
                    if isinstance(it, (A.DoWhile, A.While)):
                        cond = it.cond
                        incs = set()
                        if isinstance(it.body, A.Block):
                            incs |= block_inc_vars(it.body)
                        if isinstance(cond, A.Binary):
                            if cond.op == "!=":
                                v = U.simple_ident(cond.left)
                                k = U.is_int_const(cond.right)
                                if v is None or k is None:
                                    v = U.simple_ident(cond.right)
                                    k = U.is_int_const(cond.left)
                                if v is not None and k is not None and v in incs and v in last_const:
                                    a = last_const[v]
                                    if a <= k - 1:
                                        ranges[v] = (a, k - 1)
                            elif cond.op in ("<=", "<"):
                                v = U.simple_ident(cond.left)
                                k = U.is_int_const(cond.right)
                                if v is not None and k is not None and v in incs and v in last_const:
                                    hi = k if cond.op == "<=" else k - 1
                                    if last_const[v] <= hi:
                                        ranges[v] = (last_const[v], hi)
                    walk(it, last_const)
                return
            if isinstance(node, A.If):
                walk(node.then, outer_consts)
                walk(node.other, outer_consts)
            elif isinstance(node, A.For):
                walk(node.body, outer_consts)
            elif isinstance(node, (A.While, A.DoWhile)):
                walk(node.body, outer_consts)
            elif isinstance(node, A.Label):
                walk(node.stmt, outer_consts)

        walk(fn.body)

        for v, ds in defs.items():
            if ds and all(self._is_log2_expr(d, log_vars) for d in ds) and v not in ranges:
                ranges[v] = (0, 31)
        return ranges, log_vars

    def _r10_masked_shift_cleanup(self):
        fired = 0
        notes: list[str] = []
        skipped = 0
        for fn in self.funcs:
            ranges, log_vars = self._collect_ranges(fn)

            def clean_count(x: A.Expr):
                """Return (new_expr, lo, hi) with the x86 shift mask removed, or None."""
                if isinstance(x, A.Cast):
                    t = parse_ctype(x.type)
                    if t.ptr == 0 and is_int_type(t):
                        inner = clean_count(x.expr)
                        if inner is None:
                            return None
                        ex, lo, hi = inner
                        if 0 <= lo and hi <= 255:
                            return ex, lo, hi
                        return None
                    return None
                if isinstance(x, A.Binary) and x.op == "-":
                    c = U.is_int_const(x.right)
                    if c is not None and c >= 0:
                        inner = clean_count(x.left)
                        if inner is None:
                            return None
                        ex, lo, hi = inner
                        return A.Binary("-", ex, A.Num(str(c), c)), lo - c, hi - c
                    return None
                v = U.simple_ident(x)
                if v is not None:
                    if v in ranges:
                        lo, hi = ranges[v]
                        return x, lo, hi
                    return None
                if self._is_log2_expr(x, log_vars):
                    return A.Cast("int", x), 0, 31
                return None

            def fn_expr(e):
                nonlocal fired, skipped
                if isinstance(e, A.Binary) and e.op == "<<" and isinstance(e.right, A.Binary) \
                        and e.right.op == "&" and U.is_int_const(e.right.right) == 0x1F:
                    res = clean_count(e.right.left)
                    if res is not None and 0 <= res[1] and res[2] <= 31:
                        fired += 1
                        return A.Binary("<<", e.left, res[0])
                    skipped += 1
                    return None
                if isinstance(e, A.Binary) and e.op == "<<" and isinstance(e.right, A.Binary) \
                        and e.right.op == "&" and U.is_int_const(e.right.left) == 0x1F:
                    res = clean_count(e.right.right)
                    if res is not None and 0 <= res[1] and res[2] <= 31:
                        fired += 1
                        return A.Binary("<<", e.left, res[0])
                    skipped += 1
                return None

            fn.body = U.map_stmt_exprs(fn.body, fn_expr)
        if skipped:
            notes.append(f"{skipped} masked shift(s) left intact (shift-count range not provable)")
        return fired, notes

    # ================================================================== #
    # R11 constant-and-loop-normalization
    # ================================================================== #
    def _r11_constant_and_loop_normalization(self):
        fired = 0
        notes: list[str] = []
        for fn in self.funcs:
            # 1) loop normalization first (needs the original hex literal text:
            #    Ghidra prints `k < 0x11` where the source typically had `k <= 16`)
            def fn_stmt(s):
                nonlocal fired
                if isinstance(s, A.For):
                    cond = s.cond
                    if isinstance(cond, A.Binary) and cond.op == "<" and U.simple_ident(cond.left) is not None:
                        k = U.is_int_const(cond.right)
                        if k is not None and k > 0 and isinstance(cond.right, A.Num) \
                                and cond.right.text.lower().startswith("0x"):
                            s.cond = A.Binary("<=", cond.left, A.Num(str(k - 1), k - 1))
                            fired += 1
                    upd = s.update
                    if isinstance(upd, A.Assign) and upd.op == "=" and isinstance(upd.value, A.Binary) \
                            and upd.value.op == "+":
                        v = U.simple_ident(upd.target)
                        if v is not None:
                            if U.simple_ident(upd.value.left) == v and U.is_int_const(upd.value.right) == 1:
                                s.update = A.Postfix("++", A.Name([], v))
                                fired += 1
                            elif U.simple_ident(upd.value.right) == v and U.is_int_const(upd.value.left) == 1:
                                s.update = A.Postfix("++", A.Name([], v))
                                fired += 1
                            elif U.simple_ident(upd.value.left) == v and U.is_int_const(upd.value.right) == -1:
                                s.update = A.Postfix("--", A.Name([], v))
                                fired += 1
                return None

            fn.body = map_statements(fn.body, fn_stmt)

            # 2) arithmetic/constant normalization
            def fn_expr(e):
                nonlocal fired
                if isinstance(e, A.Binary) and e.op == "+":
                    v = U.is_int_const(e.right)
                    if v is not None and v < 0:
                        fired += 1
                        return A.Binary("-", e.left, A.Num(str(-v), -v))
                    v = U.is_int_const(e.left)
                    if v is not None and v < 0:
                        fired += 1
                        return A.Binary("-", e.right, A.Num(str(-v), -v))
                if isinstance(e, A.Binary) and e.op == "-":
                    v = U.is_int_const(e.right)
                    if v is not None and v < 0:
                        fired += 1
                        return A.Binary("+", e.left, A.Num(str(-v), -v))
                if isinstance(e, A.Unary) and e.op == "-" and isinstance(e.operand, A.Num) \
                        and isinstance(e.operand.value, int):
                    # keep negative literals as a single Num node
                    return A.Num(str(-e.operand.value), -e.operand.value)
                if isinstance(e, A.Num) and isinstance(e.value, int) and \
                        e.text.lower().startswith("0x") and 0 <= e.value <= 0xFFFF:
                    fired += 1
                    return A.Num(str(e.value), e.value)
                return None

            fn.body = U.map_stmt_exprs(fn.body, fn_expr)
        return fired, notes

    # ================================================================== #
    # R12 scope-local-declarations
    # ================================================================== #
    @staticmethod
    def _collect_use_paths(node, v: str, path=None, acc=None):
        if node is None:
            return acc if acc is not None else []
        if path is None:
            path = []
            acc = []
        if isinstance(node, A.Block):
            p = path + [node]
            for it in node.items:
                Cleaner._collect_use_paths(it, v, p, acc)
            return acc
        if isinstance(node, A.Decl):
            p = path + [node]
            for it in node.items:
                if it.init is not None and U.count_name(it.init, v) > 0:
                    acc.append((p, node))
            return acc
        if isinstance(node, A.ExprStmt):
            if U.count_name(node.expr, v) > 0:
                acc.append((path + [node], node))
            return acc
        if isinstance(node, A.If):
            p = path + [node]
            if U.count_name(node.cond, v) > 0:
                acc.append((p, node))
            Cleaner._collect_use_paths(node.then, v, p, acc)
            if node.other is not None:
                Cleaner._collect_use_paths(node.other, v, p, acc)
            return acc
        if isinstance(node, A.For):
            p = path + [node]
            if node.init is not None:
                Cleaner._collect_use_paths(node.init, v, p, acc)
            if node.cond is not None and U.count_name(node.cond, v) > 0:
                acc.append((p, node))
            if node.body is not None:
                Cleaner._collect_use_paths(node.body, v, p, acc)
            if node.update is not None and U.count_name(node.update, v) > 0:
                acc.append((p, node))
            return acc
        if isinstance(node, A.While):
            p = path + [node]
            if U.count_name(node.cond, v) > 0:
                acc.append((p, node))
            Cleaner._collect_use_paths(node.body, v, p, acc)
            return acc
        if isinstance(node, A.DoWhile):
            p = path + [node]
            Cleaner._collect_use_paths(node.body, v, p, acc)
            if U.count_name(node.cond, v) > 0:
                acc.append((p, node))
            return acc
        if isinstance(node, A.Label):
            if node.stmt is not None:
                Cleaner._collect_use_paths(node.stmt, v, path + [node], acc)
            return acc
        if isinstance(node, (A.Return, A.Delete)):
            if node.expr is not None and U.count_name(node.expr, v) > 0:
                acc.append((path + [node], node))
            return acc
        if isinstance(node, A.IoChain):
            if any(U.count_name(o, v) > 0 for o in node.operands):
                acc.append((path + [node], node))
            return acc
        return acc

    @staticmethod
    def _first_use_order(node, names: set[str]) -> list[str]:
        """Names in first-occurrence order, walking statements in evaluation order
        (declarations count as occurrences of their declared name)."""
        order: list[str] = []
        seen: set[str] = set()

        def add(n: str):
            if n in names and n not in seen:
                seen.add(n)
                order.append(n)

        def walk_expr(e):
            if isinstance(e, A.Name) and not e.scope and not e.template:
                add(e.name)
            if isinstance(e, A.Assign) and isinstance(e.target, A.Name):
                add(e.target.name)
            for c in U.expr_children(e):
                walk_expr(c)

        def walk_stmt(s):
            if s is None:
                return
            if isinstance(s, A.Block):
                for it in s.items:
                    walk_stmt(it)
            elif isinstance(s, A.Decl):
                for it in s.items:
                    add(it.name)
                    if it.init is not None:
                        walk_expr(it.init)
            elif isinstance(s, A.ExprStmt):
                walk_expr(s.expr)
            elif isinstance(s, A.If):
                walk_expr(s.cond)
                walk_stmt(s.then)
                walk_stmt(s.other)
            elif isinstance(s, A.For):
                walk_stmt(s.init)
                if s.cond is not None:
                    walk_expr(s.cond)
                walk_stmt(s.body)
                if s.update is not None:
                    walk_expr(s.update)
            elif isinstance(s, A.While):
                walk_expr(s.cond)
                walk_stmt(s.body)
            elif isinstance(s, A.DoWhile):
                walk_stmt(s.body)
                walk_expr(s.cond)
            elif isinstance(s, A.Label):
                walk_stmt(s.stmt)
            elif isinstance(s, A.Return) and s.expr is not None:
                walk_expr(s.expr)
            elif isinstance(s, A.Delete):
                walk_expr(s.expr)
            elif isinstance(s, A.IoChain):
                for o in s.operands:
                    walk_expr(o)

        walk_stmt(node)
        return order

    @staticmethod
    def _group_decls(vars_types: list[tuple[str, str]]) -> list[A.Decl]:
        """vars_types: [(name, type)] -> grouped Decl statements."""
        out: list[A.Decl] = []
        for name, t in vars_types:
            if out and out[-1].type == t:
                out[-1].items.append(A.DeclItem(name))
            else:
                out.append(A.Decl(t, [A.DeclItem(name)]))
        return out

    def _r12_scope_local_declarations(self):
        moved_for = moved_block = folded = removed_dead = 0
        notes: list[str] = []
        for fn in self.funcs:
            env = self.envs.get(fn.name, {})

            # 1) dead declaration elimination (function-wide)
            def clean_decls(node):
                nonlocal removed_dead
                if node is None:
                    return None
                if isinstance(node, A.Block):
                    new_items = []
                    for it in node.items:
                        it = clean_decls(it)
                        if isinstance(it, A.Decl):
                            kept = []
                            for item in it.items:
                                if item.init is None and U.count_name(fn.body, item.name) == 0:
                                    removed_dead += 1
                                    continue
                                kept.append(item)
                            if kept:
                                new_items.append(A.Decl(it.type, kept))
                            continue
                        new_items.append(it)
                    return A.Block(new_items)
                if isinstance(node, A.If):
                    return A.If(node.cond, clean_decls(node.then),
                                clean_decls(node.other) if node.other is not None else None)
                if isinstance(node, A.For):
                    return A.For(clean_decls(node.init) if node.init is not None else None,
                                 node.cond, node.update, clean_decls(node.body))
                if isinstance(node, A.While):
                    return A.While(node.cond, clean_decls(node.body))
                if isinstance(node, A.DoWhile):
                    return A.DoWhile(clean_decls(node.body), node.cond)
                if isinstance(node, A.Label):
                    return A.Label(node.name, clean_decls(node.stmt) if node.stmt is not None else None)
                return node

            fn.body = clean_decls(fn.body)

            # 2) candidates from top-level declarations
            cands: dict[str, str] = {}   # name -> type
            new_top: list[A.Stmt] = []
            for it in fn.body.items:
                if isinstance(it, A.Decl):
                    kept = []
                    for item in it.items:
                        if not item.dims and item.init is None and not item.name.startswith("__"):
                            cands[item.name] = it.type
                        else:
                            kept.append(item)
                    if kept:
                        new_top.append(A.Decl(it.type, kept))
                else:
                    new_top.append(it)
            fn.body = A.Block(new_top)
            if not cands:
                continue

            order = self._first_use_order(fn.body, set(cands))
            for v in cands:
                if v not in order:
                    order.append(v)

            pending_block: dict[int, tuple[A.Block, list[tuple[str, str]]]] = {}
            root_plain: list[tuple[str, str]] = []
            handled: set[str] = set()

            for v in order:
                uses = self._collect_use_paths(fn.body, v)
                if not uses:
                    handled.add(v)
                    continue
                ctype = cands[v]

                # ---- For-header placement (possibly splitting a shared loop var) ----
                for_cands = []
                for s in U.iter_stmts(fn):
                    if isinstance(s, A.For) and isinstance(s.init, A.ExprStmt) \
                            and isinstance(s.init.expr, A.Assign) and s.init.expr.op == "=" \
                            and U.simple_ident(s.init.expr.target) == v:
                        # the loop's own init assignment counts as a use of v
                        if any(any(x is s for x in p) for p, _ in uses):
                            for_cands.append(s)
                if for_cands:
                    ok = True
                    for p, _ in uses:
                        hit = [F for F in for_cands if any(x is F for x in p)]
                        if len(hit) != 1:
                            ok = False
                            break
                    if ok:
                        for F in for_cands:
                            F.init = A.Decl(ctype, [A.DeclItem(v, init=F.init.expr.value)])
                            moved_for += 1
                        handled.add(v)
                        continue

                # ---- innermost block placement ----
                def all_in(stmt):
                    return all(any(x is stmt for x in p) for p, _ in uses)

                def find_block(block: A.Block) -> A.Block:
                    for it in block.items:
                        if isinstance(it, A.Decl):
                            continue
                        if not all(any(x is it for x in p) for p, _ in uses):
                            continue
                        if isinstance(it, A.Block):
                            return find_block(it)
                        if isinstance(it, A.For):
                            if it.body is not None and all_in(it.body) and isinstance(it.body, A.Block):
                                return find_block(it.body)
                            return block
                        if isinstance(it, A.If):
                            if it.then is not None and all_in(it.then) and isinstance(it.then, A.Block):
                                return find_block(it.then)
                            if it.other is not None and all_in(it.other) and isinstance(it.other, A.Block):
                                return find_block(it.other)
                            return block
                        if isinstance(it, (A.While, A.DoWhile)):
                            if it.body is not None and all_in(it.body) and isinstance(it.body, A.Block):
                                return find_block(it.body)
                            return block
                        return block
                    return block

                B = find_block(fn.body)
                # first direct item in B that mentions v
                first = None
                first_idx = None
                for idx, it in enumerate(B.items):
                    if isinstance(it, A.Decl):
                        continue
                    if U.count_name(it, v) > 0:
                        first = it
                        first_idx = idx
                        break

                # in-place declare-with-initializer
                if isinstance(first, A.ExprStmt) and isinstance(first.expr, A.Assign) \
                        and first.expr.op == "=" and U.simple_ident(first.expr.target) == v \
                        and U.count_name(first.expr.value, v) == 0:
                    B.items[first_idx] = A.Decl(ctype, [A.DeclItem(v, init=first.expr.value)])
                    folded += 1
                    handled.add(v)
                    continue

                # plain declaration placement
                if B is fn.body:
                    root_plain.append((v, ctype))
                    handled.add(v)
                    continue
                in_loop = any(isinstance(node, (A.For, A.While, A.DoWhile))
                              for p, _ in uses for node in p)
                movable = True
                if in_loop:
                    first_is_def = (isinstance(first, A.IoChain) and first.direction == "in"
                                    and any(U.simple_ident(o) == v for o in first.operands))
                    movable = first_is_def
                if movable:
                    slot = pending_block.setdefault(id(B), (B, []))
                    slot[1].append((v, ctype))
                    moved_block += 1
                else:
                    root_plain.append((v, ctype))
                handled.add(v)

            # insert pending block declarations at the top of their blocks
            for _, (B, vars_types) in pending_block.items():
                B.items = self._group_decls(vars_types) + B.items
            if root_plain:
                fn.body.items = self._group_decls(root_plain) + fn.body.items
            # any candidate never seen (e.g. no uses) is dropped
        notes.append(f"dead decls removed: {removed_dead}")
        return moved_for + moved_block + folded, notes

    # ================================================================== #
    # R13 local-naming-heuristics
    # ================================================================== #
    def _r13_local_naming_heuristics(self):
        fired = 0
        notes: list[str] = []
        for fn in self.funcs:
            env = self.envs.get(fn.name, {})
            decl_types: dict[str, str] = {}
            for d in U.iter_stmts(fn):
                if isinstance(d, A.Decl):
                    for it in d.items:
                        decl_types.setdefault(it.name, d.type)
            declared_names = set(decl_types)
            renamable = {n for n in declared_names if self._is_ghidra_placeholder(n)}
            if not renamable:
                continue

            # ---------- role analysis ----------
            role: dict[str, str] = {}
            top_reads: list[str] = []
            loop_reads: list[str] = []

            def walk_io(node, depth):
                if node is None:
                    return
                if isinstance(node, A.Block):
                    for it in node.items:
                        walk_io(it, depth)
                elif isinstance(node, A.IoChain) and node.direction == "in":
                    for o in node.operands:
                        vv = U.simple_ident(o)
                        if vv in declared_names:
                            (top_reads if depth == 0 else loop_reads).append(vv)
                elif isinstance(node, A.For):
                    walk_io(node.body, depth + 1)
                elif isinstance(node, A.If):
                    walk_io(node.then, depth)
                    walk_io(node.other, depth)
                elif isinstance(node, (A.While, A.DoWhile)):
                    walk_io(node.body, depth + 1)
                elif isinstance(node, A.Label):
                    walk_io(node.stmt, depth)

            walk_io(fn.body, 0)
            if len(top_reads) >= 1:
                role[top_reads[0]] = "n"
            if len(top_reads) >= 2:
                role[top_reads[1]] = "q"
            if len(loop_reads) >= 1:
                role[loop_reads[0]] = "l"
            if len(loop_reads) >= 2:
                role[loop_reads[1]] = "r"
            var_role_tag: dict[str, str] = {}
            if len(top_reads) >= 1:
                var_role_tag[top_reads[0]] = "n"
            if len(top_reads) >= 2:
                var_role_tag[top_reads[1]] = "q"

            # shift-count variables
            shift_vars: set[str] = set()
            for e in U.iter_exprs(fn.body):
                if isinstance(e, A.Binary) and e.op == "<<":
                    for nm in U.used_names(e.right):
                        if nm in declared_names:
                            shift_vars.add(nm)
            # loop-bound roles
            bound_role: dict[str, str] = {}
            def tag_of(v: Optional[str]) -> Optional[str]:
                if v in var_role_tag:
                    return var_role_tag[v]
                if v not in declared_names:
                    # function parameter or global bound (e.g. `int n` parameter)
                    if v == "n":
                        return "n"
                    if v in ("q",):
                        return "q"
                return None

            for s in U.iter_stmts(fn):
                if isinstance(s, A.For) and isinstance(s.cond, A.Binary) and s.cond.op in ("<=", "<", ">=", ">"):
                    lv = U.simple_ident(s.cond.left)
                    rv = U.simple_ident(s.cond.right)
                    if lv in declared_names and tag_of(rv):
                        bound_role[lv] = tag_of(rv)
                    elif rv in declared_names and tag_of(lv):
                        bound_role[rv] = tag_of(lv)

            # loop vars: For-init vars + any +1 updated variable
            loop_vars: set[str] = set()
            for s in U.iter_stmts(fn):
                if isinstance(s, A.For):
                    if isinstance(s.init, A.Decl):
                        for it in s.init.items:
                            loop_vars.add(it.name)
                    elif isinstance(s.init, A.ExprStmt) and isinstance(s.init.expr, A.Assign):
                        vv = U.simple_ident(s.init.expr.target)
                        if vv:
                            loop_vars.add(vv)
            for e in U.iter_exprs(fn.body):
                if isinstance(e, A.Assign) and isinstance(e.value, A.Binary) and e.value.op == "+":
                    vv = U.simple_ident(e.target)
                    if vv is not None and ((U.simple_ident(e.value.left) == vv and U.is_int_const(e.value.right) == 1)
                                           or (U.simple_ident(e.value.right) == vv and U.is_int_const(e.value.left) == 1)):
                        loop_vars.add(vv)
                if isinstance(e, A.Postfix) and e.op in ("++", "--"):
                    vv = U.simple_ident(e.operand)
                    if vv:
                        loop_vars.add(vv)

            # var definitions (for computed/allocation roles)
            defs: dict[str, list[A.Expr]] = {}
            for s in U.iter_stmts(fn):
                if isinstance(s, A.Decl):
                    for it in s.items:
                        if it.init is not None:
                            defs.setdefault(it.name, []).append(it.init)
                elif isinstance(s, A.ExprStmt) and isinstance(s.expr, A.Assign) and s.expr.op == "=":
                    vv = U.simple_ident(s.expr.target)
                    if vv is not None:
                        defs.setdefault(vv, []).append(s.expr.value)

            # min/max usage per pointer table
            min_used: set[str] = set()
            max_used: set[str] = set()
            for e in U.iter_exprs(fn.body):
                if isinstance(e, A.Call) and isinstance(e.func, A.Name) and e.func.base in ("std::min", "std::max"):
                    for a in e.args:
                        for nm in U.used_names(a):
                            if nm in declared_names:
                                (min_used if e.func.name == "min" else max_used).add(nm)

            for v in declared_names:
                if v in role:
                    continue
                ct = parse_ctype(decl_types.get(v, "int"))
                alloc_info = self.allocs.get(fn.name, {}).get(v)
                if v in shift_vars and v in loop_vars:
                    role[v] = "k"
                elif v in bound_role:
                    role[v] = "i" if bound_role[v] == "n" else ("qi" if bound_role[v] == "q" else "")
                    if not role[v]:
                        del role[v]
                elif ct.ptr == 1 and alloc_info is not None:
                    role[v] = "a"
                elif ct.ptr == 2 and alloc_info is not None:
                    if v in min_used:
                        role[v] = "mn"
                    elif v in max_used:
                        role[v] = "mx"
                    else:
                        role[v] = "t"
                else:
                    ds = defs.get(v, [])
                    if ds and any(isinstance(d, A.Call) and isinstance(d.func, A.Name)
                                  and d.func.base == "std::min" for d in ds):
                        role[v] = "mnv"
                    elif ds and any(isinstance(d, A.Call) and isinstance(d.func, A.Name)
                                    and d.func.base == "std::max" for d in ds):
                        role[v] = "mxv"
                    elif ds and all(self._is_log2_expr(d) for d in ds):
                        role[v] = "k"
                    elif ds and all(isinstance(strip_int_casts(d), A.Call) and isinstance(strip_int_casts(d).func, A.Name)
                                    and strip_int_casts(d).func.name == "log" for d in ds):
                        role[v] = "d"

            # ---------- scope tree ----------
            scope_parent: dict[int, Optional[int]] = {0: None}
            next_scope = [1]
            decl_scopes: dict[str, list[int]] = {}

            def new_scope(parent: int) -> int:
                sid = next_scope[0]
                next_scope[0] += 1
                scope_parent[sid] = parent
                return sid

            def note_decl(name: str, sid: int):
                decl_scopes.setdefault(name, []).append(sid)

            def walk_scope(node, sid: int, is_root: bool = False):
                if node is None:
                    return
                if isinstance(node, A.Block):
                    s = sid if is_root else new_scope(sid)
                    for it in node.items:
                        walk_scope(it, s)
                elif isinstance(node, A.Decl):
                    for it in node.items:
                        note_decl(it.name, sid)
                elif isinstance(node, A.For):
                    fs = new_scope(sid)
                    if node.init is not None:
                        walk_scope(node.init, fs)
                    if node.body is not None:
                        walk_scope(node.body, fs)
                elif isinstance(node, A.If):
                    walk_scope(node.then, sid)
                    walk_scope(node.other, sid)
                elif isinstance(node, A.While):
                    walk_scope(node.body, sid)
                elif isinstance(node, A.DoWhile):
                    walk_scope(node.body, sid)
                elif isinstance(node, A.Label):
                    walk_scope(node.stmt, sid)

            walk_scope(fn.body, 0, is_root=True)

            def ancestors(sid: int) -> set[int]:
                out = set()
                cur = sid
                while cur is not None:
                    out.add(cur)
                    cur = scope_parent.get(cur)
                return out

            def conflict(s1s: list[int], s2s: list[int]) -> bool:
                for s1 in s1s:
                    a1 = ancestors(s1)
                    for s2 in s2s:
                        if s2 in a1 or s1 in ancestors(s2):
                            return True
                return False

            # names that must not be shadowed/reused
            non_renamed = declared_names - renamable
            reserved = set(non_renamed)

            order = self._first_use_order(fn.body, renamable)
            for v in renamable:
                if v not in order:
                    order.append(v)

            mapping: dict[str, str] = {}
            name_scopes: dict[str, list[int]] = {}
            gen_counter = 1
            for v in order:
                pref = role.get(v, "")
                chosen = None
                if pref:
                    cand = pref
                    i = 2
                    while True:
                        if cand not in reserved and not conflict(decl_scopes.get(v, [0]), name_scopes.get(cand, [])):
                            chosen = cand
                            break
                        cand = f"{pref}{i}"
                        i += 1
                if chosen is None:
                    while True:
                        cand = f"v{gen_counter}"
                        gen_counter += 1
                        if cand not in reserved and not conflict(decl_scopes.get(v, [0]), name_scopes.get(cand, [])):
                            chosen = cand
                            break
                mapping[v] = chosen
                name_scopes.setdefault(chosen, []).extend(decl_scopes.get(v, [0]))

            # ---------- apply renames ----------
            def rn(e: A.Expr) -> A.Expr:
                if isinstance(e, A.Name) and not e.scope and not e.template and e.name in mapping:
                    return A.Name([], mapping[e.name])
                return None

            def rename_stmt(node):
                if node is None:
                    return None
                if isinstance(node, A.Block):
                    return A.Block([rename_stmt(it) for it in node.items])
                if isinstance(node, A.Decl):
                    for it in node.items:
                        if it.name in mapping:
                            it.name = mapping[it.name]
                        if it.init is not None:
                            it.init = U.transform_expr(it.init, rn)
                    return node
                if isinstance(node, A.ExprStmt):
                    node.expr = U.transform_expr(node.expr, rn)
                    return node
                if isinstance(node, A.If):
                    node.cond = U.transform_expr(node.cond, rn)
                    node.then = rename_stmt(node.then)
                    node.other = rename_stmt(node.other) if node.other is not None else None
                    return node
                if isinstance(node, A.For):
                    node.init = rename_stmt(node.init) if node.init is not None else None
                    if node.cond is not None:
                        node.cond = U.transform_expr(node.cond, rn)
                    if node.update is not None:
                        node.update = U.transform_expr(node.update, rn)
                    node.body = rename_stmt(node.body)
                    return node
                if isinstance(node, A.While):
                    node.cond = U.transform_expr(node.cond, rn)
                    node.body = rename_stmt(node.body)
                    return node
                if isinstance(node, A.DoWhile):
                    node.body = rename_stmt(node.body)
                    node.cond = U.transform_expr(node.cond, rn)
                    return node
                if isinstance(node, A.Label):
                    node.stmt = rename_stmt(node.stmt)
                    return node
                if isinstance(node, A.Return):
                    if node.expr is not None:
                        node.expr = U.transform_expr(node.expr, rn)
                    return node
                if isinstance(node, A.Delete):
                    node.expr = U.transform_expr(node.expr, rn)
                    return node
                if isinstance(node, A.IoChain):
                    node.operands = [U.transform_expr(o, rn) for o in node.operands]
                    return node
                return node

            fn.body = rename_stmt(fn.body)
            fired += len(mapping)
            notes.append(f"{fn.name}: renamed {len(mapping)} placeholder(s): "
                         + ", ".join(f"{k}->{v}" for k, v in mapping.items()))
            # update envs / allocs keys
            if fn.name in self.envs:
                self.envs[fn.name] = {mapping.get(k, k): val for k, val in self.envs[fn.name].items()}
            if fn.name in self.allocs:
                self.allocs[fn.name] = {mapping.get(k, k): val for k, val in self.allocs[fn.name].items()}
        return fired, notes

    @staticmethod
    def _is_ghidra_placeholder(name: str) -> bool:
        if name in CPP_KEYWORDS:
            return True
        if _PLACEHOLDER_NAME_RE.match(name):
            return True
        return is_ghidra_temp(name)

    # ================================================================== #
    # R14 type-text-normalization
    # ================================================================== #
    def _r14_type_text_normalization(self):
        fired = 0
        notes: list[str] = []
        for fn in self.funcs:
            def norm(t: str) -> str:
                nt = self._normalize_type_text(t)
                ct = parse_ctype(nt)
                if ct.base in ("istream", "ostream"):
                    nt = format_ctype(CType("std::" + ct.base, ct.ptr))
                return nt

            def fn_expr(e):
                nonlocal fired
                if isinstance(e, A.Cast):
                    nt = norm(e.type)
                    if nt != e.type:
                        fired += 1
                        e.type = nt
                return None

            fn.body = U.map_stmt_exprs(fn.body, fn_expr)
            for s in U.iter_stmts(fn):
                if isinstance(s, A.Decl):
                    nt = norm(s.type)
                    if nt != s.type:
                        s.type = nt
                        fired += 1
            fn.return_type = norm(fn.return_type)
        return fired, notes

    # ================================================================== #
    # R15 include-inference
    # ================================================================== #
    C_MATH_FUNCS = {"log", "log2", "log10", "exp", "pow", "sqrt", "floor", "ceil",
                    "fabs", "fabsf", "sin", "cos", "tan", "atan", "atan2", "round"}
    IOSTREAM_NAMES = {"cin", "cout", "cerr", "endl", "istream", "ostream", "getline"}

    def _r15_include_inference(self):
        fired = 0
        notes: list[str] = []
        need_io = False
        need_math = False
        need_algo = False
        for fn in self.funcs:
            def fn_expr(e):
                nonlocal fired, need_math
                if isinstance(e, A.Call) and isinstance(e.func, A.Name) \
                        and not e.func.scope and e.func.name in self.C_MATH_FUNCS:
                    e.func.scope = ["std"]
                    need_math = True
                    fired += 1
                return None

            fn.body = U.map_stmt_exprs(fn.body, fn_expr)
            for s in U.iter_stmts(fn):
                if isinstance(s, A.IoChain):
                    need_io = True
                if isinstance(s, A.Decl) and any(x in s.type for x in ("istream", "ostream")):
                    need_io = True
            for e in U.iter_exprs(fn.body):
                if isinstance(e, A.Name):
                    if e.scope == ["std"] and e.name in self.IOSTREAM_NAMES:
                        need_io = True
                    if e.scope == ["std"] and e.name in self.C_MATH_FUNCS:
                        need_math = True
                    if e.base in ("std::min", "std::max"):
                        need_algo = True
        incs = []
        if need_io:
            incs.append("#include <iostream>")
        if need_math:
            incs.append("#include <cmath>")
        if need_algo:
            incs.append("#include <algorithm>")
        self.includes = incs
        return len(incs), notes


CPP_KEYWORDS = {
    "this", "new", "delete", "class", "template", "operator", "namespace", "typename",
    "public", "private", "protected", "virtual", "friend", "inline", "throw", "try",
    "catch", "using", "export", "true", "false", "nullptr", "const", "static", "volatile",
    "register", "auto", "union", "struct", "enum", "typedef", "extern", "mutable",
    "explicit", "wchar_t", "char16_t", "char32_t", "and", "or", "not",
}

_PLACEHOLDER_NAME_RE = re.compile(
    r"^(?:local_[0-9a-fA-F]+|local_\d+|unaff_\w+|register0x[0-9a-fA-F]+|"
    r"extraout_\w+|in_FS_OFFSET\w*|u?longVar\d+|sVar\d+)$"
)

