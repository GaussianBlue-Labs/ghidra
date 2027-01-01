"""Shared AST traversal and query helpers."""
from __future__ import annotations

from typing import Callable, Iterator, Optional

from . import ast_nodes as A


def expr_children(e: A.Expr) -> list[A.Expr]:
    if isinstance(e, (A.Num, A.Str, A.CharLit, A.Name)):
        return []
    if isinstance(e, A.Call):
        return [e.func] + list(e.args)
    if isinstance(e, A.Index):
        return [e.base, e.index]
    if isinstance(e, A.Member):
        return [e.base]
    if isinstance(e, A.Unary):
        return [e.operand]
    if isinstance(e, A.Postfix):
        return [e.operand]
    if isinstance(e, A.Cast):
        return [e.expr]
    if isinstance(e, A.Binary):
        return [e.left, e.right]
    if isinstance(e, A.Ternary):
        return [e.cond, e.then, e.other]
    if isinstance(e, A.Assign):
        return [e.target, e.value]
    if isinstance(e, A.New):
        return [e.count] if e.count is not None else []
    raise TypeError(type(e).__name__)


def rebuild_expr(e: A.Expr, children: list[A.Expr]) -> A.Expr:
    if isinstance(e, (A.Num, A.Str, A.CharLit, A.Name)):
        return e
    if isinstance(e, A.Call):
        return A.Call(children[0], children[1:])
    if isinstance(e, A.Index):
        return A.Index(children[0], children[1])
    if isinstance(e, A.Member):
        return A.Member(children[0], e.op, e.field)
    if isinstance(e, A.Unary):
        return A.Unary(e.op, children[0])
    if isinstance(e, A.Postfix):
        return A.Postfix(e.op, children[0])
    if isinstance(e, A.Cast):
        return A.Cast(e.type, children[0])
    if isinstance(e, A.Binary):
        return A.Binary(e.op, children[0], children[1])
    if isinstance(e, A.Ternary):
        return A.Ternary(children[0], children[1], children[2])
    if isinstance(e, A.Assign):
        return A.Assign(e.op, children[0], children[1])
    if isinstance(e, A.New):
        return A.New(e.elem_type, children[0] if children else None)
    raise TypeError(type(e).__name__)


def transform_expr(e: A.Expr, fn: Callable[[A.Expr], Optional[A.Expr]]) -> A.Expr:
    """Post-order expression rewrite: children first, then fn(node)."""
    children = [transform_expr(c, fn) for c in expr_children(e)]
    e2 = rebuild_expr(e, children)
    out = fn(e2)
    return e2 if out is None else out


def preorder_transform_expr(e: A.Expr, fn: Callable[[A.Expr], Optional[A.Expr]]) -> A.Expr:
    """Pre-order expression rewrite: fn(node) first; if it returns a node, its children are then visited."""
    out = fn(e)
    if out is not None:
        e = out
        # if fn replaced the node with a non-same-shape node, do not recurse into the
        # original children (the replacement is assumed already normalized)
        if out is not e:
            return out
    children = [preorder_transform_expr(c, fn) for c in expr_children(e)]
    return rebuild_expr(e, children)


def iter_exprs(node) -> Iterator[A.Expr]:
    """Yield every expression node contained in a statement / expression / function."""
    if isinstance(node, A.Expr):
        yield node
        for c in expr_children(node):
            yield from iter_exprs(c)
        return
    if isinstance(node, A.Block):
        for it in node.items:
            yield from iter_exprs(it)
        return
    if isinstance(node, A.Decl):
        for it in node.items:
            if it.init is not None:
                yield from iter_exprs(it.init)
        return
    if isinstance(node, A.ExprStmt):
        yield from iter_exprs(node.expr)
        return
    if isinstance(node, A.If):
        yield from iter_exprs(node.cond)
        yield from iter_exprs(node.then)
        if node.other is not None:
            yield from iter_exprs(node.other)
        return
    if isinstance(node, A.For):
        if node.init is not None:
            yield from iter_exprs(node.init)
        if node.cond is not None:
            yield from iter_exprs(node.cond)
        if node.update is not None:
            yield from iter_exprs(node.update)
        yield from iter_exprs(node.body)
        return
    if isinstance(node, A.While):
        yield from iter_exprs(node.cond)
        yield from iter_exprs(node.body)
        return
    if isinstance(node, A.DoWhile):
        yield from iter_exprs(node.body)
        yield from iter_exprs(node.cond)
        return
    if isinstance(node, A.Return):
        if node.expr is not None:
            yield from iter_exprs(node.expr)
        return
    if isinstance(node, A.Label):
        if node.stmt is not None:
            yield from iter_exprs(node.stmt)
        return
    if isinstance(node, A.Delete):
        yield from iter_exprs(node.expr)
        return
    if isinstance(node, A.IoChain):
        for o in node.operands:
            yield from iter_exprs(o)
        return
    if isinstance(node, (A.Goto, A.Break, A.Continue, A.Comment, A.Empty, A.InitList)):
        return
    if isinstance(node, A.FunctionDef):
        yield from iter_exprs(node.body)
        return
    raise TypeError(type(node).__name__)


def map_stmt_exprs(node, fn: Callable[[A.Expr], A.Expr]):
    """Apply fn (via transform_expr) to every expression in a statement tree."""
    if node is None:
        return None
    if isinstance(node, A.Block):
        return A.Block([map_stmt_exprs(it, fn) for it in node.items])
    if isinstance(node, A.Decl):
        items = [A.DeclItem(it.name, list(it.dims),
                            transform_expr(it.init, fn) if it.init is not None else None)
                 for it in node.items]
        return A.Decl(node.type, items)
    if isinstance(node, A.ExprStmt):
        return A.ExprStmt(transform_expr(node.expr, fn))
    if isinstance(node, A.If):
        return A.If(transform_expr(node.cond, fn), map_stmt_exprs(node.then, fn),
                    map_stmt_exprs(node.other, fn) if node.other is not None else None)
    if isinstance(node, A.For):
        return A.For(
            map_stmt_exprs(node.init, fn) if node.init is not None else None,
            transform_expr(node.cond, fn) if node.cond is not None else None,
            transform_expr(node.update, fn) if node.update is not None else None,
            map_stmt_exprs(node.body, fn),
        )
    if isinstance(node, A.While):
        return A.While(transform_expr(node.cond, fn), map_stmt_exprs(node.body, fn))
    if isinstance(node, A.DoWhile):
        return A.DoWhile(map_stmt_exprs(node.body, fn), transform_expr(node.cond, fn))
    if isinstance(node, A.Return):
        return A.Return(transform_expr(node.expr, fn) if node.expr is not None else None)
    if isinstance(node, A.Label):
        return A.Label(node.name, map_stmt_exprs(node.stmt, fn) if node.stmt is not None else None)
    if isinstance(node, A.Delete):
        return A.Delete(transform_expr(node.expr, fn), node.is_array)
    if isinstance(node, A.IoChain):
        return A.IoChain(node.direction, [transform_expr(o, fn) for o in node.operands])
    return node


def iter_stmts(node) -> Iterator[A.Stmt]:
    """Yield every statement node (pre-order)."""
    if node is None:
        return
    if isinstance(node, A.FunctionDef):
        yield from iter_stmts(node.body)
        return
    if not isinstance(node, A.Stmt):
        return
    yield node
    if isinstance(node, A.Block):
        for it in node.items:
            yield from iter_stmts(it)
    elif isinstance(node, A.If):
        yield from iter_stmts(node.then)
        if node.other is not None:
            yield from iter_stmts(node.other)
    elif isinstance(node, A.For):
        if node.init is not None:
            yield from iter_stmts(node.init)
        yield from iter_stmts(node.body)
    elif isinstance(node, A.While):
        yield from iter_stmts(node.body)
    elif isinstance(node, A.DoWhile):
        yield from iter_stmts(node.body)
    elif isinstance(node, A.Label):
        if node.stmt is not None:
            yield from iter_stmts(node.stmt)


def strip_casts(e: A.Expr) -> A.Expr:
    """Remove integer/pointer Cast wrappers repeatedly."""
    while isinstance(e, A.Cast):
        e = e.expr
    return e


def unwrap_parens(e: A.Expr) -> A.Expr:
    return e


def is_int_const(e: A.Expr) -> Optional[int]:
    if isinstance(e, A.Num):
        if isinstance(e.value, int):
            return e.value
        return None
    if isinstance(e, A.Cast):
        return is_int_const(e.expr)
    if isinstance(e, A.Unary) and e.op == "-":
        v = is_int_const(e.operand)
        return -v if v is not None else None
    if isinstance(e, A.Unary) and e.op == "+":
        return is_int_const(e.operand)
    return None


def is_zero_expr(e: A.Expr) -> bool:
    e = strip_casts(e)
    if isinstance(e, A.Num):
        if isinstance(e.value, (int, float)) and e.value == 0:
            return True
        return False
    return False


def simple_ident(e: A.Expr) -> Optional[str]:
    if isinstance(e, A.Name) and not e.scope and not e.template:
        return e.name
    return None


def names_in(node) -> list[str]:
    out = []
    for e in iter_exprs(node):
        if isinstance(e, A.Name) and not e.scope:
            out.append(e.name)
    return out


def count_name(node, name: str) -> int:
    return sum(1 for n in names_in(node) if n == name)


def used_names(node) -> set[str]:
    return set(names_in(node))


def expr_equal(a: A.Expr, b: A.Expr) -> bool:
    """Structural equality of expressions (no alpha-renaming)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, A.Num):
        return a.value == b.value and a.value is not None
    if isinstance(a, (A.Str, A.CharLit)):
        return a.text == b.text
    if isinstance(a, A.Name):
        return a.scope == b.scope and a.name == b.name and a.template == b.template
    if isinstance(a, A.Call):
        return expr_equal(a.func, b.func) and len(a.args) == len(b.args) and all(
            expr_equal(x, y) for x, y in zip(a.args, b.args))
    if isinstance(a, A.Index):
        return expr_equal(a.base, b.base) and expr_equal(a.index, b.index)
    if isinstance(a, A.Member):
        return a.op == b.op and a.field == b.field and expr_equal(a.base, b.base)
    if isinstance(a, A.Unary):
        return a.op == b.op and expr_equal(a.operand, b.operand)
    if isinstance(a, A.Postfix):
        return a.op == b.op and expr_equal(a.operand, b.operand)
    if isinstance(a, A.Cast):
        return a.type == b.type and expr_equal(a.expr, b.expr)
    if isinstance(a, A.Binary):
        return a.op == b.op and expr_equal(a.left, b.left) and expr_equal(a.right, b.right)
    if isinstance(a, A.Ternary):
        return expr_equal(a.cond, b.cond) and expr_equal(a.then, b.then) and expr_equal(a.other, b.other)
    if isinstance(a, A.Assign):
        return a.op == b.op and expr_equal(a.target, b.target) and expr_equal(a.value, b.value)
    return False


def negate_const(e: A.Num) -> A.Num:
    if isinstance(e.value, int):
        return A.Num(str(-e.value), -e.value)
    if isinstance(e.value, float):
        return A.Num(str(-e.value), -e.value)
    return A.Num("-" + e.text, None)
