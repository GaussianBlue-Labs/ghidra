"""C/C++ pretty-printer for the cleaned AST."""
from __future__ import annotations

from . import ast_nodes as A

# precedence used for parenthesization
_PREC = {
    "||": 3, "&&": 4, "|": 5, "^": 6, "&": 7,
    "==": 8, "!=": 8,
    "<": 9, "<=": 9, ">": 9, ">=": 9,
    "<<": 10, ">>": 10,
    "+": 11, "-": 11,
    "*": 12, "/": 12, "%": 12,
}
_PREC_ASSIGN = 1
_PREC_TERNARY = 2
_PREC_UNARY = 13
_PREC_POSTFIX = 14
_PREC_PRIMARY = 15


def _type_decl(tname: str, name: str) -> str:
    """Format `int *a`, `int **mn`, `int n` from canonical type + name."""
    if tname.endswith("*"):
        return f"{tname}{name}"
    return f"{tname} {name}"


def fmt_expr(e: A.Expr, parent_prec: int = 0) -> str:
    if isinstance(e, A.Num):
        return e.text
    if isinstance(e, A.Str):
        return e.text
    if isinstance(e, A.CharLit):
        return e.text
    if isinstance(e, A.Name):
        if e.name == "__init_list__":
            return "{...}"
        full = e.full
        # C++ deduces template arguments for these
        if e.template and e.base in ("std::min", "std::max", "std::endl"):
            full = e.base
        return full
    if isinstance(e, A.Call):
        args = ", ".join(fmt_expr(a) for a in e.args)
        return f"{fmt_expr(e.func, _PREC_POSTFIX)}({args})"
    if isinstance(e, A.Index):
        return f"{fmt_expr(e.base, _PREC_POSTFIX)}[{fmt_expr(e.index)}]"
    if isinstance(e, A.Member):
        return f"{fmt_expr(e.base, _PREC_POSTFIX)}{e.op}{e.field}"
    if isinstance(e, A.Unary):
        op = e.op
        if op in ("++", "--"):
            inner = fmt_expr(e.operand, _PREC_UNARY)
            return f"{op}{inner}"
        inner = fmt_expr(e.operand, _PREC_UNARY)
        return f"{op}{inner}"
    if isinstance(e, A.Postfix):
        return f"{fmt_expr(e.operand, _PREC_POSTFIX)}{e.op}"
    if isinstance(e, A.Cast):
        inner = fmt_expr(e.expr, _PREC_UNARY)
        text = f"({e.type}){inner}"
        if _PREC_UNARY < parent_prec:
            return f"({text})"
        return text
    if isinstance(e, A.Binary):
        prec = _PREC[e.op]
        left = fmt_expr(e.left, prec)
        # shifts get explicit parens around compound right operands: 1 << (k - 1)
        right_prec = _PREC_UNARY if e.op in ("<<", ">>") else prec + 1
        right = fmt_expr(e.right, right_prec)
        text = f"{left} {e.op} {right}"
        if prec < parent_prec:
            return f"({text})"
        return text
    if isinstance(e, A.Ternary):
        cond = fmt_expr(e.cond, _PREC_TERNARY + 1)
        then = fmt_expr(e.then, _PREC_TERNARY)
        other = fmt_expr(e.other, _PREC_TERNARY)
        text = f"{cond} ? {then} : {other}"
        if _PREC_TERNARY < parent_prec:
            return f"({text})"
        return text
    if isinstance(e, A.Assign):
        target = fmt_expr(e.target, _PREC_ASSIGN + 1)
        value = fmt_expr(e.value, _PREC_ASSIGN)
        text = f"{target} {e.op} {value}"
        if _PREC_ASSIGN < parent_prec:
            return f"({text})"
        return text
    if isinstance(e, A.New):
        if e.count is not None:
            return f"new {e.elem_type}[{fmt_expr(e.count)}]"
        return f"new {e.elem_type}"
    raise TypeError(f"cannot format expression {type(e).__name__}")


def _decl_line(d: A.Decl) -> list[str]:
    out: list[str] = []
    if len(d.items) == 1:
        it = d.items[0]
        head = _type_decl(d.type, it.name)
        for dim in it.dims:
            head += f"[{dim}]"
        if it.init is not None:
            head += f" = {fmt_expr(it.init)}"
        out.append(head + ";")
        return out
    simple = all(not it.dims and it.init is None for it in d.items)
    if simple and not d.type.endswith("*"):
        names = ", ".join(it.name for it in d.items)
        out.append(f"{d.type} {names};")
        return out
    if simple and d.type.endswith("*"):
        stars = len(d.type) - len(d.type.rstrip("*"))
        base = d.type[: len(d.type) - stars].rstrip()
        names = ", ".join("*" * stars + it.name for it in d.items)
        out.append(f"{base} {names};")
        return out
    for it in d.items:
        head = _type_decl(d.type, it.name)
        for dim in it.dims:
            head += f"[{dim}]"
        if it.init is not None:
            head += f" = {fmt_expr(it.init)}"
        out.append(head + ";")
    return out


class Emitter:
    def __init__(self, indent_unit: str = "    "):
        self.indent_unit = indent_unit
        self.lines: list[str] = []

    def emit_line(self, depth: int, text: str = "") -> None:
        if text:
            self.lines.append(self.indent_unit * depth + text)
        else:
            self.lines.append("")

    def emit_block_items(self, block: A.Block, depth: int, inline: bool = False) -> None:
        for item in block.items:
            self.emit_stmt(item, depth)

    def emit_braced(self, stmt: A.Stmt, depth: int) -> None:
        """Emit a statement as a braced body `{ ... }` starting on the current line."""
        if isinstance(stmt, A.Block):
            self.emit_line(depth, "{")
            self.emit_block_items(stmt, depth + 1)
            self.emit_line(depth, "}")
        else:
            self.emit_line(depth, "{")
            self.emit_stmt(stmt, depth + 1)
            self.emit_line(depth, "}")

    def emit_stmt(self, stmt: A.Stmt, depth: int) -> None:
        if isinstance(stmt, A.Block):
            self.emit_line(depth, "{")
            self.emit_block_items(stmt, depth + 1)
            self.emit_line(depth, "}")
            return
        if isinstance(stmt, A.Decl):
            for line in _decl_line(stmt):
                self.emit_line(depth, line)
            return
        if isinstance(stmt, A.ExprStmt):
            self.emit_line(depth, fmt_expr(stmt.expr) + ";")
            return
        if isinstance(stmt, A.If):
            self._emit_if(stmt, depth, prefix="if")
            return
        if isinstance(stmt, A.For):
            init = ""
            if isinstance(stmt.init, A.Decl):
                init = _decl_line(stmt.init)[0].rstrip(";")
            elif isinstance(stmt.init, A.ExprStmt):
                init = fmt_expr(stmt.init.expr)
            cond = fmt_expr(stmt.cond) if stmt.cond is not None else ""
            upd = fmt_expr(stmt.update) if stmt.update is not None else ""
            self.emit_line(depth, f"for ({init}; {cond}; {upd})")
            self.emit_braced(stmt.body, depth)
            return
        if isinstance(stmt, A.While):
            self.emit_line(depth, f"while ({fmt_expr(stmt.cond)})")
            self.emit_braced(stmt.body, depth)
            return
        if isinstance(stmt, A.DoWhile):
            self.emit_line(depth, "do")
            self.emit_braced(stmt.body, depth)
            self.emit_line(depth, f"while ({fmt_expr(stmt.cond)});")
            return
        if isinstance(stmt, A.Return):
            if stmt.expr is None:
                self.emit_line(depth, "return;")
            else:
                self.emit_line(depth, f"return {fmt_expr(stmt.expr)};")
            return
        if isinstance(stmt, A.Goto):
            self.emit_line(depth, f"goto {stmt.label};")
            return
        if isinstance(stmt, A.Label):
            self.emit_line(depth, f"{stmt.name}:")
            if stmt.stmt is not None:
                self.emit_stmt(stmt.stmt, depth)
            return
        if isinstance(stmt, A.Break):
            self.emit_line(depth, "break;")
            return
        if isinstance(stmt, A.Continue):
            self.emit_line(depth, "continue;")
            return
        if isinstance(stmt, A.Delete):
            kw = "delete[]" if stmt.is_array else "delete"
            self.emit_line(depth, f"{kw} {fmt_expr(stmt.expr)};")
            return
        if isinstance(stmt, A.IoChain):
            op = ">>" if stmt.direction == "in" else "<<"
            stream = "std::cin" if stmt.direction == "in" else "std::cout"
            parts = [stream] + [fmt_expr(o) for o in stmt.operands]
            self.emit_line(depth, f" {op} ".join(parts) + ";")
            return
        if isinstance(stmt, A.Comment):
            self.emit_line(depth, stmt.text)
            return
        if isinstance(stmt, A.Empty):
            return
        if isinstance(stmt, A.InitList):
            self.emit_line(depth, stmt.text)
            return
        raise TypeError(f"cannot emit statement {type(stmt).__name__}")

    def _emit_if(self, stmt: A.If, depth: int, prefix: str) -> None:
        self.emit_line(depth, f"{prefix} ({fmt_expr(stmt.cond)})")
        self.emit_braced(stmt.then, depth)
        if stmt.other is None:
            return
        if isinstance(stmt.other, A.If):
            # else-if: rewrite previous closing brace line to "} else if (...) {"
            self.lines[-1] = self.lines[-1] + " else if (" + fmt_expr(stmt.other.cond) + ")"
            self.emit_braced(stmt.other.then, depth)
            cur = stmt.other.other
            while isinstance(cur, A.If):
                self.lines[-1] = self.lines[-1] + " else if (" + fmt_expr(cur.cond) + ")"
                self.emit_braced(cur.then, depth)
                cur = cur.other
            if cur is not None:
                self.lines[-1] = self.lines[-1] + " else"
                self.emit_braced(cur, depth)
            return
        self.lines[-1] = self.lines[-1] + " else"
        self.emit_braced(stmt.other, depth)

    def emit_function(self, fn: A.FunctionDef, depth: int = 0) -> None:
        params = ", ".join(fn.params)
        self.emit_line(depth, f"{fn.return_type} {fn.name}({params})")
        self.emit_line(depth, "{")
        self.emit_block_items(fn.body, depth + 1)
        self.emit_line(depth, "}")


def render(functions: list[A.FunctionDef], includes: list[str] | None = None) -> str:
    em = Emitter()
    if includes:
        for inc in includes:
            em.lines.append(inc)
        em.lines.append("")
    for i, fn in enumerate(functions):
        if i:
            em.lines.append("")
        em.emit_function(fn)
    return "\n".join(em.lines).rstrip() + "\n"
