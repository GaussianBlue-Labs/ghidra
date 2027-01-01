"""Minimal AST for the Ghidra pseudo-C subset handled by ghidra_cleanup.

The AST covers the constructs Ghidra's C decompiler emits for scalar / pointer /
array code: function definitions, block-scoped declarations, for/while/do-while/if,
labels and gotos, and C expressions including casts and template-qualified calls.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


# --------------------------------------------------------------------------- #
# Expressions
# --------------------------------------------------------------------------- #

class Expr:
    pass


@dataclass
class Num(Expr):
    text: str            # raw literal as written (e.g. "0x44", "0.6931")
    value: float | int | None  # parsed value (int for int literals, float for FP)


@dataclass
class Str(Expr):
    text: str            # including quotes


@dataclass
class CharLit(Expr):
    text: str            # including quotes, e.g. "'\\0'"


@dataclass
class Name(Expr):
    """Identifier, possibly qualified: std::cin, std::istream::operator>>, std::min<int>."""
    scope: list[str]     # ["std", "istream"]; [] for a plain local
    name: str            # "operator>>", "min", "local_50"
    template: Optional[str] = None  # raw "<int>" / "<char, std::char_traits<char>>"

    @property
    def full(self) -> str:
        parts = self.scope + [self.name]
        out = "::".join(parts)
        if self.template:
            out += self.template
        return out

    @property
    def base(self) -> str:
        """Qualified name without template args."""
        return "::".join(self.scope + [self.name])


@dataclass
class Call(Expr):
    func: Expr
    args: list[Expr]


@dataclass
class Index(Expr):
    base: Expr
    index: Expr


@dataclass
class Member(Expr):
    base: Expr
    op: str              # "." or "->"
    field: str


@dataclass
class Unary(Expr):
    op: str              # "*", "&", "-", "+", "!", "~", "++", "--"
    operand: Expr


@dataclass
class Postfix(Expr):
    op: str              # "++", "--"
    operand: Expr


@dataclass
class Cast(Expr):
    type: str            # canonical type text, e.g. "int *", "undefined4 **", "ulong"
    expr: Expr


@dataclass
class Binary(Expr):
    op: str
    left: Expr
    right: Expr


@dataclass
class Ternary(Expr):
    cond: Expr
    then: Expr
    other: Expr


@dataclass
class Assign(Expr):
    op: str              # "=", "+=", ...
    target: Expr
    value: Expr


# --------------------------------------------------------------------------- #
# Statements
# --------------------------------------------------------------------------- #

class Stmt:
    pass


@dataclass
class Block(Stmt):
    items: list[Stmt] = field(default_factory=list)


@dataclass
class DeclItem:
    name: str
    dims: list[str] = field(default_factory=list)   # array dimensions as raw text
    init: Optional["Expr"] = None                   # initializer expression, if any


@dataclass
class Decl(Stmt):
    type: str            # base + pointer stars, e.g. "void *", "undefined4", "int **"
    items: list[DeclItem]


@dataclass
class ExprStmt(Stmt):
    expr: Expr


@dataclass
class InitList(Stmt):
    """`type name = { ... };` (rare in pseudo-C); kept opaque."""
    text: str


@dataclass
class If(Stmt):
    cond: Expr
    then: Stmt
    other: Optional[Stmt] = None


@dataclass
class For(Stmt):
    init: Optional[Stmt]
    cond: Optional[Expr]
    update: Optional[Expr]
    body: Stmt


@dataclass
class While(Stmt):
    cond: Expr
    body: Stmt


@dataclass
class DoWhile(Stmt):
    body: Stmt
    cond: Expr


@dataclass
class Return(Stmt):
    expr: Optional[Expr]


@dataclass
class Goto(Stmt):
    label: str


@dataclass
class Label(Stmt):
    name: str
    stmt: Optional[Stmt] = None   # statement the label prefixes (None if dangling)


@dataclass
class Break(Stmt):
    pass


@dataclass
class Continue(Stmt):
    pass


@dataclass
class Delete(Stmt):
    expr: Expr
    is_array: bool = True


@dataclass
class New(Expr):
    """Recovered C++ allocation expression (`new T[n]` / `new T`)."""
    elem_type: str       # e.g. "int" or "int *"
    count: Optional[Expr] = None   # None => scalar new


@dataclass
class IoChain(Stmt):
    """Reconstructed std::cin >> a >> b; or std::cout << x << y; chain."""
    direction: str       # "in" or "out"
    operands: list[Expr]


@dataclass
class Comment(Stmt):
    text: str


@dataclass
class Empty(Stmt):
    pass


@dataclass
class FunctionDef:
    name: str
    return_type: str
    params: list[str]    # canonical parameter texts ("void" if main(void))
    decls: list[Decl]    # kept for compatibility; normally inside body Block
    body: Block
