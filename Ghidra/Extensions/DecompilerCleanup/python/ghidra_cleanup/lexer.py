"""Tokenizer for Ghidra pseudo-C (C-like subset)."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Token:
    kind: str    # IDENT, NUM, STR, CHAR, OP, COMMENT, EOF
    text: str
    pos: int

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Token({self.kind}, {self.text!r})"


_OPS3 = ("<<=", ">>=")
_OPS2 = (
    "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||",
    "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "::",
)
_OPS1 = set("(){}[];,.?:+-*/%&|^~!<>=")


def tokenize(src: str) -> list[Token]:
    toks: list[Token] = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c in " \t\r\n\f\v":
            i += 1
            continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            if j < 0:
                j = n - 2
            toks.append(Token("COMMENT", src[i:j + 2], i))
            i = j + 2
            continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            if j < 0:
                j = n
            toks.append(Token("COMMENT", src[i:j], i))
            i = j
            continue
        if c.isalpha() or c == "_":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            toks.append(Token("IDENT", src[i:j], i))
            i = j
            continue
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            j = i
            if src.startswith(("0x", "0X"), i):
                j = i + 2
                while j < n and (src[j].isalnum() or src[j] == "_"):
                    j += 1
            else:
                while j < n and src[j].isdigit():
                    j += 1
                if j < n and src[j] == ".":
                    j += 1
                    while j < n and src[j].isdigit():
                        j += 1
                if j < n and src[j] in "eE":
                    k = j + 1
                    if k < n and src[k] in "+-":
                        k += 1
                    if k < n and src[k].isdigit():
                        j = k
                        while j < n and src[j].isdigit():
                            j += 1
                # integer/float suffixes (U, L, f, ...)
                while j < n and src[j] in "uUlLfF":
                    j += 1
            toks.append(Token("NUM", src[i:j], i))
            i = j
            continue
        if c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                if src[j] == "\\":
                    j += 1
                j += 1
            j = min(j + 1, n)
            toks.append(Token("STR", src[i:j], i))
            i = j
            continue
        if c == "'":
            j = i + 1
            while j < n and src[j] != "'":
                if src[j] == "\\":
                    j += 1
                j += 1
            j = min(j + 1, n)
            toks.append(Token("CHAR", src[i:j], i))
            i = j
            continue
        if src.startswith(_OPS3, i):
            toks.append(Token("OP", src[i:i + 3], i))
            i += 3
            continue
        matched = False
        for op in _OPS2:
            if src.startswith(op, i):
                toks.append(Token("OP", op, i))
                i += len(op)
                matched = True
                break
        if matched:
            continue
        if c in _OPS1:
            toks.append(Token("OP", c, i))
            i += 1
            continue
        raise SyntaxError(f"unexpected character {c!r} at offset {i}")
    toks.append(Token("EOF", "", n))
    return toks


def parse_number(text: str):
    """Return (value, is_float) for a C numeric literal token."""
    t = text.rstrip("uUlLfF")
    is_float = (not text.lower().startswith("0x")) and ("." in t or "e" in t.lower())
    if text.lower().startswith("0x"):
        try:
            return int(text.rstrip("uUlL"), 16), False
        except ValueError:
            return None, False
    try:
        if is_float:
            return float(t), True
        return int(t, 10), False
    except ValueError:
        return None, is_float
