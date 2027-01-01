"""Recursive-descent parser for the Ghidra pseudo-C subset."""
from __future__ import annotations

from . import ast_nodes as A
from .lexer import Token, tokenize, parse_number

# Type keywords Ghidra emits (and normal C types for synthetic inputs).
TYPE_WORDS = {
    "void", "char", "short", "int", "long", "float", "double", "signed",
    "unsigned", "bool", "_Bool", "wchar_t", "size_t", "ssize_t", "FILE",
    "undefined", "undefined1", "undefined2", "undefined4", "undefined8",
    "byte", "uint", "ulong", "ushort", "uchar", "code", "BADSPACEBASE",
    "istream", "ostream", "istream_h", "ostream_h", "bad_alloc",
}

ASSIGN_OPS = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="}

_BIN_PREC = {
    "||": 1, "&&": 2, "|": 3, "^": 4, "&": 5,
    "==": 6, "!=": 6,
    "<": 7, "<=": 7, ">": 7, ">=": 7,
    "<<": 8, ">>": 8,
    "+": 9, "-": 9,
    "*": 10, "/": 10, "%": 10,
}

_UNARY_OPS = {"-", "+", "!", "~", "*", "&", "++", "--"}


class Parser:
    def __init__(self, src: str):
        self.toks = tokenize(src)
        self.pos = 0

    # -- token helpers ---------------------------------------------------- #
    def peek(self, k: int = 0) -> Token:
        i = min(self.pos + k, len(self.toks) - 1)
        return self.toks[i]

    def next(self) -> Token:
        t = self.toks[self.pos]
        if self.pos < len(self.toks) - 1:
            self.pos += 1
        return t

    def at(self, text: str, k: int = 0) -> bool:
        return self.peek(k).text == text and self.peek(k).kind in ("OP", "IDENT")

    def accept(self, text: str) -> bool:
        if self.at(text):
            self.pos += 1
            return True
        return False

    def expect(self, text: str) -> Token:
        if not self.at(text):
            t = self.peek()
            raise SyntaxError(
                f"expected {text!r} at offset {t.pos}, got {t.kind}:{t.text!r}"
            )
        return self.next()

    def skip_comments(self) -> list[str]:
        out = []
        while self.peek().kind == "COMMENT":
            out.append(self.next().text)
        return out

    # -- types ------------------------------------------------------------ #
    def _type_spec(self) -> str:
        """Parse a type specifier (base words + pointer stars), return canonical text."""
        words: list[str] = []
        while self.peek().kind == "IDENT" and self.peek().text in TYPE_WORDS:
            w = self.next().text
            # combine multi-word integer types naturally
            if words in (["unsigned"], ["signed"]) and w in ("int", "char", "short", "long"):
                words.append(w)
            elif words in (["long"], ["unsigned", "long"], ["signed", "long"]) and w in ("long", "int"):
                words.append(w)
            elif words == ["long", "long"] and w == "int":
                words.append(w)
            else:
                words.append(w)
            # stop after a complete single-word type unless next is a qualifier/word
            if len(words) >= 1 and w not in ("unsigned", "signed", "long", "short"):
                break
        if not words:
            t = self.peek()
            raise SyntaxError(f"expected type at offset {t.pos}, got {t.text!r}")
        base = " ".join(words)
        stars = 0
        while self.at("*"):
            self.next()
            stars += 1
            while self.peek().kind == "COMMENT":
                self.next()
        if stars:
            return base + " " + "*" * stars
        return base

    def _is_decl_start(self) -> bool:
        if self.peek().kind != "IDENT" or self.peek().text not in TYPE_WORDS:
            return False
        i = self.pos
        toks = self.toks
        # consume type words the same way _type_spec does
        first = True
        while i < len(toks) and toks[i].kind == "IDENT" and toks[i].text in TYPE_WORDS:
            w = toks[i].text
            i += 1
            if first:
                first = False
                if w in ("unsigned", "signed", "long", "short"):
                    continue
                break
            if w in ("int", "char", "short", "long"):
                continue
            break
        while i < len(toks) and toks[i].text == "*":
            i += 1
        if i >= len(toks) or toks[i].kind != "IDENT":
            return False
        i += 1
        # declarator may have array dims
        while i < len(toks) and toks[i].text == "[":
            depth = 0
            while i < len(toks):
                if toks[i].text == "[":
                    depth += 1
                elif toks[i].text == "]":
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                i += 1
        return i < len(toks) and toks[i].text in (";", ",", "=")

    def _try_cast(self) -> A.Expr | None:
        """Try to parse `( type ) unary` at current position."""
        save = self.pos
        if not self.at("("):
            return None
        p = self.pos + 1
        toks = self.toks
        if p >= len(toks) or toks[p].kind != "IDENT" or toks[p].text not in TYPE_WORDS:
            return None
        words: list[str] = []
        while p < len(toks) and toks[p].kind == "IDENT" and toks[p].text in TYPE_WORDS:
            w = toks[p].text
            p += 1
            if words in (["unsigned"], ["signed"]) and w in ("int", "char", "short", "long"):
                words.append(w)
            elif words in (["long"], ["unsigned", "long"], ["signed", "long"]) and w in ("long", "int"):
                words.append(w)
            elif words == ["long", "long"] and w == "int":
                words.append(w)
            else:
                words.append(w)
            if w not in ("unsigned", "signed", "long", "short"):
                break
        stars = 0
        while p < len(toks) and toks[p].text == "*":
            stars += 1
            p += 1
        if p >= len(toks) or toks[p].text != ")":
            return None
        after = toks[p + 1] if p + 1 < len(toks) else None
        if after is None or after.text in (";", ")", ",", "]", "}", ":"):
            return None
        # commit
        self.pos = p + 1
        tname = " ".join(words) + ((" " + "*" * stars) if stars else "")
        operand = self._parse_unary()
        return A.Cast(tname, operand)

    # -- names ------------------------------------------------------------ #
    def _try_template(self) -> str | None:
        """If at `<`, try to consume a balanced template argument list."""
        if not self.at("<"):
            return None
        save = self.pos
        depth = 0
        i = self.pos
        toks = self.toks
        parts: list[str] = []
        while i < len(toks):
            t = toks[i]
            if t.text == "<":
                depth += 1
                parts.append("<")
            elif t.text == ">":
                depth -= 1
                parts.append(">")
                if depth == 0:
                    break
            elif t.text == ">>":
                # closing two template levels at once (rare after lexer merge)
                depth -= 2
                parts.append(">>")
                if depth <= 0:
                    break
            elif t.kind in ("IDENT", "NUM") or t.text in (",", "::", "*", "&", "[", "]", "..."):
                parts.append(t.text)
            else:
                return None
            i += 1
        if depth != 0 or i >= len(toks):
            return None
        after = toks[i + 1] if i + 1 < len(toks) else None
        if after is None or after.text not in ("(", ")", ",", ";", "::"):
            return None
        self.pos = i + 1
        # normalize spacing: ", " between args, no spaces around < >
        text = "".join(parts)
        text = text.replace(", ", ",").replace(",", ", ")
        return text

    def _qualified_name(self) -> A.Name:
        comps: list[str] = []
        template: str | None = None
        comps.append(self.next().text)
        if template is None:
            tmpl = self._try_template()
            if tmpl is not None:
                comps[-1] = comps[-1] + tmpl
        while self.at("::"):
            self.next()
            if self.at("operator"):
                self.next()
                op = self.next()
                op_txt = "operator" + op.text
                if op_txt == "operator()":
                    op_txt = "operator()"
                comps.append(op_txt)
            else:
                t = self.next()
                if t.kind != "IDENT":
                    raise SyntaxError(f"expected identifier after :: near {t.pos}")
                comps.append(t.text)
            tmpl = self._try_template()
            if tmpl is not None:
                comps[-1] = comps[-1] + tmpl
        last = comps[-1]
        name = last
        template = None
        if "<" in last and last.endswith(">"):
            idx = last.index("<")
            name = last[:idx]
            template = last[idx:]
            comps[-1] = name
        return A.Name(scope=comps[:-1], name=name, template=template)

    # -- expressions ------------------------------------------------------ #
    def parse_expr(self) -> A.Expr:
        return self._parse_assign()

    def _parse_assign(self) -> A.Expr:
        left = self._parse_ternary()
        if self.peek().kind == "OP" and self.peek().text in ASSIGN_OPS:
            op = self.next().text
            right = self._parse_assign()
            return A.Assign(op, left, right)
        return left

    def _parse_ternary(self) -> A.Expr:
        cond = self._parse_binary(1)
        if self.accept("?"):
            then = self.parse_expr()
            self.expect(":")
            other = self._parse_ternary()
            return A.Ternary(cond, then, other)
        return cond

    def _parse_binary(self, min_prec: int) -> A.Expr:
        left = self._parse_unary()
        while True:
            t = self.peek()
            if t.kind != "OP" or t.text not in _BIN_PREC:
                break
            prec = _BIN_PREC[t.text]
            if prec < min_prec:
                break
            op = self.next().text
            right = self._parse_binary(prec + 1)
            left = A.Binary(op, left, right)
        return left

    def _parse_unary(self) -> A.Expr:
        t = self.peek()
        if t.kind == "OP" and t.text == "(":
            cast = self._try_cast()
            if cast is not None:
                return cast
        if t.kind == "OP" and t.text in _UNARY_OPS:
            op = self.next().text
            operand = self._parse_unary()
            return A.Unary(op, operand)
        return self._parse_postfix()

    def _parse_postfix(self) -> A.Expr:
        e = self._parse_primary()
        while True:
            t = self.peek()
            if t.text == "(" and t.kind == "OP":
                self.next()
                args = []
                if not self.at(")"):
                    while True:
                        args.append(self.parse_expr())
                        if not self.accept(","):
                            break
                self.expect(")")
                e = A.Call(e, args)
            elif t.text == "[" and t.kind == "OP":
                self.next()
                idx = self.parse_expr()
                self.expect("]")
                e = A.Index(e, idx)
            elif t.text in (".", "->"):
                self.next()
                fld = self.next().text
                e = A.Member(e, t.text, fld)
            elif t.text in ("++", "--"):
                self.next()
                e = A.Postfix(t.text, e)
            else:
                break
        return e

    def _parse_primary(self) -> A.Expr:
        t = self.peek()
        if t.kind == "NUM":
            self.next()
            val, _is_float = parse_number(t.text)
            return A.Num(t.text, val)
        if t.kind == "STR":
            self.next()
            return A.Str(t.text)
        if t.kind == "CHAR":
            self.next()
            return A.CharLit(t.text)
        if t.kind == "IDENT":
            return self._qualified_name()
        if t.text == "(" and t.kind == "OP":
            self.next()
            e = self.parse_expr()
            self.expect(")")
            return e
        raise SyntaxError(f"unexpected token {t.kind}:{t.text!r} at offset {t.pos}")

    # -- statements ------------------------------------------------------- #
    def parse_block(self) -> A.Block:
        self.expect("{")
        items: list[A.Stmt] = []
        while True:
            while self.peek().kind == "COMMENT":
                items.append(A.Comment(self.next().text))
            if self.at("}"):
                self.next()
                break
            if self.peek().kind == "EOF":
                raise SyntaxError("unexpected EOF inside block")
            items.append(self._parse_block_item())
        return A.Block(items)

    def _parse_block_item(self) -> A.Stmt:
        if self._is_decl_start():
            return self._parse_decl()
        return self.parse_statement()

    def _parse_decl(self) -> A.Decl:
        tname = self._type_spec()
        items: list[A.DeclItem] = []
        while True:
            name_tok = self.next()
            if name_tok.kind != "IDENT":
                raise SyntaxError(f"expected declarator name near {name_tok.pos}")
            dims: list[str] = []
            while self.at("["):
                self.next()
                depth = 1
                parts = []
                while depth > 0:
                    tk = self.next()
                    if tk.text == "[":
                        depth += 1
                    elif tk.text == "]":
                        depth -= 1
                        if depth == 0:
                            break
                    parts.append(tk.text)
                dims.append("".join(parts))
            init = None
            if self.accept("="):
                init = self._parse_initializer()
            items.append(A.DeclItem(name_tok.text, dims, init))
            if not self.accept(","):
                break
        self.expect(";")
        return A.Decl(tname, items)

    def _parse_initializer(self) -> A.Expr:
        if self.at("{"):
            # brace initializer: parse as an opaque comma-separated list wrapped in Call-ish node
            self.next()
            elems = []
            while not self.at("}"):
                elems.append(self.parse_expr())
                if not self.accept(","):
                    break
            self.expect("}")
            return A.Call(A.Name([], "__init_list__"), elems)
        return self._parse_assign()

    def parse_statement(self) -> A.Stmt:
        t = self.peek()
        if t.kind == "OP" and t.text == "{":
            return self.parse_block()
        if t.kind == "OP" and t.text == ";":
            self.next()
            return A.Empty()
        if t.kind == "IDENT":
            if t.text == "if":
                self.next()
                self.expect("(")
                cond = self.parse_expr()
                self.expect(")")
                then = self.parse_statement()
                other = None
                if self.at("else"):
                    self.next()
                    other = self.parse_statement()
                return A.If(cond, then, other)
            if t.text == "for":
                self.next()
                self.expect("(")
                if self.at(";"):
                    init = None
                    self.next()
                elif self._is_decl_start():
                    init = self._parse_decl()
                else:
                    init = A.ExprStmt(self.parse_expr())
                    self.expect(";")
                cond = None
                if not self.at(";"):
                    cond = self.parse_expr()
                self.expect(";")
                update = None
                if not self.at(")"):
                    update = self.parse_expr()
                self.expect(")")
                body = self.parse_statement()
                return A.For(init, cond, update, body)
            if t.text == "while":
                self.next()
                self.expect("(")
                cond = self.parse_expr()
                self.expect(")")
                body = self.parse_statement()
                return A.While(cond, body)
            if t.text == "do":
                self.next()
                body = self.parse_statement()
                self.expect("while")
                self.expect("(")
                cond = self.parse_expr()
                self.expect(")")
                self.expect(";")
                return A.DoWhile(body, cond)
            if t.text == "return":
                self.next()
                expr = None
                if not self.at(";"):
                    expr = self.parse_expr()
                self.expect(";")
                return A.Return(expr)
            if t.text == "goto":
                self.next()
                lbl = self.next().text
                self.expect(";")
                return A.Goto(lbl)
            if t.text == "break":
                self.next()
                self.expect(";")
                return A.Break()
            if t.text == "continue":
                self.next()
                self.expect(";")
                return A.Continue()
            # label:  IDENT ':'   (e.g. LAB_00101273:)
            if self.peek(1).text == ":" and self.peek(1).kind == "OP":
                name = self.next().text
                self.next()
                if self.at("}"):
                    return A.Label(name, None)
                stmt = self._parse_block_item()
                return A.Label(name, stmt)
        expr = self.parse_expr()
        self.expect(";")
        return A.ExprStmt(expr)

    def parse_function(self) -> A.FunctionDef:
        ret = self._type_spec()
        name_tok = self.next()
        if name_tok.kind != "IDENT":
            raise SyntaxError(f"expected function name near {name_tok.pos}")
        self.expect("(")
        params: list[str] = []
        if not self.at(")"):
            while True:
                if self.at("void") and self.peek(1).text == ")":
                    self.next()
                    params.append("void")
                    break
                ptype = self._type_spec()
                pname = ""
                if self.peek().kind == "IDENT" and self.peek().text not in (",", ")"):
                    pname = self.next().text
                params.append((ptype + " " + pname).strip() if pname else ptype)
                if not self.accept(","):
                    break
        self.expect(")")
        body = self.parse_block()
        return A.FunctionDef(name_tok.text, ret, params, [], body)

    def parse_program(self) -> list[A.FunctionDef]:
        funcs: list[A.FunctionDef] = []
        while True:
            while self.peek().kind == "COMMENT":
                self.next()
            if self.peek().kind == "EOF":
                break
            if self.accept(";"):
                continue
            funcs.append(self.parse_function())
        return funcs


def parse(src: str) -> list[A.FunctionDef]:
    return Parser(src).parse_program()
