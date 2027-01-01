"""Lightweight C type model used by the cleanup rules."""
from __future__ import annotations

from dataclasses import dataclass

# Ghidra's placeholder integer types -> standard C types (same width/signedness)
GHIDRA_TYPE_MAP = {
    "undefined": "char",
    "undefined1": "char",
    "undefined2": "short",
    "undefined4": "int",
    "undefined8": "unsigned long",
    "byte": "unsigned char",
    "uint": "unsigned int",
    "ulong": "unsigned long",
    "ushort": "unsigned short",
    "uchar": "unsigned char",
}

_BASE_SIZE = {
    "char": 1, "signed char": 1, "unsigned char": 1, "short": 2, "unsigned short": 2,
    "int": 4, "unsigned int": 4, "long": 8, "unsigned long": 8, "long long": 8,
    "float": 4, "double": 8, "bool": 1, "_Bool": 1,
    "undefined": 1, "undefined1": 1, "undefined2": 2, "undefined4": 4, "undefined8": 8,
    "byte": 1, "uchar": 1, "ushort": 2, "uint": 4, "ulong": 8,
    "int32_t": 4, "uint32_t": 4, "int64_t": 8, "uint64_t": 8, "int16_t": 2,
    "uint16_t": 2, "int8_t": 1, "uint8_t": 1, "size_t": 8, "ssize_t": 8,
}


@dataclass(frozen=True)
class CType:
    base: str
    ptr: int = 0

    def is_pointer(self) -> bool:
        return self.ptr > 0

    def deref(self) -> "CType":
        if self.ptr <= 0:
            raise ValueError(f"cannot dereference {self}")
        return CType(self.base, self.ptr - 1)

    def addr_of(self) -> "CType":
        return CType(self.base, self.ptr + 1)

    def normalized(self) -> "CType":
        return CType(GHIDRA_TYPE_MAP.get(self.base, self.base), self.ptr)

    def __str__(self) -> str:
        if self.ptr:
            return f"{self.base} {'*' * self.ptr}"
        return self.base


def parse_ctype(text: str) -> CType:
    t = text.strip()
    stars = 0
    while t.endswith("*"):
        stars += 1
        t = t[:-1].rstrip()
    t = " ".join(t.split())
    return CType(t, stars)


def format_ctype(t: CType) -> str:
    return str(t)


def base_size(base: str) -> int | None:
    return _BASE_SIZE.get(base)


def type_size(t: CType) -> int | None:
    if t.ptr > 0:
        return 8
    return base_size(t.base)


def elem_size(t: CType) -> int | None:
    """Size in bytes of the element pointed to by a pointer type."""
    if t.ptr <= 0:
        return None
    return type_size(t.deref())


def is_int_type(t: CType | None) -> bool:
    if t is None or t.ptr != 0:
        return False
    return t.base in ("char", "signed char", "unsigned char", "short", "unsigned short",
                      "int", "unsigned int", "long", "unsigned long", "long long",
                      "unsigned long long", "undefined", "undefined1", "undefined2",
                      "undefined4", "undefined8", "byte", "uchar", "ushort", "uint", "ulong")


def is_float_type(t: CType | None) -> bool:
    return t is not None and t.ptr == 0 and t.base in ("float", "double")
