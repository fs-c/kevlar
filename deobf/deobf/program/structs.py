"""Reads C structures with the offsets of their fields, to name what a function accesses (show.py).

This takes the form that dumps of the kernel's symbols have, one field a line with `//0x38` after
it, as in kevlar/src/nt/ntoskrnl_struct.h. A field without an offset follows the one before it, so there the
types of those before it have to be known: from the same text, in any order, or from SIZES.
"""

import re
from collections import namedtuple

Field = namedtuple("Field", "name type pointer count offset size")  # size: of one element
SIZES = {
    "CHAR": 1, "UCHAR": 1, "BOOLEAN": 1, "CCHAR": 1, "SHORT": 2, "USHORT": 2, "WCHAR": 2, "LONG": 4, "ULONG": 4, "NTSTATUS": 4, "ACCESS_MASK": 4,
    "KIRQL": 1, "KPROCESSOR_MODE": 1, "BOOL": 4, "LSTATUS": 4, "HRESULT": 4, "LONGLONG": 8, "ULONGLONG": 8, "ULONG64": 8, "ULONG_PTR": 8, "LONG_PTR": 8, "SIZE_T": 8, "HANDLE": 8, "PVOID": 8,
    "PWSTR": 8, "PCHAR": 8, "PWCHAR": 8, "LARGE_INTEGER": 8, "uint8_t": 1, "uint16_t": 2, "uint32_t": 4, "uint64_t": 8,
    "LIST_ENTRY": 16, "SINGLE_LIST_ENTRY": 8, "ULARGE_INTEGER": 8, "GUID": 16, "GROUP_AFFINITY": 16, "EX_PUSH_LOCK": 8, "POOL_TYPE": 4, "GENERIC_MAPPING": 16, "NT_TIB": 0x38, "CONTEXT": 0x4D0, "FIRMWARE_TYPE": 4, "KSPIN_LOCK": 8, "KAFFINITY": 8,
    "char": 1, "short": 2, "int": 4, "uchar": 1, "ushort": 2, "ulong": 4, "ulonglong": 8, "longlong": 8, "size_t": 8, "wchar_t": 2, "bool": 1,
}
MEANT = {"SystemBuffer"}  # members of unions that drivers mean, where another comes first: MasterIrp
OPEN = re.compile(r"\s*(typedef )?(struct|union|enum)\s*(\w+)?\s*\{?\s*$")
CLOSE = re.compile(r"\s*\}\s*(.*?);")
FUNCTION = re.compile(r"\s*.*?\(\s*\*\s*(\w+)(?:\[(\d+)\])?\)\(.*\);\s*(?://\s*0x([0-9a-fA-F]+))?")
ALIAS = re.compile(r"^\s*typedef (?:(?:const|volatile|struct|union|enum) )*(\w+)\s*(\**)\s*(\w+)\s*;|^\}\s*(\w+)\s*(?:,[^;]*)?;", re.M)
ENUM = re.compile(r"^\s*(?:typedef )?enum\s+(\w+)?[^{};]*\{[^{}]*\}\s*(\w+)?", re.M)
FIELD = re.compile(r"\s*((?:(?:const|volatile|struct|union|enum|unsigned) )*)(\w+)\s*(\**)\s*(\w+)((?:\[\w+\])*)\s*(:\s*\d+)?\s*;\s*(?://\s*(?:at )?0x([0-9a-fA-F]+))?")


def bare(name):
    return name.lstrip("_")


def load(text):
    """{structure: its fields}, without the _ before the names. Fields of anonymous structures and
    unions are fields of the one around them; bit fields are left out."""
    sizes = {**SIZES, **{bare(n): 4 for m in ENUM.finditer(text) for n in m.groups() if n}}
    out, before = {}, None
    while before != (out, sizes):  # a type may be written below where it is used
        before = out, dict(sizes)
        out = parse(text, sizes)
        sizes.update({name: size for name, fields in out.items() if all(f.size for f in fields) and (size := sum_size(fields, out))})
        name = None
        for line in text.splitlines():
            code = line.split("//")[0]
            name = bare(m[3]) if (m := OPEN.match(code)) and "{" in code and m[3] and not line[:1].isspace() else name
            if m := ALIAS.match(code):
                size = 8 if m[2] else sizes.get(bare(m[1] or name or ""))
                sizes.setdefault(bare(m[3] or m[4]), size) if size else None
    return out


def unknown(structs):
    """The types of fields whose size is not known, which leaves fields after them at wrong offsets
    where the text does not have these, and what they contain without a name."""
    return sorted({f.type for fields in structs.values() for f in fields if not f.size})


def parse(text, sizes):
    out, name, depth, end = {}, None, 0, 0
    for line in text.splitlines():
        code = line.split("//")[0]
        if name is None:
            m = OPEN.match(code)
            if m and "{" in code and m[3] and m[2] != "enum":
                name, depth, end = bare(m[3]), 1, 0
                out[name] = []
            continue
        if m := CLOSE.match(code):
            depth -= 1
            if not depth:
                name = None
            continue
        if "{" in code:
            depth += 1
            continue
        if m := FUNCTION.match(line):
            found = Field(m[1], "function", True, int(m[2] or 0), int(m[3], 16) if m[3] else None, 8)
        elif (m := FIELD.match(line)) and not m[6]:
            size = 8 if m[3] else sizes.get(bare(m[2])) or sum_size(out.get(bare(m[2]), ()), out) or (8 if re.match(r"P[A-Z]", m[2]) else 0)
            count = 1
            for part in re.findall(r"0x[0-9a-fA-F]+|\d+", m[5]):
                count *= int(part, 0)
            found = Field(m[4], bare(m[2]), bool(m[3]), count if m[5] else 0, int(m[7], 16) if m[7] else None, size)
        else:
            continue
        if found.offset is None:
            by = aligned(found, out)
            found = found._replace(offset=(end + by - 1) // by * by)
        end = found.offset + found.size * (found.count or 1)
        if found.name in MEANT:
            out[name] = [f for f in out[name] if (f.offset, f.size) != (found.offset, found.size)]
        out[name].append(found)
    return out


def aligned(field, structs):
    """What the offset of a field is a multiple of: that of its largest part, which for a FILETIME of 8 bytes is 4."""
    inner = () if field.pointer else structs.get(field.type, ())
    return max((aligned(f, structs) for f in inner), default=min(field.size, 8) or 1)


def sum_size(fields, structs):
    end, by = max((f.offset + f.size * (f.count or 1) for f in fields), default=0), max((aligned(f, structs) for f in fields), default=1)
    return (end + by - 1) // by * by


def find(structs, name, offset, size=None):
    """(the text that names what is at an offset of a structure, its Field), or None. With a size, the
    innermost field of that size there, else the outermost one that starts there."""
    for field in structs.get(name, ()):
        at, length = offset - field.offset, field.size * (field.count or 1)
        if not 0 <= at < length:
            continue
        index, at = (divmod(at, field.size) if field.count else (None, at))
        text = field.name + (f"[{index}]" if index is not None else "")
        if at == 0 and (size is None or size == field.size and (field.pointer or field.type not in structs)):
            return text, field
        if not field.pointer and field.type in structs and (inner := find(structs, field.type, at, size)):
            return f"{text}.{inner[0]}", inner[1]
    return None
