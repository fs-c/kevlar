"""What is known of the functions that drivers and programs call, from kernel.h and win32.h."""

import re
from collections import namedtuple
from pathlib import Path

from ..base import cli
from . import structs
from .structs import SIZES

Prototype = namedtuple("Prototype", "returns parameters")
Parameter = namedtuple("Parameter", "type name out kept")  # out: whether the function only fills in what it points to; kept: whether later calls may use the address
# Structures that functions get, by their bytes on x64. A list or a string may be longer than its type.
STRUCTURES = {"STRING": 16, "UNICODE_STRING": 16, "KAPC_STATE": 0x30, "OBJECT_ATTRIBUTES": 0x30, "IO_STATUS_BLOCK": 16, "CLIENT_ID": 16, "KEVENT": 0x18, "KMUTANT": 0x38, "KAPC": 0x58, "OBJECT_HANDLE_INFORMATION": 8, "SLIST_HEADER": 16, "FD_SET": 0x208}
# Those whose size depends on what is in them, or that have a longer form that the same functions take.
OPEN_ENDED = {"CHAR", "WCHAR", "UCHAR", "VOID", "SID", "ACL", "TOKEN_PRIVILEGES", "SOCKADDR", "STARTUPINFOA", "STARTUPINFOW", "OSVERSIONINFOA", "OSVERSIONINFOW", "PROCESS_MEMORY_COUNTERS", "QUERY_SERVICE_CONFIGA", "QUERY_SERVICE_CONFIGW"}
# What Windows has other names for than HANDLE.
HANDLES = {"HKEY", "HMODULE", "HWND", "HDC", "SOCKET", "SC_HANDLE", "HINTERNET", "HCRYPTPROV", "HCRYPTKEY", "HCRYPTHASH", "HCRYPTMSG", "HCERTSTORE", "BCRYPT_ALG_HANDLE", "BCRYPT_KEY_HANDLE", "BCRYPT_HASH_HANDLE"}
LINE = re.compile(r"(\w+(?: \*+| ))(\w+)\((.*)\);$")
PARAMETER = re.compile(r"(_Out_ )?(__drv_aliasesMem )?(\w+(?: \*+| ))(\w+)$")


def load(text):
    """{name: Prototype}"""
    out = {}
    for line in text.splitlines():
        if line.strip() and not line.startswith("//"):
            returns, name, parameters = LINE.match(line).groups()
            every = [] if parameters == "void" else [PARAMETER.match(p).groups() for p in parameters.split(", ")]
            out[name] = Prototype(returns.strip(), tuple(Parameter(t.strip(), n, bool(o), bool(k)) for o, k, t, n in every))
    return out


KNOWN = {name: p for file in ("kernel.h", "win32.h") for name, p in load(Path(__file__).with_name(file).read_text(encoding="utf-8")).items()}
WINDOWS = structs.load((cli.ROOT / "include" / "win32.h").read_text(encoding="utf-8"))
STRUCTURES |= {name: structs.sum_size(fields, WINDOWS) for name, fields in WINDOWS.items()} | dict.fromkeys(HANDLES, 8)
ARITY = {name: len(p.parameters) for name, p in KNOWN.items()}


def behind(t):
    """The bytes that a parameter of a type points to, or None."""
    kind, _, stars = t.partition(" ")
    if stars == "**":
        return None if kind == "HANDLE" else 8
    return None if stars != "*" or kind in OPEN_ENDED else STRUCTURES.get(kind) or SIZES.get(kind)


# {(name, number of the argument): bytes}
BEHIND = {(name, n): size for name, p in KNOWN.items() for n, parameter in enumerate(p.parameters) if (size := behind(parameter.type)) and (name, n) != ("RtlWalkFrameChain", 0)}


def keeps(name, number):
    """Whether a function may keep the address that it gets as an argument, so that a later call reads or changes what is there,
    as that of a driver fills in the IO_STATUS_BLOCK that the request was made with. One that is not known may."""
    if name.startswith("x86_"):  # an instruction
        return False
    known = KNOWN.get(name)
    return known is None or number >= len(known.parameters) or known.parameters[number].kept


def fails(name):
    """How the result of a function says that it failed, and did not fill in what it is to: "negative" (NTSTATUS), "zero", "other" than zero,
    "" if it always fills it in, or None if that is not known."""
    returns = KNOWN[name].returns
    return {"NTSTATUS": "negative", "HRESULT": "negative", "BOOL": "zero", "LSTATUS": "other", "VOID": ""}.get(returns) if name not in ALWAYS else ""


def only_out(name, number):
    """Whether an argument points to something of a known size that the function only fills in (_Out_), before it returns."""
    known = KNOWN.get(name)
    return bool(known) and number < len(known.parameters) and known.parameters[number].out and not known.parameters[number].kept and (name, number) in BEHIND


def fills(name, number, result, anyway=False):
    """Whether a function that returned this, or anything, has written what an argument points to, as read takes it to have."""
    if not only_out(name, number):
        return False
    failed, low = fails(name), result % 2**32
    return anyway or failed == "" or failed is not None and not {"negative": low >> 31, "zero": not low, "other": low}[failed]


ALWAYS = {"RtlPcToFileHeader"}  # it gives 0 where there is none
GIVES_BACK = "memcpy", "memmove", "memset", "wcsncat", "wcsstr", "_wcslwr"  # those that return an address in what they get


def result_name(name):
    """What to call what a function returns: `currentProcess` for IoGetCurrentProcess, or ""."""
    m = re.match(r"(?:[A-Z][a-z]+?|Mm|Io)(?:Get|Allocate)([A-Z]\w*?)(?:WithTag)?$", name)
    return m[1][:1].lower() + m[1][1:] if m else {"MmMapIoSpace": "mapped", "MmMapLockedPagesSpecifyCache": "mapped", "RtlImageNtHeader": "ntHeader"}.get(name, "")
