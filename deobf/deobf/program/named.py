"""Names of the numbers that functions of Windows take and return, for show.py."""

import re

STATUS = {
    0x102: "TIMEOUT", 0x103: "PENDING", 0x80000005: "BUFFER_OVERFLOW", 0x80000006: "NO_MORE_FILES", 0x8000001A: "NO_MORE_ENTRIES",
    0xC0000001: "UNSUCCESSFUL", 0xC0000002: "NOT_IMPLEMENTED", 0xC0000003: "INVALID_INFO_CLASS", 0xC0000004: "INFO_LENGTH_MISMATCH", 0xC0000005: "ACCESS_VIOLATION",
    0xC0000008: "INVALID_HANDLE", 0xC000000B: "INVALID_CID", 0xC000000D: "INVALID_PARAMETER", 0xC000000E: "NO_SUCH_DEVICE", 0xC000000F: "NO_SUCH_FILE",
    0xC0000010: "INVALID_DEVICE_REQUEST", 0xC0000011: "END_OF_FILE", 0xC0000017: "NO_MEMORY", 0xC0000018: "CONFLICTING_ADDRESSES", 0xC0000022: "ACCESS_DENIED",
    0xC0000023: "BUFFER_TOO_SMALL", 0xC0000024: "OBJECT_TYPE_MISMATCH", 0xC0000033: "OBJECT_NAME_INVALID", 0xC0000034: "OBJECT_NAME_NOT_FOUND", 0xC0000035: "OBJECT_NAME_COLLISION",
    0xC000003A: "OBJECT_PATH_NOT_FOUND", 0xC0000043: "SHARING_VIOLATION", 0xC000009A: "INSUFFICIENT_RESOURCES", 0xC00000A3: "DEVICE_NOT_READY", 0xC00000BB: "NOT_SUPPORTED",
    0xC00000E5: "INTERNAL_ERROR", 0xC00000EF: "INVALID_PARAMETER_1", 0xC00000F0: "INVALID_PARAMETER_2", 0xC000010A: "PROCESS_IS_TERMINATING", 0xC0000120: "CANCELLED",
    0xC0000185: "IO_DEVICE_ERROR", 0xC0000206: "INVALID_BUFFER_SIZE", 0xC0000225: "NOT_FOUND", 0xC0000719: "CONTEXT_MISMATCH",
}
GENERIC = {0x10000: "DELETE", 0x20000: "READ_CONTROL", 0x40000: "WRITE_DAC", 0x80000: "WRITE_OWNER", 0x100000: "SYNCHRONIZE", 0x10000000: "GENERIC_ALL", 0x20000000: "GENERIC_EXECUTE", 0x40000000: "GENERIC_WRITE", 0x80000000: "GENERIC_READ"}
RIGHTS = {
    "EPROCESS *": {1: "TERMINATE", 2: "CREATE_THREAD", 8: "VM_OPERATION", 0x10: "VM_READ", 0x20: "VM_WRITE", 0x40: "DUP_HANDLE", 0x80: "CREATE_PROCESS", 0x100: "SET_QUOTA", 0x200: "SET_INFORMATION", 0x400: "QUERY_INFORMATION", 0x800: "SUSPEND_RESUME", 0x1000: "QUERY_LIMITED_INFORMATION"},
    "ETHREAD *": {1: "TERMINATE", 2: "SUSPEND_RESUME", 8: "GET_CONTEXT", 0x10: "SET_CONTEXT", 0x20: "SET_INFORMATION", 0x40: "QUERY_INFORMATION"},
}
PREFIX = {"EPROCESS *": "PROCESS_", "ETHREAD *": "THREAD_"}
POOLS = {0: "NonPagedPool", 1: "PagedPool", 0x200: "NonPagedPoolNx"}
METHODS = ("METHOD_BUFFERED", "METHOD_IN_DIRECT", "METHOD_OUT_DIRECT", "METHOD_NEITHER")
ACCESS = ("FILE_ANY_ACCESS", "FILE_READ_ACCESS", "FILE_WRITE_ACCESS", "FILE_READ_ACCESS | FILE_WRITE_ACCESS")
ROOTS = {2**64 - 2**31 + n: name for n, name in enumerate(("HKEY_CLASSES_ROOT", "HKEY_CURRENT_USER", "HKEY_LOCAL_MACHINE", "HKEY_USERS"))}
SPECIAL_HANDLES = {-1: "ZwCurrentProcess()", -2: "ZwCurrentThread()"}


def status(n):
    """STATUS_ACCESS_DENIED, or None. 0 is not named: it may be anything."""
    name = STATUS.get(n % 2**32)
    return name and f"STATUS_{name}"


def rights(n, objects):
    """The access rights in a mask, by what they are to: `PROCESS_VM_READ`."""
    known, out = {**{k: PREFIX.get(objects, "") + v for k, v in RIGHTS.get(objects, {}).items()}, **GENERIC}, []
    for bit in (1 << k for k in range(32)):
        if n & bit:
            if bit not in known:
                return None
            out.append(known[bit])
    return " | ".join(out) or None


def argument(n, parameter, objects=None):
    """A number that a function gets, or None if it says nothing more than the number. objects: the
    type of the objects that the call is about."""
    if parameter.type == "KPROCESSOR_MODE":
        return {0: "KernelMode", 1: "UserMode"}.get(n)
    if parameter.type == "NTSTATUS":
        return status(n)
    if parameter.type in ("BOOLEAN", "BOOL"):
        return {0: "FALSE", 1: "TRUE"}.get(n)
    if parameter.type == "ACCESS_MASK":
        return rights(n, objects)
    if parameter.name == "PoolType":
        return POOLS.get(n)
    if parameter.name == "Tag" and 32 <= min(n.to_bytes(4, "little")) and max(n.to_bytes(4, "little")) < 127:
        return f"'{n.to_bytes(4, 'little').decode()}'"
    if parameter.type == "HKEY":
        return ROOTS.get(n)
    if parameter.type == "HANDLE":
        return SPECIAL_HANDLES.get(n - 2**64 if n >= 2**63 else n)
    return "NULL" if n == 0 and parameter.type.endswith("*") else None


def control_code(n):
    """What an IOCTL code is made of."""
    return f"CTL_CODE({n >> 16:#x}, {n >> 2 & 0xFFF:#x}, {METHODS[n & 3]}, {ACCESS[n >> 14 & 3]})"


def characters(n, size):
    """The characters that a number of 4 or 8 bytes is, or None."""
    text = (n % 2 ** (8 * size)).to_bytes(size, "little")
    return text.decode() if size >= 4 and re.fullmatch(rb"[A-Za-z0-9_. :\\/-]+", text) and re.search(rb"[A-Za-z_]{2}", text) and not re.fullmatch(rb"[0-9 .]+", text) else None


def written(data):
    """Bytes as a string of C, if they are text of some length: with one byte for a character, or two."""
    wide = len(data) >= 8 and len(data) % 2 == 0 and not any(data[1::2])
    text = data[::2] if wide else data
    end = len(text.rstrip(b"\0"))
    if end < 4 or not all(32 <= c < 127 for c in text[:end]):
        return None
    zeros = len(text) - end - 1  # C adds one
    if zeros > (min(max(end // 4, 1), 7) if wide else 7):
        return None
    return ("L" if wide else "") + '"' + text[:end].decode().replace("\\", "\\\\").replace('"', '\\"') + "\\0" * max(zeros, 0) + '"'
