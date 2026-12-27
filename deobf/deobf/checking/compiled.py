"""The C-like code that show.py writes, compiled, for check_read.py to run next to the function."""

import re

from ..base import plugin
from ..lifting import lift
from ..program import named
from ..reading import kinds, locals, show

UNWRITTEN = 0xA5  # each byte of what nothing wrote, in the function's own frame and in what read wrote
HEAD = """typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long u64; typedef unsigned __int128 u128;
typedef signed char s8; typedef short s16; typedef int s32; typedef long s64; typedef __int128 s128;
typedef s32 NTSTATUS; typedef u64 HANDLE; typedef u8 BOOLEAN;
#define NT_SUCCESS(status) ((s32)(status) >= 0)
#define NULL 0
#define unreachable __builtin_trap()
#define uninitialized 0xUNWRITTEN
#define min(a, b) ((a) < (b) ? (a) : (b))
#define max(a, b) ((a) > (b) ? (a) : (b))
#define abs(a) ((a) < 0 ? -(a) : (a))
#define llvm_memcpy(a, b, n) __builtin_memcpy((void *)(a), (void *)(b), n)
#define llvm_memmove(a, b, n) __builtin_memmove((void *)(a), (void *)(b), n)
#define llvm_memset(a, b, n) __builtin_memset((void *)(a), b, n)
u64 at_entry_i64(u64); u128 at_entry_i128(u64); bool at_entry_i1(u64);
u64 left_by_call_i64(u64, u64); u128 left_by_call_i128(u64, u64); bool left_by_call_i1(u64, u64);
typedef struct { u32 eax, ebx, ecx, edx; } cpuid; typedef struct { u64 tsc; u32 aux; } rdtscp; typedef struct { u64 value; u8 status; } vmread;
static cpuid x86_cpuid(u32 a, u32 c) { return (cpuid){a * 3 + c, a ^ c ^ 0x9E3779B9, c + 0x1234567, a - c}; }  // as check_lift.HELPERS
static rdtscp x86_rdtscp(void) { return (rdtscp){0x1122334455667788, 0xABCDEF01}; }
static vmread x86_vmread(u64 f) { return (vmread){f * 7 + 1, f % 3}; }
void __debugbreak(void); void __fastfail(u32) __attribute__((noreturn)); void jump_unresolved(u64, u64); void goes_elsewhere_too(u64);
void no_code(u64) __attribute__((noreturn)); void lift_failed(void *, u64);
""".replace("UNWRITTEN", f"{UNWRITTEN:x}" * 8 + "ul") + "".join(f"#define {how}{bits}(x, n) __builtin_rotate{side}{bits}(x, n)\n" for how, side in (("rotl", "left"), ("rotr", "right")) for bits in (8, 16, 32, 64)) + "".join(f"#define bswap{bits}(x) __builtin_bswap{bits}(x)\n" for bits in (16, 32, 64))
HEAD += "".join(f"#define STATUS_{name} {n:#x}\n" for n, name in named.STATUS.items()) + "".join(f"#define {named.PREFIX[k]}{name} {n:#x}\n" for k, d in named.RIGHTS.items() for n, name in d.items())
HEAD += "".join(f"#define {name} {n:#x}\n" for n, name in (*named.GENERIC.items(), *named.POOLS.items())) + "#define KernelMode 0\n#define UserMode 1\n#define FALSE 0\n#define TRUE 1\n#define ZwCurrentProcess() -1ul\n#define ZwCurrentThread() -2ul\n"
BITS = {"bool": 1, "BOOLEAN": 8, "u8": 8, "u16": 16, "u32": 32, "NTSTATUS": 32}
KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof"}


class Uncompiled(Exception):
    pass


def closing(text, at):
    """Where the parenthesis that opens at a place is closed."""
    depth = 0
    for i in range(at, len(text)):
        depth += (text[i] == "(") - (text[i] == ")")
        if not depth:
            return i
    raise Uncompiled("parentheses do not match")


def through_pointers(text):
    """`(*target)(a)` as `call_pointer(target, 0, a)`."""
    at = 0
    while (at := text.find("(*", at)) >= 0:
        end = closing(text, at)
        if text[end + 1 : end + 2] == "(":
            more = ", " if text[end + 2] != ")" else ""
            text = f"{text[:at]}call_pointer((u64)({text[at + 2 : end]}), 0ul{more}{text[end + 2 :]}"
        at += 1
    return text


def left(m):
    """What a register had at the entry, or was left with."""
    number = lift.REGISTERS.index(m[1])
    kind = "i128" if m[1].startswith("xmm") else "i1" if m[1].endswith("f") else "i64"
    return f"at_entry_{kind}({number})" if m[2] == "at_entry" else f"left_by_call_{kind}(0, {number})"


def source(text, entry, base, small=(), names=None, code=()):
    """(C that compiles, how many bits the result has). small: callees whose result has 32 bits; names: {rva: name}, of
    pointers and, if in `code`, of functions."""
    head, _, body = text.partition("\n{\n")
    if m := re.match(r"(?:    [^=(]+;\n)+(?=\n)", body):  # its locals, and what else is not set where it is declared
        body = m[0] + "".join(f"    __builtin_memset(&{name}, {UNWRITTEN:#x}, sizeof {name});\n" for name in re.findall(r"(\w+)(?:\[\w+\])?;$", m[0], re.M)) + body[m.end() :]
    signature = head.splitlines()[-1]
    gives = signature.split(" ")[0]
    declared = {m[2]: (m[1].strip(), bool(m[3]), int(m[4], 16)) for m in re.finditer(r"^(\S.*?)(\w+)(\[\])?;  // 0x([0-9a-f]+)", head, re.M)}
    slots = {name.split("!")[-1]: ("u64", False, rva) for rva, name in (names or {}).items() if name}
    values = set(re.findall(r"\b([A-Za-z_]\w*)\b(?! ?\()", body)) - set(re.findall(r"^    +(?:\w+ \*?)(\w+)(?: = |;)", body, re.M))
    declared = {**{name: slots[name] for name in values if name in slots}, **declared}
    body = through_pointers(body)
    body = re.sub(r"\b([A-Z][A-Z_0-9]+|u8|u16|u32|u64) \*(\w+)(?= =|;)", r"u64 \2", body)
    body = body.replace(f"sub_{entry:x}(", f"sub_{entry:x}_self(")
    body = re.sub(r"\b(\w+?)_(at_entry|left_by_call)\b", left, body)
    body = re.sub(r"\breturn_address\b", f"at_entry_i64({locals.RETURN})", body)
    body = re.sub(r"\barg(\d+)\b", lambda m: f"arguments[{int(m[1]) - 1}]", body)
    home = "".join(f"    arguments[{n}] = {r};\n" for n, r in enumerate(show.lift_arguments)) if "arguments[" in body else ""
    body = re.sub(r"(?<!\w)&?\bsub_([0-9a-f]+)\b(?!\()", lambda m: f"{base + int(m[1], 16):#x}ul", body)

    body = re.sub(rf"\*({'|'.join(kinds.OBJECTS)})\b", r"*(u64 *)\1", body)

    def place(m):
        kind, array, rva = declared.get(m[3], (None, False, None))
        if rva is None or m[1]:
            return m[0]
        if rva in code and m[3] in slots:
            return f"{base + rva:#x}ul"
        kind = kind if kind in ("u8", "u16", "u32", "u64", "u128", "bool", "NTSTATUS") else "u64"
        if array and body[m.end() : m.end() + 1] == "[":
            return f"{m[2]}(({kind} *){base + rva:#x}ul)"
        return f"{base + rva:#x}ul" if m[2] or array else f"(*({kind} *){base + rva:#x}ul)"

    body = re.sub(r"(?:\b(u\d+|s\d+|bool|NTSTATUS|HANDLE|BOOLEAN) )?(&?)\b([A-Za-z_]\w*)\b(?!\()", place, body)
    odd = {n for n in re.findall(r"\bu(\d+)\b", body) if n not in ("8", "16", "32", "64", "128")}
    called = set(re.findall(r"\b([A-Za-z_]\w*)\(", body)) - KEYWORDS - set(re.findall(r"\b(\w+)\(", HEAD))
    out = [HEAD, *(f"typedef unsigned _BitInt({n}) u{n};" for n in sorted(odd)), *(f"void {f}(u64);" if f.startswith("set_") else f"{'u32' if f.replace('_self', '') in small else 'u64'} {f}(...);" for f in sorted(called)),
           f"static {gives} written(u64 rcx, u64 rdx, u64 r8, u64 r9)\n{{", f"    u64 *arguments = (u64 *)(at_entry_i64({locals.RSP}) + {locals.ARGUMENTS});", home, body,
           f"u64 sub_{entry:x}(u64 rcx, u64 rdx, u64 r8, u64 r9)\n{{"]
    out.append("    written(rcx, rdx, r8, r9);\n    return 0;\n}" if gives == "void" else f"    return {'(u32)' if gives == 'NTSTATUS' else ''}written(rcx, rdx, r8, r9);\n}}")
    return "\n".join(out) + "\n", BITS.get(gives, 64)


def to_ir(text, entry, base, directory, small=(), names=None, code=()):
    """(the IR of what show.py wrote, how many bits the result has)"""
    code, bits = source(text, entry, base, small, names, code)
    path = directory / f"{entry:x}.c"
    path.write_text(code, encoding="utf-8")
    done = plugin.run(["clang", "-std=c23", "-O0", "-w", "-Wno-error=int-conversion", "-Wno-error=incompatible-pointer-types", "-fwrapv", "-fno-strict-aliasing", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                           "--target=x86_64-unknown-linux-gnu", "-S", "-emit-llvm", "-fno-discard-value-names", "-o", "-", path], capture_output=True, text=True)
    if done.returncode:
        raise Uncompiled(next((line for line in done.stderr.splitlines() if "error:" in line), "clang failed"))
    ir = re.sub(r"@(at_entry|left_by_call)_(i\d+)\b", r"@\1.\2", done.stdout)
    return ir.replace(f"@sub_{entry:x}_self", f'@"sub_{entry:x}{show.SELF}"'), bits
