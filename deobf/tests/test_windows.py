"""What deobf knows of the functions of Windows that programs call: win32.h of prototypes.py, and include/win32.h."""

import re

import pytest
from deobf.checking import check_read
from deobf.program import prototypes, structs
from deobf.reading import read
from deobf.resolving import resolve
from support import function

SLOT = "\n.data\n.p2align 3\nslot: .quad 0\nother: .quad 0\n"


def shown(program, body, **names):
    p = program(function("f", body) + SLOT)
    text = p.shown("f", names, structs=read.known_fields())
    file = resolve.resolve(p.image, [p.symbols["f"]]).file
    assert not check_read.check(p.image, file, p.symbols["f"], names={p.symbols[label]: name for label, name in names.items()}).ends["differ"], text
    return text


def test_prototypes_have_known_types():
    """All that a pointer to one of these is for has a size, or is known to have none."""
    known = {"NTSTATUS", "KPROCESSOR_MODE", *structs.SIZES, *prototypes.STRUCTURES, *prototypes.OPEN_ENDED}
    windows = prototypes.load((prototypes.Path(prototypes.__file__).with_name("win32.h")).read_text(encoding="utf-8"))
    assert not {p.type for f in windows.values() for p in f.parameters if "*" in p.type and p.type.split(" ")[0] not in known}
    assert not structs.unknown(prototypes.WINDOWS)


def test_a_structure_is_as_large_as_its_alignment_asks():
    """FILETIME has 8 bytes, but starts at any multiple of 4."""
    sizes = {name: structs.sum_size(fields, prototypes.WINDOWS) for name, fields in prototypes.WINDOWS.items()}
    assert [sizes[name] for name in ("FILETIME", "BY_HANDLE_FILE_INFORMATION", "CPINFO", "OVERLAPPED", "PROCESS_INFORMATION", "WIN32_FIND_DATAW")] == [8, 52, 20, 32, 24, 592]


def test_arguments_of_windows_are_named_by_their_types(program):
    """All five of them, the last on the stack, with the key and the right, and the local by what it gets."""
    text = shown(program, """sub rsp, 0x48
 lea rax, [rsp + 0x38]
 mov [rsp + 0x20], rax
 mov r9d, 0x20000
 xor r8d, r8d
 mov rdx, rcx
 mov rcx, 0xffffffff80000002
 call [rip + slot]
 test eax, eax
 jne no
 mov rcx, [rsp + 0x38]
 call [rip + other]
 xor eax, eax
no: add rsp, 0x48
 ret""", slot="advapi32.dll!RegOpenKeyExW", other="advapi32.dll!RegCloseKey")
    assert re.search(r"RegOpenKeyExW\(HKEY_LOCAL_MACHINE, rcx, 0, READ_CONTROL, &resultHandle\)", text) and "RegCloseKey(resultHandle)" in text, text


def test_a_result_of_32_bits_is_all_of_one(program):
    """What a function that returns a BOOL leaves above it, nothing reads."""
    text = shown(program, "sub rsp, 0x28\n call [rip + slot]\n test eax, eax\n je no\n mov eax, 5\nno: add rsp, 0x28\n ret", slot="kernel32.dll!CloseHandle")
    assert "(u32)" not in text and "CloseHandle(rcx)" in text, text


@pytest.mark.parametrize("name, jump, stays", [("GetExitCodeProcess", "jne", False), ("GetExitCodeProcess", "je", True), ("RegFlushKey", "jne", True)])
def test_what_a_call_that_failed_did_not_fill_in(program, name, jump, stays):
    """What was there before is read only where the BOOL says that nothing was written. RegFlushKey fills in nothing."""
    text = shown(program, f"""sub rsp, 0x38
 mov dword ptr [rsp + 0x20], 77
 lea rdx, [rsp + 0x20]
 call [rip + slot]
 test eax, eax
 {jump} good
 xor eax, eax
 add rsp, 0x38
 ret
good: mov ecx, [rsp + 0x20]
 call [rip + other]
 add rsp, 0x38
 ret""", slot=f"kernel32.dll!{name}", other="kernel32.dll!Sleep")
    assert ("77" in text or "0x4d" in text) == stays, text


def test_the_check_has_functions_fill_in_what_they_say_they_did():
    """By the result, as read takes it: NTSTATUS, BOOL, and an error that is not 0. What may be kept is left alone."""
    fills = lambda name, number: [result for result in (0, 1, 0xC0000005) if prototypes.fills(name, number, result)]
    assert (fills("ZwOpenKey", 0), fills("GetExitCodeProcess", 1), fills("RegOpenKeyExW", 4)) == ([0, 1], [1, 0xC0000005], [0])
    assert fills("GetSystemInfo", 0) == [0, 1, 0xC0000005] and not fills("ReadFile", 1) and not fills("CreateThread", 5) and not fills("Unknown", 0)


def test_a_module_is_an_image(program):
    """That GetModuleHandleW gives an HMODULE does not hide what the code takes it for."""
    text = shown(program, """sub rsp, 0x28
 xor ecx, ecx
 call [rip + slot]
 cmp word ptr [rax], 0x5a4d
 jne no
 movsxd rcx, dword ptr [rax + 0x3c]
 mov eax, [rax + rcx + 8]
 add rsp, 0x28
 ret
no: xor eax, eax
 add rsp, 0x28
 ret""", slot="kernel32.dll!GetModuleHandleW")
    assert "GetModuleHandleW(NULL)" in text and "->e_magic" in text and "->FileHeader.TimeDateStamp" in text, text


def test_an_index_into_what_a_function_filled_in(program):
    """LeadByte starts at 6 of a CPINFO. What is no element of an array is a byte of the whole."""
    text = shown(program, """push rbx
 sub rsp, 0x40
 mov ebx, edx
 and ebx, 1
 lea rdx, [rsp + 0x20]
 call [rip + slot]
 test eax, eax
 je no
 movzx eax, byte ptr [rsp + 2*rbx + 0x27]
 add eax, [rsp + 4*rbx + 0x22]
no: add rsp, 0x40
 pop rbx
 ret""", slot="kernel32.dll!GetCPInfo")
    assert re.search(r"cPInfo\.LeadByte\[\(?\w+[^][]*\+ 1\]", text) and re.search(r"\*\(u32 \*\)&\(\(u8 \*\)&cPInfo\)\[[^]]*\+ 2\]", text), text
