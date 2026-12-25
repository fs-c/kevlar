"""The types of the values and globals of a function, from how it uses them, for show.py.

What the kernel's functions take and return (kernel.h), and the fields of structures, say what some
values are. Values that a variable takes one after the other, or that go through the same global or
local, are of the same type. One for which that gives two types has none. So are values that are
compared with each other, unless that would give two types: an object of any type is compared, too.
"""

import collections
import re

from . import headers, structs

OBJECTS = {"PsProcessType": "EPROCESS *", "PsThreadType": "ETHREAD *", "IoFileObjectType": "FILE_OBJECT *", "IoDriverObjectType": "DRIVER_OBJECT *"}


def says(t):
    """Whether a type says what a value is for, unlike VOID * and ULONG."""
    return t in ("HANDLE", "NTSTATUS") or bool(re.fullmatch(r"(?!VOID|U?CHAR|WCHAR|ULONG|SIZE_T)\w+ \*", t or ""))


class Kinds:
    def __init__(self, printer, parameters_of, returns):
        self.printer, self.same, self.facts, self.named = printer, {}, collections.defaultdict(set), collections.defaultdict(collections.Counter)
        ops, compared = printer.ops, []
        for v, op in ops.items():
            if op.kind in ("load", "store"):
                place = self.place(op.args[0], op.type)
                self.join(v if op.kind == "load" else op.args[1], place)
                field = self.field(op.args[0]) if op.type == "i64" else None
                if field and field.pointer and says(f"{field.type} *"):
                    self.facts[v if op.kind == "load" else op.args[1]].add(f"{field.type} *")
            elif op.kind == "icmp" and op.extra in ("eq", "ne"):
                compared.append(op.args)
            elif op.kind in ("phi", "freeze", "ptrtoint", "inttoptr"):
                for a in op.args:
                    self.join(v, a)
            elif op.kind == "select":
                self.join(v, op.args[1])
                self.join(v, op.args[2])
            elif op.kind == "call":
                if says(returns(op.extra[0])):
                    self.facts[v].add(returns(op.extra[0]))
                self.passed(op, parameters_of(op))
        for v, t in headers.facts(printer).items():
            self.facts[v].add(t)
        for v in list(self.facts):
            self.facts[self.root(v)] |= self.facts.pop(v) if self.root(v) != v else set()
        for a, b in compared:
            facts = [self.facts.get(self.root(v), set()) for v in (a, b)]
            if len(facts[0] | facts[1]) <= 1:
                self.join(a, b)
                self.facts[self.root(a)] = facts[0] | facts[1]

    def field(self, p):
        """The field of a structure at an address of 8 bytes, or None."""
        base, terms, constant = self.printer.address(p)
        owner = next(iter(terms)) if base == "@ram" and list(terms.values()) == [1] else None
        kind = self.printer.pointee(owner) if owner else self.printer.locals.get(base) if not terms else None
        found = kind and structs.find(self.printer.structs, kind, constant, 8)
        return found[1] if found else None

    def passed(self, op, given):
        objects = None
        for a, parameter in given:
            if parameter.name == "ObjectType" and (load := self.printer.ops.get(a)) and load.kind == "load":
                objects = self.object_type(a)
        for a, parameter in given:
            t = parameter.type
            if parameter.out or t.endswith("**"):  # what it points to is of the type without the *
                inner = objects if parameter.name == "Object" and objects else t[:-1].strip() if t.endswith("**") else "HANDLE" if t == "HANDLE *" else None
                if inner and says(inner if inner.endswith("*") or inner == "HANDLE" else f"{inner} *"):
                    self.facts[self.place(a, "i64")].add(inner if inner.endswith("*") or inner == "HANDLE" else f"{inner} *")
            elif a.startswith("%"):
                self.named[a][parameter.name] += 1
                if says(t):
                    self.facts[a].add(t)

    def object_type(self, v):
        """The type of the objects that ObReferenceObjectByHandle gives, by `*PsProcessType`."""
        load = self.printer.ops.get(v)
        while load and load.kind == "load":
            base, terms, constant = self.printer.address(load.args[0])
            if base == "@ram" and not terms and (rva := self.printer.rva(constant)) is not None:
                return OBJECTS.get((self.printer.names.get(rva) or "").split("!")[-1])
            load = self.printer.ops.get(next(iter(terms), base))
        return None

    def place(self, p, t):
        """The global or local at an address, or None."""
        base, terms, constant = self.printer.address(p)
        if terms or t not in ("i64", "i32", "ptr"):
            return None
        rva = self.printer.rva(constant) if base == "@ram" else None
        if rva is not None:
            return f"g:{rva}:{t}"
        return f"l:{base}:{constant}:{t}" if self.printer.ops.get(base) and self.printer.ops[base].kind == "local" else None

    def root(self, v):
        while v in self.same:
            v = self.same[v]
        return v

    def join(self, a, b):
        if a and b and a.startswith(("%", "g:", "l:")) and b.startswith(("%", "g:", "l:")) and (a := self.root(a)) != (b := self.root(b)):
            self.same[a] = b

    def of(self, v):
        """The type of a value, or None."""
        found = self.facts.get(self.root(v), ())
        return next(iter(found)) if len(found) == 1 else None

    def of_global(self, rva):
        return next((t for size in ("i64", "i32") if (t := self.of(f"g:{rva}:{size}"))), None)
