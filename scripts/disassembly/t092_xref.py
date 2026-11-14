#!/usr/bin/env python3
"""T-092 literal-pool xref census for a target VA (scoped, stated blind spots).

Finds
  (a) 4-aligned LDR-literal instructions whose PC-relative slot holds `target`, and
  (b) 4-aligned data words equal to `target` (pool slots, table entries), and reports
      which of them are consumed by an LDR-literal at slot-8-imm.
Blind spots: MOVW/MOVT constructions, register-computed addresses, unaligned
literal pools, Thumb, and pools reached through a base register + immediate.

usage: t092_xref.py 0x40D79B21 [0x40FD0D4C ...]
"""
import sys
import t092_lib as L


def find_slots(d, target):
    slots = []
    for f in range(0, len(d) - 3, 4):
        if L.word(d, L.f2va(f)) == target:
            slots.append(f)
    return slots


def ldr_users(d, slot_f):
    """Return VAs of LDR-literal instructions whose target slot is slot_f."""
    out = []
    slot_va = L.f2va(slot_f)
    for f in range(0, len(d) - 3, 4):
        va = L.f2va(f)
        w = L.word(d, va)
        if not L.is_ldr_lit(w):
            continue
        if L.ldr_lit_target(w, va) == slot_va:
            out.append(va)
    return out


def main():
    d = L.load()
    for a in sys.argv[1:]:
        target = int(a, 16)
        print("=== target %08X" % target)
        slots = find_slots(d, target)
        print("  data words equal to target: %d" % len(slots))
        for s in slots:
            users = ldr_users(d, s)
            va = L.f2va(s)
            tag = ""
            if 0x40000000 <= va < 0x40E38400:
                pass
            print("    slot VA %08X (f=%X, orig=%X) users=%s" % (va, s, L.orig(va), ",".join("%08X" % u for u in users) or "-"))


if __name__ == "__main__":
    main()
