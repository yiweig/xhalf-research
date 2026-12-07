#!/usr/bin/env python3
"""T-355 (XHF-589) Checks 2+6: USB-mode 2-level closure + hot-zero on the new set.

Independent re-derivation: a fresh raw BL/B/BLX(imm) scanner over the slice blob
(own decode, not census code) + the persisted FunctionIndex edges for the
2-level closure, plus instruction-level verification that each hot caller
contains a real BL to its sink, plus a PTP-only closure, plus an
indirect-dispatch challenge (BX/BLX Rn + stored sink-pointer literals inside
the 9 entry functions).

Read-only. Exit 0 iff all checks pass.
"""
import struct
import sys

sys.path.insert(0, 'scripts/analysis')
import xhalf  # noqa: E402
from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs  # noqa: E402

PASS = 0
FAIL = 0

def check(ok, msg):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  PASS {msg}")
    else:
        FAIL += 1
        print(f"  FAIL {msg}")


SINKS14 = [
    (0, 0x4043B580), (1, 0x40508FB0), (2, 0x405621D4), (3, 0x404341C4),
    (4, 0x404336D0), (5, 0x40433E98), (6, 0x40433EE4), (7, 0x4043BA24),
    (8, 0x4042D784), (9, 0x40232030), (10, 0x4044ADB0), (11, 0x401FF348),
    (12, 0x402294D4), (13, 0x404323A4),
]
USB_ENTRIES = [0x405802A0, 0x40580690, 0x405E6A18, 0x406086B4, 0x4041AB6C,
               0x4041F930, 0x40422F28, 0x40408100, 0x40400D50]


def raw_branch_targets(blob, va_base, target):
    n_bl = n_b = 0
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from('<I', blob, off)[0]
        cond = (w >> 28) & 0xF
        if cond == 0xF and ((w >> 25) & 7) == 5:
            imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
            link = 1
        elif cond != 0xF and ((w >> 25) & 7) == 5:
            imm = (w & 0xFFFFFF) << 2
            link = (w >> 24) & 1
        else:
            continue
        if imm & (1 << 25):
            imm -= 1 << 26
        if ((va_base + off + 8 + imm) & 0xFFFFFFFF) == target:
            if link:
                n_bl += 1
            else:
                n_b += 1
    return n_bl, n_b


def main():
    print("== T-355 Checks 2+6: closure (independent scanner + index edges) ==")
    sl = xhalf.load_slice('app')
    idx = xhalf.FunctionIndex()
    blob = sl._blob()
    va_base = xhalf.VA_BASE

    def fn(va):
        r = idx.by_addr(va)
        return r['va'] if r else None

    # Raw BL/B counts for the shim (independent scanner) -- cross-check 433/60.
    n_bl, n_b = raw_branch_targets(blob, va_base, 0x401FF348)
    check((n_bl, n_b) == (433, 60), f"raw scan: shim BL={n_bl} B={n_b} (expect 433/60)")

    # My own 2-level closure over index edges.
    def closure2(starts):
        lvl1 = {fn(v) for v in starts if fn(v)}
        a = set(lvl1)
        for f in lvl1:
            for t in idx.callees(f):
                ff = fn(t)
                if ff:
                    a.add(ff)
        return a

    A = closure2(USB_ENTRIES)
    check(len(A) == 240, f"USB 2-level closure size = {len(A)} (expect 240)")
    for sid, va in SINKS14:
        want = va in A
        expect = sid in (9, 10)
        check(want == expect, f" sink {sid} {va:#x} in-USB-closure={want} (expect {expect})")

    # PTP-only closure reaches no sink.
    P = closure2([0x405802A0, 0x40580690, 0x405E6A18])
    check(len(P) == 29, f"PTP-only 2-level size = {len(P)} (expect 29)")
    reached = [sid for sid, va in SINKS14 if va in P or fn(va) in P]
    check(not reached, f"PTP-only closure reaches no sink (reached={reached})")

    # Instruction-level proof: each hot caller holds a real BL to its sink
    # (raw decode within function bounds, not merely an index edge).
    def bls_in_fn(fva, target):
        r = idx.by_addr(fva)
        return [a for a in range(r['va'], r['end_va'], 4)
                if sl.decode_word(a).kind == 'bl' and sl.decode_word(a).target == target]

    for f in [0x4023226C, 0x4041AB6C, 0x4041F930, 0x40422F28]:
        check(bool(bls_in_fn(f, 0x40232030)), f"caller {f:#x} contains BL->#9 View_Tup_Config")
    for f in [0x40408100, 0x40422F28]:
        check(bool(bls_in_fn(f, 0x4044ADB0)), f"caller {f:#x} contains BL->#10 ViewClearMainOSD")

    # Check 6: hot-zero on the NEW 10-sink set (t354 manifest VAs).
    import json
    man = json.load(open('build/payloads/t354_manifest.json'))
    hot = [(sk['id'], sk['va']) for sk in man['sinks'] if int(sk['va'], 16) in A]
    check(not hot, f"NEW 10-sink set: zero hot in USB closure (hot={hot})")

    # Blind-spot challenge: indirect dispatch inside the 9 entry functions?
    # (BX/BLX-register + stored literal pointers to any sink VA.)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    sink_set = {va for _, va in SINKS14}
    found_indirect = []
    found_ptr = []
    for va in USB_ENTRIES:
        r = idx.by_addr(va)
        if not r:
            continue
        for a in range(r['va'], r['end_va'], 4):
            w = sl.read_u32(sl.va_to_off(a))
            ins = list(md.disasm(struct.pack('<I', w), a))
            if ins and ins[0].mnemonic in ('bx', 'blx'):
                found_indirect.append((hex(a), ins[0].mnemonic))
            if w in sink_set:
                found_ptr.append((hex(a), hex(w)))
    check(not found_indirect, f"no BX/BLX-register in entry functions (found={found_indirect[:4]})")
    check(not found_ptr, f"no stored sink-VA literals in entry functions (found={found_ptr[:4]})")
    print("NOTE: closure is 2-level direct-edge only (index 38.5% coverage); "
          "callbacks/computed dispatch outside the entry functions are out of scope (scoped cold).")
    print(f"T355-C2 PASS={PASS} FAIL={FAIL}")
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
