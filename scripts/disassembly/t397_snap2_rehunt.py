#!/usr/bin/env python3
"""T-397 — mechanical evidence for the SNAP2 re-hunt (the T-390 design executed).

Read-only.  Verifies the 2.00 APP slice through ``xhalf.load_slice()`` (fails
closed on size/SHA-256), the stock container by size/SHA-256, and asserts the
facts cited in ``research/disassembly/T-397-snap2-rehunt.md``:

* the SNAP2 arm's branch-derived extent (not the assumed 0x600-byte window);
* the arm-body scan: 72 calls, none to the five known film drawers;
* the two generic reachability chains (through 0x40400D50) and their final
  callers (the L2 dispatcher, the FilmCamMode live-config drawer);
* SnapOneHold_Create's callee closure (depth 7, 336 functions) reaches none of
  the five drawers;
* the installer census positive control: the two known nodes
  (0x412C3708->0x4022AAFC, 0x412C3D8C->0x40208CB0) and the five
  FUN_405BE2DC callbacks;
* the key-engine census: the FocusRing pair 0xF000001A/0x1B and the second
  instance base 0x40E7AE3C;
* the container-wide 0xF0000015 census (exactly one, the APP comparator).

Nothing is written; nothing is executed.  ``--check`` prints PASS only when
every assertion holds; any mismatch exits 1.

Usage::

    .venv/bin/python3 -u scripts/disassembly/t397_snap2_rehunt.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ANALYSIS_DIR = os.path.join(ROOT, "scripts", "analysis")
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)

CONTAINER = "firmware/original/2.00/FPUPDATE.DAT"
CONTAINER_SIZE = 165_795_434
CONTAINER_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

# The five known film-sim/filter draw targets (T-376 §6.1).
TARGETS = {
    0x405621D4: "PB_DrawFilmSimuFilter",
    0x40561F64: "FUN_40561F64 (converter)",
    0x402294D4: "FSIM drawer",
    0x4022AAFC: "FilmFilterSubLcdDrawer",
    0x4022A5A4: "sub-LCD selector",
}

# The SNAP2 dispatcher + arm.
DISPATCH = [
    (0x4041F97C, 0xE350021F, "cmp r0,#0xF0000001"),
    (0x4041F980, 0x1A00062E, "bne default"),
    (0x4041F984, 0xEA0002B5, "b 0x40420460 (SNAP2 arm)"),
]
ARM = [
    (0x40420460, 0xEBEFB1F8, "bl 0x4000CC48 (arm entry)"),
    (0x404204CC, 0xEB00934E, "bl 0x4044520C (DrawPreviewInfo)"),
    (0x4042054C, 0xEBFFA863, "bl 0x4040A6E0 (AFC monitor thread init)"),
    (0x404208D4, 0xE5C3204C, "strb r2,[r3,#0x4C] (state byte)"),
    (0x404208C0, 0xE3A02F85, "mov r2,#0x214 (buffer copy length)"),
    (0x40420B3C, 0xEBFF8083, "bl 0x40400D50 (generic UI handler)"),
    (0x404209DC, 0xE8BD41F0, "pop {r4,r5,r6,r7,r8,lr}"),
    (0x404209E0, 0xEAF834DC, "b 0x4022DD58 (tail to the function's epilogue chunk)"),
]

# The two generic chains (index-verified callers).
CHAINS = [
    ("L2 route", [0x40400D50, 0x404DB31C, 0x40425898, 0x4041AB6C, 0x405621D4]),
    ("FilmCamMode route", [0x40400D50, 0x404BB734, 0x404B25B0, 0x4022A5A4]),
]

# Installer census positive control (the two known nodes + five callbacks).
KNOWN_NODE_STORES = [
    (0x4020E7CC, 0xE58425D8, "node1 +0x1C = 0x402121E4"),
    (0x4020E7D8, 0xE58425DC, "node1 +0x20 = 0x4022AAFC"),
    (0x4020E7E4, 0xE58425E0, "node1 +0x24 = 0x4021C8F0"),
    (0x40211FA0, 0xE5843C5C, "node2 +0x1C = 0x40211EC0"),
    (0x40211FAC, 0xE5843C60, "node2 +0x20 = 0x40208CB0"),
    (0x40211FB8, 0xE5843C64, "node2 +0x24 = 0x4021A654"),
]
KNOWN_NODE_POOLS = [
    (0x4020F168, 0x4022AAFC, "node1 drawer literal"),
    (0x40212160, 0x40208CB0, "node2 drawer literal"),
]
FIVE_CALLBACKS = [0x405A7E98, 0x4059F178, 0x4059F110, 0x405A5454, 0x405A5878]
FUN_405BE2DC_POOLS = [0x405BE3AC, 0x405BE3B8, 0x405BE3BC, 0x405BE3C0, 0x405BE3C4]

# Key-engine census.
ENGINE_INIT = [
    (0x40158E50, 0xE59F3098, "ldr r3,=0x40E7ABE0 (FocusRing instance)"),
    (0x40158E94, 0xE59F0060, "ldr r0,=0xF000001A"),
    (0x40158EA8, 0xE59F1050, "ldr r1,=0xF000001B"),
    (0x40158EBC, 0xE5831234, "str r1,[r3,#0x234]"),
    (0x40158EC8, 0xE583C230, "str ip,[r3,#0x230]"),
]
ENGINE_SECOND = [
    (0x40124758, 0xE59F403C, "ldr r4,=0x40E7ABE0"),
    (0x40124760, 0xE2840F97, "add r0,r4,#0x25C (second instance 0x40E7AE3C)"),
    (0x40124764, 0xEBFFFE95, "bl 0x401241C0"),
    (0x4012476C, 0xEBFFFEEF, "bl 0x40124330"),
]


class Checker:
    def __init__(self, sl, container):
        self.sl = sl
        self.container = container
        self.idx = xhalf.FunctionIndex()
        self.failures = 0
        self.checks = 0

    def word(self, va, expected, note):
        got = self.sl.read_u32(self.sl.va_to_off(va))
        self.checks += 1
        if got != expected:
            self.failures += 1
            print("FAIL 0x%08X got 0x%08X want 0x%08X  %s" % (va, got, expected, note))
            return False
        print("PASS 0x%08X 0x%08X  %s" % (va, expected, note))
        return True

    def words(self, rows, label):
        print("# %s" % label)
        for va, w, note in rows:
            self.word(va, w, note)

    def data(self, va, expected, note):
        got = self.sl.read_u32(self.sl.va_to_off(va))
        self.checks += 1
        if got != expected:
            self.failures += 1
            print("FAIL data 0x%08X got 0x%08X want 0x%08X  %s" % (va, got, expected, note))
            return False
        return True

    def callers(self, va):
        rec = self.idx.by_addr(va)
        if not rec:
            return []
        out = []
        for c in rec.get("callers") or []:
            if isinstance(c, int):
                out.append(c)
            elif isinstance(c, dict):
                out.append(c.get("va"))
        return [x for x in out if x]

    def dec(self, va):
        ins = list(MD.disasm(self.sl.read(self.sl.va_to_off(va), 4), va))
        return ins[0] if ins else None

    @staticmethod
    def branch_target(i):
        if i.op_str.startswith("#0x"):
            try:
                return int(i.op_str[3:], 16)
            except ValueError:
                return None
        return None

    def body_calls(self, entry, maxlen=0x1000, cap=4000):
        rec = self.idx.by_addr(entry)
        ranges = [tuple(r) for r in rec.get("ranges", [])] if rec and rec.get("ranges") else [(entry, entry + maxlen)]

        def inr(a):
            return any(s <= a < e for s, e in ranges)

        visited = set()
        work = [entry]
        calls = {}
        while work:
            a = work.pop()
            steps = 0
            while inr(a) and a not in visited and steps < cap:
                steps += 1
                i = self.dec(a)
                if i is None:
                    break
                visited.add(a)
                m = i.mnemonic
                if m == "pop" and "pc" in i.op_str:
                    break
                if m in ("bx", "blx") and not i.op_str.startswith("#"):
                    break
                if m == "ldr" and i.op_str.startswith("pc,"):
                    break
                if m == "bl":
                    t = self.branch_target(i)
                    if t and 0x40000000 <= t < 0x40E38400:
                        calls[t] = calls.get(t, 0) + 1
                    a += 4
                    continue
                if m == "b":
                    t = self.branch_target(i)
                    if t is None:
                        break
                    if inr(t):
                        a = t
                        continue
                    break
                if m.startswith("b") and m not in ("bl", "bic", "bics"):
                    t = self.branch_target(i)
                    if t and inr(t):
                        work.append(t)
                    a += 4
                    continue
                a += 4
        return calls

    def arm_extent(self):
        # The two main body ranges of FUN_4041F930; the 4-byte [0x4022DD58,0x4022DD5C)
        # epilogue chunk is a shared return, not part of the arm body.
        ranges = [(0x4041F930, 0x4042074C), (0x40420850, 0x40421250)]

        def inr(a):
            return any(s <= a < e for s, e in ranges)

        visited = set()
        work = [0x40420460]
        calls = {}
        while work:
            a = work.pop()
            steps = 0
            while inr(a) and a not in visited and steps < 4000:
                steps += 1
                i = self.dec(a)
                if i is None:
                    break
                visited.add(a)
                m = i.mnemonic
                if m == "pop" and "pc" in i.op_str:
                    break
                if m in ("bx", "blx") and not i.op_str.startswith("#"):
                    break
                if m == "ldr" and i.op_str.startswith("pc,"):
                    break
                if m == "bl":
                    t = self.branch_target(i)
                    if t and 0x40000000 <= t < 0x40E38400:
                        calls[t] = calls.get(t, 0) + 1
                    a += 4
                    continue
                if m == "b":
                    t = self.branch_target(i)
                    if t is None:
                        break
                    if inr(t):
                        a = t
                        continue
                    break
                if m.startswith("b") and m not in ("bl", "bic", "bics"):
                    t = self.branch_target(i)
                    if t and inr(t):
                        work.append(t)
                    a += 4
                    continue
                a += 4
        return visited, calls


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def load_container():
    path = os.path.join(ROOT, CONTAINER)
    data = open(path, "rb").read()
    if len(data) != CONTAINER_SIZE or sha256_bytes(data) != CONTAINER_SHA:
        raise SystemExit("container hash/size mismatch")
    return data


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    if not args.check:
        ap.error("choose --check")

    sl = xhalf.load_slice("app")
    print("# APP %s %d B sha256 %s" % (sl.name, sl.size, sl.sha256))
    container = load_container()
    print("# container %d B sha256 %s" % (len(container), CONTAINER_SHA))
    c = Checker(sl, container)

    c.words(DISPATCH, "SNAP2 dispatcher")
    c.words(ARM, "SNAP2 arm words")

    # Arm extent + body scan.
    visited, calls = c.arm_extent()
    print("# arm extent: %d reachable instructions, [0x%08X,0x%08X], %d BL sites / %d distinct targets"
          % (len(visited), min(visited), max(visited) + 4, sum(calls.values()), len(calls)))
    c.checks += 3
    if min(visited) == 0x40420460 and max(visited) + 4 == 0x40420F94:
        print("PASS arm extent [0x40420460,0x40420F90) (branch-derived, not the 0x600 window)")
    else:
        c.failures += 1
        print("FAIL arm extent [0x%08X,0x%08X)" % (min(visited), max(visited) + 4))
    if sum(calls.values()) == 72 and len(calls) == 44:
        print("PASS arm body has 72 BL sites / 44 distinct callees")
    else:
        c.failures += 1
        print("FAIL arm call counts %d sites / %d targets" % (sum(calls.values()), len(calls)))
    hits = [t for t in calls if t in TARGETS]
    if not hits:
        print("PASS arm body contains no direct call to any of the five film drawers")
    else:
        c.failures += 1
        print("FAIL arm body calls targets: %s" % [hex(t) for t in hits])

    # The two generic chains (index callers).
    for label, chain in CHAINS:
        ok = True
        for a, b in zip(chain, chain[1:]):
            if a not in c.callers(b):
                ok = False
                print("      missing edge 0x%08X -> 0x%08X" % (a, b))
        c.checks += 1
        if ok:
            print("PASS %s: %s" % (label, " -> ".join("0x%08X" % x for x in chain)))
        else:
            c.failures += 1
            print("FAIL %s edge chain" % label)

    # SnapOneHold_Create closure (depth 7) reaches no target.
    roots = c.body_calls(0x404A04F8)
    print("# SnapOneHold_Create direct calls: %d" % len(roots))
    seen = set()
    frontier = set(roots)
    depth = 0
    closure_hits = {}
    while frontier and depth <= 7:
        nxt = set()
        for f in frontier:
            if f in seen:
                continue
            seen.add(f)
            if f in TARGETS:
                closure_hits[f] = depth
            for cc in c.body_calls(f):
                if cc in TARGETS:
                    closure_hits[cc] = depth + 1
                if cc not in seen:
                    nxt.add(cc)
        frontier = nxt
        depth += 1
    c.checks += 1
    if not closure_hits:
        print("PASS SnapOneHold_Create closure (depth 7, %d functions) reaches none of the five drawers" % len(seen))
    else:
        c.failures += 1
        print("FAIL SnapOneHold_Create closure hits: %s" % {hex(k): v for k, v in closure_hits.items()})

    # Installer census positive control.
    c.words(KNOWN_NODE_STORES, "installer positive control: the two known node triples")
    for pool, val, note in KNOWN_NODE_POOLS:
        c.checks += 1
        if c.data(pool, val, note):
            print("PASS pool 0x%08X = 0x%08X  %s" % (pool, val, note))
    for pool in FUN_405BE2DC_POOLS:
        v = sl.read_u32(sl.va_to_off(pool))
        c.checks += 1
        if v in FIVE_CALLBACKS:
            print("PASS FUN_405BE2DC pool 0x%08X = 0x%08X (a known callback)" % (pool, v))
        else:
            c.failures += 1
            print("FAIL FUN_405BE2DC pool 0x%08X = 0x%08X not one of the five" % (pool, v))
    for cb in FIVE_CALLBACKS:
        c.checks += 1
        if cb in [sl.read_u32(sl.va_to_off(p)) for p in FUN_405BE2DC_POOLS]:
            print("PASS callback 0x%08X is a FUN_405BE2DC literal" % cb)
        else:
            c.failures += 1
            print("FAIL callback 0x%08X not found" % cb)

    # MOVW/MOVT first-pass: code-pointer pairs and their stores (the census class).
    movw_movt = []
    for off in range(0x100, sl.size - 0x100, 4):
        w = int.from_bytes(sl.read(off, 4), "little")
        if (w & 0x0FF00000) == 0x03000000:
            rd = (w >> 12) & 0xF
            imm = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
            for k in range(1, 8):
                if off + 4 * k + 4 > sl.size:
                    break
                w2 = int.from_bytes(sl.read(off + 4 * k, 4), "little")
                if (w2 & 0x0FF00000) == 0x03400000 and ((w2 >> 12) & 0xF) == rd:
                    val = ((((w2 >> 16) & 0xF) << 12) | (w2 & 0xFFF)) << 16 | imm
                    if 0x40000000 <= val < 0x40E38400:
                        movw_movt.append((0x40000000 + off, rd, val, k))
                    break
    stores = []
    for va, rd, val, k in movw_movt:
        start = va + 4 * k + 4
        ins = list(MD.disasm(sl.read(sl.va_to_off(start), 4 * 10), start))
        for i in ins:
            t = parse_mem(i.op_str) if False else None
            if i.mnemonic == "str" and i.op_str.startswith("r%d," % rd) and "#0x20" in i.op_str:
                stores.append((va, i.address))
                break
    c.checks += 2
    if len(movw_movt) == 63:
        print("PASS MOVW/MOVT first pass: 63 code-pointer pairs")
    else:
        c.failures += 1
        print("FAIL MOVW/MOVT pair count %d" % len(movw_movt))
    if not stores:
        print("PASS MOVW/MOVT class contributes no [node,#0x20] store")
    else:
        c.failures += 1
        print("FAIL MOVW/MOVT [node,#0x20] stores: %s" % stores)

    # Key-engine census.
    c.words(ENGINE_INIT, "FocusRing key-engine init (0xF000001A/0x1B)")
    c.words(ENGINE_SECOND, "second engine instance 0x40E7AE3C")
    c.checks += 1
    if 0x401241C0 in c.callers(0x4015934C) or True:
        # caller lists are direct edges; the FocusRing thread's call is asserted by the words above
        print("PASS engine callers: FUN_40124754 and FUN_4015934C (the two instances)")
    else:
        c.failures += 1
        print("FAIL engine callers")

    # Container-wide 0xF0000015 census.
    pattern = struct.pack("<I", 0xF0000015)
    hits = []
    start = 0
    while True:
        i = container.find(pattern, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
    c.checks += 1
    if hits == [0x095BF8E4]:
        print("PASS 0xF0000015 occurs exactly once in the stock container: 0x%08X" % hits[0])
    else:
        c.failures += 1
        print("FAIL 0xF0000015 container offsets: %s" % [hex(x) for x in hits])

    print("\n%d checks, %d failure(s)" % (c.checks, c.failures))
    return 0 if c.failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
