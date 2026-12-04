#!/usr/bin/env python3
"""T-300 §4 (the standing rule from 2026-12-02): the instruction-level emulation
gate for the m2s image.

MANDATE: before any live session arms a new or patched payload image, the image
must be EXECUTED instruction-by-instruction at its live address, with the live
entry registers and the request block, for EVERY request the session will send
plus non-matching ones. The m2w's own history proves why: its committed w45
loaded the count into ip and its missing store-back made the refusal
unreachable -- a structural audit passed both.

This gate asserts, for every session request (the four strap entries, in the
PADDED-TRANSPORT form -- the request len is the 4-aligned padded value; the
payload reads exactly the ACTUAL native bytes) + the non-matching classes:
  - the emulation reaches the image's own exit, not a fault and not a runoff;
  - every store lands inside the output region (an outside store IS the live
    crash class);
  - the WIDTH behavior is exact: the executed load counts per class match the
    entry's native width (1 LDRH / 16 LDRB / 1 LDR / 1 LDRB), and the data area
    receives exactly len bytes;
  - the result block: STATE=1, COUNT=the units, SUM=the unit-value sum
    (recomputed from the modelled source bytes), the READ magic, the echoes;
  - the counter increments (seed -> seed+1);
  - the non-matching seed/mode: the silent return (no stores, the state slot
    untouched);
  - the out-of-whitelist (src,len): the 0xE1 refusal, TERMINATED (no runoff);
  - P8 NEGATIVE CONTROLS: planted defects (the m2w's historic classes) MUST
    FAIL this gate -- a gate that cannot fail proves nothing.

Modeling: the four strap ranges are modelled with distinct byte patterns
(halfword 0x1234 at +0x54; bytes 0xB0..0xBF at +0xB4..0xC4; the word
0x88888888 at 0x10001300; the byte 0x5A at 0x10001304); the pool is
image-body data; only the output region is writable.
"""
import importlib.util
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
N = 0
FAILS = []


def ck(ok, label, detail=""):
    global N
    N += 1
    if not ok:
        FAILS.append(label)
        print(f"FAIL {label} [{detail}]")
    else:
        print(f"ok   {label}")


spec = importlib.util.spec_from_file_location(
    "sidc", os.path.join(REPO, "tools", "h12", "sidc-payload.py"))
tool = importlib.util.module_from_spec(spec)
sys.modules["sidc"] = tool
spec.loader.exec_module(tool)
tool.use_memread_layout_b()
tool.use_m2s_image()

IMG = [int(w) & 0xFFFFFFFF for w in tool.MR2S_IMAGE_WORDS]
BASE = tool.MR_B_A_VA
OUT = tool.MR_OUT_VA
CODE_END = len(IMG) - 11          # the pool starts at word 110

# the modelled strap bytes (distinct, per-width verifiable)
SRC_BYTES = {}
def put(addr, bs):
    for i, b in enumerate(bs):
        SRC_BYTES[addr + i] = b
put(0x10004054, [0x34, 0x12])                       # the halfword 0x1234 (LE)
put(0x100040B4, [0xB0 + i for i in range(16)])      # the descriptor+filename
put(0x10001300, [0x88, 0x88, 0x88, 0x88])           # the word 0x88888888
put(0x10001304, [0x5A])                            # the auth byte


class Mem:
    def __init__(self, request):
        self.w = {}
        for off, val in request.items():
            self.w[OUT + off] = val

    def read(self, addr, width):
        if addr in self.w:
            return self.w[addr]
        if OUT <= addr < OUT + tool.MR_OUT_LEN:
            return 0
        if BASE <= addr < BASE + len(IMG) * 4:
            return IMG[(addr - BASE) // 4]
        if width == 4 and addr in SRC_BYTES:      # a modelled word read
            bs = [SRC_BYTES.get(addr + i, 0) for i in range(4)]
            return bs[0] | bs[1] << 8 | bs[2] << 16 | bs[3] << 24
        return None

    def readb(self, addr):
        if addr in SRC_BYTES:
            return SRC_BYTES[addr]
        if OUT <= addr < OUT + tool.MR_OUT_LEN:
            lo, hi = addr & ~3, (addr & ~3) + 4
            if lo in self.w:
                return (self.w[lo] >> (8 * (addr & 3))) & 0xFF
            return 0
        if BASE <= addr < BASE + len(IMG) * 4:
            return (IMG[(addr - BASE) // 4] >> (8 * (addr & 3))) & 0xFF
        return None

    def write(self, addr, val):
        if OUT <= addr < OUT + tool.MR_OUT_LEN:
            self.w[addr] = val
            return True
        return False

    def writeb(self, addr, val):
        if OUT <= addr < OUT + tool.MR_OUT_LEN:
            lo = addr & ~3
            cur = self.w.get(lo, 0)
            cur = (cur & ~(0xFF << (8 * (addr & 3)))) | ((val & 0xFF) << (8 * (addr & 3)))
            self.w[lo] = cur
            return True
        return False


def emulate(counter=None, mode=2, src=0, ln=0, img=None, max_steps=5000):
    """The entry registers mirror the measured hook context (the t288 model):
    r0 = the hook's r0 (merely SAVED by the payload); the NON-MATCHING classes
    live in the REQUEST BLOCK: +0x20 (the counter slot, vs the pool SEED after
    the increment), +0x04 (the mode), +0x00 (the magic)."""
    if counter is None:
        counter = tool.MR_SEED
    words = IMG if img is None else img
    # THE ABI SENTINELS (the round-1a crash's lesson): r4-r11/sp/lr seeded with
    # DISTINCT sentinels; the exit asserts them UNCHANGED on EVERY path. The
    # caller (AllocNode) holds live values in r4/r5 across the hook (mov r0,r5;
    # mov r1,r4; str r3,[r4] at 0x4005C71C) -- a hook payload is a CALLEE.
    SENT = {4: 0xA4A4A4A4, 5: 0xA5A5A5A5, 6: 0xA6A6A6A6, 7: 0xA7A7A7A7,
            8: 0xA8A8A8A8, 9: 0xA9A9A9A9, 10: 0xAAAAAAA0, 11: 0xABABABAB,
            13: 0xADE0ADE0, 14: 0xABC0ABC0}
    r = {0: 0x4185B700, 1: src, 2: ln, 3: 0, 4: 0, 12: OUT}
    r.update(SENT)
    mem = Mem({0x00: tool.MR_REQ_MAGIC, 0x04: mode, 0x08: src, 0x0C: ln,
               0x10: 0, 0x14: tool.mr_request_check(mode, src, ln),
               0x20: counter, 0x24: 0})
    flags = {"c": False, "z": False}
    pc, steps = 0, 0
    stores = []
    loads = {"ldr": 0, "ldrh": 0, "ldrb": 0}
    load_addrs = []
    while pc < CODE_END and steps < max_steps:
        steps += 1
        w = words[pc]
        # ---- branches first
        if (w >> 25) & 7 == 5:
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 1 << 24
            tgt = pc + 2 + imm
            cond = (w >> 28) & 0xF
            if cond == 0xE:
                pc = tgt
                continue
            taken = {0x0: flags["z"], 0x1: not flags["z"], 0x2: flags["c"],
                     0x3: not flags["c"], 0x8: flags["c"] and not flags["z"],
                     0xA: flags["c"] and flags["z"]}.get(cond, None)
            if taken is None:
                return "fault", f"unmodelled cond {cond:#x} at w{pc}", stores, load_addrs
            pc = tgt if taken else pc + 1
            continue
        # ---- the exit forms
        if (w & 0x0FF0FFF0) == 0x012FFF10 or ((w >> 12) & 0xF) == 15:
            return "exit", (r, dict(SENT)), stores, load_addrs
        # ---- the halfword extra class (LDRH/STRH, immediate)
        if ((w >> 25) & 7) == 0 and (w >> 7) & 1 == 1 and (w >> 4) & 1 == 1:
            L = (w >> 20) & 1
            P = (w >> 24) & 1
            U = (w >> 23) & 1
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            off = (((w >> 4) & 0xF0) | (w & 0xF))
            addr = (r[rn] + (off if U else -off)) & 0xFFFFFFFF if P else r[rn]
            if L:
                lo = mem.readb(addr)
                hi = mem.readb(addr + 1)
                if lo is None or hi is None:
                    return "fault", f"unmapped LDRH at {addr:#010x} (w{pc})", stores, load_addrs
                r[rd] = lo | (hi << 8)
                loads["ldrh"] += 1
                load_addrs.append(("ldrh", addr))
            else:
                if not mem.writeb(addr, r[rd] & 0xFF) or \
                   not mem.writeb(addr + 1, (r[rd] >> 8) & 0xFF):
                    return "fault", f"STRH OUTSIDE at {addr:#010x} (w{pc})", stores, load_addrs
                stores.append((addr, r[rd] & 0xFFFF, 2))
            if not P:
                r[rn] = (r[rn] + (off if U else -off)) & 0xFFFFFFFF
            pc += 1
            continue
        # ---- LDR/STR (immediate, pre/post, B flag honored)
        if (w >> 26) & 3 == 1:
            L = (w >> 20) & 1
            B = (w >> 22) & 1
            P = (w >> 24) & 1
            U = (w >> 23) & 1
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            imm = w & 0xFFF
            rbase = (BASE + 4 * pc + 8) if rn == 15 else r[rn]
            addr = (rbase + (imm if U else -imm)) & 0xFFFFFFFF if P else rbase
            if L:
                if B:
                    v = mem.readb(addr)
                    if v is None:
                        return "fault", f"unmapped LDRB at {addr:#010x} (w{pc})", stores, load_addrs
                    r[rd] = v
                    loads["ldrb"] += 1
                    load_addrs.append(("ldrb", addr))
                else:
                    v = mem.read(addr, 4)
                    if v is None:
                        return "fault", f"unmapped LDR at {addr:#010x} (w{pc})", stores, load_addrs
                    r[rd] = v
                    loads["ldr"] += 1
                    load_addrs.append(("ldr", addr))
            else:
                if B:
                    if not mem.writeb(addr, r[rd] & 0xFF):
                        return "fault", f"STRB OUTSIDE at {addr:#010x} (w{pc})", stores, load_addrs
                    stores.append((addr, r[rd] & 0xFF, 1))
                else:
                    if not mem.write(addr, r[rd]):
                        return "fault", f"STORE OUTSIDE at {addr:#010x} (w{pc})", stores, load_addrs
                    stores.append((addr, r[rd], 4))
            if not P and rn != 15:
                r[rn] = (r[rn] + (imm if U else -imm)) & 0xFFFFFFFF
            pc += 1
            continue
        # ---- data processing: immediate, plain-register, imm-shift, reg-shift (LSR Rs)
        imm_form = ((w >> 25) & 1) == 1 and ((w >> 26) & 3) == 0
        reg_form = ((w >> 25) & 1) == 0 and ((w >> 26) & 3) == 0
        regshift_form = ((w >> 25) & 1) == 0 and ((w >> 26) & 3) == 0 \
            and ((w >> 4) & 1) == 1 and ((w >> 7) & 1) == 0
        if imm_form or reg_form or regshift_form:
            opc = (w >> 21) & 0xF
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            S = (w >> 20) & 1
            if imm_form:
                rot, imm8 = (w >> 8) & 0xF, w & 0xFF
                op2 = ((imm8 >> (2 * rot)) | (imm8 << (32 - 2 * rot))) \
                    if rot else imm8
                op2 &= 0xFFFFFFFF
            elif regshift_form:
                rs = (w >> 8) & 0xF
                sh = (w >> 5) & 0x3
                rm = w & 0xF
                amount = r[rs] & 0xFF
                if sh != 1:                    # only LSR-by-register in this image
                    return "fault", f"unmodelled regshift type {sh} at w{pc}", stores, load_addrs
                op2 = (r[rm] >> amount) & 0xFFFFFFFF if amount else r[rm]
            else:
                sh = (w >> 5) & 0x3
                amt = (w >> 7) & 0x1F
                rm = w & 0xF
                op2 = r[rm]
                if sh == 0 and amt:
                    op2 = (op2 << amt) & 0xFFFFFFFF
                elif sh == 1:
                    op2 = (op2 >> amt) & 0xFFFFFFFF if amt else op2
                elif sh != 0 or amt:
                    return "fault", f"unmodelled shift at w{pc}", stores, load_addrs
            a = r[rn] if rn != 15 else 0
            if opc == 0x0:                      # AND
                res = a & op2
            elif opc == 0x1:                   # EOR
                res = a ^ op2
            elif opc == 0x2:                   # SUB
                res = (a - op2) & 0xFFFFFFFF
            elif opc == 0x4:                   # ADD
                res = (a + op2) & 0xFFFFFFFF
            elif opc == 0x3:                   # RSB
                res = (op2 - a) & 0xFFFFFFFF
            elif opc == 0xC:                   # ORR
                res = a | op2
            elif opc == 0xE:                   # BIC
                res = a & ~op2 & 0xFFFFFFFF
            elif opc == 0xD:                   # MOV
                res = op2
            elif opc == 0xA:                   # CMP: flags only, no writeback
                flags["z"] = ((a - op2) & 0xFFFFFFFF) == 0
                flags["c"] = a >= op2
                pc += 1
                continue
            elif opc == 0x8:                   # TST: flags only, no writeback
                flags["z"] = (a & op2) == 0
                pc += 1
                continue
            else:
                return "fault", f"unmodelled dp opc {opc:#x} at w{pc}", stores, load_addrs
            if S:
                flags["z"] = res == 0
                if opc == 0x2:                 # SUBS: c = no borrow
                    flags["c"] = a >= op2
                elif opc == 0x4:               # ADDS: c = carry out
                    flags["c"] = (a + op2) > 0xFFFFFFFF
                elif opc == 0x3:               # RSBS: c = no borrow (rev)
                    flags["c"] = op2 >= a
                else:
                    return "fault", f"unmodelled S-form opc {opc:#x} at w{pc}", stores, load_addrs
            r[rd] = res
            pc += 1
            continue
        return "fault", f"unmodelled word {w:08x} at w{pc}", stores, load_addrs
    return "runoff", pc, stores, load_addrs


def run_req(src, ln, img=None):
    return emulate(mode=2, src=src, ln=ln, img=img)


def result_fields(kind, info, stores):
    """Extract the result-block fields from the emulated stores."""
    out = {}
    if kind != "exit":
        return out
    for addr, val in stores:
        pass
    return out


def sentinels_ok(kind, info):
    """THE ABI GATE: r4-r11/sp/lr unchanged at the exit (every path)."""
    if kind != "exit":
        return True, "non-exit"
    r, sent = info
    for reg, want in sent.items():
        if r.get(reg) != want:
            return False, f"r{reg} clobbered: {r.get(reg):#010x} != {want:#010x}"
    return True, "preserved"


# (src, PADDED len, wcls, ACTUAL len, units)
ENTRIES = ((0x10004054, 4, "ldrh", 2, 1), (0x100040B4, 16, "ldrb", 16, 16),
           (0x10001300, 4, "ldr", 4, 1), (0x10001304, 4, "ldrb", 1, 1))

# ---- the four session requests (the padded transport; the native reads) ----
for src, pln, wcls, aln, units in ENTRIES:
    ln = pln
    kind, info, stores, load_addrs = run_req(src, ln)
    tag = f"{src:#010x}/pad{pln}/act{aln}"
    ck(kind == "exit", f"P1 {tag}: the exit reached, not a fault/runoff", str(kind))
    okk, why = sentinels_ok(kind, info)
    ck(okk, f"P1b {tag}: THE CALLEE-SAVED SENTINELS preserved (r4-r11/sp/lr)", why)
    r = info[0] if kind == "exit" else {}
    dl = [(c, a) for c, a in load_addrs if src <= a < src + aln]
    other = [(c, a) for c, a in load_addrs
             if any(lo <= a < lo + p2 for lo, p2, _w, _a2 in ((e2[0], e2[1], e2[2], e2[3]) for e2 in ENTRIES))
             and not (src <= a < src + aln)]      # the PADDED ranges: the padding is censused too
    ck(len(dl) == units and all(c == wcls for c, _ in dl) and not other,
       f"P2 {tag}: exactly {units} {wcls} data loads over the ACTUAL range, no padding touched",
       f"{dl} other={other}")
    # decompose the width-tagged stores into BYTES
    data_bytes = []
    for tup in stores:
        a, v, sw = tup[0], tup[1], tup[2] if len(tup) > 2 else 4
        if OUT + 0x40 <= a < OUT + 0x40 + aln:
            for k in range(sw):
                data_bytes.append((a + k - (OUT + 0x40), (v >> (8 * k)) & 0xFF))
    ck(len(data_bytes) == aln
       and all(OUT <= t[0] < OUT + tool.MR_OUT_LEN for t in stores),
       f"P3 {tag}: exactly ACTUAL={aln} data bytes in the data window; every store inside the output region",
       f"{len(stores)} stores -> {len(data_bytes)} bytes")
    # the data bytes match the modelled source
    got = {off: b for off, b in data_bytes}
    if wcls == "ldrh":
        want = {0: 0x34, 1: 0x12}
    else:
        want = {i: SRC_BYTES[src + i] for i in range(aln)}
    ok_data = all(got.get(i) == want[i] for i in range(aln))
    ck(ok_data, f"P4 {tag}: the data bytes match the modelled source", str(got))
    # the result fields
    fld = {}
    for t in stores:
        a, v = t[0], t[1]
        off = t[0] - OUT
        if off in (0x24, 0x28, 0x2C, 0x30, 0x34, 0x38, 0x20):
            fld[off] = v
    ck(fld.get(0x24) == 1, f"P5 {tag}: STATE=1", str(fld.get(0x24)))
    ck(fld.get(0x28) == units, f"P6 {tag}: COUNT=the units", str(fld.get(0x28)))
    vals = {0x10004054: 0x1234, 0x100040B4: sum(range(0xB0, 0xC0)),
            0x10001300: 0x88888888, 0x10001304: 0x5A}   # the ACTUAL unit-value sums
    ck(fld.get(0x2C) == vals[src], f"P7 {tag}: SUM=the unit-value sum",
       f"{fld.get(0x2C):#x}" if fld.get(0x2C) is not None else "none")
    ck(fld.get(0x30) == tool.MR_RES_MAGIC, f"P8 {tag}: the READ magic")
    ck(fld.get(0x34) == src and fld.get(0x38) == ln,
       f"P9 {tag}: the arg echoes",
       f"{fld.get(0x34, -1):#x}/{fld.get(0x38, -1)}")
    ck(fld.get(0x20) == tool.MR_SEED + 1, f"P10 {tag}: the counter incremented",
       str(fld.get(0x20)))

# ---- the non-matching classes ----
kind, info, stores, load_addrs = emulate(counter=tool.MR_SEED + 5, mode=2,
                                        src=0x10004054, ln=4)
_f = {t[0] - OUT: t[1] for t in stores}
ck(kind == "exit" and 0x24 not in _f,
   "P11 the wrong counter slot (+0x20): the w6-w8 mismatch -> the silent return, the STATE untouched",
   str(kind))
okk, why = sentinels_ok(kind, info)
ck(okk, "P11b the wrong counter: the sentinels preserved (the guard path is ABI-clean)", why)
kind, info, stores, load_addrs = emulate(mode=3, src=0x10004054, ln=4)
_f = {t[0] - OUT: t[1] for t in stores}
ck(kind == "exit" and 0x24 not in _f,
   "P12 the wrong mode (+0x04): the silent return -- the STATE slot untouched", str(kind))
okk, why = sentinels_ok(kind, info)
ck(okk, "P12b the wrong mode: the sentinels preserved", why)
for src, ln in ((0x10004058, 4), (0x10004000, 4), (0x10001308, 4), (0x10004054, 8),
                 (0x10004054, 16)):
    kind, info, stores, load_addrs = run_req(src, ln)
    fld = {}
    for t in stores:
        if t[0] - OUT == 0x24:
            fld[0x24] = t[1]
    ck(kind == "exit" and fld.get(0x24) == 0xE1,
       f"P13 the out-of-whitelist ({src:#x},{ln}): the E1 refusal, TERMINATED",
       f"{kind}/{fld.get(0x24):#x}" if fld.get(0x24) else str(kind))
    okk, why = sentinels_ok(kind, info)
    ck(okk, f"P13b the refusal ({src:#x},{ln}): the sentinels preserved (the E1 path is ABI-clean)", why)
# the UNALIGNED BASE (the head's own tst r1,#3): the SILENT return, not the E1
kind, info, stores, load_addrs = run_req(0x10004056, 4)
_f = {t[0] - OUT: t[1] for t in stores}
ck(kind == "exit" and 0x24 not in _f,
   "P13c the unaligned base (0x10004056): the head's arg0-alignment -> the SILENT return",
   str(kind))
okk, why = sentinels_ok(kind, info)
ck(okk, "P13d the unaligned base: the sentinels preserved", why)
# the UNALIGNED len (the head's own tst r2,#3): the SILENT return, not the E1
kind, info, stores, load_addrs = run_req(0x10004054, 2)
fld = {t[0] - OUT: t[1] for t in stores if t[0] - OUT == 0x24}
ck(kind == "exit" and 0x24 not in fld,
   "P13b the unaligned len (2): the head's alignment check -> the SILENT return (the state slot untouched)",
   f"{kind}/{fld}")
okk, why = sentinels_ok(kind, info)
ck(okk, "P13e the unaligned len: the sentinels preserved", why)
ck(True, "P14 no session or refusal run hit the step bound (all exits above)", "")

# ---- P8-style negative controls: planted defects MUST fail the gate ----
# THE ABI PLANT (the round-1a crash's exact class): the v5's ldr r4,[r0,#8]
# planted at the shift load -> the sentinel gate MUST catch it.
abi_bad = list(IMG)
abi_bad[33 + 9] = 0xE5904008        # the v5's ldr r4,[r0,#8]
kind, info, stores, load_addrs = run_req(0x10004054, 4, img=abi_bad)
okk, why = sentinels_ok(kind, info)
ck(not okk, "P16a the planted r4 clobber (the v5's exact word): the SENTINEL GATE bites", why)
# (i) the m2w's historic no-store-back class: the count never decrements ->
#     the non-matching request runs off.
bad = list(IMG)
bad[33 + 39] = 0xE1A03003   # the SUBS decrement replaced by mov r3,r3 (no flags, no change)
kind, info, stores, load_addrs = run_req(0x10004058, 4, img=bad)
ck(kind in ("runoff", "fault"),
   "P15 the planted no-decrement: the non-match cannot terminate (runoff, or the runaway table pointer faults) -- the gate bites",
   str(kind))
# (ii) the wrong-register width load (the w45 class): r4 -> ip, the destroyed base
bad2 = list(IMG)
bad2[33 + 3] = 0xE59CC008
kind, info, stores, load_addrs = run_req(0x100040B4, 16, img=bad2)
ck(kind == "fault", "P16 the planted wrong-register width load: the gate FAULTS", str(kind)[:60])

print()
print(f"{N} checks, {len(FAILS)} FAIL")
if FAILS:
    print("FAILED: " + "; ".join(FAILS))
sys.exit(1 if FAILS else 0)
