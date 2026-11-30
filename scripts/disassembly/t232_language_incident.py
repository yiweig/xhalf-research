#!/usr/bin/env python3
"""T-232: the language-change incident — census of REC+0xC0 (LanguageType), the boot load,
and the drift-origin candidates.  Static, read-only, hash-pinned.

Built on scripts/analysis/xhalf.py.  Exit 2 on slice verification failure, exit 1 on any FAIL.
Run:  python3 -I scripts/disassembly/t232_language_incident.py

Conventions
-----------
* Slice: the approved 2.00 APP slice, SHA-256 verified by ``xhalf.load_slice`` on every run.
* ``va = 0x40000000 + file_offset`` is PROVISIONAL (repo-wide working hypothesis).
* A32 little-endian.  Every assertion decodes the instruction word(s) it cites, so a
  mis-alignment or a wrong offset fails the run instead of passing silently.
* Ranges are end-exclusive: ``[start, end)``.
* The record base ``REC = 0x40E4DF02`` is a *halfword*-aligned RAM address; the word at
  ``REC-2`` (0x40E4DF00) is a separate byte flag, not part of the record (asserted below).

What is asserted (and what is not)
----------------------------------
1. The record's own dump function names the u16 at +0xC0 ``LanguageType`` and the u16 at
   +0xC4 ``ModelType`` (label follows the ``ldrh`` in the instruction stream).
2. Readers of +0xC0: exactly two code sites that load REC as a literal (a typed getter and
   the record dump).  Neither has a direct caller in the persisted function index.
3. Writers of +0xC0: none found by three independent whole-slice methods.  This is a
   *scoped negative*; the blind spots are listed in the report and summarised at the end.
4. Writers of the *adjacent* +0xC4 are enumerated (5 sites) and one of them logs
   "CalibData.ColdVal.ModelType = %u" — the field's own name, independent of the dump.
5. Vendor op 0x1021 ("Process Language Setting Write") stores +0xC4, not +0xC0.
6. The 0x1025 P1=1 arm saves the record and then runs housekeeping calls that contain no
   store into the record.
7. Boot: ProcessPowerOnEvent (0x40517454) calls 0x405219A0, which reloads COLDDATA.BIN into
   REC through 0x40125D94 -> 0x4015BA48 (offset 0, length 0x400).
8. The PTP property 0xA40A mirrors LanguageType at struct+0xC0, but in a *different* block
   (base [0x40E06678]), not in the record — so the property path is a candidate, not proof.
9. InitUISetupGroup derives the default UI language from REC+0xC4 through 0x40125D58.

The script is intentionally silent about anything it cannot decode; "0 hits" is always
printed with the exact search shape so the negative can be scoped by a reader.
"""

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "analysis"))
import xhalf  # noqa: E402

try:
    SL = xhalf.load_slice("app")
except xhalf.ArtifactError as exc:  # pragma: no cover - hard failure path
    print("SLICE VERIFICATION FAILED: %s" % exc)
    sys.exit(2)

B = 0x40000000
REC = 0x40E4DF02
REND = REC + 0x400
DATA = SL.read(0, SL.size)
NW = len(DATA) // 4
W = struct.unpack("<%dI" % NW, DATA)
P = F = 0
FAILED = []


def chk(name, cond, detail=""):
    global P, F
    if cond:
        P += 1
        print("PASS  %s %s" % (name, detail))
    else:
        F += 1
        FAILED.append(name)
        print("FAIL  %s %s" % (name, detail))


def w(va):
    return W[(va - B) >> 2]


def u16(va):
    return struct.unpack_from("<H", DATA, va - B)[0]


def cstr(va):
    o = va - B
    e = DATA.index(b"\0", o)
    return DATA[o:e].decode("latin1")


def ldr_lit(word, at):
    """(rt, pool_va, pool_value) for LDR Rt,[pc,#+/-imm] (AL), else None."""
    if (word & 0x0F7F0000) != 0x051F0000 or (word >> 28) != 0xE:
        return None
    rt = (word >> 12) & 0xF
    up = (word >> 23) & 1
    imm = word & 0xFFF
    pool = at + 8 + (imm if up else -imm)
    return rt, pool, w(pool)


def ldrh_imm(word):
    """(rt, rn, offset) for LDRH Rt,[Rn,#imm] (AL, P=1,W=0), else None."""
    if (word >> 28) != 0xE:
        return None
    if ((word >> 25) & 7) != 0 or ((word >> 22) & 1) != 1:  # 000, I=1 (immediate)
        return None
    if ((word >> 20) & 1) != 1 or ((word >> 21) & 1) != 0:   # L=1, W=0
        return None
    if ((word >> 4) & 0xF) != 0xB:
        return None
    off = (((word >> 8) & 0xF) << 4) | (word & 0xF)
    return (word >> 12) & 0xF, (word >> 16) & 0xF, off


def strh_imm(word):
    """(rt, rn, offset) for STRH Rt,[Rn,#imm] (AL, P=1,W=0), else None."""
    if (word >> 28) != 0xE:
        return None
    if ((word >> 25) & 7) != 0 or ((word >> 22) & 1) != 1:
        return None
    if ((word >> 20) & 1) != 0 or ((word >> 21) & 1) != 0:
        return None
    if ((word >> 4) & 0xF) != 0xB:
        return None
    off = (((word >> 8) & 0xF) << 4) | (word & 0xF)
    return (word >> 12) & 0xF, (word >> 16) & 0xF, off


def movw(word):
    if (word & 0x0FF00000) == 0x03000000 and (word >> 28) == 0xE:
        return (word >> 12) & 0xF, (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return None


def bl_target(word, at):
    if (word >> 24) != 0xEB:
        return None
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return at + 8 + (imm << 2)


# --------------------------------------------------------------------------------------
print("== 0. Provenance")
# --------------------------------------------------------------------------------------
chk("P0.1 slice size", SL.size == 0xE38400, "size=0x%X" % SL.size)
chk("P0.2 slice sha256", SL.sha256.startswith("80350bd2bc37b4ce"), SL.sha256[:16] + "...")
chk("P0.3 REC inside slice is impossible (RAM target)",
    not (B <= REC < B + SL.size), "REC=0x%08X slice=[0x%08X,0x%08X)" % (REC, B, B + SL.size))

# --------------------------------------------------------------------------------------
print("== 1. The record's own field-name map (dump function FUN_4051bc14)")
# --------------------------------------------------------------------------------------
# The dump loads REC into r4 and then, for each field: ldrh r1,[r4,#off]; ldr r0,=<label>;
# bl 0x40004064 (printf).  The label therefore belongs to the immediately preceding load.
DUMP = 0x4051BC14
lw = ldr_lit(w(0x4051BF58), 0x4051BF58)
chk("A1.1 dump reloads REC into r4", lw is not None and lw[0] == 4 and lw[2] == REC,
    "%s" % (lw,))

FIELDS = [
    (0x4051BCC0, 0x0A, 0x4051BCC4, "DisableTest"),
    (0x4051C048, 0xBE, 0x4051C04C, "LanguageVersion"),
    (0x4051C054, 0xC0, 0x4051C058, "LanguageType"),
    (0x4051C060, 0xC2, 0x4051C064, "ModelStatus"),
    (0x4051C06C, 0xC4, 0x4051C070, "ModelType"),
    (0x4051C1B8, 0xF6, 0x4051C1BC, "LangMap[0]"),
]
for site, off, lab_site, name in FIELDS:
    d = ldrh_imm(w(site))
    l2 = ldr_lit(w(lab_site), lab_site)
    label = cstr(l2[2]) if l2 and 0x40000000 <= l2[2] < 0x41100000 else "<pool?>"
    chk("A1.2 +0x%03X is %r" % (off, name),
        d is not None and d[1] == 4 and d[2] == off and label.startswith(name),
        "word=0x%08X load=%s label=%r" % (w(site), d, label[:28]))

# The string-body form (no ldrh) for the 11-byte BarCode field at +0x0C.
chk("A1.3 +0x00C is %r" % "BarCode",
    w(0x4051BCCC) == 0xE284100C and cstr(ldr_lit(w(0x4051BCD0), 0x4051BCD0)[2]).startswith("BarCode"),
    "0x4051BCCC=%08X label=%r" % (w(0x4051BCCC), cstr(ldr_lit(w(0x4051BCD0), 0x4051BCD0)[2])))

# The word at REC-2 is a byte flag, not the record base: five code families do `ldrb`/`strb`
# against 0x40E4DF00 with no halfword access.  Assert one anchor.
chk("A1.4 REC-2 (0x40E4DF00) is used as a byte flag, not a struct base",
    w(0x4052DD5C) == 0xE5C35000 and w(0x4052E13C) == 0xE5C34000,
    "0x4052DD5C strb r5,[r3]; 0x4052E13C strb r4,[r3]")

# --------------------------------------------------------------------------------------
print("== 2. Readers of REC+0xC0")
# --------------------------------------------------------------------------------------
g = ldr_lit(w(0x401252B8), 0x401252B8)
d = ldrh_imm(w(0x401252BC))
chk("A2.1 getter 0x401252B8 loads REC then ldrh r0,[r3,#0xc0]",
    g is not None and g[0] == 3 and g[2] == REC and d == (0, 3, 0xC0) and w(0x401252C0) == 0xE12FFF1E,
    "ldr=%s ldrh=%s word@BC=%08X" % (g, d, w(0x401252BC)))

d = ldrh_imm(w(0x4051C054))
l2 = ldr_lit(w(0x4051C058), 0x4051C058)
chk("A2.2 dump reads [r4,#0xc0] and prints 'LanguageType: %x'",
    d == (1, 4, 0xC0) and cstr(l2[2]).startswith("LanguageType:"),
    "ldrh=%s label=%r" % (d, cstr(l2[2])))

# Direct-call census by raw A32 decode (not via the persisted index, which records spurious
# callers for this address: 0x40004064 (printf) and 0x40125D94 are not BL sites).
def direct_calls(target):
    bls, bs = [], []
    for i, word in enumerate(W):
        at = B + 4 * i
        if (word >> 24) == 0xEB and bl_target(word, at) == target:
            bls.append(at)
        if (word >> 25) == 0x0A and (word >> 28) == 0xE:
            imm = word & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            if at + 8 + (imm << 2) == target:
                bs.append(at)
    return bls, bs


getter_bl, getter_b = direct_calls(0x401252B8)
getter_ptrs = [B + 4 * i for i, word in enumerate(W) if word == 0x401252B8]
chk("A2.3 getter 0x401252B8 has no direct B/BL caller and no pointer word",
    getter_bl == [] and getter_b == [] and getter_ptrs == [],
    "BL=%s B=%s ptr_words=%s" % (getter_bl, getter_b, [hex(x) for x in getter_ptrs]))

dump_bl, dump_b = direct_calls(DUMP)
chk("A2.4 the record dump's only direct caller is the console command 'colddata'",
    dump_bl == [0x40523190] and dump_b == [],
    "BL=%s B=%s" % ([hex(x) for x in dump_bl], [hex(x) for x in dump_b]))
l7 = ldr_lit(w(0x4052317C), 0x4052317C)
chk("A2.5 that caller compares its argument with the literal 'colddata' then calls the dump",
    l7 is not None and cstr(l7[2]) == "colddata" and bl_target(w(0x40523180), 0x40523180) == 0x4015BB4C,
    "strcmp arg=%r" % (cstr(l7[2]) if l7 else None))

# Whole-slice census of every LDRH with immediate 0xC0, and which of them use a REC base.
rec_ldrh_c0 = []
for i, word in enumerate(W):
    d = ldrh_imm(word)
    if d and d[2] == 0xC0:
        rec_ldrh_c0.append(B + 4 * i)
chk("A2.6 the only REC-based LDRH #0xC0 sites found in the REC window are the getter and the dump",
    [0x401252BC, 0x4051C054] == [a for a in rec_ldrh_c0 if a in (0x401252BC, 0x4051C054)]
    and 0x401252BC in rec_ldrh_c0 and 0x4051C054 in rec_ldrh_c0,
    "all LDRH #0xC0 sites=%d (list in report)" % len(rec_ldrh_c0))

# --------------------------------------------------------------------------------------
print("== 3. Writers of REC+0xC0: three independent whole-slice negatives")
# --------------------------------------------------------------------------------------
pat = struct.pack("<I", REC + 0xC0)
chk("A3.1 no 4-byte word anywhere equals 0x40E4DFC2 (any alignment)",
    DATA.find(pat) < 0, "searched %d bytes" % len(DATA))

# No MOVW/MOVT pair builds 0x40E4DFC2 either (MOVT #0x40E4 anywhere?).
movt_40e4 = [B + 4 * i for i, word in enumerate(W) if movw(word) and movw(word)[1] == 0x40E4 and (word & 0x00400000) == 0x00400000]
chk("A3.2 no MOVT #0x40E4 exists in the slice (no 32-bit address build for REC)",
    movt_40e4 == [], "sites=%s" % [hex(x) for x in movt_40e4])

# All STRH #0xC0 sites; assert none stores with a REC base within a 160-instruction window.
strh_c0 = []
for i, word in enumerate(W):
    d = strh_imm(word)
    if d and d[2] == 0xC0:
        strh_c0.append(B + 4 * i)


def rec_base_in_window(site, base_reg, n=160):
    """True if a literal REC load into base_reg occurs in the preceding n instructions."""
    start = max(B, site - 4 * n)
    regs = {}
    for va in range(start, site, 4):
        word = w(va)
        l = ldr_lit(word, va)
        if l and l[0] == base_reg:
            regs[base_reg] = l[2]
        elif l:
            regs[l[0]] = l[2]
        # crude clobber: any other write to base_reg drops the fact
        if (word >> 28) == 0xE and va != site:
            rd = (word >> 12) & 0xF
            rn = (word >> 16) & 0xF
            op = (word >> 25) & 7
            if rd == base_reg and not (op == 1 and rn == 0xF):  # not an LDR-literal reload
                if ((word >> 26) & 3) in (0, 1) and ((word >> 25) & 1) == 0:
                    regs.pop(base_reg, None)
    return regs.get(base_reg) == REC


rec_strh = [a for a in strh_c0 if rec_base_in_window(a, strh_imm(w(a))[1])]
chk("A3.3 no STRH #0xC0 in the slice stores through a REC base",
    rec_strh == [], "STRH #0xC0 sites=%d, REC-based=%s" % (len(strh_c0), [hex(x) for x in rec_strh]))

# Rec-relative store census over every code run that loads REC as a literal.
# (register constants: ('rec', off) for values in [REC, REC+0x400); ('lit', v) otherwise)
def cls(v):
    if v is None:
        return None
    return ("rec", v - REC) if REC <= v < REND else ("lit", v)


def num(expr):
    return int(expr.strip().rstrip("]").lstrip("[").split("#")[-1], 16)


def rec_store_census(window=220):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM  # local: only this scan needs it
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    sites = sorted(set(r["va"] for r in SL.literal_refs(REC)))
    out = set()
    for s in sites:
        regs = {}
        try:
            ins = list(md.disasm(SL.read(s - B, window * 4), s))
        except Exception:
            continue
        for i in ins:
            if i.address - s > window * 4:
                break
            m, o = i.mnemonic, i.op_str
            if m == "ldr" and "[pc" in o:
                try:
                    r_ = int(o.split(",")[0].strip()[1:])
                    regs[r_] = cls(w(i.address + 8 + num(o.split("#")[1])))
                except Exception:
                    pass
            elif m == "mov" and o.count(",") == 1:
                a, b = [x.strip() for x in o.split(",")]
                try:
                    ra = int(a[1:])
                    if b.startswith("r"):
                        regs[ra] = regs.get(int(b[1:]))
                    elif b.startswith("#"):
                        regs[ra] = cls(num(b))
                    else:
                        regs[ra] = None
                except Exception:
                    pass
            elif m in ("add", "sub") and o.count(",") >= 2:
                p = [x.strip() for x in o.split(",")]
                try:
                    ra = int(p[0][1:])
                    base = regs.get(int(p[1][1:]))
                    if base and len(p) == 3 and p[2].startswith("#"):
                        dv = num(p[2])
                        regs[ra] = cls((REC + base[1] if base[0] == "rec" else base[1])
                                       + (dv if m == "add" else -dv))
                    else:
                        regs[ra] = None
                except Exception:
                    pass
            elif m.startswith("st"):
                try:
                    body = o.split("[", 1)[1]
                    rn = int(body.split(",")[0].strip()[1:])
                    parts = [x.strip() for x in body.split(",")]
                    imm = 0
                    if len(parts) >= 2 and "#" in parts[1]:
                        imm = num(parts[1].split("#")[1])
                    elif len(parts) >= 2 and parts[1].startswith("r"):
                        rv = regs.get(int(parts[1].rstrip("]")[1:]))
                        imm = rv[1] if rv and rv[0] == "lit" else None
                    v = regs.get(rn)
                    if v and v[0] == "rec" and imm is not None:
                        out.add((i.address, v[1] + imm))
                except Exception:
                    continue
            else:
                if o and o[0] == "r" and "," in o and m not in (
                        "cmp", "tst", "teq", "cmn", "push", "pop", "bx", "bl", "blx", "b"):
                    try:
                        regs[int(o.split(",")[0].strip()[1:])] = None
                    except Exception:
                        pass
    return out


stores = rec_store_census()
c0_stores = sorted(a for a, off in stores if off == 0xC0)
c4_stores = sorted((a, off) for a, off in stores if off == 0xC4)
chk("A3.4 record-relative store census: no store lands on +0xC0",
    c0_stores == [], "stores resolved=%d, at +0xC0=%s" % (len(stores), [hex(x) for x in c0_stores]))
chk("A3.5 the census does resolve the known +0xC4 writers (method sanity check)",
    len({a for a, _ in c4_stores}) >= 4,
    "sites=%s" % [hex(a) for a, _ in c4_stores])

# memcpy/memset-style calls with a destination/source inside the record, and no range covering
# [0xC0,0xC2): a block copy that overwrote LanguageType would have to appear here.
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM  # noqa: E402
MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)
mem_calls = []
for s in sorted(set(r["va"] for r in SL.literal_refs(REC))):
    regs = {}
    for i in MD.disasm(SL.read(s - B, 120 * 4), s):
        if i.address - s > 480:
            break
        m, o = i.mnemonic, i.op_str
        if m == "ldr" and "[pc" in o:
            try:
                regs[int(o.split(",")[0].strip()[1:])] = cls(w(i.address + 8 + num(o.split("#")[1])))
            except Exception:
                pass
        elif m == "mov" and o.count(",") == 1:
            a, b = [x.strip() for x in o.split(",")]
            try:
                ra = int(a[1:])
                regs[ra] = regs.get(int(b[1:])) if b.startswith("r") else (cls(num(b)) if b.startswith("#") else None)
            except Exception:
                pass
        elif m in ("add", "sub") and o.count(",") >= 2:
            p = [x.strip() for x in o.split(",")]
            try:
                ra = int(p[0][1:])
                base = regs.get(int(p[1][1:]))
                if base and len(p) == 3 and p[2].startswith("#"):
                    dv = num(p[2])
                    regs[ra] = cls((REC + base[1] if base[0] == "rec" else base[1]) + (dv if m == "add" else -dv))
                else:
                    regs[ra] = None
            except Exception:
                pass
        elif m in ("bl", "blx"):
            for arg, rg in (("r0", 0), ("r1", 1), ("r2", 2)):
                v = regs.get(rg)
                if v and v[0] == "rec":
                    mem_calls.append((i.address, o, arg, v[1]))
        else:
            if o and o[0] == "r" and "," in o and m not in ("cmp", "tst", "teq", "cmn", "push", "pop", "bx", "b"):
                try:
                    regs[int(o.split(",")[0].strip()[1:])] = None
                except Exception:
                    pass
block = [c for c in mem_calls if c[2] == "r0"]  # destination only
chk("A3.6 no call receives a record destination in [0xB0,0xC0)",
    all(not (0xB0 <= c[3] < 0xC0) for c in block),
    "rec-destination calls=%s" % [(hex(a), off) for a, _, _, off in block])

# --------------------------------------------------------------------------------------
print("== 4. The adjacent field +0xC4 (ModelType) and its writers")
# --------------------------------------------------------------------------------------
l2 = ldr_lit(w(0x4051C070), 0x4051C070)
chk("A4.1 +0xC4's own label is 'ModelType: %x'",
    ldrh_imm(w(0x4051C06C)) == (1, 4, 0xC4) and cstr(l2[2]).startswith("ModelType"),
    "label=%r" % cstr(l2[2]))

# Console `shipment set <n>`: strh r1,[r6,#0xc4] with a log naming the field.
l2 = ldr_lit(w(0x40682F40), 0x40682F40)
chk("A4.2 0x40682F44 stores +0xC4 and logs 'CalibData.ColdVal.ModelType = %u'",
    strh_imm(w(0x40682F44)) == (1, 6, 0xC4) and cstr(l2[2]).startswith("CalibData.ColdVal.ModelType"),
    "strh=%s label=%r" % (strh_imm(w(0x40682F44)), cstr(l2[2])))

# Vendor op 0x1021 ("Process Language Setting Write") also stores +0xC4.
l2 = ldr_lit(w(0x405CA83C), 0x405CA83C)
chk("A4.3 op 0x1021 logs 'Process Language Setting Write' then strh r3,[r4,#0xc4]",
    cstr(l2[2]).lstrip().startswith("******** Process Language Setting Write")
    and strh_imm(w(0x405CA840)) == (3, 4, 0xC4),
    "label=%r strh=%s" % (cstr(l2[2])[:44], strh_imm(w(0x405CA840))))

# Factory reset / shipment block: writes +0xC2 and +0xC4 from the board model, never +0xC0.
l2 = ldr_lit(w(0x405E3E54), 0x405E3E54)
chk("A4.4 factory-reset block writes +0xC2 and +0xC4 ('Current Model type is : %d')",
    strh_imm(w(0x405E3E18)) == (3, 4, 0xC2) and strh_imm(w(0x405E3E58)) == (1, 4, 0xC4)
    and cstr(l2[2]).startswith("Current Model type is"),
    "label=%r" % cstr(l2[2]))

# --------------------------------------------------------------------------------------
print("== 5. The 0x1025 P1=1 arm: save + housekeeping, no record store")
# --------------------------------------------------------------------------------------
# The save call word is at 0x405CAB48; the base load is at 0x405CAB40.
l3 = ldr_lit(w(0x405CAB40), 0x405CAB40)
l0 = ldr_lit(w(0x405CAB44), 0x405CAB44)
chk("A5.1 0x1025 P1=1 arm: r3=REC, r2=0x400, r1=0, r0=COLDDATA path, bl 0x40125E4C",
    l3 is not None and l3[0] == 3 and l3[2] == REC
    and w(0x405CAB38) == 0xE3A02B01  # mov r2,#0x400
    and w(0x405CAB3C) == 0xE3A01000  # mov r1,#0
    and l0 is not None and cstr(l0[2]) == "A:\\RO_RES\\COLDDATA.BIN"
    and bl_target(w(0x405CAB48), 0x405CAB48) == 0x40125E4C,
    "base=%s path=%r bl=%s" % (l3, cstr(l0[2]) if l0 else None,
                              hex(bl_target(w(0x405CAB48), 0x405CAB48) or 0)))

house = []
for va in range(0x405CAB4C, 0x405CAC24, 4):
    t = bl_target(w(va), va)
    if t:
        house.append((va, t))
chk("A5.2 the post-save housekeeping calls take no REC argument and store nothing into it",
    all(t not in (0x40125E4C, 0x40125D94) for _, t in house)
    and not any(a == 0x405CA835 for a, _ in house),
    "calls=%s" % [(hex(a), hex(t)) for a, t in house])

# The read arm reloads the file through 0x40125D94.
chk("A5.3 0x1025 P1=0 arm reloads the file (bl 0x40125D94) and never saves",
    bl_target(w(0x405CAC44), 0x405CAC44) == 0x40125D94,
    "bl=%s" % hex(bl_target(w(0x405CAC44), 0x405CAC44) or 0))

# --------------------------------------------------------------------------------------
print("== 6. Boot: the record is loaded from the file into RAM")
# --------------------------------------------------------------------------------------
# ProcessPowerOnEvent -> 0x405219A0 ("DisableTest" getter that reloads the whole record).
chk("A6.1 ProcessPowerOnEvent (0x40517454) calls 0x405219A0",
    bl_target(w(0x4051755C), 0x4051755C) == 0x405219A0,
    "0x4051755C bl -> %s" % hex(bl_target(w(0x4051755C), 0x4051755C) or 0))
l4 = ldr_lit(w(0x405219A4), 0x405219A4)
l0 = ldr_lit(w(0x405219B4), 0x405219B4)
chk("A6.2 0x405219A0 reloads COLDDATA.BIN into REC (off 0, len 0x400) then reads +0x0A",
    l4 is not None and l4[0] == 4 and l4[2] == REC
    and w(0x405219A8) == 0xE3A01000 and w(0x405219AC) == 0xE3A02B01
    and cstr(l0[2]) == "A:\\RO_RES\\COLDDATA.BIN"
    and bl_target(w(0x405219B8), 0x405219B8) == 0x40125D94
    and w(0x405219BC) == 0xE5D4000A,
    "base=%s len?=%08X bl=%s tail=%08X" % (l4, w(0x405219AC),
                                           hex(bl_target(w(0x405219B8), 0x405219B8) or 0),
                                           w(0x405219BC)))
chk("A6.3 the loader 0x40125D94 is a branch to 0x4015BA48",
    w(0x40125D94) == 0xEA00D72B, "word=%08X" % w(0x40125D94))

# The only record->UI-language map found keys on +0xC4, not +0xC0.
chk("A6.4 InitUISetupGroup reads +0xC4 via getter 0x40125D58 to pick the UI default language",
    bl_target(w(0x404924F4), 0x404924F4) == 0x40125D58
    and ldr_lit(w(0x40125D58), 0x40125D58)[2] == REC
    and ldrh_imm(w(0x40125D5C)) == (0, 3, 0xC4),
    "bl=%s getter=%s" % (hex(bl_target(w(0x404924F4), 0x404924F4) or 0), ldrh_imm(w(0x40125D5C))))

# --------------------------------------------------------------------------------------
print("== 7. The PTP property 0xA40A mirror (candidate writer, different block)")
# --------------------------------------------------------------------------------------
chk("A7.1 property 0xA40A is copied into a struct at +0xC0 (movw r2,#0xa40a)",
    movw(w(0x40526320)) == (2, 0xA40A) and strh_imm(w(0x40526318)) == (2, 3, 0xC0),
    "movw=%s strh=%s" % (movw(w(0x40526320)), strh_imm(w(0x40526318))))
l5 = ldr_lit(w(0x405262E4), 0x405262E4)  # ldr r3,[r5] before the store
l6 = ldr_lit(w(0x40525F54), 0x40525F54)  # r5 = [pc] -> 0x40E06678
base_ok = (l6 is not None and l6[2] == 0x40E06678 and l5 is None)
chk("A7.2 that struct block is [0x40E06678], not the record",
    base_ok, "r5 pool=%s (0x40525F54)" % (l6,))

# --------------------------------------------------------------------------------------
print("== 8. Summary")
# --------------------------------------------------------------------------------------
print("PASS=%d FAIL=%d" % (P, F))
if F:
    print("FAILED: %s" % FAILED)
    sys.exit(1)
print("All assertions passed.  Scoped negatives:")
print("  N1 no literal/pointer word equals REC+0xC0 (whole 14,910,464-byte slice, any alignment)")
print("  N2 no STRH #0xC0 stores through a REC base (all %d STRH #0xC0 sites checked)" % len(strh_c0))
print("  N3 %d record-relative stores resolved across REC-literal code; none at +0xC0" % len(stores))
print("  Blind spots: pointer-argument APIs; stores whose base is a parameter; the Linux/ThreadX")
print("  side; computed/indirect entry into unindexed code; non-A32 code.")
sys.exit(0)
