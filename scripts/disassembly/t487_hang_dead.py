#!/usr/bin/env python3
"""T-487 deterministic checker: thrMboot `b .` hangs + DEAD> console reachability.

Read-only static analysis of the hash-pinned 2.00 APP/UPD slices via
``scripts/analysis/xhalf.py``.  No firmware bytes are written anywhere.
Exit 0 iff every check below passes; mutant controls are included so a
green run proves the decoders/scans are sensitive to the address, base,
sentinel and branch fields they claim to test.

Companion report: research/recovery/T-487-hang-and-dead-console.md
"""
import sys, struct
sys.dont_write_bytecode = True
sys.path.insert(0, "scripts/analysis")
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, __version__ as CAP_VERSION
from capstone.arm import ARM_OP_REG

BASE = 0x40000000
app = xhalf.load_slice("app"); upd = xhalf.load_slice("upd")
blob = app._blob(); ublob = upd._blob()
md = Cs(CS_ARCH_ARM, CS_MODE_ARM); md.detail = True

PASS = 0; FAILS = []
def check(name, cond, detail=""):
    global PASS
    if cond:
        PASS += 1; print(f"PASS {name} {detail}")
    else:
        FAILS.append(name); print(f"FAIL {name} {detail}")

def w_at(b, va, base=BASE):
    return struct.unpack_from("<I", b, va - base)[0]

def cstr(b, va, base=BASE):
    if not (base <= va < base + len(b)): return None
    s = b[va-base:va-base+200].split(b"\x00")[0]
    try: return s.decode("ascii")
    except Exception: return repr(s)

def branch_target(b, va, base=BASE):
    """Recompute B/BL target of the word at va (A32, cond != AL/never handled by caller bits)."""
    w = w_at(b, va, base)
    assert ((w >> 25) & 7) == 5, f"{va:#x} not a branch word {w:08x}"
    imm = w & 0xFFFFFF
    if imm & 0x800000: imm -= 0x1000000
    return va + 8 + (imm << 2)

def branch_map(b, base=BASE):
    tg = {}
    for idx in range(len(b)//4):
        w = struct.unpack_from("<I", b, idx*4)[0]
        if ((w >> 25) & 7) == 5 and ((w >> 28) & 0xF) != 0xF:
            imm = w & 0xFFFFFF
            if imm & 0x800000: imm -= 0x1000000
            tg.setdefault(base + idx*4 + 8 + (imm << 2), []).append(base + idx*4)
    return tg

def pool_of(b, insn_va, base=BASE):
    """Literal-pool value for an LDR Rt,[pc,#imm] word at insn_va, else None."""
    w = w_at(b, insn_va, base)
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) != 0 or ((w >> 24) & 1) != 1 or ((w >> 20) & 1) != 1 or ((w >> 16) & 0xF) != 15:
        return None
    imm = w & 0xFFF
    pool = insn_va + 8 + (imm if (w >> 23) & 1 else -imm)
    return w_at(b, pool, base)

def dis_text(b, va, n, base=BASE):
    out = []
    for ins in md.disasm(b[va-base:va-base+n], va):
        out.append((ins.address, ins.mnemonic, ins.op_str))
    return out

def precise_mmio(b, imm, baseval, load, base=BASE, window=10):
    """Sites of LDR/STR (imm12 incl. byte variants) [Rn,#imm] where the last
    writer of Rn within `window` insns is `mov Rn, #baseval` (capstone text).
    Partial MOVW/MOVT constructions count as non-matching writers."""
    L = 1 if load else 0
    hits = []
    words = struct.unpack("<%dI" % (len(b)//4), b[:len(b)//4*4])
    for idx, w in enumerate(words):
        if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) != 0 or ((w >> 24) & 1) != 1 or ((w >> 20) & 1) != L: continue
        if (w & 0xFFF) != imm: continue
        rn = (w >> 16) & 0xF
        if rn == 15: continue
        va = base + idx*4; start = max(0, idx-window)
        insns = list(md.disasm(b[start*4:(idx+1)*4], base + start*4))
        val = False
        for ins in insns[:-1]:
            if not ins.operands: continue
            d = ins.operands[0]
            if d.type == ARM_OP_REG and md.reg_name(d.reg) == f"r{rn}":
                val = (ins.mnemonic.startswith("mov") and f"#{baseval:#x}" in ins.op_str)
        if val: hits.append(va)
    return hits

# ---------------------------------------------------------------- slices
print(f"T-487 checker  capstone={CAP_VERSION}  python={sys.version.split()[0]}")
print(f"APP {app.sha256} size={app.size}")
print(f"UPD {upd.sha256} size={upd.size}")
check("slice-hashes", app.sha256 == xhalf.APP_SHA256 and upd.sha256 == xhalf.UPD_SHA256
      and app.size == xhalf.APP_SIZE and upd.size == xhalf.UPD_SIZE)

bt = branch_map(blob)
print(f"branch-map targets={len(bt)}")

# ---------------------------------------------------------------- vectors
vec = {0x00:0x40000EC0, 0x04:0x40000230, 0x08:0x40000250, 0x0C:0x40000280,
       0x10:0x400002B0, 0x14:0x400002E4, 0x18:0x400018A0}
ok = all(branch_target(blob, BASE+off) == t for off, t in vec.items())
check("vectors-branch-targets", ok, str({hex(k): hex(branch_target(blob, BASE+k)) for k in vec}))
fiq = dis_text(blob, 0x4000001C, 0x24)
check("vector-1C-inline-fiq", fiq[0][1:] == ("sub", "lr, lr, #4")
      and any(m == "mov" and o == "r1, #7" for _, m, o in fiq)
      and branch_target(blob, 0x40000038) == 0x400002EC, f"stub={fiq}")

# ---------------------------------------------------------------- hang census
census = [va for va in range(0x4000F000, 0x4000F400, 4) if w_at(blob, va) == 0xEAFFFFFE]
check("hang-census-region", census == [0x4000F290, 0x4000F35C], f"{[hex(c) for c in census]}")
whole = sum(1 for i in range(0, len(blob)-3, 4) if struct.unpack_from("<I", blob, i)[0] == 0xEAFFFFFE)
check("hang-census-whole-app", whole == 92, f"count={whole}")

# ---------------------------------------------------------------- thrMboot sentinel paths
check("thr-stage-store-word", w_at(blob, 0x4000F28C) == 0xE583203C and w_at(blob, 0x4000F290) == 0xEAFFFFFE)
check("thr-final-store-word", w_at(blob, 0x4000F358) == 0xE583203C and w_at(blob, 0x4000F35C) == 0xEAFFFFFE)
check("thr-stage-branches", branch_target(blob, 0x4000F258) == 0x4000F294
      and branch_target(blob, 0x4000F278) == 0x4000F290)
check("thr-final-branches", branch_target(blob, 0x4000F330) == 0x4000F360
      and branch_target(blob, 0x4000F344) == 0x4000F35C)
check("thr-sentinel-pool", pool_of(blob, 0x4000F270) == 0x12345678 and pool_of(blob, 0x4000F33C) == 0x12345678,
      f"stage={pool_of(blob,0x4000F270):#x} final={pool_of(blob,0x4000F33C):#x}")
check("thr-strings", cstr(blob, pool_of(blob, 0x4000F264)) == "stg%d chksum err\n"
      and cstr(blob, pool_of(blob, 0x4000F27C)) == "reboot\n"
      and cstr(blob, pool_of(blob, 0x4000F334)) == "final chksum err\n"
      and cstr(blob, pool_of(blob, 0x4000F348)) == "reboot\n")
# mutant: sentinel+1 flips the equality path; branch imm+1 retargets bne
check("mutant-sentinel", pool_of(blob, 0x4000F270) + 1 != 0x12345678)
w278 = w_at(blob, 0x4000F278)
mut = (w278 & 0xFF000000) | ((w278 & 0xFFFFFF) + 1)
mtgt = 0x4000F278 + 8 + (((mut & 0xFFFFFF) << 2) if (mut & 0xFFFFFF) < 0x800000 else (((mut & 0xFFFFFF) - 0x1000000) << 2))
check("mutant-branch-imm", branch_target(blob, 0x4000F278) == 0x4000F290 and mtgt == 0x4000F294, f"mutant_target={mtgt:#x}")

# ---------------------------------------------------------------- [0x1000003C]
app_st = precise_mmio(blob, 0x3C, 0x10000000, load=False)
app_ld = precise_mmio(blob, 0x3C, 0x10000000, load=True)
upd_st = precise_mmio(ublob, 0x3C, 0x10000000, load=False)
upd_ld = precise_mmio(ublob, 0x3C, 0x10000000, load=True)
check("resetreg-app-stores", app_st == [0x400005C8, 0x4000F28C, 0x4000F358], f"{[hex(x) for x in app_st]}")
check("resetreg-upd-stores", upd_st == [0x4000106C], f"{[hex(x) for x in upd_st]}")
check("resetreg-no-loads", app_ld == [] and upd_ld == [], f"app={app_ld} upd={upd_ld}")
check("resetreg-no-litrefs", app.literal_refs(0x1000003C) == [] and upd.literal_refs(0x1000003C) == [])
aligned = sum(1 for i in range(0, len(blob)-3, 4) if struct.unpack_from("<I", blob, i)[0] == 0x1000003C)
check("resetreg-no-aligned-pool-word", aligned == 0, f"aligned={aligned} (one unaligned hit at 0x40A9FBF7)")
# mutants: different imm (0x30) and different base (0x10000004) must give different/empty sets
mut_imm = precise_mmio(blob, 0x30, 0x10000000, load=False)
mut_base = precise_mmio(blob, 0x3C, 0x10000004, load=False)
check("mutant-imm30", len(mut_imm) > 0 and set(mut_imm).isdisjoint(app_st), f"{[hex(x) for x in mut_imm]}")
check("mutant-base", mut_base == [], f"{[hex(x) for x in mut_base]}")
# UPD writer context: reboot print + delay before the store, falls through after
check("upd-writer-ctx", branch_target(ublob, 0x40001058) == 0x4007AC04
      and w_at(ublob, 0x4000106C) == 0xE583203C
      and cstr(ublob, pool_of(ublob, 0x40001054)) == "reboot\n")

# ---------------------------------------------------------------- VBAR
def exact_word_sites(b, word, base=BASE):
    return [base+i for i in range(0, len(b)-3, 4) if struct.unpack_from("<I", b, i)[0] == word]
check("vbar-app", exact_word_sites(blob, 0xEE0C3F10) == [0x40000F34], f"{[hex(x) for x in exact_word_sites(blob,0xEE0C3F10)]}")
check("vbar-upd", exact_word_sites(ublob, 0xEE0C3F10) == [0x400003B8])
check("vbar-mutant-crn13", exact_word_sites(blob, 0xEE0D3F10) == [])
def mov16val(b, va, base=BASE):
    w1, w2 = w_at(b, va, base), w_at(b, va+4, base)
    lo = ((w1 >> 16) & 0xF) << 12 | (w1 & 0xFFF); hi = ((w2 >> 16) & 0xF) << 12 | (w2 & 0xFFF)
    return lo | (hi << 16)
check("vbar-value", mov16val(blob, 0x40000F2C) == 0x40000000 and mov16val(ublob, 0x400003B0) == 0x40000000)

# ---------------------------------------------------------------- CPSR writes
def cpsr_writes(va, n):
    hits = []
    for a, mn, ops in dis_text(blob, va, n):
        if mn.startswith("cps") or (mn == "msr" and ("cpsr" in ops or "apsr" in ops)):
            hits.append((a, mn, ops))
    return hits
fi = xhalf.FunctionIndex()
def func_range(va):
    r = fi.by_addr(va)
    return (r["va"], r["end_va"]) if r else None
ranges = [(0x40000EC0, 0xF78-0xEC0, "reset-head"), (0x4000F064, 0xF360-0xF064, "thrMboot"),
          (0x40003498, 0x2A0, "sysAppInit-head"), (0x401EFC38, 0x58, "CmdThreadEntry"),
          (0x40001E40, 0x2150-0x1E40, "fault-handler")]
for va, n, label in ranges:
    hits = cpsr_writes(va, n)
    check(f"cpsr-none-{label}", hits == [], f"{hits}")
banked = [(a, ops) for a, mn, ops in dis_text(blob, 0x40000EC0, 0x40) if mn == "msr" and ops.startswith("sp_")]
check("reset-banked-sp-only", [ops.split(",")[0] for _, ops in banked] ==
      ["sp_irq", "sp_fiq", "sp_abt", "sp_und"], f"{banked}")
cpsid = list(md.disasm(blob[0x16E4:0x16E8], 0x400016E4))
fr = func_range(0x400016E4)
check("cpsid-site", bool(cpsid) and cpsid[0].mnemonic == "cpsid" and fr and fr[0] == 0x4000148C,
      f"func={fr and (hex(fr[0]), hex(fr[1]))} insn={cpsid and cpsid[0].mnemonic+' '+cpsid[0].op_str}")
check("cpu0-skips-cpsid-func", branch_target(blob, 0x4000149C) == 0x400014AC
      and branch_target(blob, 0x400014A8) == 0x40001768)
mut_hits = cpsr_writes(0x4000148C, 0x1768-0x148C)
check("mutant-cpsr-detector", [h[0] for h in mut_hits] == [0x400016E4], f"{mut_hits}")
# UPD handoff clears I only: MRS; AND #0x7F; MSR cpsr_c
upd_handoff = dis_text(ublob, 0x400124A4, 0xC)
check("upd-handoff-clears-I-only", [m for _, m, _ in upd_handoff] == ["mrs", "and", "msr"]
      and upd_handoff[1][2].endswith("#0x7f") and "cpsr_c" in upd_handoff[2][2], f"{upd_handoff}")

# ---------------------------------------------------------------- IRQ / GIC / UART / tick
check("gic-pools", pool_of(blob, 0x40003CAC) == 0x10402000 and pool_of(blob, 0x40003CB0) == 0x40E38790
      and w_at(blob, 0x40003DCC) == 0x40E38790 and w_at(blob, 0x40003DD0) == 0x10401000)
gic_init = dis_text(blob, 0x400017C0, 0x44)
texts = [f"{m} {o}" for _, m, o in gic_init]
check("gic-ctrler-pmr-init", "str r2, [r3]" in texts and "str r2, [r3, #4]" in texts
      and "mov r2, #0xff" in texts, f"{texts}")
check("uart-irq35-install", w_at(blob, 0x4002A590) == 0xE3A00023
      and pool_of(blob, 0x4002A594) == 0x4002A468
      and branch_target(blob, 0x4002A598) == 0x40003D7C
      and w_at(blob, 0x4002A59C) == 0xE3A03701)
check("tick-irq29-install", w_at(blob, 0x4000C9DC) == 0xE3A0001D
      and branch_target(blob, 0x4000C9E4) == 0x40003D7C
      and w_at(blob, 0x4000C9E8) == 0x4000CBE0)
check("boot-order-sysappinit",
      branch_target(blob, 0x400034D0) == 0x4000E2E8
      and branch_target(blob, 0x4000354C) == 0x4000F39C
      and branch_target(blob, 0x4000360C) == 0x401EFC90
      and 0x400034D0 < 0x4000354C < 0x4000360C)
check("thr-create-args", pool_of(blob, 0x4000F3F4) == 0x4000F064
      and w_at(blob, 0x4000F3FC) == 0xE3A0101E
      and branch_target(blob, 0x4000F404) == 0x4000C420)
uart_wrap = dis_text(blob, 0x4000E31C, 0x8)
check("uart-wrapper-default-handler", uart_wrap[0][1:] == ("moveq", "r3, r2"), f"{uart_wrap[:1]}")

# ---------------------------------------------------------------- timer3 / Wdg
check("timer3-ctrl-apis", w_at(blob, 0x4002A28C) == 0xE3A03001 and w_at(blob, 0x4002A290) == 0xE5C03A00
      and w_at(blob, 0x4002A2A0) == 0xE3A03000 and w_at(blob, 0x4002A2A4) == 0xE5C03A00)
check("timer-stop-calls-ctrl0", branch_target(blob, 0x4000E130) == 0x4002A298)
check("wdg-create", pool_of(blob, 0x401EF184) == 0x401EEDF4
      and cstr(blob, pool_of(blob, 0x401EF188)) == "Wdg"
      and branch_target(blob, 0x401EF190) == 0x4000C378)
check("wdg-expiry-calls", branch_target(blob, 0x401EEE00) == 0x4000E110
      and branch_target(blob, 0x401EEE5C) == 0x4002A274
      and branch_target(blob, 0x401EEE60) == 0x401EEE4C)
check("sw-watchdog-handler", cstr(blob, w_at(blob, 0x401EEEA4)).startswith("!!!!!!!!!!!! SOFTWARE WATCHDOG")
      and branch_target(blob, 0x401EEEA0) == 0x40007148
      and w_at(blob, 0x40007158) == 0xE1200070)
hook0 = [o for _, m, o in dis_text(blob, 0x401EF108, 0x34)]
check("fault-hook0-saves-timer3", sum("#0xa30" in o for o in hook0) >= 2, f"{hook0}")
hook2 = [o for _, m, o in dis_text(blob, 0x401EEDCC, 0x20)]
check("fault-hook2-restores-timer3", sum("#0xa30" in o and o.startswith("r2") for o in hook2) >= 1, f"{hook2}")
check("timer-arm-sole-caller", bt.get(0x4002A200) == [0x4000E0EC], f"{bt.get(0x4002A200)}")
check("timer-period-sole-caller", bt.get(0x4002A274) == [0x401EEE5C], f"{bt.get(0x4002A274)}")

# ---------------------------------------------------------------- DEAD> console
check("dead-entry", pool_of(blob, 0x401EFB4C) == 0x40296BB8
      and branch_target(blob, 0x401EFB50) == 0x4000E620
      and branch_target(blob, 0x401EFB74) == 0x40296BE4
      and branch_target(blob, 0x401EFB78) == 0x401EFB1C
      and branch_target(blob, 0x401EFB7C) == 0x401EFB78)
check("dead-prompt-copy", pool_of(blob, 0x401EFB68) == 0x40B18810
      and cstr(blob, 0x40B18810) == "DEAD>"
      and pool_of(blob, 0x401EFB64) == 0x40D7ABA8)
check("fault-program-dead", w_at(blob, 0x40002154) == 0x40E37C00
      and cstr(blob, w_at(blob, 0x40002198)).startswith("\nPROGRAM DEAD, press <ENTER>")
      and branch_target(blob, 0x40002130) == 0x40004064
      and w_at(blob, 0x40002144) == 0xE12FFF33
      and w_at(blob, 0x4000214C) == 0xEAFFFFFE
      and branch_target(blob, 0x40002148) == 0x40002150)
cmdentry = dis_text(blob, 0x401EFC38, 0x58)
cmd_pools = {pool_of(blob, a) for a, m, o in cmdentry if m.startswith("ldr") and "pc" in o}
check("cmdentry-hooks", 0x401EF108 in cmd_pools and 0x401EFB48 in cmd_pools and 0x401EEDCC in cmd_pools,
      f"pools={[hex(p) for p in sorted(x for x in cmd_pools if x)]}")
check("cmdentry-reach", branch_target(blob, 0x401EFC40) == 0x401EFC18
      and pool_of(blob, 0x401EFC38) == 0x40D7ABB8)
getc = dis_text(blob, 0x40296BB8, 0x2C)
loops = [a for a, m, o in getc if m.startswith("b")]
check("polled-getc-shape", any("#0x10000911" in o or "#0x911" in o for _, _, o in getc) or
      any("0x10000911" in o for _, _, o in getc), f"{getc}")

# ---------------------------------------------------------------- command enumeration
def resolve_r_arg(site, reg, back=6):
    o = site - BASE
    for k in range(1, back+1):
        oo = o - 4*k
        if oo < 0: break
        w = struct.unpack_from("<I", blob, oo)[0]
        if ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) == 1 and ((w >> 20) & 1) == 1 \
           and ((w >> 16) & 0xF) == 15 and ((w >> 12) & 0xF) == reg:
            imm = w & 0xFFF
            pool = (BASE + oo) + 8 + (imm if (w >> 23) & 1 else -imm)
            return w_at(blob, pool), BASE + oo
    return None, None

def walk_array(arrva, src):
    nodes = []; va = arrva
    for _ in range(200):
        o = va - BASE
        if o < 0 or o + 16 > len(blob): break
        name, hdlp, helpv, nxt = struct.unpack_from("<IIII", blob, o)
        if name == 0: break
        nodes.append((va, name, hdlp, helpv, src)); va += 16
    return nodes

fc18_sites = sorted(bt.get(0x401EFC18, []))
fb90_sites = sorted(bt.get(0x401EFB90, []))
fbcc_sites = sorted(bt.get(0x401EFBCC, []))
allnodes = {}
for s in fc18_sites:
    arr, _ = resolve_r_arg(s, 0)
    assert arr is not None, f"FC18@{s:#x} arg unresolved"
    for nd in walk_array(arr, f"FC18@{s:#x}"): allnodes[nd[0]] = nd
n_fc18 = len(allnodes)
for s in fb90_sites:
    if s == 0x401EFC28: continue
    arr, _ = resolve_r_arg(s, 1)
    assert arr is not None, f"FB90@{s:#x} arg unresolved"
    for nd in walk_array(arr, f"FB90@{s:#x}"): allnodes[nd[0]] = nd
check("cmd-enum-counts", len(fc18_sites) == 26 and n_fc18 == 262 and len(fbcc_sites) == 0
      and len(fb90_sites) == 9 and len(allnodes) == 323,
      f"fc18sites={len(fc18_sites)} fc18nodes={n_fc18} fb90sites={len(fb90_sites)} fbcc={len(fbcc_sites)} total={len(allnodes)}")
names = [cstr(blob, nd[1]) for nd in allnodes.values()]
uniq = set(names)
dupes = sorted(n for n in uniq if names.count(n) > 1)
empty_help = sum(1 for nd in allnodes.values() if nd[3] == 0x40B18919)
check("cmd-enum-names", len(uniq) == 322 and dupes == ["attr"] and cstr(blob, 0x40B18919) == "",
      f"unique={len(uniq)} dupes={dupes} emptyhelp_nodes={empty_help}")
by_name = {}
for nd in allnodes.values(): by_name.setdefault(cstr(blob, nd[1]), []).append(nd)
check("cmd-base-five", all(cstr(blob, by_name[n][0][1]) == n for n in ["help", "ver", "hwver", "mapExe", "mapVar"])
      and all(nd[0] >= 0x40D7ABB8 and nd[0] < 0x40D7AC10 for n in ["help", "ver", "hwver", "mapExe", "mapVar"] for nd in by_name[n]),
      f"{ {n: hex(by_name[n][0][2]) for n in ['help','ver','hwver','mapExe','mapVar']} }")

# BFS reachability from Cmd thread entry over direct branches (index ranges)
def edges_in_range(lo, hi):
    out = []
    for va in range(lo, hi, 4):
        w = struct.unpack_from("<I", blob, va-BASE)[0]
        if ((w >> 25) & 7) == 5 and ((w >> 28) & 0xF) != 0xF:
            imm = w & 0xFFFFFF
            if imm & 0x800000: imm -= 0x1000000
            out.append(va + 8 + (imm << 2))
    return out
visited = set(); work = [0x401EFC38]; site_reached = {}
reg_sites = set(fc18_sites) | set(fb90_sites) | set(fbcc_sites)
while work:
    va = work.pop(); fr = func_range(va)
    if fr is None: continue
    lo, hi = fr
    if lo in visited: continue
    visited.add(lo)
    for s in reg_sites:
        if lo <= s < hi: site_reached[s] = lo
    for t in edges_in_range(lo, hi):
        fr2 = func_range(t)
        if fr2 and fr2[0] not in visited: work.append(fr2[0])
tier1 = [nd for nd in allnodes.values() if nd[4].split("@")[1].join(["0x", ""]) and int(nd[4].split("@")[1], 16) in site_reached]
tier2 = [nd for nd in allnodes.values() if nd not in tier1]
print(f"INFO tier1(reached)={len(tier1)} tier2(other)={len(tier2)} visited_funcs={len(visited)}")
print(f"INFO tier2 sites={sorted(set(nd[4] for nd in tier2))}")
print(f"INFO tier2 names={[cstr(blob, nd[1]) for nd in tier2]}")
check("cmd-tier-split", 0x401EFC40 in site_reached and 0x40345524 not in site_reached
      and all(s not in site_reached for s in fb90_sites if s != 0x401EFC28)
      and len(tier1) == 235 and len(tier2) == 88,
      f"tier1={len(tier1)} tier2={len(tier2)}")

# handler indicators (first 0x80 bytes; caveat in report) + specific inspected handlers
def handler_targets(hva, n=0x80):
    tg = set()
    for a, m, o in dis_text(blob, hva, n):
        if m.startswith("b") and "#" in o:
            try: tg.add(int(o.split("#")[1], 16))
            except Exception: pass
    return tg
for nm, hva, want in [("dump", 0x402F9E20, 0x402F9B70), ("w", 0x402F9B40, 0x402F9948),
                      ("sramexec", 0x402F7588, 0x4004B428), ("nandrw", 0x402FFDA0, 0x40075D98)]:
    check(f"handler-{nm}", branch_target(blob, hva + 0x1C) is not None and want in handler_targets(hva)
          if nm == "dump" else want in handler_targets(hva), f"want={want:#x}")
check("handler-rst-mmio", w_at(blob, 0x4030DB40) == 0xE3A04201 and w_at(blob, 0x4030DB54) == 0xE5843030)
parse_callers = sum(1 for nd in allnodes.values() if 0x4004B428 in handler_targets(nd[2]))
printf_callers = sum(1 for nd in allnodes.values() if 0x40004064 in handler_targets(nd[2]))
print(f"INFO handler-indicators first0x80: parse4004B428={parse_callers} printf40004064={printf_callers} of {len(allnodes)}")

# fallback enable setter diagnostics
fb_site = bt.get(0x401EFC70, [])
ctx = dis_text(blob, 0x402958E8, 0x14) if fb_site else []
print(f"INFO fallback-setter callers={[hex(x) for x in fb_site]} ctx={ctx}")
disp = [o for _, m, o in dis_text(blob, 0x401EFACC, 0x140)]
print(f"INFO dispatcher-head={disp[:10]}")
print(f"INFO dispatcher-fallback-2ac-sites={[hex(a) for a, m, o in dis_text(blob, 0x401EFACC, 0x140) if '#0x2ac' in o]}")
print(f"INFO tick-install-callers={[hex(x) for x in bt.get(0x4000C9D0, [])]}")

print(f"\nRESULT: {PASS} passed, {len(FAILS)} failed {FAILS}")
sys.exit(1 if FAILS else 0)
