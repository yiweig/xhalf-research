#!/usr/bin/env python3
"""T-140 independent validation of T-138/T-139 AbilityWiFi probe claims.

Own decoders/census/BFS (does NOT import or re-run the investigators' scripts).

Read-only on the repo; extraction (if needed) goes to the approved task temp
dir OUTSIDE the repo. Fails closed on slice + AbilityWiFi + libdualosipc
hashes. All ranges end-exclusive [start, end). No device/network/execution.
"""
import hashlib, os, struct, subprocess, sys
from collections import defaultdict, deque, Counter
import bisect

# ---------------- provenance gates ----------------
FPUPDATE = "firmware/original/2.00/FPUPDATE.DAT"
SLICE = (0x86C3D20, 0x8FD2820)
SLICE_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
AW_SHA = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
AW_SIZE = 1718936
DUAL_SHA = "27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa"
DUAL_SIZE = 34620
TEMP = "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/abilitywifi-t140/rootfs"
ROOTFS = os.environ.get("T140_ROOTFS", TEMP)

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

def ensure_rootfs():
    awp = os.path.join(ROOTFS, "usr/sbin/AbilityWiFi")
    dualp = os.path.join(ROOTFS, "usr/lib/libdualosipc.so.1.0.0")
    if os.path.exists(awp) and os.path.getsize(awp) == AW_SIZE and sha256_file(awp) == AW_SHA:
        return awp, dualp
    print("[prov] extracting approved slice privately")
    with open(FPUPDATE, "rb") as f:
        f.seek(SLICE[0]); data = f.read(SLICE[1] - SLICE[0])
    assert len(data) == 9497344, len(data)
    assert hashlib.sha256(data).hexdigest() == SLICE_SHA, "slice sha"
    sqsh = "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/abilitywifi-t140/slice.sqsh"
    with open(sqsh, "wb") as f:
        f.write(data)
    subprocess.check_call(["unsquashfs", "-d", TEMP, sqsh],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert os.path.getsize(awp) == AW_SIZE and sha256_file(awp) == AW_SHA
    return awp, dualp

with open(FPUPDATE, "rb") as f:
    f.seek(SLICE[0]); _sd = f.read(SLICE[1] - SLICE[0])
assert hashlib.sha256(_sd).hexdigest() == SLICE_SHA, "slice sha mismatch"
Awp, Dualp = ensure_rootfs()
assert os.path.getsize(Dualp) == DUAL_SIZE and sha256_file(Dualp) == DUAL_SHA, "dualos"
D = open(Awp, "rb").read()
print(f"[prov] AbilityWiFi {len(D)} sha256 {sha256_file(Awp)} OK")

# ---------------- ELF model (own parse) ----------------
assert D[:4] == b"\x7fELF" and D[4] == 1 and D[5] == 1
e_phoff = struct.unpack("<I", D[28:32])[0]; e_phnum = struct.unpack("<H", D[44:46])[0]
e_phentsize = struct.unpack("<H", D[42:44])[0]
loads = []
for i in range(e_phnum):
    off = e_phoff + i * e_phentsize
    t, po, pv, pp, fs, ms, fl, al = struct.unpack("<IIIIIIII", D[off:off + 32])
    if t == 1: loads.append((pv, po, fs, fl))
assert loads and loads[0][0] == 0x10000 and loads[0][1] == 0
def va2off(va):
    for pv, po, fs, fl in loads:
        if pv <= va < pv + fs: return po + (va - pv)
    return None
def u32(va):
    o = va2off(va)
    return None if o is None else struct.unpack_from("<I", D, o)[0]
def bytes_at(va, n):
    o = va2off(va)
    return None if o is None else D[o:o + n]
def cstr(va):
    o = va2off(va)
    if o is None: return None
    e = D.find(b"\x00", o)
    return D[o:e].decode("latin1")
exec_ranges = [(pv, pv + fs) for pv, po, fs, fl in loads if fl & 1]
LO, HI = min(a for a, b in exec_ranges), max(b for a, b in exec_ranges)
print(f"[elf] exec {exec_ranges} -> [{LO:#x},{HI:#x})")

# ---------------- own A32 decoders ----------------
def is_AL_bl(w): return (w >> 28) == 0xE and ((w >> 25) & 7) == 5 and ((w >> 24) & 1) == 1
def bl_target(pc, w):
    imm = w & 0xFFFFFF
    if imm & 0x800000: imm -= 0x1000000
    return pc + 8 + imm * 4
def is_movw(w): return (w >> 28) == 0xE and ((w >> 20) & 0xFF) == 0x30
def is_movt(w): return (w >> 28) == 0xE and ((w >> 20) & 0xFF) == 0x34
def movw_imm16(w): return ((w >> 4) & 0xF000) | (w & 0xFFF)
def is_STMDB_sp(w): return ((w >> 20) & 0xFF) == 0x92 and ((w >> 16) & 0xF) == 0xD
def blx_imm_target(pc, w):
    imm = w & 0xFFFFFF
    if imm & 0x800000: imm -= 0x1000000
    return pc + 8 + ((w >> 24) & 1) * 2 + imm * 4
def movwt_value_at(pc):
    w, w2 = u32(pc), u32(pc + 4)
    if is_movw(w) and is_movt(w2) and ((w >> 12) & 0xF) == ((w2 >> 12) & 0xF):
        return (movw_imm16(w2) << 16) | movw_imm16(w)
    return None
def movwt_refs(target):
    return [pc for pc in range(LO, HI, 4) if movwt_value_at(pc) == target]
def raw_word_search(val):
    b = struct.pack("<I", val); hits = []; i = 0
    while True:
        j = D.find(b, i)
        if j < 0: break
        hits.append(j); i = j + 1
    return hits

fails = []
def check(cid, cond, note=""):
    if not cond:
        fails.append(cid); print(f"FAIL {cid} {note}")

# ---- [P0] decoder controls ----
check("P0.1", u32(0x21CBC) == 0xEBFFD170 and is_AL_bl(0xEBFFD170)
      and bl_target(0x21CBC, 0xEBFFD170) == 0x16284, "sscanf BL")
check("P0.2", not is_AL_bl(0xEA000000), "B (L=0) must not match BL mask")
check("P0.3", u32(0x21CE0) == 0xEBFFD1B2 and bl_target(0x21CE0, 0xEBFFD1B2) == 0x163B0, "strcmp BL")
check("P0.4", u32(0x5D4E0) == 0xEBFF11DD and bl_target(0x5D4E0, 0xEBFF11DD) == 0x21C5C, "caller A")
check("P0.5", u32(0x70B44) == 0xEBFEC444 and bl_target(0x70B44, 0xEBFEC444) == 0x21C5C, "caller B")
check("P0.6", u32(0x71B50) == 0xE3053152 and is_movw(0xE3053152) and not is_movt(u32(0x71B54)),
      "movw 0x5152 no movt")
check("P0.7", u32(0x50CAC) == 0xE3063D71 and is_movw(u32(0x50CAC)) and u32(0x50CB4) == 0xE5D33000,
      "gate words")

# ---- PLT map (own dynsym/rel.plt parse) ----
shoff = struct.unpack("<I", D[32:36])[0]; shnum = struct.unpack("<H", D[48:50])[0]
shstrndx = struct.unpack("<H", D[50:52])[0]
def sh(i): o = shoff + i * 40; return struct.unpack("<IIIIIIIIII", D[o:o + 40])
ss_off = sh(shstrndx)[4]
def shn(i): n = sh(i)[0]; e = D.find(b"\x00", ss_off + n); return D[ss_off + n:e].decode()
secs = {shn(i): sh(i) for i in range(shnum)}
dsym, dstr, relplt, plt = secs[".dynsym"], secs[".dynstr"], secs[".rel.plt"], secs[".plt"]
def sname(idx):
    o = dsym[4] + idx * dsym[9]
    n, = struct.unpack_from("<I", D, o)
    e = D.find(b"\x00", dstr[4] + n); return D[dstr[4] + n:e].decode("latin1")
PLT = {}
for i in range(relplt[5] // 8):
    ro, ri = struct.unpack_from("<II", D, relplt[4] + i * 8)
    PLT[sname(ri >> 8)] = plt[3] + 20 + 12 * i
for nm, addr in [("sscanf", 0x16284), ("strcmp", 0x163B0), ("strlen", 0x1629C),
                 ("memcpy", 0x15C3C), ("memset", 0x15D44), ("snprintf", 0x15FB4),
                 ("DualosIpc_ChannelSend", 0x15B1C), ("LnxIpc_TunnelInit", 0x16224),
                 ("gettimeofday", 0x160B0), ("fopen", 0x15F24), ("fwrite", 0x15EDC)]:
    check(f"PLT.{nm}", PLT.get(nm) == addr, f"{nm} {PLT.get(nm)}")

# ---- [A] whole-image A32 census ----
callers = defaultdict(list); nonAL_bl = []; blx_imm = []
for pc in range(LO, HI, 4):
    w = u32(pc)
    if (w >> 28) == 0xE and ((w >> 25) & 7) == 5:
        if (w >> 24) & 1 == 1: callers[bl_target(pc, w)].append(pc)
    elif (w >> 28) != 0xE and ((w >> 25) & 7) == 5 and ((w >> 24) & 1) == 1:
        nonAL_bl.append((pc, bl_target(pc, w)))
    if (w & 0xFE000000) == 0xFA000000: blx_imm.append((pc, blx_imm_target(pc, w)))
print(f"[census] AL BL={sum(len(v) for v in callers.values())} nonAL={len(nonAL_bl)} BLXimm={len(blx_imm)}")

# ---- [T138-C1] table + dispatch ----
NAMES_FNS = [(u32(0x14FA30 + i * 8), u32(0x14FA30 + i * 8 + 4)) for i in range(21)]
EXPECTED = ["wl","linux","cmd","init","info","wfd","dbg","emi","linuxipctest","test",
            "service","usbeth","json","btinit","bthci","btlb","bttp","btemi","btdbg",
            "btremote","ver"]
check("C1.1", u32(0x14FAD8) == 0x0, "terminator name NULL @0x14FAD8")
check("C1.2", [cstr(n) for n, f in NAMES_FNS] == EXPECTED, "21 keys in order")
check("C1.3", u32(0x14FA94) == 0x52E30 and cstr(u32(0x14FA90)) == "json", "slot12 json")
check("C1.4", cstr(0x14F9E8) == "json" and cstr(0x14F9F0) == "btinit" and u32(0x14FA9C) == 0x20244,
      "btinit is the NEXT slot (N-1 correction)")
check("C1.5", u32(0x21CBC) == 0xEBFFD170 and cstr(0x14FAE0) == "%15s", "sscanf %15s")
check("C1.6", u32(0x21CD0) == 0xE7932182 and u32(0x21CE0) == 0xEBFFD1B2, "strcmp scan")
check("C1.7", u32(0x21D2C) == 0xE0833002 and u32(0x21D30) == 0xE5933000
      and u32(0x21D38) == 0xE12FFF33, "blx fn from +4")
check("C1.8", u32(0x21D68) == 0xEBFFFFB0 and bl_target(0x21D68, u32(0x21D68)) == 0x21C30, "no-match printer")
check("C1.9", u32(0x21C40) == 0xE30F0978 and u32(0x21C44) == 0xE3400014
      and cstr(0x14F978) == "[WiFiMonitor_Main] [%s]\n", "tag referenced from 0x21C30")
check("C1.10", movwt_value_at(0x48A20) == 0x1BB748 and u32(0x1BB758) == 0x519D4,
      "numeric handler object separate from string table")

# ---- [T138-C2] census + registrations ----
check("C2.1", callers.get(0x21C5C) == [0x5D4E0, 0x70B44], f"callers {callers.get(0x21C5C)}")
check("C2.2", callers.get(0x5D480, []) == [] and callers.get(0x70B14, []) == []
      and callers.get(0x70C7C, []) == [], "zero BL callers x3")
check("C2.3", movwt_refs(0x5D480) == [0x5D68C] and movwt_refs(0x70C7C) == [0x70E10]
      and movwt_refs(0x70B14) == [], "sole materialisations")
check("C2.4", raw_word_search(0x70B14) == [0x19E488] and raw_word_search(0x519D4) == [0x19B758],
      "sole data words")
check("C2.5", all(t != 0x21C5C for p, t in nonAL_bl), "no non-AL BL to dispatcher")
check("C2.6", all(t not in {0x21C5C, 0x5D480, 0x70B14, 0x50A78, 0x52E30, 0x519D4, 0x708CC, 0x710D0, 0x70C7C}
                  for p, t in blx_imm), "no BLX-imm to keys")
check("C2.7", u32(0x5D68C) == 0xE30D3480 and u32(0x5D690) == 0xE3403005
      and cstr(0x15F660) == "Linux WiFiMonitor IPC channel", "DualosIpc registration")
check("C2.8", u32(0x5E7E4) == 0xE51B203C and u32(0x5E7EC) == 0xE5832028, "record+0x28 store")
check("C2.9", u32(0x5E26C) == 0xE593C028 and u32(0x5E280) == 0xE12FFF3C, "blx ip (Dualos)")
check("C2.10", u32(0x1BE488) == 0x70B14 and cstr(0x164EDC) == "net" and u32(0x1BE48C) == 0,
      "net table")
check("C2.11", bl_target(0x70DB4, u32(0x70DB4)) == 0x70B88 and u32(0x70C24) == 0xE12FFF3C,
      "tunnel callback->dispatch")
check("C2.12", cstr(0x164F0C) == "groupA" and bl_target(0x70E18, u32(0x70E18)) == PLT["LnxIpc_TunnelInit"],
      "groupA TunnelInit")
check("C2.13", u32(0x16538) == 0xE92D4800 and bl_target(0x165E0, u32(0x165E0)) == 0x5D668
      and bl_target(0x1670C, u32(0x1670C)) == 0x70DC0, "main starts both endpoints")
check("C2.14", movwt_refs(0x1CD44C) == [0x70528, 0x7060C, 0x70618], "monitor handle refs")
check("C2.15", callers.get(0x7050C) == [0x70760] and callers.get(0x70660) == [0x709BC],
      "sender chain via linuxipctest")
check("C2.16", movwt_refs(0x1CD4EC) == [0x70E20, 0x70E40], "tunnel handle init/deinit only")
check("C2.17", callers.get(0x15B1C) == [0x5E5E4]
      and callers.get(0x5E47C) == [0x5C770, 0x5D044, 0x5D9BC, 0x7054C, 0x71278],
      "single ChannelSend site; 5 wrapper callers")

# ---- [T138-C2] own forward BFS ----
def is_prologue(w):
    return (is_STMDB_sp(w) and (w & 0x4800) == 0x4800) or (
        ((w >> 20) & 0xFF) == 0x52 and ((w >> 16) & 0xF) == 0xD
        and ((w >> 12) & 0xF) == 0xB and (w & 0xFFF) == 4)
def build_graph(starts):
    SL = sorted(s for s in starts if LO <= s < HI)
    def owner(pc):
        i = bisect.bisect_right(SL, pc) - 1
        return SL[i] if i >= 0 else None
    fe = defaultdict(set)
    for pc in range(LO, HI, 4):
        w = u32(pc)
        if is_AL_bl(w):
            o = owner(pc)
            if o is None: continue
            t = bl_target(pc, w)
            fe[o].add(t if owner(t) is None else owner(t))
    return SL, owner, fe
def bfs_from(fe, seeds):
    seen = set(seeds); q = deque(seeds)
    while q:
        f = q.popleft()
        for t in fe.get(f, ()):
            if t not in seen: seen.add(t); q.append(t)
    return seen
def reached(seen, owner, a): return any(owner(a) == s or a == s for s in seen)
T137_SEEDS = {0x72218, 0x729DC, 0x73C64, 0x740C8, 0x50A78, 0x52138, 0x519D4, 0x5C0D0}
sparse = set(pc for pc in range(LO, HI, 4) if is_prologue(u32(pc)))
dense = set(sparse) | {t for t in callers if LO <= t < HI}
for slabel, starts in [("sparse", sparse), ("dense", dense)]:
    SL, owner, fe = build_graph(starts)
    seen = bfs_from(fe, T137_SEEDS)
    for ctrl in (0x50A78, 0x2EDB0, 0x59958, 0x710D0):
        check(f"C2.BFS.{slabel}.{ctrl:#x}", reached(seen, owner, ctrl), "positive control")
    for neg in (0x21C5C, 0x5D480, 0x70B14, 0x52E30):
        check(f"C2.BFS.{slabel}.{neg:#x}", not reached(seen, owner, neg), "negative")
    print(f"[bfs:{slabel}] visited={len(seen)}")
SOCK = [PLT[n] for n in ("accept","recv","read","listen","socket","select","connect","bind","poll")]
SL, owner, fe = build_graph(dense)
sseeds = {owner(s) for a in SOCK for s in callers.get(a, []) if owner(s) is not None}
seen = bfs_from(fe, sseeds)
check("C2.BFS.sock", not reached(seen, owner, 0x21C5C), f"socket seeds {len(sseeds)}")
print(f"[bfs:socket] seeds={len(sseeds)} visited={len(seen)}")

# ---- [T138-C3] gate value ----
check("C3.1", u32(0x52E7C) == 0xEBFF0D00 and bl_target(0x52E7C, u32(0x52E7C)) == PLT["sscanf"],
      "sscanf @0x52E7C")
check("C3.2", cstr(0x158E80) == "%x %x %x %x" and u32(0x52E44) == 0xE50B3014, "fmt + zero-init")
check("C3.3", u32(0x52EE0) == 0xE3530C01 and u32(0x52EE4) == 0x0A000096
      and bl_target(0x52EE4, u32(0x52EE4)) == 0x53144, "case 0x100")
check("C3.4", u32(0x5317C) == 0xE51B3014 and u32(0x53180) == 0xE6EF2073
      and u32(0x5318C) == 0xE5C32000 and movwt_value_at(0x53184) == 0x1C6D71, "uxtb+strb")

# ---- [T138-C4/C5] chain + reader correction ----
check("C4.1", bl_target(0x51A80, u32(0x51A80)) == 0x50A78, "handler BL @0x51A80")
check("C4.2", u32(0x50CAC) == 0xE3063D71 and u32(0x50CB0) == 0xE340301C
      and u32(0x50CB4) == 0xE5D33000 and u32(0x50CB8) == 0xE3530001, "reader @0x50CB4")
check("C4.3", bl_target(0x50CBC, u32(0x50CBC)) == 0x50CDC, "bne skips dump")
check("C4.4", movwt_value_at(0x50CCC) == 0x1585A0 and cstr(0x1585A0) == "/media/diskc/DCIM/test.txt",
      "SaveFile path")
check("C4.5", bl_target(0x50CD8, u32(0x50CD8)) == 0x59958, "BL SaveFile @0x50CD8")
check("C4.6", cstr(0x15C270) == "ab+" and cstr(0x15C274) == "wb+", "fopen modes")
check("C5.1", u32(0x50BE8) == 0xE3530000 and u32(0x50C0C) == 0xE59330A8
      and u32(0x50C10) == 0xE50B30C4, "[obj+0x80] guard, [obj+0xA8]->[fp,-0xC4]")

# ---- [T139-C1/C2] name request + framing ----
check("N1.1", u32(0x71B50) == 0xE3053152 and u32(0x71B54) == 0xE50B3018, "cmd 0x5152 no movt")
check("N1.2", u32(0x71B30) == 0xE3A03000 and u32(0x71B34) == 0xE50B3038, "payload word := 0")
check("N1.3", bl_target(0x71BA0, u32(0x71BA0)) == 0x710D0 and u32(0x71B9C) == 0xE3A02000,
      "call ch0 @0x71BA0")
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    def cap(a, b): return {i.address: i for i in md.disasm(bytes_at(a, b - a), a)}
    i1 = cap(0x711CC, 0x711E0)[0x711DC]
    check("N1.4", i1.mnemonic == "bl" and i1.op_str == "#0x15c3c", "req copy bl")
    check("N1.5", u32(0x711D8) == 0xE3A0200C and u32(0x711F0) == 0xE3A02018, "12B/24B lens")
    i3 = cap(0x71344, 0x713A4)[0x713A0]
    check("N1.6", i3.mnemonic == "bl" and i3.op_str == "#0x15c3c", "splice memcpy @0x713A0")
    bad = [hex(i.address) for i in md.disasm(bytes_at(0x72218, 0x74500 - 0x72218), 0x72218)
           if i.mnemonic in ("rev", "rev16", "revsh")]
    check("N1.7", bad == [], f"REV at {bad}")
except Exception as e:
    check("N1.capstone", False, str(e))
check("N1.8", u32(0x72138) == 0x1CD4F8, "literal -> 0x1CD4F8")
check("N1.9", u32(0x71BBC) == 0xE3A01C01 and movwt_value_at(0x71BC0) == 0x165154
      and cstr(0x165154) == "/media/diskh/%s" and bl_target(0x71BC8, u32(0x71BC8)) == PLT["snprintf"],
      "snprintf args")
check("N1.10", u32(0x71BB0) == 0xE24B30C4 and u32(0x71BB4) == 0xE2833004, "buf+4")
check("N1.11", u32(0x71B04) == 0xE59F362C and u32(0x71B08) == 0xE5D33000, "guard ldrb 0x1CD4F8[0]")
check("N1.12", u32(0x71248) == 0xE2833028, "len = req[1]+0x28")
# splice copy length = caller capacity 0x84 (rep[8]); 0x7137C-0x713A0 operand shape
check("N1.13", u32(0x71370) == 0xE5933008 and u32(0x71378) == 0x0A000009, "rep[8] gate")

# ---- [T139-C3] dispatch-tail census (end-exclusive [0x72640,0x729C8)) ----
c = Counter()
for pc in range(0x72640, 0x729C8, 4):
    w = u32(pc)
    if is_AL_bl(w): c[bl_target(pc, w)] += 1
PEN = {v: k for k, v in PLT.items()}
desc = {PEN.get(k, hex(k)): v for k, v in c.items()}
print("[census-tail]", desc)
check("N2.1", desc.get("WirelessUtility_PrintCore") == 10, "PrintCore x10")
check("N2.2", desc.get("memcpy") == 6 and desc.get("memset") == 1, "memcpy/memset")
check("N2.3", desc.get("gettimeofday") == 1, "gettimeofday x1")
check("N2.4", desc.get("WirelessUtility_ThreadSleepMS") == 1, "sleep x1")
check("N2.5", c.get(0x71A74) == 1 and c.get(0x71748) == 1 and c.get(0x7438C) == 1, "locals x1")
BANNED = {"strlen","strcpy","strncpy","strcat","strncat","strcmp","strncmp","sscanf","sprintf","memmove"}
check("N2.6", not any(k in desc for k in BANNED), "no string fn")
check("N2.7", u32(0x729D4) == 0x001CD4F8 and bl_target(0x727A4, u32(0x727A4)) == PLT["memset"],
      "opcode-0x9040 filename reset")
check("N2.8", u32(0x725E0) == 0xE1D330B6, "ldrh [pkt+6]")
check("N2.9", u32(0x743A4) == 0xE5D33000 and u32(0x743A8) == 0xE1A03403 and u32(0x743BC) == 0xE1823003,
      "(b5<<8)|b4")
check("N2.10", u32(0x743D8) == 0xE92D4800, "LE-u32 getter prologue @0x743D8")
check("N2.11", movwt_refs(0x1D0EAC) == [] and u32(0x729D8) == 0x001D0EAC, "staged payload via literal")
check("N2.12", u32(0x73C60) == 0x001D0EAC, "staged payload memset literal")

# ---- [T139-C4] packet not in name block; forwarded cmd1/ch1 ----
def block_loads_packet(lo, hi):
    return [pc for pc in range(lo, hi, 4) if u32(pc) in (0xE51B30C8, 0xE51B30CC)]
check("N3.1", block_loads_packet(0x71B04, 0x71BA0) == [], "no pkt/len load in name block")
check("N3.2", bl_target(0x72E14, u32(0x72E14)) == 0x7197C
      and bl_target(0x71A30, u32(0x71A30)) == 0x710D0
      and u32(0x71A2C) == 0xE3A02001, "forward ch1/cmd1 path")
check("N3.3", movwt_value_at(0x72DF0) == 0x1D0E80 and movwt_value_at(0x72DE4) == 0x1D2EB4,
      "globals ptr/len")
check("N3.4", u32(0x725BC - 4) is not None and movwt_value_at(0x725BC) == 0x1D0E80, "len store")

# ---- [T139-C5] peer identity (dualOS library) ----
DD = open(Dualp, "rb").read()
shoff2 = struct.unpack("<I", DD[32:36])[0]; shnum2 = struct.unpack("<H", DD[48:50])[0]
shstrndx2 = struct.unpack("<H", DD[50:52])[0]
def sh2(i): o = shoff2 + i * 40; return struct.unpack("<IIIIIIIIII", DD[o:o + 40])
ss2 = sh2(shstrndx2)[4]
def shn2(i): n = sh2(i)[0]; e = DD.find(b"\x00", ss2 + n); return DD[ss2 + n:e].decode()
secs2 = {shn2(i): sh2(i) for i in range(shnum2)}
ds2, dst2 = secs2[".dynsym"], secs2[".dynstr"]
def sname2(idx):
    o = ds2[4] + idx * ds2[9]
    n, = struct.unpack_from("<I", DD, o)
    e = DD.find(b"\x00", dst2[4] + n); return DD[dst2[4] + n:e].decode("latin1")
syms2 = []
for i in range(ds2[5] // ds2[9]):
    o = ds2[4] + i * ds2[9]
    n, val, sz = struct.unpack_from("<III", DD, o)
    syms2.append((sname2(i), DD[o + 12], val))
names2 = [s[0] for s in syms2]
und = [s[0] for s in syms2 if s[2] == 0 and (s[1] & 0xF) == 2]
check("N4.1", "DualOsTunnel_Linux_ConnectToThreadxTunnelServer" in names2, "export tunnel-server")
check("N4.2", "ipcMsgSend" in und and "ipcResRecv" in und, f"imports {sorted(und)[:8]}")
check("N4.3", "DualosIpc_ChannelSend" in names2, "export ChannelSend")

print()
if fails:
    print(f"RESULT: FAIL ({len(fails)}) :: {fails}")
    sys.exit(1)
print("RESULT: PASS (all checks)")
