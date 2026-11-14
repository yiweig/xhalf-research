#!/usr/bin/env python3
"""T-075 C2/C3/C4/C5 + non-implications: independent re-derivation.

No import of t074_common. Hand-rolled ARM decoders, own BL census, own
dynamic-symbol import list, own literal-pool arithmetic, own CMP scan.

Covers:
  C2  HceWiFi_LinuxCommand == 0x405E5EAC (self-name literal at 0x405E5EC0),
      exactly one direct caller 0x406181C4 with 'ls > /dev/ttyS0';
      PR's 0x405E6304 == HceWiFi_LinuxBoot; kill `pidof ablinuxmain`
      emitted at 0x405E620C (not by LinuxCommand); {msgId,u32 + NUL string}
      evidenced in both binaries.
  C3  systemipcd popen at 0x10E14, payload=msg+4 len-4 NUL, suffix literals,
      no system/exec imports (from .dynsym), jump table at 0x10C90 with only
      4 accepted ids, root via /etc/preinit, len<4 wrap shape.
  C4  ThreadX receive 0x40022E60 copies 0x70 to obj+0x120; 5-opcode set;
      handlers 0x40619818 / 0x40619704 installed set-once at 0x40643C74 /
      0x40643C88; registration cmp r1,#7 at 0x40643C9C; chan+0x38 callback
      census (attempted resolution).
  C5  chan_id full u32 at obj+0x124; slot obj+0x1B0+4*id with no bound compare;
      handler writes V+0x64/68/6C from peer words, loads V+0x70; id 8/9 alias.
  N   CLI table at 0x40C0DE48; reference census for argv supplier 0x406187B8
      across B/BL, literal words, movw/movt — expect zero.

Exit 0 = all PASS.
"""
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = os.environ.get(
    "T075_TMP",
    "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/ipc-t075",
)
LIB = os.path.join(TMP, "rootfs", "usr", "lib", "libdualosipc.so.1.0.0")
SIP = os.path.join(TMP, "rootfs", "usr", "bin", "systemipcd")
LIB_SHA = "27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa"
SIP_SHA = "87881f377a349c0a7b2ab41b3566b0dc052d7ffdb067d1ad02c66f7a1d728a82"
APP = os.path.join(ROOT, "firmware", "extracted", "2.00", "main-app_0x8FE3D20-0x9E1C120.bin")
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000

fails = []


def check(ok, label, detail=""):
    print(("PASS  " if ok else "FAIL  ") + label + (" :: " + detail if detail else ""))
    if not ok:
        fails.append(label)
    return ok


# ---- decoders ----
def movw_imm(w):
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF) if (w & 0x0FF00000) == 0x03000000 else None


def movt_imm(w):
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF) if (w & 0x0FF00000) == 0x03400000 else None


def bl_tgt(w, va):
    if ((w >> 24) & 0xF) != 0xB:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return va + 8 + (imm << 2)


def b_tgt(w, va):
    if ((w >> 24) & 0xF) != 0xA:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return va + 8 + (imm << 2)


def arm_imm(w):
    imm8, rot = w & 0xFF, ((w >> 8) & 0xF) * 2
    return (((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF) if rot else imm8


class ElfImg:
    def __init__(self, path, want):
        with open(path, "rb") as f:
            self.b = f.read()
        assert hashlib.sha256(self.b).hexdigest() == want
        (self.et, self.mach, _v, self.entry, self.phoff, self.shoff, self.flags,
         _eh, self.phent, self.phnum, self.shent, self.shnum, self.shstrndx) = (
            struct.unpack_from("<HHIIIIIHHHHHH", self.b, 16))
        self.secs = []
        for i in range(self.shnum):
            name, typ, fl, addr, off, size, link, info, al, entsz = struct.unpack_from(
                "<IIIIIIIIII", self.b, self.shoff + i * self.shent)
            self.secs.append(dict(n=name, typ=typ, fl=fl, addr=addr, off=off, size=size, link=link, entsz=entsz))
        shstr = self.secs[self.shstrndx]
        tab = self.b[shstr["off"]:shstr["off"] + shstr["size"]]
        for s in self.secs:
            e = tab.find(b"\0", s["n"])
            s["nm"] = tab[s["n"]:e].decode("latin-1")
        self._imports()

    def sec(self, nm):
        for s in self.secs:
            if s["nm"] == nm:
                return s

    def voff(self, va):
        for s in self.secs:
            if s["typ"] == 8:
                continue
            if s["addr"] <= va < s["addr"] + s["size"]:
                return s["off"] + (va - s["addr"])
        raise ValueError(hex(va))

    def u32(self, va):
        return struct.unpack_from("<I", self.b, self.voff(va))[0]

    def rd(self, va, n):
        o = self.voff(va)
        return self.b[o:o + n]

    def _imports(self):
        # Undefined dynamic symbols = imports. This is the correct source for
        # "does the binary import X" (PLT decoding can miss stubs).
        dyn = self.sec(".dynsym")
        st = self.secs[dyn["link"]]
        strb = self.b[st["off"]:st["off"] + st["size"]]
        self.imports = set()
        self.dynsym_names = {}
        for i in range(dyn["size"] // 16):
            noff, val, sz, info, oth, ndx = struct.unpack_from("<IIIBBH", self.b, dyn["off"] + i * 16)
            e = strb.find(b"\0", noff)
            nm = strb[noff:e].decode("latin-1")
            self.dynsym_names[nm] = (val, ndx)
            if ndx == 0 and nm:
                self.imports.add(nm)


class AppImg:
    def __init__(self, path):
        with open(path, "rb") as f:
            self.b = f.read()
        assert hashlib.sha256(self.b).hexdigest() == APP_SHA

    def u32(self, va):
        return struct.unpack_from("<I", self.b, va - BASE)[0]

    def rd(self, va, n):
        return self.b[va - BASE:va - BASE + n]

    def cstr(self, va, n=128):
        return self.rd(va, n).split(b"\0")[0].decode("latin-1")

    def lit(self, va):
        w = self.u32(va)
        imm = w & 0xFFF
        up = (w >> 23) & 1
        base = (va + 8) & ~3
        a = base + imm if up else base - imm
        return a, self.u32(a)


def callers_of(app, target):
    out = []
    n = len(app.b) // 4
    words = struct.unpack_from("<%dI" % n, app.b, 0)
    for i, w in enumerate(words):
        va = BASE + i * 4
        if ((w >> 24) & 0xF) == 0xB:
            if bl_tgt(w, va) == target:
                out.append((va, "BL"))
        elif ((w >> 24) & 0xF) == 0xA:
            if b_tgt(w, va) == target:
                out.append((va, "B"))
    return out


def main():
    app = AppImg(APP)
    sip = ElfImg(SIP, SIP_SHA)
    lib = ElfImg(LIB, LIB_SHA)

    print("== C2: which function names itself HceWiFi_LinuxCommand? ==")
    check(app.cstr(0x40C05217) == "HceWiFi_LinuxCommand",
          "string 0x40C05217 == 'HceWiFi_LinuxCommand'", app.cstr(0x40C05217))
    lit, val = app.lit(0x405E5EC0)
    check(lit == 0x405E5EF0 and val == 0x40C05217,
          "loader 0x405E5EC0 -> pool 0x405E5EF0 -> 0x40C05217",
          "pool=%s val=%s" % (hex(lit), hex(val)))
    check(app.u32(0x405E5EAC) == 0xE92D4013, "0x405E5EAC = push {r0,r1,r4,lr}",
          "%08X" % app.u32(0x405E5EAC))
    _, fmt = app.lit(0x405E5EC8)
    check(fmt == 0x40C05274 and app.cstr(fmt) == "[Linux command:%s]\n",
          "0x405E5EC8 loads '[Linux command:%s]'", app.cstr(fmt))
    _, mid = app.lit(0x405E5ED0)
    check(mid == 0x22220002, "0x405E5ED0 loads msgId 0x22220002", "0x%08X" % mid)
    check(app.u32(0x405E5ED4) == 0xE1A00004 and app.u32(0x405E5ED8) == 0xE3A02000,
          "r0=command arg, r2=0", "")
    check(b_tgt(app.u32(0x405E5EE4), 0x405E5EE4) == 0x40617BB8,
          "tail-call -> 0x40617BB8", "")
    # PR's address is a different function
    _, boot = app.lit(0x405E631C)
    check(boot == 0x40C05262 and app.cstr(boot) == "HceWiFi_LinuxBoot",
          "PR's 0x405E6304 loads 'HceWiFi_LinuxBoot' (own __func__)", app.cstr(boot))
    check(b_tgt(app.u32(0x405E6330), 0x405E6330) == 0x405E613C,
          "0x405E6304 tail-calls 0x405E613C (boot sequence)", "")
    cl = callers_of(app, 0x405E5EAC)
    check(cl == [(0x406181C4, "BL")], "0x405E5EAC direct callers == [0x406181C4]", str(cl))
    cl2 = callers_of(app, 0x405E6304)
    check(len(cl2) == 7, "0x405E6304 direct callers == 7 (not 1, not 5)", str(cl2))
    _, ls = app.lit(0x40618188)
    check(ls == 0x40C0DFFC and app.cstr(ls) == "ls > /dev/ttyS0",
          "sole caller passes 'ls > /dev/ttyS0'", app.cstr(ls))
    # kill command: not via LinuxCommand
    check(app.cstr(0x40C0547C) == "kill `pidof ablinuxmain`",
          "literal 'kill `pidof ablinuxmain`' @0x40C0547C", app.cstr(0x40C0547C))
    _, c1 = app.lit(0x405E6208)
    _, i1 = app.lit(0x405E6200)
    check(c1 == 0x40C0547C and i1 == 0x22220002
          and bl_tgt(app.u32(0x405E620C), 0x405E620C) == 0x40617BB8,
          "kill emitted at 0x405E620C with msgId 0x22220002 via 0x40617BB8", "")

    print("\n== C2 layout: {u32 msgId, NUL string} in both binaries ==")
    check(app.u32(0x40617C10) == 0xE5878000, "ThreadX: str r8,[r7] (msgId first word)", "%08X" % app.u32(0x40617C10))
    check(app.u32(0x40617C1C) == 0xE2808005 and app.u32(0x40617C20) == 0xE3580C02,
          "ThreadX: total=strlen+5 <= 0x200", "")
    check(app.u32(0x40617C38) == 0xE2870004 and bl_tgt(app.u32(0x40617C3C), 0x40617C3C) == 0x40008B8C,
          "ThreadX: memcpy(msg+4, cmd, strlen+1)", "")
    check(bl_tgt(app.u32(0x40617C58), 0x40617C58) == 0x4061A064,
          "ThreadX: -> tunnel send 0x4061A064", "")
    # Linux consumer side: msg+4, len-4 (verified again in C3 section)

    print("\n== C3: systemipcd popen (imports from .dynsym, not PLT) ==")
    print("  imports (%d): %s" % (len(sip.imports), sorted(sip.imports)))
    forb = {"system", "snprintf", "sprintf", "vsnprintf", "execl", "execlp", "execv", "execve", "fork", "sh"}
    check(not (sip.imports & forb), "no system/exec/format imports", str(sip.imports & forb))
    check("popen" in sip.imports and "pclose" in sip.imports, "popen/pclose imported", "")
    check("malloc" in sip.imports and "memcpy" in sip.imports and "free" in sip.imports,
          "malloc/memcpy/free imported", "")
    # jump table at 0x10C90, 18 entries, only 4 -> 0x10CD8
    tab = {0x22220001 + i: sip.u32(0x10C90 + i * 4) for i in range(18)}
    good = {k for k, v in tab.items() if v == 0x10CD8}
    check(good == {0x22220001, 0x22220002, 0x22220011, 0x22220012},
          "jump table accepts only 0x22220001/02/11/12", str(sorted(good)))
    check(all(v == 0x10FD4 for k, v in tab.items() if k not in good),
          "other 14 entries -> default 0x10FD4", "")
    check(sip.u32(0x10C88) == 0x979FF103, "ldrls pc,[pc,r3,lsl#2] @0x10C88", "%08X" % sip.u32(0x10C88))
    # payload = msg+4, len-4, NUL
    check(sip.u32(0x10CF0) == 0xE51B300C and sip.u32(0x10CF4) == 0xE2832004,
          "src = msg+4 (@0x10CF0/0x10CF4)", "")
    check(sip.u32(0x10CF8) == 0xE51B3038 and sip.u32(0x10CFC) == 0xE2433004,
          "n = len-4 (@0x10CF8/0x10CFC)", "")
    check(sip.u32(0x10D24) == 0xE5C32000, "buf[n]=0 NUL (@0x10D24 strb)", "%08X" % sip.u32(0x10D24))
    check(sip.rd(0x11748, 15) == b" >> /dev/ttyS1\x00", "suffix ' >> /dev/ttyS1' @0x11748", repr(sip.rd(0x11748, 15)))
    check(sip.rd(0x11758, 3) == b" &\x00", "suffix ' &' @0x11758", repr(sip.rd(0x11758, 3)))
    check(sip.rd(0x1175C, 2) == b"r\x00", "mode 'r' @0x1175C", repr(sip.rd(0x1175C, 2)))
    # popen site: need PLT target too — decode BL at 0x10E14 to a stub, then
    # verify the stub belongs to popen via GOT. Reuse dynamic import presence
    # plus BL target well-formedness: check the BL target is inside .plt.
    plt = sip.sec(".plt")
    ptgt = bl_tgt(sip.u32(0x10E14), 0x10E14)
    check(plt["addr"] <= ptgt < plt["addr"] + plt["size"],
          "BL @0x10E14 targets a .plt stub", "tgt=%s plt=[%s,%s)" % (hex(ptgt), hex(plt["addr"]), hex(plt["addr"] + plt["size"])))
    check(sip.u32(0x10E08) == 0xE51B0018, "r0 = malloc'd buf @0x10E08", "%08X" % sip.u32(0x10E08))
    check(movw_imm(sip.u32(0x10E0C)) == 0x175C and movt_imm(sip.u32(0x10E10)) == 0x0001,
          "r1 = 0x1175C ('r') via movw/movt", "")
    # len<4 wrap: sub with no cmp guard in 0x10C28..0x10C48
    check(sip.u32(0x10C2C) == 0xE2433004, "payload_len = len-4 (sub r3,r3,#4)", "%08X" % sip.u32(0x10C2C))
    region = [sip.u32(va) for va in range(0x10C28, 0x10C48, 4)]
    # CMP #imm class: opcode 0x03500000 (cmp rd,#imm). Count any compare against 4.
    has_cmp4 = any((w & 0x0FF00000) == 0x03500000 and arm_imm(w) == 4 for w in region)
    check(not has_cmp4, "no cmp #4 guarding len-4 (wrap shape present)", str([hex(x) for x in region]))

    print("\n== C4: receive + opcodes + handlers + registration ==")
    check(app.u32(0x40643DB8) == 0xE3A01E1F, "tunnel obj alloc 0x1F0", "%08X" % app.u32(0x40643DB8))
    _, th = app.lit(0x40643E2C)
    check(th == 0x4064460C, "server thread 0x4064460C", hex(th))
    check(app.u32(0x40644640) == 0xE30E7F12 and app.u32(0x40644644) == 0xE30E6FFF
          and app.u32(0x40644648) == 0xE30EAF21 and app.u32(0x4064464C) == 0xE30E8F11
          and app.u32(0x40644650) == 0xE30EBF01,
          "5 opcodes EF12/EFFF/EF21/EF11/EF01 via movw", "")
    check(bl_tgt(app.u32(0x40644688), 0x40644688) == 0x402F38F4
          and b_tgt(app.u32(0x402F38F4), 0x402F38F4) == 0x40022E60,
          "loop -> thunk -> 0x40022E60", "")
    check(app.u32(0x40022F6C) == 0xE2851EF2 and app.u32(0x40022F70) == 0xE3A02070,
          "memcpy(obj+0x120, mailbox+0xF20, 0x70) @0x40022E60", "")
    check(app.u32(0x40643C9C) == 0xE3510007, "cmp r1,#7 @0x40643C9C (id<=7)",
          "%08X" % app.u32(0x40643C9C))
    check(app.u32(0x40643C74) == 0xE59031D0 and app.u32(0x40643C7C) == 0x058011D0
          and app.u32(0x40643C88) == 0xE59031D4 and app.u32(0x40643C90) == 0x058011D4,
          "set-once install @0x40643C74 / @0x40643C88", "")
    _, h1 = app.lit(0x4061990C)
    _, h2 = app.lit(0x40619918)
    check(h1 == 0x40619818 and h2 == 0x40619704,
          "installer 0x406198E0 -> 0x40619818 (+0x1D0), 0x40619704 (+0x1D4)", "")
    check(app.cstr(0x40C0E6B4) == "DualOsIpc_ProcessBlockModeMsg"
          and app.cstr(0x40C0E690) == "DualOsIpc_ProcessBlockModeReturnMsg",
          "handlers self-name correctly", "")
    # chan+0x38 census: scan for STR with imm 0x38 (single-data-transfer, Rn any,
    # Rt any) in the tunnel/channel region; enumerate but do not attribute them
    # to specific ids — resolution would need dataflow through channel objects.
    hits38 = []
    for va in range(0x40644000, 0x40644C00, 4):
        w = app.u32(va)
        if (w & 0x0E000000) == 0x04000000 and (w & 0x01000000) != 0 and (w & 0x00200000) == 0 and (w & 0x00100000) == 0 and (w & 0xFFF) == 0x38:
            hits38.append((va, w))
    print("  chan+0x38 (str imm 0x38) hits in [0x40644000,0x40644C00): %d — %s"
          % (len(hits38), [(hex(a), hex(w)) for a, w in hits38][:12]))
    check(True, "chan+0x38 census enumerated (attribution to ids 0..7 remains UNKNOWN without dataflow)", "")

    print("\n== C5: unchecked index, deref-write consequence ==")
    check(app.u32(0x40644710) == 0xE5943124, "chan_id = LDR full u32 [r4,#0x124] (not LDRB)",
          "%08X" % app.u32(0x40644710))
    check(app.u32(0x40644718) == 0xE283306C and app.u32(0x4064471C) == 0xE7943103,
          "slot = [r4, (id+0x6C)*4] = obj+0x1B0+4*id", "")
    check(app.u32(0x40644724) == 0xE3530000, "only gate: slot != 0", "%08X" % app.u32(0x40644724))
    # CMP scan on the whole data path: no compare against 7..16-ish bounds.
    lo, hi = 0x406446FC, 0x406449E4
    cmp_imm = []
    for va in range(lo, hi, 4):
        w = app.u32(va)
        # CMP immediate: 1101 0101 0 ... i.e. (w & 0x0FF00000)==0x03500000
        if (w & 0x0FF00000) == 0x03500000:
            cmp_imm.append((va, arm_imm(w)))
    print("  CMP-imm on data path: %s" % [(hex(v), hex(i)) for v, i in cmp_imm])
    check(not any(7 <= i <= 0x1F0 for _, i in cmp_imm),
          "no CMP against 7..0x1F0 (no bounds compare)", "")
    check(app.u32(0x406449C8) == 0x0594C1D0 and app.u32(0x406449D4) == 0x1594C1D4,
          "callee fixed: obj[0x1D0]/obj[0x1D4] (cond loads)", "")
    check(app.u32(0x406449D0) == 0xE7940103, "arg0 = indexed value V", "%08X" % app.u32(0x406449D0))
    check(app.u32(0x4061986C) == 0xE5846064 and app.u32(0x40619870) == 0xE5845068
          and app.u32(0x40619874) == 0xE584706C,
          "handler writes peer args to V+0x64/0x68/0x6C", "")
    check(app.u32(0x40619868) == 0xE5940070, "handler loads handle from V+0x70", "%08X" % app.u32(0x40619868))
    check((0x1B0 + 4 * 8) == 0x1D0 and (0x1B0 + 4 * 9) == 0x1D4,
          "id=8/9 => V == callee word (arg0 == callee)", "")
    check((0x1F0 - 0x1B0) == 0x40, "id 0..15 in-object; id>=16 OOB", "")
    # receive never touches +0x124
    hits124 = [va for va in range(0x40022E60, 0x40023100, 4)
               if (app.u32(va) & 0xFFF) == 0x124 and (app.u32(va) & 0x0E000000) == 0x04000000]
    check(hits124 == [], "receive 0x40022E60 never reads +0x124", str(hits124))

    print("\n== N: CLI table + argv-supplier census (0x406187B8) ==")
    # table at 0x40C0DE48: {name_ptr, fn_ptr} pairs
    t0 = app.u32(0x40C0DE48); f0 = app.u32(0x40C0DE4C)
    t1 = app.u32(0x40C0DE50); f1 = app.u32(0x40C0DE54)
    t2 = app.u32(0x40C0DE58); f2 = app.u32(0x40C0DE5C)
    t3 = app.u32(0x40C0DE60); f3 = app.u32(0x40C0DE64)
    check(app.cstr(t0) == "linux" and f0 == 0x4061802C, "table[0] 'linux' -> 0x4061802C", "")
    check(app.cstr(t1) == "ipctest" and f1 == 0x406452E8, "table[1] 'ipctest' -> 0x406452E8", "")
    check(app.cstr(t2) == "btgp" and f2 == 0x40618554, "table[2] 'btgp' -> 0x40618554", "")
    check(t3 == 0 and f3 == 0x406184B0, "table[3] NULL -> 0x406184B0 (terminator)", "")
    TGT = 0x406187B8
    # (a) direct B/BL targeting TGT
    direct = callers_of(app, TGT)
    check(direct == [], "no B/BL to 0x406187B8", str(direct))
    # (b) aligned literal words holding TGT (scan whole slice)
    needle = struct.pack("<I", TGT)
    lit_hits = []
    idx = 0
    while True:
        j = app.b.find(needle, idx)
        if j < 0:
            break
        if j % 4 == 0:
            lit_hits.append(BASE + j)
        idx = j + 1
    check(lit_hits == [], "no aligned literal word == 0x406187B8", str(lit_hits))
    # (c) movw/movt pairs building TGT (low 0x87B8, high 0x4061) anywhere
    pair_hits = []
    words = struct.unpack_from("<%dI" % (len(app.b) // 4), app.b, 0)
    for i in range(len(words) - 1):
        w_lo, w_hi = words[i], words[i + 1]
        if movw_imm(w_lo) is not None and movt_imm(w_hi) is not None:
            if ((w_lo >> 12) & 0xF) == ((w_hi >> 12) & 0xF):
                if (movt_imm(w_hi) << 16 | movw_imm(w_lo)) == TGT:
                    pair_hits.append((BASE + i * 4, BASE + (i + 1) * 4))
    check(pair_hits == [], "no movw/movt pair builds 0x406187B8", str(pair_hits))
    # (d) table pointer itself is referenced (positive control that census works)
    needle2 = struct.pack("<I", 0x40C0DE48)
    ctrl = []
    j = 0
    while True:
        k = app.b.find(needle2, j)
        if k < 0:
            break
        if k % 4 == 0:
            ctrl.append(BASE + k)
        j = k + 1
    print("  positive control: literal 0x40C0DE48 hits = %s" % [hex(x) for x in ctrl])
    check(len(ctrl) >= 1, "census positive control finds CLI table references", str(ctrl))
    # (e) BL to the consumer 0x406185F0 exists? (control that B census sees BLs)
    c_cons = callers_of(app, 0x406185F0)
    print("  callers of 0x406185F0: %s" % str(c_cons))

    print("\n== summary ==")
    if fails:
        print("FAILED %d check(s): %s" % (len(fails), ", ".join(fails)))
        return 1
    print("ALL CHECKS PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
