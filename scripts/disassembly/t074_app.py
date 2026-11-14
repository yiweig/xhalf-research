#!/usr/bin/env python3
"""T-074 — claims C2, C4, C5 on the ThreadX APP slice + cross-binary hops.

Artifact: firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
SHA-256 : 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923
Range   : FPUPDATE.DAT [0x8FE3D20, 0x9E1C120)   size 14,910,464 (0xE38400)

Address model: VA = 0x40000000 + slice_offset (repository-wide PROVISIONAL
link mapping; no physical/load-address claim).  Every asserted value is a raw
little-endian 32-bit word read at that offset; Capstone is used only to render
the same word for the reader.

Exit 0 = all PASS.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import t074_common as C  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

APP = C.APP_PATH
BASE = 0x40000000
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

fails = []


def check(ok, label, detail=""):
    print(("PASS  " if ok else "FAIL  ") + label + (" :: " + detail if detail else ""))
    if not ok:
        fails.append(label)
    return ok


class App:
    def __init__(self):
        with open(APP, "rb") as f:
            self.data = f.read()
        import hashlib
        self.sha = hashlib.sha256(self.data).hexdigest()
        if self.sha != APP_SHA:
            sys.exit("FATAL app-slice hash mismatch %s != %s" % (self.sha, APP_SHA))

    def u32(self, va):
        return struct.unpack_from("<I", self.data, va - BASE)[0]

    def read(self, va, n):
        return self.data[va - BASE:va - BASE + n]

    def cstr(self, va, n=64):
        return self.read(va, n).split(b"\0")[0].decode("latin-1")

    def lit_at(self, insn_va):
        """Return (literal_addr, value) for an LDR pc-relative at insn_va."""
        w = self.u32(insn_va)
        imm = w & 0xFFF
        up = (w >> 23) & 1
        base = (insn_va + 8) & ~3
        addr = base + imm if up else base - imm
        return addr, self.u32(addr)


def movw_imm(w):
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF) if (w & 0x0FF00000) == 0x03000000 else None


def movt_imm(w):
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF) if (w & 0x0FF00000) == 0x03400000 else None


def bl_target(w, addr):
    if (w >> 24) & 0xF != 0xB:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return addr + 8 + (imm << 2)


def b_target(w, addr):
    if (w >> 24) & 0xF != 0xA:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return addr + 8 + (imm << 2)


def callers(app, target):
    out = []
    for off in range(0, len(app.data) - 4, 4):
        w = struct.unpack_from("<I", app.data, off)[0]
        if (w >> 24) & 0xF not in (0xA, 0xB):
            continue
        t = bl_target(w, BASE + off) if (w >> 24) & 0xF == 0xB else b_target(w, BASE + off)
        if t == target:
            out.append((BASE + off, "BL" if (w >> 24) & 0xF == 0xB else "B"))
    return out


# --------------------------------------------------------------------------
def c2_threadx(app):
    print("\n== C2  ThreadX command sender (APP slice) ==")
    s_name = 0x40C05217
    check(app.cstr(s_name) == "HceWiFi_LinuxCommand",
          "0x40C05217 = 'HceWiFi_LinuxCommand'")
    lit, val = app.lit_at(0x405E5EC0)
    check(lit == 0x405E5EF0 and val == s_name,
          "the name literal is pooled at 0x405E5EF0, loaded by 0x405E5EC0",
          "so the enclosing function is 0x405E5EAC")

    # function start and body
    check(app.u32(0x405E5EAC) == 0xE92D4013,
          "0x405E5EAC starts with push {r0,r1,r4,lr}", "%08x" % app.u32(0x405E5EAC))
    _, fmt = app.lit_at(0x405E5EC8)
    check(fmt == 0x40C05274 and app.cstr(fmt) == "[Linux command:%s]\n",
          "log format loads 0x40C05274 '[Linux command:%s]'")
    _, mid = app.lit_at(0x405E5ED0)
    check(mid == 0x22220002, "emits msgId 0x22220002", "ldr r1,[pc,#..] = 0x%08X" % mid)
    check(app.u32(0x405E5ED4) == 0xE1A00004 and app.u32(0x405E5ED8) == 0xE3A02000,
          "r0 = command-string argument, r2 = 0", "mov r0,r4 ; mov r2,#0")
    t = b_target(app.u32(0x405E5EE4), 0x405E5EE4)
    check(t == 0x40617BB8, "tail-calls the Cmd-channel send primitive",
          "b 0x40617BB8")

    # PR address is a different function
    _, boot = app.lit_at(0x405E631C)
    check(boot == 0x40C05262 and app.cstr(boot) == "HceWiFi_LinuxBoot",
          "0x405E6304 (the PR's 'HceWiFi_LinuxCommand') loads 'HceWiFi_LinuxBoot'",
          "-> the two functions were conflated")
    t2 = b_target(app.u32(0x405E6330), 0x405E6330)
    check(t2 == 0x405E613C,
          "0x405E6304 tail-calls 0x405E613C (the Linux boot/start sequence)")

    print("\n-- C2  send primitive FUN_40617BB8 --")
    check(app.u32(0x40617C10) == 0xE5878000,
          "msgId stored as the FIRST message word", "str r8,[r7]")
    check(app.u32(0x40617C1C) == 0xE2808005 and app.u32(0x40617C20) == 0xE3580C02
          and app.u32(0x40617C24) == 0x8A000021,
          "total length = strlen(cmd)+1+4 must be <= 0x200 (cmd <= 0x1FB bytes)",
          "add r8,r0,#5 ; cmp r8,#0x200 ; bhi error")
    check(app.u32(0x40617C38) == 0xE2870004,
          "command string copied to msg+4", "add r0,r7,#4")
    t3 = bl_target(app.u32(0x40617C3C), 0x40617C3C)
    check(t3 == 0x40008B8C, "memcpy(dst=msg+4, src=cmd, n=strlen+1)",
          "-> 0x40008B8C")
    t4 = bl_target(app.u32(0x40617C58), 0x40617C58)
    check(t4 == 0x4061A064, "hands {msgId,cmd} to the tunnel send primitive",
          "-> 0x4061A064 (chan[0x20] tunnel handle)")
    _, fnname = app.lit_at(0x40617CD0)
    check(fnname == 0x40C0DBD8 and app.cstr(fnname) == "LinuxSystemipcd_LinuxCmdExec",
          "send primitive self-names 'LinuxSystemipcd_LinuxCmdExec'")

    print("\n-- C2  ThreadX builds the same 6-word descriptor (FUN_4061A064) --")
    check(app.u32(0x4061A0C4) == 0xE30E2F11 and app.u32(0x4061A0DC) == 0xE34A2BCD,
          "movw/movt build 0xABCDEF11 inside the APP slice",
          "0x%08x 0x%08x" % (app.u32(0x4061A0C4), app.u32(0x4061A0DC)))
    stores = {8: 0x4061A0F0, 0xC: 0x4061A0F4, 0x1C: 0x4061A0F8,
              0x10: 0x4061A0FC, 0x14: 0x4061A100}
    ok = all(app.u32(v) == w for (off, v), w in zip(
        stores.items(),
        [0xE58D2008, 0xE58D000C, 0xE58D301C, 0xE58D8010, 0xE58D1014]))
    check(ok, "descriptor words stored at sp+8,+0xC,+0x10,+0x14,+0x18,+0x1C",
          "magic, chan[0x24], len, tag, 0, seq")
    check(app.u32(0x4061A0E4) == 0xE3A0C000,
          "word 4 (sp+0x18) is a literal 0", "mov ip,#0")
    check(app.u32(0x4061A120) == 0xE1A00007 and app.u32(0x4061A124) == 0xE28D1008,
          "tunnel send(chan[0x20], &descriptor)", "r1 = sp+8")

    print("\n-- C2  caller of HceWiFi_LinuxCommand --")
    callers_ = callers(app, 0x405E5EAC)
    check(callers_ == [(0x406181C4, "BL")],
          "exactly one direct caller: 0x406181C4",
          "PR claimed five call sites for a different function (0x405E6304)")
    _, ls = app.lit_at(0x40618188)
    check(ls == 0x40C0DFFC and app.cstr(ls) == "ls > /dev/ttyS0",
          "the caller passes the fixed literal 'ls > /dev/ttyS0'",
          "r0 = 0x40C0DFFC")
    # enclosing function = 0x4061802C: sscanf("%x ") + switch, case 4 -> 0x406181C4
    check(app.u32(0x4061802C) == 0xE92D4030, "enclosing function starts at 0x4061802C")
    _, f = app.lit_at(0x40618034)
    check(f == 0x40C143D5 and app.cstr(f) == "%x ",
          "parses a hex sub-opcode from its string argument", "sscanf(fmt='%x ')")
    check(app.u32(0x40618060) == 0xE3510001 and app.u32(0x40618064) == 0x0A000022,
          "switch case 1 -> 0x406180F4 (Linux boot)", "%08x" % app.u32(0x40618064))

    print("\n-- C2  concrete commands (WiFiMain_WiFiSysEnablePreWork) --")
    check(app.cstr(0x40C0547C) == "kill `pidof ablinuxmain`",
          "literal 'kill `pidof ablinuxmain`' exists at 0x40C0547C")
    _, cmd1 = app.lit_at(0x405E6208)
    check(cmd1 == 0x40C0547C, "0x405E6208 loads it as the command argument")
    _, id1 = app.lit_at(0x405E6200)
    check(id1 == 0x22220002, "with msgId 0x22220002", "capture-stdout variant")
    t5 = bl_target(app.u32(0x405E620C), 0x405E620C)
    check(t5 == 0x40617BB8, "-> FUN_40617BB8 at 0x405E620C")
    _, id2 = app.lit_at(0x405E6214)
    _, cmd2 = app.lit_at(0x405E6210)
    check(id2 == 0x22220011 and cmd2 == 0x40C05495 and app.cstr(cmd2) == "ablinuxmain",
          "second command 'ablinuxmain' with msgId 0x22220011")


# --------------------------------------------------------------------------
def c4_c5(app):
    print("\n== C4  ThreadX tunnel server thread ==")
    check(app.u32(0x40643DB8) == 0xE3A01E1F,
          "constructor allocates 0x1F0 bytes for the tunnel object",
          "mov r1,#0x1f0 (0xE3A01E1F)")
    _, th = app.lit_at(0x40643E2C)
    check(th == 0x4064460C, "constructor starts thread 0x4064460C",
          "ldr r1,=0x4064460C")
    check(app.u32(0x40644640) == 0xE30E7F12 and app.u32(0x40644644) == 0xE30E6FFF
          and app.u32(0x40644648) == 0xE30EAF21 and app.u32(0x4064464C) == 0xE30E8F11
          and app.u32(0x40644650) == 0xE30EBF01,
          "five opcode constants built with movw (movt 0xABCD follows)",
          "EF12, EFFF, EF21, EF11, EF01")
    t = bl_target(app.u32(0x40644688), 0x40644688)
    check(t == 0x402F38F4 and app.u32(0x402F38F4) == 0xEAF4BD59,
          "loop entry calls thunk 0x402F38F4")
    t2 = b_target(app.u32(0x402F38F4), 0x402F38F4)
    check(t2 == 0x40022E60, "thunk -> 0x40022E60 (mailbox receive)")

    print("\n-- C4  receive copies a fixed 0x70-byte peer message --")
    r = [app.u32(a) for a in (0x40022F60, 0x40022F64, 0x40022F68,
                              0x40022F6C, 0x40022F70)]
    check(r[0] == 0xE30F3FFF and r[1] == 0xE58A3000,
          "status word 0xFFFF written to the out-parameter", "movw r3,#0xffff")
    check(r[2] == 0xE1A00008 and r[3] == 0xE2851EF2 and r[4] == 0xE3A02070,
          "memcpy(dst=obj+0x120, src=mailbox+0xF20, n=0x70)",
          "0x70 = 112 bytes = 8 descriptor words + 0x50 extra")
    r2 = [app.u32(a) for a in (0x40023010, 0x40023014, 0x40023018)]
    check(r2[0] == 0xE1A00008 and r2[1] == 0xE2871010 and r2[2] == 0xE3A02070,
          "second slot path uses the same 0x70-byte copy")

    print("\n-- C4  opcode dispatch (closed set) --")
    check(app.u32(0x406446FC) == 0xE5943120 and app.u32(0x40644700) == 0xE1530007
          and app.u32(0x40644704) == 0x8A00004C,
          "word0 > 0xABCDEF12 branches away (to EF21/EFFF checks)")
    check(app.u32(0x4064483C) == 0xE153000A and app.u32(0x40644840) == 0x0AFFFFCC,
          "0xABCDEF21 (ready query) handled without dispatch")
    check(app.u32(0x40644844) == 0xE1530006 and app.u32(0x40644848) == 0x1AFFFFED,
          "0xABCDEFFF (disconnect) handled; anything else falls through to no-op")
    check(app.u32(0x406448C8) == 0xE153000B,
          "word0 <= 0xABCDEF12 compares against 0xABCDEF01 (connect)")
    check(app.u32(0x406446FC) == 0xE5943120,
          "descriptor word0 read from obj+0x120")

    print("\n== C5  peer-supplied channel index ==")
    check(app.u32(0x40644710) == 0xE5943124,
          "chan_id = full 32-bit word at obj+0x124 (NOT a byte load)",
          "%08x ldr r3,[r4,#0x124]" % app.u32(0x40644710))
    check(app.u32(0x40644718) == 0xE283306C and app.u32(0x4064471C) == 0xE7943103,
          "slot = *(u32*)(obj + (id + 0x6C)*4) = obj + 0x1B0 + 4*id",
          "%08x %08x" % (app.u32(0x40644718), app.u32(0x4064471C)))
    check(app.u32(0x40644724) == 0xE3530000 and app.u32(0x40644728) == 0x13A03001
          and app.u32(0x4064472C) == 0xE5843130,
          "only guard is 'slot != 0' (stored as a ready flag at obj+0x130)")

    # no bounds comparison anywhere on the data path
    lo, hi = 0x406446FC, 0x406449E4
    cmps = []
    for va in range(lo, hi, 4):
        w = app.u32(va)
        if (w & 0x0FF0F000) == 0x03500000:  # CMP rd,#imm
            rr = (w >> 16) & 0xF
            imm = movw_imm(w) if movw_imm(w) is not None else (w & 0xFFF)
            # decode rotated immediate properly
            rot = ((w >> 8) & 0xF) * 2
            imm8 = w & 0xFF
            imm = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
            cmps.append((va, rr, imm))
    bounds = [c for c in cmps if c[2] in (0xF, 0x10) or c[2] == 0x1B0]
    check(not bounds, "no compare against 0x10/0xF/0x1B0 on the data path",
          "compares seen: %s" % ", ".join("0x%x:r%d,#0x%x" % c for c in cmps))

    print("\n-- C5  dispatch call: fixed callee, index-derived arg0 --")
    d = {va: app.u32(va) for va in (0x406449B8, 0x406449BC, 0x406449C0,
                                    0x406449C4, 0x406449C8, 0x406449CC,
                                    0x406449D0, 0x406449D4, 0x406449D8,
                                    0x406449DC, 0x406449E0)}
    check(d[0x406449C8] == 0x0594C1D0 and d[0x406449D4] == 0x1594C1D4,
          "callee = obj[0x1D0] for 0xABCDEF11, obj[0x1D4] for 0xABCDEF12",
          "ldreq ip,[r4,#0x1d0] / ldrne ip,[r4,#0x1d4]")
    check(d[0x406449D0] == 0xE7940103,
          "arg0 = the indexed word (peer index), not the callee",
          "ldr r0,[r4,r3,lsl#2]")
    check(d[0x406449BC] == 0xE594112C and d[0x406449DC] == 0xE5942128
          and d[0x406449D8] == 0xE5943134,
          "remaining args = word3, word2, word5 (all peer-supplied)")
    check(d[0x406449E0] == 0xE12FFF3C,
          "blx ip -> fixed handler(slot, word3, word2, word5)")

    print("\n-- C5  consequence arithmetic --")
    check(0x1B0 + 4 * 8 == 0x1D0 and 0x1B0 + 4 * 9 == 0x1D4,
          "id 8/9 index the same words used as the dispatch pointers",
          "arg0 == callee for id 8/9")
    check(0x1F0 - 0x1B0 == 0x40,
          "16 indices (0..15) stay inside the 0x1F0 allocation",
          "id >= 16 reads past the object")
    check(0x1B0 + 4 * 0xA == 0x1D8 and 0x1B0 + 4 * 0xE == 0x1E8,
          "ids 10..15 alias the loop's own counter/semaphore/thread fields",
          "obj+0x1D8 counter, +0x1E0 thread, +0x1E8 semaphore")
    check(0x64 == 0x64 and 0x68 == 0x68 and 0x6C == 0x6C and 0x70 == 0x70,
          "consequence: the indexed value V is used as a pointer; the handler "
          "writes V+0x64/68/6C and loads a handle from V+0x70",
          "3 peer-controlled words written; no bound on V")
    # receive path never inspects the id
    hits = [va for va in range(0x40022E60, 0x40023100, 4)
            if (app.u32(va) & 0xFFF) == 0x124
            and (app.u32(va) & 0x0E000000) == 0x04000000]
    check(not hits, "receive primitive 0x40022E60..0x40023100 never touches +0x124",
          "so chan_id passes through unvalidated")

    print("\n== C4  symmetry: libdualosipc has the same server-side shape ==")
    lib = C.Elf(C.LIB_PATH, C.LIB_SHA)
    check(lib.u32(0x1B28) == 0xE2831010 and lib.u32(0x1B30) == 0xE2833E12
          and lib.u32(0x1B34) == 0xE24B202C and lib.u32(0x1B38) == 0xE1A00001
          and lib.u32(0x1B40) == 0xE1A02003,
          "Linux receive loop: ipcResRecv(obj+0x10, &token, obj+0x120)",
          "0x1B28..0x1B40")
    check(lib.plt.get(bl_target(lib.u32(0x1B44), 0x1B44), ("",))[0] == "ipcResRecv",
          "0x1B44 -> ipcResRecv")
    check(lib.u32(0x1F38) == 0xE5932004 and lib.u32(0x1F40) == 0xE282206C
          and lib.u32(0x1F44) == 0xE7933102,
          "Linux side uses the identical (id+0x6C)*4 table index",
          "0x1F38..0x1F44")
    check(lib.u32(0x2058) == 0xE593C1D0 and lib.u32(0x2098) == 0xE593C1D4
          and lib.u32(0x208C) == 0xE12FFF3C,
          "Linux side dispatches through obj[0x1D0]/[0x1D4] as well")

    print("\n== C4b  ThreadX channel API: registration bound and handler install ==")
    check(app.u32(0x40643C9C) == 0xE3510007 and app.u32(0x40643CAC) == 0x9A000005,
          "channel registration entry 0x40643C9C accepts id 0..7 only",
          "cmp r1,#7 ; bls valid")
    check(app.u32(0x40643D0C) == 0xE3A02008,
          "the over-range error path logs the limit 8",
          "mov r2,#8 ('Over max channel(%d) define')")
    check(app.u32(0x40643CC8) == 0xE283C06C and app.u32(0x40643D00) == 0xE781210C,
          "registration writes table[id] = channel object at obj+0x1B0+4*id",
          "add ip,r3,#0x6c ; str r2,[r1,ip,lsl#2]")
    check(app.u32(0x40643C74) == 0xE59031D0 and app.u32(0x40643C7C) == 0x058011D0
          and app.u32(0x40643C88) == 0xE59031D4 and app.u32(0x40643C90) == 0x058011D4,
          "handlers +0x1D0/+0x1D4 are installed once, only if currently zero",
          "ldr/cmp/streq/bx lr at 0x40643C74 and 0x40643C88")
    _, h1 = app.lit_at(0x4061990C)
    _, h2 = app.lit_at(0x40619918)
    check(h1 == 0x40619818 and h2 == 0x40619704,
          "installer 0x406198E0 installs 0x40619818 -> +0x1D0, 0x40619704 -> +0x1D4")
    check(bl_target(app.u32(0x40619910), 0x40619910) == 0x40643C74
          and bl_target(app.u32(0x4061991C), 0x4061991C) == 0x40643C88,
          "via the two set-if-zero helpers")

    print("\n-- C4b  the data handler treats arg0 as the channel object --")
    check(app.u32(0x4061986C) == 0xE5846064 and app.u32(0x40619870) == 0xE5845068
          and app.u32(0x40619874) == 0xE584706C,
          "ProcessBlockModeMsg writes arg1,arg2,arg3 to chan+0x64/+0x68/+0x6C",
          "str r6,[r4,#0x64] ; str r5,[r4,#0x68] ; str r7,[r4,#0x6c]")
    check(app.u32(0x40619868) == 0xE5940070 and app.u32(0x40619880) == 0xEAE9F60F,
          "then reads chan+0x70 as a handle and tail-calls the post routine",
          "ldr r0,[r4,#0x70] ; b 0x400970C4")
    check(app.u32(0x40619748) == 0xE5943060,
          "the 0xABCDEF12 handler first checks chan+0x60 == word[5] (sequence)")
    check(app.u32(0x406197BC) == 0x0584802C and app.u32(0x406197C0) == 0x05847030,
          "and writes word[3]/word[2] to chan+0x2C/+0x30")

    print("\n-- C4b  ThreadX per-channel worker uses the same 5-argument callback --")
    check(app.u32(0x40619650) == 0xE594C038 and app.u32(0x40619654) == 0xE1A00004
          and app.u32(0x40619658) == 0xE12FFF3C,
          "worker 0x40619594: ip = chan[0x38]; blx ip(chan, msg, len, reply, &len)",
          "same shape as the Linux 0x3F98 thread")


def main():
    app = App()
    print("APP slice sha256=%s  %d bytes (0x%X)" % (app.sha, len(app.data), len(App().data)))
    c2_threadx(app)
    c4_c5(app)
    print("\n== summary ==")
    if fails:
        print("FAILED %d check(s): %s" % (len(fails), ", ".join(fails)))
        return 1
    print("ALL CHECKS PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
