#!/usr/bin/env python3
"""T-074 — claim C1/C3 + Linux-side hops, decoded from the ELF bytes.

Inputs (unrelocated images; nothing executed):
  libdualosipc.so.1.0.0  27b3b5b9…df7eaa   ET_DYN ARM EABI5
  systemipcd             87881f37…728a82   ET_EXEC ARM EABI5

Address model: the ELF link-time virtual addresses (== sh_addr).  For
systemipcd (ET_EXEC) those are the addresses the process uses.  For the
shared object they are image-local; the dynamic linker adds a base that is
NOT claimed here.

Every assertion below re-decodes a raw 32-bit little-endian word and checks
fields/offsets; Capstone is used only for readable output next to the word.

Exit 0 = all PASS.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import t074_common as C  # noqa: E402

fails = []


def check(ok, label, detail=""):
    print(("PASS  " if ok else "FAIL  ") + label + (" :: " + detail if detail else ""))
    if not ok:
        fails.append(label)
    return ok


def movw_imm(w):
    if (w & 0x0FF00000) != 0x03000000:
        return None
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def movt_imm(w):
    if (w & 0x0FF00000) != 0x03400000:
        return None
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def imm12(w):
    return w & 0xFFF


def is_str(w):
    """single data transfer, immediate, P=1, L=0"""
    return (w & 0x0E000000) == 0x04000000 and (w & 0x00100000) == 0


def is_ldr(w):
    return (w & 0x0E000000) == 0x04000000 and (w & 0x00100000) != 0


def is_ldrb(w):
    return is_ldr(w) and (w & 0x00400000) != 0


def rn(w):
    return (w >> 16) & 0xF


def rd(w):
    return (w >> 12) & 0xF


def bl_target(w, addr):
    if (w >> 24) & 0xF != 0xB:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return addr + 8 + (imm << 2)


# --------------------------------------------------------------------------
def c1_framing(lib):
    print("\n== C1  DualosIpc_ChannelSend: 6-word descriptor, payload, doorbell ==")
    fn = 0x5510
    check(lib.sym_at.get(fn) == "DualosIpc_ChannelSend",
          "function @0x5510 is the exported DualosIpc_ChannelSend")

    # --- magic is built by movw/movt, not stored as a pooled literal -------
    w0, w1 = lib.u32(0x5740), lib.u32(0x5744)
    check(movw_imm(w0) == 0xEF11 and movt_imm(w1) == 0xABCD,
          "0x5740/0x5744 build 0xABCDEF11 with movw/movt",
          "%08x %08x -> 0x%04X:0x%04X" % (w0, w1, movt_imm(w1), movw_imm(w0)))
    check(lib.u32(0x5748) == 0xE50B303C, "magic stored to descriptor word 0 (fp-0x3C)",
          "%08x %s" % (lib.u32(0x5748), "str r3,[fp,#-0x3c]"))
    check(not any(v == 0xABCDEF11 for _, _, _ in C.find_words(lib, [0xABCDEF11])
                  if True),
          "0xABCDEF11 appears as no literal word in the entire .so",
          "literal search over all file-backed sections")

    # --- zero-init covers exactly 6 words at fp-0x3C ----------------------
    zero = [lib.u32(va) for va in range(0x56F4, 0x5740, 4)]
    check(zero[0] == 0xE24B303C and zero.count(0xE3A02000) == 6
          and zero.count(0xE5832000) == 6 and zero.count(0xE2833004) == 6,
          "six zero stores through r3 = fp-0x3C, stride 4 (words 0..5 cleared)",
          "sub r3,fp,#0x3c ; 6x {mov r2,#0; str r2,[r3]; add r3,r3,#4}")

    # --- the five explicit field stores, mapped to word index --------------
    # word base = fp-0x3C ; explicit store offsets: 0x3C,0x38,0x34,0x30,0x28
    stores = {}
    for va in range(0x5748, 0x5778, 4):
        w = lib.u32(va)
        if is_str(w) and rn(w) == 11 and 0x28 <= imm12(w) <= 0x3C:
            stores[(0x3C - imm12(w)) // 4] = va
    check(sorted(stores) == [0, 1, 2, 3, 5],
          "explicit stores to words 0,1,2,3,5; word 4 (fp-0x2C) keeps zero",
          "words=%s" % sorted(stores))

    # word1 source = chan+0x24 loaded with LDRB
    w = lib.u32(0x5750)
    check(is_ldrb(w) and imm12(w) == 0x24 and lib.u32(0x5754) == 0xE50B3038,
          "word[1] = zero-extended byte chan[0x24] (channel id)",
          "%08x" % w)

    # word2 source = stack argument len (fp-0x48 where r2 was saved)
    check(lib.u32(0x5524) == 0xE50B2048, "arg2 (len) saved at fp-0x48",
          "%08x" % lib.u32(0x5524))
    check(lib.u32(0x5764) == 0xE51B3048 and lib.u32(0x5768) == 0xE50B3034,
          "word[2] = len argument")

    # word3 source = chan+0x50
    check(lib.u32(0x5770) == 0xE5933050 and lib.u32(0x5774) == 0xE50B3030,
          "word[3] = chan[0x50] (the peer maps this with Phy2VirtMmap)")

    # word5 source = chan+0x60 (pre-incremented sequence)
    check(lib.u32(0x575C) == 0xE5933060, "word[5] source is chan[0x60]")
    inc = lib.u32(0x56E4)  # ldr r3,[r3,#0x60] at 0x56e4 ; add r2,r3,#1 at 0x56e8
    check(inc == 0xE5933060 and lib.u32(0x56E8) == 0xE2832001
          and lib.u32(0x56F0) == 0xE5832060,
          "sequence counter chan[0x60] is post-incremented by 1",
          "%08x %08x" % (inc, lib.u32(0x56E8)))

    # --- payload memcpy into *chan[0x58] ---------------------------------
    check(lib.u32(0x56B8) == 0xE5933058 and lib.u32(0x56BC) == 0xE50B3024,
          "destination pointer loaded from chan[0x58]",
          "%08x" % lib.u32(0x56B8))
    guard = [lib.u32(a) for a in (0x56A0, 0x56A4, 0x56A8, 0x56AC)]
    check(guard[0] == 0xE51B301C and guard[1] == 0xE5932058
          and guard[2] == 0xE51B3044 and guard[3] == 0xE1520003,
          "memcpy is skipped only when chan[0x58] == buf (same-buffer case)",
          "cmp r2,r3")
    m = [lib.u32(a) for a in (0x56C0, 0x56C4, 0x56C8, 0x56CC)]
    tgt = bl_target(m[3], 0x56CC)
    check(m[0] == 0xE51B0024 and m[1] == 0xE51B1044 and m[2] == 0xE51B2048
          and lib.plt.get(tgt, ("",))[0] == "memcpy",
          "memcpy(*(chan+0x58), buf, len)",
          "dst=[fp-0x24] src=[fp-0x44] n=[fp-0x48] -> %s" % (lib.plt.get(tgt),))

    # --- doorbell: DualOsTunnelClient_Send(chan[0x20], &descriptor) ------
    check(lib.u32(0x5558) == 0xE5933020, "chan[0x20] read as tunnel handle")
    door = [lib.u32(a) for a in (0x57EC, 0x57F0, 0x57F4, 0x57F8)]
    check(door[0] == 0xE24B303C and door[1] == 0xE51B0020
          and door[2] == 0xE1A01003
          and lib.plt.get(bl_target(door[3], 0x57F8), ("",))[0] == "DualOsTunnelClient_Send",
          "doorbell = DualOsTunnelClient_Send(chan[0x20], &word0)",
          "descriptor passed by pointer, not by value")

    # --- client send copies exactly 6 words into its mailbox buffer ------
    cs = [lib.u32(a) for a in (0x3090, 0x3094, 0x309C, 0x30A0, 0x30A4)]
    check(cs[0] == 0xE51B3020 and cs[1] == 0xE28330B0 and cs[2] == 0xE51B102C
          and cs[3] == 0xE3A02018
          and lib.plt.get(bl_target(cs[4], 0x30A4), ("",))[0] == "memcpy",
          "DualOsTunnelClient_Send memcpy(obj+0xB0, desc, 0x18) = 6 words",
          "memcpy size 0x18")

    # --- semaphore wait + reply words -----------------------------------
    sem = [lib.u32(a) for a in (0x5998, 0x59A0, 0x59B4)]
    check(sem[0] == 0xE5933074 and movw_imm(sem[1]) == 0x9C40
          and lib.plt.get(bl_target(sem[2], 0x59B4), ("",))[0] == "iAMW_Os_Semaphore2GetEx",
          "reply wait on chan[0x74] with 40000 ms timeout",
          "movw r1,#0x9C40")
    rep = [lib.u32(a) for a in (0x59DC, 0x59EC, 0x5A00, 0x5A1C)]
    check(rep[0] == 0xE5D33027 and rep[1] == 0xE5932028
          and rep[2] == 0xE593202C and rep[3] == 0xE5932030,
          "reply words: flag chan[0x27] selects chan[0x28] vs chan[0x2C]; "
          "arg5 gets chan[0x30]",
          "ldrb r3,[r3,#0x27]")

    # --- summary of the frame the code builds ---------------------------
    print("  descriptor layout ([0]=magic): "
          "{0xABCDEF11, chan[0x24], len, chan[0x50], 0, ++chan[0x60]}")
    return [
        ("0..3", 0xABCDEF11, "movw/movt at 0x5740/0x5744"),
        ("4..7", "chan[0x24] u8", "ldrb at 0x5750"),
        ("8..11", "len (arg2)", "arg saved 0x5524, stored 0x5768"),
        ("12..15", "chan[0x50]", "ldr at 0x5770"),
        ("16..19", 0, "zero-init only; no store"),
        ("20..23", "chan[0x60] post-inc", "0x56E4..0x56F0, stored 0x5760"),
    ]


# --------------------------------------------------------------------------
def c3_systemipcd(sip):
    print("\n== C3  systemipcd command handler: popen argument provenance ==")
    cb = 0x10BFC
    # (a) the callback pointer is registered by DualosIpc_ChannelInit
    init = [sip.u32(a) for a in (0x110AC, 0x110B0, 0x110B4, 0x110B8, 0x110C0)]
    check(movw_imm(init[0]) == 0x0BFC and movt_imm(init[1]) == 0x0001
          and init[2] == 0xE50B3010,
          "Cmd channel descriptor carries callback 0x10BFC (desc+0x0C)",
          "%08x %08x" % (init[0], init[1]))
    check(list(init[3:4]) and sip.plt.get(
              bl_target(sip.u32(0x110C0), 0x110C0), ("",))[0] == "DualosIpc_ChannelInit",
          "DualosIpc_ChannelInit(desc) at 0x110C0")

    # (b) no shell-format helpers are imported at all
    imports = {n for n, _ in sip.plt.values()}
    forbidden = {"system", "snprintf", "sprintf", "vsnprintf", "execl", "execlp",
                 "execv", "fork", "sh"}
    check(not (imports & forbidden),
          "no system()/sprintf()/exec*() imports (so no format-string build)",
          "imports=%s" % sorted(imports))

    # (c) jump-table dispatch on msgId: {1,2,0x11,0x12} -> handler, rest default
    w = sip.u32(0x10C78)
    check(movw_imm(sip.u32(0x10C78)) == 0xFFFF
          and movt_imm(sip.u32(0x10C7C)) == 0xDDDD,
          "dispatch computes msgId - 0x22220001 (movw/movt 0xDDDDFFFF + add)",
          "%08x %08x" % (sip.u32(0x10C78), sip.u32(0x10C7C)))
    check(sip.u32(0x10C84) == 0xE3530011 and sip.u32(0x10C88) == 0x979FF103,
          "18-entry jump table via ldrls pc,[pc,r3,lsl#2]",
          "%08x %08x" % (sip.u32(0x10C84), sip.u32(0x10C88)))
    table = {0x22220001 + i: sip.u32(0x10C90 + i * 4) for i in range(18)}
    known = {k for k, v in table.items() if v == 0x10CD8}
    check(known == {0x22220001, 0x22220002, 0x22220011, 0x22220012},
          "only msgIds 0x22220001/02/11/12 reach the handler",
          "handler=0x10CD8, default=0x10FD4")
    check(all(v == 0x10FD4 for k, v in table.items() if k not in known),
          "all other msgIds go to the 'Unknow SYSTEM Ch MsgId' path")

    # (d) payload = message bytes after the 4-byte msgId, NUL-terminated
    m = [sip.u32(a) for a in (0x10CF0, 0x10CF4, 0x10CF8, 0x10CFC,
                              0x10D00, 0x10D0C)]
    check(m[0] == 0xE51B300C and m[1] == 0xE2832004,
          "source pointer = msg + 4", "%08x %08x" % (m[0], m[1]))
    check(m[2] == 0xE51B3038 and m[3] == 0xE2433004,
          "length = incoming length - 4", "%08x %08x" % (m[2], m[3]))
    check(sip.plt.get(bl_target(m[5], 0x10D0C), ("",))[0] == "memcpy",
          "memcpy(malloc'd, msg+4, len-4)")
    nul = [sip.u32(a) for a in (0x10D10, 0x10D14, 0x10D18, 0x10D1C, 0x10D24)]
    check(nul[1] == 0xE2433004 and nul[4] == 0xE5C32000,
          "explicit NUL written at buf[len-4]", "strb r2,[r3]")

    # (e) suffix appends are fixed literals, not formats
    check(movw_imm(sip.u32(0x10D6C)) == 0x1748 and movt_imm(sip.u32(0x10D70)) == 0x0001,
          "ttyS1 suffix literal 0x11748")
    check(sip.read(0x11748, 15) == b" >> /dev/ttyS1\x00",
          "0x11748 = ' >> /dev/ttyS1\\0' (15 bytes copied: ldm+ldrh+ldrb)")
    check(movw_imm(sip.u32(0x10DDC)) == 0x1758 and movt_imm(sip.u32(0x10DE0)) == 0x0001,
          "background suffix literal 0x11758")
    check(sip.read(0x11758, 3) == b" &\x00", "0x11758 = ' &\\0' (3 bytes)")
    check(sip.read(0x1175C, 2) == b"r\x00", "popen mode string 0x1175C = 'r'")

    # (f) the popen call site
    p = [sip.u32(a) for a in (0x10E08, 0x10E0C, 0x10E10, 0x10E14)]
    check(p[0] == 0xE51B0018 and movw_imm(p[1]) == 0x175C
          and movt_imm(p[2]) == 0x0001
          and sip.plt.get(bl_target(p[3], 0x10E14), ("",))[0] == "popen",
          "popen(buf, \"r\") at 0x10E14", "r0=[fp-0x18] (malloc'd payload copy)")
    check(sip.u32(0x10FF4) == 0xE51B0018
          and sip.plt.get(bl_target(sip.u32(0x10FF8), 0x10FF8), ("",))[0] == "free",
          "the same buffer is freed after popen/pclose (no other consumer)")

    # (g) reply contract
    r = [sip.u32(a) for a in (0x10DF4, 0x10DF8, 0x10DFC, 0x10E00, 0x10E04)]
    check(r[0] == 0xE59B3004 and r[1] == 0xE3A02004 and r[2] == 0xE5832000,
          "*out_len = 4 (status word) written through arg5", "%08x" % r[0])
    check(r[3] == 0xE3A03FFF, "max captured stdout = 0x3FC bytes",
          "mov r3,#0x3FC encodes as 0xE3A03FFF (0xFF ror 30)")
    check(sip.u32(0x10FA8) == 0xE51B2010 and sip.u32(0x10FAC) == 0xE3A03002
          and sip.u32(0x10FB0) == 0xE3433333,
          "reply status 0x33330002 for msgId 0x22220002 (status+output)")
    check(sip.u32(0x10FC0) == 0xE3A03001 and sip.u32(0x10FC4) == 0xE3433333,
          "reply status 0x33330001 for the other handled msgIds")
    check(sip.u32(0x10E3C) == 0xE3A03001 and sip.u32(0x10E40) == 0xE3443444,
          "reply status 0x44440001 on popen/pclose failure",
          "movt r3,#0x4444")

    # (h) length handling before malloc: (len-4)+0x20 in 32-bit arithmetic
    a = [sip.u32(x) for x in (0x10C28, 0x10C2C, 0x10C30, 0x10C3C, 0x10C40, 0x10C48)]
    check(a[0] == 0xE51B3038 and a[1] == 0xE2433004,
          "payload_len = len - 4 computed with no comparison against 4",
          "%08x %08x" % (a[0], a[1]))
    check(a[3] == 0xE51B3014 and a[4] == 0xE2833020,
          "malloc(payload_len + 0x20)  [wraps for len < 4]",
          "%08x %08x" % (a[3], a[4]))
    neg = [sip.u32(x) for x in range(0x10C34, 0x10C48, 4)]
    check(not any((w & 0x0FF00000) == 0x03500000 for w in neg),
          "no compare-with-4 guarding the subtraction (negative check)",
          "no cmp rX,#4 in 0x10C34..0x10C44")

    # (i) who calls the callback, and with which arguments (lib side)
    lib = C.Elf(C.LIB_PATH, C.LIB_SHA)
    print("\n== C3b  libdualosipc per-channel thread invokes the callback ==")
    check(lib.u32(0x4084) == 0xE5933038, "callback loaded from channel+0x38",
          "%08x" % lib.u32(0x4084))
    check(lib.u32(0x40BC) == 0xE5931064 and lib.u32(0x40C4) == 0xE5932068
          and lib.u32(0x40CC) == 0xE5933048,
          "args: r1=chan[0x64] msg ptr, r2=chan[0x68] len, r3=chan[0x48] reply buf")
    check(lib.u32(0x40D0) == 0xE24B0018 and lib.u32(0x40D4) == 0xE58D0000
          and lib.u32(0x40D8) == 0xE51B0010 and lib.u32(0x40DC) == 0xE12FFF3C,
          "fifth argument = &local length; blx ip  => 5-argument call",
          "cb(chan, msg, len, reply, &out_len)")
    check(lib.u32(0x40B0) == 0xE51B3010 and lib.u32(0x40B4) == 0xE593C038,
          "callback null-check then ldr ip,[r3,#0x38] before the call",
          "%08x" % lib.u32(0x40B4))
    # reply buffer is cleared to the channel's declared size
    check(lib.u32(0x4094) == 0xE5932048 and lib.u32(0x409C) == 0xE593304C
          and lib.plt.get(bl_target(lib.u32(0x40AC), 0x40AC), ("",))[0] == "memset",
          "reply buffer memset(chan[0x48], 0, chan[0x4C]) before the callback")

    # (j) the tunnel callbacks that feed ProcessBlockModeMsg are registered by
    # DualosIpc_ServerInit through GOT slots for the two library functions.
    got = {va: name for va, (name, _) in
           ((va, (n, None)) for va, (n, t) in lib.rel_dyn.items())}
    check(lib.rel_dyn.get(0x182A0, ("",))[0] == "DualOsIpc_ProcessBlockModeMsg"
          and lib.rel_dyn.get(0x1829C, ("",))[0] == "DualOsIpc_ProcessBlockModeReturnMsg",
          "GOT: 0x182A0=ProcessBlockModeMsg, 0x1829C=ProcessBlockModeReturnMsg",
          "%s / %s" % (lib.rel_dyn.get(0x182A0), lib.rel_dyn.get(0x1829C)))
    check(lib.u32(0x4DC4) == 0x104 and lib.u32(0x4DC8) == 0x100
          and lib.u32(0x46A8) == 0xE7943003 and lib.u32(0x46C0) == 0xE7943003,
          "ServerInit indexes the GOT with 0x104 / 0x100 to fetch both callbacks",
          "ldr r3,[r4,r3]")
    check(lib.plt.get(bl_target(lib.u32(0x46B0), 0x46B0), ("",))[0]
          == "DualOsTunnel_ReceiveBlockModeMsgCallBackRegistered",
          "registration call 0x46B0 targets ReceiveBlockModeMsgCallBackRegistered")
    check(lib.u32(0x4368) == 0xE51B2014 and lib.u32(0x436C) == 0xE5832064
          and lib.u32(0x4374) == 0xE51B2018 and lib.u32(0x4378) == 0xE5832068
          and lib.u32(0x4380) == 0xE51B201C and lib.u32(0x4384) == 0xE583206C,
          "ProcessBlockModeMsg parks msg/len/arg3 in chan+0x64/0x68/0x6C",
          "so the peer length word[2] reaches the channel callback as its length")
    return cb


# --------------------------------------------------------------------------
def main():
    lib = C.Elf(C.LIB_PATH, C.LIB_SHA)
    sip = C.Elf(C.SIP_PATH, C.SIP_SHA)
    print("libdualosipc.so.1.0.0  sha256=%s  %d bytes" % (lib.sha, len(lib.data)))
    print("systemipcd             sha256=%s  %d bytes" % (sip.sha, len(sip.data)))
    layout = c1_framing(lib)
    c3_systemipcd(sip)
    print("\n== descriptor words as built (bookkeeping) ==")
    for a, v, src in layout:
        print("  [%s] = %s   (%s)" % (a, v, src))
    print("\n== summary ==")
    if fails:
        print("FAILED %d check(s): %s" % (len(fails), ", ".join(fails)))
        return 1
    print("ALL CHECKS PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
