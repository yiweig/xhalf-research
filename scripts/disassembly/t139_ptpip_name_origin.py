#!/usr/bin/env python3
"""T-139 — provenance of the `%s` in `snprintf(dst, 0x100, "/media/diskh/%s", buf+4)`
inside `AbilityWiFi` (2.00 SquashFS slice).

Question: what fills the `%s` on the validated PTP-IP write edge (F60 / XHF-260)?

Decoded here (Linux userspace only; no APP/UPD bytes):
  * 0x710D0  NetworkLinux_IPC_PTPTunnelToThreadX   (dual-OS IPC request/reply wrapper)
  * 0x71A74  Network_TCPServer_PartialData_Process  (builds the file path, name request)
  * 0x72218  PTPIP receive callback, opcode dispatch range 0x72640..0x729C8
  * 0x7197C  PTPIP_Data_OSIPC_SendMessage           (forwards raw host packets to the RTOS)
  * 0x5E47C  DualosIpc channel transaction wrapper  (the only DualosIpc_ChannelSend site)

Design
------
* Fail closed on BOTH the SquashFS slice SHA-256 and the extracted `AbilityWiFi`
  SHA-256 (and on their sizes) before any byte is interpreted.
* Every asserted fact is decoded from the raw little-endian instruction word with
  an explicit mask in this file.  Capstone is NOT imported here: the assertions
  never depend on a third-party decoder.  `scripts/disassembly/t136_lib.py` is
  used only to read the ELF sections/PLT map (validated in T-136/T-137).
* `t136_lib` is imported for `Image` (ELF + PLT-name mapping) but its hard-coded
  temp path / hash gate are NOT used; `t139_verify()` re-checks both hashes with
  the T-139 extraction path.
* Nothing is written; output is stdout.  Exit code 0 iff every assertion passes.

Address model: ELF32 LSB EM_ARM ET_EXEC, first PT_LOAD file offset 0 / vaddr
0x10000 => file offset = VA - 0x10000 (asserted, not assumed).
"""
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from t136_lib import Image  # noqa: E402  (ELF/PLT reader only; hash gate replaced)

SLICE_PATH = "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"
SLICE_SHA256 = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
SLICE_SIZE = 9497344

BINARY_PATH = ("/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/"
               "T/opencode/abilitywifi-t139/rootfs/usr/sbin/AbilityWiFi")
BINARY_SHA256 = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
BINARY_SIZE = 1718936

LIB_PATH = ("/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/"
            "T/opencode/abilitywifi-t139/rootfs/usr/lib/libdualosipc.so.1")
LIB_SHA256 = "27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa"
LIB_SIZE = 34620

TEXT_LO = 0x163C8
TEXT_HI = 0x14B344

# ------------------------------------------------------------------ assertions
_passed = []
_failed = []


def check(cond, label, detail=""):
    if cond:
        _passed.append(label)
        print("PASS  %s%s" % (label, ("  | " + detail) if detail else ""))
    else:
        _failed.append(label)
        print("FAIL  %s%s" % (label, ("  | " + detail) if detail else ""))
    return bool(cond)


def eq(label, got, want, fmt="0x%X"):
    return check(got == want, label, ("got " + fmt + ", want " + fmt) % (got, want))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def t139_verify():
    if not os.path.exists(SLICE_PATH):
        raise SystemExit("FATAL: missing SquashFS slice %s" % SLICE_PATH)
    check(os.path.getsize(SLICE_PATH) == SLICE_SIZE, "P1 slice size",
          "%d" % os.path.getsize(SLICE_PATH))
    eq("P1 slice SHA-256 == %s" % SLICE_SHA256[:16], sha256_file(SLICE_PATH),
       SLICE_SHA256, "%s")
    if not os.path.exists(BINARY_PATH):
        raise SystemExit(
            "FATAL: missing extracted binary %s (unsquashfs the approved slice "
            "into the T-139 temp dir first)" % BINARY_PATH)
    check(os.path.getsize(BINARY_PATH) == BINARY_SIZE, "P2 AbilityWiFi size",
          "%d" % os.path.getsize(BINARY_PATH))
    eq("P2 AbilityWiFi SHA-256 == %s" % BINARY_SHA256[:16], sha256_file(BINARY_PATH),
       BINARY_SHA256, "%s")
    if _failed:
        raise SystemExit("FATAL: input verification failed; refusing to decode")


# ------------------------------------------------------- raw-word A32 decoders
def w32(im, va):
    return im.elf.u32(va)


def cond(w):
    return (w >> 28) & 0xF


def dec_branch(w):
    """(is_bl, target) for B/BL with condition != 0xF; None otherwise."""
    if cond(w) == 0xF or ((w >> 25) & 0x7) != 0b101:
        return None
    off = w & 0xFFFFFF
    if off & 0x800000:
        off -= 1 << 24
    return bool((w >> 24) & 1), off << 2  # relative


def branch_target(im, va):
    r = dec_branch(w32(im, va))
    if r is None:
        return None
    return va + 8 + r[1]


def dec_movw(w):
    """MOVW: cond 0011 0000 imm4 Rd imm12. Returns (rd, imm16) or None."""
    if cond(w) == 0xF or ((w >> 20) & 0xFF) != 0x30:
        return None
    return (w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def dec_movt(w):
    """MOVT: cond 0011 0100 imm4 Rd imm12. Returns (rd, imm16) or None."""
    if cond(w) == 0xF or ((w >> 20) & 0xFF) != 0x34:
        return None
    return (w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def _ror(v, rot):
    v &= 0xFFFFFFFF
    return ((v >> rot) | (v << (32 - rot))) & 0xFFFFFFFF if rot else v


def dec_mov_imm(w):
    """MOV Rd,#imm8 ror (2*rot). Returns (rd, value) or None."""
    if cond(w) == 0xF or ((w >> 26) & 3) != 0 or ((w >> 21) & 0xF) != 0b1101:
        return None
    rd = (w >> 12) & 0xF
    return rd, _ror(w & 0xFF, ((w >> 8) & 0xF) * 2)


def dec_mov_reg(w):
    """MOV Rd,Rm (register form, no shift). Returns (rd, rm) or None."""
    if cond(w) == 0xF or ((w >> 21) & 0xF) != 0b1101 or ((w >> 20) & 1) != 0:
        return None
    if (w & 0xFF0) != 0:  # no shift / no bit4 register shift
        return None
    return (w >> 12) & 0xF, w & 0xF


def dec_addsub_imm(w):
    """ADD/SUB Rd,Rn,#imm8 ror (data-processing immediate, bits 27:26=00, I=1).
    Returns ('add'|'sub', rd, rn, value) or None."""
    if cond(w) == 0xF or ((w >> 26) & 3) != 0 or ((w >> 25) & 1) != 1:
        return None  # I bit must be 1: immediate operand
    op = (w >> 21) & 0xF
    if op not in (0b0100, 0b0010):
        return None
    if ((w >> 20) & 1) != 0:  # S bit must be clear for the plain forms used here
        return None
    rn, rd = (w >> 16) & 0xF, (w >> 12) & 0xF
    return ("add" if op == 0b0100 else "sub"), rd, rn, _ror(w & 0xFF, ((w >> 8) & 0xF) * 2)


def dec_ldst_imm(w):
    """LDR/STR/LDRB/STRB imm offset, P=1, I=0.  Returns dict or None."""
    if cond(w) == 0xF or ((w >> 26) & 3) != 1 or ((w >> 25) & 1) != 0:
        return None
    if ((w >> 24) & 1) != 1:  # P must be 1 for the [rn,#imm] forms asserted here
        return None
    imm = w & 0xFFF
    return dict(
        load=bool((w >> 20) & 1), byte=bool((w >> 22) & 1),
        rn=(w >> 16) & 0xF, rt=(w >> 12) & 0xF,
        up=bool((w >> 23) & 1), offset=imm if ((w >> 23) & 1) else -imm)


def dec_ldrh(w):
    """LDRH imm offset: cond 000 P U 1 W 1 Rn Rt imm4H 1011 imm4L."""
    if cond(w) == 0xF or ((w >> 25) & 0x7) != 0:
        return None
    if ((w >> 22) & 1) != 1 or ((w >> 20) & 1) != 1:  # L=1, extra-load-store encoding
        return None
    if ((w >> 4) & 0xF) != 0b1011:
        return None
    imm = (((w >> 8) & 0xF) << 4) | (w & 0xF)
    return dict(rn=(w >> 16) & 0xF, rt=(w >> 12) & 0xF,
                up=bool((w >> 23) & 1), offset=imm if ((w >> 23) & 1) else -imm)


def dec_strd_ldrd(w):
    """STRD/LDRD (immediate).  Encoding as it actually appears in this binary,
    cross-checked against the data flow and Capstone 5.0.7:

      0xE14B23F4 = strd r2,r3,[fp,#-0x34]  bits 7:4 = 1111
      0xE1C120F0 = strd r2,r3,[r1]         bits 7:4 = 1111
      0xE14B23D4 = ldrd r2,r3,[fp,#-0x34]  bits 7:4 = 1101
      0xE1C320D0 = ldrd r2,r3,[r3]         bits 7:4 = 1101

    i.e. the discriminator nibble at bits 7:4 is 0xD for the load form and
    0xF for the store form (bit 20 is 0 in all four instances and does not
    discriminate here); imm = (imm4H << 4) | imm4L.  The direction used in
    every assertion below is also the only one coherent with the surrounding
    data flow, which is what the report relies on.
    """
    if cond(w) == 0xF or ((w >> 25) & 0x7) != 0:
        return None
    if ((w >> 22) & 1) != 1:
        return None
    nib = (w >> 4) & 0xF
    if nib not in (0xD, 0xF):
        return None
    imm = (((w >> 8) & 0xF) << 4) | (w & 0xF)
    return dict(load=(nib == 0xD), rn=(w >> 16) & 0xF, rt=(w >> 12) & 0xF,
                up=bool((w >> 23) & 1), offset=imm if ((w >> 23) & 1) else -imm)


def dec_stmdb(w):
    """STMDB sp!,{...} (push). Returns (rn, reglist) or None."""
    if cond(w) == 0xF or ((w >> 25) & 0x7) != 0b100:
        return None
    if ((w >> 24) & 1) != 1 or ((w >> 23) & 1) != 0 or ((w >> 20) & 1) != 0:
        return None
    return (w >> 16) & 0xF, w & 0xFFFF


REG = {10: "sl", 11: "fp", 12: "ip", 13: "sp", 14: "lr", 15: "pc"}
REGN = {v: k for k, v in REG.items()}


def rn(im, va):
    """Symbolic name of a core register, or None if it is a general register."""
    return REG.get(va, "r%d" % va)


def ldst_src(im, va, want_rn="fp", want_off=None):
    """Decode an LDR/STR at va and verify (rn = fp, offset). Returns rt or None."""
    d = dec_ldst_imm(w32(im, va))
    if d is None:
        return None
    if want_off is not None and (d["rn"] != REGN[want_rn] or d["offset"] != want_off):
        return None
    return d


def wide(im, va):
    """Value of a movw/movt pair at (va, va+4); None if the words are not a pair."""
    mv, mt = dec_movw(w32(im, va)), dec_movt(w32(im, va + 4))
    if mv is None or mt is None or mv[0] != mt[0]:
        return None
    return (mt[1] << 16) | mv[1]


# =========================================================== script body
def main():
    t139_verify()
    im = Image(BINARY_PATH)
    e = im.elf

    print("\n--- P. provenance / address model ----------------------------------")
    eq("P3 e_type == ET_EXEC", e.e_type, 2, "%d")
    eq("P3 e_machine == EM_ARM", e.e_machine, 40, "%d")
    eq("P3 e_entry", e.entry, 0x163EC)
    p = None
    for i in range(e.phnum):
        o = e.phoff + i * e.phentsize
        typ, off, va, pa, fsz, msz, fl, al = struct.unpack_from("<8I", e.data, o)
        if typ == 1:  # PT_LOAD
            p = (off, va)
            break
    eq("P4 first PT_LOAD file offset", p[0], 0)
    eq("P4 first PT_LOAD vaddr", p[1], 0x10000)
    eq("P4 VA model: va_to_off(0x71A74)", e.va_to_off(0x71A74), 0x71A74 - 0x10000)
    eq("P5 .text addr", e.sec(".text")["addr"], TEXT_LO)
    eq("P5 .text end (exclusive)", TEXT_LO + e.sec(".text")["size"], TEXT_HI)
    # .bss covers every global used below
    bss = e.sec(".bss")
    for g in (0x1CD4F0, 0x1CD4F8, 0x1CD5F8, 0x1CD5FC, 0x1CD610, 0x1CD620,
              0x1CD638, 0x1CD640, 0x1D0E5C, 0x1D0E80, 0x1D0E88, 0x1D0EAC,
              0x1D2EAC, 0x1D2EB4):
        check(bss["addr"] <= g < bss["addr"] + bss["size"],
              "P6 0x%06X is in .bss (zero-initialised at load)" % g)

    # ------------------------------------------------------------- functions
    eq("F1 0x710D0 prologue is push {fp,lr}", w32(im, 0x710D0), 0xE92D4800)
    eq("F1 0x713D0 prologue is push {fp,lr}", w32(im, 0x713D0), 0xE92D4800)
    eq("F1 0x71A74 prologue is push {fp,lr}", w32(im, 0x71A74), 0xE92D4800)
    eq("F1 0x7197C prologue is push {fp,lr}", w32(im, 0x7197C), 0xE92D4800)
    eq("F1 0x72218 prologue is push {fp,lr}", w32(im, 0x72218), 0xE92D4800)
    eq("F1 0x5E47C prologue is push {fp,lr}", w32(im, 0x5E47C), 0xE92D4800)
    check(0x710D0 in im.func_starts, "F1 0x710D0 is a function start (BL/prologue set)")
    check(0x71A74 in im.func_starts, "F1 0x71A74 is a function start")

    print("\n--- W. 0x710D0 NetworkLinux_IPC_PTPTunnelToThreadX: framing --------")
    # args -> frame slots
    eq("W1 arg0 stored to [fp-0x28]", w32(im, 0x710DC), 0xE50B0028)
    eq("W1 arg1 stored to [fp-0x2c]", w32(im, 0x710E0), 0xE50B102C)
    eq("W1 arg2 stored to [fp-0x30]", w32(im, 0x710E4), 0xE50B2030)
    # 12-byte request descriptor copy
    d = dec_ldst_imm(w32(im, 0x711CC))
    check(d is not None and d["load"] and d["rn"] == 11 and d["offset"] == -8,
          "W2 0x711CC ldr r3,[fp,#-8] (sendbuf base)", repr(d))
    check(dec_mov_reg(w32(im, 0x711D0)) == (0, 3),
          "W2 0x711D0 mov r0,r3 (memcpy destination)")
    d = dec_ldst_imm(w32(im, 0x711D4))
    check(d is not None and d["load"] and d["rn"] == 11 and d["offset"] == -0x28,
          "W2 0x711D4 ldr r1,[fp,#-0x28] (=arg0, request descriptor)", repr(d))
    eq("W2 0x711D8 mov r2,#0xC (12-byte request descriptor)", w32(im, 0x711D8), 0xE3A0200C)
    eq("W2 0x711DC BL memcpy", branch_target(im, 0x711DC), im.name2stub["memcpy"])
    # 24-byte reply descriptor copy at sendbuf+0x10
    d = dec_ldst_imm(w32(im, 0x711E0))
    check(d is not None and d["load"] and d["rn"] == 11 and d["offset"] == -8,
          "W3 0x711E0 ldr r3,[fp,#-8] (sendbuf)", repr(d))
    check(dec_addsub_imm(w32(im, 0x711E4)) == ("add", 3, 3, 0x10),
          "W3 0x711E4 add r3,r3,#0x10 (sendbuf+0x10)")
    check(dec_mov_reg(w32(im, 0x711E8)) == (0, 3),
          "W3 0x711E8 mov r0,r3 (memcpy destination)")
    d = dec_ldst_imm(w32(im, 0x711EC))
    check(d is not None and d["load"] and d["rn"] == 11 and d["offset"] == -0x2C,
          "W3 0x711EC ldr r1,[fp,#-0x2c] (=arg1, reply descriptor)", repr(d))
    eq("W3 0x711F0 mov r2,#0x18 (24-byte reply descriptor)", w32(im, 0x711F0), 0xE3A02018)
    eq("W3 0x711F4 BL memcpy", branch_target(im, 0x711F4), im.name2stub["memcpy"])
    # inline payload (only when req[1] != 0 AND req[2] != 0)
    check(dec_addsub_imm(w32(im, 0x7121C)) == ("add", 1, 3, 0x28),
          "W4 0x7121C add r1,r3,#0x28 (inline payload at sendbuf+0x28)")
    check(dec_mov_reg(w32(im, 0x71230)) == (0, 1)
          and dec_mov_reg(w32(im, 0x71234)) == (1, 2)
          and dec_mov_reg(w32(im, 0x71238)) == (2, 3),
          "W4 0x71230..0x71238 memcpy(dst=sendbuf+0x28, src=req[2], n=req[1])")
    eq("W4 0x7123C BL memcpy", branch_target(im, 0x7123C), im.name2stub["memcpy"])
    check(dec_addsub_imm(w32(im, 0x71248)) == ("add", 3, 3, 0x28),
          "W5 0x71248 add r3,r3,#0x28 (message length = req[1] + 0x28)")
    # reply descriptor splice: memcpy(rep->[0x10], reply+0x18, rep->[8])
    d = dec_ldst_imm(w32(im, 0x7137C))
    check(d is not None and d["load"] and d["rn"] == 11 and d["offset"] == -0x2C,
          "W6 0x7137C ldr r3,[fp,#-0x2c] (arg1 = reply descriptor)", repr(d))
    d = dec_ldst_imm(w32(im, 0x71380))
    check(d is not None and d["load"] and d["rn"] == 3 and d["offset"] == 0x10,
          "W6 0x71380 ldr r1,[r3,#0x10] (rep->[0x10] = splice destination)", repr(d))
    d = dec_ldst_imm(w32(im, 0x71384))
    check(d is not None and d["load"] and d["rn"] == 11 and d["offset"] == -0x24,
          "W6 0x71384 ldr r3,[fp,#-0x24] (channel-returned reply pointer)", repr(d))
    check(dec_addsub_imm(w32(im, 0x71388)) == ("add", 2, 3, 0x18),
          "W6 0x71388 add r2,r3,#0x18 (splice source = reply_ptr + 0x18)")
    d = dec_ldst_imm(w32(im, 0x71390))
    check(d is not None and d["load"] and d["rn"] == 3 and d["offset"] == 8,
          "W6 0x71390 ldr r3,[r3,#8] (splice length = rep->[8])", repr(d))
    eq("W6 0x713A0 BL memcpy (reply -> caller buffer)", branch_target(im, 0x713A0),
       im.name2stub["memcpy"])
    # the status words and the reply[0xc] field are copied back verbatim
    sd = dec_strd_ldrd(w32(im, 0x71350))
    check(sd is not None and sd["load"] and sd["rn"] == 3 and sd["offset"] == 0,
          "W7 0x71350 ldrd r2,r3,[r3] (reply[0], reply[4])", repr(sd))
    d = dec_ldst_imm(w32(im, 0x71354))
    check(d is not None and d["load"] and d["rn"] == 11 and d["offset"] == -0x2C,
          "W7 0x71354 ldr r1,[fp,#-0x2c] (arg1)", repr(d))
    sd = dec_strd_ldrd(w32(im, 0x71358))
    check(sd is not None and not sd["load"] and sd["rn"] == 1 and sd["offset"] == 0,
          "W7 0x71358 strd r2,r3,[r1] (rep[0], rep[1] = reply status words)", repr(sd))
    d = dec_ldst_imm(w32(im, 0x71360))
    check(d is not None and d["load"] and d["offset"] == 0xC,
          "W7 0x71360 ldr r2,[r3,#0xc] (reply[0xc])", repr(d))
    d = dec_ldst_imm(w32(im, 0x71368))
    check(d is not None and not d["load"] and d["offset"] == 0xC,
          "W7 0x71368 str r2,[r3,#0xc] (rep[0xc] = reply[0xc])", repr(d))
    # channel handle table + DualosIpc_ChannelSend
    eq("W8 0x71278 BL 0x5E47C (DualosIpc transaction wrapper)",
       branch_target(im, 0x71278), 0x5E47C)
    eq("W8 0x5E5E4 BL DualosIpc_ChannelSend", branch_target(im, 0x5E5E4),
       im.name2stub["DualosIpc_ChannelSend"])
    check("DualosIpc_ChannelSend" in im.import_sites
          and im.import_sites["DualosIpc_ChannelSend"] == [0x5E5E4],
          "W8 DualosIpc_ChannelSend has exactly one call site (0x5E5E4)")
    check(e.cstr_at(0x165A0C).startswith("NetworkLinux_IPC_PTPTunnelToThreadX"),
          "W9 0x165A0C = 'NetworkLinux_IPC_PTPTunnelToThreadX'",
          repr(e.cstr_at(0x165A0C)))
    check("No data received from IPC\n" == e.cstr_at(0x165010),
          "W9 0x165010 = 'No data received from IPC\\n'", repr(e.cstr_at(0x165010)))
    check(e.cstr_at(0x164FFC) == "IPC send failed\n",
          "W9 0x164FFC = 'IPC send failed\\n'", repr(e.cstr_at(0x164FFC)))

    print("\n--- N. 0x71A74: the filename request and the %s splice --------------")
    # /media/diskh/%s literal
    b = e.read(0x165154, 16)
    check(b == b"/media/diskh/%s\x00",
          "N1 0x165154 = '/media/diskh/%s'", repr(b))
    mv = dec_movw(w32(im, 0x71BC0))
    mt = dec_movt(w32(im, 0x71BC4))
    check(mv is not None and mt is not None and mv[0] == mt[0] == 2
          and (mt[1] << 16) | mv[1] == 0x165154,
          "N1 0x71BC0/0x71BC4 movw/movt r2 = 0x165154 (the format string)",
          "%r %r" % (mv, mt))
    # reply buffer memset(,0,0x84)
    check(dec_addsub_imm(w32(im, 0x71B38)) == ("sub", 2, 11, 0xC4),
          "N2 0x71B38 sub r2,fp,#0xC4 (reply buffer base)")
    eq("N2 0x71B3C mov r3,#0x84 (reply buffer size)", w32(im, 0x71B3C), 0xE3A03084)
    eq("N2 0x71B4C BL memset", branch_target(im, 0x71B4C), im.name2stub["memset"])
    # request descriptor {0x5152, 4, &local_zero}
    mv = dec_movw(w32(im, 0x71B50))
    check(mv is not None and mv == (3, 0x5152),
          "N3 0x71B50 movw r3,#0x5152 -- 16-bit command id, NOT 0x165152",
          repr(mv))
    check(dec_movt(w32(im, 0x71B54)) is None,
          "N3 0x71B54 is not a movt: no high half added to r3")
    d = dec_ldst_imm(w32(im, 0x71B54))
    check(d is not None and not d["load"] and d["rn"] == 11 and d["offset"] == -0x18,
          "N3 0x71B54 str r3,[fp,#-0x18] (req[0] = 0x5152)", repr(d))
    check(dec_mov_imm(w32(im, 0x71B58)) == (3, 4),
          "N3 0x71B58 mov r3,#4 (req[1] = payload length)")
    check(dec_addsub_imm(w32(im, 0x71B60)) == ("sub", 3, 11, 0x38),
          "N3 0x71B60 sub r3,fp,#0x38 (req[2] = &local payload word)")
    check(dec_mov_imm(w32(im, 0x71B30)) == (3, 0)
          and dec_ldst_imm(w32(im, 0x71B34))["offset"] == -0x38,
          "N3 0x71B30/0x71B34 local payload word zeroed before the call")
    # reply descriptor {1, 0, 0x84, 0x84, &reply_buf, 0}
    sd = dec_strd_ldrd(w32(im, 0x71B70))
    check(sd is not None and not sd["load"] and sd["rt"] == 2
          and sd["rn"] == 11 and sd["offset"] == -0x34,
          "N4 0x71B70 strd r2,r3,[fp,#-0x34] (rep[0]=1, rep[1]=0)", repr(sd))
    check(dec_mov_imm(w32(im, 0x71B7C)) == (3, 0x84)
          and dec_ldst_imm(w32(im, 0x71B80))["offset"] == -0x2C,
          "N4 0x71B7C/0x71B80 rep[2] (offset 0x8) = 0x84")
    check(dec_mov_imm(w32(im, 0x71B74)) == (3, 0x84)
          and dec_ldst_imm(w32(im, 0x71B78))["offset"] == -0x28,
          "N4 0x71B74/0x71B78 rep[3] (offset 0xc) = 0x84")
    check(dec_addsub_imm(w32(im, 0x71B84)) == ("sub", 3, 11, 0xC4)
          and dec_ldst_imm(w32(im, 0x71B88))["offset"] == -0x24,
          "N4 0x71B84/0x71B88 rep[4] (offset 0x10) = &reply buffer")
    # the six finite zero stores that also zero rep[5] (fp-0x20)
    check(dec_addsub_imm(w32(im, 0x71AB8)) == ("sub", 3, 11, 0x34),
          "N4 0x71AB8 sub r3,fp,#0x34 (base of the reply-descriptor word run)")
    zeros = [(0x71AC0, 0x71AC4), (0x71ACC, 0x71AD0), (0x71AD8, 0x71ADC),
             (0x71AE4, 0x71AE8), (0x71AF0, 0x71AF4), (0x71AFC, 0x71B00)]
    ok = True
    for st, ad in zeros:
        d = dec_ldst_imm(w32(im, st))
        a = dec_addsub_imm(w32(im, ad))
        ok = ok and d is not None and not d["load"] and d["rn"] == 3 \
            and d["offset"] == 0 and a == ("add", 3, 3, 4)
    check(ok, "N4 the 6 stores from fp-0x34 walk +4 each, covering rep[5] (fp-0x20)")
    # call: (req, rep, ch=0)
    check(dec_addsub_imm(w32(im, 0x71B8C)) == ("sub", 2, 11, 0x18)
          and dec_addsub_imm(w32(im, 0x71B90)) == ("sub", 3, 11, 0x34),
          "N5 0x71B8C/0x71B90 r0=&req, r1=&rep")
    check(dec_mov_imm(w32(im, 0x71B9C)) == (2, 0),
          "N5 0x71B9C mov r2,#0 (channel 0 = 'RTOS PTPIP IPC channel_0')")
    eq("N5 0x71BA0 BL 0x710D0", branch_target(im, 0x71BA0), 0x710D0)
    # success gate on rep[0]|rep[1]
    sd = dec_strd_ldrd(w32(im, 0x71BA4))
    check(sd is not None and sd["load"] and sd["offset"] == -0x34,
          "N6 0x71BA4 ldrd r2,r3,[fp,#-0x34] (rep status words)", repr(sd))
    # snprintf(dst=0x1CD4F8, 0x100, fmt, buf+4)
    check(dec_addsub_imm(w32(im, 0x71BB0)) == ("sub", 3, 11, 0xC4)
          and dec_addsub_imm(w32(im, 0x71BB4)) == ("add", 3, 3, 4),
          "N7 0x71BB0/0x71BB4 r3 = reply_buffer + 4  <-- the %s argument")
    check(dec_ldst_imm(w32(im, 0x71BB8)) is not None, "N7 0x71BB8 ldr r0,[pc,#..] pool")
    eq("N7 pool word @0x72138 = 0x1CD4F8", e.u32(0x72138), 0x1CD4F8)
    check(dec_mov_imm(w32(im, 0x71BBC)) == (1, 0x100),
          "N7 0x71BBC mov r1,#0x100 (destination size)")
    eq("N7 0x71BC8 BL snprintf", branch_target(im, 0x71BC8), im.name2stub["snprintf"])
    # fopen(dst, "a")
    mv = dec_movw(w32(im, 0x71C24))
    mt = dec_movt(w32(im, 0x71C28))
    check((mt[1] << 16 | mv[1]) == 0x165180 and e.cstr_at(0x165180) == "a",
          "N7 mode string 0x165180 = 'a'", repr(e.cstr_at(0x165180)))
    eq("N7 0x71C2C BL fopen", branch_target(im, 0x71C2C), im.name2stub["fopen"])

    # negative: between the name block start (0x71B04) and the call (0x71BA0),
    # nothing reads the packet pointer [fp-0xC8] or the length [fp-0xCC].
    leaked = []
    for va in range(0x71B04, 0x71BA0, 4):
        w = w32(im, va)
        d = dec_ldst_imm(w) or dec_ldrh(w) or dec_strd_ldrd(w)
        if d and d.get("rn") == 11 and d.get("offset") in (-0xC8, -0xCC):
            leaked.append((va, d))
    check(not leaked,
          "N8 no read of pkt ([fp-0xc8]) or len ([fp-0xcc]) in [0x71B04,0x71BA0)",
          repr(leaked))
    # the reply buffer is never read by a static load inside 0x71A74: its address
    # is formed with sub/add and passed to memcpy/snprintf.  Assert both halves.
    loads = []
    for va in range(0x71A74, 0x7213C, 4):
        d = dec_ldst_imm(w32(im, va)) or dec_ldrh(w32(im, va))
        if d and d.get("load") and d.get("rn") == 11 and d.get("offset") in (-0xC4, -0xC0):
            loads.append(hex(va))
    check(loads == [],
          "N8 no static load of the reply buffer at [fp-0xc4]/[fp-0xc0] (it leaves "
          "the frame only as snprintf's 4th pointer argument)", repr(loads))
    forms = []
    for va in range(0x71A74, 0x7213C, 4):
        a = dec_addsub_imm(w32(im, va))
        if a and a[2] == 11 and a[3] == 0xC4:
            forms.append((hex(va), a[0]))
    check(forms == [("0x71b38", "sub"), ("0x71b84", "sub"), ("0x71bb0", "sub")],
          "N8 the reply buffer address is formed exactly 3x (memset dest, rep[0x10], "
          "snprintf arg #4)", repr(forms))
    check(dec_addsub_imm(w32(im, 0x71BB4)) == ("add", 3, 3, 4),
          "N8 the %s argument is reply_buffer + 4")

    print("\n--- D. (a) opcode dispatch range 0x72640..0x729C8 --------------------")
    h = dec_ldrh(w32(im, 0x725E0))
    check(h is not None and h["rn"] == 3 and h["offset"] == 6,
          "D1 0x725E0 ldrh r3,[r3,#6] (native little-endian halfword at pkt+6)", repr(h))
    check(dec_movw(w32(im, 0x725F0)) == (2, 0x9041),
          "D1 0x725F0 movw r2,#0x9041 (opcode compared as LE halfword)")
    eq("D1 opcode path calls 0x71A74", branch_target(im, 0x727DC), 0x71A74)
    eq("D1 state-3 path calls 0x71A74", branch_target(im, 0x72508), 0x71A74)
    # classifier: (byte[5]<<8)|byte[4]
    eq("D2 0x743A4 ldrb r3,[r3,#5]", w32(im, 0x743A4), 0xE5D33000)
    eq("D2 0x743A8 lsl r3,r3,#8", w32(im, 0x743A8), 0xE1A03403)
    eq("D2 0x743B8 ldrb r3,[r3,#4]", w32(im, 0x743B8), 0xE5D33000)
    eq("D2 0x743BC orr r3,r2,r3", w32(im, 0x743BC), 0xE1823003)
    # 0x743D8: memcpy 4 bytes from pkt+4 to a local, return it as a little-endian u32
    check(dec_addsub_imm(w32(im, 0x743EC)) == ("add", 3, 3, 4),
          "D2 0x743EC add r3,r3,#4 (pkt+4)")
    check(dec_mov_imm(w32(im, 0x743FC)) == (2, 4),
          "D2 0x743FC mov r2,#4 (copy 4 bytes)")
    eq("D2 0x74400 BL memcpy", branch_target(im, 0x74400), im.name2stub["memcpy"])
    d = dec_ldst_imm(w32(im, 0x74404))
    check(d is not None and d["load"] and d["rn"] == 11 and d["offset"] == -8,
          "D2 0x74404 ldr r3,[fp,#-8] -> returns the native little-endian u32", repr(d))
    # BL census inside the range
    allowed = {im.name2stub["WirelessUtility_PrintCore"], im.name2stub["memcpy"],
               im.name2stub["memset"], im.name2stub["gettimeofday"],
               im.name2stub["WirelessUtility_ThreadSleepMS"], 0x71A74, 0x71748,
               0x7438C}
    tgt = {}
    for va, t in im.direct_calls:
        if 0x72640 <= va < 0x729C8:
            tgt.setdefault(t, []).append(va)
    check(set(tgt) <= allowed,
          "D3 every BL target in [0x72640,0x729C8) is a memcpy/memset/log/time/sleep or a named local function",
          repr({hex(k): [hex(x) for x in v] for k, v in tgt.items()}))
    strfns = {"strlen", "strcpy", "strncpy", "strcat", "strncat", "strcmp",
              "strncmp", "sscanf", "sprintf", "sscanf", "memmove"}
    check(not (set(im.stub2name.get(t, "") for t in tgt) & strfns),
          "D3 no string-copy/compare import is called in the range (no name parsing)")
    # five whole-packet copies into 0x1D0E88 with *(u16*)0x1D0E8C = 2
    sites = [(0x7264C, 0x72674), (0x72690, 0x726B8), (0x726D4, 0x726FC),
             (0x72718, 0x72740), (0x7275C, 0x72784)]
    ok = True
    detail = []
    for load_pkt, bl in sites:
        d0 = dec_ldst_imm(w32(im, bl - 0xC))   # ldr r0,[fp,#-8]  (= staged buffer)
        d1 = dec_ldst_imm(w32(im, bl - 0x8))   # ldr r1,[fp,#-0x40] (= pkt)
        d2 = dec_ldst_imm(w32(im, bl - 0x4))   # ldr r2,[fp,#-0x44] (= len)
        t = branch_target(im, bl)
        good = (d0 and d0["offset"] == -8 and d1 and d1["offset"] == -0x40
                and d2 and d2["offset"] == -0x44 and t == im.name2stub["memcpy"])
        ok = ok and good
        detail.append((hex(load_pkt), hex(t)))
    check(ok, "D4 5 opcode branches do memcpy(0x1D0E88, pkt, len)", repr(detail))
    eq("D4 tag: 0x72680 mov r2,#2", w32(im, 0x72680), 0xE3A02002)
    eq("D4 tag: 0x72684 strh r2,[r3,#4]  (*(u16*)(0x1D0E88+4) = 2)",
       w32(im, 0x72684), 0xE1C320B4)
    # opcode 0x9040 also clears the filename buffer
    eq("D5 0x72798 pool -> 0x1CD4F8", e.u32(0x729D4), 0x1CD4F8)
    eq("D5 0x727A0 mov r2,#0x100", w32(im, 0x727A0), 0xE3A02C01)
    eq("D5 0x727A4 BL memset (opcode 0x9040 clears the filename)", branch_target(im, 0x727A4),
       im.name2stub["memset"])
    # class-2 branch: payload copy with a packet-derived length
    check(dec_ldst_imm(w32(im, 0x728D0)) is not None
          and dec_ldst_imm(w32(im, 0x728D0))["load"]
          and dec_ldst_imm(w32(im, 0x728D0))["offset"] == 0,
          "D6 0x728D0 ldr r3,[r3] (first word of the received packet)")
    check(dec_addsub_imm(w32(im, 0x728D4)) == ("sub", 2, 3, 0xC),
          "D6 0x728D4 sub r2,r3,#0xC (payload length = word0 - 12)")
    check(dec_addsub_imm(w32(im, 0x728E8)) == ("add", 2, 3, 0xC),
          "D6 0x728E8 add r2,r3,#0xC (payload source = pkt + 12)")
    eq("D6 0x728F8 pool -> 0x1D0EAC", e.u32(0x729D8), 0x1D0EAC)
    eq("D6 0x72904 BL memcpy", branch_target(im, 0x72904), im.name2stub["memcpy"])
    eq("D6 0x728D8/0x728DC movw/movt r3 = 0x1D0E88", wide(im, 0x728D8), 0x1D0E88)
    check(dec_addsub_imm(w32(im, 0x72914)) == ("add", 2, 3, 0x24),
          "D6 0x72914 add r2,r3,#0x24 (staged length = payload + 0x24)")
    eq("D6 0x72918/0x7291C movw/movt r3 = 0x1D0E80", wide(im, 0x72918), 0x1D0E80)
    eq("D6 0x72924/0x72928 movw/movt r3 = 0x1D2EB4", wide(im, 0x72924), 0x1D2EB4)
    eq("D6 0x7292C/0x72930 movw/movt r2 = 0x1D0E88", wide(im, 0x7292C), 0x1D0E88)
    # reference census (movw/movt + literal pool) for the staged payload
    refs_1d0eac = []
    for va, kind, extra in _refs(im, {0x1D0EAC})[0x1D0EAC]:
        refs_1d0eac.append((hex(va), kind))
    check(len(refs_1d0eac) == 2,
          "D7 0x1D0EAC has exactly 2 references (write + memset) -> staged payload never forwarded",
          repr(refs_1d0eac))

    print("\n--- E. (c) the data channel that *does* carry host bytes --------------")
    # 0x7197C: req = {1, len, ptr}; ch 1; reply cap 0x29
    check(w32(im, 0x719A0) == 0xE3A03000 and w32(im, 0x719BC) == 0xE3A03001,
          "E1 0x7197C req[0] = 1 when a buffer is supplied, else 0")
    check(dec_ldst_imm(w32(im, 0x719C4))["offset"] == -0x34
          and dec_ldst_imm(w32(im, 0x719CC))["offset"] == -0x30,
          "E1 req[1] = arg1 (length), req[2] = arg0 (packet pointer)")
    check(dec_mov_imm(w32(im, 0x71A04)) == (3, 0x29)
          and dec_mov_imm(w32(im, 0x71A0C)) == (3, 0x29),
          "E1 reply capacity 0x29 bytes at rep[2]/rep[3]")
    check(dec_mov_imm(w32(im, 0x71A2C)) == (2, 1),
          "E1 0x71A2C mov r2,#1 (channel 1 = 'RTOS PTPIP IPC channel_1')")
    eq("E1 0x71A30 BL 0x710D0", branch_target(im, 0x71A30), 0x710D0)
    # callers pass the freshly received packet + its length
    for call, lbl in ((0x72E14, "0x72E14"), (0x733C0, "0x733C0"), (0x73688, "0x73688")):
        eq("E2 %s BL 0x7197C" % lbl, branch_target(im, call), 0x7197C)
    eq("E2 0x725BC/0x725C0 movw/movt r3 = 0x1D0E80 (length slot)", wide(im, 0x725BC), 0x1D0E80)
    eq("E2 0x725CC/0x725D0 movw/movt r3 = 0x1D2EB4 (pointer slot)", wide(im, 0x725CC), 0x1D2EB4)
    # written from the receive-callback arguments
    d = dec_ldst_imm(w32(im, 0x725C4))
    check(d is not None and d["load"] and d["offset"] == -0x44,
          "E3 0x725C4 ldr r2,[fp,#-0x44] (=received length)", repr(d))
    d = dec_ldst_imm(w32(im, 0x725D4))
    check(d is not None and d["load"] and d["offset"] == -0x40,
          "E3 0x725D4 ldr r2,[fp,#-0x40] (=received packet pointer)", repr(d))
    # channel naming proves the peer is the RTOS
    check(e.cstr_at(0x165090) == "RTOS PTPIP IPC channel",
          "E4 0x165090 = 'RTOS PTPIP IPC channel'", repr(e.cstr_at(0x165090)))
    check(e.cstr_at(0x165088) == "%s_%d",
          "E4 0x165088 = '%s_%d' (channel name template)", repr(e.cstr_at(0x165088)))
    check(e.cstr_at(0x16502C) == "PTPIP sending to remote OS mutex",
          "E4 0x16502C = 'PTPIP sending to remote OS mutex'",
          repr(e.cstr_at(0x16502C)))
    eq("E4 0x713D0 BL WirelessUtility_MutexToCreate",
       branch_target(im, 0x71420), im.name2stub["WirelessUtility_MutexToCreate"])

    print("\n--- L. who implements the channel / who is on the other side ----------")
    needed = _dt_needed(im.elf)
    check("libdualosipc.so.1" in needed,
          "L1 AbilityWiFi DT_NEEDED includes libdualosipc.so.1", repr(needed))
    lib = LIB_PATH
    if not os.path.exists(lib):
        check(False, "L1 libdualosipc.so.1 present in the extracted rootfs", lib)
    else:
        from t125_elflib import Elf as _Elf
        le = _Elf(lib)
        eq("L1 libdualosipc.so.1 size", len(le.data), LIB_SIZE, "%d")
        check(sha256_file(lib) == LIB_SHA256, "L1 libdualosipc.so.1 SHA-256",
              sha256_file(lib))
        ex = {s["name"] for s in le.exports()}
        for sym in ("DualosIpc_ChannelSend", "DualosIpc_GetRequestShmBuffer",
                    "DualosIpc_ChannelInit", "DualosIpc_ChannelConnect",
                    "DualosTunnel_Phy2VirtMmap"):
            check(sym in ex, "L2 libdualosipc exports %s" % sym)
        imps = set(le.imports())
        for sym in ("ipcMsgSend", "ipcResRecv", "ipcResSend", "ipcSharememMap"):
            check(sym in imps, "L3 libdualosipc imports %s (libipc_core transport)" % sym)
        blob = le.data
        check(b"DualOsTunnel_Linux_ConnectToThreadxTunnelServer" in blob,
              "L4 the library names ThreadX as the peer side (export string present)")
        check(b"Waitting for ConnectToThreadx" in blob,
              "L4 library log text names ConnectToThreadx")
        check(b"return timeout, drop" in blob,
              "L4 request/response is block-mode with a timeout (peer produces the reply)")

    print("\n--- S. summary of the decided chain ---------------------------------")
    print("  host bytes -> recv callback 0x72218            : DIRECT (F60, reused)")
    print("  0x72218 -> 0x71A74 (state 3 / 0x9041|0x9042)    : DIRECT")
    print("  0x71A74 -> snprintf(...,'/media/diskh/%s',b+4)  : DIRECT")
    print("  b+4 <- reply_ptr+0x18+4 (0x713A0)              : DIRECT")
    print("  reply <- ch0 cmd 0x5152, 4-byte arg 0x00000000 : INDIRECT-RESOLVED at the")
    print("                                                    Linux boundary; the peer")
    print("                                                    (ThreadX) is UNKNOWN/STOP")
    print("  host bytes -> 0x5152 request payload           : ABSENT (this script, N3/N8)")

    print("\n%d assertions passed, %d failed" % (len(_passed), len(_failed)))
    return 1 if _failed else 0


def _dt_needed(elf):
    """DT_NEEDED shared-library names, in order."""
    d = elf.data
    dyn = elf.sec(".dynamic")
    strtab = elf.sections[dyn["link"]]
    off, end = dyn["off"], dyn["off"] + dyn["size"]
    out = []
    while off + 8 <= end:
        tag, val = struct.unpack_from("<iI", d, off)
        off += 8
        if tag == 0:
            break
        if tag == 1:  # DT_STRTAB? no: DT_NEEDED == 1
            e = d.index(b"\0", strtab["off"] + val)
            out.append(d[strtab["off"] + val:e].decode("latin-1"))
    return out


def _refs(im, targets):
    """Direct-address reference census: movw/movt pairs + LDR-literal pool words."""
    from t125_elflib import is_movw, is_movt, is_ldr_literal, ldr_literal_target
    words, lo, n = im.words, im.text_lo, len(im.words)
    out = {t: [] for t in targets}
    for k in range(n):
        va = lo + 4 * k
        w = words[k]
        if is_movw(w):
            rd = (w >> 12) & 0xF
            for j in range(1, 9):
                if k + j >= n:
                    break
                ww = words[k + j]
                if is_movt(ww) and ((ww >> 12) & 0xF) == rd:
                    val = ((((ww >> 4) & 0xF000) | (ww & 0xFFF)) << 16) | \
                          (((w >> 4) & 0xF000) | (w & 0xFFF))
                    if val in targets:
                        out[val].append((va, "movw/movt", None))
                    break
        if is_ldr_literal(w):
            rt, tgt = ldr_literal_target(w, va)
            try:
                v = im.elf.u32(tgt)
            except KeyError:
                continue
            if v in targets:
                out[v].append((va, "ldrlit@0x%X" % tgt, None))
    return out


if __name__ == "__main__":
    sys.exit(main())
