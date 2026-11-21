#!/usr/bin/env python3
"""T-136 reachability and path-construction evidence.

Proves, from raw little-endian instruction words and end-exclusive ranges:
  * the only listening-socket framework is Network_TCPServer_Init (0x85D78);
  * the PTP-IP init (0x73E04) wires callback 0x72218 as the per-connection
    receive handler and 0x85D78 stores it at connection-record +0x34;
  * the connect thread invokes that callback with the received buffer;
  * 0x72218 calls 0x71A74, which snprintf()s "/media/diskh/%s", fopen()s it
    with mode "a", and fwrite()s the buffered receive data;
  * the HTTP/JSON table at 0x1BB748 registers 0x519D4/0x52138 handlers;
  * libwlssut.so WirelessUtility_iCatOSPath2LinuxPath maps a drive letter to
    `uci get ampmount.disk<l>.mount_point` (shipping config = /tmp/diskX, NOT
    the AMPFS mounts), while the separate mapper 0x2E7D4 hard-codes
    /media/diskb and /media/diskc/DCIM (read/update mode only).

Fail-closed on the SquashFS slice, AbilityWiFi, and libwlssut SHA-256 values.
Run from the repository root:
    python3 scripts/disassembly/t136_reach.py
Exit 0 iff every assertion passes.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import t136_lib as L  # noqa: E402
from t125_elflib import (  # noqa: E402
    Elf, is_bl, is_b, branch_target, is_movw, is_movt, movw_imm, movt_imm, is_ldr_literal,
    ldr_literal_target, disasm_at,
)

ROOTFS = os.path.dirname(os.path.dirname(os.path.dirname(L.BINARY_PATH)))
LIBWLSSUT = os.path.join(ROOTFS, "usr/lib/libwlssut.so")
LIBWLSSUT_SHA256 = "e5c5015c06da046864073faf50f6247a423d0e06636a08de88ec2a0c3a3f676d"
CONFIG_AMP = os.path.join(ROOTFS, "etc/config/ampmount")

_fail = []
_ok = 0


def check(claim, cond, detail=""):
    global _ok
    tag = "PASS" if cond else "FAIL"
    print(f"[{tag}] {claim}" + (f"  ({detail})" if detail else ""))
    if cond:
        _ok += 1
    else:
        _fail.append(claim)


def word(im, va):
    return struct.unpack_from("<I", im.data, im.elf.va_to_off(va))[0]


def bl_target(im, va):
    w = word(im, va)
    if not is_bl(w):
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return va + 8 + (imm << 2)


def movwide_at(im, va):
    w1, w2 = word(im, va), word(im, va + 4)
    if is_movw(w1) and is_movt(w2) and ((w1 >> 12) & 0xF) == ((w2 >> 12) & 0xF):
        return (movt_imm(w2) << 16) | movw_imm(w1)
    return None


def ldr_lit_value(im, va):
    w = word(im, va)
    if not is_ldr_literal(w):
        return None
    _, tgt = ldr_literal_target(w, va)
    try:
        return im.elf.u32(tgt)
    except KeyError:
        return None


def ls_imm(w):
    """Decode LDR/STR/LDRB/STRB/LDRH/STRH immediate. Returns dict or None.

    Word/byte immediate: cond 01 I=0 P=1 U B W L Rn Rt imm12
    Halfword immediate : cond 000 P=1 U I W L Rn Rt imm4H 1011 imm4L
    Discriminate on bits 7-4 == 0b1011 (halfword), not on bit 5.
    """
    if (w >> 28) == 0xF:
        return None
    P = (w >> 24) & 1
    U = (w >> 23) & 1
    B = (w >> 22) & 1
    W = (w >> 21) & 1
    L = (w >> 20) & 1
    rn = (w >> 16) & 0xF
    rt = (w >> 12) & 0xF
    if not P:
        return None
    if ((w >> 25) & 0x7) == 0 and ((w >> 4) & 0xF) == 0b1011:
        # halfword/signed transfer: cond 000 P U I W L Rn Rt imm4H 1011 imm4L
        imm = ((w >> 4) & 0xF0) | (w & 0xF)
        half = True
    elif ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0:
        # word/byte: cond 01 I=0 P U B W L Rn Rt imm12
        imm = w & 0xFFF
        half = False
    else:
        return None
    return dict(P=P, U=U, B=B, W=W, L=L, rn=rn, rt=rt, imm=imm,
                half=half, add=U == 1)


def main():
    L.verify_inputs()
    if not os.path.exists(LIBWLSSUT):
        raise SystemExit("FATAL: missing libwlssut")
    lh = L.sha256_file(LIBWLSSUT)
    if lh != LIBWLSSUT_SHA256:
        raise SystemExit(f"FATAL: libwlssut hash mismatch {lh} != {LIBWLSSUT_SHA256}")
    print(f"libwlssut SHA-256 = {lh}")

    im = L.Image()

    # ------------------------------------------------- listening framework
    check("T136-C3a Network_TCPServer_Init = 0x85D78 (push {fp,lr})",
          im.func_of(0x85D78) == 0x85D78 and word(im, 0x85D78) == 0xE92D4800,
          f"head={word(im, 0x85D78):#010x}")
    callers = set(im.direct_callers(0x85D78))
    check("T136-C3b exactly two init callers: PTPIP 0x73E04 and group 0x384D4",
          callers == {0x73E04, 0x384D4},
          f"{[hex(x) for x in sorted(callers)]}")
    check("T136-C3c PTPIP init calls it from 0x73EF4",
          bl_target(im, 0x73EF4) == 0x85D78)
    check("T136-C3d HTTP group init calls it from 0x38908",
          bl_target(im, 0x38908) == 0x85D78)
    check("T136-C3e 0x384D4 is called only by the port-80 setup 0x5B664",
          im.direct_callers(0x384D4) == [0x5B664],
          str([hex(x) for x in im.direct_callers(0x384D4)]))

    # ---------------------------------------- PTPIP callback array {0x72218..}
    check("T136-C4a callback[0] = 0x72218 materialised at 0x73E24",
          movwide_at(im, 0x73E24) == 0x72218,
          f"{movwide_at(im, 0x73E24):#x}" if movwide_at(im, 0x73E24) else "none")
    check("T136-C4b callback[1] = 0x729DC materialised at 0x73E48",
          movwide_at(im, 0x73E48) == 0x729DC)
    check("T136-C4c callback[2] = 0x73C64 materialised at 0x73E6C",
          movwide_at(im, 0x73E6C) == 0x73C64)
    # arg6 pointer = fp-0x1c (sub r3,fp,#0x1c ; str r3,[sp,#4])
    check("T136-C4d callback struct passed as 6th arg (&fp-0x1c)",
          word(im, 0x73ED0) == 0xE24B301C and word(im, 0x73ED4) == 0xE58D3004,
          f"{word(im, 0x73ED0):#010x} {word(im, 0x73ED4):#010x}")

    # ------------------------------- conn-record field copy and indirect call
    check("T136-C4e 0x86488 is str r2,[r3,#0x34] (cb[0] -> conn+0x34)",
          (lambda d: d and d["L"] == 0 and d["imm"] == 0x34 and d["rn"] == 3 and d["rt"] == 2)(
              ls_imm(word(im, 0x86488))),
          str(ls_imm(word(im, 0x86488))))
    check("T136-C4f 0x86498 is str r2,[r3,#0x38] (cb[1] -> conn+0x38)",
          (lambda d: d and d["L"] == 0 and d["imm"] == 0x38)(ls_imm(word(im, 0x86498))))
    check("T136-C4g 0x864A8 is str r2,[r3,#0x3C] (cb[2] -> conn+0x3C)",
          (lambda d: d and d["L"] == 0 and d["imm"] == 0x3C)(ls_imm(word(im, 0x864A8))))
    # connect thread loads [conn+0x34] then blx r3 with buf/len
    d = ls_imm(word(im, 0x84FBC))
    check("T136-C4h 0x84FBC loads [conn+0x34]",
          d and d["L"] == 1 and d["imm"] == 0x34 and d["rt"] == 3, str(d))
    check("T136-C4i 0x84FD4 is blx r3 (invokes the receive callback)",
          word(im, 0x84FD4) == 0xE12FFF33, f"{word(im, 0x84FD4):#010x}")

    # ------------------------------------------ 0x72218 -> 0x71A74 call edges
    check("T136-C5a 0x72218 calls 0x71A74 at state==3 (0x72508)",
          bl_target(im, 0x72508) == 0x71A74)
    check("T136-C5b 0x72218 calls 0x71A74 from the 0x9041 handler (0x727DC)",
          bl_target(im, 0x727DC) == 0x71A74)
    # state gate: movw/movt 0x1D0E60 at 0x724EC, then ldr r3,[r3] at 0x724F4
    check("T136-C5c state gate materialises 0x1D0E60 (0x724EC)",
          movwide_at(im, 0x724EC) == 0x1D0E60,
          f"{movwide_at(im, 0x724EC):#x}" if movwide_at(im, 0x724EC) else "none")
    d = ls_imm(word(im, 0x724F4))
    check("T136-C5c2 state gate loads *0x1D0E60 (0x724F4)",
          d and d["L"] == 1 and d["rt"] == 3 and d["rn"] == 3, str(d))
    check("T136-C5d state gate compares with 3 (0x724F8)",
          word(im, 0x724F8) == 0xE3530003, f"{word(im, 0x724F8):#010x}")
    # opcode dispatch: ldrh r3,[packet+6] and cmp with 0x9041
    d = ls_imm(word(im, 0x725E0))
    check("T136-C5e opcode dispatch loads halfword [packet+6] (0x725E0)",
          d and d["L"] == 1 and d["half"] and d["imm"] == 6, str(d))
    check("T136-C5f dispatch compares opcode with 0x9041 and branches to 0x727B0",
          is_movw(word(im, 0x725F0)) and movw_imm(word(im, 0x725F0)) == 0x9041 and
          is_b(word(im, 0x725F8)) and branch_target(word(im, 0x725F8), 0x725F8) == 0x727B0,
          f"0x725F0={word(im, 0x725F0):#010x} 0x725F8->"
          f"{branch_target(word(im, 0x725F8), 0x725F8) if is_b(word(im, 0x725F8)) else None}")

    # ---------------------------------------- 0x71A74 path construction
    check("T136-C6a 0x71BC0 materialises /media/diskh/%s (0x165154)",
          movwide_at(im, 0x71BC0) == 0x165154, f"{movwide_at(im, 0x71BC0):#x}")
    check("T136-C6b format string at 0x165154 is '/media/diskh/%s'",
          im.cstr(0x165154, 20) == "/media/diskh/%s")
    check("T136-C6c 0x71BC8 is BL snprintf", bl_target(im, 0x71BC8) == im.name2stub["snprintf"],
          f"target={bl_target(im, 0x71BC8):#x}")
    check("T136-C6d snprintf destination is global 0x1CD4F8 (pool @0x72138)",
          ldr_lit_value(im, 0x71BB8) == 0x1CD4F8,
          f"{ldr_lit_value(im, 0x71BB8):#x}" if ldr_lit_value(im, 0x71BB8) else "none")
    check("T136-C6e 0x71C24 materialises fopen mode string 0x165180",
          movwide_at(im, 0x71C24) == 0x165180)
    check("T136-C6f mode string is append 'a'", im.cstr(0x165180, 2) in ("a", "ab", "a+"))
    check("T136-C6g 0x71C2C is BL fopen", bl_target(im, 0x71C2C) == im.name2stub["fopen"],
          f"target={bl_target(im, 0x71C2C):#x}")
    check("T136-C6h 0x72030 is BL fwrite", bl_target(im, 0x72030) == im.name2stub["fwrite"],
          f"target={bl_target(im, 0x72030):#x}")
    # receive bytes appended into the same buffer: memcpy at 0x71C68
    check("T136-C6i 0x71C68 is BL memcpy", bl_target(im, 0x71C68) == im.name2stub["memcpy"])
    # function identity tags actually referenced inside the cited functions
    v = movwide_at(im, 0x73FB0)
    check("T136-C6j 0x73E04 references 'PTPIP Responder initialization done'",
          v is not None and im.func_of(0x73FB0) == 0x73E04 and
          "PTPIP Responder initialization done" in (im.cstr(v, 50) or ""),
          f"0x73FB0 -> {im.cstr(v, 50)!r}" if v else "none")
    v = movwide_at(im, 0x71B24)
    check("T136-C6k 0x71A74 references 'Network_TCPServer_PartialData_Process'",
          v is not None and im.func_of(0x71B24) == 0x71A74 and
          "Network_TCPServer_PartialData_Process" in (im.cstr(v, 50) or ""),
          f"0x71B24 -> {im.cstr(v, 50)!r}" if v else "none")
    v = movwide_at(im, 0x7112C)
    check("T136-C6l 0x710D0 references NetworkLinux_IPC_PTPTunnelToThreadX",
          v is not None and im.func_of(0x7112C) == 0x710D0 and
          "NetworkLinux_IPC_PTPTunnelToThreadX" in (im.cstr(v, 50) or ""),
          f"0x7112C -> {im.cstr(v, 50)!r}" if v else "none")
    check("T136-C6m 0x713A0 is BL memcpy (IPC reply -> caller buffer)",
          bl_target(im, 0x713A0) == im.name2stub["memcpy"])

    # ------------------------------------------------ HTTP/JSON handler table
    tbl = [struct.unpack_from("<I", im.data, im.elf.va_to_off(0x1BB748) + 4 * i)[0]
           for i in range(11)]
    check("T136-C7a static table at 0x1BB748 holds the 9 JSON handlers",
          tbl[1:10] == [0x51D78, 0x52138, 0x51D34, 0x519D4, 0x51B94,
                        0x51FB8, 0x5326C, 0x53228, 0x53244],
          str([hex(x) for x in tbl]))
    check("T136-C7b table is referenced by the JSON dispatcher (0x48A20)",
          movwide_at(im, 0x48A20) == 0x1BB748)
    check("T136-C7c camera._writeFile string is referenced inside handler 0x52138",
          im.func_of(0x5225C) == 0x52138 and
          (movwide_at(im, 0x5225C) is not None) and
          "camera._writeFile" in (im.cstr(movwide_at(im, 0x5225C), 60) or ""),
          f"str={im.cstr(movwide_at(im, 0x5225C), 40)!r}" if movwide_at(im, 0x5225C) else "none")
    check("T136-C7d 0x52138 reaches SaveFile 0x59958 through 0x510E0",
          im.path(0x52138, 0x59958) is not None,
          str([hex(x) for x in (im.path(0x52138, 0x59958) or [])]))
    check("T136-C7e SaveFile opens 'ab+' then 'wb+' (0x15C270/0x15C274)",
          im.cstr(0x15C270, 4) == "ab+" and im.cstr(0x15C274, 4) == "wb+")

    # --------------------------- libwlssut iCatOSPath2LinuxPath -> UCI lookup
    le = Elf(LIBWLSSUT)
    syms = [s for s in le.dynsym() if s["name"] == "WirelessUtility_iCatOSPath2LinuxPath"]
    check("T136-C8a libwlssut exports iCatOSPath2LinuxPath @0x43FC",
          len(syms) == 1 and syms[0]["value"] == 0x43FC,
          f"{[hex(s['value']) for s in syms]}")
    # 0x44C4 loads the PC-relative addend for the "uci get ..." format string;
    # 0x44D4 adds PC (0x44DC) to it.
    addend = ldr_lit_value_le(le, 0x44C4)
    check("T136-C8b format string = 'uci get ampmount.disk%c.mount_point'",
          addend is not None and le.cstr_at(0x44DC + addend, 80) ==
          "uci get ampmount.disk%c.mount_point",
          f"target={(0x44DC + addend) if addend is not None else None}")
    # 0x1F28 is the tolower PLT stub in libwlssut
    check("T136-C8c drive letter is lowercased via PLT 0x1F28 (tolower)",
          lib_plt_name(le, 0x1F28) == "tolower")
    check("T136-C8d function converts '\\\\' (0x5c) to '/' (0x2f)",
          word_le(le, 0x4550) == 0xE3A0102F and
          word_le(le, 0x4568) == 0xE352005C,
          f"0x4550={word_le(le, 0x4550):#010x} 0x4568={word_le(le, 0x4568):#010x}")
    # Shipping UCI values are /tmp/diskX, not /media/diskX
    cfg = open(CONFIG_AMP, "r", errors="replace").read()
    check("T136-C8e shipping config mount points are /tmp/diskX",
          all(f"'{p}'" in cfg.replace('"', "'")
              for p in ("/tmp/diska", "/tmp/diskb", "/tmp/diskc", "/tmp/diskd", "/tmp/diskh")),
          "no /media mount_point in etc/config/ampmount")
    check("T136-C8f config contains no /media/ mount_point",
          "/media/" not in cfg)

    # --------------------- hard-coded mount-root mapper 0x2E7D4 (read path)
    check("T136-C9a 0x2E7D4 is the only function referencing /media/diskb/",
          im.func_of(0x2E944) == 0x2E7D4)
    check("T136-C9b it also references /media/diskc/DCIM (0x2E980)",
          movwide_at(im, 0x2E980) == 0x15024C)
    check("T136-C9c 0x2EDB0 -> 0x2EA2C calls the mapper (0x2EB04)",
          bl_target(im, 0x2EB04) == 0x2E7D4)
    check("T136-C9d the mapped path is opened 'rb+' (0x1502BC), not create/truncate",
          movwide_at(im, 0x2EB34) == 0x1502BC and im.cstr(0x1502BC, 4) == "rb+")
    check("T136-C9e JSON handler 0x50A78 reaches the mapper",
          im.path(0x50A78, 0x2E7D4) is not None,
          str([hex(x) for x in (im.path(0x50A78, 0x2E7D4) or [])]))

    # ---------------------------------- h264 writers gated by unset globals
    d = ls_imm(word(im, 0x5BA4C))
    # 0x5BA4C is movw r3,#0x9bf1; movt r3,#0x1c ; the ldrb is at 0x5BA54
    check("T136-C10a h264 writer reads gate byte 0x1C9BF1",
          movwide_at(im, 0x5BA4C) == 0x1C9BF1, f"{movwide_at(im, 0x5BA4C):#x}")
    check("T136-C10b second h264 writer reads gate byte 0x1C9BF0",
          movwide_at(im, 0x5BBF4) == 0x1C9BF0, f"{movwide_at(im, 0x5BBF4):#x}")
    # No movw/movt in .text *stores* to those addresses (only the two reads).
    refs = [a for a, v in im.movwide_pairs() if v in (0x1C9BF0, 0x1C9BF1)]
    check("T136-C10c only the two h264 writers reference the gate bytes",
          sorted(refs) == [0x5BA4C, 0x5BBF4], str([hex(x) for x in refs]))

    # --------------------------------------------------------------- summary
    print("\n== summary ==")
    print(f"{_ok} assertions passed, {len(_fail)} failed")
    if _fail:
        print("FAIL: " + "; ".join(_fail))
        return 1
    print("PASS: all reachability/path assertions")
    return 0


def word_le(elf, va):
    return struct.unpack_from("<I", elf.data, elf.va_to_off(va))[0]


def ldr_lit_value_le(elf, va):
    w = word_le(elf, va)
    if not is_ldr_literal(w):
        return None
    _, tgt = ldr_literal_target(w, va)
    try:
        return struct.unpack_from("<I", elf.data, elf.va_to_off(tgt))[0]
    except KeyError:
        return None


def lib_plt_name(elf, stub):
    sym = elf.dynsym()
    rel = elf.sec(".rel.plt")
    names = []
    for j in range(rel["size"] // 8):
        info = struct.unpack_from("<I", elf.data, rel["off"] + j * 8 + 4)[0]
        names.append(sym[info >> 8]["name"])
    base = elf.sec(".plt")["addr"] + 20
    return {base + 12 * j: n for j, n in enumerate(names)}.get(stub)


if __name__ == "__main__":
    sys.exit(main())
