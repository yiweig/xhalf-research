#!/usr/bin/env python3
"""T-147: independent send-path reconstruction for T146-C5/C6/C7/C8 + corrections.

Own ELF32/PLT resolver (12-byte entries at 0x15990, verified against .rel.plt
GOT slots), own raw-mask BL scanner (all condition codes + BLX-imm) and own
STRB/STRH census (raw mask, cross-checked against Capstone 5.0.7). Re-derives:
  * DualosIpc_ChannelSend: sole direct-BL call at 0x5E5E4 inside 0x5E47C,
    exactly five BL callers of 0x5E47C; imported by AbilityWiFi and
    usr/local/bin/test_libdualosipc only;
  * STRB census over the ten send-path functions (with a whole-.text positive
    control proving the mask fires) -- expects exactly one STRB total, at
    0x5DAC8 (stack-flag zero in 0x5DAB8), NOT zero as T-146-C6.7 states;
  * WiFiMain command census over all 404 BL sites to 0x5CE50: no word0 with
    byte-1 in {0x20,0xFF}, no word0 in {0x20,0xFF}; endpoints 0xD23D;
  * PTP-IP header shape 0xC + 0x18 @ +0x10 + payload @ +0x28 inside 0x710D0;
  * corrections: memcpy @0x5E5B8, memset @0x5E5A8 (PLT identities),
    handle 0x1CD44C stored by 0x70558 @0x70614, monitor handle 0x1C9C54 by
    0x5D668 @0x5D6BC.

Fail-closed on the AbilityWiFi SHA-256. Address model: file offset = VA -
0x10000 (PT_LOAD0 vaddr 0x10000, first segment, end-exclusive ranges).
"""
import collections
import hashlib
import struct
import sys

AW = ("/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/"
      "pcproc-t147/rootfs/usr/sbin/AbilityWiFi")
AW_SHA256 = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
SITES = [0x5C770, 0x5D044, 0x5D9BC, 0x7054C, 0x71278]
TEN = [0x5C720, 0x5CE50, 0x5D8D0, 0x7050C, 0x710D0, 0x5E47C,
       0x5C0D0, 0x5DAB8, 0x70660, 0x71A74]

FAILS = []


def check(label, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + label + (" | " + detail if detail else ""))
    if not cond:
        FAILS.append(label)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    check("AbilityWiFi SHA-256", sha256(AW) == AW_SHA256)
    d = open(AW, "rb").read()
    va = lambda off: off + 0x10000
    W = lambda a: struct.unpack_from("<I", d, a - 0x10000)[0]

    # --- own PLT resolution for DualosIpc_ChannelSend (rel idx 33) ---
    stub = 0x15990 + 33 * 12
    check("PLT stub 0x15B1C", stub == 0x15B1C)
    w1, w2, w3 = W(stub), W(stub + 4), W(stub + 8)
    # GOT = stub+8 + A + B + C (A=0x100000, B=0xA2000, C=ldr pc immediate)
    got = stub + 8 + 0x100000 + 0xA2000 + (w3 & 0xFFF)
    check("stub GOT == rel.plt slot 0x1B8810", got == 0x1B8810, hex(got))
    r_off, r_info = struct.unpack_from("<II", d, 0x529C + 33 * 8)
    check("rel[33] slot matches", r_off == got == 0x1B8810 and r_info >> 8 == 66)

    # --- raw-mask BL/BLX scanner over .text (all conds) ---
    t0, t1 = 0x163C8, 0x14B344
    text = d[t0 - 0x10000:t1 - 0x10000]
    sends = []
    for i in range(0, len(text) - 3, 4):
        w = struct.unpack_from("<I", text, i)[0]
        if ((w >> 25) & 7) != 5:
            continue
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        if (w >> 28) == 0xF:  # BLX immediate
            tgt = t0 + i + 8 + (imm << 2) + (((w >> 24) & 1) << 1)
        else:
            tgt = t0 + i + 8 + (imm << 2)
        if tgt == stub:
            sends.append(t0 + i)
    check("exactly one DualosIpc_ChannelSend call site",
          sends == [0x5E5E4], str([hex(s) for s in sends]))
    check("call word is 0xEBFEDD4C", W(0x5E5E4) == 0xEBFEDD4C, hex(W(0x5E5E4)))
    check("wrapper entry 0x5E47C is push {fp,lr}", W(0x5E47C) == 0xE92D4800)

    callers = []
    for i in range(0, len(text) - 3, 4):
        w = struct.unpack_from("<I", text, i)[0]
        if ((w >> 25) & 7) == 5 and (w >> 28) != 0xF:
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            if t0 + i + 8 + (imm << 2) == 0x5E47C:
                callers.append(t0 + i)
    check("exactly five BL callers of 0x5E47C", callers == SITES,
          str([hex(c) for c in callers]))

    # --- corrections: PLT identities at 0x5E5A8 / 0x5E5B8 ---
    def plt_name(stub_va):
        i = (stub_va - 0x15990) // 12
        _, info = struct.unpack_from("<II", d, 0x529C + i * 8)
        name, = struct.unpack_from("<I", d, 0xD48 + (info >> 8) * 16)
        end = d.find(b"\x00", 0x2DB8 + name)
        return d[0x2DB8 + name:end].decode()

    check("0x5E5A8 BLs memset", plt_name(0x15D44) == "memset")
    check("0x5E5B8 BLs memcpy", plt_name(0x15C3C) == "memcpy")
    # handle stores (raw words): 0x70558 -> 0x1CD44C @0x70614, 0x5D668 -> 0x1C9C54
    check("0x70558 stores handle to 0x1CD44C",
          W(0x7060C) == 0xE30D344C and W(0x70610) == 0xE340301C
          and W(0x70614) == 0xE5832000)
    check("0x5D668 stores handle to 0x1C9C54 (not 0x1CD44C)",
          W(0x5D6B4) == 0xE3093C54 and W(0x5D6B8) == 0xE340301C
          and W(0x5D6BC) == 0xE5832000)
    check("0x7050C loads handle from 0x1CD44C",
          W(0x70528) == 0xE30D344C and W(0x7052C) == 0xE340301C
          and W(0x70530) == 0xE5933000)

    # --- STRB census with positive control ---
    def is_strb(w):
        return ((w >> 26) & 3) == 1 and ((w >> 22) & 1) == 1 and ((w >> 20) & 1) == 0

    whole = sum(1 for i in range(0, len(text) - 3, 4)
                if is_strb(struct.unpack_from("<I", text, i)[0]))
    check("STRB mask fires on whole .text (positive control)",
          whole > 1000, "count=%d" % whole)
    # function extents: entry .. next push {fp,lr} (end-exclusive)
    starts = sorted({t for t in [0x5C720, 0x5C7A8, 0x5CE50, 0x5CEE8, 0x5D8D0,
                                  0x5D980, 0x5E47C, 0x5E660, 0x5C0D0, 0x5C164,
                                  0x5DAB8, 0x5DB2C, 0x7050C, 0x70558, 0x70660,
                                  0x706D8, 0x710D0, 0x713D0, 0x71A74, 0x71BF0,
                                  0x71748, 0x718DC, 0x7197C, 0x72218]})
    def extent(e):
        nxt = [s for s in starts if s > e]
        return nxt[0] if nxt else e + 0x400

    total_strb = 0
    for e in TEN:
        b = extent(e)
        n = sum(1 for a in range(e, b, 4) if is_strb(W(a)))
        total_strb += n
        if n:
            print("  STRB in %s: %d" % (hex(e), n))
    check("exactly one STRB in the ten send-path functions (not zero)",
          total_strb == 1, "count=%d" % total_strb)
    check("the STRB is 0xE54B3008 @0x5DAC8 (stack-flag zero)",
          W(0x5DAC8) == 0xE54B3008)
    # cross-check with Capstone that no STRH hides in the ten
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        n_strh = 0
        for e in TEN:
            code = d[e - 0x10000:extent(e) - 0x10000]
            n_strh += sum(1 for ins in md.disasm(code, e)
                          if ins.mnemonic in ("strh", "strht"))
        check("0 STRH in the ten (Capstone)", n_strh == 0, "count=%d" % n_strh)
    except ImportError:
        print("SKIP Capstone cross-check (not installed)")

    # --- WiFiMain command byte-1 census (all 404 BL sites) ---
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
        from capstone.arm import (ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_FP,
                                  ARM_REG_R0)
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md.detail = True
        sites = []
        for i in range(0, len(text) - 3, 4):
            w = struct.unpack_from("<I", text, i)[0]
            if ((w >> 25) & 7) == 5 and (w >> 28) != 0xF:
                imm = w & 0xFFFFFF
                if imm & 0x800000:
                    imm -= 0x1000000
                if t0 + i + 8 + (imm << 2) == 0x5CE50:
                    sites.append(t0 + i)
        check("404 BL sites to 0x5CE50", len(sites) == 404, "count=%d" % len(sites))

        def funcstart(s):
            a = s
            while a > 0x163C8:
                a -= 4
                if W(a) == 0xE92D4800:
                    return a
            return s - 160

        resolved = {}
        for s in sites:
            fs = funcstart(s)
            ins = list(md.disasm(d[fs - 0x10000:s - 0x10000], fs))
            regval, subs, K, movr0 = {}, {}, None, None
            for i in ins:
                o = i.operands
                if (i.mnemonic == "sub" and len(o) >= 3 and o[1].reg == ARM_REG_FP
                        and o[2].type == ARM_OP_IMM):
                    subs[o[0].reg] = o[2].imm
                if (i.mnemonic == "mov" and len(o) == 2 and o[0].reg == ARM_REG_R0
                        and o[1].type == ARM_OP_REG):
                    movr0 = o[1].reg
                if (i.mnemonic == "sub" and len(o) >= 3 and o[0].reg == ARM_REG_R0
                        and o[1].reg == ARM_REG_FP and o[2].type == ARM_OP_IMM):
                    K = o[2].imm
            if K is None and movr0 is not None:
                K = subs.get(movr0)
            cmd = None
            for i in ins:
                o = i.operands
                if (i.mnemonic == "mov" and len(o) == 2 and o[0].type == ARM_OP_REG
                        and o[1].type == ARM_OP_IMM):
                    regval[o[0].reg] = o[1].imm
                elif (i.mnemonic == "movw" and o[0].type == ARM_OP_REG
                        and o[1].type == ARM_OP_IMM):
                    regval[o[0].reg] = o[1].imm
                elif (i.mnemonic == "movt" and o[0].type == ARM_OP_REG
                        and o[1].type == ARM_OP_IMM):
                    r = o[0].reg
                    if r in regval and regval[r] <= 0xFFFF:
                        regval[r] = (o[1].imm << 16) | regval[r]
                    else:
                        regval[r] = o[1].imm << 16
                elif i.mnemonic == "mvn" and len(o) >= 1 and o[0].type == ARM_OP_REG:
                    regval.pop(o[0].reg, None)  # poison stale value
                elif i.mnemonic == "str" and len(o) == 2 and o[1].type == ARM_OP_MEM:
                    m = o[1].mem
                    if (m.base == ARM_REG_FP and K and m.disp == -K
                            and o[0].reg in regval):
                        cmd = regval[o[0].reg]
            if cmd is not None:
                resolved[s] = cmd
        vals = set(resolved.values())
        lo16 = {v & 0xFFFF for v in vals}
        check("resolved >= 390 of 404 (rest are parameter-forwarding)",
              len(resolved) >= 390, "%d/%d" % (len(resolved), len(sites)))
        check("no resolved command == 0x20 or 0xFF",
              0x20 not in vals and 0xFF not in vals)
        check("no resolved command byte-1 == 0x20 or 0xFF",
              all(((v >> 8) & 0xFF) not in (0x20, 0xFF) for v in vals))
        check("no resolved command low-16 == 0x20 or 0xFF",
              0x20 not in lo16 and 0xFF not in lo16)
        check("low-16 span is [0x0402, 0xD23D] (report formulation)",
              min(x for x in lo16 if x != 0) == 0x0402
              and max(lo16) == 0xD23D,
              "min=%s max=%s" % (hex(min(x for x in lo16 if x != 0)), hex(max(lo16))))
        check("gate: all 404 sites movw/movt r2 = 0xABCDEF01",
              all(W(s - 8) == 0xE30E2F01 and W(s - 4) == 0xE34A2BCD for s in sites))
    except ImportError:
        print("SKIP Capstone cmd census (not installed)")

    # --- PTP-IP header shape inside 0x710D0 ---
    # memcpy(dst=shm+0, src=[fp,-0x28], len=0xC) @0x711DC (BL 0x15C3C, r2=0xC)
    check("0x710D0 3-word copy len 0xC @0x711D8", W(0x711D8) == 0xE3A0200C)
    check("0x710D0 24-byte copy len 0x18 @0x711F0", W(0x711F0) == 0xE3A02018)
    check("0x710D0 payload dst offset 0x28 @0x7121C", W(0x7121C) == 0xE2831028)
    check("PTP chain: BL 0x710D0 @0x71BA0 inside 0x71A74", W(0x71BA0) == 0xEBFFFD4A)
    # exact chain check via BL scan
    def bl_sites(tgt):
        out = []
        for i in range(0, len(text) - 3, 4):
            w = struct.unpack_from("<I", text, i)[0]
            if ((w >> 25) & 7) == 5 and (w >> 28) != 0xF:
                imm = w & 0xFFFFFF
                if imm & 0x800000:
                    imm -= 0x1000000
                if t0 + i + 8 + (imm << 2) == tgt:
                    out.append(t0 + i)
        return out
    check("0x71A74 called from 0x72218 (2 sites)",
          bl_sites(0x71A74) == [0x72508, 0x727DC],
          str([hex(x) for x in bl_sites(0x71A74)]))

    print("\n%d FAILS" % len(FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
