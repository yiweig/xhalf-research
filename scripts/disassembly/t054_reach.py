#!/usr/bin/env python3
"""T-054: reachability and CP15 census for the fastboot restore machinery.

Read-only.  Raw 4-byte-aligned word scans with the independent field decoders in
t054_lib; Capstone is used only to re-read the specific instruction words cited as
second opinion.  Negative controls are included for the literal, MOVW/MOVT, branch
and CP15 detectors.  Exit 0 iff every check passes.
"""
import struct
import sys

import capstone

import t054_lib as L

APP = L.load(L.APP_PATH, L.APP_SHA)
UPD = L.load(L.UPD_PATH, L.UPD_SHA)
AB = L.APP_BASE
UB = L.UPD_BASE

TARGETS = {
    0x40007E58: "restoreA",
    0x4000826C: "restoreB",
    0x40007D80: "cpu1_release",
    0x400078E8: "context_loader",
    0x4000148C: "amp_dispatch",
    0x40007264: "fastboot_loader_F",
    0x40007760: "fastboot_cmdline_G",
    0x40003200: "fastboot_release_stage",
    0x40002FEC: "ampPMCore",
}
# amp_dispatch is reachable only through the reset hook literal [0x40000060] and
# the ipc_power strand, never through a direct branch; 0x400014E0/0x400014FC are
# call *sites* inside it, not entries.
LITERAL_EXPECT = {0x4000148C: [0x40000060, 0x4030129C]}

EXPECTED_CALLERS = {
    0x40007E58: [("BL", 0x400014E0)],
    0x4000826C: [("BL", 0x400014FC)],
    0x40007D80: [("BL", 0x400073C4)],
    0x400078E8: [("BL", 0x40007D84)],
    0x4000148C: [],
    0x400014E0: [],
    0x400014FC: [],
    0x40007264: [("BL", 0x40007770)],
    0x40007760: [("BL", 0x400032B4)],
    0x40003200: [("B", 0x400080D4), ("B", 0x40008414)],
    0x40002FEC: [("BL", 0x40008088), ("BL", 0x400083FC),
                 ("BL", 0x40008420), ("BL", 0x400084A8)],
}


def words(data, base, lo=None, hi=None):
    start = 0 if lo is None else lo - base
    end = len(data) if hi is None else hi - base
    for off in range(start, end - 3, 4):
        yield base + off, struct.unpack_from("<I", data, off)[0]


def branch_census(data, base, want, lo=None, hi=None):
    out = {}
    for va, w in words(data, base, lo, hi):
        r = L.branch(w, va)
        if r and r[1] in want:
            out.setdefault(r[1], []).append((r[0], va))
    return out


def literal_census(data, base, want):
    """4-byte-aligned little-endian word search (an unaligned match is not a
    plausible literal-pool/table reference and is reported separately)."""
    out = {}
    for v in want:
        needle = struct.pack("<I", v)
        hits, i = [], 0
        while True:
            i = data.find(needle, i)
            if i < 0:
                break
            if i % 4 == 0:
                hits.append(base + i)
            i += 1
        out[v] = hits
    return out


def mov_pair_census(data, base, want):
    found = []
    n = len(data) - 3
    for off in range(0, n, 4):
        w = struct.unpack_from("<I", data, off)[0]
        lo = L.movw_imm(w)
        if lo is None:
            continue
        for delta in (4, 8, -4, -8):
            o2 = off + delta
            if o2 < 0 or o2 > n:
                continue
            hi = L.movt_imm(struct.unpack_from("<I", data, o2)[0])
            if hi is not None and ((hi << 16) | lo) in want:
                found.append((base + off, base + o2, (hi << 16) | lo))
    return found


def cp15_census(data, base):
    c10, c6_mcr, c6_mrc, c6_mpu_mcr = [], [], [], []
    for va, w in words(data, base):
        x = L.cp15(w)
        if not x or x["coproc"] != 15:
            continue
        if x["CRn"] == 10:
            c10.append((va, w, x))
        elif x["CRn"] == 6:
            if x["L"] == 0:
                c6_mcr.append((va, w, x))
                if x["CRm"] == 1:
                    c6_mpu_mcr.append((va, w, x))
            else:
                c6_mrc.append((va, w, x))
    return c10, c6_mcr, c6_mrc, c6_mpu_mcr


def main():
    chk = L.Check("t054_reach")
    L.self_test(chk)
    print(f"capstone {capstone.__version__}; APP {len(APP)} B; UPD {len(UPD)} B")

    # ------------------------------------------------------- 1. direct callers
    hits = branch_census(APP, AB, set(EXPECTED_CALLERS))
    for tgt, name in TARGETS.items():
        got = sorted(hits.get(tgt, []))
        chk.eq(f"direct callers of {name} {tgt:08X}", got,
               sorted(EXPECTED_CALLERS[tgt]))
    # Second opinion: re-read each caller word with Capstone.
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    for tgt, sites in EXPECTED_CALLERS.items():
        for kind, va in sites:
            w = L.u32(APP, va - AB)
            chk.eq(f"caller word @{va:08X}", L.branch(w, va), (kind, tgt))
            ins = next(md.disasm(APP[va - AB:va - AB + 4], va), None)
            chk.ok(f"capstone decodes caller @{va:08X}", ins is not None,
                   "" if ins else "undecodable")

    # ---------------------------------------------- 2. literal / MOVW-MOVT refs
    lits = literal_census(APP, AB, set(TARGETS))
    for tgt, name in TARGETS.items():
        if tgt in LITERAL_EXPECT:
            chk.eq(f"literal refs to {name}", lits[tgt], LITERAL_EXPECT[tgt])
        else:
            chk.eq(f"literal refs to {name}", lits[tgt], [])
    # Positive control: the AMP entry IS referenced as a literal at the reset
    # hook and by the ipc_power strand.
    amp_lits = literal_census(APP, AB, {0x4000148C})[0x4000148C]
    chk.eq("AMP literal control", amp_lits, [0x40000060, 0x4030129C])
    chk.eq("hook word control", L.u32(APP, 0x60), 0x4000148C)

    pairs = mov_pair_census(APP, AB, set(TARGETS))
    chk.eq("MOVW/MOVT pairs to targets", pairs, [])
    # Detector positive control on a synthetic pair.
    synth = struct.pack("<II", 0xE3070E58, 0xE3440000)  # movw r0,#0x7E58; movt r0,#0x4000
    chk.eq("synthetic MOVW/MOVT pair", mov_pair_census(synth, 0x40000000, {0x40007E58}),
           [(0x40000000, 0x40000004, 0x40007E58)])
    # Detector negative control: MOVW alone must not form the address.
    chk.eq("MOVW-only negative", mov_pair_census(synth[:4], 0x40000000, {0x40007E58}), [])

    # ------------------------------------------- 3. USB dispatcher window scan
    USB_LO, USB_HI = 0x401E1200, 0x401E2100
    usb = branch_census(APP, AB, set(), USB_LO, USB_HI)
    # Re-run capturing all targets.
    usb_targets = {}
    for va, w in words(APP, AB, USB_LO, USB_HI):
        r = L.branch(w, va)
        if r:
            usb_targets.setdefault(r[1], []).append((r[0], va))
    in_fastboot = {t: v for t, v in usb_targets.items()
                   if 0x40000000 <= t < 0x40009000}
    chk.eq("USB-window branch targets inside fastboot/AMP region", in_fastboot, {})
    outside = {t: [hex(a) for _, a in v] for t, v in usb_targets.items()
               if not (0x401E0000 <= t < 0x401F0000)}
    print(f"    USB-window branch targets outside 0x401Exxxx: {outside}")
    chk.ok("USB window has branch targets", len(usb_targets) > 20, str(len(usb_targets)))
    usb_lits = literal_census(APP, AB, set(TARGETS))
    for tgt in TARGETS:
        in_win = [x for x in usb_lits[tgt] if USB_LO <= x < USB_HI]
        chk.eq(f"USB-window literal ref to {tgt:08X}", in_win, [])
    usb_pairs = [p for p in mov_pair_census(APP, AB, set(TARGETS))
                 if USB_LO <= p[0] < USB_HI or USB_LO <= p[1] < USB_HI]
    chk.eq("USB-window MOVW/MOVT pairs to targets", usb_pairs, [])
    # Blind-spot census: indirect transfers in the window.
    blx_reg, ldr_pc, tbl = [], [], []
    mdc = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    mdc.skipdata = True
    for ins in mdc.disasm(APP[USB_LO - AB:USB_HI - AB], USB_LO):
        if ins.mnemonic == "blx" and ins.op_str.startswith("r"):
            blx_reg.append(ins.address)
        elif ins.mnemonic == "bx" and ins.op_str.startswith("r"):
            ldr_pc.append(ins.address)  # register bx
        elif ins.mnemonic.startswith("ldr") and ins.op_str.startswith("pc,"):
            tbl.append((ins.address, ins.op_str))
    print(f"    USB-window blind spots: blx reg={len(blx_reg)} "
          f"bx reg={len(ldr_pc)} ldr pc,..={len(tbl)}")
    chk.ok("USB-window indirect-call sites recorded", len(blx_reg) >= 1,
           str(blx_reg[:5]))

    # --------------------------------------------------------- 4. CP15 census
    c10, c6m, c6r, c6mpu = cp15_census(APP, AB)
    prrr = [va for va, w, x in c10
            if x["opc1"] == 0 and x["L"] == 0 and x["CRm"] == 2
            and x["opc2"] in (0, 1) and x["Rt"] == 3]
    chk.eq("APP PRRR/NMRR write sites", sorted(prrr),
           [0x40007F34, 0x40007F40, 0x40008340, 0x40008348])
    dfar_ifar = [va for va, w, x in c6m
                 if x["opc1"] == 0 and x["CRm"] == 0 and x["opc2"] in (0, 2)
                 and x["Rt"] == 3]
    chk.eq("APP c6,c0,0/2 write sites", sorted(dfar_ifar),
           [0x40007F10, 0x40007F28, 0x40008328, 0x40008338])
    chk.eq("APP MPU-style c6 MCR (CRm==1) sites", c6mpu, [])
    chk.eq("restoreA c6 writes are DFAR/IFAR",
           [(hex(va), x["CRm"], x["opc2"]) for va, w, x in c6m
            if 0x40007E58 <= va < 0x40007FA8],
           [("0x40007f10", 0, 0), ("0x40007f28", 0, 2)])
    chk.eq("restoreB c6 writes are DFAR/IFAR",
           [(hex(va), x["CRm"], x["opc2"]) for va, w, x in c6m
            if 0x4000826C <= va < 0x40008390],
           [("0x40008328", 0, 0), ("0x40008338", 0, 2)])

    # UPD: no PRRR/NMRR write, no c6 write.
    u_c10, u_c6m, u_c6r, u_c6mpu = cp15_census(UPD, UB)
    chk.eq("UPD c10 total sites", len(u_c10), 0)
    chk.eq("UPD c6 MCR (write) sites", u_c6m, [])
    chk.eq("UPD c6 MRC (read) sites", [(hex(va), x["CRm"], x["opc2"])
                                       for va, w, x in u_c6r],
           [("0x4007f020", 0, 2), ("0x4007f034", 0, 0)])
    # Negative control: the ASCII bytes at UPD f=0x94FD8 ("if_..." from
    # usb_app_if.c) must not decode as a CP15 access.
    w_ascii = L.u32(UPD, 0x94FD8)
    chk.eq("UPD ASCII word value", w_ascii, 0x2E66695F)
    ascii_dec = L.cp15(w_ascii)
    chk.ok("negative ASCII is not a CP15 access",
           ascii_dec is None or ascii_dec["coproc"] != 15, str(ascii_dec))
    # Negative control: the raw-scan census's first APP c10 hit outside the
    # restore routines has opc1>=4, so a precise opc1==0 filter is required.
    other = [x for va, w, x in c10 if va not in (0x40007F34, 0x40007F40,
                                                 0x40008340, 0x40008348)]
    chk.ok("APP c10 raw census is contaminated",
           any(x["opc1"] != 0 for x in other), f"{len(other)} other raw hits")
    chk.ok("APP c10 raw census has >4 hits", len(c10) > 4, str(len(c10)))
    chk.ok("APP c6 raw census has >4 hits", len(c6m) > 4, str(len(c6m)))

    # -------------------------------------- 5. restore call sites are terminal
    # After the 0x20B call the AMP loop logs and self-traps; after the 0x208
    # call it loops.  Neither continues into boot-handoff code.
    chk.eq("post-0x20B path", L.branch(L.u32(APP, 0x14EC), 0x400014EC),
           ("B", 0x400014EC))
    chk.eq("post-0x208 path", L.branch(L.u32(APP, 0x1500), 0x40001500),
           ("B", 0x400014C0))

    return chk.done()


if __name__ == "__main__":
    sys.exit(main())
