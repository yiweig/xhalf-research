#!/usr/bin/env python3
"""T-303 step 9: spot controls for individual Ghidra/Capstone alias and field decisions (AL-condition words built from the DDI0406C
field layouts). usage: python3 -I t303_09_spot.py <ghidra_install> <workdir>"""
import os, struct, subprocess, sys, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
G, work = sys.argv[1], sys.argv[2]
W = [("HVC #0 (AL)", 0xE1400070), ("HVC #0xb2ca (AL)", 0xE14B2C7A), ("ERET (AL)", 0xE160006E), ("SMC #0 (AL)", 0xE1600070),
     ("SWP r1,r3,[r2]", 0xE1021093), ("SWP with SBZ[11:8]=F", 0xE1021F93),
     ("SMLAD Rd1 Rn2 Rm3 Ra0", 0xE7010312), ("SMLAD Ra=1111 (is SMUAD)", 0xE701F312), ("SMLSD Ra=0", 0xE7010352), ("SMLSD Ra=1111 (is SMUSD)", 0xE701F352),
     ("USAD8 Rd1 Rn2 Rm3", 0xE781F312), ("USADA8 Rd1 Rn2 Rm3 Ra4", 0xE7814312), ("USADA8 Rd1 Rn2 Rm3 Ra0", 0xE7810312),
     ("SMLAD Rd=15 Ra=0 (070f0030 form, AL)", 0xE70F0033)]
shutil.rmtree(work, ignore_errors=True); os.makedirs(work + "/proj")
open(work + "/spot.bin", "wb").write(b"".join(struct.pack("<I", w) for _, w in W))
subprocess.run([G + "/support/analyzeHeadless", work + "/proj", "b", "-import", work + "/spot.bin", "-loader", "BinaryLoader", "-loader-baseAddr", "0x40000000", "-processor", "ARM:LE:32:v8",
                "-noanalysis", "-scriptPath", HERE, "-postScript", "t303_Sweep.java", work + "/g.txt", "pseudo", "-deleteProject"], check=True, capture_output=True)
import capstone
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
d = open(work + "/spot.bin", "rb").read()
for i, l in enumerate(open(work + "/g.txt")):
    r = list(md.disasm_lite(d[4 * i:4 * i + 4], 0x40000000 + 4 * i)); c = ("%s %s" % (r[0][2], r[0][3])).strip() if r else "<undefined>"
    print("%-40s %08x  ghidra: %-34s capstone: %s" % (W[i][0], W[i][1], l.rstrip().split("|", 2)[2], c))
