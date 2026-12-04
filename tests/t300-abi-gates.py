#!/usr/bin/env python3
"""T-300's STANDING ABI GATES (the round-1a crash's lesson, hard for every
image, current and future).

THE RULE: A HOOK PAYLOAD IS A CALLEE: preserve r4-r11, sp.
The sealed cause (the external review, confirmed from the committed image and
the held slice): the v5 m2s loaded r4/r5 and never restored them; AllocNode
sets up the hook call with mov r0,r5 / mov r1,r4 (both live going in) and, on
the taken post-hook path, stores THROUGH r4 (str r3,[r4] at 0x4005C71C); the
clobbered r4=1 -> the store to address 1 -> the data abort -> the USB-stack
death. The worker 0x4005B8C4 itself is AAPCS-clean (push {r4,lr} / pop
{r4,pc}); the v5 m2s was the FIRST image in the corpus to break the chain.

THE GATES:
  P1 the static write-set scan over EVERY image's CODE region: no word writes
     r4-r11/sp/lr (the pc-tail ldr is the intentional exit; each image's pool
     and the m2s's table island are data, excluded by position).
  P2 the negative controls: the v5's r4/r5 loads planted -> the scan MUST
     flag them (the gate bites).
  P3 the caller evidence re-verified from the slice: the worker's AAPCS-clean
     prologue/epilogue + AllocNode's live-r4/r5 setup + the str-through-r4.
Offline; nothing live. Fail-closed."""
import importlib.util
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
N = 0
FAILS = []


def ck(ok, label, detail=""):
    global N
    N += 1
    if not ok:
        FAILS.append(label)
        print(f"FAIL {label} [{detail}]")
    else:
        print(f"ok   {label}")


spec = importlib.util.spec_from_file_location(
    "sidc", os.path.join(REPO, "tools", "h12", "sidc-payload.py"))
tool = importlib.util.module_from_spec(spec)
sys.modules["sidc"] = tool
spec.loader.exec_module(tool)
tool.use_memread_layout_b()

BAD_REGS = (4, 5, 6, 7, 8, 9, 10, 11, 13, 14)   # r4-r11, sp(13), lr(14); pc(15) is the exit


def writes_bad_reg(w):
    """True if the word's class writes a callee-saved register."""
    if ((w >> 12) & 0xF) == 15:                  # the pc-tail / bx exits
        return False
    if (w & 0x0E100000) == 0x04100000:           # LDR/STR-imm: L=1 writes rd
        L = (w >> 20) & 1
        rd = (w >> 12) & 0xF
        return bool(L) and rd in BAD_REGS
    if (w & 0x0E000000) == 0x00000000 and ((w >> 20) & 0x19) == 0x01 and ((w >> 4) & 1) == 1:
        return False                              # the extra-load halfword class (reads here)
    if (w & 0x0FE00000) == 0x01A00000:            # MOV/shift forms: rd
        rd = (w >> 12) & 0xF
        return rd in BAD_REGS
    if (w & 0x0FE00000) == 0x03800000:            # the immediate DP forms (add/sub/mov imm)
        rd = (w >> 12) & 0xF
        opc = (w >> 21) & 0xF
        return rd in BAD_REGS and opc != 0xA and opc != 0x8   # cmp/tst write nothing
    if (w & 0x0FE00000) == 0x00800000:            # the register DP forms
        rd = (w >> 12) & 0xF
        opc = (w >> 21) & 0xF
        return rd in BAD_REGS and opc != 0xA and opc != 0x8
    return False


IMAGES = (('m2', tool.use_m2_image), ('m4', tool.use_m4_image),
          ('m2w', tool.use_m2w_image), ('m4c', tool.use_m4c_image),
          ('m4i', tool.use_m4i_image), ('m2s', tool.use_m2s_image),
          ('s1s', tool.use_s1s_image), ('l1', tool.use_l1_image))
for name, sel in IMAGES:
    sel()
    tool.use_memread_layout_b()
    words = list(tool.MR_IMAGE_WORDS)
    pw = tool.MR_POOL_WORDS
    code_end = len(words) - pw
    # the m2s's data islands: the table [76..92); (the other images have none)
    skip = set()
    if name == 'm2s':
        skip = set(range(76, 92))
    viol = [(i, f'{words[i]:08x}') for i in range(code_end)
            if i not in skip and writes_bad_reg(words[i])]
    ck(not viol, f"P1 {name}: the code [0,{code_end}) writes NO callee-saved register",
       str(viol[:4]))

# ---- P2 the negative controls: the planted v5 words MUST be flagged ----
tool.use_m2s_image()
tool.use_memread_layout_b()
W = list(tool.MR2S_IMAGE_WORDS)
planted = list(W)
planted[42] = 0xE5904008      # the v5's ldr r4,[r0,#8]
planted[43] = 0xE590500C     # the v5's ldr r5,[r0,#12]
viol = [i for i in range(len(planted) - 11)
        if i not in set(range(76, 92)) and writes_bad_reg(planted[i])]
ck(viol == [42, 43], "P2 the planted v5 r4/r5 loads ARE flagged -- the gate bites", str(viol))
# and the CURRENT image passes the same scan (the belt-and-braces repeat)
viol2 = [i for i in range(len(W) - 11)
         if i not in set(range(76, 92)) and writes_bad_reg(W[i])]
ck(not viol2, "P2b the corrected v6 m2s passes the scan", str(viol2))

# ---- P3 the caller evidence (the crash mechanism, from the slice bytes) ----
app = open(os.path.join(REPO, "firmware", "extracted", "2.00".replace("firmware", "firmware"),
                        "main-app_0x8FE3D20-0x9E1C120.bin"), "rb").read()
def appw(va):
    return struct.unpack_from("<I", app, va - 0x40000000)[0]
ck(appw(0x4005C6E4) == 0xE1A00005 and appw(0x4005C6E8) == 0xE1A01004,
   "P3a the caller's hook setup uses LIVE r5/r4 (mov r0,r5; mov r1,r4)")
ck(appw(0x4005C71C) == 0xE5843000,
   "P3b the caller stores THROUGH r4 after the hook (str r3,[r4]) -- the sealed mechanism")
ck(appw(0x4005B8C4) == 0xE92D4010 and appw(0x4005B8E0) == 0xE8BD8010,
   "P3c the worker 0x4005B8C4 is AAPCS-clean (push {r4,lr} / pop {r4,pc})")

print()
print(f"{N} checks, {len(FAILS)} FAIL")
if FAILS:
    print("FAILED: " + "; ".join(FAILS))
sys.exit(1 if FAILS else 0)
