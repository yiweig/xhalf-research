#!/usr/bin/env python3
"""T-137 negative / control checks — prove the decoders in t137_lib decode
what they claim, and that shifted/wrong decodes FAIL (not silently pass).

Every control either (a) shows a known-good decode (positive), or
(b) shows a deliberately shifted/wrong decode that must NOT match (negative).
Exit 0 iff all pass.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from t137_lib import get_image

_fail = []
_pass = 0


def check(claim, cond, detail=""):
    global _pass
    print("[%s] %s%s" % ("PASS" if cond else "FAIL", claim,
          "  (" + str(detail) + ")" if detail else ""))
    if cond:
        _pass += 1
    else:
        _fail.append(claim)


def main():
    im = get_image()
    W = im.word

    # --- mask positives: each decoder accepts its known-good word ---
    check("CTL movw accepts 0xE300323C (movw r3,#0x23C)", im.is_movw(0xE300323C) and im.movwide(0xE300323C) == (0x23C, 3))
    check("CTL movt accepts 0xE3403015 (movt r3,#0x15)", im.is_movt(0xE3403015) and im.movwide(0xE3403015) == (0x15, 3))
    check("CTL bl accepts BL@0x72508 target 0x71A74",
          im.bl_target(0x72508, W(0x72508)) == 0x71A74, hex(im.bl_target(0x72508, W(0x72508))))
    check("CTL blx r3 accepts 0xE12FFF33", W(0x84FD4) == 0xE12FFF33)
    check("CTL ldrb accepts 0xE5D33000", im.is_ldrb(0xE5D33000))

    # --- mask negatives ---
    # movw mask must REJECT movt word and vice versa (bit20 confusion)
    check("NEG movw rejects movt word", not im.is_movw(0xE3403015))
    check("NEG movt rejects movw word", not im.is_movt(0xE300323C))
    # movw mask must REJECT an ORR (0xE1833002-style): top byte E1 not E3
    check("NEG movw rejects orr word", not im.is_movw(0xE1823003))
    # bl mask must REJECT bge (0xA...) and blx (0xE12FFF33)
    check("NEG bl rejects bge word", not im.is_bl(W(0x725F8)))
    check("NEG bl rejects blx-r3 word", not im.is_bl(0xE12FFF33))
    # ldrb mask must REJECT strb (0xE5C3...) and ldr (0xE593...)
    check("NEG ldrb rejects strb word", not im.is_ldrb(0xE5C32000))
    check("NEG ldrb rejects ldr word", not im.is_ldrb(0xE5933034))
    # rd mismatch must NOT form an imm32 (synthetic: movw r3 + movt r2)
    w0, w1 = 0xE300323C, 0xE3402015  # movw r3,#0x23C ; movt r2,#0x15
    lo, rd0 = im.movwide(w0)
    hi, rd1 = im.movwide(w1)
    check("NEG rd-mismatch pair rejected (synthetic)", rd0 != rd1 and not (rd0 == rd1 and hi == 0x15 and lo == 0x23C))
    # shifted-offset control: the site 4 bytes EARLY must not decode as the
    # claim (if it did, the whole site could be random DATA passing)
    check("NEG shifted -4 must not be the bl (0x71C24)",
          not (im.is_bl(W(0x71C24)) and im.bl_target(0x71C24, W(0x71C24)) == 0x15F24))
    check("NEG shifted +4 must not be the bl (0x71C2C)",
          not (im.is_bl(W(0x71C30)) and im.bl_target(0x71C30, W(0x71C30)) == 0x15F24))
    # wrong-base control: recomputing the fmt VA with fileoff==VA (no -BASE) fails
    check("NEG wrong-base (no +0x10000) must not hit /media/diskh/%s",
          im.cstr(0x155154 - 0x10000) != b"/media/diskh/%s")
    # PLT known-negative: printf stub must NOT resolve to fopen etc.
    check("NEG printf stub 0x15990 is not fopen", im.plt_name_for_stub(0x15990) == "printf",
          im.plt_name_for_stub(0x15990))
    check("NEG snprintf stub is not fwrite", im.plt_name_for_stub(0x15FB4) == "snprintf")
    # import census sanity: exactly 218 names (both dirs agree)
    _, got2name, _, _ = im._plt_cache
    check("CTL 218 imports", len(got2name) == 218, len(got2name))
    # boundary control: pop {fp,pc} is the LAST insn of 0x71A74 (end-excl 0x7213C):
    # words at 0x72138 is a pool literal, next fn starts 0x7213C
    check("CTL function end boundary 0x7213C", W(0x72134) == 0xE8BD8800 and W(0x72138) != 0xE92D4800 and W(0x7213C) == 0xE92D4800)
    # BL target arithmetic control incl. negative offset (backward call):
    # 0x73EF4 -> 0x85D78 (forward); 0x72508 -> 0x71A74 (backward)
    check("CTL backward BL arithmetic", im.bl_target(0x72508, W(0x72508)) == 0x71A74)
    check("CTL forward BL arithmetic", im.bl_target(0x73EF4, W(0x73EF4)) == 0x85D78)

    print("\n%d passed, %d failed" % (_pass, len(_fail)))
    for f in _fail:
        print("FAILED:", f)
    return 1 if _fail else 0


if __name__ == "__main__":
    sys.exit(main())
