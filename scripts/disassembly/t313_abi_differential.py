#!/usr/bin/env python3
"""T-313 (XHF-529) C-4: differential check of the widened ABI write-set classifier
against an independent decoder (capstone 5.0.7).

THE RULE: a hook payload is a callee: it must not write r4-r11/sp/lr (AGENTS.md;
tests/t300-abi-gates.py).  T-313 widened the tool's classifier from the narrow T-300
port (immediate-ORR + register-ADD only) to every A32 class that can write a core
callee-saved register.

This script is the independent check the owner's C-4 asks for:
  * a directed corpus of the sign-off's ten missed encodings + every class;
  * a seeded random corpus (default 200,000 words) where capstone decodes the word;
  * the under-approximation direction is the safety one: a word capstone says writes
    a bad register but the classifier misses is a FAIL (exit 1);
  * the over-approximation direction is reported, not failed: the classifier is
    deliberately conservative in the media/multiply spaces (fail-closed).
The pinned-image cross-check (0 disagreements with the standing gate and capstone)
lives in tests/t306-driver-safety.py Q8.c4; this script is the broad corpus check.

Offline; reads only the tool file.  Deterministic for a given --seed/--words.

Usage:
  python3 -I scripts/disassembly/t313_abi_differential.py [--words N] [--seed S]
"""
import argparse
import importlib.util
import os
import random
import re
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
BAD = {4, 5, 6, 7, 8, 9, 10, 11, 13, 14}
REG_LIST = re.compile(r"\{([^}]*)\}")
ALIAS = {"sb": 9, "sl": 10, "fp": 11, "ip": 12}


def load_tool():
    spec = importlib.util.spec_from_file_location("sidc_payload_t313", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def regnum(name):
    if name in ("sp", "lr", "pc"):
        return {"sp": 13, "lr": 14, "pc": 15}[name]
    if name in ALIAS:
        return ALIAS[name]
    if name.startswith("r") and name[1:].isdigit():
        return int(name[1:])
    return None


def capstone_bad(md, w):
    """The independent oracle: explicit write operands + the implicit cases.

    capstone does not mark BL/BLX's lr, PUSH/POP's list and base sp, the LDM list,
    or a base writeback (pre-index '!' or a post-index '[Rn], ...').  It also
    decodes non-canonical MRS words leniently; those are architecturally TST (no
    write) and are canonicalised here (bits 19-16 = 0xF, bits 11-0 = 0)."""
    try:
        insn = next(md.disasm(struct.pack("<I", w), 0))
    except StopIteration:
        return None
    wr = set()
    for op in insn.operands:
        if op.type == 1 and (op.access & 2):          # ARM_OP_REG | CS_AC_WRITE
            n = regnum(insn.reg_name(op.reg))
            if n is not None:
                wr.add(n)
    mn, text = insn.mnemonic, insn.op_str
    if mn in ("bl", "blx"):
        wr.add(14)
    if mn.startswith("mrc"):
        for op in insn.operands:
            if op.type == 1:
                n = regnum(insn.reg_name(op.reg))
                if n is not None:
                    wr.add(n)
                break
    if mn.startswith("mrrc"):
        regs = [regnum(insn.reg_name(op.reg)) for op in insn.operands if op.type == 1]
        wr.update(n for n in regs[:2] if n is not None)
    if mn.startswith(("ldm", "pop")):
        m = REG_LIST.search(text)
        if m:
            for tok in m.group(1).split(","):
                lo = tok.strip().split("-")
                if len(lo) == 2:
                    a, b = regnum(lo[0].strip()), regnum(lo[1].strip())
                    if a is not None and b is not None:
                        wr.update(range(min(a, b), max(a, b) + 1))
                else:
                    n = regnum(tok.strip())
                    if n is not None:
                        wr.add(n)
    if mn in ("push", "pop"):
        wr.add(13)
    elif "]" in text:
        base = re.search(r"\[([^,\]]+)", text)
        writeback = "!" in text or text.split("]", 1)[1].lstrip().startswith(",")
        if writeback and base:
            n = regnum(base.group(1).strip())
            if n is not None:
                wr.add(n)
    if mn.startswith("mrs") and ((w & 0xF0000) != 0xF0000 or (w & 0xFFF) != 0):
        return False                                  # non-canonical: architecturally TST
    return bool(wr & BAD)


# the sign-off's ten missed encodings + directed per-class words
CORPUS = [
    ("mov r4,#1", 0xE3A04001), ("add r4,r4,#1", 0xE2844001),
    ("sub sp,sp,#8", 0xE24DD008), ("sub r6,r0,r1", 0xE0406001),
    ("pop {r4,pc}", 0xE8BD8010), ("push {r4,lr}", 0xE92D4010),
    ("mul r4,r0,r1", 0xE0040190), ("ldrh r4,[r0]", 0xE1D040B0),
    ("bl", 0xEB000000), ("and r7,r0,#255", 0xE20070FF),
    ("movw r4,#1", 0xE3004001), ("movt r5,#1", 0xE3405001),
    ("ldr r4,[r0]", 0xE5904000), ("ldrb r6,[r1]", 0xE5D16000),
    ("ldrsb r8,[r2]", 0xE1D280D0), ("ldrsh r9,[r3]", 0xE1D390F0),
    ("ldrd r4,[r0]", 0xE1C040D0), ("ldrex r4,[r0]", 0xE1904F9F),
    ("strex r4,r5,[r6]", 0xE1864F95), ("swp r4,r5,[r0]", 0xE1004095),
    ("ldm r0,{r4,r5}", 0xE8900030), ("stmdb sp!,{r4-r11,lr}", 0xE92D4FF0),
    ("blx r0", 0xE12FFF30), ("clz r4,r0", 0xE16F4F10),
    ("mrs r4,cpsr", 0xE10F4000), ("mrc p15,0,r4,c0,c0,5", 0xEE104F50),
    ("smlal r4,r5,r0,r1", 0xE0E45091), ("smlabt r4,r0,r1,r2", 0xE10402A1),
    ("ldr r4,[r0],#4", 0xE4904004), ("str r0,[r4],#4", 0xE4840004),
    ("ldr r0,[r4],#4", 0xE4940004),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--words", type=int, default=200000)
    ap.add_argument("--seed", type=int, default=0xC4)
    args = ap.parse_args()
    try:
        import capstone
    except Exception as exc:                          # noqa: BLE001
        print(f"FAIL: capstone unavailable: {type(exc).__name__}: {exc}")
        return 1
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    tool = load_tool()
    wide = tool._abi_writes_bad_reg_wide

    missed = [nm for nm, w in CORPUS if not wide(w)]
    corpus_dis = [nm for nm, w in CORPUS if capstone_bad(md, w) is not True]
    print(f"capstone {capstone.__version__}; classifier "
          f"_ABI_WIDENED={tool._ABI_WIDENED}")
    print(f"directed corpus: {len(CORPUS)} words; classifier missed {missed}; "
          f"capstone did not confirm {corpus_dis}")

    rng = random.Random(args.seed)
    under, over, decoded = [], [], 0
    for _ in range(args.words):
        w = rng.getrandbits(32)
        cb = capstone_bad(md, w)
        if cb is None:
            continue
        decoded += 1
        wb = wide(w)
        if cb and not wb:
            under.append(f"{w:08x}")
        elif wb and not cb:
            over.append(f"{w:08x}")
    print(f"random corpus: {args.words} words (seed {args.seed:#x}); "
          f"{decoded} decoded by capstone")
    print(f"  under-approximation (capstone write missed by the classifier): "
          f"{len(under)}" + (f" e.g. {under[:8]}" if under else ""))
    print(f"  over-approximation (classifier flags, capstone does not; fail-closed, "
          f"reported): {len(over)}" + (f" e.g. {over[:8]}" if over else ""))
    ok = not missed and not corpus_dis and not under
    print("PASS: every directed class is flagged and no decoded word is missed"
          if ok else "FAIL: a write was missed or a corpus word was not confirmed")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
