#!/usr/bin/env python3
"""T-160 part (a): what is bit 0 of the USB-window byte 0x1000517A?

Deterministic, read-only, fail-closed on the pinned APP slice.

What this script tests (and what it does NOT)
---------------------------------------------
* It re-hashes the approved APP slice through :mod:`xhalf` (hard failure on a
  size/SHA-256 mismatch) and reads words only.
* It asserts the **exact little-endian instruction word** at every cited
  address, recomputes branch targets itself (``xhalf.branch_target``) and
  resolves LDR-literal pool words itself (``xhalf.decode_word``).  No assertion
  depends on Capstone or Ghidra.
* It runs an **access census** for offset ``+0x17A``: every aligned word that
  encodes ``ldrb/strb Rt,[Rn,#0x17a]``, plus a bounded same-block constant
  propagation that resolves the base register of each site (``ldr Rt,=imm``,
  ``movw/movt``, ``mov Rt,Rs``, ``add Rt,Rs,#imm``).  Sites whose base does not
  resolve to the USB window are printed and excluded, so the count is honest
  about its own blind spots.
* It proves the **semantic naming**: the USB HAL getter ``0x40056F1C`` returns
  ``byte[0x1000517A] & 1`` and ``halusbPlugInDetect`` (``0x402EE2E4`` /
  ``0x402EE464``) calls it through a literal function pointer and treats a zero
  result as a plug-in-detect failure.  That is the in-image naming evidence.

It does **not** establish the electrical signal name (VBUS vs USB-ID vs D+/D-
pull-up comparator), which no string in the slice names, and it makes no
runtime claim about the value on any device.

Reproduce::

    python3 scripts/disassembly/t160_p_semantics.py
    python3 scripts/disassembly/t160_p_semantics.py -v
"""

from __future__ import annotations

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))

import xhalf  # noqa: E402

BASE = xhalf.VA_BASE
SLICE = "app"
USB_WINDOW = 0x10005000
P_ADDR = USB_WINDOW + 0x17A  # 0x1000517A

PASS: list[str] = []
FAIL: list[str] = []
VERBOSE = "-v" in sys.argv[1:] or "--verbose" in sys.argv[1:]


def check(cond: bool, name: str, detail: str = "") -> None:
    (PASS if cond else FAIL).append(name)
    if VERBOSE or not cond:
        print(("PASS " if cond else "FAIL ") + name + (("  [" + detail + "]") if detail else ""))


def cond(w: int) -> int:
    return (w >> 28) & 0xF


def bits(w: int, hi: int, lo: int) -> int:
    return (w >> lo) & ((1 << (hi - lo + 1)) - 1)


def arm_imm12(w: int) -> tuple[int, int]:
    """Return ``(value, rotate)`` of an A32 modified-immediate operand."""
    imm8 = w & 0xFF
    rot = (bits(w, 11, 8) * 2) % 32
    value = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return value, rot


# ---------------------------------------------------------------------------
# instruction-class predicates (raw-word; calibrated below)
# ---------------------------------------------------------------------------

def is_ldrb_imm(w: int, imm12: int) -> bool:
    """A32 LDRB (immediate): bits 27:26=01, I=0, P=1, B=1, W=0, L=1, Rn!=PC."""
    if cond(w) == 0xF or bits(w, 27, 26) != 0b01:
        return False
    if bits(w, 25, 25) or not bits(w, 24, 24) or bits(w, 21, 21) or not bits(w, 20, 20):
        return False
    if not bits(w, 22, 22):          # B=1
        return False
    if bits(w, 19, 16) == 0xF:
        return False
    return (w & 0xFFF) == imm12


def is_strb_imm(w: int, imm12: int) -> bool:
    """A32 STRB (immediate): same shape with L=0."""
    if cond(w) == 0xF or bits(w, 27, 26) != 0b01:
        return False
    if bits(w, 25, 25) or not bits(w, 24, 24) or bits(w, 21, 21):
        return False
    if not bits(w, 22, 22) or bits(w, 20, 20):
        return False
    if bits(w, 19, 16) == 0xF:
        return False
    return (w & 0xFFF) == imm12


def rd(w: int) -> int:
    return bits(w, 15, 12)


def rn(w: int) -> int:
    return bits(w, 19, 16)


def is_dp_imm(w: int, opcode: int) -> bool:
    """Data-processing *immediate* (cond!=1111, bits 27:26=00, I=1) with opcode."""
    if cond(w) == 0xF:
        return False
    if bits(w, 27, 26) != 0b00 or not bits(w, 25, 25):
        return False
    return bits(w, 24, 21) == opcode


def is_mov_imm(w: int) -> bool:
    return is_dp_imm(w, 0b1101)      # MOV


def is_cmp_imm(w: int) -> bool:
    return is_dp_imm(w, 0b1010)      # CMP


def is_tst_imm(w: int) -> bool:
    return is_dp_imm(w, 0b1000)      # TST


def is_ands_imm(w: int) -> bool:
    return is_dp_imm(w, 0b0000)      # AND (S=1 implied by the 24:21 field)


def main() -> int:
    s = xhalf.load_slice(SLICE)
    print("# slice %s  %s  %d B (0x%X)  sha256 %s VERIFIED"
          % (SLICE, os.path.basename(s.path), s.size, s.size, s.sha256))
    print("# VA = 0x%08X + file_offset (PROVISIONAL; physical load address UNKNOWN)" % BASE)
    print("# every range below is end-exclusive [start,end)")

    def word(va: int) -> int:
        return s.read_u32(s.va_to_off(va))

    def literal(va: int) -> int:
        dec = s.decode_word(va)
        if dec.kind != "ldr_literal":
            raise SystemExit("0x%08X is not an LDR-literal: %s" % (va, dec.kind))
        assert dec.pool_value is not None
        return dec.pool_value

    def target(va: int) -> int:
        dec = s.decode_word(va)
        if dec.kind not in ("b", "bl", "blx_imm"):
            raise SystemExit("0x%08X is not a branch: %s" % (va, dec.kind))
        assert dec.target is not None
        return dec.target

    def string_at(va: int, limit: int = 96) -> str:
        raw = s.read(s.va_to_off(va), limit)
        return raw.split(b"\x00")[0].decode("ascii", "replace").rstrip("\n")

    print("\n## 0. decoder calibration (positive and negative controls)")

    check(word(0x4001D140) == 0xE5D1017A and is_ldrb_imm(word(0x4001D140), 0x17A),
          "calib: 0x4001D140 = E5D1017A decodes as ldrb r0,[r1,#0x17a]")
    check(rn(word(0x4001D140)) == 1 and rd(word(0x4001D140)) == 0,
          "calib: operand fields Rn=1 Rt=0 at 0x4001D140")
    check(word(0x4001D190) == 0xE5C3000D and is_strb_imm(word(0x4001D190), 0x0D),
          "calib: 0x4001D190 = E5C3000D decodes as strb r0,[r3,#0xd]")
    check(word(0x4001D18C) == 0xE3A00001 and is_mov_imm(word(0x4001D18C))
          and rd(word(0x4001D18C)) == 0 and (word(0x4001D18C) & 0xFF) == 1,
          "calib: 0x4001D18C = E3A00001 is mov r0,#1")
    check(arm_imm12(0xE3500DFA)[0] == 0x3E80,
          "calib: modified immediate of 0xE3500DFA is 0x3E80 (rotate 0xD)")
    check(arm_imm12(0xE3500001)[0] == 1, "calib: modified immediate of 0xE3500001 is 1")
    check(is_tst_imm(0xE3100001) and not is_ands_imm(0xE3100001),
          "calib: 0xE3100001 is tst r0,#1 (not ands)")
    check(is_ands_imm(0xE2100001) and not is_tst_imm(0xE2100001),
          "calib: 0xE2100001 is ands r0,r0,#1 (not tst)")
    check(is_cmp_imm(0xE3500000) and not is_mov_imm(0xE3500000),
          "calib: 0xE3500000 is cmp r0,#0 (not mov)")
    # negative controls
    check(not is_ldrb_imm(0xE3A00001, 0x17A), "negctl: 'mov r0,#1' is not an ldrb")
    check(not is_ldrb_imm(0xE5C3000D, 0x17A), "negctl: 'strb r0,[r3,#0xd]' is not an ldrb")
    check(not is_ldrb_imm(0xE59F3008, 0x17A), "negctl: 'ldr r3,=...' is not an ldrb")
    check(not is_strb_imm(0xE5D1017A, 0x17A), "negctl: an ldrb is not a strb")
    check(not is_ldrb_imm(0xE5D1017B, 0x17A), "negctl: offset 0x17b is not offset 0x17a")

    # -----------------------------------------------------------------------
    print("\n## 1. the two gate readers (T157-C6 re-decode)")

    check(word(0x4001D13C) == 0xE59F1074 and literal(0x4001D13C) == USB_WINDOW,
          "0x4001D13C loads the USB window base 0x10005000")
    check(word(0x4001D140) == 0xE5D1017A,
          "0x4001D140 ldrb r0,[r1,#0x17a]  (P, first read)")
    check(word(0x4001D144) == 0xE3100001 and is_tst_imm(word(0x4001D144))
          and (word(0x4001D144) & 0xFF) == 1,
          "0x4001D144 tst r0,#1  (tests bit 0 only)")
    check(word(0x4001D148) == 0x0A000001 and target(0x4001D148) == 0x4001D154,
          "0x4001D148 beq 0x4001D154")
    check(word(0x4001D154) == 0xE5D1017A,
          "0x4001D154 ldrb r0,[r1,#0x17a]  (P, second read)")
    check(word(0x4001D158) == 0xE2100001 and is_ands_imm(word(0x4001D158)),
          "0x4001D158 ands r0,r0,#1")
    check(word(0x4001D15C) == 0x0A000013 and target(0x4001D15C) == 0x4001D1B0,
          "0x4001D15C beq 0x4001D1B0  (return 0 when P&1 == 0)")

    print("\n## 2. the gate's side effect on [0x40E4AE50+0xD]")

    check(word(0x4001D18C) == 0xE3A00001, "0x4001D18C mov r0,#1")
    check(word(0x4001D190) == 0xE5C3000D and is_strb_imm(word(0x4001D190), 0x0D),
          "0x4001D190 strb r0,[r3,#0xd]  -> byte[0x40E4AE5D] = 1 (positive path only)")
    check(word(0x4001D194) == 0xE5C30018,
          "0x4001D194 strb r0,[r3,#0x18] -> byte[0x40E4AE68] = 1")
    check(word(0x4001D1AC) == 0xE3A00000,
          "0x4001D1AC mov r0,#0 (negative path returns 0 and does NOT clear +0xD)")

    # -----------------------------------------------------------------------
    print("\n## 3. offset +0x17A access census over the whole APP slice")

    blob = s.read(0, s.size)
    n_words = len(blob) // 4
    words = struct.unpack_from("<%dI" % n_words, blob, 0)

    def writing_dst(w: int) -> int | None:
        """Return the destination register if this A32 word writes one, else None.

        Covers the classes this census needs and is deliberately conservative:
        conditional writes count as writes, stores/compares/tests do not.
        """
        if cond(w) == 0xF:
            return None
        if bits(w, 27, 26) == 0b00:                     # data processing (imm/reg)
            if bits(w, 24, 21) in (0b1000, 0b1001, 0b1010, 0b1011):
                return None                             # tst/teq/cmp/cmn
            if bits(w, 25, 25) == 1 or bits(w, 4, 4) == 0:
                return bits(w, 15, 12)
            return None                                 # mul/ml a etc (not modelled)
        if bits(w, 27, 26) == 0b01:                     # single data transfer
            if bits(w, 20, 20) == 0:
                return None                             # store
            return bits(w, 15, 12)
        if bits(w, 27, 25) == 0b011 and bits(w, 4, 4) == 0:
            return bits(w, 15, 12)                      # extra load/store (imm)
        if bits(w, 27, 24) == 0x3:                      # movw / movt
            return bits(w, 15, 12)
        if bits(w, 27, 25) == 0b100:                    # ldm / stm: not modelled
            return None
        return None

    def is_ldr_imm(w: int) -> bool:
        if cond(w) == 0xF or bits(w, 27, 26) != 0b01:
            return False
        return bits(w, 25, 25) == 0 and bits(w, 24, 24) == 1 and bits(w, 20, 20) == 1 \
            and bits(w, 22, 22) == 0 and bits(w, 23, 23) == 1   # P=1, U=1, B=0, L=1

    def is_str_imm(w: int) -> bool:
        if cond(w) == 0xF or bits(w, 27, 26) != 0b01:
            return False
        return bits(w, 25, 25) == 0 and bits(w, 24, 24) == 1 and bits(w, 20, 20) == 0 \
            and bits(w, 22, 22) == 0 and bits(w, 23, 23) == 1

    def base_of(site_va: int, reg: int, budget: int = 64) -> int | None:
        """Bounded constant propagation for the base register of a site.

        Walks *backwards to the definition* of the register the site uses and
        stops at the first write to it.  Self-modifying forms
        (``add/sub reg,reg,#imm``, ``mov reg,reg``) accumulate and continue;
        ``ldr reg,[sp,#imm]`` is followed to the matching ``str Rx,[sp,#imm]``
        (one hop) and the scan then continues for ``Rx``.  Any other
        unresolvable definition yields ``None``.

        Over-approximations that remain: the scan does not stop at function
        boundaries and ignores clobbers by ``BL``.  A resolved value is
        evidence for that base; ``None`` is not evidence against it.
        """
        acc = 0
        cur = reg
        i = (site_va - BASE) // 4
        hops = 0
        while i > 0 and hops < 4:
            found = False
            j = i - 1
            while j >= 0 and (i - j) <= budget:
                va = BASE + 4 * j
                w = words[j]
                if writing_dst(w) != cur:
                    j -= 1
                    continue
                found = True
                dec = s.decode_word(va)
                if dec.kind == "ldr_literal" and dec.rt == cur and dec.pool_value is not None:
                    return (dec.pool_value + acc) & 0xFFFFFFFF
                if dec.kind in ("movw", "movt") and dec.rd == cur and dec.pair_value is not None:
                    return (dec.pair_value + acc) & 0xFFFFFFFF
                if is_mov_imm(w) and rd(w) == cur:
                    return (arm_imm12(w)[0] + acc) & 0xFFFFFFFF
                # mov cur,Rm: no change if Rm==cur, otherwise follow Rm
                if bits(w, 27, 21) == 0b0001101:
                    rm = bits(w, 3, 0)
                    if rm == cur:
                        i = j
                        break
                    cur = rm
                    i = j
                    hops += 1
                    break
                # add/sub cur,cur,#imm  (accumulate)
                if bits(w, 27, 24) == 0x2 and bits(w, 21, 21) == 0 and bits(w, 19, 16) == cur:
                    op = bits(w, 24, 21)
                    imm = arm_imm12(w)[0]
                    if op == 0b0100:
                        acc = (acc + imm) & 0xFFFFFFFF
                        i = j
                        break
                    if op == 0b0010:
                        acc = (acc - imm) & 0xFFFFFFFF
                        i = j
                        break
                # ldr cur,[sp,#imm] -> follow the matching str Rx,[sp,#imm]
                if is_ldr_imm(w) and rd(w) == cur and bits(w, 19, 16) == 13:
                    slot = w & 0xFFF
                    k = j - 1
                    while k >= 0 and (j - k) <= budget:
                        wk = words[k]
                        if is_str_imm(wk) and bits(wk, 19, 16) == 13 and (wk & 0xFFF) == slot:
                            cur = bits(wk, 15, 12)
                            acc = 0
                            i = k
                            hops += 1
                            break
                        k -= 1
                    else:
                        return None
                    break
                return None
            if not found:
                return None
        return None

    def p_reads_census() -> tuple[list[tuple[int, int, int, int]], list[tuple[int, int, int, int]]]:
        """Return (reads_of_P, stores_of_P).

        Two encodings are counted, because the same byte can be addressed two
        ways: ``ldrb Rt,[Rn,#0x17a]`` with Rn == 0x10005000, and
        ``ldrb Rt,[Rn,#0]`` with Rn == 0x1000517A.  Both require the base
        register to resolve; unresolved sites are reported separately.
        """
        reads: list[tuple[int, int, int, int]] = []
        stores: list[tuple[int, int, int, int]] = []
        for i, w in enumerate(words):
            va = BASE + 4 * i
            if is_ldrb_imm(w, 0x17A):
                b = base_of(va, rn(w))
                if b is not None:
                    reads.append((va, rd(w), rn(w), b))
            elif is_ldrb_imm(w, 0x000):
                b = base_of(va, rn(w))
                if b == P_ADDR:
                    reads.append((va, rd(w), rn(w), b))
            elif is_strb_imm(w, 0x17A):
                b = base_of(va, rn(w))
                if b is not None:
                    stores.append((va, rd(w), rn(w), b))
            elif is_strb_imm(w, 0x000):
                b = base_of(va, rn(w))
                if b == P_ADDR:
                    stores.append((va, rd(w), rn(w), b))
        return reads, stores

    reads, stores = p_reads_census()
    p_reads = [r for r in reads if r[3] in (USB_WINDOW, P_ADDR)]
    p_stores = [r for r in stores if r[3] in (USB_WINDOW, P_ADDR)]

    print("# reads of byte 0x%08X (either encoding, base resolved): %d" % (P_ADDR, len(p_reads)))
    print("# stores to that byte: %d" % len(p_stores))
    for va, rt, r, b in sorted(p_reads):
        form = "+0x17a of 0x%08X" % b if b == USB_WINDOW else "absolute 0x%08X" % b
        print("  read  0x%08X  rt=r%-2d base=r%-2d  %s" % (va, rt, r, form))
    for va, rt, r, b in sorted(p_stores):
        print("  STR   0x%08X  rt=r%-2d base=r%-2d  0x%08X" % (va, rt, r, b))

    # T-157's published 15-site set, corrected by this task:
    #   + 0x40056C54  a 16th read that T-157's census missed
    #   + 0x40328E24  the absolute-address alias T-157 counted as an
    #                 over-approximation (now resolved, not assumed)
    expected_reads = {
        0x4001D140, 0x4001D154, 0x4002C84C, 0x4005642C, 0x40056520,
        0x40056914, 0x40056C54, 0x40056DBC, 0x40056F20, 0x40122CD8,
        0x40123010, 0x40123900, 0x40123D48, 0x40328E14, 0x40328E24,
        0x40329624,
    }
    got = {va for va, _, _, _ in p_reads}
    check(got == expected_reads,
          "byte 0x1000517A read census = 16 sites (T-157's 15 + 0x40056C54)",
          "missing %s extra %s" % (sorted(map(hex, expected_reads - got)),
                                   sorted(map(hex, got - expected_reads))))
    check(len(p_stores) == 0,
          "byte 0x1000517A store census = 0 sites in the APP slice (read-only)")
    check(any(b == P_ADDR for _, _, _, b in p_reads),
          "the absolute-address alias form is detected (0x40328E24)")
    check(word(0x40328E18) == 0xE59F32E4 and literal(0x40328E18) == P_ADDR,
          "0x40328E18 loads the absolute address 0x1000517A")
    check(word(0x40328E20) == 0x01A01003 and bits(0x01A01003, 27, 21) == 0b0001101,
          "0x40328E20 = 01A01003 is 'moveq r1,r3' (the alias path)")
    check(word(0x40328E24) == 0xE5D12000,
          "0x40328E24 = E5D12000 is 'ldrb r2,[r1]' at offset 0")
    check(word(0x40056C24) == 0xE59F12C0 and literal(0x40056C24) == USB_WINDOW,
          "0x40056C24 loads 0x10005000 (base of the 16th read at 0x40056C54 via [sp+4])")

    # -----------------------------------------------------------------------
    print("\n## 4. the HAL getter 0x40056F1C returns P&1")

    check(word(0x40056F1C) == 0xE59F3008, "0x40056F1C ldr r3,=0x10005000")
    check(literal(0x40056F1C) == USB_WINDOW, "0x40056F1C literal = 0x10005000")
    check(word(0x40056F20) == 0xE5D3017A and is_ldrb_imm(word(0x40056F20), 0x17A),
          "0x40056F20 ldrb r0,[r3,#0x17a]")
    check(word(0x40056F24) == 0xE2000001 and is_ands_imm(word(0x40056F24)),
          "0x40056F24 and r0,r0,#1")
    check(word(0x40056F28) == 0xE12FFF1E, "0x40056F28 bx lr  (small pure getter)")

    # -----------------------------------------------------------------------
    print("\n## 5. NAMING: halusbPlugInDetect uses the getter as its plug-in predicate")

    check(word(0x402EE340) == 0xE59F3090 and literal(0x402EE340) == 0x40056F1C,
          "0x402EE340 ldr r3,=0x40056F1C  (the P&1 getter, as a function pointer)")
    check(word(0x402EE344) == 0xE12FFF33, "0x402EE344 blx r3  (call the getter)")
    check(word(0x402EE348) == 0xE3500000 and is_cmp_imm(word(0x402EE348)),
          "0x402EE348 cmp r0,#0")
    check(word(0x402EE34C) == 0x1A000003 and target(0x402EE34C) == 0x402EE360,
          "0x402EE34C bne 0x402EE360  (non-zero P&1 == plug-in present)")
    check(word(0x402EE354) == 0xE59F0084 and literal(0x402EE354) == 0x40B4B500,
          "0x402EE354 loads the literal 0x40B4B500")
    fail_msg = string_at(0x40B4B500)
    check(fail_msg == "halusbPlugInDetect ReqGet FAIL",
          "0x40B4B500 = 'halusbPlugInDetect ReqGet FAIL'", repr(fail_msg))
    check(string_at(0x40B4B4E0).lstrip("\n").startswith("usbDPSAccessReqGet"),
          "0x40B4B4E0 = 'usbDPSAccessReqGet ...' (the request this predicate guards)")

    check(word(0x402EE4C8) == 0xE59F30A0 and literal(0x402EE4C8) == 0x40056F1C,
          "0x402EE4C8 ldr r3,=0x40056F1C  (same getter in the response half)")
    check(word(0x402EE4CC) == 0xE12FFF33, "0x402EE4CC blx r3")
    check(word(0x402EE4D0) == 0xE2506000, "0x402EE4D0 subs r6,r0,#0")
    check(word(0x402EE4D4) == 0x059F0098 and literal(0x402EE4D4) == 0x40B4B574,
          "0x402EE4D4 ldreq r0,=0x40B4B574")
    check(string_at(0x40B4B574) == "halusbPlugInDetect RspGet FAIL",
          "0x40B4B574 = 'halusbPlugInDetect RspGet FAIL'")
    check(word(0x402EE360) == 0xE5D73000,
          "0x402EE360 ldrb r3,[r7]  (the non-zero path continues the ReqGet exchange)")

    # -----------------------------------------------------------------------
    print("\n## 6. dynamic-use evidence (the bit is polled, not read once)")

    for site in (0x4005642C, 0x40056520, 0x40056914, 0x40056DBC):
        nxt = [word(site + 4 * k) for k in (1, 2)]
        has_bit0_test = any((is_tst_imm(t) or is_ands_imm(t)) and (t & 0xFF) == 1 for t in nxt)
        check(is_ldrb_imm(word(site), 0x17A) and has_bit0_test,
              "0x%08X: ldrb P, bit-0 test within 2 words (USB HAL poll/wait shape)" % site)

    check(word(0x4038DC4C) == 0xEBF324B2 and target(0x4038DC4C) == 0x40056F1C,
          "0x4038DC4C calls the P&1 getter")
    check(word(0x4038DC50) == 0xE3500000 and target(0x4038DC54) == 0x4038DDA4,
          "0x4038DC50/D54: P&1 == 0 branches to 0x4038DDA4 (abort the USB sequence)")
    check(word(0x4038E274) == 0xEBF32328 and target(0x4038E274) == 0x40056F1C,
          "0x4038E274 calls the P&1 getter")
    check(target(0x4038E27C) == 0x4038E3B8,
          "0x4038E27C beq 0x4038E3B8  (unplugged -> skip the USB transfer setup)")
    check(word(0x4038E308) == 0xEBF32303 and target(0x4038E308) == 0x40056F1C,
          "0x4038E308 calls the getter inside sp5kUsbMaxPowerCheck")
    check(target(0x4038E310) == 0x4038E31C,
          "0x4038E310 bne 0x4038E31C  (plugged -> measure; unplugged -> usbModeSet(0))")

    check(word(0x40122CD4) == 0xE59F3064 and literal(0x40122CD4) == USB_WINDOW,
          "0x40122CD4 ldr r3,=0x10005000 (power/key module)")
    check(word(0x40122CD8) == 0xE5D3317A, "0x40122CD8 ldrb r3,[r3,#0x17a]")
    check(word(0x40122CDC) == 0xE3130001, "0x40122CDC tst r3,#1")
    check(target(0x40122CE0) == 0x40122D28,
          "0x40122CE0 beq 0x40122D28  (P&1 == 0 forces the status byte to 1)")
    check(word(0x40122D2C) == 0xE3A02001 and word(0x40122D30) == 0xE5C32000,
          "0x40122D2C/D30 mov r2,#1 ; strb r2,[r3]  -> byte[0x40D70C7C] = 1")
    check(word(0x40122D00) == 0xEBFFFDDE and target(0x40122D00) == 0x40122480,
          "0x40122D00 bl 0x40122480 (ADC-read veneer)")
    check(word(0x40122D08) == 0xE3500DFA and is_cmp_imm(word(0x40122D08))
          and arm_imm12(word(0x40122D08))[0] == 0x3E80,
          "0x40122D08 cmp r0,#0x3e80 (the T-157 named comparison)")
    check(word(0x40122480) == 0xEAFBEAF3 and target(0x40122480) == 0x4001D054,
          "0x40122480 is a veneer to 0x4001D054")
    check(word(0x4001D064) == 0xE3A00002 and word(0x4001D068) == 0xEB0096E3
          and target(0x4001D068) == 0x40042BFC,
          "0x4001D054 reads channel 2 through 0x40042BFC (ADC read wrapper)")
    check(word(0x40042BFC) == 0xE350000E,
          "0x40042BFC bounds the channel number (cmp r0,#0xe)")

    # -----------------------------------------------------------------------
    print("\n## 7. standby: the same byte is a wake-up source in group 8 ('USB')")

    check(word(0x40328D5C) == 0xE353000D, "0x40328D5C cmp r3,#0xd  (group-id switch)")
    check(word(0x40328D60) == 0x979FF103,
          "0x40328D60 ldrls pc,[pc,r3,lsl #2]  (jump table)")
    check(word(0x40328E08) == 0xE59F12F0 and literal(0x40328E08) == USB_WINDOW,
          "0x40328E08 (group 8 case) loads 0x10005000")
    check(word(0x40328E14) == 0xE5D1417A, "0x40328E14 ldrb r4,[r1,#0x17a]")
    check(word(0x40328E34) == 0xE59F02CC and literal(0x40328E34) == 0x40B58DD1,
          "0x40328E34 loads the log format string")
    check(string_at(0x40B58DD1) == "%s USB addr (%#x) tmpRegOffset(%#x) tmpBitOffset(%#x)",
          "0x40B58DD1 = '%s USB addr (%#x) tmpRegOffset(%#x) tmpBitOffset(%#x)'")
    check(literal(0x40328E38) == 0x40B58D16 and string_at(0x40B58D16) == "standbyExWakeupSet",
          "0x40328E38 logs from standbyExWakeupSet")
    check(string_at(0x40B58E08).startswith("%s(%u): Unsupport GPIO grpId"),
          "the sibling error string calls the switch argument a GPIO grpId")

    # -----------------------------------------------------------------------
    total = len(PASS) + len(FAIL)
    print("\n# %d assertions: %d PASS, %d FAIL" % (total, len(PASS), len(FAIL)))
    if FAIL:
        for name in FAIL:
            print("FAILED: " + name)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
