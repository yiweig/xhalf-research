#!/usr/bin/env python3
"""T-432 focused re-validation — the split revision on the T-431 census.

Offline, read-only, Tier 0. Re-derives the eStage state-machine facts the
T-432 revision (design commit f11bbc5, research/patches/T-430-swap-design-rev2.md)
relies on W1-W3 from the APP slice bytes with an independent buf-based
decoder + Capstone as second decoder, checks the design text for W1-W7,
runs address/base mutants (standing gate: mutate ADDRESS/BASE, not only
the branch), and checks the Appendix B regression (validated substance
untouched except declared rows).

Not a re-run of the T-431 census/validator as sole evidence: those scripts
are corroboration only (re-run separately, recorded in the report).
This script's byte checks operate on an in-memory buffer so mutants bite.

Usage: .venv/bin/python3 tests/t432-validate.py [--self-test]
  default: hard checks + design-text checks + regression; exit 0 iff all
           hard checks pass.
  --self-test: additionally run the address/base mutants and report each
           caught; exit 0 iff all mutants are caught.
CONDITION items are reported, not counted as hard FAIL: they are explicitness
items for the dry-run plan / critic (see report W2/W4), not refutations.
"""
from __future__ import annotations

import hashlib
import struct
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts" / "analysis"))

import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM  # noqa: E402

VA_BASE = 0x40000000
DESIGN = REPO / "research" / "patches" / "T-430-swap-design-rev2.md"
DESIGN_COMMIT = "f11bbc5"
DESIGN_PRE = "f11bbc5^"
DESIGN_PATH = "research/patches/T-430-swap-design-rev2.md"

# ---------------------------------------------------------------------------
# buf-based A32 decoders (independent of xhalf.Slice.decode_word; mutants
# operate on a mutated copy of this buffer, never on the file)
# ---------------------------------------------------------------------------

def _w(blob: bytes, va: int) -> int:
    return struct.unpack_from("<I", blob, va - VA_BASE)[0]


def _sign(v: int, bits: int) -> int:
    return (v & ((1 << (bits - 1)) - 1)) - (v & (1 << (bits - 1)))


def is_branch(word: int) -> bool:
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5


def is_blx_imm(word: int) -> bool:
    return ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 0x7) == 0x5


def branch_target(word: int, va: int) -> int:
    if is_blx_imm(word):
        imm = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
        return (va + 8 + _sign(imm, 26)) & 0xFFFFFFFF
    if is_branch(word):
        return (va + 8 + _sign((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF
    raise ValueError("not a branch word")


def bl_target(blob: bytes, va: int):
    word = _w(blob, va)
    if is_branch(word) and ((word >> 24) & 1):
        return branch_target(word, va)
    return None


def b_target(blob: bytes, va: int):
    word = _w(blob, va)
    if is_branch(word) and not ((word >> 24) & 1):
        return branch_target(word, va)
    return None


def pool_value(blob: bytes, va: int):
    """Value of an LDR-literal at va (pool word), or None if not LDR-lit."""
    word = _w(blob, va)
    if ((word >> 28) & 0xF) == 0xF or ((word >> 26) & 0x3) != 0x1:
        return None
    if (word >> 25) & 1 or not ((word >> 24) & 1) or (word >> 22) & 1:
        return None
    if (word >> 21) & 1 or not ((word >> 20) & 1) or ((word >> 16) & 0xF) != 0xF:
        return None
    imm = word & 0xFFF
    pool_va = va + 8 + (imm if (word >> 23) & 1 else -imm)
    return _w(blob, pool_va)


def strb_offset(word: int):
    """STRB [Rn,#imm] offset for word form E5C4xxxx / E5C4 R3 etc."""
    if (word >> 24) != 0xE5 or ((word >> 20) & 0xF) != 0xC:
        return None
    return word & 0xFFF


def mov_imm(word: int):
    """MOV Rd,#imm (E3A0xxxx) -> (rd, imm) or None."""
    if (word >> 20) != 0xE3A:
        return None
    return (word >> 12) & 0xF, word & 0xFFF


def cmp_imm(word: int):
    """CMP Rn,#imm (E35xxxxx) -> (rn, imm) or None."""
    if (word >> 20) != 0xE35:
        return None
    return (word >> 16) & 0xF, word & 0xFFF


# ---------------------------------------------------------------------------
# check framework
# ---------------------------------------------------------------------------

RESULTS: list[tuple[str, str, bool, str]] = []  # (group, id, ok, detail)
CONDITIONS: list[tuple[str, str, bool, str]] = []


def check(group: str, cid: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((group, cid, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + cid + (("  " + detail) if detail else ""))
    return bool(ok)


def condition(cid: str, holds: bool, detail: str) -> None:
    CONDITIONS.append((cid, holds, detail))
    print(("COND-HOLDS " if holds else "COND-OPEN ") + cid + "  " + detail)


# ---------------------------------------------------------------------------
# byte checks (parameterised by blob so mutants can re-run them)
# ---------------------------------------------------------------------------

def byte_checks(blob: bytes, capstone_ok: bool) -> dict:
    """Run B-checks against blob; return {check_id: ok}."""
    out = {}

    def C(cid, ok, detail=""):
        out[cid] = bool(ok)
        return out[cid]

    # B2/B3 switch tables, derived from ldrls + preceding cmp bound
    # state switch: cmp r2,#4 @0x40498E28 ; ldrls @0x40498E2C
    C("B2-state-table",
      cmp_imm(_w(blob, 0x40498E28)) == (2, 4)
      and _w(blob, 0x40498E2C) >> 16 == 0x979F  # ldrls pc,[pc,r2,lsl#2]
      and [_w(blob, 0x40498E34 + 4 * i) for i in range(5)]
          == [0x40498E48, 0x40499024, 0x404990A8, 0x404992E0, 0x404991C4],
      "eStage1..5 bodies; eStage6 -> fallthrough return")
    # drawer switch: cmp r3,#6 @0x4047B5F8 ; ldrls @0x4047B5FC
    arms = [_w(blob, 0x4047B604 + 4 * i) for i in range(7)]
    arm_targets = [bl_target(blob, a) for a in arms]
    C("B3-drawer-table",
      cmp_imm(_w(blob, 0x4047B5F8)) == (3, 6)
      and arms == [0x4047B628, 0x4047B630, 0x4047B638, 0x4047B640,
                   0x4047B650, 0x4047B620, 0x4047B648]
      and arm_targets == [0x4058E69C, 0x4058E990, 0x4058EBD0, 0x4058EFCC,
                          0x4058F9FC, 0x4058E380, 0x4058F254],
      "idx0 eStage2 VerMsg, idx1 eStage3 PowerMsg, idx4 eStage6 Cancel, "
      "default Init 0x4058E380")

    # B4 eStage stores (address/base: [ctx+1] offsets)
    def store_is(va, imm):
        return strb_offset(_w(blob, va)) == 1 and mov_imm(_w(blob, va - 4)) in (
            (3, imm), (2, imm))

    C("B4-estage-stores",
      mov_imm(_w(blob, 0x40498F70)) == (3, 2)
      and strb_offset(_w(blob, 0x40498F74)) == 1
      and strb_offset(_w(blob, 0x4049906C)) == 1
      and mov_imm(_w(blob, 0x404990BC)) == (2, 4)
      and strb_offset(_w(blob, 0x404990C0)) == 1
      and mov_imm(_w(blob, 0x40498D10)) == (3, 6)
      and strb_offset(_w(blob, 0x40498D14)) == 1,
      "eStage=2 @0x40498F74, =3 @0x4049906C, =4 @0x404990C0, =6 @0x40498D14")

    # B5 pass compares cmp r6,#0 + bne
    C("B5-pass-compares",
      cmp_imm(_w(blob, 0x40498F5C)) == (6, 0)
      and b_target(blob, 0x40498F60) == 0x40498F8C
      and cmp_imm(_w(blob, 0x40499058)) == (6, 0)
      and b_target(blob, 0x40499060) == 0x40499094,
      "state1 + state2 r6==0 pass gates")

    # B6 version-gate calls, r2=0x2F
    C("B6-version-gate",
      mov_imm(_w(blob, 0x40498ECC)) == (2, 0x2F)
      and bl_target(blob, 0x40498ED0) == 0x40485F08
      and mov_imm(_w(blob, 0x40499040)) == (2, 0x2F)
      and bl_target(blob, 0x40499048) == 0x40485F08,
      "0x40498ED0 + 0x40499048 bl 0x40485F08, r2=0x2F both")

    # B7 copy + verify calls (state1)
    C("B7-copy-verify",
      bl_target(blob, 0x40498E98) == 0x401316B8
      and bl_target(blob, 0x40498EA8) == 0x40583FC0,
      "copy D:->H: 0x401316B8, verify 0x40583FC0")

    # B8 install boundary + zero BL in state3 segment before it
    seg_bl = [va for va in range(0x404990A8, 0x404990E0, 4)
              if bl_target(blob, va) is not None]
    C("B8-install-boundary",
      bl_target(blob, 0x404990E0) == 0x40485D00 and seg_bl == [],
      "0x404990E0 bl 0x40485D00; [0x404990A8,0x404990E0) has zero BL")

    # B9 cancel dispatch pools + beq routes
    C("B9-cancel-dispatch",
      _w(blob, 0x404992F8) == 0xF1000035
      and _w(blob, 0x40499308) == 0xF1000036
      and _w(blob, 0x40499328) == 0xF6000033
      and b_target(blob, 0x40498ACC) == 0x40498D78
      and b_target(blob, 0x40498B44) == 0x40498CD8,
      "0xF1000035->0x40498D78, 0xF6000033->0x40498CD8")

    # B10 back-key branch: eStage==1 vs !=1
    C("B10-backkey-branch",
      _w(blob, 0x40498DA0) == 0xE5D43001  # ldrb r3,[r4,#1] eStage
      and cmp_imm(_w(blob, 0x40498DA4)) == (3, 1)
      and b_target(blob, 0x40498DA8) == 0x40498DF0
      and bl_target(blob, 0x40498DE8) == 0x40452664,
      "bne 0x40498DF0 (post-verify); fallthrough bl 0x40452664 (stage1)")

    # B11 MSG-cancel segment: clear call, eStage=6 (B4), b to draw, return
    C("B11-msg-cancel",
      bl_target(blob, 0x40498D0C) == 0x4047E928
      and b_target(blob, 0x40498D18) == 0x40498BC8
      and _w(blob, 0x40498F84) == 0xE593C020  # ldr ip,[r3,#0x20] drawer load
      and _w(blob, 0x4049908C) == 0xE12FFF3C  # blx ip (drawer via [S+0x20])
      and mov_imm(_w(blob, 0x404992E0)) == (0, 1)
      and (_w(blob, 0x404992E8) >> 16) == 0xE8BD,  # pop {..,pc}
      "0x40498CD8 segment -> draw -> return 1 @0x404992E8")

    # B12 stage-1 divergence call sites
    C("B12-stage1-divergence",
      bl_target(blob, 0x40452688) == 0x40451084
      and bl_target(blob, 0x40127A54) == 0x401275C0
      and bl_target(blob, 0x40127A78) == 0x4015B928,
      "0x40452664->0x40451084; OpenPara checksum + uiDataSave BLs")

    # B14 stock CurrVer (2,0,6) Creator stores
    C("B14-currver-stock",
      mov_imm(_w(blob, 0x4048682C)) == (2, 6)
      and mov_imm(_w(blob, 0x40486830)) == (3, 1)
      and mov_imm(_w(blob, 0x4048683C)) == (3, 2)
      and strb_offset(_w(blob, 0x40486834)) == 0x46  # eStage=1
      and strb_offset(_w(blob, 0x40486854)) == 0x48  # CurrVer major=2
      and strb_offset(_w(blob, 0x4048685C)) == 0x49,  # CurrVer minor=0
      "Creator: eStage=1, CurrVer (2,0,6) at ctx+3..5")

    # B16 capstone second decoder on critical sites
    if capstone_ok:
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        sites = {
            0x40498E98: ("bl", "#0x401316b8"), 0x40498EA8: ("bl", "#0x40583fc0"),
            0x40498ED0: ("bl", "#0x40485f08"), 0x40499048: ("bl", "#0x40485f08"),
            0x404990E0: ("bl", "#0x40485d00"), 0x40498DE8: ("bl", "#0x40452664"),
            0x40498D0C: ("bl", "#0x4047e928"), 0x40452688: ("bl", "#0x40451084"),
        }
        ok = True
        for va, (mn, op) in sites.items():
            off = va - VA_BASE
            ins = next(md.disasm(blob[off:off + 4], va))
            ok = ok and ins.mnemonic == mn and ins.op_str == op
        C("B16-capstone-second", ok, "8 BL sites concur")
    else:
        C("B16-capstone-second", False, "capstone unavailable")

    return out


def whole_slice_install_callers(blob: bytes):
    callers = []
    for off in range(0, len(blob) - 3, 4):
        word = struct.unpack_from("<I", blob, off)[0]
        if ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5 \
                and ((word >> 24) & 1):
            va = VA_BASE + off
            if branch_target(word, va) == 0x40485D00:
                callers.append(va)
    return callers


# ---------------------------------------------------------------------------
# design-text checks (W1-W7)
# ---------------------------------------------------------------------------

def design_checks(text: str) -> None:
    import re as _re
    flat = _re.sub(r"\s+", " ", text)

    def has(s: str) -> bool:
        return _re.sub(r"\s+", " ", s) in flat

    # W1 — sitting-1 ending
    check("W1", "W1-ending-sequence",
          has("confirm screen REACHED") and has("VerMsgDrawer 0x4058E69C")
          and has("CANCEL") and has("power off")
          and has("NO INSTALL in sitting 1 under any outcome"),
          "§4.6 + §0 + §4 split")
    check("W1", "W1-forbidden-presses",
          has("0x404990E0 bl 0x40485D00")
          and has("eStage=3 OK") and has("forbidden presses"),
          "install boundary stated forbidden")
    check("W1", "W1-cancel-chain",
          has("0xF1000035") and has("0x40498D78") and has("0xF6000033")
          and has("0x40498CD8") and has("CancelDrawer 0x4058F9FC"),
          "compressed chain matches B9-B11 hops")
    check("W1", "W1-estage6-staged-file",
          has("eStage=6") and has("H:\\FW_TEMP.DAT` is left on")
          and has("unchanged/undeleted"),
          "terminal state + staged file left")

    # W2 — button discipline
    check("W2", "W2-table-ok-cancel",
          (has("OK at eStage=1 ONLY") or has("**OK** (posts `0xF1000036`"))
          and has("NEVER Cancel/Return at eStage=1")
          and has("0x40498DE8 bl 0x40452664")
          and has("B:\\USER_RES\\*.BIN"),
          "OK@1 / CANCEL@2 / never Cancel@1 + divergence")
    check("W2", "W2-drawer-cues",
          has("InitDrawer 0x4058E380") and has("VerMsgDrawer 0x4058E69C")
          and has("PowerMsgDrawer 0x4058E990")
          and has("ProcessDrawer"),
          "on-screen cues per drawer")
    check("W2", "W2-major-minor-note",
          has("2.00 -> 2.00") and has("%X.%02X -> %X.%02X")
          and has("state change"),
          "major/minor-only wording note + appearance cue")
    # T-431 §9 five conditions — substantive carrying
    check("W2", "W2-cond1-discipline",
          has("button-press discipline (hard procedure rule"),
          "explicit discipline in §4.6")
    check("W2", "W2-cond3-staged-file",
          has("staged `H:\\FW_TEMP.DAT` left unchanged")
          and has("left on the card, unchanged/undeleted"),
          "staged file remains, stated twice")
    check("W2", "W2-cond4-estage6-expected",
          has("state → eStage=6") and has("CancelDrawer 0x4058F9FC"),
          "expected post-cancel screen named (CancelDrawer/eStage=6)")
    # explicitness conditions (reported, not hard FAIL)
    condition("W2-cond2-visual-criterion",
              has("Version-message screen after verify+version pass"),
              "criterion stated as appearance/state change; visual ID "
              "itself is NOT statically validated (T-431 blind spot) — "
              "bench-confirm in the dry-run plan")
    condition("W2-cond4-stop-on-mismatch",
              ("stop-on-mismatch" in text) or ("stop on mismatch" in text),
              "no explicit 'stop on mismatch' sentence in §4.6; mismatch "
              "fails the O-SEEN/O-CANCEL patterns (fail-closed) and §4.8 "
              "stops on unexpected dialog — plan to say it explicitly")
    condition("W2-cond5-no-other-events",
              ("no other event" in text.lower()),
              "no explicit 'no other events between stages' sentence; "
              "§4.6 procedure is a closed OK/CANCEL list — plan to state "
              "the exclusion explicitly (event interleaving unprobed)")

    # W3 — outcome table
    check("W3", "W3-oseen-four-part",
          has("four-part requirement: pinned hash + verify-pass + "
              "version-pass + the confirm screen REACHED")
          and has("NO LONGER part of O-SEEN")
          and has("CANCEL executed") and has("power off"),
          "install removed from O-SEEN; CANCEL+power off required")
    check("W3", "W3-new-rows",
          has("O-CANCEL") and has("O-FORBID") and has("O-VIOL")
          and has("defined violation") and has("STOP. Do not proceed."),
          "O-CANCEL / O-FORBID / O-VIOL rows present")
    check("W3", "W3-recoveries-stated",
          has("Back out, power off (the sitting-1 terminus)")
          and has("CANCEL immediately")
          and has("treat as a live incident"),
          "every new row carries a recovery")

    # W4 — candidate statement
    check("W4", "W4-candidate-identity",
          has("genuine stock") and has("re-signed with the owner's key")
          and has("except") and has("version-scheme immediates"),
          "re-signed stock, qualified by the §6.2 except list")
    check("W4", "W4-flash-readiness-not-built",
          has("Flash-readiness: not yet built")
          and has("NO BUILD") and has("spec only"),
          "no existence / flash-ready overclaim")
    check("W4", "W4-version-gate",
          has("candidate `2.00.07` vs running `CurrVer 2.00.06`")
          and has("2.00.07 > 2.00.06")
          and has("Verify runs") and has("before"),
          "candidate version field exceeds CurrVer; verify before version")
    condition("W4-byte-identical-wording",
              not has("content byte-identical to stock; even a sitting-2"),
              "Appendix B row states unqualified 'content byte-identical "
              "to stock' — literally false (V1/V2/V3 + 0x1FC + V differ); "
              "§4.1 main text qualifies it with the except list. Critic "
              "wording fix; operative procedure (2.00.07) is unaffected")

    # W5 — sitting-2 charter
    check("W5", "W5-charter-go",
          has("### 4.8 Sitting 2") and has("own Tier-3 go")
          and has("No part of sitting 1's go covers sitting 2"),
          "own go, sitting-1 go covers nothing")
    check("W5", "W5-charter-sequence",
          has("Fresh power-on, re-prime, re-swap, verify, confirm, install"),
          "fresh sequence stated")
    check("W5", "W5-content-pinned",
          has("candidate's **content**") and has("install-go decision")
          and has("not a default")
          and has("not carried as a default"),
          "content pinned at the go, not a default")
    check("W5", "W5-sitting1-feeds-go",
          has("Sitting-1 result feeds the go/no-go")
          and has("necessary precedent"),
          "sitting-1 result is go/no-go input")
    check("W5", "W5-no-live-without-go",
          has("Any live step is Tier 3 with its own go")
          and has("none of which this revision ran"),
          "nothing licensed without its own go")

    # W6 — N1-N3 prose fixes
    check("W6", "W6-N1-brokenfw", has("benign `BrokenFW!` at the SetupMenu state"),
          "§0 names BrokenFW!, not the boot dialog")
    check("W6", "W6-N2-handler-naming",
          has("(`0x40498E98`)") and has("(`0x40498EA8`)")
          and has("BrokenFW!` at `0x40498F00`"),
          "§4.6 + torn trace name the SetupMenu handler")
    check("W6", "W6-N3-disambiguation",
          has("(boot-handler wording, T-429 V5 — the SetupMenu menu entry's "
              "fail state is `BrokenFW!`"),
          "§1.2 boot wording disambiguated")
    check("W6", "W6-appendixB-present",
          has("## Appendix B") and has("Invariant honored")
          and has("Target 10") or has("target **10**"),
          "Appendix B delta-only change log present")


def regression_checks() -> None:
    """Appendix B regression: validated substance untouched except declared."""
    try:
        pre = subprocess.run(
            ["git", "show", f"{DESIGN_PRE}:{DESIGN_PATH}"],
            cwd=REPO, capture_output=True, text=True, check=True).stdout
        post = subprocess.run(
            ["git", "show", f"{DESIGN_COMMIT}:{DESIGN_PATH}"],
            cwd=REPO, capture_output=True, text=True, check=True).stdout
        stat = subprocess.run(
            ["git", "show", "--stat", "--format=", DESIGN_COMMIT],
            cwd=REPO, capture_output=True, text=True, check=True).stdout
    except Exception as exc:  # git unavailable -> INCONCLUSIVE, not PASS
        check("W6", "W6-regression-git", False, f"git unavailable: {exc}")
        return

    check("W6", "W6-single-file",
          DESIGN_PATH in stat and stat.count(".md") == 1,
          "f11bbc5 touches only the design file")

    def rows(doc, tag):
        return [ln for ln in doc.splitlines() if ln.startswith(f"| **{tag}**")]

    for tag in ("S0", "S1", "S2", "S3", "S4"):
        check("W6", f"W6-{tag}-identical", rows(pre, tag) == rows(post, tag),
              f"{tag} death row byte-identical pre/post")
    check("W6", "W6-S5-recovery-unchanged",
          "Power cycle" in rows(post, "S5")[0]
          and "menu verify + CANCEL" in rows(post, "S5")[0],
          "S5 wording aligned, recovery unchanged")
    check("W6", "W6-S6-split",
          "sitting-2-only" in rows(post, "S6")[0]
          and "Sitting 1: power cycle" in rows(post, "S6")[0],
          "S6: install sitting-2-only; sitting-1 = power cycle")

    # validated-substance sentinels still present verbatim (D1-D11 discharge)
    sentinels = {
        "descriptor": "stock & ~(1 << 15)",
        "poc-lines": "lines 12–20",
        "o1": "{PA, pattern class, idx}",
        "o2": "Row 5 FIRST",
        "o3": "R40_hit & 0xFFF == 0x000",
        "coherence": "GO iff",
        "flash-headline": "recoverable by NONE of",
        "f104": "Cold-boot selection is from **flash, not from RAM**",
        "f105": "never rewrites",
    }
    for name, s in sentinels.items():
        check("W6", f"W6-sentinel-{name}", s in post,
              f"validated substance sentinel present: {name!r}")

    # working-tree design == f11bbc5 blob
    cur = DESIGN.read_bytes()
    check("W6", "W6-worktree-eq-commit",
          hashlib.sha256(cur).hexdigest()
          == hashlib.sha256(post.encode()).hexdigest(),
          "working tree design is the committed revision")


# ---------------------------------------------------------------------------
# mutants: address/base mutations must be caught (standing gate)
# ---------------------------------------------------------------------------

def self_test(blob: bytes, capstone_ok: bool) -> None:
    base = byte_checks(blob, capstone_ok)
    check("MUT", "MUT-base-all-pass", all(base.values()),
          f"unmutated {sum(base.values())}/{len(base)}")

    def mutated(va: int, new_word: int) -> bytes:
        b = bytearray(blob)
        struct.pack_into("<I", b, va - VA_BASE, new_word)
        return bytes(b)

    def word(va: int) -> int:
        return _w(blob, va)

    cases = [
        # address/base mutants (not branch-only)
        ("MB1-estage-store-base", 0x40498F74,
         (word(0x40498F74) & ~0xFFF) | 0x02),          # [ctx+1]->[ctx+2]
        ("MB2-drawer-load-base", 0x40498F84,
         (word(0x40498F84) & ~0xFFF) | 0x1C),          # [S+0x20]->[S+0x1c]
        ("MB3-state-table-bound", 0x40498E28,
         (word(0x40498E28) & ~0xFFF) | 0x05),          # cmp #4->#5
        ("MB4-install-target", 0x404990E0,
         word(0x404990E0) ^ 0x000100),                 # BL target != 0x40485D00
        ("MB5-version-r2", 0x40498ECC,
         (word(0x40498ECC) & ~0xFFF) | 0x10),          # r2 0x2F->0x10
        ("MB6-drawer-table-entry", 0x4047B614, 0x4047B620),  # idx4 arm -> default
        ("MB7-backkey-branch", 0x40498DA8,
         word(0x40498DA8)),                            # placeholder replaced below
    ]
    # MB7: retarget the bne to the stage-1 close (branch target mutant,
    # supplementary to the address mutants above)
    cases[-1] = ("MB7-backkey-branch", 0x40498DA8,
                 _encode_b(0x40498DA8, 0x40498DE8, word(0x40498DA8)))

    caught = 0
    for name, va, new_word in cases:
        res = byte_checks(mutated(va, new_word), capstone_ok)
        # caught iff at least one check that passed on base now fails
        newly_fail = [cid for cid, ok in res.items()
                      if base.get(cid) and not ok]
        ok = len(newly_fail) > 0
        caught += ok
        check("MUT", name, ok,
              f"caught by {newly_fail}" if ok else "NOT CAUGHT")
    check("MUT", "MUT-all-caught", caught == len(cases),
          f"{caught}/{len(cases)} mutants caught")


def _encode_b(va: int, target: int, old: int) -> int:
    imm = ((target - (va + 8)) >> 2) & 0xFFFFFF
    return (old & 0xFF000000) | imm


# ---------------------------------------------------------------------------

def main() -> int:
    self_mode = "--self-test" in sys.argv
    sl = xhalf.load_slice("app")  # hash + size verified, fails closed
    blob = sl.read(0, sl.size)
    print(f"APP slice SHA-256 {sl.sha256} size {sl.size} (verified)")
    check("B", "B1-slice", sl.sha256 ==
          "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
          and sl.size == 14_910_464, "hash/size pin")

    try:
        import capstone  # noqa: F401
        capstone_ok = True
    except Exception:
        capstone_ok = False

    res = byte_checks(blob, capstone_ok)
    for cid, ok in res.items():
        check("B", cid, ok, "re-derived from bytes")

    # B13 VerMsg major/minor-only format: sole literal user inside VerMsgDrawer
    fmt_users = [r["va"] for r in sl.literal_refs(0x40BDD503)]
    check("B", "B13-vermsg-format",
          fmt_users == [0x4058E700]
          and blob[0x40BDD503 - VA_BASE:0x40BDD503 - VA_BASE + 20]
          == b": %X.%02X -> %X.%02X",
          "two %X pairs only (major/minor); user inside 0x4058E69C drawer")
    # B15 staged-file literal users (independent xhalf API)
    h_users = [r["va"] for r in sl.literal_refs(0x40BAC252)]
    check("B", "B15-fwtemp-users",
          len(h_users) == 13 and 0x40498E8C in h_users
          and 0x404990D8 in h_users,
          "13 H:\\FW_TEMP.DAT LDR users reproduced")
    # B8b whole-slice A32 install callers (scope: A32 any-cond BL only;
    # Thumb scan is T-431's, cited as corroboration in the report)
    callers = whole_slice_install_callers(blob)
    check("B", "B8b-install-callers-a32",
          callers == [0x40486BE0, 0x404990E0],
          "A32 BL callers of 0x40485D00 = WiFi-OTA + stage-3 only")

    design_checks(DESIGN.read_text(encoding="utf-8"))
    regression_checks()

    if self_mode:
        self_test(blob, capstone_ok)

    hard_fail = [r for r in RESULTS if not r[2]]
    print(f"\n{len(RESULTS) - len(hard_fail)}/{len(RESULTS)} hard checks "
          f"passed; {len(CONDITIONS)} condition items "
          f"({sum(1 for c in CONDITIONS if c[1])} hold, "
          f"{sum(1 for c in CONDITIONS if not c[1])} open)")
    return 0 if not hard_fail else 1


if __name__ == "__main__":
    raise SystemExit(main())
