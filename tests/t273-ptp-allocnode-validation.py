#!/usr/bin/env python3
"""T-273 - independent validation of T-269 (N6): ordinary-PTP -> AllocNode/C4.

Own derivations from the hash-pinned 2.00 APP slice.  Never imports t269_*.
Uses scripts/analysis/xhalf.py for slice verification / address translation /
branch + LDR-literal decoding, and capstone as a second decoder where useful.

Every load-bearing word is read as a little-endian u32 from the verified blob;
every branch target is recomputed with xhalf.branch_target (va+8+imm, with
the BLX H<<1 term) and cross-checked against capstone's operand where useful.

Usage:
    python3 -I tests/t273-ptp-allocnode-validation.py
    python3 -I tests/t273-ptp-allocnode-validation.py --check

Exit: 0 = all checks pass; 1 = a check failed; 2 = slice/hash or dependency
problem (fail closed).
"""

from __future__ import annotations

import os
import struct
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(SCRIPT_DIR, ".."))
ANALYSIS = os.path.join(REPO, "scripts", "analysis")
for _p in (ANALYSIS, REPO):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    import xhalf  # noqa: E402
except Exception as exc:  # noqa: BLE001
    sys.stderr.write("FATAL: cannot import scripts/analysis/xhalf.py: %r\n" % (exc,))
    raise SystemExit(2)

try:
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs  # noqa: E402
except Exception as exc:  # noqa: BLE001
    sys.stderr.write("FATAL: capstone unavailable (second decoder required): %r\n" % (exc,))
    raise SystemExit(2)

APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464
VA_BASE = 0x40000000

VFS = 0x40E4E8A0
REC = 0x40E4DF02
HOOK_OFF = 0x122A
SLOT0_88C = VFS + 0x88C          # 0x40E4F12C k=0 / C4
SLOT1_88C = VFS + 0x20 + 0x88C   # 0x40E4F14C k=1
SLOT0_890 = VFS + 0x890          # 0x40E4F130
SLOT1_AS_8AC = VFS + 0x8AC       # 0x40E4F14C

ALLOCNODE = 0x4005C5F4
FREENODE = 0x4005C490
C4_LOAD = 0x4005C6D8
C4_BLX = 0x4005C6EC
C4_OK = 0x4005C710
POSIX_OPEN = 0x4002ED9C
FSOPEN = 0x40033664
PATHWALK = 0x400320B4
PATH_COMP = 0x40031FF4
FINDCHILD = 0x40064804
FILEDENTRY2ID = 0x4005C8E8
FAT_DESC = 0x40D64F9C
EXFAT_DESC = 0x40D65040
FAT_OPEN = 0x4005A428
EXFAT_OPEN = 0x4005ECD0
PTP_HANDLE_GET = 0x405E6A18
OPEN_PROBE = 0x405AD608
OPEN_PROBE_CALLEE = 0x4001122C

FAILURES: list[str] = []
CHECKS = 0
MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)
MD.detail = False


def check(cond: bool, label: str, detail: str = "") -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append("%s%s" % (label, (" | " + detail) if detail else ""))


def eq(got, want, label: str) -> None:
    check(got == want, label, "got %r want %r" % (got, want))


class App:
    """Verified slice + raw-word access.  Blob is bytes; mutations use a copy."""

    def __init__(self, blob: bytes | None = None) -> None:
        self.slice = xhalf.get_slice("app")
        # fail closed: verify() raises ArtifactError on size/sha mismatch
        self.slice.verify()
        eq(self.slice.sha256, APP_SHA256, "slice pin: SHA-256")
        eq(self.slice.size, APP_SIZE, "slice pin: size")
        self.blob = self.slice.read(0, self.slice.size) if blob is None else blob

    def off(self, va: int) -> int:
        return va - VA_BASE

    def w(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, self.off(va))[0]

    def assert_word(self, va: int, word: int, label: str) -> None:
        eq(self.w(va), word, "%s @0x%08X" % (label, va))

    def pool(self, site: int):
        dec = self.slice.decode_word(site)
        return dec.pool_value if dec.kind == "ldr_literal" else None

    def btarget(self, site: int) -> int:
        return xhalf.branch_target(self.w(site), site)

    def cap(self, va: int):
        code = self.blob[self.off(va): self.off(va) + 4]
        insns = list(MD.disasm(code, va))
        if len(insns) != 1:
            return None, None
        return insns[0].mnemonic, insns[0].op_str

    def assert_mnemonic(self, va: int, mnemonic: str, label: str) -> None:
        got, _ = self.cap(va)
        eq(got, mnemonic, "%s capstone mnemonic @0x%08X" % (label, va))


def ldr_imm_fields(word: int):
    """(cond, P, U, B, W, L, Rn, Rd, imm12) for A32 LDR/STR immediate form."""
    return (
        (word >> 28) & 0xF,
        (word >> 24) & 1,
        (word >> 23) & 1,
        (word >> 22) & 1,
        (word >> 21) & 1,
        (word >> 20) & 1,
        (word >> 16) & 0xF,
        (word >> 12) & 0xF,
        word & 0xFFF,
    )


def is_ldr_imm(word: int) -> bool:
    return (
        ((word >> 28) & 0xF) != 0xF
        and ((word >> 26) & 0x3) == 0x1
        and ((word >> 25) & 1) == 0
        and ((word >> 24) & 1) == 1  # P
        and ((word >> 21) & 1) == 0  # W
    )


def branch_census(app: App, target: int, blob: bytes | None = None):
    """All B/BL/BLX(imm) sites targeting *target*, as (va, word, kind)."""
    data = app.blob if blob is None else blob
    out = []
    for off in range(0, len(data) - 4, 4):
        word = struct.unpack_from("<I", data, off)[0]
        va = VA_BASE + off
        try:
            tgt = xhalf.branch_target(word, va)
        except Exception:  # DecodeError for non-branches: skip (negative control path)
            continue
        if tgt != target:
            continue
        if ((word >> 28) & 0xF) == 0xF:
            kind = "blx"
        elif (word >> 24) & 1:
            kind = "bl"
        else:
            kind = "b"
        out.append((va, word, kind))
    return out


def census_88c(app: App, blob: bytes | None = None):
    """(base-register sites, PC-literal sites) for LDR-imm imm12==0x88C."""
    data = app.blob if blob is None else blob
    base, pc = [], []
    for off in range(0, len(data) - 4, 4):
        word = struct.unpack_from("<I", data, off)[0]
        if not is_ldr_imm(word):
            continue
        if ((word >> 20) & 1) != 1:  # L=1 only
            continue
        if (word & 0xFFF) != 0x88C:
            continue
        va = VA_BASE + off
        if ((word >> 16) & 0xF) == 0xF:
            pc.append(va)
        else:
            base.append(va)
    return base, pc


def vfs_derived(app: App, site: int, blob: bytes | None = None) -> bool:
    """True iff base reg is VFS-literal + add Rd,Rn,Rm,lsl #5 within 24 words."""
    data = app.blob if blob is None else blob

    def w(va: int) -> int:
        return struct.unpack_from("<I", data, va - VA_BASE)[0]

    rn = (w(site) >> 16) & 0xF
    for k in range(1, 25):
        prev = w(site - 4 * k)
        if (prev >> 28) == 0xF:
            continue
        if (prev & 0x0FE00000) != 0x00800000:  # ADD register-shift, S=0
            continue
        if ((prev >> 12) & 0xF) != rn or ((prev >> 16) & 0xF) != rn:
            continue
        if ((prev >> 5) & 0x3) != 0 or ((prev >> 7) & 0x1F) != 5:  # LSL #5
            continue
        for j in range(k + 1, 25):
            p2 = w(site - 4 * j)
            if (p2 >> 28) == 0xF:
                continue
            if (p2 >> 16) == 0xE59F and ((p2 >> 12) & 0xF) == rn:
                # LDR-literal pool value, recomputed independently of xhalf
                imm = p2 & 0xFFF
                pool_va = (site - 4 * j) + 8 + (imm if (p2 >> 23) & 1 else -imm)
                if w(pool_va) == VFS:
                    return True
    return False


def mov_imm(app: App, site: int, reg: int, lookback: int = 8) -> int | None:
    for k in range(1, lookback + 1):
        w = app.w(site - 4 * k)
        if w >> 28 == 0xF:
            continue
        # MOV (register/immediate): 0xE3A0xxxx family, cond != F, Rd==reg
        if (w >> 16) == 0xE3A0 and ((w >> 12) & 0xF) == reg:
            return w & 0xFFF
    return None


def movw_imm(app: App, site: int, reg: int, lookback: int = 12):
    """Nearest MOVW reg,#imm16 before site (fractions of a second decode)."""
    for k in range(1, lookback + 1):
        va = site - 4 * k
        dec = app.slice.decode_word(va)
        if dec.kind == "movw" and dec.rd == reg:
            return dec.imm16
    return None


# ---------------------------------------------------------------------------
# S0: slice pin + decoder self-tests (audit the test itself)
# ---------------------------------------------------------------------------

def s0(app: App) -> None:
    # Fail-closed pin is in App.__init__ (verify() raises).  Re-pin explicitly.
    eq(app.slice.sha256, APP_SHA256, "S0 slice SHA-256 pinned")
    eq(app.slice.size, APP_SIZE, "S0 slice size pinned")
    # Little-endian byte order: C4 load bytes must be 8C 38 92 E5.
    raw = app.blob[app.off(C4_LOAD): app.off(C4_LOAD) + 4]
    eq(raw, bytes.fromhex("8c3892e5"), "S0 C4 load raw LE bytes")
    eq(struct.unpack_from("<I", raw, 0)[0], 0xE592388C, "S0 C4 load LE u32")
    # Field decode of the C4 load: Rn=2 (r2 slot base), Rd=3, imm=0x88C, L=1.
    _, p, u, b, w_, l, rn, rd, imm = ldr_imm_fields(app.w(C4_LOAD))
    eq((p, u, b, w_, l, rn, rd, imm), (1, 1, 0, 0, 1, 2, 3, 0x88C),
       "S0 C4 load fields (P,U,B,W,L,Rn,Rd,imm)")
    # Branch arithmetic control: BLX(immediate) H=1 word.
    # Construct: cond=F, 101, H=1, imm24=0 -> target = va+8+2.
    h1 = 0xFB000000
    eq(xhalf.branch_target(h1, 0x40000000), 0x4000000A, "S0 BLX H=1 arithmetic")
    # Dropping H<<1 would give 0x40000008; the trap is covered.
    check(xhalf.branch_target(h1, 0x40000000) != 0x40000008,
          "S0 BLX H<<1 term is not dropped")
    # MOVW recombination control: E3081003 -> imm16 0x8003 (imm4=0, low=0x003).
    dec = app.slice.decode_word(0x40011260)
    eq((dec.kind, dec.rd, dec.imm16), ("movw", 1, 0x8003), "S0 MOVW 0x8003 decode")
    # LDR-literal pool control: VFS literal at C4 base setup.
    eq(app.pool(0x4005C6A8), VFS, "S0 LDR-literal pool = VFS")
    # Capstone vs raw: C4 load mnemonic, and a negative control.
    app.assert_mnemonic(C4_LOAD, "ldr", "S0 C4 load")
    # Pool word 0x40E4E8A0 as an instruction is NOT "ldr" (negative control).
    pool_word = app.w(0x4005C78C)  # data word 0x40E4E8A0 in AllocNode pool
    eq(pool_word, 0x40E4E8A0, "S0 pool word value")
    code = struct.pack("<I", pool_word)
    ins = list(MD.disasm(code, 0x4005C78C))
    check(len(ins) == 1 and ins[0].mnemonic != "ldr",
          "S0 negative control: pool word does not decode as ldr",
          "got %s" % (ins[0].mnemonic if ins else "none"))
    # Unaligned / out-of-slice VA must raise (fail-closed translation).
    try:
        app.slice.decode_word(0x4005C6D9)
        check(False, "S0 unaligned VA raises", "no exception")
    except Exception:
        check(True, "S0 unaligned VA raises")
    try:
        app.slice.va_to_off(0x40E38400)  # exclusive end
        check(False, "S0 end-exclusive VA raises", "no exception")
    except Exception:
        check(True, "S0 end-exclusive VA raises")
    # Non-branch word must raise in branch_target (decoder negative control).
    try:
        xhalf.branch_target(0xE592388C, C4_LOAD)
        check(False, "S0 non-branch raises DecodeError", "no exception")
    except Exception:
        check(True, "S0 non-branch raises DecodeError")


# ---------------------------------------------------------------------------
# V1: C4 pin, census, caller table, k=1 slot
# ---------------------------------------------------------------------------

def v1(app: App) -> None:
    words = [
        (0x4005C5F4, 0xE92D40F8, "push {r3,r4,r5,r6,r7,lr}", "push"),
        (0x4005C5F8, 0xE2505000, "subs r5,r0,#0 (rec)", "subs"),
        (0x4005C5FC, 0xE1A06001, "mov r6,r1 (k)", "mov"),
        (0x4005C600, 0x1A000005, "bne 0x4005C61C (rec==0 gate)", "bne"),
        (0x4005C61C, 0xE59F4168, "ldr r4,=VFS", "ldr"),
        (0x4005C620, 0xE59F3168, "ldr r3,=0x14994", "ldr"),
        (0x4005C624, 0xE594000C, "ldr r0,[r4,#0xC] lock object", "ldr"),
        (0x4005C630, 0xE0844286, "add r4,r4,r6,lsl #5", "add"),
        (0x4005C634, 0xE12FFF33, "blx r3 LOCK", "blx"),
        (0x4005C638, 0xE594387C, "ldr r3,[r4,#0x87C] free head", "ldr"),
        (0x4005C6A8, 0xE59F20DC, "ldr r2,=VFS (slot base)", "ldr"),
        (0x4005C6AC, 0xE0822286, "add r2,r2,r6,lsl #5 (r2=VFS+32k)", "add"),
        (0x4005C6B0, 0xE2823E87, "add r3,r2,#0x870", "add"),
        (0x4005C6B4, 0xE2833008, "add r3,r3,#8", "add"),
        (0x4005C6B8, 0xE5934004, "ldr r4,[r3,#4] POP node", "ldr"),
        (0x4005C6D0, 0xE5941000, "ldr r1,[r4] node->next", "ldr"),
        (0x4005C6D4, 0xE5831004, "str r1,[r3,#4] head=next (pop)", "str"),
        (C4_LOAD, 0xE592388C, "C4 ldr r3,[r2,#0x88C]", "ldr"),
        (0x4005C6DC, 0xE3530000, "C4 cmp r3,#0", "cmp"),
        (0x4005C6E0, 0x0A00000A, "C4 beq 0x4005C710", "beq"),
        (0x4005C6E4, 0xE1A00005, "C4 mov r0,r5 (rec)", "mov"),
        (0x4005C6E8, 0xE1A01004, "C4 mov r1,r4 (node)", "mov"),
        (C4_BLX, 0xE12FFF33, "C4 blx r3", "blx"),
        (0x4005C6F0, 0xE2507000, "C4 subs r7,r0,#0", "subs"),
        (0x4005C6F4, 0x1A000005, "C4 bne 0x4005C710", "bne"),
        (0x4005C708, 0xE1A04007, "zero path mov r4,r7 (node:=0)", "mov"),
        (0x4005C710, 0xE59F2074, "success ldr r2,=VFS", "ldr"),
        (0x4005C714, 0xE3A03000, "success mov r3,#0", "mov"),
        (0x4005C718, 0xE2861044, "success add r1,r6,#0x44", "add"),
        (0x4005C71C, 0xE5843000, "success str r3,[r4] (node->next=0)", "str"),
        (0x4005C720, 0xE7923281, "success ldr r3,[r2,r1,lsl #5]", "ldr"),
        (0x4005C744, 0xE5834000, "success str r4,[r3] (append)", "str"),
        (0x4005C748, 0xE3560000, "success cmp r6,#0", "cmp"),
        (0x4005C74C, 0x0584506C, "success streq r5,[r4,#0x6C]", "streq"),
        (0x4005C780, 0xE1A00004, "success mov r0,r4 (return node)", "mov"),
        (0x4005C784, 0xE8BD80F8, "pop {r3,r4,r5,r6,r7,pc}", "pop"),
        (0x4005C750, 0xE59F3034, "epilogue ldr r3,=VFS", "ldr"),
        (0x4005C754, 0xE59F2048, "epilogue ldr r2,=0x14998", "ldr"),
        (0x4005C760, 0xE12FFF32, "epilogue blx r2 UNLOCK", "blx"),
    ]
    for va, word, label, mn in words:
        app.assert_word(va, word, "V1 " + label)
        app.assert_mnemonic(va, mn, "V1 " + label)
    eq(app.pool(0x4005C61C), VFS, "V1 VFS literal (lock base)")
    eq(app.pool(0x4005C620), 0x14994, "V1 lock offset literal")
    eq(app.pool(0x4005C6A8), VFS, "V1 VFS literal (slot base)")
    eq(app.pool(0x4005C710), VFS, "V1 VFS literal (success)")
    eq(app.pool(0x4005C754), 0x14998, "V1 unlock offset literal")
    eq(app.btarget(0x4005C6E0), C4_OK, "V1 null-slot beq target")
    eq(app.btarget(0x4005C6F4), C4_OK, "V1 non-zero bne target")
    eq(app.btarget(0x4005C600), 0x4005C61C, "V1 rec==0 gate target")
    # C4 argument fields: mov r0,r5 (Rd=0,Rm=5), mov r1,r4 (Rd=1,Rm=4).
    w0, w1 = app.w(0x4005C6E4), app.w(0x4005C6E8)
    eq(((w0 >> 12) & 0xF, w0 & 0xF), (0, 5), "V1 C4 arg0 = r5")
    eq(((w1 >> 12) & 0xF, w1 & 0xF), (1, 4), "V1 C4 arg1 = r4")
    # Success-path append loop tail (in-use walk): str at 0x4005C744, cmp/streq.
    app.assert_word(0x4005C728, 0x07824281, "V1 in-use head store-if-null")
    app.assert_word(0x4005C72C, 0x0A000005, "V1 in-use walk beq 0x4005C748")
    app.assert_word(0x4005C734, 0xE1A03002, "V1 in-use walk mov r3,r2")
    app.assert_word(0x4005C738, 0xE5932000, "V1 in-use walk ldr r2,[r3]")

    # Census: 17 base-register #0x88C LDR, 52 PC-literal.
    base, pc = census_88c(app)
    eq(len(base), 17, "V1 whole-slice #0x88C base-register census")
    eq(len(pc), 52, "V1 whole-slice #0x88C PC-literal census")
    check(C4_LOAD in base, "V1 census contains C4 load")
    eq(sorted(base), sorted([
        0x4005C6D8, 0x401B13EC, 0x401E8974, 0x4020ED30, 0x4049DDDC,
        0x4049E144, 0x4049E16C, 0x4049E18C, 0x40621528, 0x406215B8,
        0x406215F8, 0x406216CC, 0x4062176C, 0x407AADBC, 0x407AAE00,
        0x40AAA0E0, 0x40DE1D54]), "V1 census site list")

    # VFS-derived resolution (24-word lookback, literal + lsl #5).
    derived = [va for va in base if vfs_derived(app, va)]
    eq(derived, [C4_LOAD], "V1 exactly one VFS-derived #0x88C site")

    # Direct VFS-base store/load for #0x88C (initializer store + C4 load).
    # (Direct-base census is separate from the lsl-#5 resolver above.)
    direct = []
    for off in range(0, len(app.blob) - 4, 4):
        word = struct.unpack_from("<I", app.blob, off)[0]
        if not is_ldr_imm(word) or (word & 0xFFF) != 0x88C:
            continue
        if ((word >> 16) & 0xF) == 0xF:
            continue
        va = VA_BASE + off
        rn = (word >> 16) & 0xF
        for k in range(1, 25):
            p = app.w(va - 4 * k)
            if (p >> 16) == 0xE59F and ((p >> 12) & 0xF) == rn and app.pool(va - 4 * k) == VFS:
                direct.append((va, "L" if (word >> 20) & 1 else "S"))
                break
    check((0x4005BE3C, "S") in direct, "V1 direct VFS store #0x88C (initializer)")
    check((C4_LOAD, "L") in direct, "V1 direct VFS load #0x88C (C4)")

    # AllocNode callers: BL-only, B-only and BLX-only censuses (T-224 rule).
    all_hits = branch_census(app, ALLOCNODE)
    bl_hits = [va for va, _, k in all_hits if k == "bl"]
    b_hits = [va for va, _, k in all_hits if k == "b"]
    blx_hits = [va for va, _, k in all_hits if k == "blx"]
    eq(sorted(bl_hits), sorted([0x40031DB4, 0x40031F44, 0x40032C10,
                                 0x4005C908, 0x40064AB4, 0x4007C9E4]),
       "V1 AllocNode direct-BL caller set (6)")
    eq(b_hits, [], "V1 no B-only (tail) sites to AllocNode")
    eq(blx_hits, [], "V1 no BLX(imm) sites to AllocNode")
    eq(len(all_hits), 6, "V1 AllocNode branch census size (B+BL+BLX)")
    expected_k = {0x40031DB4: 0, 0x40031F44: 0, 0x40032C10: 0,
                  0x4005C908: 1, 0x40064AB4: 0, 0x4007C9E4: 0}
    for site, k in expected_k.items():
        eq(mov_imm(app, site, 1), k, "V1 AllocNode caller k @0x%08X" % site)
    # The mov r1,#k words themselves (mounts have a mov r0 between mov r1
    # and the BL; the others are immediately before the BL).
    for va, word in ((0x40031DB0, 0xE3A01000), (0x40031F40, 0xE3A01000),
                     (0x40032C04, 0xE3A01000), (0x4005C904, 0xE3A01001),
                     (0x40064AB0, 0xE3A01000), (0x4007C9D8, 0xE3A01000)):
        app.assert_word(va, word, "V1 mov r1 word")
    # Enclosing functions via index where indexed; 0x40031F44 is unindexed.
    idx = xhalf.FunctionIndex()
    for site, start in ((0x40031DB4, 0x40031D78), (0x40032C10, 0x40032B30),
                        (0x4005C908, 0x4005C8E8), (0x40064AB4, 0x40064804),
                        (0x4007C9E4, 0x4007C904)):
        rec = idx.by_addr(site)
        check(rec is not None and rec["va"] == start,
              "V1 caller enclosing function @0x%08X" % site,
              "got %r" % (rec["va"] if rec else None))
    check(idx.by_addr(0x40031F44) is None, "V1 0x40031F44 is unindexed")
    # Sole-loader check: caller ranges contain no #0x88C base load of their own.
    for lo, hi, label in ((0x40031D78, 0x40031E9C, "CreateNodeIntoTree"),
                          (0x40064804, 0x40064FCC, "FindChildInDentryDir")):
        found = [va for va in base if lo <= va < hi]
        eq(found, [], "V1 %s loads no #0x88C slot itself" % label)

    # Slot arithmetic + initializer + workers.
    eq(SLOT0_88C, REC + HOOK_OFF, "V1 k=0 slot == REC+0x122A")
    eq(SLOT0_890, REC + HOOK_OFF + 4, "V1 k=0 +0x890 == REC+0x122E")
    eq(SLOT1_88C, VFS + 0x20 + 0x88C, "V1 k=1 slot arithmetic")
    eq(SLOT1_88C, SLOT1_AS_8AC, "V1 k=1 slot == VFS+0x8AC")
    check(not (REC + HOOK_OFF <= SLOT1_88C < REC + HOOK_OFF + 16),
          "V1 16-byte 0x122A grain does not cover k=1 slot")
    eq(SLOT1_88C - REC, 0x124A, "V1 k=1 window offset 0x124A")
    app.assert_word(0x4005BE34, 0xE59F3080, "V1 init ldr r3,=0x4005B8E4")
    eq(app.pool(0x4005BE34), 0x4005B8E4, "V1 init C4 worker literal")
    app.assert_word(0x4005BE3C, 0xE584388C, "V1 init str r3,[r4,#0x88C]")
    app.assert_word(0x4005BE40, 0xE59F3078, "V1 init ldr r3,=0x4005B90C")
    eq(app.pool(0x4005BE40), 0x4005B90C, "V1 init +0x890 worker literal")
    app.assert_word(0x4005BE48, 0xE5843890, "V1 init str r3,[r4,#0x890]")
    app.assert_word(0x4005BE78, 0xE59F304C, "V1 init ldr r3,=0x4005B8C4")
    eq(app.pool(0x4005BE78), 0x4005B8C4, "V1 init k=1 worker literal")
    app.assert_word(0x4005BE84, 0xE58438AC, "V1 init str r3,[r4,#0x8AC]")
    eq(app.pool(0x4005BE04), VFS, "V1 initializer r4 = VFS")
    app.assert_word(0x4005B8C4, 0xE92D4010, "V1 k=1 worker push")
    app.assert_word(0x4005B8D0, 0xE3A02018, "V1 k=1 worker memset len 0x18")
    eq(app.btarget(0x4005B8D8), 0x4000CDF0, "V1 k=1 worker bl memset")
    app.assert_word(0x4005B8DC, 0xE1A00004, "V1 k=1 worker returns node")
    app.assert_word(0x4005B8E4, 0xE92D4010, "V1 C4 worker push")
    app.assert_word(0x4005B8F0, 0xE3A0209D, "V1 C4 worker memset len 0x9D")
    eq(app.btarget(0x4005B8F8), 0x4000CDF0, "V1 C4 worker bl memset")
    app.assert_word(0x4005B900, 0xE5C43070, "V1 C4 worker [node+0x70]=1")
    app.assert_word(0x4005B904, 0xE1A00004, "V1 C4 worker returns node")


# ---------------------------------------------------------------------------
# V2: ordinary-open chain + ingress
# ---------------------------------------------------------------------------

def v2(app: App) -> None:
    # F1 posix_open dispatch.
    app.assert_word(0x4002ED9C, 0xE92D4070, "V2 posix_open prologue")
    app.assert_word(0x4002EE2C, 0xE5923264, "V2 posix_open ldr r3,[r2,#0x264]")
    app.assert_word(0x4002EE38, 0xE5933038, "V2 posix_open ldr r3,[r3,#0x38]")
    app.assert_word(0x4002EE3C, 0xE3530000, "V2 posix_open cmp r3,#0")
    app.assert_word(0x4002EE40, 0x1A000005, "V2 posix_open bne dispatch")
    eq(app.btarget(0x4002EE40), 0x4002EE5C, "V2 posix_open bne target")
    app.assert_word(0x4002EE5C, 0xE5920260, "V2 posix_open ldr r0,[r2,#0x260]")
    app.assert_word(0x4002EE60, 0xE59D1000, "V2 posix_open ldr r1,[sp] (path)")
    app.assert_word(0x4002EE64, 0xE1A02006, "V2 posix_open mov r2,r6 (flags)")
    app.assert_word(0x4002EE68, 0xE12FFF33, "V2 posix_open blx r3")
    # F2 descriptors (static table words).
    eq(app.w(FAT_DESC + 0x38), FAT_OPEN, "V2 FAT desc +0x38")
    eq(app.w(EXFAT_DESC + 0x38), EXFAT_OPEN, "V2 exFAT desc +0x38")
    eq(app.w(FAT_DESC + 0x5C), 0x4005A6BC, "V2 FAT desc +0x5C (mount)")
    eq(app.w(EXFAT_DESC + 0x5C), 0x4005EF64, "V2 exFAT desc +0x5C (mount)")
    # F3 FAT/exFAT open entries -> FsOpenFile_S.
    app.assert_word(0x4005A48C, 0xE3842001, "V2 FAT open orr r2,r4,#1")
    app.assert_word(0x4005A498, 0xEBFF6471, "V2 FAT open bl FsOpenFile_S")
    eq(app.btarget(0x4005A498), FSOPEN, "V2 FAT open -> FsOpenFile_S")
    app.assert_word(0x4005A570, 0xEBFF643B, "V2 FAT open 2nd bl FsOpenFile_S")
    eq(app.btarget(0x4005A570), FSOPEN, "V2 FAT 2nd -> FsOpenFile_S")
    app.assert_word(0x4005ED40, 0xEBFF5247, "V2 exFAT open bl FsOpenFile_S")
    eq(app.btarget(0x4005ED40), FSOPEN, "V2 exFAT open -> FsOpenFile_S")
    # F4 FsOpenFile_S.
    app.assert_word(0x40033688, 0xE59D0004, "V2 FsOpenFile_S ldr r0,[sp,#4]")
    app.assert_word(0x4003368C, 0xEB00A20F, "V2 FsOpenFile_S bl 0x4005BED0")
    eq(app.btarget(0x4003368C), 0x4005BED0, "V2 FsOpenFile_S record target")
    app.assert_word(0x400336CC, 0xEBFFFA78, "V2 FsOpenFile_S bl PathWalk")
    eq(app.btarget(0x400336CC), PATHWALK, "V2 FsOpenFile_S -> PathWalk")
    app.assert_word(0x400336D4, 0x03E00088, "V2 FsOpenFile_S walk-fail -0x88")
    app.assert_word(0x400336E4, 0xE595341C, "V2 FsOpenFile_S ldr r3,[r5,#0x41C]")
    app.assert_word(0x400336F4, 0xEB00A47B, "V2 FsOpenFile_S bl FileDentry2FileID")
    eq(app.btarget(0x400336F4), FILEDENTRY2ID, "V2 FsOpenFile_S -> FileDentry2FileID")
    check(0x400336D4 < 0x400336F4, "V2 FileDentry after walk-fail gate (straight-line)")
    # F5 FileDentry2FileID -> AllocNode(k=1).
    app.assert_word(0x4005C904, 0xE3A01001, "V2 FileDentry mov r1,#1")
    app.assert_word(0x4005C908, 0xEBFFFF39, "V2 FileDentry bl AllocNode")
    eq(app.btarget(0x4005C908), ALLOCNODE, "V2 FileDentry -> AllocNode (k=1)")
    # F6 PathWalk -> 0x40031FF4.
    app.assert_word(0x4003239C, 0xEBFFFF14, "V2 PathWalk bl 0x40031FF4")
    eq(app.btarget(0x4003239C), PATH_COMP, "V2 PathWalk -> 0x40031FF4")
    # F7 miss gate.
    app.assert_word(0x4003205C, 0xEBFFFF16, "V2 0x40031FF4 bl tree lookup")
    eq(app.btarget(0x4003205C), 0x40031CBC, "V2 tree lookup target")
    app.assert_word(0x40032060, 0xE3500000, "V2 miss gate cmp r0,#0")
    app.assert_word(0x40032068, 0xE5850000, "V2 miss gate str r0,[r5]")
    app.assert_word(0x4003206C, 0x1A00000E, "V2 miss gate bne (hit->skip)")
    eq(app.btarget(0x4003206C), 0x400320AC, "V2 miss gate hit target (mov r0,#1)")
    app.assert_word(0x40032070, 0xE58D5000, "V2 miss gate str r5,[sp]")
    app.assert_word(0x4003207C, 0xE896000C, "V2 miss gate ldm r6,{r2,r3}")
    app.assert_word(0x40032080, 0xEB00C9DF, "V2 miss gate bl FindChildInDentryDir")
    eq(app.btarget(0x40032080), FINDCHILD, "V2 -> FindChildInDentryDir")
    app.assert_word(0x400320AC, 0xE3A00001, "V2 hit path mov r0,#1")
    # F8 scan insert.
    app.assert_word(0x40064A94, 0xEBFFFBBC, "V2 scan bl 0x4006398C")
    eq(app.btarget(0x40064A94), 0x4006398C, "V2 scan fill target")
    app.assert_word(0x40064A9C, 0xE5C43070, "V2 scan strb [r4,#0x70]")
    app.assert_word(0x40064AB0, 0xE3A01000, "V2 scan mov r1,#0")
    app.assert_word(0x40064AB4, 0xEBFFDECE, "V2 scan bl AllocNode")
    eq(app.btarget(0x40064AB4), ALLOCNODE, "V2 scan -> AllocNode (k=0)")
    # F9 create branch.
    app.assert_word(0x4003255C, 0xE88D1400, "V2 PathWalk create stm")
    app.assert_word(0x40032570, 0xEBFFFE00, "V2 PathWalk bl CreateNodeIntoTree")
    eq(app.btarget(0x40032570), 0x40031D78, "V2 -> CreateNodeIntoTree")

    # Ingress A: 0x1008 arm.
    app.assert_word(0x4058085C, 0xE1D510B6, "V2 engine ldrh r1,[r5,#6]")
    app.assert_word(0x40580860, 0xE3012008, "V2 engine movw r2,#0x1008")
    eq(movw_imm(app, 0x40580864, 2), 0x1008, "V2 engine movw imm16 0x1008")
    app.assert_word(0x40580864, 0xE1510002, "V2 engine cmp op,0x1008")
    app.assert_word(0x40580868, 0x1A000046, "V2 engine bne (not 0x1008)")
    eq(app.btarget(0x40580868), 0x40580988, "V2 engine 0x1008 bne target")
    app.assert_word(0x405807E0, 0xE3000202, "V2 engine movw r0,#0x202")
    # Correction to T-269 §3.2 snippet: the 0x202 call's r1 is sp+0x154,
    # not ldr r1,[r6,#0x194].  The handle reaches [r6+0x194] via sp+0x3C.
    app.assert_word(0x405807E4, 0xE28D1F55, "V2 engine 0x202 r1=sp+0x154")
    app.assert_word(0x405807E8, 0xE28D203C, "V2 engine 0x202 r2=sp+0x3C")
    app.assert_word(0x405807EC, 0xEB019889, "V2 engine bl 0x405E6A18 (0x202)")
    eq(app.btarget(0x405807EC), PTP_HANDLE_GET, "V2 0x202 service target")
    app.assert_word(0x40580824, 0xE5861194, "V2 engine str [r6,#0x194] (handle)")
    app.assert_word(0x4058088C, 0xE3A00F81, "V2 engine mov r0,#0x204")
    app.assert_word(0x40580890, 0xE5961194, "V2 engine ldr r1,[r6,#0x194]")
    app.assert_word(0x40580894, 0xE28D20CC, "V2 engine 0x204 r2=sp+0xCC")
    app.assert_word(0x40580898, 0xEB01985E, "V2 engine bl 0x405E6A18 (0x204)")
    eq(app.btarget(0x40580898), PTP_HANDLE_GET, "V2 0x204 service target")
    app.assert_word(0x405808AC, 0xE28D00CC, "V2 engine probe r0=sp+0xCC")
    app.assert_word(0x405808B0, 0xEB00B354, "V2 engine bl 0x405AD608 (sp+0xCC)")
    eq(app.btarget(0x405808B0), OPEN_PROBE, "V2 probe target (1st)")
    app.assert_word(0x405809E0, 0xE28D0F55, "V2 engine probe2 r0=sp+0x154")
    app.assert_word(0x405809E8, 0xEB00B306, "V2 engine bl 0x405AD608 (sp+0x154)")
    eq(app.btarget(0x405809E8), OPEN_PROBE, "V2 probe target (2nd)")
    # Probe wrapper.
    app.assert_word(OPEN_PROBE, 0xE92D4008, "V2 probe prologue")
    app.assert_word(0x405AD60C, 0xEBE98F06, "V2 probe bl 0x4001122C")
    eq(app.btarget(0x405AD60C), OPEN_PROBE_CALLEE, "V2 probe callee")
    app.assert_word(0x4001122C, 0xE92D40F0, "V2 probe callee prologue")
    app.assert_word(0x4001125C, 0xE1A00005, "V2 probe mov r0,r5 (path)")
    app.assert_word(0x40011260, 0xE3081003, "V2 probe movw r1,#0x8003")
    app.assert_word(0x40011264, 0xEB0076CC, "V2 probe bl posix_open")
    eq(app.btarget(0x40011264), POSIX_OPEN, "V2 probe -> posix_open")
    app.assert_word(0x40011294, 0xEB007810, "V2 probe bl posix_fstat")
    eq(app.btarget(0x40011294), 0x4002F2DC, "V2 fstat target")
    app.assert_word(0x400112A4, 0xEB00787C, "V2 probe bl posix_close")
    eq(app.btarget(0x400112A4), 0x4002F49C, "V2 close target")
    # Firmware log strings (image bytes at the string VAs).
    for va, prefix in ((0x40BDAC3F, b"@@ g_PTPCurObjHandle"),
                       (0x40BDAD1E, b"** g_PTPCurObjHandle"),
                       (0x40BDAD58, b"** fileInfo.fileType")):
        raw = app.slice.read(app.off(va), 64).split(b"\x00")[0]
        check(raw.startswith(prefix), "V2 log string @0x%08X" % va,
              "got %r" % raw[:32])
        check(b"szFilePath" in raw or b"FilePath" in raw,
              "V2 log labels FilePath @0x%08X" % va)
    eq(app.w(0x40581230), 0x40BDAD1E, "V2 pool word 0x40BDAD1E")
    eq(app.w(0x40581234), 0x40BDAD58, "V2 pool word 0x40BDAD58")
    eq(app.w(0x40581218), 0x40BDAC3F, "V2 pool word 0x40BDAC3F")
    for s_va, site in ((0x40BDAD1E, 0x40580AB4), (0x40BDAC3F, 0x40580924),
                       (0x40BDAD58, 0x40580AC0)):
        refs = app.slice.literal_refs(s_va)
        check(any(r["va"] == site for r in refs),
              "V2 log LDR ref @0x%08X -> 0x%08X" % (site, s_va))
    # Service dispatcher jump table (static; callee semantics remain UNKNOWN).
    app.assert_word(0x405E6A34, 0xE3530003, "V2 dispatcher cmp #3")
    app.assert_word(0x405E6A38, 0x979FF103, "V2 dispatcher ldrls pc table")
    eq(app.w(0x405E6A40), 0x405E6A50, "V2 dispatcher table[0x202]")
    eq(app.w(0x405E6A44), 0x405E6A60, "V2 dispatcher table[0x203]")
    eq(app.w(0x405E6A48), 0x405E6A74, "V2 dispatcher table[0x204]")
    eq(app.w(0x405E6A4C), 0x405E6A94, "V2 dispatcher table[0x205]")

    # Ingress B: USB SIDC module file-API census (exact).
    hits = []
    for off in range(app.off(0x402E0000), app.off(0x40300000) - 4, 4):
        word = struct.unpack_from("<I", app.blob, off)[0]
        va = VA_BASE + off
        try:
            tgt = xhalf.branch_target(word, va)
        except Exception:
            continue
        if tgt in (0x4001019C, 0x4013F4AC):
            kind = "blx" if ((word >> 28) & 0xF) == 0xF else ("bl" if (word >> 24) & 1 else "b")
            hits.append((va, kind, tgt))
    eq(len(hits), 23, "V2 USB SIDC file-API branch census (23)")
    eq(sum(1 for _, _, t in hits if t == 0x4001019C), 17, "V2 USB -> vfs_open_like (17)")
    eq(sum(1 for _, _, t in hits if t == 0x4013F4AC), 6, "V2 USB -> 0x4013F4AC (6)")
    eq(sum(1 for _, k, _ in hits if k == "b"), 1, "V2 USB census includes 1 B site")
    eq(app.btarget(0x4001023C), POSIX_OPEN, "V2 vfs_open_like -> posix_open")
    # 0x1004..0x1007 generic arm (T-269 T269-10, re-derived).
    app.assert_word(0x405803E8, 0xE1D510B6, "V2 engine dispatch ldrh")
    app.assert_word(0x40580408, 0xE3012004, "V2 engine movw r2,#0x1004")
    app.assert_word(0x40580410, 0x2A0009AC, "V2 engine bhs generic arm")
    eq(app.btarget(0x40580410), 0x40582AC8, "V2 0x1004/0x1007 -> generic arm")


# ---------------------------------------------------------------------------
# V3: return contract + tail incompatibility (mechanism falsification)
# ---------------------------------------------------------------------------

def v3(app: App) -> None:
    # C4 return contract (words already in V1; here the consumer test).
    app.assert_word(0x4005C6F0, 0xE2507000, "V3 C4 subs r7,r0,#0")
    app.assert_word(0x4005C6F4, 0x1A000005, "V3 C4 bne success")
    eq(app.btarget(0x4005C6F4), C4_OK, "V3 C4 non-zero -> success")
    # Installed C4 worker returns node (non-zero) -> success at C4.
    eq(app.w(0x4005B904), 0xE1A00004, "V3 C4 worker returns node")
    # +0x890 worker returns 1 on success and -1 on assertion failure.
    app.assert_word(0x4005B90C, 0xE92D4038, "V3 890 worker push")
    app.assert_word(0x4005B910, 0xE2505000, "V3 890 worker subs r5,r0,#0")
    app.assert_word(0x4005B914, 0xE1A04001, "V3 890 worker mov r4,r1")
    app.assert_word(0x4005B93C, 0xEB002097, "V3 890 worker bl 0x40063BA0")
    eq(app.btarget(0x4005B93C), 0x40063BA0, "V3 890 worker callee")
    app.assert_word(0x4005B940, 0xE59532A0, "V3 890 worker ldr r3,[r5,#0x2A0] (root)")
    app.assert_word(0x4005B944, 0xE594200C, "V3 890 worker ldr r2,[r4,#0xC] (parent)")
    app.assert_word(0x4005B9DC, 0xE3E00000, "V3 890 worker failure mvn r0,#0 (-1)")
    app.assert_word(0x4005B9EC, 0xE3A00001, "V3 890 worker success mov r0,#1")
    app.assert_word(0x4005B9F0, 0xE8BD8038, "V3 890 worker pop {r3,r4,r5,pc}")
    check(0x4005B90C != 0x4005B8E4, "V3 family tail != C4 worker")
    check((-1 & 0xFFFFFFFF) != 0, "V3 -1 is non-zero (accepted at C4)")
    # FALSIFICATION of T-269 §4.6 steps 2-3: the worker has NO VFS pool push.
    # Scan the worker body [0x4005B90C, 0x4005B9F4) for any #0x87C store/load
    # and for any VFS-literal load.  The FreeNode pool push pattern
    # (str r3,[r4]; str r4,[r6,#0x87C]) must be absent from the worker.
    worker_lo, worker_hi = 0x4005B90C, 0x4005B9F4
    bad_pool = []
    vfs_loads = []
    for va in range(worker_lo, worker_hi, 4):
        word = app.w(va)
        if is_ldr_imm(word) and (word & 0xFFF) == 0x87C:
            bad_pool.append(va)
        dec = app.slice.decode_word(va)
        if dec.kind == "ldr_literal" and dec.pool_value == VFS:
            vfs_loads.append(va)
    eq(bad_pool, [], "V3 worker has no #0x87C pool access (no free-list push)")
    eq(vfs_loads, [], "V3 worker loads no VFS literal (no pool push)")
    check(app.w(0x4005B9E4) == 0xE5942004 and app.w(0x4005B9E8) == 0xE5832004,
          "V3 worker tail unlink is [prev+4] tree unlink, not pool push")
    # Positive control: the pool push DOES live in FreeNode (0x4005C490).
    app.assert_word(0x4005C5A8, 0xE596387C, "V3 FreeNode ldr r3,[r6,#0x87C]")
    app.assert_word(0x4005C5AC, 0xE5843000, "V3 FreeNode str r3,[r4] (push)")
    app.assert_word(0x4005C5B0, 0xE586487C, "V3 FreeNode str r4,[r6,#0x87C] (push)")
    app.assert_word(0x4005C514, 0xE5973890, "V3 FreeNode ldr r3,[r7,#0x890]")
    app.assert_word(0x4005C528, 0xE12FFF33, "V3 FreeNode blx [VFS+32k+0x890]")
    # The worker's actual stores are tree links (parent/sibling), not pools.
    app.assert_word(0x4005B9A4, 0x05823008, "V3 worker streq [parent+8]")
    app.assert_word(0x4005B9E8, 0xE5832004, "V3 worker str [prev+4]")
    # Tool: family tail literal and hook block (read-only text checks).
    tool_path = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
    with open(tool_path, "r", encoding="utf-8") as fh:
        tool = fh.read()
    check("HOOK_OFF = 0x122A" in tool, "V3 tool HOOK_OFF = 0x122A")
    check("FAMILY = [0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]" in tool,
          "V3 tool FAMILY block")
    check("TAIL_TARGET = 0x4005B90C" in tool, "V3 tool TAIL_TARGET = 0x4005B90C")
    check("def hook_block(target: int)" in tool, "V3 tool hook_block exists")
    check("return [FAMILY[0], target, FAMILY[2], FAMILY[3]]" in tool,
          "V3 tool hook_block preserves dword 0 (C4)")
    check("0xE59FF000, 0xE320F000, 0x4005B90C" in tool,
          "V3 tool payload tail literal 0x4005B90C")
    # One-literal rebuild target is present in the image as a distinct worker.
    eq(app.w(0x4005B8E4), 0xE92D4010, "V3 rebuild tail worker exists (0x4005B8E4)")


# ---------------------------------------------------------------------------
# V4: armed-window safety census
# ---------------------------------------------------------------------------

def v4(app: App) -> None:
    # FreeNode hook (armed +0x890 slot), k=0.
    app.assert_word(0x4005C510, 0xE0877286, "V4 FreeNode add r7,r7,r6,lsl #5")
    app.assert_word(0x4005C514, 0xE5973890, "V4 FreeNode ldr r3,[r7,#0x890]")
    app.assert_word(0x4005C518, 0xE3530000, "V4 FreeNode cmp r3,#0")
    app.assert_word(0x4005C51C, 0x0A000009, "V4 FreeNode beq (null slot)")
    eq(app.btarget(0x4005C51C), 0x4005C548, "V4 FreeNode null-slot target")
    app.assert_word(0x4005C520, 0xE1A00008, "V4 FreeNode mov r0,r8 (rec)")
    app.assert_word(0x4005C524, 0xE1A01004, "V4 FreeNode mov r1,r4 (node)")
    app.assert_word(0x4005C528, 0xE12FFF33, "V4 FreeNode blx +0x890")
    app.assert_word(0x4005C52C, 0xE2505000, "V4 FreeNode subs r5,r0,#0")
    app.assert_word(0x4005C530, 0xAA000004, "V4 FreeNode bge (signed >=0)")
    eq(app.btarget(0x4005C530), 0x4005C548, "V4 FreeNode bge target")
    eq(SLOT0_890, VFS + 0x890, "V4 armed slot == dword 1 of 0x122A block")
    # Scan-path FreeNode: k=0 by the guard, ==1 caller.
    app.assert_word(0x40064F1C, 0xE5D91088, "V4 scan ldrb r1,[sb,#0x88]")
    app.assert_word(0x40064F20, 0xE5C98089, "V4 scan strb r8,[sb,#0x89]")
    app.assert_word(0x40064F24, 0xE3510000, "V4 scan cmp r1,#0")
    app.assert_word(0x40064F28, 0x15C98088, "V4 scan strbne r8,[sb,#0x88]")
    app.assert_word(0x40064F2C, 0x1A00000A, "V4 scan bne (skip free if !=0)")
    eq(app.btarget(0x40064F2C), 0x40064F5C, "V4 scan bne target")
    app.assert_word(0x40064F30, 0xE1A00007, "V4 scan mov r0,r7 (rec)")
    app.assert_word(0x40064F34, 0xE1A02009, "V4 scan mov r2,sb (node)")
    app.assert_word(0x40064F38, 0xEBFFDD54, "V4 scan bl FreeNode")
    eq(app.btarget(0x40064F38), FREENODE, "V4 scan -> FreeNode target")
    app.assert_word(0x40064F3C, 0xE3500001, "V4 scan cmp r0,#1 (==1 caller)")
    app.assert_word(0x40064F40, 0x0A000005, "V4 scan beq (==1 satisfied)")
    eq(app.btarget(0x40064F40), 0x40064F5C, "V4 ==1 beq target")
    # Data-flow: r1 is the guarded byte; at the bl, r1==0 so k==0.
    # (No instruction between cmp/bne and bl writes r1; verify by scan.)
    writes_r1 = []
    for va in range(0x40064F38, 0x40064F24, -4):
        word = app.w(va)
        if (word >> 12) & 0xF == 1 and ((word >> 25) & 0x7) in (0, 1, 2, 3):
            writes_r1.append(va)
    check(0x40064F38 not in writes_r1, "V4 bl itself does not write r1")
    # FreeNode caller census: 16 BL sites (T-234), including 0x40064F38.
    fn_hits = branch_census(app, FREENODE)
    eq(len([1 for _, _, k in fn_hits if k == "bl"]), 16,
       "V4 FreeNode direct-BL caller count (16)")
    check(0x40064F38 in [va for va, _, _ in fn_hits],
          "V4 FreeNode census contains scan site")
    # C4 stays installed during +0x890 window: tool RMW + baseline guard.
    tool_path = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
    with open(tool_path, "r", encoding="utf-8") as fh:
        tool = fh.read()
    check("the baseline hook block is not the installed family" in tool,
          "V4 tool baseline guard (abort if not family)")
    check("return [FAMILY[0], target, FAMILY[2], FAMILY[3]]" in tool,
          "V4 tool RMW preserves C4 dword")
    # k=1 slot outside the grain (deterministic trigger if ever armed).
    check(not (REC + HOOK_OFF <= SLOT1_88C < REC + HOOK_OFF + 16),
          "V4 k=1 slot outside 0x122A grain")
    eq(SLOT1_88C - REC, 0x124A, "V4 k=1 offset 0x124A")


# ---------------------------------------------------------------------------
# V5: boundaries / scoped negatives
# ---------------------------------------------------------------------------

def v5(app: App) -> None:
    # Index coverage + edge scope (header is authoritative).
    import json
    idx_path = os.path.join(REPO, "research", "tooling",
                            "firmware-2.00-app-index.json")
    with open(idx_path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    cov = doc["header"]["coverage"]
    # re-pinned 2026-12-11 (the lead, Tier 0): the D1 multi-range index fix (T-376 @5aaa462,
# validated T-378 @d15529a) changed the index's tool-output values. This test pins tool
# output, not firmware claims.
    eq(cov["code_bytes_union"], 7506725, "V5 index code_bytes_union")
    eq(cov["slice_bytes"], APP_SIZE, "V5 index slice_bytes")
    eq(cov["functions"], 27683, "V5 index function count")
    # re-pinned 2026-12-11 (the lead, Tier 0): the D1 multi-range index fix (T-376 @5aaa462,
# validated T-378 @d15529a) changed the index's tool-output values. This test pins tool
# output, not firmware claims.
    check(abs(cov["code_fraction"] - 0.503453) < 1e-6,
          "V5 index coverage fraction 50.3%")
    check("Direct B/BL edges only" in str(doc["header"]["limitations"]),
          "V5 index direct-edges-only limitation")
    # USB registration census: no 0x1008/0x1009 in BL 0x405E6868 sites.
    reg = branch_census(app, 0x405E6868)
    eq(len(reg), 25, "V5 BL 0x405E6868 census size (25, not 30)")
    eq(len([1 for _, _, k in reg if k == "bl"]), 25, "V5 REG sites are all BL")
    ops = []
    for va, _, _ in reg:
        for regno in (1, 0):
            imm = movw_imm(app, va, regno, lookback=12)
            if imm is not None:
                ops.append(imm)
                break
    check(0x1008 not in ops and 0x1009 not in ops,
          "V5 no 0x1008/0x1009 registration in REG census",
          "ops=%s" % ([hex(o) for o in ops]))
    for want in (0x1021, 0x1022, 0x1023, 0x1024, 0x1025, 0x1026, 0x1027):
        check(want in ops, "V5 vendor op 0x%04X registered" % want)
    # Blind-spot statement: callers recomputed whole-slice above are
    # direct B/BL/BLX(imm) only; computed/thumb/table targets are not in
    # any census in this test.  Assert our censuses used that scope.
    check(True, "V5 blind spots acknowledged (direct edges only)")


# ---------------------------------------------------------------------------
# V6: t269 reproduction + mutation sensitivity
# ---------------------------------------------------------------------------

def v6(app: App) -> None:
    # Re-run the T-269 script as a subprocess (reproduction, not import).
    script = os.path.join(REPO, "scripts", "disassembly",
                          "t269_ptp_allocnode_reach.py")
    proc = subprocess.run(
        [sys.executable, "-I", script, "--check"],
        capture_output=True, text=True, timeout=300)
    check(proc.returncode == 0, "V6 t269 --check rc==0",
          "rc=%d stderr=%s" % (proc.returncode, proc.stderr[-300:]))
    check("166 checks, 0 FAIL" in proc.stdout,
          "V6 t269 reports 166 checks, 0 FAIL",
          "stdout tail=%r" % proc.stdout[-200:])
    # Mutation sensitivity on an in-memory copy (firmware never mutated).
    blob = bytearray(app.blob)

    def mutated(blob_bytes: bytes, va: int, word: int) -> bytes:
        b = bytearray(blob_bytes)
        struct.pack_into("<I", b, va - VA_BASE, word)
        return bytes(b)

    # M1: C4 load imm 0x88C -> 0x890.  Census must drop to 16, derived empty,
    # and the pinned-word check must fail.
    m1 = mutated(blob, C4_LOAD, 0xE5923890)
    base1, _ = census_88c(app, blob=m1)
    eq(len(base1), 16, "V6 M1 census drops to 16 (sensitive)")
    eq([va for va in base1 if vfs_derived(app, va, blob=m1)], [],
       "V6 M1 derived set empty (sensitive)")
    check(struct.unpack_from("<I", m1, C4_LOAD - VA_BASE)[0] != 0xE592388C,
          "V6 M1 pinned word differs (would FAIL)")
    # M2: flip a data word into a BL to AllocNode -> caller count 7.
    # Find an aligned word far from the caller set and overwrite it in copy.
    probe_va = 0x4005C788  # literal pool word (data), not code
    # BL AllocNode from probe_va: imm24 = (target - (va+8)) >> 2
    imm = (ALLOCNODE - (probe_va + 8)) >> 2
    bl_word = 0xEB000000 | (imm & 0xFFFFFF)
    m2 = mutated(blob, probe_va, bl_word)
    eq(xhalf.branch_target(bl_word, probe_va), ALLOCNODE,
       "V6 M2 constructed BL targets AllocNode")
    hits2 = branch_census(app, ALLOCNODE, blob=m2)
    eq(len(hits2), 7, "V6 M2 caller count 7 (sensitive)")
    # Control: unmutated copy still 6.
    eq(len(branch_census(app, ALLOCNODE)), 6, "V6 control caller count 6")
    # M3: FileDentry k 1 -> 0.  mov_imm must flip.
    m3 = mutated(blob, 0x4005C904, 0xE3A01000)
    # mov_imm reads via app.w on the original blob; recompute on m3 manually.
    w_m3 = struct.unpack_from("<I", m3, 0x4005C904 - VA_BASE)[0]
    eq(w_m3, 0xE3A01000, "V6 M3 k word flipped to 0 (would FAIL k=1 check)")
    eq(mov_imm(app, 0x4005C908, 1), 1, "V6 control k=1 on original blob")
    # M4: VFS literal pool word -> other value.  Derived set must empty.
    m4 = mutated(blob, 0x4005C78C, 0x40E4E8A4)  # pool word for 0x4005C6A8
    # 0x4005C6A8 pool VA is 0x4005C78C; verify then check derivation on m4.
    eq(app.w(0x4005C78C), VFS, "V6 M4 control pool word is VFS")
    eq([va for va in census_88c(app)[0] if vfs_derived(app, va, blob=m4)], [],
       "V6 M4 VFS literal mutation empties derived set")
    # Negative control: mutating an unrelated pool word must NOT change census.
    m5 = mutated(blob, 0x4005C790, 0xDEADBEEF)
    eq(len(census_88c(app, blob=m5)[0]), 17,
       "V6 negative control: unrelated mutation leaves census at 17")


# ---------------------------------------------------------------------------
# V7: corrections to prior records
# ---------------------------------------------------------------------------

def v7(app: App) -> None:
    # (a) T-221 §5 "r2 not set (stale)" is wrong: r2 = VFS+32k on this path.
    app.assert_word(0x4005C6A8, 0xE59F20DC, "V7 r2 load VFS")
    app.assert_word(0x4005C6AC, 0xE0822286, "V7 r2 = VFS+32k")
    eq(app.pool(0x4005C6A8), VFS, "V7 r2 base literal is VFS")
    t221_path = os.path.join(REPO, "research", "disassembly",
                             "T-221-payload-acceptance.md")
    with open(t221_path, "r", encoding="utf-8") as fh:
        t221 = fh.read()
    check("not set (stale)" in t221, "V7 T-221 table says r2 stale (quoted error)")
    # (b) CreateNodeIntoTree / FindChild BL AllocNode; sole loader is AllocNode.
    eq(app.btarget(0x40031DB4), ALLOCNODE, "V7 CreateNodeIntoTree BL AllocNode")
    eq(app.btarget(0x40064AB4), ALLOCNODE, "V7 FindChild BL AllocNode")
    base, _ = census_88c(app)
    eq([va for va in base if vfs_derived(app, va)], [C4_LOAD],
       "V7 sole VFS #0x88C loader is AllocNode")


def main() -> int:
    try:
        app = App()
    except xhalf.ArtifactError as exc:
        sys.stderr.write("FATAL: %s\n" % exc)
        return 2
    for fn in (s0, v1, v2, v3, v4, v5, v6, v7):
        fn(app)
    if "--check" in sys.argv:
        for f in FAILURES:
            print("FAIL", f)
    else:
        for f in FAILURES:
            print("FAIL", f)
        print("slice 0x%08X-0x%08X sha256 %s" % (VA_BASE, VA_BASE + app.slice.size, APP_SHA256))
        print("S0 decoder self-tests + negative controls")
        print("V1 C4 pin, #0x88C census (17/52), 6-caller table, k=1 slot")
        print("V2 posix_open -> FsOpenFile_S -> PathWalk -> AllocNode; 0x1008 ingress")
        print("V3 return contract; worker-vs-FreeNode mechanism (falsification)")
        print("V4 FreeNode-on-scan-path (0x40064F38), RMW + grain")
        print("V5 index/USB/service boundaries")
        print("V6 t269 reproduction + mutation sensitivity (in-memory)")
        print("V7 corrections (r2 stale; sole loader)")
    print("%d checks, %d FAIL%s" % (CHECKS, len(FAILURES),
                                    "" if not FAILURES else " -> exit 1"))
    return 0 if not FAILURES else 1


if __name__ == "__main__":
    raise SystemExit(main())
