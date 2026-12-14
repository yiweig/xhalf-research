#!/usr/bin/env python3
"""T-409 — data-phase consumer of the registered H:\\ name (state+0x20).

Question (Linear XHF-649): does ANY ThreadX in-slice code perform an
fopen/fwrite-class creation/write of the H:\\<name> that opcode 0x9040
registers at state+0x20 (= 0x413DA534)?  Reproduce the consumer set of
state+0x20 and the file-op censuses with BYTE-LEVEL mutants (Failure X116:
self-tests must mutate bytes, not arithmetic; BL censuses must include
BLX(imm); ranges are push/pop-verified).

Read-only, offline, in-slice.  Imports xhalf for the hash-pinned slice
loader only; every decision-critical word is decoded here and every mutant
is a byte change fed back through a check.

Run:
    .venv/bin/python3 scripts/disassembly/t409_hwrite_consumer.py
    .venv/bin/python3 scripts/disassembly/t409_hwrite_consumer.py --self-test
"""

from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402

# ---- provenance (xhalf re-verifies size + SHA-256 on load) ------------------
SLICE = xhalf.load_slice("app")
BLOB = bytearray(SLICE._blob())
BASE = xhalf.VA_BASE  # 0x40000000 (PROVISIONAL)

APP_LO = 0x40000000
APP_HI = 0x40000000 + len(BLOB)

# ---- key VAs (all ranges end-exclusive) -------------------------------------
STATE_BASE = 0x413DA514
NAME_ADDR = 0x413DA534          # state+0x20 : the registered "H:\\<name>"
NAME_ECHO = 0x413DA537          # state+0x23 : reply reads after the "H:\\" prefix
GETTER = 0x40579E08             # ldr r0,=0x413DA534 ; bx lr
GETTER_POOL = 0x40579E10        # the single aligned word == NAME_ADDR

# file-API primitives (validated identities, T-407/T-026)
OPEN_WRAP = 0x4013F4AC          # b 0x4001019C (vfs_open_like), mode in r1
VFS_OPEN = 0x4001019C
FWRITE = 0x4013F598
CLOSE = 0x4013F604
UNLINK_THUNK = 0x40140948
UNLINK = 0x40010BE4

# site A/B (getter consumers), the reply builder, the 0x9040 case, verifier
SITE_A = 0x404DE174             # bl getter; log FW_UPDATE_START [name]
SITE_B = 0x404DE194             # bl getter; bl 0x404869cc
REPLY_BUILDER = 0x40579D00      # reads state+0x23 -> reply+4
WIFI_FW_FLOW = 0x404869CC       # push E92D40F0 ... pop 0x40486CDC
VERIFIER = 0x40583FC0           # NetLib_Wifisystem_OTAFWVerify ... pop 0x40584088
CASE_9040_LO = 0x4057E9E0
CASE_9040_HI = 0x4057EE40       # push-verified by T-407 (case extent)
CUST_DISPATCH = 0x4057AE4C      # Customer_Opration_Handle

TWO8 = 0x28


# ---- decoders (operate on a buffer so mutants are honoured) -----------------
def u32(buf: bytearray, va: int) -> int:
    return struct.unpack_from("<I", buf, va - BASE)[0]


def i32(buf: bytearray, va: int) -> int:
    return struct.unpack_from("<i", buf, va - BASE)[0]


def is_bl(w: int) -> bool:
    return (w & 0x0F000000) == 0x0B000000 and ((w >> 28) & 0xF) in range(0x10)


def is_blx_imm(w: int) -> bool:
    return (w & 0xFE000000) == 0xFA000000  # cond 0xF, 101x


def btn_target(w: int, va: int):
    """Return (kind, target) for a BL or BLX(imm) word, else None."""
    if is_blx_imm(w):
        off = (w & 0xFFFFFF) << 2
        if off & 0x02000000:
            off -= 0x04000000
        h = (w >> 24) & 1
        return ("BLX", va + 8 + off + (h << 1))
    if is_bl(w):
        off = w & 0xFFFFFF
        if off & 0x00800000:
            off -= 0x01000000
        return ("BL", va + 8 + (off << 2))
    return None


def encode_bl(va: int, target: int) -> int:
    off = target - (va + 8)
    if off % 4:
        raise ValueError("BL target not word aligned")
    imm = (off >> 2) & 0xFFFFFF
    return 0xEB000000 | imm


def ldr_lit_target(w: int, va: int):
    """Decode LDR (immediate, PC-relative, P=1,W=0,Rn=15,L=1). Return (tgt, rt)."""
    if ((w >> 26) & 3) != 1:
        return None
    if (w >> 25) & 1:
        return None
    if not (w >> 24) & 1:        # P must be 1
        return None
    if (w >> 21) & 1:            # W must be 0
        return None
    if not (w >> 20) & 1:        # L must be 1
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    pc = va + 8
    tgt = pc + imm if (w >> 23) & 1 else pc - imm
    return (tgt, (w >> 12) & 0xF)


def movw_imm(w: int):
    if (w & 0x0FF00000) == 0x03000000:
        return ((w >> 16) & 0xF) << 12 | (w & 0xFFF)
    return None


def ldr_lit_value(buf: bytearray, va: int):
    """Resolve an LDR-literal to (pool_va, loaded_value, rt): *dereference* the pool."""
    dec = ldr_lit_target(u32(buf, va), va)
    if dec is None:
        return None
    pool_va, rt = dec
    return (pool_va, u32(buf, pool_va), rt)


def cstr(buf: bytearray, va: int, cap: int = 160) -> bytes:
    off = va - BASE
    out = bytearray()
    while 0 <= off < len(buf) and len(out) < cap:
        b = buf[off]
        if b == 0:
            break
        out.append(b)
        off += 1
    return bytes(out)


# ---- censuses ---------------------------------------------------------------
def word_eq_sites(buf: bytearray, value: int):
    out = []
    n = len(buf) // 4
    for i in range(n):
        if struct.unpack_from("<I", buf, i * 4)[0] == value:
            out.append(BASE + i * 4)
    return out


def branch_callers(buf: bytearray, target: int):
    """ALL BL and BLX(imm) whose decoded target == target (whole slice)."""
    out = []
    n = len(buf) // 4
    for i in range(n):
        w = struct.unpack_from("<I", buf, i * 4)[0]
        bt = btn_target(w, BASE + i * 4)
        if bt and bt[1] == target:
            out.append((bt[0], BASE + i * 4))
    return out


def bl_in_range(buf: bytearray, lo: int, hi: int, targets):
    """BL/BLX(imm) in [lo,hi) whose target is in `targets` (name->addr map)."""
    hits = []
    for va in range(lo, hi, 4):
        bt = btn_target(u32(buf, va), va)
        if bt and bt[1] in targets:
            hits.append((va, bt[0], targets[bt[1]]))
    return hits


# ---- checks (each returns True/False; mutants flip one to False) ------------
def chk_getter_identity(buf: bytearray) -> bool:
    w = u32(buf, GETTER)
    dec = ldr_lit_target(w, GETTER)
    if dec is None:
        return False
    tgt, rt = dec
    if tgt != GETTER_POOL or rt != 0:
        return False
    if u32(buf, GETTER + 4) != 0xE12FFF1E:   # bx lr
        return False
    return u32(buf, GETTER_POOL) == NAME_ADDR


def chk_name_one_word(buf: bytearray) -> bool:
    sites = word_eq_sites(buf, NAME_ADDR)
    return sites == [GETTER_POOL]


def chk_getter_callers(buf: bytearray) -> bool:
    callers = branch_callers(buf, GETTER)
    return callers == [("BL", SITE_A), ("BL", SITE_B)]


def chk_getter_not_materialised(buf: bytearray) -> bool:
    # getter address must not appear as a data word or a movw immediate
    if word_eq_sites(buf, GETTER):
        return False
    for i in range(len(buf) // 4):
        if movw_imm(struct.unpack_from("<I", buf, i * 4)[0]) == (GETTER & 0xFFFF):
            return False
    return True


def chk_siteA_logs_name(buf: bytearray) -> bool:
    # bl getter ; mov r1,r0 ; ldr r0,=fmt ; bl printf-like
    if btn_target(u32(buf, SITE_A), SITE_A) != ("BL", GETTER):
        return False
    if u32(buf, SITE_A + 4) != 0xE1A01000:          # mov r1, r0
        return False
    dec = ldr_lit_value(buf, SITE_A + 8)
    if dec is None:
        return False
    _, fmt_va, _ = dec
    if b"MSG_UI_WIFI_APCMD_FW_UPDATE_START" not in cstr(buf, fmt_va):
        return False
    return btn_target(u32(buf, SITE_A + 12), SITE_A + 12) == ("BL", 0x40004064)


def chk_siteB_to_verifier(buf: bytearray) -> bool:
    if btn_target(u32(buf, SITE_B), SITE_B) != ("BL", GETTER):
        return False
    if btn_target(u32(buf, SITE_B + 4), SITE_B + 4) != ("BL", WIFI_FW_FLOW):
        return False
    # the name (r6 = r0 at entry) is passed to the verifier: mov r0,r6 ; bl verifier
    if u32(buf, 0x40486B20) != 0xE1A00006:          # mov r0, r6
        return False
    if btn_target(u32(buf, 0x40486B24), 0x40486B24) != ("BL", VERIFIER):
        return False
    # verifier logs "Verify OTA FW [%s]" and forwards to Linux (no local open)
    for va in range(VERIFIER, 0x40584088, 4):
        dec = ldr_lit_value(buf, va)
        if dec and b"Verify OTA FW [%s]" in cstr(buf, dec[1]):
            return True
    return False


def chk_consumers_no_fileop(buf: bytearray) -> bool:
    # neither the wifi-fw flow (push/pop-verified) nor the verifier open/write
    for lo, hi in ((WIFI_FW_FLOW, 0x40486CDC), (VERIFIER, 0x40584088)):
        if bl_in_range(buf, lo, hi, {OPEN_WRAP: "open", VFS_OPEN: "vfs_open",
                                     FWRITE: "fwrite"}):
            return False
    return True


def chk_9040_registration_only(buf: bytearray) -> bool:
    # 0x9040 case: writer memset/memcpy to state+0x20, probe open+close+unlink,
    # and NO fwrite.
    if u32(buf, 0x4057ECE4) != 0xE2850020:          # add r0,r5,#0x20 (memset dest)
        return False
    if u32(buf, 0x4057ED00) != 0xE2850020:          # add r0,r5,#0x20 (memcpy dest)
        return False
    ops = bl_in_range(buf, CASE_9040_LO, CASE_9040_HI,
                      {OPEN_WRAP: "open", FWRITE: "fwrite",
                       UNLINK_THUNK: "unlink", UNLINK: "unlink"})
    seen = {name for _, _, name in ops}
    if "fwrite" in seen:
        return False
    if "open" not in seen or "unlink" not in seen:
        return False
    return True


def chk_only_ptpip_fwrite_is_fixed(buf: bytearray) -> bool:
    # the sole fwrite BL in the PTPIP module writes a fixed RAM path, not the name
    fw = [va for _, va in branch_callers(buf, FWRITE) if 0x40577000 <= va < 0x40583000]
    if fw != [0x4057E218]:
        return False
    # path literal loaded just before: ldr? r0,=0x413DA6B5 (fixed), not NAME_ADDR
    dec = ldr_lit_value(buf, 0x4057E1D0)
    if dec is None:
        return False
    _, path_va, _ = dec
    return path_va == 0x413DA6B5 and path_va != NAME_ADDR


def base_trace_name_hits(buf: bytearray):
    """Bounded base-register trace over the 178 state-base LDR sites.
    Returns the set of (va, 'W'/'R', offset) accesses inside state+[0x20,0x28)."""
    hits = set()

    def writes_rd(w):
        if (w & 0x0C000000) == 0:
            op = (w >> 21) & 0xF
            if op in (0x8, 0x9, 0xA, 0xB):   # TST/TEQ/CMP/CMN: no Rd write
                return None
            return (w >> 12) & 0xF
        if (w & 0x0E000000) == 0x04000000 and (w >> 20) & 1:  # LDR writes Rt
            return (w >> 12) & 0xF
        return None

    def is_mov_reg(w):
        return (w & 0x0FEF0FF0) == 0x01A00000

    def is_add_imm(w):
        return (w & 0x0FE00000) == 0x02800000

    refs = SLICE.literal_refs(STATE_BASE)  # fixed (immutable) structural map
    for r in refs:
        va0, base = r["va"], r["rt"]
        regs = {base}
        end = min(va0 + 0x400, len(BLOB) + BASE)
        for va in range(va0 + 4, end, 4):
            w = u32(buf, va)
            bt = btn_target(w, va)
            if bt:  # any call clobbers r0-r3, r12
                for rr in (0, 1, 2, 3, 12):
                    regs.discard(rr)
                continue
            if is_mov_reg(w):
                rd, rm = (w >> 12) & 0xF, w & 0xF
                regs.discard(rd)
                if rm in regs:
                    regs.add(rd)
                continue
            if is_add_imm(w):
                rd, rn, imm = (w >> 12) & 0xF, (w >> 16) & 0xF, w & 0xFF
                if rn in regs and imm == 0:
                    regs.discard(rd)
                    regs.add(rd)
                elif rn in regs and 0x20 <= imm < 0x28:
                    hits.add((va, "W" if False else "ADD", imm))
                regs.discard(rd)
                continue
            if (w & 0x0E000000) == 0x04000000 and ((w >> 25) & 7) == 2:
                P, W, rn, imm, L = ((w >> 24) & 1, (w >> 21) & 1,
                                    (w >> 16) & 0xF, w & 0xFFF, (w >> 20) & 1)
                if P == 1 and W == 0 and rn in regs and 0x20 <= imm < 0x28:
                    hits.add((va, "R" if L else "W", imm))
                wr = writes_rd(w)
                if wr is not None:
                    regs.discard(wr)
                continue
            wr = writes_rd(w)
            if wr is not None:
                regs.discard(wr)
    return hits


def chk_base_trace_only_writer_and_reply(buf: bytearray) -> bool:
    hits = base_trace_name_hits(buf)
    # Expected: writer memset (0x4057ECE4 add), writer memcpy (0x4057ED00 add),
    # reply-builder read (0x40579D18 add r1,r4,#0x23 -> 0x413DA537 inside [0x20,0x28)? 0x23 yes)
    addrs = {h[0] for h in hits}
    return addrs == {0x4057ECE4, 0x4057ED00, 0x40579D18}


CHECKS = [
    ("getter identity (ldr r0,=0x413DA534; bx lr)", chk_getter_identity),
    ("state+0x20 has exactly one aligned word (getter pool)", chk_name_one_word),
    ("getter callers are exactly site A + site B", chk_getter_callers),
    ("getter address not materialised as data/movw", chk_getter_not_materialised),
    ("site A logs FW_UPDATE_START [name]", chk_siteA_logs_name),
    ("site B passes name to OTA verifier (no local open)", chk_siteB_to_verifier),
    ("wifi-fw flow + verifier contain no open/write", chk_consumers_no_fileop),
    ("0x9040 case is registration-only (no fwrite)", chk_9040_registration_only),
    ("sole PTPIP fwrite targets fixed RAM path 0x413DA6B5", chk_only_ptpip_fwrite_is_fixed),
    ("base-trace: only 0x9040 writer + reply echo read the name", chk_base_trace_only_writer_and_reply),
]


def run_all(buf: bytearray):
    results = []
    for label, fn in CHECKS:
        try:
            ok = bool(fn(buf))
        except Exception as exc:  # noqa: BLE001
            ok = False
            label = f"{label}  [EXC {exc!r}]"
        results.append((label, ok))
    return results


def main() -> int:
    global BLOB
    results = run_all(BLOB)
    print(f"# T-409 slice app  {SLICE.path}")
    print(f"# sha256 {SLICE.sha256}  size {SLICE.size}")
    npass = 0
    for label, ok in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
        npass += ok
    print(f"# {npass}/{len(results)} checks PASS")
    return 0 if npass == len(results) else 1


# ---- self-test: BYTE mutants, each must flip its targeted check to FAIL -----
def _patch(buf, va, word):
    struct.pack_into("<I", buf, va - BASE, word & 0xFFFFFFFF)


def _flip_byte(buf, va, mask=0xFF):
    off = va - BASE
    buf[off] ^= mask


def selftest() -> int:
    global BLOB
    cases = []

    def expect_fail(name, fn, mutator, killer_label):
        buf = bytearray(BLOB)
        mutator(buf)
        res = dict(run_all(buf))
        ok = res.get(killer_label, True) is False
        # also require the targeted check to be the one that fails
        cases.append((name, ok, killer_label, res.get(killer_label)))
        return buf

    # M1: getter pool value 0x413DA534 -> 0x413DA535 (kills identity + census + trace)
    expect_fail("M1 pool 0x413DA534->0x413DA535",
                None,
                lambda b: _patch(b, GETTER_POOL, NAME_ADDR + 1),
                "getter identity (ldr r0,=0x413DA534; bx lr)")
    # M2: retarget a getter BL (flip low byte of the BL at site B)
    expect_fail("M2 retarget BL@site B",
                None,
                lambda b: _flip_byte(b, SITE_B, 0x01),
                "getter callers are exactly site A + site B")
    # M3: inject a BL to fwrite into the wifi-fw flow extent
    expect_fail("M3 inject fwrite BL into 0x404869cc",
                None,
                lambda b: _patch(b, 0x40486B00, encode_bl(0x40486B00, FWRITE)),
                "wifi-fw flow + verifier contain no open/write")
    # M4: inject a BL to open into the verifier extent
    expect_fail("M4 inject open BL into verifier",
                None,
                lambda b: _patch(b, 0x40584030, encode_bl(0x40584030, OPEN_WRAP)),
                "wifi-fw flow + verifier contain no open/write")
    # M5: inject a BL to fwrite into the 0x9040 case
    expect_fail("M5 inject fwrite BL into 0x9040 case",
                None,
                lambda b: _patch(b, 0x4057ECEC, encode_bl(0x4057ECEC, FWRITE)),
                "0x9040 case is registration-only (no fwrite)")
    # M6: change the fixed path pool 0x413DA6B5 -> 0x413DA534 (the name)
    expect_fail("M6 fixed path 0x413DA6B5->0x413DA534",
                None,
                lambda b: _patch(b, 0x4057DC20, NAME_ADDR),
                "sole PTPIP fwrite targets fixed RAM path 0x413DA6B5")
    # M7: plant a second aligned word == 0x413DA534 (kills "exactly one")
    expect_fail("M7 plant second 0x413DA534 word",
                None,
                lambda b: _patch(b, 0x4057DC24, NAME_ADDR),
                "state+0x20 has exactly one aligned word (getter pool)")
    # M8: change the reply-builder read 0x23 -> 0x60 (kills base-trace set)
    expect_fail("M8 reply read 0x23->0x60",
                None,
                lambda b: _patch(b, 0x40579D18, 0xE2841060),
                "base-trace: only 0x9040 writer + reply echo read the name")
    # M9: break site A log arg (mov r1,r0 -> mov r1,r3) (kills site A check)
    expect_fail("M9 site A mov r1,r0 -> r1,r3",
                None,
                lambda b: _patch(b, 0x404DE178, 0xE1A01003),
                "site A logs FW_UPDATE_START [name]")

    print(f"# self-test: {len(cases)} byte mutants")
    ok_all = True
    for name, ok, label, val in cases:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}  ->  '{label}' = {val}")
        ok_all = ok_all and ok
    print(f"# {sum(1 for c in cases if c[1])}/{len(cases)} mutants caught")
    return 0 if ok_all else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--self-test":
        raise SystemExit(selftest())
    raise SystemExit(main())
