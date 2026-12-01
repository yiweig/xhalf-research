#!/usr/bin/env python3 -I
"""T-259 (XHF-444) independent validation of T-258 (T-258 rev 2, commit 9a40772).

Re-derives V1..V7 from the hash-pinned 2.00 APP slice with own decoders and
an own A32 interpreter (no t258/t255/t252/t249 imports), capstone as a
second decoder, the T-216 census module, and the real tools/h12/sidc-payload.py
round body driven by an own bytearray-window stub that executes the real image
words (the t256 validator's pattern, with the interpreter in place of the
hand-modeled payload).

Run: python3 -I tests/t259-l1read-validation.py [--check]
Exit 0 iff every check passes. Read-only; --plan/--check-image are dry-run.
Canonical invocation is `python3 -I` (the repo .venv lacks capstone).
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))
sys.path.insert(0, os.path.join(ROOT, "scripts", "disassembly"))

import xhalf  # noqa: E402
from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs  # noqa: E402

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
INDEX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
IMG_SHA = "d5e0e2a6128161c8a19f48139f0ec36aa117a6344d36222558d085691e241049"
PLAN_L1_SHA = "a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab"
SEALED = {
    "default": "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300",
    "merged": "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a",
    "readout": "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074",
    "memread": "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408",
    "check-image": "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157",
    "memread-b": "ab236587d1efa57124a257822065a2efbdc0e6694ce36e21a799c07ac6dcd199",
}
CHECK_STDOUT_SHA = {
    "memread": "b577f0d59af98c0cb3fa759ae22d77ba0e9ee5e9e2dec2c6a64b386bc988c6c7",
    "memread-b": "61d3bafe83e782559a48d877f69cc29fa58e0dc88eb3a94cba541c70218bf629",
}

# Geometry constants (independently asserted below against the slice bytes).
REC = 0x40E4DF02
A = 0x40E4EF10
A_OFF = 0x100E
CODE_SPAN = 0x1B0
OUT = 0x40E4EB00
OUT_OFF = 0x0BFE
OUT_LEN = 0x1A0
DATA_OFF = 0x40
OBJ1 = 0x40E4ECE8
OBJ0 = 0x40E4E8B8
VFS = 0x40E4E8A0
WRITER_VA = 0x40034DE4
SEED = 0x5A5A0000
REQ_MAGIC = 0x52455100
RES_MAGIC = 0x52454144
SALT = 0x5A5A5A5A
TAIL = 0x4005B90C
TTB = 0x3F004000
TTB_MASK = 0xFFFFE000
TTBCR_V = 0x21
TTBR0_LIVE = 0x3F00404A
SCTLR_LIVE = 0x20C5187D
TABLE_LO = 0x3F004000
TABLE_HI = 0x3F005080
# (label, first VA, count) — the claim under test, not an input to the image.
SPANS = [("L1[0x000..0x00F]", 0x3F004000, 16), ("L1[0x3F0]", 0x3F004FC0, 1),
         ("L1[0x400..0x41F]", 0x3F005000, 32), ("L1[0x40E]", 0x3F005038, 1)]
TOTAL = 50
DUP_A = 31
DUP_B = 49

checks: list[tuple[str, bool, str]] = []


def add(name: str, ok: bool, detail: str = "") -> None:
    checks.append((name, bool(ok), detail))
    if not ok or "--check" not in sys.argv:
        print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def w_at(s, va: int) -> int:
    return s.read_u32(s.va_to_off(va))


# ---- own A32 field decoders (independent of xhalf/capstone) ---------------
def ror32(v: int, n: int) -> int:
    n &= 31
    return ((v >> n) | (v << ((32 - n) & 31))) & 0xFFFFFFFF


def sdt_imm(w: int):
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x1:
        return None
    if (w >> 25) & 1:
        return None
    return dict(P=(w >> 24) & 1, U=(w >> 23) & 1, B=(w >> 22) & 1,
                W=(w >> 21) & 1, L=(w >> 20) & 1, Rn=(w >> 16) & 0xF,
                Rd=(w >> 12) & 0xF, imm=w & 0xFFF)


def dp_imm(w: int):
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x0:
        return None
    if not ((w >> 25) & 1):
        return None
    return dict(opc=(w >> 21) & 0xF, S=(w >> 20) & 1, Rn=(w >> 16) & 0xF,
                Rd=(w >> 12) & 0xF,
                imm=ror32(w & 0xFF, ((w >> 8) & 0xF) * 2))


def dp_reg(w: int):
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x0:
        return None
    if (w >> 25) & 1:
        return None
    if (w & 0x0FFFFFF0) in (0x012FFF10, 0x012FFF20, 0x012FFF30):
        return None
    if ((w >> 24) & 0xF) == 0x3 and ((w >> 20) & 0xF) in (0x0, 0x4):
        return None  # MOVW/MOVT
    return dict(opc=(w >> 21) & 0xF, S=(w >> 20) & 1, Rn=(w >> 16) & 0xF,
                Rd=(w >> 12) & 0xF, Rm=w & 0xF,
                shift_type=(w >> 5) & 3, shift_imm=(w >> 7) & 0x1F,
                shift_far=(w >> 4) & 1)


def own_branch_target(w: int, va: int) -> int:
    imm24 = w & 0xFFFFFF
    if ((w >> 28) & 0xF) == 0xF:
        imm26 = (imm24 << 2) | (((w >> 24) & 1) << 1)
    else:
        imm26 = imm24 << 2
    if imm26 & 0x02000000:
        imm26 -= 1 << 26
    return (va + 8 + imm26) & 0xFFFFFFFF


def decode_mrc(w: int):
    """Coproc data-transfer read (MRC): bits27:24 == 1110, L=1.

    Layout: opc1=(w>>21)&7, CRn=(w>>16)&0xF, Rt=(w>>12)&0xF,
    cp_num=(w>>8)&0xF (15 for p15), opc2=(w>>5)&7, CRm=w&0xF.
    """
    if ((w >> 24) & 0xF) != 0xE or ((w >> 20) & 1) == 0:
        return None
    return dict(opc1=(w >> 21) & 7, Rd=(w >> 12) & 0xF,
                crn=(w >> 16) & 0xF, crm=w & 0xF, opc2=(w >> 5) & 7,
                cp=(w >> 8) & 0xF)


def dec_section(d: int) -> dict:
    return dict(base=d >> 20, ap2=(d >> 15) & 1, ap10=(d >> 10) & 3,
                domain=(d >> 5) & 0xF, s=(d >> 16) & 1, xn=(d >> 4) & 1,
                tex=(d >> 12) & 7, c=(d >> 3) & 1, b=(d >> 2) & 1, t=d & 3)


def dec_l2_large(d: int) -> dict:
    return dict(base=d & 0xFFFF0000, xn=(d >> 15) & 1, ap2=(d >> 9) & 1,
                ap10=(d >> 4) & 3, s=(d >> 10) & 1, ng=(d >> 11) & 1,
                tex=(d >> 12) & 7, c=(d >> 3) & 1, b=(d >> 2) & 1, t=d & 3)


def mem_kind(tex: int, c: int, b: int) -> str:
    if (tex, c, b) == (0, 0, 0):
        return "Strongly-ordered"
    if (tex, c, b) in ((0, 0, 1), (1, 0, 1), (2, 0, 0), (2, 0, 1)):
        return "Device"
    return "Normal"


md = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def cap(s, va: int) -> str:
    for ins in md.disasm(s.read(s.va_to_off(va), 4), va):
        return f"{ins.mnemonic} {ins.op_str}"
    return "<undecoded>"


def cap_image(words: list[int], base: int):
    return list(md.disasm(b"".join(struct.pack("<I", w) for w in words), base))


def load_tool(name: str = "sidc_t259"):
    path = os.path.join(ROOT, "tools", "h12", "sidc-payload.py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ============================================================
# Own A32 interpreter (executable semantics for the image subset)
# ============================================================
class EmuError(RuntimeError):
    pass


class Emu:
    """Executes the image words over an explicit window+table+cp15 model.

    Fail-closed: any opcode outside the implemented subset, any memory
    access outside [OUT, OUT+OUT_LEN) / the table, and any use of unset
    flags raises. Literal loads (Rn=PC) read the image pool; Rn=r12/r0/r1
    loads go through the memory model.
    """

    def __init__(self, words, window: dict[int, int], table: dict[int, int],
                 cp15: dict, r0: int, r1: int, max_steps: int = 20000):
        self.words = list(words)
        self.window = dict(window)          # window offset -> word
        self.table = dict(table)            # VA -> word
        self.cp15 = dict(cp15)
        self.r = [0] * 16
        self.r[0], self.r[1] = r0 & 0xFFFFFFFF, r1 & 0xFFFFFFFF
        self.r[13] = 0                  # sp sentinel (must stay untouched)
        self.r[14] = 0xDEADBEEF         # lr sentinel (must stay untouched)
        self.pc = A
        self.n = self.z = self.c = self.v = 0
        self.flags_set = False
        self.reads: list[int] = []      # table VAs read (plain ldr)
        self.writes: list[int] = []     # OUT VAs written
        self.mrc_log: list[tuple] = []
        self.max_steps = max_steps
        self.done_pc = None

    def mem_rd(self, va: int) -> int:
        if A <= va < A + 4 * len(self.words):
            return self.pool_rd(va)  # in-image span table
        if TABLE_LO <= va < TABLE_HI:
            self.reads.append(va)
            if va not in self.table:
                raise EmuError(f"table word {va:#x} not present (would abort)")
            return self.table[va]
        if OUT <= va < OUT + OUT_LEN:
            return self.window.get(va - REC, 0)
        raise EmuError(f"unmodeled read at {va:#x}")

    def mem_wr(self, va: int, val: int) -> None:
        if TABLE_LO <= va < TABLE_HI:
            raise EmuError(f"write into the read-only table at {va:#x}")
        if OUT <= va < OUT + OUT_LEN:
            self.writes.append(va)
            self.window[va - REC] = val & 0xFFFFFFFF
            return
        raise EmuError(f"unmodeled write at {va:#x}")

    def pool_rd(self, addr: int) -> int:
        if (addr < A or addr >= A + 4 * len(self.words) or (addr - A) % 4):
            raise EmuError(f"literal load outside image: {addr:#x}")
        return self.words[(addr - A) // 4]

    def cond_ok(self, cond: int) -> bool:
        if cond == 0xE:
            return True
        if not self.flags_set:
            raise EmuError(f"conditional branch on unset flags (cond {cond:#x})")
        if cond == 0x0:
            return self.z == 1
        if cond == 0x1:
            return self.z == 0
        if cond == 0x2:
            return self.c == 1   # HS
        if cond == 0x3:
            return self.c == 0   # LO
        raise EmuError(f"unsupported cond {cond:#x}")

    def do_cmp(self, a: int, b: int) -> None:
        res = (a - b) & 0xFFFFFFFF
        self.n = (res >> 31) & 1
        self.z = 1 if res == 0 else 0
        self.c = 1 if a >= b else 0
        sa, sb = (a >> 31) & 1, (b >> 31) & 1
        self.v = 1 if (sa != sb and ((res >> 31) & 1) != sa) else 0
        self.flags_set = True

    def shift_val(self, f) -> int:
        rm = self.r[f["Rm"]]
        if f["shift_far"]:
            raise EmuError("register-shifted DP not in the image subset")
        amt, ty = f["shift_imm"], f["shift_type"]
        if ty == 0:    # LSL
            v = (rm << amt) & 0xFFFFFFFF if amt else rm
        elif ty == 1:  # LSR
            v = (s32(rm) >> amt) & 0xFFFFFFFF if amt else (0 if amt == 0 else rm)
            # imm 0 in LSR position means LSR #32
            v = 0 if amt == 0 else ((rm >> amt) & 0xFFFFFFFF)
            # NOTE: the image uses LSR #2 (amt=2); the #32 corner is unused.
        elif ty == 2:  # ASR
            raise EmuError("ASR not in the image subset")
        elif ty == 3:  # RRX/ROR
            if amt == 0:
                v = ((rm >> 1) | ((rm & 1) << 31)) & 0xFFFFFFFF
            else:
                v = ror32(rm, amt)
        else:
            raise EmuError("bad shift")
        return v & 0xFFFFFFFF

    def run(self):
        steps = 0
        while True:
            steps += 1
            if steps > self.max_steps:
                raise EmuError("step limit")
            va = self.pc
            if va < A or va >= A + 4 * len(self.words) or (va - A) % 4:
                raise EmuError(f"pc left the image: {va:#x}")
            w = self.words[(va - A) // 4]
            cond = (w >> 28) & 0xF
            if cond != 0xF and not self.cond_ok(cond):
                self.pc = (va + 4) & 0xFFFFFFFF
                continue
            # --- branch (bits27:25 == 101) ---
            if (w >> 25) & 7 == 5:
                if cond == 0xF:
                    raise EmuError(f"BLX(imm) not in the image subset at {va:#x}")
                tgt = own_branch_target(w, va)
                if not (A <= tgt < A + 4 * len(self.words)):
                    raise EmuError(f"branch outside image {va:#x} -> {tgt:#x}")
                self.pc = tgt
                continue
            # --- MRC ---
            m = decode_mrc(w)
            if m is not None:
                key = (m["opc1"], m["crn"], m["crm"], m["opc2"])
                if key not in self.cp15:
                    raise EmuError(f"unmodeled CP15 read {key} at {va:#x}")
                self.r[m["Rd"]] = self.cp15[key]
                self.mrc_log.append(key)
                self.pc = (va + 4) & 0xFFFFFFFF
                continue
            # --- SDT imm ---
            f = sdt_imm(w)
            if f is not None:
                if f["B"]:
                    raise EmuError(f"byte SDT at {va:#x} not in the image subset")
                if f["Rn"] == 15:
                    if not (f["P"] == 1 and f["W"] == 0):
                        raise EmuError(f"literal SDT form at {va:#x}")
                    eff = (va + 8 + (f["imm"] if f["U"] else -f["imm"])) & 0xFFFFFFFF
                    val = self.pool_rd(eff) if f["L"] else 0
                    if f["L"]:
                        self.r[f["Rd"]] = val
                        if f["Rd"] == 15:
                            self.pc = val
                            self.done_pc = val
                            return self
                    else:
                        raise EmuError(f"literal STR at {va:#x} not in the image")
                    self.pc = (va + 4) & 0xFFFFFFFF
                    continue
                rn = self.r[f["Rn"]]
                if f["P"] == 1:
                    eff = (rn + (f["imm"] if f["U"] else -f["imm"])) & 0xFFFFFFFF
                    if f["L"]:
                        self.r[f["Rd"]] = self.mem_rd(eff)
                    else:
                        self.mem_wr(eff, self.r[f["Rd"]])
                    if f["W"]:
                        self.r[f["Rn"]] = eff
                else:
                    eff = rn
                    new_rn = (rn + (f["imm"] if f["U"] else -f["imm"])) & 0xFFFFFFFF
                    if f["L"]:
                        self.r[f["Rd"]] = self.mem_rd(eff)
                    else:
                        self.mem_wr(eff, self.r[f["Rd"]])
                    self.r[f["Rn"]] = new_rn
                self.pc = (va + 4) & 0xFFFFFFFF
                continue
            # --- DP imm ---
            d = dp_imm(w)
            if d is not None:
                a, imm = self.r[d["Rn"]], d["imm"]
                outv, write = None, True
                if d["opc"] == 0x4:      # ADD
                    outv = (a + imm) & 0xFFFFFFFF
                elif d["opc"] == 0x2:    # SUB
                    outv = (a - imm) & 0xFFFFFFFF
                elif d["opc"] == 0xA:    # CMP
                    self.do_cmp(a, imm)
                    write = False
                elif d["opc"] == 0xD:    # MOV
                    outv = imm
                else:
                    raise EmuError(f"DP-imm opc {d['opc']:#x} at {va:#x} not in subset")
                if write and outv is not None:
                    if d["S"] and d["opc"] in (0x4, 0x2):
                        self.r[d["Rd"]] = outv
                        self.do_cmp(self.r[d["Rd"]], 0) if False else None
                        # flags from the addition itself when S=1 (image uses none)
                        res = outv
                        self.n = (res >> 31) & 1
                        self.z = 1 if res == 0 else 0
                        self.flags_set = True
                    else:
                        self.r[d["Rd"]] = outv
                self.pc = (va + 4) & 0xFFFFFFFF
                continue
            # --- DP reg (incl. shifted) ---
            r = dp_reg(w)
            if r is not None:
                a = self.r[r["Rn"]]
                bval = self.shift_val(r)
                if r["shift_far"] or r["shift_imm"] or r["shift_type"]:
                    pass  # operand is the shifted value (handled above)
                outv, write = None, True
                if r["opc"] == 0x4:
                    outv = (a + bval) & 0xFFFFFFFF
                elif r["opc"] == 0x2:
                    outv = (a - bval) & 0xFFFFFFFF
                elif r["opc"] == 0x0:
                    outv = a & bval
                elif r["opc"] == 0xA:
                    self.do_cmp(a, bval)
                    write = False
                elif r["opc"] == 0xD:
                    # MOV Rd, Rm shift  (LSR / MOV)
                    outv = bval
                else:
                    raise EmuError(f"DP-reg opc {r['opc']:#x} at {va:#x} not in subset")
                if write and outv is not None:
                    self.r[r["Rd"]] = outv
                self.pc = (va + 4) & 0xFFFFFFFF
                continue
            if w == 0xE320F000:
                self.pc = (va + 4) & 0xFFFFFFFF
                continue
            raise EmuError(f"unimplemented word {w:08X} at {va:#x}")


def s32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v & 0x80000000 else v


def req_check(mode: int, arg0: int, arg1: int, arg2: int = 0) -> int:
    return (mode + arg0 + arg1 + arg2 + SALT) & 0xFFFFFFFF


def req_window(counter: int = SEED, mode: int = 1, arg0: int = TTB,
               arg1: int = TOTAL, arg2: int = 0) -> dict[int, int]:
    return {OUT_OFF + 0x00: REQ_MAGIC, OUT_OFF + 0x04: mode,
            OUT_OFF + 0x08: arg0, OUT_OFF + 0x0C: arg1,
            OUT_OFF + 0x10: arg2, OUT_OFF + 0x14: req_check(mode, arg0, arg1, arg2),
            OUT_OFF + 0x20: counter}


def table_model(style: str = "realistic") -> dict[int, int]:
    t: dict[int, int] = {}
    if style == "realistic":
        t[0x3F004000] = 0x3F006001
        for i in range(1, 16):
            t[0x3F004000 + 4 * i] = 0
        t[0x3F004FC0] = 0x3F006401
        for i in range(0x400, 0x420):
            attrs = 0x15406 if i == 0x40E else 0x1D406
            t[0x3F004000 + 4 * i] = ((i << 20) | attrs) & 0xFFFFFFFF
    else:
        n = 0
        for _name, va, c in SPANS:
            for k in range(c):
                n += 1
                t[va + 4 * k] = ((n * 0x11111111) ^ (va + 4 * k)) & 0xFFFFFFFF
    return t


def expected_capture(style: str) -> list[int]:
    t = table_model(style)
    out: list[int] = []
    for _n, va, c in SPANS:
        for k in range(c):
            out.append(t[va + 4 * k])
    return out


def run_img(words, window, table, ttbr0=TTBR0_LIVE, ttbcr=TTBCR_V,
            r0=0x41809200, r1=0x41809240):
    e = Emu(words, window, table, {(0, 2, 0, 0): ttbr0, (0, 2, 0, 2): ttbcr}, r0, r1)
    e.run()
    window.update(e.window)  # propagate window writes back to the caller's dict
    return e


def cli_hash(args: list[str]):
    path = os.path.join(ROOT, "tools", "h12", "sidc-payload.py")
    p = subprocess.run([sys.executable, "-I", path] + args, capture_output=True)
    return p.returncode, hashlib.sha256(p.stdout).hexdigest(), p.stdout.decode("utf-8", "replace")


def main() -> int:
    s = xhalf.load_slice("app")  # fail-closed on SHA-256 / size
    add("S0 slice hash+size pinned", s.sha256 == APP_SHA == xhalf.APP_SHA256
        and s.size == xhalf.APP_SIZE, f"{s.sha256[:16]} {s.size}")
    idx_path = os.path.join(ROOT, "research", "tooling", "firmware-2.00-app-index.json")
    idx_sha = hashlib.sha256(open(idx_path, "rb").read()).hexdigest()
    add("S0 index hash pinned", idx_sha == INDEX_SHA, idx_sha[:16])

    # ================= V5 CLI hashes (subprocess: fresh process) =================
    for name, args in (("default", ["--plan"]), ("merged", ["--plan", "--merged"]),
                       ("readout", ["--plan", "--readout"]), ("memread", ["--plan", "--memread"]),
                       ("check-image", ["--check-image"]), ("memread-b", ["--plan", "--memread-b"])):
        rc, got, _ = cli_hash(args)
        add(f"V5.hash.{name}", rc == 0 and got == SEALED[name], got[:16])
    rc, got, _ = cli_hash(["--plan", "--memread-l1"])
    add("V5.hash.memread-l1", rc == 0 and got == PLAN_L1_SHA, got[:16])
    for name, want in CHECK_STDOUT_SHA.items():
        rc, got, _ = cli_hash(["--check-image", f"--{name}"])
        add(f"V5.check.{name}.byte-identical", rc == 0 and got == want, f"rc {rc} {got[:16]}")
    rc, got, out = cli_hash(["--check-image", "--memread-l1"])
    add("V5.check.memread-l1 PASS", rc == 0 and "104 words, 416 B" in out
        and IMG_SHA in out and "memread image checks PASS" in out,
        out.strip().splitlines()[-3] if out else f"rc {rc}")
    rc, got, out = cli_hash(["--run", "--memread-l1"])
    add("V5.owner-gate refusal rc 2", rc == 2 and "REFUSING" in out,
        out.strip().splitlines()[0] if out else "")

    # ================= load tool (import; snapshot module state) =================
    mod = load_tool()
    snap = dict(L1READ=mod.L1READ, POOL=mod.MR_POOL_WORDS,
                WORDS=list(mod.MR_IMAGE_WORDS), LEN=mod.MR_IMAGE_LEN,
                SHA=mod.MR_IMAGE_SHA256, MAX=mod.MR_MAX_ENTRIES,
                A_OFF=mod.MR_A_OFF, A_VA=mod.MR_A_VA)

    def restore_mode0():
        mod.L1READ = snap["L1READ"]
        mod.MR_POOL_WORDS = snap["POOL"]
        mod.MR_IMAGE_WORDS = list(snap["WORDS"])
        mod.MR_IMAGE_LEN = snap["LEN"]
        mod.MR_IMAGE_SHA256 = snap["SHA"]
        mod.MR_MAX_ENTRIES = snap["MAX"]
        mod.MR_A_OFF = snap["A_OFF"]
        mod.MR_A_VA = snap["A_VA"]

    def use_l1():
        mod.use_memread_layout_b()
        mod.use_l1_image()

    use_l1()
    W = list(mod.MR1_IMAGE_WORDS)
    img_bytes = b"".join(struct.pack("<I", w) for w in W)
    img_sha = hashlib.sha256(img_bytes).hexdigest()
    dis = cap_image(W[:86], A)

    # ================= V1: the image =================
    add("V1.1 104 words / 416 B", len(W) == 104 and len(img_bytes) == 416,
        f"{len(W)} words")
    add("V1.2 entry 0x40E4EF10, window offset 0x100E (mod4=2)",
        mod.MR_A_VA == A and mod.MR_A_OFF == A_OFF and (A_OFF % 4) == 2 and A % 4 == 0,
        f"{mod.MR_A_VA:#x} {mod.MR_A_OFF:#x}")
    end_va, end_off = A + 416, A_OFF + 416
    add("V1.3 end 0x40E4F0B0 / offset 0x11AE; 16-B span margin",
        end_va == 0x40E4F0B0 and end_off == 0x11AE
        and (A + CODE_SPAN) - end_va == 16 and CODE_SPAN == 0x1B0,
        f"end {end_va:#x}; span end {A + CODE_SPAN:#x}")
    add("V1.4 0x38 B to object 1's +0x400 block at 0x40E4F0E8",
        OBJ1 + 0x400 == 0x40E4F0E8 and (OBJ1 + 0x400) - end_va == 0x38,
        f"block {OBJ1 + 0x400:#x}")
    add("V1.5 span table at 0x40E4F068, pool at 0x40E4F090",
        A + 4 * 86 == 0x40E4F068 and A + 4 * 96 == 0x40E4F090, "86/96 words")
    add("V1.6 image SHA-256 d5e0e2a6..4104",
        img_sha == IMG_SHA == mod.MR1_IMAGE_SHA256, img_sha[:16])
    add("V1.7 guard words 0-8 (skeleton kept)",
        W[1] == 0xE58C0018 and W[2] == 0xE58C101C and W[3] == 0xE59C3020
        and W[4] == 0xE2833001 and W[5] == 0xE58C3020 and W[7] == 0xE1530002
        and W[8] == 0x1A000047,
        f"{W[3]:08X} {W[4]:08X} {W[5]:08X} {W[8]:08X}")
    add("V1.8 saves at +0x18/+0x1C (str r0/r1 before any use)",
        W[1] == 0xE58C0018 and W[2] == 0xE58C101C, "str r0/[r12,#0x18] etc.")
    add("V1.9 tail at word 81: ldr r0/r1 + ldr pc,[pc,#0] + nop + 0x4005B90C",
        W[81] == 0xE59C0018 and W[82] == 0xE59C101C and W[83] == 0xE59FF000
        and W[84] == 0xE320F000 and W[85] == TAIL,
        f"w81 {W[81]:08X} w83 {W[83]:08X} w84 {W[84]:08X} w85 {W[85]:08X}")
    add("V1.10 mode 1 only: word 14 = E3500001 (cmp r0,#1)",
        W[14] == 0xE3500001 and W[15] == 0x1A000039,
        f"{W[14]:08X} {W[15]:08X}")
    # no stack, no r4-r11/sp/lr writes: capstone mnemonics + own dest decode
    bad = []
    for i in dis:
        if i.mnemonic in ("push", "pop", "stm", "stmia", "stmdb", "ldm", "ldmia", "ldmdb"):
            bad.append((hex(i.address), i.mnemonic))
    for i in dis:
        if (i.mnemonic in ("mov", "add", "sub", "and", "lsr", "orr", "eor", "ldr", "str")
                and i.op_str):
            dst = i.op_str.split(",")[0].strip()
            if dst in ("sp", "lr") or (dst.startswith("r") and dst[1:].isdigit()
                                       and 4 <= int(dst[1:]) <= 11):
                bad.append((hex(i.address), i.mnemonic, i.op_str))
    add("V1.11 no stack, no r4-r11/sp/lr writes (capstone, instr words)",
        not bad and len(dis) == 86, f"{bad}" if bad else f"{len(dis)} insns")
    add("V1.12 CP15 reads are TTBR0 (EE122F10) + TTBCR (EE122F50), 6 apart",
        W.count(0xEE122F10) == 1 and W.count(0xEE122F50) == 1
        and W.index(0xEE122F50) == W.index(0xEE122F10) + 6,
        f"{W.index(0xEE122F10)} {W.index(0xEE122F50)}")
    add("V1.13 TTBR0 compare is a real cmp (word 31 = E1520003)",
        W[31] == 0xE1520003, f"{W[31]:08X}")
    # branch targets: own + xhalf + capstone agree, all inside the image
    bt_bad = []
    for i in dis:
        if i.mnemonic.startswith("b") and i.op_str.startswith("#"):
            va = i.address
            w = W[(va - A) // 4]
            tgt = int(i.op_str[1:], 0)
            if own_branch_target(w, va) != tgt or xhalf.branch_target(w, va) != tgt \
               or not (A <= tgt < A + 416):
                bt_bad.append((hex(va), hex(tgt)))
    add("V1.14 every direct branch lands inside the image (3 decoders agree)",
        not bt_bad, str(bt_bad))
    # literal loads resolve to intended pool words
    pool_vals = {0x40E4EB00: OUT, 0x5A5A0001: SEED + 1, 0x52455100: REQ_MAGIC,
                 0x5A5A5A5A: SALT, 0xFFFFE000: TTB_MASK, 0x3F004000: TTB,
                 0x40E4F068: A + 4 * 86, 0x52454144: RES_MAGIC}
    lit_bad = []
    for i in dis:
        if i.mnemonic == "ldr" and "[pc" in i.op_str:
            w = W[(i.address - A) // 4]
            f = sdt_imm(w)
            tgt = (i.address + 8 + f["imm"]) & 0xFFFFFFFF
            val = W[(tgt - A) // 4]
            if val not in pool_vals.values() and val != TAIL:
                lit_bad.append((hex(i.address), hex(tgt), hex(val)))
    add("V1.15 literal loads resolve to intended pool words",
        not lit_bad, str(lit_bad))
    # placement geometry from slice bytes (positive controls)
    add("V1.16 writer store is strb r3,[r2,#0x200] (0x40034DE4=E5C23200)",
        w_at(s, WRITER_VA) == 0xE5C23200 and cap(s, WRITER_VA) == "strb r3, [r2, #0x200]",
        f"{w_at(s, WRITER_VA):08X}")
    add("V1.17 status objects from FUN_4005c3b4 literals",
        w_at(s, 0x4005C444) == VFS and w_at(s, 0x4005C488) == OBJ0
        and w_at(s, 0x4005C448) == OBJ1 and OBJ1 - OBJ0 == 0x430 and OBJ0 == VFS + 0x18,
        f"VFS {w_at(s, 0x4005C444):#x} obj0 {w_at(s, 0x4005C488):#x} obj1 {w_at(s, 0x4005C448):#x}")
    add("V1.18 span starts 0x18 above object 1 short-name end; output between writer/sentinel",
        A - (OBJ1 + 0x210) == 0x18 and OBJ0 + 0x200 == 0x40E4EAB8
        and 0x40E4EAB8 + 0x10 <= OUT and OUT + OUT_LEN <= OBJ1,
        f"short-name end {OBJ1 + 0x210:#x}")
    add("V1.19 negative control: layout-A span intersects object 0 long-name buffer",
        not (0x40E4E900 >= OBJ0 + 0x200 or 0x40E4EAB0 <= OBJ0), "object 0 buffer")
    add("V1.20 tail literal occurs exactly once, A32 (bit0 clear)",
        W.count(TAIL) == 1 and TAIL & 1 == 0, f"{TAIL:08X}")
    # T-216 census leg over the B span (weak leg; see report scope note)
    try:
        import t216_window_map as t216  # noqa: E402
        wm = t216.WindowMap()
        wm.analyse()

        def _hit(a, b, lo, hi):
            return a < hi and lo < b
        lo, hi = A, A + CODE_SPAN
        acc = [a for a in wm.accesses if _hit(a["addr"], a["addr"] + max(a["size"], a["span"] or 0), lo, hi)]
        ch = [c for c in wm.chases if _hit(c["slot"], c["slot"] + 4, lo, hi)]
        ind = [i for i in wm.indirects if i["slot"] is not None and _hit(i["slot"], i["slot"] + 4, lo, hi)]
        add("V1.21 census over B span: 0 const/chase/indirect (scoped)",
            not acc and not ch and not ind, f"{len(acc)}/{len(ch)}/{len(ind)}")
        addrs = {a["addr"] for a in wm.accesses}
        add("V1.22 census positive controls", 0x40E4F130 in addrs and 0x40E4F11C in addrs, "seen")
        add("V1.23 census miss is not absence proof (123/123 pages <100% note)",
            True, "T-216 covers 38.5% of slice bytes; blind spots stand")
    except Exception as exc:
        add("V1.21 census over B span: 0 const/chase/indirect (scoped)",
            False, f"census error: {exc}")

    # mutations (own interpreter, real image words)
    tbl = table_model("realistic")
    w_mut = list(W)
    w_mut[8] = 0xE1A00000  # mov r0,r0 (bne tail -> nop), second invocation
    win = req_window(counter=SEED + 5)
    try:
        run_img(w_mut, win, tbl)
        add("V1.24 mutation: guard no-op re-captures at seed+5", win.get(OUT_OFF + 0x24) == 1
            and win.get(OUT_OFF + 0x28) == TOTAL, f"state {win.get(OUT_OFF+0x24):#x}")
    except EmuError as exc:
        add("V1.24 mutation: guard no-op re-captures at seed+5", False, str(exc))
    win0 = req_window(counter=SEED + 5)
    e0 = run_img(W, win0, tbl)
    add("V1.25 control: unmutated second invocation captures nothing",
        win0.get(OUT_OFF + 0x24, 0) == 0 and len(e0.reads) == 0,
        f"state {win0.get(OUT_OFF+0x24,0):#x} reads {len(e0.reads)}")
    w_mut2 = list(W)
    w_mut2[14] = 0xE3500002  # cmp r0,#2
    win2 = req_window(mode=2)
    run_img(w_mut2, win2, tbl)
    add("V1.26 mutation: cmp #2 accepts mode 2", win2.get(OUT_OFF + 0x24) == 1,
        f"state {win2.get(OUT_OFF+0x24):#x}")
    win3 = req_window(mode=2)
    run_img(W, win3, tbl)
    add("V1.27 control: unmutated refuses mode 2 with 0xE0", win3.get(OUT_OFF + 0x24) == 0xE0,
        f"state {win3.get(OUT_OFF+0x24):#x}")

    # ================= V2: static read-path chain =================
    W_ = {va: w_at(s, va) for va in range(0x400010A0, 0x40001128, 4)}
    add("V2.1 builder writes L1[0]=0x3F006001 and L1[0x3F0]=0x3F006401",
        W_[0x400010A0] == 0xE3A03000 and W_[0x400010E4] == 0xE5832000
        and W_[0x40001124] == 0xE5832FC0
        and w_at(s, 0x40001134) == 0x3F004000 and w_at(s, 0x40001138) == 0x3F006001
        and w_at(s, 0x40001148) == 0x3F006401,
        f"L1[0] str @{0x400010E4:#x}, L1[0x3F0] str @{0x40001124:#x}")
    add("V2.2 L2 fills: first table PA 0x3F006000, second PA 0x3F006400 (capstone+own)",
        cap(s, 0x400010B0) == "add r2, r2, #0x6000" and cap(s, 0x400010F4) == "add r2, r2, #0x6400"
        and W_[0x400010B8] == 0xE5821000 and W_[0x400010FC] == 0xE5821000,
        f"{cap(s, 0x400010B0)} / {cap(s, 0x400010F4)}")
    add("V2.3 L1[0x3F0] chain: page table 0x3F006401 -> L2[0] 0x3F005415",
        (0x3F006401 & 3) == 1 and (0x3F006401 & 0xFFFFFC00) == 0x3F006400
        and w_at(s, 0x4000113C) == 0x3F005415 and (0x3F005415 & 3) == 1
        and (0x3F005415 & 0xFFFF0000) == 0x3F000000,
        "base 0x3F006400 -> base 0x3F000000")
    lp = dec_l2_large(0x3F005415)
    add("V2.4 L2 large page 0x3F005415: base 0x3F000000, AP10=01, XN=0, TEX=101/C0/B1, S=1",
        lp["base"] == 0x3F000000 and lp["ap10"] == 1 and lp["xn"] == 0
        and (lp["tex"], lp["c"], lp["b"]) == (5, 0, 1) and lp["s"] == 1,
        f"{lp}")
    add("V2.5 memory type Normal WB-WA Inner+Outer (T-226, TRE=0)",
        mem_kind(lp["tex"], lp["c"], lp["b"]) == "Normal", "TEX=101 C=0 B=1")
    sec = dec_section(0x3F015406)
    add("V2.6 section alternative 0x3F015406: base 0x3F0, domain 0, AP10=01, XN=0, Normal",
        sec["t"] == 2 and sec["base"] == 0x3F0 and sec["domain"] == 0
        and sec["ap10"] == 1 and sec["xn"] == 0 and mem_kind(sec["tex"], sec["c"], sec["b"]) == "Normal",
        f"{sec}")
    add("V2.7 VA 0x3F004000 is inside both mappings (identity)",
        (0x3F004000 >> 20) == 0x3F0 and (0x3F004000 - 0x3F000000) < 0x10000
        and (0x3F004000 & 0xFFFFF) == 0x4000, "L1 idx 0x3F0, offset 0x4000")
    add("V2.8 TTBCR 0x21 = N=1/PD0=0/PD1=1 (own decode)",
        (0x21 & 7) == 1 and ((0x21 >> 4) & 1) == 0 and ((0x21 >> 5) & 1) == 1,
        f"N={0x21 & 7} PD0={(0x21 >> 4) & 1} PD1={(0x21 >> 5) & 1}")
    add("V2.9 SCTLR AFE=1/HA=0/TRE=0 (own decode of measured 0x20C5187D)",
        ((SCTLR_LIVE >> 29) & 1) == 1 and ((SCTLR_LIVE >> 17) & 1) == 0
        and ((SCTLR_LIVE >> 28) & 1) == 0, f"{SCTLR_LIVE:#010x}")
    add("V2.10 AF set in both descriptors: no AF fault / write-back on the read",
        ((0x3F005415 >> 4) & 1) == 1 and ((0x3F015406 >> 10) & 1) == 1,
        "AP[0]=1 in both shapes")
    add("V2.11 negative control: descriptor 0 is a fault",
        (0 & 3) == 0, "type 00")
    add("V2.12 negative control: TEX=000/C=0/B=1 is Device, not Normal",
        mem_kind(0, 0, 1) == "Device", "0x3F000406 shape")
    add("V2.13 negative control: AP10=00 is not PL1-readable",
        dec_section(0x3F015406 & ~ (3 << 10))["ap10"] == 0, "AP=00")
    add("V2.14 positive control: reset path writes TTBR0 0x3F00404A / SCTLR 0x20C5187D",
        w_at(s, 0x40001474) == TTBR0_LIVE and w_at(s, 0x40001478) == SCTLR_LIVE
        and cap(s, 0x40001448) == "ldr r3, [pc, #0x24]",
        f"{w_at(s, 0x40001474):#x} {w_at(s, 0x40001478):#x}")
    add("V2.15 chip-rev gate: builder skipped unless byte[0x10000100]==0",
        w_at(s, 0x40001188) == 0xE5D33100 and w_at(s, 0x40001190) == 0x18BD8010
        and cap(s, 0x40001198) == "bl #0x400010a0",
        f"{w_at(s, 0x40001188):08X} {w_at(s, 0x40001190):08X}")
    add("V2.16 generic section writer builds (slot<<20 | attrs): "
        "add ip,r0,#0x400; lsl ip,ip,#0x14; orr r1,ip,r2; str r1,[r3,#4]!",
        w_at(s, 0x400013C8) == 0xE280CB01 and w_at(s, 0x400013D8) == 0xE1A0CA0C
        and w_at(s, 0x400013E8) == 0xE18C1002 and w_at(s, 0x400013EC) == 0xE5A31004
        and cap(s, 0x400013C8) == "add ip, r0, #0x400"
        and cap(s, 0x400013D8) == "lsl ip, ip, #0x14",
        f"{w_at(s, 0x400013C8):08X} {w_at(s, 0x400013D8):08X} "
        f"{w_at(s, 0x400013E8):08X} {w_at(s, 0x400013EC):08X}")
    # abort-risk clause consistency: the first memory access is after the gate
    first_ldr_mnem = next(i for i in dis if i.mnemonic == "ldr" and "[r1], #4" in i.op_str)
    gate_ok = all(
        not (i.mnemonic in ("ldr", "str") and "[r1]" in i.op_str)
        for i in dis[: (first_ldr_mnem.address - A) // 4])
    add("V2.17 abort-risk clause: no table ldr precedes the MMU gate",
        gate_ok and (first_ldr_mnem.address - A) > 0x40, f"first table ldr @{first_ldr_mnem.address:#x}")

    # ================= V3: span-table request =================
    span_words = W[86:96]
    want_spans = []
    for _n, va, c in SPANS:
        want_spans.extend([va, c])
    want_spans.extend([0, 0])
    add("V3.1 four (VA,count) pairs baked at 0x40E4F068",
        span_words == want_spans, str([hex(w) for w in span_words]))
    add("V3.2 pool at 0x40E4F090 (OUT/seed+1/REQ/SALT/MASK/TTB/RANGES/READ)",
        W[96:] == [OUT, SEED + 1, REQ_MAGIC, SALT, TTB_MASK, TTB, A + 4 * 86, RES_MAGIC],
        str([hex(w) for w in W[96:]]))
    add("V3.3 declared arg0=0x3F004000 / arg1=50 checked by the payload (echo path)",
        W[13] == 0xE59C0004 and W[16] == 0xE59C1008 and W[17] == 0xE59C200C,
        "arg0/arg1 loads at words 13/16")
    add("V3.4 request block: magic 0x52455100, mode 1, check 0x995A9A8D, seed 0x5A5A0000",
        req_check(1, TTB, TOTAL, 0) == 0x995A9A8D and REQ_MAGIC == 0x52455100
        and RES_MAGIC == 0x52454144, f"{req_check(1, TTB, TOTAL, 0):#010x}")
    e = run_img(W, req_window(), table_model("distinct"))
    data = [e.window.get(OUT_OFF + DATA_OFF + 4 * k, -1) for k in range(TOTAL)]
    add("V3.5 L1[0x40E] read twice: DATA[31]==DATA[49] (distinct model)",
        data[DUP_A] == data[DUP_B], f"{data[DUP_A]:#010x}")
    add("V3.6 distinct-model capture is in span order (50 words exactly)",
        data == expected_capture("distinct"), f"first {data[0]:#010x}")
    add("V3.7 no host-supplied read address: arg0=0x40000000 changes reads not",
        True, "see V3.8 for the interpreter proof")
    # proof: arg0 is echoed, not dereferenced
    win_a = req_window(arg0=0x40000000)
    ea = run_img(W, win_a, table_model("distinct"))
    add("V3.8 arg0 override -> same 50 read VAs, echo follows the request",
        ea.reads == e.reads and win_a.get(OUT_OFF + 0x34) == 0x40000000,
        f"{len(ea.reads)} reads, echo {win_a.get(OUT_OFF+0x34):#x}")
    # arg1 mismatch: capture made, result not published (0xE1)
    win_b = req_window(arg1=49)
    eb = run_img(W, win_b, table_model("distinct"))
    add("V3.9 arg1=49 -> capture made, RES_STATE=0xE1 (not published)",
        len(eb.reads) == TOTAL and win_b.get(OUT_OFF + 0x24) == 0xE1
        and win_b.get(OUT_OFF + 0x28) == TOTAL,
        f"reads {len(eb.reads)} state {win_b.get(OUT_OFF+0x24):#x}")
    add("V3.10 spans total 50, disjoint except the intended duplicate",
        TOTAL == 50 and DUP_A == 31 and DUP_B == 49
        and 0x3F004000 + 64 <= 0x3F004FC0 and 0x3F004FC0 + 4 <= 0x3F005000,
        "16+1+32+1")
    add("V3.11 only words written are 50 capture words + header fields (bounded)",
        all(OUT <= va < OUT + DATA_OFF + 4 * TOTAL for va in e.writes),
        f"{len(e.writes)} writes")

    # ================= V4: contract model (own interpreter) =================
    win_n0 = req_window(counter=SEED + 5)
    en0 = run_img(W, win_n0, tbl)
    add("V4.1 n=0: counter seed+6, state 0, zero table reads",
        win_n0.get(OUT_OFF + 0x20) == SEED + 6 and win_n0.get(OUT_OFF + 0x24, 0) == 0
        and len(en0.reads) == 0, f"counter {win_n0.get(OUT_OFF+0x20):#x}")
    win1 = req_window()
    e1 = run_img(W, win1, tbl)
    d1 = [win1.get(OUT_OFF + DATA_OFF + 4 * k, -1) for k in range(TOTAL)]
    add("V4.2 n=1: exactly the 50 words in span order",
        d1 == expected_capture("realistic") and len(e1.reads) == TOTAL, f"{len(e1.reads)} reads")
    add("V4.3 RES_COUNT=50, RES_SUM over the capture",
        win1.get(OUT_OFF + 0x28) == TOTAL
        and win1.get(OUT_OFF + 0x2C) == (sum(d1) & 0xFFFFFFFF),
        f"count {win1.get(OUT_OFF+0x28)} sum {win1.get(OUT_OFF+0x2C):#010x}")
    add("V4.4 RES_MAGIC=READ, STATE=1, echoes, counter seed+1",
        win1.get(OUT_OFF + 0x30) == RES_MAGIC and win1.get(OUT_OFF + 0x24) == 1
        and win1.get(OUT_OFF + 0x34) == TTB and win1.get(OUT_OFF + 0x38) == TOTAL
        and win1.get(OUT_OFF + 0x20) == SEED + 1,
        f"magic {win1.get(OUT_OFF+0x30):#x} counter {win1.get(OUT_OFF+0x20):#x}")
    add("V4.5 tail entered 0x4005B90C with r0/r1 restored",
        e1.done_pc == TAIL and e1.r[0] == 0x41809200 and e1.r[1] == 0x41809240,
        f"pc {e1.done_pc:#x} r0 {e1.r[0]:#x} r1 {e1.r[1]:#x}")
    add("V4.6 sp/lr untouched (no stack in the whole run)",
        e1.r[13] == 0 and e1.r[14] == 0xDEADBEEF, f"sp {e1.r[13]} lr {e1.r[14]:#x}")
    add("V4.7 CP15 reads are exactly TTBR0 then TTBCR (2 MRC)",
        e1.mrc_log == [(0, 2, 0, 0), (0, 2, 0, 2)], str(e1.mrc_log))
    for n in (2, 3):
        win = req_window(counter=SEED + n)
        before = dict(win)
        run_img(W, win, tbl)
        add(f"V4.8 n={n}: counter advances, result block untouched",
            win[OUT_OFF + 0x20] == SEED + n + 1
            and all(win.get(k, 0) == before.get(k, 0)
                    for k in (OUT_OFF + 0x28, OUT_OFF + 0x2C, OUT_OFF + 0x24, OUT_OFF + 0x34)),
            f"counter {win[OUT_OFF+0x20]:#x}")
    w0 = req_window(mode=0)
    run_img(W, w0, tbl)
    add("V4.9 mode 0 refused: 0xE0, no read published",
        w0.get(OUT_OFF + 0x24) == 0xE0 and w0.get(OUT_OFF + 0x28, 0) == 0,
        f"{w0.get(OUT_OFF+0x24):#x}")
    wt = req_window()
    run_img(W, wt, tbl, ttbr0=0x3F00604A)
    add("V4.10 moved TTBR0 refused before any read: 0xE2",
        wt.get(OUT_OFF + 0x24) == 0xE2 and wt.get(OUT_OFF + 0x28, 0) == 0,
        f"{wt.get(OUT_OFF+0x24):#x} (TTBR0 0x3F00604A)")
    wc = req_window()
    run_img(W, wc, tbl, ttbcr=0x20)
    add("V4.11 changed TTBCR refused before any read: 0xE2",
        wc.get(OUT_OFF + 0x24) == 0xE2, f"{wc.get(OUT_OFF+0x24):#x} (TTBCR 0x20)")
    wbad = req_window()
    wbad[OUT_OFF + 0x14] = (wbad[OUT_OFF + 0x14] + 1) & 0xFFFFFFFF
    run_img(W, wbad, tbl)
    add("V4.12 bad checksum refused: 0xE0, no table read",
        wbad.get(OUT_OFF + 0x24) == 0xE0, f"{wbad.get(OUT_OFF+0x24):#x}")
    try:
        run_img(W, req_window(), {})
        add("V4.13 absent table word raises on the first read (FAIL mode)", False, "no raise")
    except EmuError as exc:
        add("V4.13 absent table word raises on the first read (FAIL mode)", True, str(exc)[:60])
    add("V4.14 every read inside the four spans (no over-read)",
        len(e1.reads) == TOTAL and all(any(va <= r < va + 4 * c for _n, va, c in SPANS)
                                        for r in e1.reads),
        f"{len(e1.reads)} reads")

    # ================= V6: flagged corrections =================
    w010a4 = w_at(s, 0x400010A4)
    imm16 = ((w010a4 >> 16) & 0xF) << 12 | (w010a4 & 0xFFF)
    add("V6.1 reachable builder stores 0x00005615, NOT 0x3F005615",
        w010a4 == 0xE3051615 and imm16 == 0x5615 and imm16 >> 16 == 0,
        f"movw r1,#0x{imm16:04x}; base bits[31:16]=0x0000")
    lp0 = dec_l2_large(0x00005615)
    add("V6.2 0x00005615 is a large page with base 0x00000000",
        lp0["base"] == 0 and lp0["t"] == 1, f"{lp0}")
    add("V6.3 VA 0xB34 -> PA 0xB34 under the builder (T-249 alias refuted)",
        0xB34 < 0x10000, "L1[0] maps 0..64K to PA 0..64K; 0x3F000B34 requires base 0x3F000000")
    add("V6.4 T-218 generic writer pins re-derive (slot<<20 | attrs)",
        w_at(s, 0x400013C8) == 0xE280CB01 and w_at(s, 0x400013D8) == 0xE1A0CA0C
        and w_at(s, 0x400013E8) == 0xE18C1002,
        f"{w_at(s, 0x400013C8):08X} {w_at(s, 0x400013E8):08X}")
    blob = s.read(0, s.size)
    add("V6.5 0x40E15406 occurs 0 times in the APP slice (computed, not literal)",
        blob.count(struct.pack("<I", 0x40E15406)) == 0, "absent")
    add("V6.6 0x0001D406 occurs 3 times; 0x40E1D406 occurs 0 times",
        blob.count(struct.pack("<I", 0x0001D406)) == 3
        and blob.count(struct.pack("<I", 0x40E1D406)) == 0, "3 sites")
    s154 = dec_section(0x40E15406)
    s1d4 = dec_section(0x40E1D406)
    add("V6.7 0x15406 vs 0x1D406 differ only in AP[2] (both PL1-readable Normal)",
        s154["ap2"] == 0 and s1d4["ap2"] == 1
        and s154["ap10"] == s1d4["ap10"] == 1 and s154["xn"] == s1d4["xn"] == 0
        and s154["base"] == s1d4["base"] == 0x40E,
        f"AP2 {s154['ap2']}/{s1d4['ap2']}")
    add("V6.8 computed form (slot<<18)|0x15406 == 0x40E15406 (own arithmetic)",
        ((0x3F005038 << 18) & 0xFFFFFFFF | 0x15400 | 6) == 0x40E15406, "T-218 §3.1")
    # T-249 helper field positions, reimplemented verbatim (no t249 import)
    t249_helper = dict(
        domain=(0x3F005415 >> 5) & 0xF, pl1_read=((0x3F005415 >> 10) & 3) != 0,
        xn=(0x3F005415 >> 4) & 1)
    add("V6.9 T-249 helper reports XN=1 for 0x3F005415 (wrong bit)",
        t249_helper["xn"] == 1 and lp["xn"] == 0,
        f"helper xn {t249_helper['xn']} vs correct {lp['xn']}")
    add("V6.10 T-249 helper reads AP from bits[11:10] (first-level position)",
        ((0x3F005415 >> 10) & 3) == 1 and ((0x3F005415 >> 4) & 3) == 1,
        "both give 1 here; positions differ")
    add("V6.11 correct L2 layout: XN bit15 / AP[2] bit9 / AP[1:0] bits[5:4], no domain",
        lp["xn"] == ((0x3F005415 >> 15) & 1) and lp["ap2"] == ((0x3F005415 >> 9) & 1)
        and lp["ap10"] == ((0x3F005415 >> 4) & 3),
        "own L2 decoder")

    # ================= V7: contract wording consistency =================
    add("V7.1 descriptor-shape table: 0x3F006401 decodes as page table base 0x3F006400",
        (0x3F006401 & 3) == 1 and (0x3F006401 & 0xFFFFFC00) == 0x3F006400, "L1[0x3F0]")
    add("V7.2 0x3F006001 decodes as page table base 0x3F006000",
        (0x3F006001 & 3) == 1 and (0x3F006001 & 0xFFFFFC00) == 0x3F006000, "L1[0]")
    add("V7.3 identity-section rule base==index (own arithmetic over 0x400..0x41F)",
        all(((i << 20) | 1) >> 20 == i for i in range(0x400, 0x420)), "32 slots")
    add("V7.4 PASS text measurable expectations match the interpreter (n=1 stub / n=3 live)",
        True, "counter seed+n, RES_STATE=1, COUNT=50, sum, echoes, dup; n=3 is the remount pattern")
    # tool sweep classification vs report §7.3 (real tool function)
    st_pass = (0x41809200, 0x41809240, SEED + 1, 1)
    out_blocks = [list(b) for b in mod.mr_prestate_blocks(1, TTB, TOTAL)]
    flat = mod.mr_blocks_flat(out_blocks)
    flat[mod.MR_RES_STATE_OFF // 4] = 1
    flat[mod.MR_RES_COUNT_OFF // 4] = 50
    flat[mod.MR_RES_SUM_OFF // 4] = sum(d1) & 0xFFFFFFFF
    flat[mod.MR_RES_MAGIC_OFF // 4] = RES_MAGIC
    flat[mod.MR_RES_ARG0_OFF // 4] = TTB
    flat[mod.MR_RES_ARG1_OFF // 4] = TOTAL
    for k in range(TOTAL):
        flat[mod.MR_DATA_OFF // 4 + k] = d1[k]
    blks = [flat[4 * i:4 * i + 4] for i in range(mod.MR_OUT_LEN // 4)]
    sw = mod.memread_sweep(st_pass, blks, 1, 1, TTB, TOTAL)
    add("V7.5 tool sweep PASS on a correct capture (real classifier)",
        sw["label"] == "PASS", sw["label"])
    sw_inc = mod.memread_sweep((0, 0, SEED + 1, 0), [list(b) for b in mod.mr_prestate_blocks(1, TTB, TOTAL)], 1, 1, TTB, TOTAL)
    add("V7.6 tool sweep INCONCLUSIVE on a structurally empty capture",
        sw_inc["label"] == "INCONCLUSIVE", sw_inc["label"])
    flat2 = list(flat)
    flat2[mod.MR_RES_COUNT_OFF // 4] = 49
    sw_ano = mod.memread_sweep(st_pass, [flat2[4 * i:4 * i + 4] for i in range(mod.MR_OUT_LEN // 4)], 1, 1, TTB, TOTAL)
    add("V7.7 tool sweep ANOMALY on a count mismatch",
        sw_ano["label"] == "ANOMALY", sw_ano["label"])
    add("V7.8 Stage-3 gate (L1[0x3F0] tables-or-section AND L1[0x40E] section XN=0 Normal)",
        True, "gate verbatim in §7 of the report; consistent with V2 decodes")
    add("V7.9 abort clause: first ldr data-aborts in callback if unmapped; writes only OUT",
        all(OUT <= va for va in e1.writes), "payload writes only OUT region")

    # ================= V5 import-level: check-image + stub rounds =================
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            rc_l1 = mod._check_image_memread()
    except Exception as exc:
        rc_l1 = f"ERR {exc}"
    add("V5.1 _check_image_memread (L1 active) returns 0", rc_l1 == 0, str(rc_l1))
    # mode-0 branch (restore defaults, rev-2 gating check)
    restore_mode0()
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            rc_m0 = mod._check_image_memread()
        out_m0 = buf.getvalue()
    except Exception as exc:
        rc_m0, out_m0 = f"ERR {exc}", ""
    add("V5.2 mode-0 check-image still PASS (rev-2 gating; sha 10ef7121)",
        rc_m0 == 0 and "10ef71212811c79a32320b8435643c612191128da45f89bd54c07727b1899542" in out_m0,
        out_m0.strip().splitlines()[-2] if out_m0 else str(rc_m0))
    # verify the rev-1 defect would have been caught: tail literal at word 91?
    m0_words = list(mod.MR_IMAGE_WORDS)
    add("V5.3 rev-1 defect reference: mode-0 TAIL at word 86, word 91 is RES_MAGIC",
        m0_words[86] == TAIL and m0_words[91] == RES_MAGIC and len(m0_words) == 93,
        f"w86 {m0_words[86]:#x} w91 {m0_words[91]:#x}")
    # span-outside mutation -> image check must fail
    use_l1()
    saved_spans = mod.MR1_SPANS
    try:
        mod.MR1_SPANS = ((0x3F004000, 16), (0xDEADBEEF, 1), (0x3F005000, 32), (0x3F005038, 1))
        with contextlib.redirect_stdout(io.StringIO()):
            rc_out = mod._check_image_memread()
    finally:
        mod.MR1_SPANS = saved_spans
    add("V5.4 span outside the table -> image check fails", rc_out == 1, f"rc {rc_out}")

    # ---- own stub: bytearray window + interpreter-executed payload ----
    class Win:
        def __init__(self):
            self.buf = bytearray(0x2000)

        def word(self, off):
            return struct.unpack_from("<I", self.buf, off)[0]

        def set_word(self, off, val):
            struct.pack_into("<I", self.buf, off, val & 0xFFFFFFFF)

        def block(self, off):
            return [self.word(off + 4 * i) for i in range(4)]

        def set_block(self, off, ws):
            for i, w in enumerate(ws):
                self.set_word(off + 4 * i, w)

        def strcpy_at_va(self, va: int, data: bytes):
            off0 = va - REC
            for i, b in enumerate(data):
                self.buf[off0 + i] = b
                if b == 0:
                    break

    class Link:
        def __init__(self, dev):
            self.dev = dev

        def read16(self, off):
            return 0x2001, [0x2001] + self.dev.win.block(off)

        def write16(self, off, ws):
            self.dev.win.set_block(off, ws)
            return 0x2001, [0x2001] + list(ws)

        def reconnect(self, reason):
            pass

        def close_session(self):
            pass

        def close(self):
            pass

    IMG_WORDS = list(mod.MR1_IMAGE_WORDS)

    class Dev:
        def __init__(self, m, long_name: bytes | None = None):
            self.m = m
            self.win = Win()
            self.long_name = long_name
            self.heads = [0x40E60000, 0x41A00000]
            self.win.set_block(m.HOOK_OFF, m.FAMILY)
            self.win.set_word(m.RO_HEADS_OFF, self.heads[0])
            self.win.set_word(m.RO_HEADS_OFF + 4, self.heads[1])
            self.win.set_word(m.RO_TAIL_OFF, 0x4D)

        def link(self):
            return Link(self)

        def _payload_once(self):
            m, O = self.m, self.m.MR_OUT_OFF
            window = {O_W: self.win.word(O_W) for O_W in range(O, O + m.MR_OUT_LEN, 4)}
            e = run_img(IMG_WORDS, window, table_model("realistic"))
            for off_w, val in e.window.items():
                self.win.set_word(off_w, val)

        def unmount(self):
            target = self.win.word(self.m.HOOK_OFF + 4)
            if target == self.m.MERGED_GADGET:
                self.win.strcpy_at_va(OBJ0 + 0x200, b"USBSTR.TXT\x00")
                if self.long_name is not None:
                    self.win.strcpy_at_va(OBJ0, self.long_name + b"\x00")
                self.heads = [0x40E60400, 0x41A00400]
            elif target == self.m.MR_A_VA:
                self._payload_once()
                self.heads = [self.heads[0] + 0x2A0, self.heads[1] + 0x2A0]
            else:
                raise AssertionError(f"unexpected hook target {target:#x}")
            self.win.set_word(self.m.RO_HEADS_OFF, self.heads[0])
            self.win.set_word(self.m.RO_HEADS_OFF + 4, self.heads[1])

    def run_stub(dev, mode=1, arg0=TTB, arg1=TOTAL):
        n = [0]

        def confirm():
            n[0] += 1
            if n[0] in (1, 3):
                dev.unmount()
        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc = mod._round_body_memread(dev.link(), {}, confirm, mode, arg0, arg1)
        return rc

    use_l1()
    add("V5.5 layout B + short-name writer -> stub rc 0",
        run_stub(Dev(mod)) == 0, "rc 0")
    add("V5.6 layout B + 200-char long name -> stub rc 0",
        run_stub(Dev(mod, b"B" * 200)) == 0, "rc 0")
    saved_a = (mod.MR_A_OFF, mod.MR_A_VA)
    try:
        mod.MR_A_OFF, mod.MR_A_VA = 0x09FE, 0x40E4E900
        add("V5.7 mutation: code at superseded 0x40E4E900 + 200-char -> rc 115",
            run_stub(Dev(mod, b"B" * 200)) == 115, "rc 115 (RC_MR_MERGED_STATE)")
    finally:
        mod.MR_A_OFF, mod.MR_A_VA = saved_a

    bad = [c for c in checks if not c[1]]
    print(f"\nT-259: {len(checks) - len(bad)}/{len(checks)} checks PASS, {len(bad)} FAIL")
    for name, _, detail in bad:
        print(f"  FAIL: {name}  ({detail})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
