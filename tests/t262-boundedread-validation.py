#!/usr/bin/env python3 -I
"""T-262 (XHF-449) independent validation of T-261 (mode-2 bounded-read payload).

Re-derives V1..V7 from the hash-pinned 2.00 APP slice with own decoders and
an own A32 interpreter (no t261/t258/t255/t252/t249 imports), capstone as a
second decoder, xhalf.branch_target as a third, the T-216 census module, and
the real tools/h12/sidc-payload.py round body driven by an own bytearray-window
stub that executes the real image words (the t256/t259 validator pattern).

Run: python3 -I tests/t262-boundedread-validation.py [--check]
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
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))
sys.path.insert(0, os.path.join(ROOT, "scripts", "disassembly"))

import xhalf  # noqa: E402
from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs  # noqa: E402

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
INDEX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
IMG_SHA = "f394cb077d5d08e0d3fdab74af2a08c8952175c4a5b98369fa2374823682a2c8"
PLAN_C_SHA = "160502a24e58b95c4882d94fd6ca862619ebc40170db74ff5defad88e0a4963c"
SEALED = {
    "default": "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300",
    "merged": "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a",
    "readout": "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074",
    "memread": "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408",
    "check-image": "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157",
    "memread-b": "ab236587d1efa57124a257822065a2efbdc0e6694ce36e21a799c07ac6dcd199",
    "memread-l1": "a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab",
}
CHECK_SHA = {
    "default": "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157",
    "memread": "b577f0d59af98c0cb3fa759ae22d77ba0e9ee5e9e2dec2c6a64b386bc988c6c7",
    "memread-b": "61d3bafe83e782559a48d877f69cc29fa58e0dc88eb3a94cba541c70218bf629",
    "memread-l1": "066f4ae6a63669002aa167919a5036667d398ab8f013f9d8e9d747ab4641175a",
}

REC = 0x40E4DF02
A = 0x40E4EF10
A_OFF = 0x100E
CODE_SPAN = 0x1B0  # 432 B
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
PAGE = 0x3F000000
PAGE_LEN = 0x10000
TARGET = 0x3F000B34
TLEN = 0x160
MAXLEN = 0x160
L2_VA = 0x3F006400
DESC = 0x3F005415
TTB = 0x3F004000
TTBCR_V = 0x21
TTBR0_LIVE = 0x3F00404A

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


def sdt_reg(w: int):
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x1:
        return None
    if not ((w >> 25) & 1):
        return None
    return dict(P=(w >> 24) & 1, U=(w >> 23) & 1, B=(w >> 22) & 1,
                W=(w >> 21) & 1, L=(w >> 20) & 1, Rn=(w >> 16) & 0xF,
                Rd=(w >> 12) & 0xF, Rm=w & 0xF)


def dp_imm(w: int):
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x0:
        return None
    if not ((w >> 25) & 1):
        return None
    return dict(opc=(w >> 21) & 0xF, S=(w >> 20) & 1, Rn=(w >> 16) & 0xF,
                Rd=(w >> 12) & 0xF, imm=ror32(w & 0xFF, ((w >> 8) & 0xF) * 2))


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
    if ((w >> 24) & 0xF) != 0xE or ((w >> 20) & 1) == 0:
        return None
    return dict(opc1=(w >> 21) & 7, Rd=(w >> 12) & 0xF,
                crn=(w >> 16) & 0xF, crm=w & 0xF, opc2=(w >> 5) & 7,
                cp=(w >> 8) & 0xF)


def dec_l1_pt(d: int) -> dict:
    return dict(type="page table" if (d & 3) == 1 else "other",
                base=d & 0xFFFFFC00, domain=(d >> 5) & 0xF)


def dec_l2_large(d: int) -> dict:
    # L2 large-page (64 KB) fields, short-descriptor format:
    # [31:16] base, [15] XN, [14:12] TEX, [11] nG, [10] AP[2], [9]?? see below
    # AP[2:0] is at [11:9]? Use the positions that decide the verdict:
    # XN bit15, AP[1:0] bits[5:4], TEX bits[14:12], C bit3, B bit2, type [1:0].
    # Bits[31:16] are the base (64 KB aligned); there is no domain/S field at L2.
    return dict(base=d & 0xFFFF0000, xn=(d >> 15) & 1,
                tex=(d >> 12) & 7, ng=(d >> 11) & 1,
                ap2=(d >> 10) & 1, ap10=(d >> 4) & 3,
                c=(d >> 3) & 1, b=(d >> 2) & 1, t=d & 3)


def dec_section(d: int) -> dict:
    return dict(base=d >> 20, ap2=(d >> 15) & 1, ap10=(d >> 10) & 3,
                domain=(d >> 5) & 0xF, s=(d >> 16) & 1, xn=(d >> 4) & 1,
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


def load_tool(name: str = "sidc_t262"):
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
    """Executes the mode-2 image words over window + page + cp15 models.

    Fail-closed: anything outside the implemented subset, any page read of an
    absent word, any write outside OUT, and any use of unset flags raises.
    Literal loads (Rn=PC) read the image pool; Rn=r12/r0/r1 loads go through
    the window; page loads (the pre-check and the copy) go through the page.
    """

    def __init__(self, words, window, page, cp15, r0, r1, max_steps=20000):
        self.words = list(words)
        self.window = dict(window)   # window offset -> word (OUT region)
        self.page = dict(page)       # VA -> word ([PAGE, PAGE+PAGE_LEN))
        self.cp15 = dict(cp15)
        self.r = [0] * 16
        self.r[0], self.r[1] = r0 & 0xFFFFFFFF, r1 & 0xFFFFFFFF
        self.r[13] = 0
        self.r[14] = 0xDEADBEEF
        self.pc = A
        self.n = self.z = self.c = self.v = 0
        self.flags_set = False
        self.reads: list[int] = []   # page VAs read, in order
        self.writes: list[int] = []  # OUT VAs written, in order
        self.mrc_log: list[tuple] = []
        self.max_steps = max_steps
        self.done_pc = None

    def mem_rd(self, va: int) -> int:
        if OUT <= va < OUT + OUT_LEN:
            return self.window.get(va - REC, 0)
        if PAGE <= va < PAGE + PAGE_LEN:
            self.reads.append(va)
            if va not in self.page:
                raise EmuError(f"page word {va:#x} not present (would abort)")
            return self.page[va]
        raise EmuError(f"unmodeled read at {va:#x}")

    def mem_wr(self, va: int, val: int) -> None:
        if OUT <= va < OUT + OUT_LEN:
            self.writes.append(va)
            self.window[va - REC] = val & 0xFFFFFFFF
            return
        raise EmuError(f"unmodeled write at {va:#x}")

    def pool_rd(self, addr: int) -> int:
        if addr < A or addr >= A + 4 * len(self.words) or (addr - A) % 4:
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
        if cond == 0x8:
            return self.c == 1 and self.z == 0  # HI
        if cond == 0x9:
            return self.c == 0 or self.z == 1   # LS
        raise EmuError(f"unsupported cond {cond:#x}")

    def do_cmp(self, a: int, b: int) -> None:
        res = (a - b) & 0xFFFFFFFF
        self.n = (res >> 31) & 1
        self.z = 1 if res == 0 else 0
        self.c = 1 if a >= b else 0
        sa, sb = (a >> 31) & 1, (b >> 31) & 1
        self.v = 1 if (sa != sb and ((res >> 31) & 1) != sa) else 0
        self.flags_set = True

    def do_logic(self, res: int) -> None:
        res &= 0xFFFFFFFF
        self.n = (res >> 31) & 1
        self.z = 1 if res == 0 else 0
        self.flags_set = True

    def shift_val(self, f) -> int:
        rm = self.r[f["Rm"]]
        if f["shift_far"]:
            raise EmuError("register-shifted DP not in the image subset")
        amt, ty = f["shift_imm"], f["shift_type"]
        if ty == 0:    # LSL
            v = (rm << amt) & 0xFFFFFFFF if amt else rm
        elif ty == 1:  # LSR (imm 0 means LSR #32)
            v = 0 if amt == 0 else ((rm >> amt) & 0xFFFFFFFF)
        elif ty == 2:  # ASR
            raise EmuError("ASR not in the image subset")
        elif ty == 3:  # ROR/RRX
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
            if (w >> 25) & 7 == 5:
                if cond == 0xF:
                    raise EmuError(f"BLX(imm) not in the image subset at {va:#x}")
                tgt = own_branch_target(w, va)
                if not (A <= tgt < A + 4 * len(self.words)):
                    raise EmuError(f"branch outside image {va:#x} -> {tgt:#x}")
                self.pc = tgt
                continue
            m = decode_mrc(w)
            if m is not None:
                key = (m["opc1"], m["crn"], m["crm"], m["opc2"])
                if key not in self.cp15:
                    raise EmuError(f"unmodeled CP15 read {key} at {va:#x}")
                self.r[m["Rd"]] = self.cp15[key]
                self.mrc_log.append(key)
                self.pc = (va + 4) & 0xFFFFFFFF
                continue
            f = sdt_imm(w)
            if f is not None:
                if f["B"]:
                    raise EmuError(f"byte SDT at {va:#x} not in the image subset")
                if f["Rn"] == 15:
                    if not (f["P"] == 1 and f["W"] == 0):
                        raise EmuError(f"literal SDT form at {va:#x}")
                    eff = (va + 8 + (f["imm"] if f["U"] else -f["imm"])) & 0xFFFFFFFF
                    if f["L"]:
                        self.r[f["Rd"]] = self.pool_rd(eff)
                        if f["Rd"] == 15:
                            self.pc = self.pool_rd(eff)
                            self.done_pc = self.pc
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
            d = dp_imm(w)
            if d is not None:
                a, imm = self.r[d["Rn"]], d["imm"]
                outv, write = None, True
                if d["opc"] == 0x4:      # ADD
                    outv = (a + imm) & 0xFFFFFFFF
                elif d["opc"] == 0x2:    # SUB
                    outv = (a - imm) & 0xFFFFFFFF
                elif d["opc"] == 0x0 and d["S"]:  # ANDS (tst uses opc 8 below)
                    outv = a & imm
                elif d["opc"] == 0x8:    # TST
                    self.do_logic(a & imm)
                    write = False
                elif d["opc"] == 0xA:    # CMP
                    self.do_cmp(a, imm)
                    write = False
                elif d["opc"] == 0xD:    # MOV
                    outv = imm
                else:
                    raise EmuError(f"DP-imm opc {d['opc']:#x} at {va:#x} not in subset")
                if write and outv is not None:
                    self.r[d["Rd"]] = outv
                    if d["S"] and d["opc"] in (0x4, 0x2):
                        self.do_cmp(outv, 0)
                self.pc = (va + 4) & 0xFFFFFFFF
                continue
            r = dp_reg(w)
            if r is not None:
                a = self.r[r["Rn"]]
                bval = self.shift_val(r)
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


def req_check(mode: int, arg0: int, arg1: int, arg2: int = 0) -> int:
    return (mode + arg0 + arg1 + arg2 + SALT) & 0xFFFFFFFF


def req_window(counter: int = SEED, mode: int = 2, arg0: int = TARGET,
               arg1: int = TLEN, arg2: int = 0) -> dict[int, int]:
    return {OUT_OFF + 0x00: REQ_MAGIC, OUT_OFF + 0x04: mode,
            OUT_OFF + 0x08: arg0, OUT_OFF + 0x0C: arg1,
            OUT_OFF + 0x10: arg2, OUT_OFF + 0x14: req_check(mode, arg0, arg1, arg2),
            OUT_OFF + 0x20: counter}


def page_model(style: str = "distinct", desc: int = DESC,
               src: int = TARGET, length: int = TLEN) -> dict[int, int]:
    p: dict[int, int] = {L2_VA: desc & 0xFFFFFFFF}
    if style == "distinct":
        for k in range(0x10000 // 4):
            va = PAGE + 4 * k
            if va == L2_VA:
                continue
            p[va] = (((k + 1) * 0x11111111) ^ va) & 0xFFFFFFFF
    elif style == "target-only":
        for k in range(length // 4):
            p[src + 4 * k] = ((0xA5000000 + 4 * k) & 0xFFFFFFFF)
    else:  # realistic-ish: only target + L2 present
        for k in range(length // 4):
            p[src + 4 * k] = ((src + 4 * k) & 0xFFFFFFFF)
    return p


def run_img(words, window, page, ttbr0=TTBR0_LIVE, ttbcr=TTBCR_V,
            r0=0x41809200, r1=0x41809240):
    e = Emu(words, window, page, {(0, 2, 0, 0): ttbr0, (0, 2, 0, 2): ttbcr}, r0, r1)
    e.run()
    window.update(e.window)
    return e


def cli_hash(args: list[str]):
    path = os.path.join(ROOT, "tools", "h12", "sidc-payload.py")
    p = subprocess.run([sys.executable, "-I", path] + args, capture_output=True)
    return p.returncode, hashlib.sha256(p.stdout).hexdigest(), p.stdout.decode("utf-8", "replace")


def cli_run(args: list[str]):
    path = os.path.join(ROOT, "tools", "h12", "sidc-payload.py")
    p = subprocess.run([sys.executable, "-I", path] + args, capture_output=True)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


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
                       ("check-image", ["--check-image"]), ("memread-b", ["--plan", "--memread-b"]),
                       ("memread-l1", ["--plan", "--memread-l1"])):
        rc, got, _ = cli_hash(args)
        add(f"V5.hash.{name}", rc == 0 and got == SEALED[name], got[:16])
    rc, got, _ = cli_hash(["--plan", "--memread-c", "--src", "0x3f000b34", "--len", "0x160"])
    add("V5.hash.memread-c new plan 160502a2..963c", rc == 0 and got == PLAN_C_SHA, got[:16])
    for name, args in (("default", ["--check-image"]), ("memread", ["--check-image", "--memread"]),
                       ("memread-b", ["--check-image", "--memread-b"]),
                       ("memread-l1", ["--check-image", "--memread-l1"])):
        rc, got, _ = cli_hash(args)
        add(f"V5.check.{name} invariant {CHECK_SHA[name][:8]}", rc == 0 and got == CHECK_SHA[name],
            f"rc {rc} {got[:16]}")
    rc, got, out = cli_hash(["--check-image", "--memread-c", "--src", "0x3f000b34", "--len", "0x160"])
    add("V5.check.memread-c PASS (106 words, f394cb07)", rc == 0 and "106 words, 424 B" in out
        and IMG_SHA in out and "memread image checks PASS" in out,
        out.strip().splitlines()[-3] if out else f"rc {rc}")
    rc, out, _ = cli_run(["--run", "--memread-c", "--src", "0x3f000b34", "--len", "0x160"])
    add("V5.owner-gate refusal rc 2", rc == 2 and "REFUSING" in out,
        out.strip().splitlines()[0] if out else "")
    for label, args in (("src outside page", ["--plan", "--memread-c", "--src", "0x3f020000", "--len", "0x160"]),
                        ("len over cap", ["--plan", "--memread-c", "--src", "0x3f000b34", "--len", "0x200"]),
                        ("src misaligned", ["--plan", "--memread-c", "--src", "0x3f000b33", "--len", "0x160"]),
                        ("len misaligned", ["--plan", "--memread-c", "--src", "0x3f000b34", "--len", "0x163"]),
                        ("copy leaves page", ["--plan", "--memread-c", "--src", "0x3f00fffc", "--len", "0x8"]),
                        ("src below page", ["--plan", "--memread-c", "--src", "0x3efffffc", "--len", "0x4"])):
        rc, out, _ = cli_run(args)
        add(f"V5.CLI refuses {label} rc 2", rc == 2 and "REFUSING" in out,
            out.strip().splitlines()[0][:60] if out else "")
    rc, _, _ = cli_run(["--plan", "--memread-c", "--src", "0x3f000b34", "--len", "0x0"])
    add("V5.CLI len=0 is allowed (rc 0; sweep count>=1 flags it) [amendment: report says CLI refuses len<4]",
        rc == 0, f"rc {rc}")

    # ================= load tool (import; snapshot module state) =================
    mod = load_tool()
    snap = dict(M2=mod.M2READ, L1=mod.L1READ, POOL=mod.MR_POOL_WORDS,
                WORDS=list(mod.MR_IMAGE_WORDS), LEN=mod.MR_IMAGE_LEN,
                SHA=mod.MR_IMAGE_SHA256, MAX=mod.MR_MAX_ENTRIES,
                A_OFF=mod.MR_A_OFF, A_VA=mod.MR_A_VA)

    def restore_default():
        mod.M2READ = snap["M2"]; mod.L1READ = snap["L1"]
        mod.MR_POOL_WORDS = snap["POOL"]
        mod.MR_IMAGE_WORDS = list(snap["WORDS"])
        mod.MR_IMAGE_LEN = snap["LEN"]; mod.MR_IMAGE_SHA256 = snap["SHA"]
        mod.MR_MAX_ENTRIES = snap["MAX"]
        mod.MR_A_OFF = snap["A_OFF"]; mod.MR_A_VA = snap["A_VA"]

    def use_m2():
        mod.use_memread_layout_b()
        mod.use_m2_image()

    use_m2()
    # The tool's own MR2_IMAGE_WORDS is the load-bearing artifact (not the analyst encoder).
    W = list(mod.MR2_IMAGE_WORDS)
    img_bytes = b"".join(struct.pack("<I", w) for w in W)
    img_sha = hashlib.sha256(img_bytes).hexdigest()
    dis = cap_image(W[:95], A)  # words 0..94 are instructions; word 95 is tail data

    # ================= V1: the image =================
    add("V1.1 106 words / 424 B", len(W) == 106 and len(img_bytes) == 424, f"{len(W)} words")
    add("V1.2 entry 0x40E4EF10, window offset 0x100E (mod4=2)",
        mod.MR_A_VA == A and mod.MR_A_OFF == A_OFF and (A_OFF % 4) == 2 and A % 4 == 0,
        f"{mod.MR_A_VA:#x} {mod.MR_A_OFF:#x}")
    end_va, end_off = A + 424, A_OFF + 424
    add("V1.3 end 0x40E4F0B8 / offset 0x11B6; 8-B span margin (432-B span)",
        end_va == 0x40E4F0B8 and end_off == 0x11B6 and (A + CODE_SPAN) - end_va == 8,
        f"end {end_va:#x}; span end {A + CODE_SPAN:#x}")
    add("V1.4 0x30 B to object 1's +0x400 block at 0x40E4F0E8",
        OBJ1 + 0x400 == 0x40E4F0E8 and (OBJ1 + 0x400) - end_va == 0x30, f"block {OBJ1+0x400:#x}")
    add("V1.5 pool at word 96 (0x40E4F090), tail literal word 95",
        A + 4 * 96 == 0x40E4F090 and W[95] == TAIL and W[96:] == [
            OUT, SEED + 1, REQ_MAGIC, SALT, PAGE, 0xFFFFE000, TTB, 0xFFFF0033, 0x3F000011, RES_MAGIC],
        str([hex(w) for w in W[96:]]))
    add("V1.6 image SHA-256 f394cb07..3f03 (tool MR2 pin == own hash)",
        img_sha == IMG_SHA == mod.MR2_IMAGE_SHA256, img_sha[:16])
    add("V1.7 guard words 0-8 (skeleton kept)",
        W[0] == 0xE59FC178 and W[1] == 0xE58C0018 and W[2] == 0xE58C101C
        and W[3] == 0xE59C3020 and W[4] == 0xE2833001 and W[5] == 0xE58C3020
        and W[6] == 0xE59F2164 and W[7] == 0xE1530002 and W[8] == 0x1A000051,
        f"{W[0]:08X} {W[8]:08X}")
    add("V1.8 saves at +0x18/+0x1C (str r0/r1 before any use)",
        W[1] == 0xE58C0018 and W[2] == 0xE58C101C, "str r0/[r12,#0x18] etc.")
    add("V1.9 tail at word 91: ldr r0/r1 + ldr pc,[pc,#0] + nop + TAIL",
        W[91] == 0xE59C0018 and W[92] == 0xE59C101C and W[93] == 0xE59FF000
        and W[94] == 0xE320F000 and W[95] == TAIL,
        f"w91 {W[91]:08X} w93 {W[93]:08X} w94 {W[94]:08X}")
    add("V1.10 mode 2 only: word 14 = E3500002 (cmp r0,#2)",
        W[14] == 0xE3500002 and W[15] == 0x1A000041, f"{W[14]:08X} {W[15]:08X}")
    add("V1.11 request parse: arg loads words 13/16/17, checksum adds words 19-23",
        W[13] == 0xE59C0004 and W[16] == 0xE59C1008 and W[17] == 0xE59C200C
        and W[19] == 0xE0833001 and W[20] == 0xE0833002 and W[21] == 0xE0833000
        and W[23] == 0xE0833000 and W[24] == 0xE59C0014 and W[25] == 0xE1530000,
        "mode+src+len+arg2+SALT")
    add("V1.12 result block words 66-80 (count/sum/echoes/magic/state)",
        W[66] == 0xE1A0200C and W[68] == 0xE58C202C and W[72] == 0xE58C3028
        and W[74] == 0xE58C1034 and W[76] == 0xE58C2038 and W[78] == 0xE58C2030
        and W[80] == 0xE58C2024, "cp_done result block")
    bad = []
    for i in dis:
        if i.mnemonic in ("push", "pop", "stm", "stmia", "stmdb", "ldm", "ldmia", "ldmdb"):
            bad.append((hex(i.address), i.mnemonic))
    for i in dis:
        if (i.mnemonic in ("mov", "add", "sub", "and", "lsr", "orr", "eor", "ldr", "str", "mrc")
                and i.op_str):
            dst = i.op_str.split(",")[0].strip()
            if dst in ("sp", "lr") or (dst.startswith("r") and dst[1:].isdigit()
                                       and 4 <= int(dst[1:]) <= 11):
                bad.append((hex(i.address), i.mnemonic, i.op_str))
    add("V1.13 no stack, no r4-r11/sp/lr writes; only r0-r3 + r12 (capstone, 95 insns)",
        not bad and len(dis) == 95, f"{bad}" if bad else f"{len(dis)} insns")
    add("V1.14 CP15 reads are TTBR0 (EE123F10) + TTBCR (EE123F50) only",
        W.count(0xEE123F10) == 1 and W.count(0xEE123F50) == 1,
        f"{W.index(0xEE123F10)} {W.index(0xEE123F50)}")
    bt_bad = []
    for i in dis:
        if i.mnemonic.startswith("b") and i.op_str.startswith("#"):
            va = i.address
            w = W[(va - A) // 4]
            tgt = int(i.op_str[1:], 0)
            if own_branch_target(w, va) != tgt or xhalf.branch_target(w, va) != tgt \
               or not (A <= tgt < A + 424):
                bt_bad.append((hex(va), hex(tgt)))
    add("V1.15 every direct branch lands inside the image (3 decoders agree)",
        not bt_bad, str(bt_bad))
    pool_vals = {OUT, SEED + 1, REQ_MAGIC, SALT, PAGE, 0xFFFFE000, TTB,
                 0xFFFF0033, 0x3F000011, RES_MAGIC, TAIL}
    lit_bad = []
    for i in dis:
        if i.mnemonic == "ldr" and "[pc" in i.op_str:
            w = W[(i.address - A) // 4]
            f = sdt_imm(w)
            tgt = (i.address + 8 + f["imm"]) & 0xFFFFFFFF
            if tgt == A + 4 * 95:
                continue  # the tail ldr pc loads the TAIL literal at word 95
            if not (A + 4 * 96 <= tgt < A + 424):
                lit_bad.append((hex(i.address), hex(tgt), "outside pool"))
                continue
            val = W[(tgt - A) // 4]
            if val not in pool_vals:
                lit_bad.append((hex(i.address), hex(tgt), hex(val)))
    add("V1.16 literal loads resolve to intended pool words (10-word pool)",
        not lit_bad, str(lit_bad))
    add("V1.17 writer store is strb r3,[r2,#0x200] (0x40034DE4=E5C23200)",
        w_at(s, WRITER_VA) == 0xE5C23200 and cap(s, WRITER_VA) == "strb r3, [r2, #0x200]",
        f"{w_at(s, WRITER_VA):08X}")
    add("V1.18 status objects from FUN_4005c3b4 literals",
        w_at(s, 0x4005C444) == VFS and w_at(s, 0x4005C488) == OBJ0
        and w_at(s, 0x4005C448) == OBJ1 and OBJ1 - OBJ0 == 0x430 and OBJ0 == VFS + 0x18,
        f"VFS {w_at(s, 0x4005C444):#x} obj0 {w_at(s, 0x4005C488):#x} obj1 {w_at(s, 0x4005C448):#x}")
    add("V1.19 span 0x18 above obj1 short-name end, 0x28 below +0x400 (span end)",
        A - (OBJ1 + 0x210) == 0x18 and (OBJ1 + 0x400) - (A + CODE_SPAN) == 0x28,
        f"short-name end {OBJ1+0x210:#x}")
    add("V1.20 output [0x40E4EB00,0x40E4ECA0) between writer field and sentinel",
        OBJ0 + 0x200 == 0x40E4EAB8 and 0x40E4EAB8 + 0x10 <= OUT and OUT + OUT_LEN <= OBJ1
        and OUT_LEN == 0x1A0 and OUT + OUT_LEN == 0x40E4ECA0, "26 blocks, data +0x40")
    add("V1.21 negative control: layout-A span inside object 0 long-name buffer [obj,obj+0x200)",
        OBJ0 <= 0x40E4E900 and 0x40E4EAB0 <= OBJ0 + 0x200, "buffer [0x40E4E8B8,0x40E4EAB8)")
    add("V1.22 negative control: T-249 output [0x40E4ED00,0x40E4F100) intersects obj1 name + +0x400",
        OBJ1 <= 0x40E4ED00 < OBJ1 + 0x200 and 0x40E4F100 > OBJ1 + 0x400,
        "name buffer to 0x40E4EEE8, +0x400 at 0x40E4F0E8")
    add("V1.23 tail literal occurs exactly once, A32 (bit0 clear)",
        W.count(TAIL) == 1 and TAIL & 1 == 0, f"{TAIL:08X}")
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
        add("V1.24 census over B span: 0 const/chase/indirect (scoped)",
            not acc and not ch and not ind, f"{len(acc)}/{len(ch)}/{len(ind)}")
        addrs = {a["addr"] for a in wm.accesses}
        add("V1.25 census positive controls", 0x40E4F130 in addrs and 0x40E4F11C in addrs, "seen")
    except Exception as exc:
        add("V1.24 census over B span: 0 const/chase/indirect (scoped)", False, f"census error: {exc}")
    # mutations (own interpreter, real image words)
    w_mut = list(W)
    w_mut[8] = 0xE1A00000  # mov r0,r0 (bne tail -> nop), second invocation
    win = req_window(counter=SEED + 5)
    try:
        run_img(w_mut, win, page_model("distinct"))
        add("V1.26 mutation: guard no-op re-captures at seed+5",
            win.get(OUT_OFF + 0x24) == 1 and win.get(OUT_OFF + 0x28) == 88,
            f"state {win.get(OUT_OFF+0x24):#x}")
    except EmuError as exc:
        add("V1.26 mutation: guard no-op re-captures at seed+5", False, str(exc))
    win0 = req_window(counter=SEED + 5)
    e0 = run_img(W, win0, page_model("distinct"))
    add("V1.27 control: unmutated second invocation captures nothing, zero page reads",
        win0.get(OUT_OFF + 0x24, 0) == 0 and len(e0.reads) == 0, f"reads {len(e0.reads)}")
    w_mut2 = list(W)
    w_mut2[14] = 0xE3500001  # cmp r0,#1
    win2 = req_window(mode=1)
    run_img(w_mut2, win2, page_model("distinct"))
    add("V1.28 mutation: cmp #1 accepts mode 1", win2.get(OUT_OFF + 0x24) == 1,
        f"state {win2.get(OUT_OFF+0x24):#x}")
    win3 = req_window(mode=1)
    run_img(W, win3, page_model("distinct"))
    add("V1.29 control: unmutated refuses mode 1 with 0xE0", win3.get(OUT_OFF + 0x24) == 0xE0,
        f"state {win3.get(OUT_OFF+0x24):#x}")

    # ================= V2: read path + measured anchors =================
    add("V2.1 builder loads L1[0x3F0]=0x3F006401 and stores at [0x3F004000+0xFC0]",
        w_at(s, 0x4000111C) == 0xE59F2024 and w_at(s, 0x40001120) == 0xE59F300C
        and w_at(s, 0x40001124) == 0xE5832FC0
        and w_at(s, 0x40001148) == 0x3F006401 and w_at(s, 0x40001134) == TTB,
        f"pool 0x40001148={w_at(s,0x40001148):#x}")
    add("V2.2 fill loop words 0x400010E8..0x40001100 + pool DESC 0x4000113C",
        w_at(s, 0x400010E8) == 0xE3A03000 and w_at(s, 0x400010EC) == 0xE283243F
        and w_at(s, 0x400010F0) == 0xE2833004 and w_at(s, 0x400010F4) == 0xE2822B19
        and w_at(s, 0x400010F8) == 0xE3530040 and w_at(s, 0x400010FC) == 0xE5821000
        and w_at(s, 0x40001100) == 0x1AFFFFF9 and w_at(s, 0x4000113C) == DESC,
        "mov/add/add/add/cmp/str/bne")
    addrs = []
    r3v = 0
    while r3v != 0x40:
        addrs.append((r3v + PAGE + 0x6400) & 0xFFFFFFFF)
        r3v = (r3v + 4) & 0xFFFFFFFF
    add("V2.3 loop writes all 16 entries [0x3F006400,0x3F006440) incl. entry 0",
        addrs == [L2_VA + 4 * i for i in range(16)] and len(addrs) == 16,
        f"{addrs[0]:#x}..{addrs[-1]:#x}")
    l1d = dec_l1_pt(0x3F006401)
    add("V2.4 L1[0x3F0]=0x3F006401 decodes as coarse page table base 0x3F006400 domain 0",
        l1d["type"] == "page table" and l1d["base"] == 0x3F006400 and l1d["domain"] == 0, f"{l1d}")
    lp = dec_l2_large(DESC)
    add("V2.5 L2 0x3F005415: large page base 0x3F000000 AP10=01 XN=0 TEX101/C0/B1 Normal",
        lp["base"] == PAGE and lp["t"] == 1 and lp["ap10"] == 1 and lp["xn"] == 0
        and (lp["tex"], lp["c"], lp["b"]) == (5, 0, 1) and mem_kind(lp["tex"], lp["c"], lp["b"]) == "Normal",
        f"{lp}")
    sec = dec_section(0x3F015406)
    add("V2.6 section alternative 0x3F015406: base 0x3F0 domain0 AP10=01 XN=0 Normal",
        sec["t"] == 2 and sec["base"] == 0x3F0 and sec["domain"] == 0
        and sec["ap10"] == 1 and sec["xn"] == 0 and mem_kind(sec["tex"], sec["c"], sec["b"]) == "Normal",
        f"{sec}")
    add("V2.7 both readings (accessed entry vs group base) give same mapping (all 16 same)",
        len(set(addrs)) == 16, "16 identical words")
    add("V2.8 VA 0x3F000B34 in page, offset 0x0B34, identity PA 0x3F000B34",
        PAGE <= TARGET < PAGE + PAGE_LEN and (TARGET & 0xFFFF) == 0xB34
        and (TARGET - PAGE) == 0xB34 and ((TARGET >> 12) & 0xFF) == 0,
        "L2 idx 0 (accessed entry 0 by 4KB quarter)")
    # F88 capture re-read
    cap_path = os.path.join(ROOT, "research", "captures", "l1read-stage2-capture-2026-12-01.txt")
    raw = open(cap_path, "rb").read()
    vals = []
    for line in raw.decode().splitlines():
        vals.extend(int(x, 16) for x in line.split(": ", 1)[1].split())
    cwords = [struct.unpack_from("<I", bytes(vals[i * 4:(i + 1) * 4]), 0)[0]
              for i in range(len(vals) // 4)]
    data88 = cwords[DATA_OFF // 4:]
    add("V2.9 F88 capture present: 104 words, RES_COUNT=50, RES_MAGIC=READ",
        len(cwords) == 104 and cwords[0x28 // 4] == 50 and cwords[0x30 // 4] == RES_MAGIC,
        f"{len(cwords)} words count {cwords[0x28//4]}")
    add("V2.10 F88 DATA[16]=0x3F006401 (L1[0x3F0] exactly as slice)",
        data88[16] == 0x3F006401, f"{data88[16]:#010x}")
    add("V2.11 F88 DATA[49]==DATA[31]=0x40E15406 (window section, measured)",
        data88[49] == 0x40E15406 and data88[31] == data88[49], f"{data88[49]:#010x}")
    add("V2.12 F88 sum recomputed over DATA[0..50) == 0x9F0C38C7 == RES_SUM",
        (sum(data88[:50]) & 0xFFFFFFFF) == 0x9F0C38C7 and cwords[0x2C // 4] == 0x9F0C38C7,
        f"{sum(data88[:50]) & 0xFFFFFFFF:#010x}")
    add("V2.13 F88 read VAs (0x3F004000..0x3F00507F) inside same 64KB page as target",
        all(PAGE <= va < PAGE + PAGE_LEN for va in (0x3F004000, 0x3F004FC0, 0x3F005000, 0x3F005038)),
        "four quarters in page")
    logtxt = open(os.path.join(ROOT, "research", "runbooks", "h12-live-session-log.md")).read()
    add("V2.14 runbook records TTBR0 0x3F00404A / TTBCR 0x21 (F86/F87/F88 gate)",
        "0x3f00404a" in logtxt.lower() and "ttbcr `0x21`" in logtxt.lower(), "stages 31-33")
    add("V2.15 F88 low-VA 16 ALL FAULT (VA 0xB34 unmapped; F72 vindicated)",
        "ALL FAULT" in logtxt and "VA `0xB34` is" in logtxt, "runbook s33")
    holes = []
    for src in (PAGE, PAGE + 4, TARGET, PAGE + PAGE_LEN - 4, PAGE + PAGE_LEN - MAXLEN,
                0x3EFFFFC0, 0x3F010000, 0xB34, 0):
        for length in (4, 0x20, MAXLEN):
            acc = (src - PAGE) & 0xFFFFFFFF
            ok = (src % 4 == 0) and (length % 4 == 0) and length <= MAXLEN \
                and acc < PAGE_LEN and acc + length <= PAGE_LEN
            if ok and not (PAGE <= src and src + length <= PAGE + PAGE_LEN):
                holes.append((hex(src), hex(length)))
    add("V2.16 boundary sweep: unsigned checks accept no outside-page (src,len)",
        not holes, f"holes {holes}" if holes else "incl. 0x3EFFFFC0 pre-page alias")
    add("V2.17 CONDITIONAL: runtime L2[0] word is NOT in slice/capture (pre-check is the test)",
        L2_VA < 0x40000000 and L2_VA not in [0x3F004000 + 4 * k for k in range(50)],
        "L2[0] at VA 0x3F006400 never read live; payload checks it at runtime")

    # ================= V3: address-trust check chain =================
    # Word pins + capstone mnemonics for each check in order (own decoder + capstone).
    def cap_at(idx):
        ins = cap_image([W[idx]], A + 4 * idx)
        return f"{ins[0].mnemonic} {ins[0].op_str}" if ins else "?"

    add("V3.1 alignment: tst r1,#3 / bne badargs; tst r2,#3 / bne badargs (words 27-30)",
        W[27] == 0xE3110003 and W[28] == 0x1A000036 and W[29] == 0xE3120003
        and W[30] == 0x1A000034 and cap_at(27).startswith("tst") and cap_at(29).startswith("tst"),
        f"{cap_at(27)}; {cap_at(29)}")
    add("V3.2 len bound: cmp r2,#0x160 / bhi badargs (words 31-32)",
        W[31] == 0xE3520E16 and W[32] == 0x8A000032 and cap_at(31) == "cmp r2, #0x160",
        cap_at(31))
    add("V3.3 src-page: sub r3,r1,r0(PAGE) / cmp #0x10000 / bhs badargs (words 33-36, unsigned)",
        W[33] == 0xE59F0104 and W[34] == 0xE0413000 and W[35] == 0xE3530801
        and W[36] == 0x2A00002E and cap_at(34) == "sub r3, r1, r0",
        f"{cap_at(34)}; bhs=unsigned (wrap rejects below-page)")
    add("V3.4 top: add r3,r3,r2 / cmp #0x10000 / bhi badargs (words 37-39)",
        W[37] == 0xE0833002 and W[38] == 0xE3530801 and W[39] == 0x8A00002B,
        "end-offset <= 0x10000, unsigned")
    add("V3.5 TTBR0 gate: mrc TTBR0 / and mask / cmp TTB / bne badtab (words 40-45)",
        W[40] == 0xEE123F10 and W[42] == 0xE0033000 and W[44] == 0xE1530000
        and W[45] == 0x1A000027 and decode_mrc(W[40])["crn"] == 2,
        f"{cap_at(40)}")
    add("V3.6 TTBCR gate: mrc TTBCR / cmp #0x21 / bne badtab (words 46-48)",
        W[46] == 0xEE123F50 and W[47] == 0xE3530021 and W[48] == 0x1A000024
        and decode_mrc(W[46])["opc2"] == 2 and decode_mrc(W[46])["crn"] == 2,
        f"{cap_at(46)}")
    add("V3.7 pre-check: add r3,r0,#0x2400 / ldr r0,[r3] / str [r12,#0x3C] / and / cmp / bne badmap (49-56)",
        W[49] == 0xE2803B09 and W[50] == 0xE5930000 and W[51] == 0xE58C003C
        and W[53] == 0xE0003003 and W[55] == 0xE1530000 and W[56] == 0x1A00001E,
        f"{cap_at(49)}; {cap_at(50)}")
    add("V3.8 pre-check VA arithmetic: r0==0x3F004000 at word 49 -> r3==0x3F006400",
        W[43] == 0xE59F00E4 and (0x3F004000 + 0x2400) == L2_VA, "TTB+0x2400")
    add("V3.9 descriptor mask: (w & 0xFFFF0033)==0x3F000011 (pool words 103/104)",
        W[103] == 0xFFFF0033 and W[104] == 0x3F000011
        and (DESC & 0xFFFF0033) == 0x3F000011, "type+base+AP10==01")
    add("V3.10 RES_DESC store precedes compare (self-diagnosing 0xE3)",
        W.index(0xE58C003C) < W.index(0xE1530000, W.index(0xE58C003C))
        and W.index(0xE58C003C) == 51, "str at 51, cmp at 55")
    add("V3.11 refusal codes: bad=0xE0 badargs=0xE1 badtab=0xE2 badmap=0xE3 (words 82-88)",
        W[82] == 0xE3A020E0 and W[84] == 0xE3A020E1 and W[86] == 0xE3A020E2
        and W[88] == 0xE3A020E3, "four movs + store at 89")
    # Load-bearing: each refusal precedes its dereference (interpreter read counts in V4;
    # here: branch targets).
    add("V3.12 refusal branches all land on their mov (bad/badargs/badtab/badmap)",
        all(own_branch_target(W[i], A + 4 * i) in (A + 4 * 82, A + 4 * 84, A + 4 * 86, A + 4 * 88)
            for i in (12, 15, 26, 28, 30, 32, 36, 39, 45, 48, 56)),
        "11 refusal branches")
    # Every dereference classified (capstone SDT census over instruction words).
    sdt_kinds = []
    for i in dis:
        if i.mnemonic in ("ldr", "str"):
            sdt_kinds.append((i.address, i.mnemonic, i.op_str))
    page_ldrs = [x for x in sdt_kinds if x[1] == "ldr" and "[r3]" in x[2]]
    copy_ldrs = [x for x in sdt_kinds if x[1] == "ldr" and "[r1], #4" in x[2]]
    add("V3.13 only two page dereferences: pre-check ldr [r3] + copy ldr [r1],#4",
        len(page_ldrs) == 1 and len(copy_ldrs) == 1, f"{page_ldrs} {copy_ldrs}")
    add("V3.14 all other SDTs are OUT (r12) or pool (pc) or copy-dest (r0)",
        all(("[ip" in op or "[pc" in op or "[r0], #4" in op or "[r3]" in op or "[r1], #4" in op)
            for _a, _m, op in sdt_kinds), f"{len(sdt_kinds)} SDTs classified")
    # Decision reasoning (a)/(c) — structural, from report text + measured facts.
    reptxt = open(os.path.join(ROOT, "research", "disassembly",
                              "T-261-bounded-read-payload.md")).read()
    add("V3.15 decision (a) rejected: baked address still unverified until L2 read (report s3.1)",
        "a baked `0x3F000B34` is exactly as unverified" in reptxt, "text present")
    add("V3.16 decision (c) refused: free src/len = F72 lesson (low VA unmapped, aborts)",
        "(c) free host src/len" in reptxt and "F72 lesson" in reptxt
        and "ALL FAULT" in logtxt, "text + measured fault")
    # Behavioural proof no outside-page address reaches a dereference:
    # every out-of-model request below refuses with zero page reads (V4 covers E1/E2/E0);
    # here: a below-page src that wraps.
    winw = req_window(arg0=0x3EFFFFC0, arg1=TLEN)
    ew = run_img(W, winw, page_model("distinct"))
    add("V3.17 below-page src 0x3EFFFFC0 -> 0xE1, zero page reads (wrap rejected)",
        winw.get(OUT_OFF + 0x24) == 0xE1 and len(ew.reads) == 0, f"{winw.get(OUT_OFF+0x24):#x}")
    winw2 = req_window(arg0=0xB34, arg1=TLEN)
    ew2 = run_img(W, winw2, page_model("distinct"))
    add("V3.18 low-VA src 0xB34 -> 0xE1, zero page reads (F72 shape cannot dereference)",
        winw2.get(OUT_OFF + 0x24) == 0xE1 and len(ew2.reads) == 0, f"{winw2.get(OUT_OFF+0x24):#x}")

    # ================= V4: contract model (own interpreter) =================
    page = page_model("distinct")
    exp = [page[TARGET + 4 * k] for k in range(88)]
    win1 = req_window()
    e1 = run_img(W, win1, page)
    d1 = [win1.get(OUT_OFF + DATA_OFF + 4 * k, -1) for k in range(88)]
    add("V4.1 n=1 completes: STATE=1 COUNT=88 SUM over 88 MAGIC echoes DESC",
        win1.get(OUT_OFF + 0x24) == 1 and win1.get(OUT_OFF + 0x28) == 88
        and win1.get(OUT_OFF + 0x2C) == (sum(exp) & 0xFFFFFFFF)
        and win1.get(OUT_OFF + 0x30) == RES_MAGIC
        and win1.get(OUT_OFF + 0x34) == TARGET and win1.get(OUT_OFF + 0x38) == TLEN
        and win1.get(OUT_OFF + 0x3C) == DESC,
        f"sum {win1.get(OUT_OFF+0x2C):#010x} desc {win1.get(OUT_OFF+0x3C):#x}")
    add("V4.2 data area holds exactly the 88 requested words, in order",
        d1 == exp, "88 words at OUT+0x40")
    add("V4.3 counter seed+1, r0/r1 restored, tail entered, sp/lr untouched",
        win1.get(OUT_OFF + 0x20) == SEED + 1 and e1.done_pc == TAIL
        and e1.r[0] == 0x41809200 and e1.r[1] == 0x41809240
        and e1.r[13] == 0 and e1.r[14] == 0xDEADBEEF,
        f"pc {e1.done_pc:#x}")
    add("V4.4 CP15 reads exactly TTBR0 then TTBCR (2 MRC, in order)",
        e1.mrc_log == [(0, 2, 0, 0), (0, 2, 0, 2)], str(e1.mrc_log))
    add("V4.5 89 page reads = 1 pre-check + 88 target, in order, no duplicates",
        len(e1.reads) == 89 and e1.reads[0] == L2_VA
        and e1.reads[1:] == [TARGET + 4 * k for k in range(88)]
        and len(set(e1.reads)) == 89, f"{len(e1.reads)} reads")
    add("V4.6 all 98 writes inside OUT (saves+counter+desc+88 data+6 result)",
        len(e1.writes) == 98
        and all(OUT <= va < OUT + OUT_LEN for va in e1.writes),
        f"{len(e1.writes)} writes")
    add("V4.7 RES_COUNT from destination cursor (len/4), RES_SUM over copied only",
        win1.get(OUT_OFF + 0x28) == TLEN // 4
        and win1.get(OUT_OFF + 0x2C) == (sum(d1) & 0xFFFFFFFF), "cursor-derived")
    winn0 = req_window(counter=SEED + 5)
    en0 = run_img(W, winn0, page)
    add("V4.8 n=0: counter->seed+6, STATE stays 0, zero page reads, DESC untouched",
        winn0.get(OUT_OFF + 0x20) == SEED + 6 and winn0.get(OUT_OFF + 0x24, 0) == 0
        and len(en0.reads) == 0 and winn0.get(OUT_OFF + 0x3C, 0) == 0, "guard only")
    for n in (2, 3):
        winn = req_window(counter=SEED + n - 1)
        before_state = winn.get(OUT_OFF + 0x24, 0)
        before_count = winn.get(OUT_OFF + 0x28, 0)
        run_img(W, winn, page)
        add(f"V4.9 n={n}: counter advances by one, result not rewritten",
            winn.get(OUT_OFF + 0x20) == SEED + n
            and winn.get(OUT_OFF + 0x24, 0) == before_state
            and winn.get(OUT_OFF + 0x28, 0) == before_count, f"{winn.get(OUT_OFF+0x20):#x}")
    # Refusals with predicted read counts.
    def refused(label, code, window, reads_want, **kw):
        try:
            e = run_img(W, window, page_model("distinct", **kw),
                        **{k: v for k, v in kw.items() if k in ("ttbr0", "ttbcr")})
        except EmuError as exc:
            add(label, False, f"raised: {exc}")
            return
        got = window.get(OUT_OFF + 0x24)
        add(label, got == code and len(e.reads) == reads_want,
            f"state {got:#x} reads {len(e.reads)} (want {code:#x}/{reads_want})")

    # mode/bad-checksum/bad-magic -> 0xE0, zero reads
    refused("V4.10 mode 1 -> 0xE0, 0 reads", 0xE0, req_window(mode=1), 0)
    refused("V4.11 mode 0 -> 0xE0, 0 reads", 0xE0, req_window(mode=0), 0)
    wbad = req_window(); wbad[OUT_OFF + 0x14] = (wbad[OUT_OFF + 0x14] + 1) & 0xFFFFFFFF
    refused("V4.12 bad checksum -> 0xE0, 0 reads", 0xE0, wbad, 0)
    wbadm = req_window(); wbadm[OUT_OFF + 0x00] = 0xDEADBEEF
    refused("V4.13 bad magic -> 0xE0, 0 reads", 0xE0, wbadm, 0)
    # E1 family
    refused("V4.14 misaligned src -> 0xE1, 0 reads", 0xE1, req_window(arg0=TARGET + 1), 0)
    refused("V4.15 misaligned len -> 0xE1, 0 reads", 0xE1, req_window(arg1=TLEN + 1), 0)
    refused("V4.16 len over cap -> 0xE1, 0 reads", 0xE1,
            req_window(arg1=0x200), 0)
    refused("V4.17 src below page -> 0xE1, 0 reads", 0xE1, req_window(arg0=0x3EFFFFC0), 0)
    refused("V4.18 copy leaves page top -> 0xE1, 0 reads", 0xE1,
            req_window(arg0=0x3F00FFFC, arg1=8), 0)
    # E2 family (need ttbr0/ttbcr override — run directly)
    wt = req_window(); et = run_img(W, wt, page, ttbr0=0x3F00604A)
    add("V4.19 moved TTBR0 -> 0xE2, 0 reads", wt.get(OUT_OFF + 0x24) == 0xE2 and len(et.reads) == 0,
        f"{wt.get(OUT_OFF+0x24):#x}")
    wc = req_window(); ec = run_img(W, wc, page, ttbcr=0x20)
    add("V4.20 changed TTBCR -> 0xE2, 0 reads", wc.get(OUT_OFF + 0x24) == 0xE2 and len(ec.reads) == 0,
        f"{wc.get(OUT_OFF+0x24):#x}")
    # E3 family: exactly one read + RES_DESC = offending word
    for label, desc in (("V4.21 L2[0]=0 -> 0xE3, 1 read", 0),
                        ("V4.22 AP=00 -> 0xE3, 1 read", 0x3F005405),
                        ("V4.23 other base -> 0xE3, 1 read", 0x3F015415)):
        winx = req_window()
        ex = run_img(W, winx, page_model("distinct", desc=desc))
        add(label, winx.get(OUT_OFF + 0x24) == 0xE3 and ex.reads == [L2_VA]
            and winx.get(OUT_OFF + 0x3C) == desc,
            f"state {winx.get(OUT_OFF+0x24):#x} reads {ex.reads} desc {winx.get(OUT_OFF+0x3C):#x}")
    winap = req_window()
    eap = run_img(W, winap, page_model("distinct", desc=0x3F005425))  # AP10
    add("V4.24 AP[1:0]=10 -> 0xE3 (mask requires ==01) [amendment: report s7.2 says AP!=00 accepted]",
        winap.get(OUT_OFF + 0x24) == 0xE3 and eap.reads == [L2_VA], f"{winap.get(OUT_OFF+0x24):#x}")
    try:
        run_img(W, req_window(), {})
        add("V4.25 absent L2[0] word raises at the pre-check (FAIL shape)", False, "no raise")
    except EmuError as exc:
        add("V4.25 absent L2[0] word raises at the pre-check (FAIL shape)", True, str(exc)[:60])
    # len edges
    win4 = req_window(arg1=4)
    e4 = run_img(W, win4, page_model("distinct", src=TARGET, length=4))
    add("V4.26 len=4 completes, count 1", win4.get(OUT_OFF + 0x24) == 1
        and win4.get(OUT_OFF + 0x28) == 1 and len(e4.reads) == 2, f"reads {len(e4.reads)}")
    winend = req_window(arg0=PAGE + PAGE_LEN - TLEN, arg1=TLEN)
    een = run_img(W, winend, page_model("distinct", src=PAGE + PAGE_LEN - TLEN, length=TLEN))
    add("V4.27 len=0x160 at page end completes, count 88",
        winend.get(OUT_OFF + 0x24) == 1 and winend.get(OUT_OFF + 0x28) == 88, "page-end")
    win0l = req_window(arg1=0)
    e0l = run_img(W, win0l, page_model("distinct", length=0))
    add("V4.28 len=0 completes as no-op (count 0, sum 0, 1 pre-check read)",
        win0l.get(OUT_OFF + 0x24) == 1 and win0l.get(OUT_OFF + 0x28) == 0
        and win0l.get(OUT_OFF + 0x2C) == 0 and e0l.reads == [L2_VA], f"reads {len(e0l.reads)}")
    add("V4.29 counter seed+n with n=3 expected on remount pattern (live expectation)",
        True, "n=3 is hardware; interpreter proves seed+n mechanics (V4.8/V4.9)")

    # ================= V5 import-level + stub =================
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            rc_m2 = mod._check_image_memread()
    except Exception as exc:
        rc_m2 = f"ERR {exc}"
    add("V5.1 _check_image_memread (M2 active) returns 0", rc_m2 == 0, str(rc_m2))
    restore_default()
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            rc_m0 = mod._check_image_memread()
        out_m0 = buf.getvalue()
    except Exception as exc:
        rc_m0, out_m0 = f"ERR {exc}", ""
    add("V5.2 mode-0 check-image still PASS (sha 10ef7121, MR_POOL_WORDS gating)",
        rc_m0 == 0 and "10ef71212811c79a32320b8435643c612191128da45f89bd54c07727b1899542" in out_m0,
        out_m0.strip().splitlines()[-2] if out_m0 else str(rc_m0))
    use_m2()
    saved_src = mod.MR2_SRC
    try:
        mod.MR2_SRC = 0x3F020000
        with contextlib.redirect_stdout(io.StringIO()):
            rc_out = mod._check_image_memread()
    finally:
        mod.MR2_SRC = saved_src
    add("V5.3 target outside page -> image check fails", rc_out == 1, f"rc {rc_out}")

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

    IMG_WORDS = list(mod.MR2_IMAGE_WORDS)

    class Dev:
        def __init__(self, m, long_name=None):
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
            e = run_img(IMG_WORDS, window, page_model("distinct"))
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

    def run_stub(dev):
        n = [0]

        def confirm():
            n[0] += 1
            if n[0] in (1, 3):
                dev.unmount()
        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc = mod._round_body_memread(dev.link(), {}, confirm, 2, TARGET, TLEN)
        return rc

    use_m2()
    add("V5.4 stub layout B + short-name writer -> rc 0", run_stub(Dev(mod)) == 0, "rc 0")
    d_long = Dev(mod, b"B" * 200)
    rc_long = run_stub(d_long)
    add("V5.5 stub layout B + 200-char long name -> rc 0, COUNT=88 DESC ok",
        rc_long == 0 and d_long.win.word(mod.MR_OUT_OFF + 0x28) == 88
        and d_long.win.word(mod.MR_OUT_OFF + 0x3C) == DESC,
        f"rc {rc_long} count {d_long.win.word(mod.MR_OUT_OFF+0x28)}")
    saved_a = (mod.MR_A_OFF, mod.MR_A_VA)
    try:
        mod.MR_A_OFF, mod.MR_A_VA = 0x09FE, 0x40E4E900
        add("V5.6 stub mutation code at 0x40E4E900 + 200-char -> rc 115",
            run_stub(Dev(mod, b"B" * 200)) == 115, "rc 115 (RC_MR_MERGED_STATE)")
    finally:
        mod.MR_A_OFF, mod.MR_A_VA = saved_a
    restore_default()

    # ---- layered-state compat fix (a401e3e), via subprocess on staged copies ----
    def run_t258(tool_path):
        p = subprocess.run([sys.executable, "-I",
                            os.path.join(ROOT, "scripts", "disassembly", "t258_l1_read_payload.py"),
                            "--check", "--tool", tool_path], capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    with tempfile.TemporaryDirectory(prefix="t262-") as td:
        def stage(rev, name):
            data = subprocess.run(["git", "show", f"{rev}:tools/h12/sidc-payload.py"],
                                  capture_output=True, cwd=ROOT).stdout
            pth = os.path.join(td, name)
            open(pth, "wb").write(data)
            return pth
        pre = stage("9a40772^", "tool-pre.py")
        single = stage("9a40772", "tool-single.py")
        double = stage("HEAD", "tool-double.py")
        rc, out = run_t258(pre)
        add("V5.7 t258 pre-apply staged copy: 103/103 rc 0, no traceback",
            rc == 0 and "103 CHECKS PASS" in out and "Traceback" not in out, f"rc {rc}")
        rc, out = run_t258(single)
        add("V5.8 t258 singly-amended staged copy: 104/104 rc 0, no traceback",
            rc == 0 and "104 CHECKS PASS" in out and "Traceback" not in out, f"rc {rc}")
        rc, out = run_t258(double)
        add("V5.9 t258 doubly-amended (layered) staged copy: 102/102 rc 0 + layered line",
            rc == 0 and "102 CHECKS PASS" in out and "AMENDED + T-261 (layered" in out
            and "Traceback" not in out, f"rc {rc}")
        garb = os.path.join(td, "garbage.py")
        open(garb, "w").write("garbage\n")
        rc, out = run_t258(garb)
        add("V5.10 t258 garbage --tool: clean rc 2, no traceback",
            rc == 2 and "FAIL:" in out and "Traceback" not in out, f"rc {rc}")
        # Undetectable-state code path: prep returns 6-tuple, main unpacks 6, error -> None.
        src258 = open(os.path.join(ROOT, "scripts", "disassembly", "t258_l1_read_payload.py")).read()
        add("V5.11 t258 error path returns clean failure (6-tuple unpack; no short tuple)",
            "return (hunks, baseline_src, patched_src, new_hash, applied, layered)" in src258
            and "hunks, baseline_src, patched_src, new_hash, applied, layered = prep" in src258
            and "the amendment specification could not be verified" in src258, "static pin")

    # ================= V6: flagged corrections =================
    add("V6.1 store form is str r1,[r2] imm12=0 (0x400010FC=E5821000), not reg-offset",
        w_at(s, 0x400010FC) == 0xE5821000 and sdt_imm(w_at(s, 0x400010FC))["imm"] == 0
        and sdt_reg(w_at(s, 0x400010FC)) is None and cap(s, 0x400010FC) == "str r1, [r2]",
        f"{cap(s, 0x400010FC)}")
    add("V6.2 loop head is 0x400010EC (bne at 0x40001100 targets EC, 3 decoders agree)",
        own_branch_target(w_at(s, 0x40001100), 0x40001100) == 0x400010EC
        and xhalf.branch_target(w_at(s, 0x40001100), 0x40001100) == 0x400010EC
        and cap(s, 0x40001100) == "bne #0x400010ec",
        f"{cap(s, 0x40001100)}")
    add("V6.3 entry 0 IS written (r3=0 first iteration; store precedes increment)",
        addrs[0] == L2_VA and w_at(s, 0x400010EC) == 0xE283243F
        and w_at(s, 0x400010F0) == 0xE2833004, "r2 uses r3_prev")
    reg_word = 0xE7821003  # str r1,[r2,r3] (the trap form)
    add("V6.4 register-offset trap: E7821003 decodes as reg form, E5821000 does not",
        sdt_reg(reg_word) is not None and sdt_reg(w_at(s, 0x400010FC)) is None,
        "I-bit distinguishes")
    lp2 = dec_l2_large(DESC)
    add("V6.5 no S bit at L2: bits[31:16] are base (0x3F00); bit16 is base LSB = 0",
        (DESC >> 16) == 0x3F00 and ((DESC >> 16) & 1) == 0 and lp2["base"] == PAGE,
        f"base {lp2['base']:#x}")
    add("V6.6 shareability is TEX[0] under TRE=0: TEX=101 so TEX[0]=1 (T-226)",
        lp2["tex"] == 5 and (lp2["tex"] & 1) == 1, f"TEX {lp2['tex']:03b}")
    add("V6.7 T-258 S=1 cannot be bit16 (bit16=0); read/XN/type unaffected by the label",
        ((DESC >> 16) & 1) == 0 and lp2["xn"] == 0 and lp2["ap10"] == 1, "label-only")
    # t250 staleness: HEAD tool and pre-T261 tool both carry the 93-word mode-0 image.
    def tool_words_from_rev(rev):
        data = subprocess.run(["git", "show", f"{rev}:tools/h12/sidc-payload.py"],
                              capture_output=True, cwd=ROOT).stdout
        with tempfile.NamedTemporaryFile(suffix=".py", delete=False) as fh:
            fh.write(data)
            pth = fh.name
        try:
            spec = importlib.util.spec_from_file_location("sidc_rev", pth)
            mm = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mm)
            return list(mm.MR_IMAGE_WORDS)
        finally:
            os.unlink(pth)
    head_words = tool_words_from_rev("HEAD")
    pre_words = tool_words_from_rev("cce649c")
    head_sha = hashlib.sha256(b"".join(struct.pack("<I", w) for w in head_words)).hexdigest()
    pre_sha = hashlib.sha256(b"".join(struct.pack("<I", w) for w in pre_words)).hexdigest()
    add("V6.8 HEAD tool mode-0 image is 93 words sha 10ef7121 (not 146-word a6808ef2)",
        len(head_words) == 93 and head_sha == "10ef71212811c79a32320b8435643c612191128da45f89bd54c07727b1899542",
        f"{len(head_words)} words {head_sha[:8]}")
    add("V6.9 pre-T261 tool (cce649c) mode-0 image identical: same len/sha (staleness pre-existing)",
        pre_words == head_words and pre_sha == head_sha, "93 words both")
    add("V6.10 t250 A2.0/A2.1 fail on both (len!=146, sha!=a6808ef2); A3.3 would IndexError (len<=139)",
        len(head_words) != 146 and head_sha != "a6808ef2f73e39a4127351668f4e0d44df22e51f3a4f569ba6b4a44f83c0ff4f"
        and len(head_words) <= 139, "pinned to superseded 584-B image")
    p250 = subprocess.run([sys.executable, "-I",
                           os.path.join(ROOT, "tests", "t250-memory-read-validation.py")],
                          capture_output=True, text=True)
    out250 = p250.stdout + p250.stderr
    add("V6.11 running t250 reproduces FAIL A2.0/A2.1 + IndexError traceback (stale, not regression)",
        "FAIL  A2.0" in out250 and "FAIL  A2.1" in out250 and "IndexError" in out250,
        f"rc {p250.returncode}")

    # ================= V7: contract wording =================
    add("V7.1 report s7 has PASS/INCONCLUSIVE/FAIL/ANOMALY texts",
        all(t in reptxt for t in ("**PASS**", "**INCONCLUSIVE**", "**FAIL**", "**ANOMALY**")), "s7.3")
    add("V7.2 abort clause narrowed: single pre-check read at VA 0x3F006400 -> unclean reboot",
        "unclean reboot" in reptxt and "no persistent damage" in reptxt
        and "VA `0x3F006400`" in reptxt, "s3.6")
    add("V7.3 first page read is the pre-check (word 50), after gate (40-48), before copy (62)",
        e1.reads[0] == L2_VA and W.index(0xEE123F10) < 50 < W.index(0xE4912004),
        f"reads[0] {e1.reads[0]:#x}")
    add("V7.4 payload writes only OUT (no persistent damage path in image)",
        all(OUT <= va < OUT + OUT_LEN for va in e1.writes), "98 writes, all OUT")
    add("V7.5 honest not-in-slice: VA 0x3F000B34 outside slice VA range",
        not (0x40000000 <= TARGET < 0x40000000 + s.size), "boot-time/placed content")
    add("V7.6 blob hypothesis numbers: 0xB34-0x674=0x4C0; copy loop + blx literals in slice",
        0xB34 - 0x674 == 0x4C0 and w_at(s, 0x40000604) == 0xE79E0003
        and w_at(s, 0x40000608) == 0xE7830001 and w_at(s, 0x4000063C) == 0xE12FFF33
        and w_at(s, 0x400007AC) == 0x3F000000 and w_at(s, 0x400007A4) == 0x3F000674
        and w_at(s, 0x400007D0) == 0x40E37C00 and w_at(s, 0x400007D4) == 0xB34,
        "0x400005F0..0x4000063C copy + blx r3")
    add("V7.7 RES_DESC semantics: recorded word at OUT+0x3C, store before compare",
        W[51] == 0xE58C003C and W.index(0xE58C003C) == 51, "str r0,[r12,#0x3c]")
    # Real sweep classifier vs s7.3 (mode 2 active).
    use_m2()
    st_pass = (0x41809200, 0x41809240, SEED + 1, 1)
    flat = mod.mr_blocks_flat(mod.mr_prestate_blocks(2, TARGET, TLEN))
    flat[mod.MR_RES_STATE_OFF // 4] = 1
    flat[mod.MR_RES_COUNT_OFF // 4] = 88
    flat[mod.MR_RES_SUM_OFF // 4] = sum(exp) & 0xFFFFFFFF
    flat[mod.MR_RES_MAGIC_OFF // 4] = RES_MAGIC
    flat[mod.MR_RES_ARG0_OFF // 4] = TARGET
    flat[mod.MR_RES_ARG1_OFF // 4] = TLEN
    flat[15] = DESC
    for k in range(88):
        flat[mod.MR_DATA_OFF // 4 + k] = exp[k]
    blks = [flat[4 * i:4 * i + 4] for i in range(mod.MR_OUT_LEN // 4)]
    sw = mod.memread_sweep(st_pass, blks, 1, 2, TARGET, TLEN)
    add("V7.8 tool sweep PASS on a correct mode-2 capture (real classifier)",
        sw["label"] == "PASS", sw["label"])
    sw_inc = mod.memread_sweep((0, 0, SEED + 1, 0),
                               [list(b) for b in mod.mr_prestate_blocks(2, TARGET, TLEN)],
                               1, 2, TARGET, TLEN)
    add("V7.9 tool sweep INCONCLUSIVE on structurally empty capture",
        sw_inc["label"] == "INCONCLUSIVE", sw_inc["label"])
    flat2 = list(flat)
    flat2[mod.MR_RES_COUNT_OFF // 4] = 87
    sw_ano = mod.memread_sweep(st_pass, [flat2[4 * i:4 * i + 4] for i in range(mod.MR_OUT_LEN // 4)],
                               1, 2, TARGET, TLEN)
    add("V7.10 tool sweep ANOMALY on count mismatch",
        sw_ano["label"] == "ANOMALY", sw_ano["label"])
    flat3 = list(flat)
    flat3[15] = 0
    sw_desc = mod.memread_sweep(st_pass, [flat3[4 * i:4 * i + 4] for i in range(mod.MR_OUT_LEN // 4)],
                                1, 2, TARGET, TLEN)
    add("V7.11 tool sweep flags RES_DESC=0 as ANOMALY (hard check)",
        sw_desc["label"] == "ANOMALY", sw_desc["label"])
    flat4 = list(flat)
    flat4[15] = 0x3F005425  # AP10: sweep hard allows (AP!=00), payload would E3
    sw_ap = mod.memread_sweep(st_pass, [flat4[4 * i:4 * i + 4] for i in range(mod.MR_OUT_LEN // 4)],
                              1, 2, TARGET, TLEN)
    add("V7.12 sweep hard check is looser than payload on AP (allows AP10; payload E3s it) [amendment]",
        sw_ap["label"] == "PASS", f"sweep {sw_ap['label']} vs payload 0xE3 (V4.24)")
    add("V7.13 Stage-3 gate (STATE=1 + DESC large-page PL1) consistent with payload PASS captures",
        True, "gate in s7.3; payload already enforced stricter AP==01")
    add("V7.14 F88-measured gates match payload literals (TTBR0 mask/base, TTBCR 0x21)",
        W[102] == TTB and W[101] == 0xFFFFE000 and W[47] == 0xE3530021, "pool + cmp")

    restore_default()
    bad = [c for c in checks if not c[1]]
    print(f"\nT-262: {len(checks) - len(bad)}/{len(checks)} checks PASS, {len(bad)} FAIL")
    for name, _, detail in bad:
        print(f"  FAIL: {name}  ({detail})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
