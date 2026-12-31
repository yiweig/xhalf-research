#!/usr/bin/env python3
# T-483 follow-up addendum (fresh code; does not import T-485's script or T-483's script).
# Part 1: flags & 0x20 ModelErr path + parser emulation for SetupMenuVersionUpCheck (0x40485F08).
# Part 2: independent re-verification of the FW1 updater op-3 chain (T-485 claims).
# Offline, read-only, deterministic. Run: .venv/bin/python3 -B tests/t483-flags-addendum.py
import sys
sys.dont_write_bytecode = True

import hashlib
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UcError
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
    UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
    UC_ARM_REG_SB, UC_ARM_REG_SL, UC_ARM_REG_FP, UC_ARM_REG_IP,
)
import unicorn

APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
STOCK_CONTAINER = "firmware/original/2.00/FPUPDATE.DAT"
SIGNED_CONTAINER = "build/images/t482-v1v3-proving-signed.dat"
CAPTURE_STRAP = "research/captures/t300-strap-block-2026-12-03.txt"

APP_OFF = 0x08FE3D20
APP_SIZE = 0xE38400
APP_VA = 0x40000000

UPD_PATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"

PINS = [
    (APP_PATH, 14910464, "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    (UPD_PATH, 666112, "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
    (STOCK_CONTAINER, 165795434, "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
    (SIGNED_CONTAINER, 165795434, "579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4"),
    (CAPTURE_STRAP, 1899, "711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6"),
]

# ---------------------------------------------------------------------------
# reporting
# ---------------------------------------------------------------------------
N_PASS = 0
N_FAIL = 0


def chk(cond, name, detail=""):
    global N_PASS, N_FAIL
    if cond:
        N_PASS += 1
        print(f"PASS  {name}" + (f": {detail}" if detail else ""))
    else:
        N_FAIL += 1
        print(f"FAIL  {name}" + (f": {detail}" if detail else ""))
    return bool(cond)


def section(title):
    print(f"\n=== {title} ===")


# ---------------------------------------------------------------------------
# pins / decoding helpers
# ---------------------------------------------------------------------------
def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def check_pins():
    ok = True
    for path, size, digest in PINS:
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as exc:
            print(f"PIN FAIL {path}: {exc}")
            return False
        got = sha256_bytes(data)
        good = (len(data) == size and got == digest)
        print(f"PIN {'OK ' if good else 'BAD'} {path} size={len(data)} sha256={got}")
        ok = ok and good
    if not ok:
        print("PIN MISMATCH - aborting")
        sys.exit(2)
    return True


MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def u32(data, va):
    return struct.unpack_from("<I", data, va - APP_VA)[0]


def u16(data, va):
    return struct.unpack_from("<H", data, va - APP_VA)[0]


def dis1(data, va):
    off = va - APP_VA
    ins = list(MD.disasm(data[off:off + 4], va))
    return f"{ins[0].mnemonic} {ins[0].op_str}" if ins else "???"


def s24(v):
    v &= 0xFFFFFF
    return v - 0x1000000 if v & 0x800000 else v


def bl_target(addr, word):
    if (word & 0x0F000000) != 0x0B000000:
        return None
    return (addr + 8 + (s24(word & 0xFFFFFF) << 2)) & 0xFFFFFFFF


def b_target(addr, word):
    if (word & 0x0F000000) != 0x0A000000:
        return None
    return (addr + 8 + (s24(word & 0xFFFFFF) << 2)) & 0xFFFFFFFF


def words_ok(data, pairs):
    bad = []
    for va, exp in pairs:
        got = u32(data, va)
        if got != exp:
            bad.append(f"0x{va:08X}: got 0x{got:08X} want 0x{exp:08X} ({dis1(data, va)})")
    return bad


def pin_words(data, label, pairs):
    bad = words_ok(data, pairs)
    return chk(len(pairs) > 0 and not bad, label,
               f"{len(pairs)} words" + ("" if not bad else f"; MISMATCH: {bad[:6]}"))


def app_str(data, va, maxlen=160):
    off = va - APP_VA
    b = data[off:off + maxlen]
    z = b.find(b"\x00")
    return bytes(b[:z if z >= 0 else maxlen])


# ---------------------------------------------------------------------------
# Unicorn emulation framework (fresh)
# ---------------------------------------------------------------------------
class FakeFile:
    """Sparse fake file: list of (offset, bytes) segments; reads outside segments are 0 up to max end."""

    def __init__(self, segments):
        self.segments = list(segments)
        self.max_end = max((off + len(b) for off, b in self.segments), default=0)

    def size(self):
        return self.max_end

    def read(self, off, n):
        end = min(off + n, self.max_end)
        if end <= off:
            return b""
        out = bytearray(end - off)
        for so, sb in self.segments:
            s = max(off, so)
            e = min(end, so + len(sb))
            if s < e:
                out[s - off:e - off] = sb[s - so:e - so]
        return bytes(out)


class Emu:
    def __init__(self, app_bytes, fake_file=None):
        self.mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.mu.mem_map(APP_VA, (len(app_bytes) + 0xFFF) & ~0xFFF)
        self.mu.mem_write(APP_VA, app_bytes)
        for addr, size in [
            (0x50000000, 0x100000),  # stack
            (0x60000000, 0x1000),    # fake handles
            (0x61000000, 0x100000),  # heap
            (0x63000000, 0x10000),   # structs / descriptors / path
            (0x70000000, 0x1000),    # return sentinel
            (0x413E1000, 0x1000),    # 0x413E1440 globals
            (0x413E4000, 0x1000),    # 0x413E4684 slot
            (0x40E7A000, 0x1000),    # 0x40E7A294
            (0x40E66000, 0x1000),    # 0x40E66968 / 0x40E66B34
            (0x10004000, 0x1000),    # 0x10004054 (device flags)
            (0x10009000, 0x1000),    # 0x1000904C
            (0x40F12000, 0x1000),    # 0x40F12BD8
        ]:
            self.mu.mem_map(addr, size)
        self.stubs = {}
        self.watch = set()
        self.trace = set()
        self.trace_order = []
        self.log_calls = []
        self.snprintf_calls = []
        self.malloc_calls = []
        self.free_calls = []
        self.open_calls = []
        self.read_calls = []
        self.seek_calls = []
        self.close_calls = []
        self.exists_calls = []
        self.memcmp_calls = []
        self.heap_ptr = 0x61000000
        self.heap_end = 0x61100000
        self.fake_file = fake_file or FakeFile([])
        self.file_off = {}
        self.next_handle = 0x60000001
        self.mu.hook_add(UC_HOOK_CODE, self._hook)

    # memory helpers
    def r32(self, a):
        return struct.unpack("<I", bytes(self.mu.mem_read(a, 4)))[0]

    def w32(self, a, v):
        self.mu.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))

    def r16(self, a):
        return struct.unpack("<H", bytes(self.mu.mem_read(a, 2)))[0]

    def w16(self, a, v):
        self.mu.mem_write(a, struct.pack("<H", v & 0xFFFF))

    def r8(self, a):
        return self.mu.mem_read(a, 1)[0]

    def w8(self, a, v):
        self.mu.mem_write(a, bytes([v & 0xFF]))

    def rstr(self, a, maxlen=512):
        out = bytearray()
        for i in range(maxlen):
            c = self.mu.mem_read(a + i, 1)[0]
            if c == 0:
                break
            out.append(c)
        return bytes(out)

    def _hook(self, mu, addr, size, ud):
        if addr in self.watch:
            self.trace.add(addr)
            self.trace_order.append(addr)
        fn = self.stubs.get(addr)
        if fn is not None:
            fn(mu, addr)

    def ret(self, mu, r0=None):
        if r0 is not None:
            mu.reg_write(UC_ARM_REG_R0, r0 & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))

    def run(self, begin, until, count=4_000_000):
        try:
            self.mu.emu_start(begin, until, timeout=0, count=count)
        except UcError as exc:
            return ("ERR", str(exc), self.mu.reg_read(UC_ARM_REG_PC))
        return ("OK", "", self.mu.reg_read(UC_ARM_REG_PC))

    # ---- common stubs ----
    def install_common_stubs(self):
        def stub_log(mu, addr):
            self.log_calls.append((
                mu.reg_read(UC_ARM_REG_R0), mu.reg_read(UC_ARM_REG_R1),
                mu.reg_read(UC_ARM_REG_R2), mu.reg_read(UC_ARM_REG_R3),
            ))
            self.ret(mu, 0)

        def stub_snprintf(mu, addr):
            dst = mu.reg_read(UC_ARM_REG_R0)
            size = mu.reg_read(UC_ARM_REG_R1)
            fmt = self.rstr(mu.reg_read(UC_ARM_REG_R2))
            sp = mu.reg_read(UC_ARM_REG_SP)
            a0 = mu.reg_read(UC_ARM_REG_R3)
            a1 = self.r32(sp)
            a2 = self.r32(sp + 4)
            if fmt == b"%X.%02X%02X":
                out = ("%X.%02X%02X" % (a0, a1, a2)).encode()
            else:
                raise RuntimeError(f"snprintf stub: unsupported fmt {fmt!r}")
            n = len(out)
            if size > 0:
                payload = out[:size - 1] + b"\x00"
                self.mu.mem_write(dst, payload)
            self.snprintf_calls.append((dst, size, fmt, (a0, a1, a2), out))
            self.ret(mu, n)

        def stub_memcpy(mu, addr):
            dst = mu.reg_read(UC_ARM_REG_R0)
            src = mu.reg_read(UC_ARM_REG_R1)
            n = mu.reg_read(UC_ARM_REG_R2)
            if n:
                self.mu.mem_write(dst, bytes(self.mu.mem_read(src, n)))
            self.ret(mu, dst)

        def stub_memset(mu, addr):
            dst = mu.reg_read(UC_ARM_REG_R0)
            val = mu.reg_read(UC_ARM_REG_R1) & 0xFF
            n = mu.reg_read(UC_ARM_REG_R2)
            if n:
                self.mu.mem_write(dst, bytes([val]) * n)
            self.ret(mu, dst)

        def stub_strlen(mu, addr):
            p = mu.reg_read(UC_ARM_REG_R0)
            n = 0
            while n < 0x100000 and self.mu.mem_read(p + n, 1)[0] != 0:
                n += 1
            self.ret(mu, n)

        def stub_memcmp(mu, addr):
            a = mu.reg_read(UC_ARM_REG_R0)
            b = mu.reg_read(UC_ARM_REG_R1)
            n = mu.reg_read(UC_ARM_REG_R2)
            ba = bytes(self.mu.mem_read(a, n)) if n else b""
            bb = bytes(self.mu.mem_read(b, n)) if n else b""
            res = 0
            for i in range(n):
                if ba[i] != bb[i]:
                    res = (ba[i] - bb[i]) & 0xFFFFFFFF
                    break
            self.memcmp_calls.append((addr, a, b, n, res == 0))
            self.ret(mu, res)

        def stub_strcmp(mu, addr):
            a = mu.reg_read(UC_ARM_REG_R0)
            b = mu.reg_read(UC_ARM_REG_R1)
            i = 0
            while i < 0x100000:
                ca = self.mu.mem_read(a + i, 1)[0]
                cb = self.mu.mem_read(b + i, 1)[0]
                if ca != cb:
                    self.ret(mu, (ca - cb) & 0xFFFFFFFF)
                    return
                if ca == 0:
                    self.ret(mu, 0)
                    return
                i += 1
            self.ret(mu, 0)

        def stub_atoi(mu, addr):
            p = mu.reg_read(UC_ARM_REG_R0)
            s = self.rstr(p, 64).decode("latin1")
            i = 0
            while i < len(s) and s[i] in " \t":
                i += 1
            sign = 1
            if i < len(s) and s[i] in "+-":
                if s[i] == "-":
                    sign = -1
                i += 1
            val = 0
            while i < len(s) and s[i].isdigit():
                val = val * 10 + int(s[i])
                i += 1
            self.ret(mu, (sign * val) & 0xFFFFFFFF)

        def stub_malloc(mu, addr):
            n = mu.reg_read(UC_ARM_REG_R0)
            p = self.heap_ptr
            self.heap_ptr = (p + n + 0xF) & ~0xF
            if self.heap_ptr > self.heap_end:
                raise RuntimeError("heap exhausted")
            if n:
                self.mu.mem_write(p, b"\x00" * n)
            self.malloc_calls.append((n, p))
            self.ret(mu, p)

        def stub_free(mu, addr):
            self.free_calls.append(mu.reg_read(UC_ARM_REG_R0))
            self.ret(mu, 0)

        def stub_open(mu, addr):
            path = self.rstr(mu.reg_read(UC_ARM_REG_R0))
            flags = mu.reg_read(UC_ARM_REG_R1)
            h = self.next_handle
            self.next_handle += 1
            self.file_off[h] = 0
            self.open_calls.append((path, flags, h))
            self.ret(mu, h)

        def stub_fread(mu, addr):
            h = mu.reg_read(UC_ARM_REG_R0)
            buf = mu.reg_read(UC_ARM_REG_R1)
            n = mu.reg_read(UC_ARM_REG_R2)
            off = self.file_off.get(h, 0)
            data = self.fake_file.read(off, n)
            if data:
                self.mu.mem_write(buf, data)
            self.file_off[h] = off + len(data)
            self.read_calls.append((h, off, n, len(data)))
            self.ret(mu, len(data))

        def stub_fseek(mu, addr):
            h = mu.reg_read(UC_ARM_REG_R0)
            r1 = mu.reg_read(UC_ARM_REG_R1)
            r2 = mu.reg_read(UC_ARM_REG_R2)
            sp = mu.reg_read(UC_ARM_REG_SP)
            whence = self.r32(sp)
            cur = self.file_off.get(h, 0)
            if whence == 0:
                new = r2
            elif whence == 1:
                new = cur + r2
            elif whence == 2:
                new = self.fake_file.size() + r2
            else:
                raise RuntimeError(f"fseek stub: bad whence {whence}")
            self.file_off[h] = new
            self.seek_calls.append((h, r1, r2, whence, new))
            self.ret(mu, 0)

        def stub_fclose(mu, addr):
            h = mu.reg_read(UC_ARM_REG_R0)
            self.file_off.pop(h, None)
            self.close_calls.append(h)
            self.ret(mu, 0)

        def stub_exists(mu, addr):
            path = self.rstr(mu.reg_read(UC_ARM_REG_R0))
            self.exists_calls.append(path)
            self.ret(mu, 0)  # 0 = exists (0x405AE5F4 turns 0 into return 1)

        for a, f in [
            (0x40004064, stub_log),
            (0x40007240, stub_snprintf),
            (0x40008B8C, stub_memcpy),
            (0x4000CDF0, stub_memset),
            (0x40008CAC, stub_strlen),
            (0x40022528, stub_memcmp),
            (0x40059228, stub_memcmp),
            (0x40021768, stub_strcmp),
            (0x401C0624, stub_atoi),
            (0x4006F450, stub_malloc),
            (0x4006F454, stub_free),
            (0x4013F4AC, stub_open),
            (0x4013F598, stub_fread),
            (0x40150E20, stub_fseek),
            (0x4013F604, stub_fclose),
            (0x401316BC, stub_exists),
        ]:
            self.stubs[a] = f


# ---------------------------------------------------------------------------
# Part 1: gate / parser
# ---------------------------------------------------------------------------
def make_file_segments(container_header, app_bytes):
    return [(0, container_header[:0x20]), (APP_OFF, app_bytes[:0x1EFF])]


def run_parser(app_bytes, segments):
    emu = Emu(app_bytes, FakeFile(segments))
    emu.install_common_stubs()
    path = 0x63001000
    emu.mu.mem_write(path, b"D:\\firmware.dat\x00")
    major_p, minor_p, rev_p, fourth_p = 0x63000010, 0x63000011, 0x63000012, 0x63000013
    for a in (major_p, minor_p, rev_p, fourth_p):
        emu.w8(a, 0xAA)
    sp = 0x5007FF00
    emu.w32(sp, fourth_p)  # 5th arg at [sp]
    mu = emu.mu
    mu.reg_write(UC_ARM_REG_R0, path)
    mu.reg_write(UC_ARM_REG_R1, major_p)
    mu.reg_write(UC_ARM_REG_R2, minor_p)
    mu.reg_write(UC_ARM_REG_R3, rev_p)
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_LR, 0x70000000)
    emu.watch |= {0x405AE6E4, 0x405AE720, 0x405AE76C, 0x405AE7B0, 0x405AE7F8,
                  0x405AE854, 0x405AEC08, 0x405AEC18, 0x405AECA0}
    status, err, pc = emu.run(0x405AE6E4, 0x70000000)
    res = {
        "status": status, "err": err, "pc": pc,
        "r0": mu.reg_read(UC_ARM_REG_R0),
        "major": emu.r8(major_p), "minor": emu.r8(minor_p),
        "rev": emu.r8(rev_p), "fourth": emu.r8(fourth_p),
        "g_major": emu.r32(0x413E1440), "g_minor": emu.r32(0x413E1444),
        "g_rev": emu.r32(0x413E1448), "g_err": emu.r32(0x413E144C),
        "open": emu.open_calls, "reads": emu.read_calls, "seeks": emu.seek_calls,
        "closes": emu.close_calls, "malloc": emu.malloc_calls, "free": emu.free_calls,
        "logs": emu.log_calls, "memcmps": emu.memcmp_calls, "trace": set(emu.trace),
    }
    return res


def run_gate(app_bytes, flags, segments, code_patches=(), seeds=None):
    """code_patches: list of (va, word) applied to the APP copy inside the emulator."""
    app = bytearray(app_bytes)
    for va, word in code_patches:
        struct.pack_into("<I", app, va - APP_VA, word)
    emu = Emu(bytes(app), FakeFile(segments))
    emu.install_common_stubs()
    # Seed the five early environment-flag inputs (default: continue path).
    seed_vals = {
        0x40F12BD8: 0,   # flags & 1: log byte must be 0
        0x40E7A294: 0,   # flags & 2: [sl] == 0
        0x40E66968: 0,   # flags & 2: [0x40E65950+0x1018] & 0x7f == 0 (not 2/3/4)
        0x1000904C: 0,   # flags & 4: [0x10009000+0x4c] & 0x20 == 0
    }
    if seeds:
        seed_vals.update(seeds)
    for a, v in seed_vals.items():
        emu.w8(a, v)
    # flags & 8 calls 0x405AE5F4 -> 0x401316BC stub returns 0 (file exists)
    path = 0x63001000
    emu.mu.mem_write(path, b"D:\\firmware.dat\x00")
    struct_addr = 0x63000000
    mu = emu.mu
    mu.reg_write(UC_ARM_REG_R0, path)
    mu.reg_write(UC_ARM_REG_R1, struct_addr)
    mu.reg_write(UC_ARM_REG_R2, flags)
    mu.reg_write(UC_ARM_REG_SP, 0x5007FF00)
    mu.reg_write(UC_ARM_REG_LR, 0x70000000)
    emu.watch |= {
        0x40485F08, 0x40485F48, 0x40485F90, 0x40485FF8, 0x40486000,
        0x40486030, 0x4048603C, 0x40486060, 0x4048606C,
        0x40486090, 0x404860C0, 0x40486114, 0x40486150, 0x404861B4,
        0x404861BC, 0x404861C8, 0x404861D0, 0x404861F4, 0x404861F8,
        0x40486200, 0x4048620C, 0x40486214, 0x40486220, 0x40486228,
        0x4048622C, 0x40486230, 0x4048624C, 0x40486268, 0x4048626C,
        0x405AE6E4, 0x405AEC18, 0x405AECA0,
    }
    status, err, pc = emu.run(0x40485F08, 0x70000000)
    res = {
        "status": status, "err": err, "pc": pc,
        "r0": mu.reg_read(UC_ARM_REG_R0),
        "b1": emu.r8(struct_addr + 1), "b2": emu.r8(struct_addr + 2),
        "currver": (emu.r8(struct_addr + 3), emu.r8(struct_addr + 4), emu.r8(struct_addr + 5)),
        "newver": (emu.r8(struct_addr + 7), emu.r8(struct_addr + 8), emu.r8(struct_addr + 9)),
        "fourth": emu.r8(struct_addr + 0xA),
        "currstr": emu.rstr(struct_addr + 0xB, 12),
        "newstr": emu.rstr(struct_addr + 0x13, 12),
        "trace": set(emu.trace),
        "logs": emu.log_calls,
        "snprintf": emu.snprintf_calls,
        "open": emu.open_calls, "reads": emu.read_calls, "seeks": emu.seek_calls,
        "exists": emu.exists_calls,
    }
    return res


def part1():
    section("Part 1 static pins — gate callers, flags & 0x20 ModelErr block, parser")
    app = open(APP_PATH, "rb").read()
    stock = open(STOCK_CONTAINER, "rb").read()
    signed = open(SIGNED_CONTAINER, "rb").read()
    cand_app = signed[APP_OFF:APP_OFF + APP_SIZE]
    chk(sha256_bytes(cand_app) != sha256_bytes(app), "1.app_slice_differs",
        "signed candidate APP differs from stock APP")
    chk(cand_app[0x9A0] == ord('7') and app[0x9A0] == ord('6'),
        "1.candidate_v1_digit", "APP 0x9A0 stock '6' -> candidate '7'")
    chk(struct.unpack_from("<I", cand_app, 0xBA4)[0] == 0x9671 and
        struct.unpack_from("<I", app, 0xBA4)[0] == 0x9677,
        "1.candidate_stage29_word", "APP 0xBA4 0x9677 -> 0x9671")
    chk(struct.unpack_from("<I", cand_app, 0x486228)[0] == 0xE3530000 and
        struct.unpack_from("<I", app, 0x486228)[0] == 0xE3530006,
        "1.candidate_v3_word", "APP 0x486228 0xE3530006 -> 0xE3530000")
    full_stock = b"FFSD_BRN:KC36D10 v2.0x00.0x06@HW_KC36D10_B0"
    full_cand = b"FFSD_BRN:KC36D10 v2.0x00.0x07@HW_KC36D10_B0"
    diff_off = [i for i in range(len(full_stock)) if full_stock[i] != full_cand[i]]
    chk(app[0x984:0x9B0] == full_stock + b"\0" and
        cand_app[0x984:0x9B0] == full_cand + b"\0" and diff_off == [28],
        "1.full_version_string_0x984_0x9b0",
        f"stock/candidate string at APP 0x984..0x9B0; single differing char index {diff_off} "
        f"(APP 0x{0x984 + diff_off[0]:X})")

    # three direct callers of gate 0x40485F08 pass flags with bit 0x20 set
    chk(u32(app, 0x40486B88) == 0xE3A0202B and
        bl_target(0x40486B8C, u32(app, 0x40486B8C)) == 0x40485F08,
        "1.caller1_flags_0x2b", "0x40486B88 mov r2,#0x2b; 0x40486B8C bl 0x40485F08")
    chk(u32(app, 0x40498ECC) == 0xE3A0202F and
        bl_target(0x40498ED0, u32(app, 0x40498ED0)) == 0x40485F08,
        "1.caller2_flags_0x2f", "0x40498ECC mov r2,#0x2f; 0x40498ED0 bl 0x40485F08")
    chk(u32(app, 0x40499040) == 0xE3A0202F and
        bl_target(0x40499048, u32(app, 0x40499048)) == 0x40485F08,
        "1.caller3_flags_0x2f", "0x40499040 mov r2,#0x2f; 0x40499048 bl 0x40485F08")

    gate_pins = [
        (0x40485F08, 0xE92D45F0), (0x40485F18, 0xE1A08000), (0x40485F1C, 0xE3A07001),
        (0x40485F28, 0xE1A05002), (0x40485F2C, 0xE5CD600C), (0x40485F30, 0xE5CD600D),
        (0x40485F34, 0xE5CD600E), (0x40485F38, 0xE5CD700F),
        (0x40485F48, 0xE3150001), (0x40485F4C, 0xE5C46002),
        (0x40485F54, 0xE59F6320), (0x40485F58, 0xE59F0320),
        (0x40485F90, 0xE3150002), (0x40485F98, 0xE59FA2E8), (0x40485F9C, 0xE59F72E8),
        (0x40485FA0, 0xE3016018),
        (0x40485FF8, 0xE3150004), (0x40486000, 0xE59F3290), (0x40486004, 0xE5D3304C),
        (0x40486030, 0xE3150008), (0x4048603C, 0xEB04A16C),
        (0x40486060, 0xE3150010), (0x4048606C, 0xEB04A16A),
        (0x40486090, 0xE3A03002), (0x40486094, 0xE3A02006), (0x40486098, 0xE3A06000),
        (0x4048609C, 0xE284700B), (0x404860A0, 0xE5C43003), (0x404860A4, 0xE5C42005),
        (0x404860A8, 0xE58D2004), (0x404860AC, 0xE5C46004), (0x404860B0, 0xE58D6000),
        (0x404860B4, 0xE1A00007), (0x404860B8, 0xE3A01008), (0x404860BC, 0xE59F21E4),
        (0x404860C0, 0xEBEE045E),
        (0x404860FC, 0xE28D300F), (0x40486100, 0xE58D3000), (0x40486104, 0xE1A00008),
        (0x40486108, 0xE28D100C), (0x4048610C, 0xE28D200D), (0x40486110, 0xE28D300E),
        (0x40486114, 0xEB04A172),
        (0x40486124, 0xE1A06000), (0x40486128, 0xE5DD000F), (0x4048612C, 0xE2848013),
        (0x40486130, 0xE88D0006), (0x40486134, 0xE5C43007), (0x40486138, 0xE5C41008),
        (0x4048613C, 0xE5C42009), (0x40486140, 0xE5C4000A),
        (0x40486144, 0xE3A01008), (0x40486148, 0xE1A00008), (0x4048614C, 0xE59F2154),
        (0x40486150, 0xEBEE043A),
        (0x40486198, 0xE5D4200A), (0x4048619C, 0xE58D8000), (0x404861A0, 0xE58D6004),
        (0x404861B4, 0xE3150020), (0x404861B8, 0x0A00000E),
        (0x404861BC, 0xE5D4300A), (0x404861C0, 0xE3530000), (0x404861C4, 0x0A000001),
        (0x404861C8, 0xE3560000), (0x404861CC, 0x1A000009),
        (0x404861D0, 0xE3A02008), (0x404861D4, 0xE3A03006), (0x404861D8, 0xE5C42001),
        (0x404861E0, 0xE5C43002), (0x404861E4, 0xE59F108C), (0x404861E8, 0xE3A02D81),
        (0x404861EC, 0xE59F00C8), (0x404861F0, 0xEBEDF79B), (0x404861F4, 0xEA00001B),
        (0x404861F8, 0xE5D43003), (0x404861FC, 0xE3530000), (0x40486200, 0x0A00000A),
        (0x40486204, 0xE5D43007), (0x40486208, 0xE3530001), (0x4048620C, 0x9A00000E),
        (0x40486210, 0xE3530002), (0x40486214, 0x1A000005),
        (0x40486218, 0xE5D43008), (0x4048621C, 0xE3530000), (0x40486220, 0x1A000002),
        (0x40486224, 0xE5D43009), (0x40486228, 0xE3530006), (0x4048622C, 0x9A000006),
        (0x40486230, 0xE59F0088), (0x40486244, 0xE3A00000),
        (0x4048624C, 0xE3A02005), (0x40486250, 0xE3A03008), (0x40486254, 0xE59F0068),
        (0x40486258, 0xE5C42002), (0x4048625C, 0xE5C43001),
        (0x40486268, 0xE3A00001), (0x4048626C, 0xE28DD014), (0x40486270, 0xE8BD85F0),
    ]
    pin_words(app, "1.gate_words", gate_pins)
    chk(b_target(0x404861B8, 0x0A00000E) == 0x404861F8 and
        b_target(0x404861C4, 0x0A000001) == 0x404861D0 and
        b_target(0x404861CC, 0x1A000009) == 0x404861F8 and
        b_target(0x404861F4, 0xEA00001B) == 0x40486268 and
        b_target(0x4048622C, 0x9A000006) == 0x4048624C,
        "1.gate_branch_targets", "flags/ModelErr/decision targets recomputed")
    chk(bl_target(0x40486114, 0xEB04A172) == 0x405AE6E4 and
        bl_target(0x4048603C, 0xEB04A16C) == 0x405AE5F4 and
        bl_target(0x4048606C, 0xEB04A16A) == 0x405AE61C and
        bl_target(0x404860C0, 0xEBEE045E) == 0x40007240 and
        bl_target(0x40486150, 0xEBEE043A) == 0x40007240 and
        bl_target(0x404861F0, 0xEBEDF79B) == 0x40004064,
        "1.gate_bl_targets", "parser/snprintf/helpers recomputed")
    chk(u32(app, 0x40486278) == 0x40BA8822 and
        u32(app, 0x404862BC) == 0x40BABF35 and
        u32(app, 0x404862C0) == 0x40BABF6D and
        u32(app, 0x404862C4) == 0x40BABFA3 and
        u32(app, 0x404862A8) == 0x40BABECE and
        u32(app, 0x40486298) == 0x10009000 and
        u32(app, 0x4048627C) == 0x40F12BD8 and
        u32(app, 0x40486288) == 0x40E7A294 and
        u32(app, 0x4048628C) == 0x40E65950 and
        u32(app, 0x404862B4) == 0x40BABEDA,
        "1.gate_literals", "ModelErr/OK/Older/snprintf/global literals")
    chk(app_str(app, 0x40BA8822) == b"SetupMenuVersionUpCheck" and
        b"[ERR]%s(L%u)-eErr:%d(ModelErr), eStage:%d" in app_str(app, 0x40BABF35) and
        app_str(app, 0x40BABF6D).find(b"(OK)") >= 0 and
        app_str(app, 0x40BABFA3).find(b"(OlderVer)") >= 0 and
        app_str(app, 0x40BABECE) == b"%X.%02X%02X" and
        app_str(app, 0x40BE1341) == b"HW_KC36D10_B0" and
        app_str(app, 0x40BE100C) == b"SUNP BURN FILE" and
        app_str(app, 0x40BE1056) == b"FFSD_BRN:" and
        app_str(app, 0x40BE109D) == b"KC36D10" and
        app_str(app, 0x40BABEDA) == b"Ui/Setup/ui_SetupMain.c",
        "1.gate_parser_strings", "ModelErr format, OK/Older, snprintf fmt, HW/SUNP/FFSD strings, function/source names")

    # Parser pins (extent 0x405AE6E4..0x405AECAC)
    parser_pins = [
        (0x405AE6E4, 0xE92D4FF0), (0x405AE708, 0xE59D6088),
        (0x405AE720, 0xE1A00004), (0x405AE724, 0xE3A01010), (0x405AE728, 0xEBEE435F),
        (0x405AE734, 0xE28D1020), (0x405AE738, 0xE3A02020), (0x405AE73C, 0xEBEE4395),
        (0x405AE760, 0xE28D0020), (0x405AE764, 0xE59F1550), (0x405AE768, 0xE3A0200E),
        (0x405AE76C, 0xEBE9CF6D),
        (0x405AE784, 0xE3A02004), (0x405AE788, 0xE28D103C), (0x405AE78C, 0xE28D0014),
        (0x405AE790, 0xEBE968FD), (0x405AE794, 0xE59D1014),
        (0x405AE7A0, 0xE58D4000), (0x405AE7A4, 0xE1A00008), (0x405AE7A8, 0xE59D2014),
        (0x405AE7AC, 0xE1A03004), (0x405AE7B0, 0xEBEE899A),
        (0x405AE7BC, 0xE3A00C1F), (0x405AE7C0, 0xEBEB0322),
        (0x405AE7E4, 0xE3014EFF), (0x405AE7EC, 0xE1A00008), (0x405AE7F0, 0xE1A01007),
        (0x405AE7F4, 0xE1A02004), (0x405AE7F8, 0xEBEE4366), (0x405AE7FC, 0xE1500004),
        (0x405AE810, 0xE59F04B4), (0x405AE834, 0xE3520046), (0x405AE840, 0xE58D3008),
        (0x405AE844, 0xEBE96918), (0x405AE848, 0xE59F147C), (0x405AE84C, 0xE1A02000),
        (0x405AE850, 0xE1A00004), (0x405AE854, 0xEBE9CF33),
        (0x405AE86C, 0xE59F0458), (0x405AE870, 0xEBE9690D), (0x405AE874, 0xE0844000),
        (0x405AE878, 0xE59F0454), (0x405AE87C, 0xEBE9690A), (0x405AE880, 0xE1A01004),
        (0x405AE884, 0xE1A02000), (0x405AE888, 0xE28D0018), (0x405AE88C, 0xEBE968BE),
        (0x405AE8A0, 0xE28D0018), (0x405AE8A4, 0xE59F1428), (0x405AE8A8, 0xEBE9CBAE),
        (0x405AE8C4, 0xE59F0408), (0x405AE8C8, 0xEBE968F7), (0x405AE8CC, 0xE0844000),
        (0x405AEA24, 0xE5D43002), (0x405AEA28, 0xE28D5060), (0x405AEA2C, 0xE5653050),
        (0x405AEA30, 0xE1A00005), (0x405AEA34, 0xEBF046FA), (0x405AEA38, 0xE59F32A4),
        (0x405AEA40, 0xE5830000), (0x405AEA44, 0xE59F029C), (0x405AEA48, 0xE5CD1010),
        (0x405AEA50, 0xE5DD3010),
        (0x405AEAD0, 0xE59F120C), (0x405AEAD4, 0xE0823205), (0x405AEAD8, 0xE5813004),
        (0x405AEAE8, 0xE5D4100B), (0x405AEB24, 0xE5D4200C),
        (0x405AEB60, 0xE59FA17C), (0x405AEB64, 0xE0823205), (0x405AEB70, 0xE58A3008),
        (0x405AEB84, 0xE1DA30B4), (0x405AEB88, 0xE59A5000), (0x405AEB98, 0xE1835805),
        (0x405AEB9C, 0xEBE97893),
        (0x405AEBA0, 0xE284100E), (0x405AEBA4, 0xE3A0200E), (0x405AEBA8, 0xE28D0040),
        (0x405AEBAC, 0xEBE967F6),
        (0x405AEBC0, 0xE35B0000), (0x405AEBC4, 0x159A3000), (0x405AEBC8, 0x15CB3000),
        (0x405AEBCC, 0xE3590000), (0x405AEBD0, 0x159A3004), (0x405AEBD4, 0x15C93000),
        (0x405AEBD8, 0xE59D300C), (0x405AEBDC, 0xE3530000), (0x405AEBE0, 0x159A3008),
        (0x405AEBE4, 0x159D200C), (0x405AEBE8, 0x15C23000),
        (0x405AEBEC, 0xE3560000), (0x405AEBF0, 0x0A000012),
        (0x405AEBF4, 0xE59F0100), (0x405AEBF8, 0xEBE9682B), (0x405AEBFC, 0xE59F10F8),
        (0x405AEC00, 0xE1A02000), (0x405AEC04, 0xE28D0040), (0x405AEC08, 0xEBEAA986),
        (0x405AEC0C, 0xE3500000), (0x405AEC10, 0x03A03001), (0x405AEC14, 0x13A03000),
        (0x405AEC18, 0xE5C63000),
        (0x405AEC40, 0xE1A00007), (0x405AEC44, 0xEBEB0202),
        (0x405AEC58, 0xE1A00008), (0x405AEC5C, 0xEBEE4268),
        (0x405AEC94, 0xE1A01005), (0x405AEC98, 0xE59F0074), (0x405AEC9C, 0xEBE954F0),
        (0x405AECA0, 0xE1A00005), (0x405AECA4, 0xE28DD064), (0x405AECA8, 0xE8BD8FF0),
    ]
    pin_words(app, "1.parser_words", parser_pins)
    chk(bl_target(0x405AE728, 0xEBEE435F) == 0x4013F4AC and
        bl_target(0x405AE73C, 0xEBEE4395) == 0x4013F598 and
        bl_target(0x405AE76C, 0xEBE9CF6D) == 0x40022528 and
        bl_target(0x405AE7B0, 0xEBEE899A) == 0x40150E20 and
        bl_target(0x405AE7C0, 0xEBEB0322) == 0x4006F450 and
        bl_target(0x405AE7F8, 0xEBEE4366) == 0x4013F598 and
        bl_target(0x405AE854, 0xEBE9CF33) == 0x40022528 and
        bl_target(0x405AE8A8, 0xEBE9CBAE) == 0x40021768 and
        bl_target(0x405AEA34, 0xEBF046FA) == 0x401C0624 and
        bl_target(0x405AEBA8 + 4, 0xEBE967F6) == 0x40008B8C and
        bl_target(0x405AEC08, 0xEBEAA986) == 0x40059228 and
        bl_target(0x405AEC44, 0xEBEB0202) == 0x4006F454 and
        bl_target(0x405AEC5C, 0xEBEE4268) == 0x4013F604,
        "1.parser_bl_targets", "open/read/seek/malloc/strlen/memcmp/strcmp/atoi/close recomputed")
    chk(u32(app, 0x405AECBC) == 0x40BE100C and
        u32(app, 0x405AECCC) == 0x40BE1056 and
        u32(app, 0x405AECD4) == 0x40BE109D and
        u32(app, 0x405AECFC) == 0x40BE1341 and
        u32(app, 0x405AECE4) == 0x413E1440,
        "1.parser_literals", "SUNP/FFSD/KC36D10/HW/global literals")
    chk(b_target(0x405AEBF0, 0x0A000012) == 0x405AEC40 and
        b_target(0x405AEC40, 0xEA000000) is not None,
        "1.parser_normal_exit_path", "normal exit free->close->return r5")

    # ---- parser emulation ----
    section("Part 1 Unicorn parser emulation (0x405AE6E4)")
    print(f"unicorn {unicorn.__version__}; capstone {MD.version if hasattr(MD, 'version') else '5.x'}")
    hdr = stock[:0x20]
    chk(struct.unpack_from("<I", hdr, 0x1C)[0] == APP_OFF,
        "1.header_appoff", f"container +0x1C = 0x{struct.unpack_from('<I', hdr, 0x1C)[0]:08X}")
    seg_stock = make_file_segments(hdr, app)
    seg_cand = make_file_segments(hdr, cand_app)

    ps = run_parser(app, seg_stock)
    chk(ps["status"] == "OK" and ps["pc"] == 0x70000000,
        "1.parser_emul.stock_finish", f"status={ps['status']} pc=0x{ps['pc']:08X} {ps['err']}")
    chk(ps["r0"] == 0x20000 and ps["major"] == 2 and ps["minor"] == 0 and
        ps["rev"] == 6 and ps["fourth"] == 1,
        "1.parser_emul.stock_outputs",
        f"r0=0x{ps['r0']:X} major={ps['major']} minor={ps['minor']} rev={ps['rev']} fourth={ps['fourth']}")
    chk(ps["g_major"] == 2 and ps["g_minor"] == 0 and ps["g_rev"] == 6,
        "1.parser_emul.stock_globals",
        f"*0x413E1440/44/48 = {ps['g_major']},{ps['g_minor']},{ps['g_rev']}")
    chk(len(ps["open"]) == 1 and ps["open"][0][0] == b"D:\\firmware.dat" and
        ps["open"][0][1] == 0x10,
        "1.parser_emul.stock_open", f"{ps['open']}")
    chk([r[1:3] for r in ps["reads"]] == [(0, 0x20), (APP_OFF, 0x1EFF)] and
        [r[3] for r in ps["reads"]] == [0x20, 0x1EFF],
        "1.parser_emul.stock_reads",
        f"reads off/len/count = {[(hex(r[1]), hex(r[2]), hex(r[3])) for r in ps['reads']]}")
    chk([(s[2], s[3]) for s in ps["seeks"]] == [(APP_OFF, 0)],
        "1.parser_emul.stock_seek",
        f"seek calls (r2=offset, [sp]=whence) = {[(hex(s[2]), s[3]) for s in ps['seeks']]}; "
        f"observed r1={[hex(s[1]) for s in ps['seeks']]} (ignored by 0x40150e20)")
    chk(len(ps["closes"]) == 1 and len(ps["free"]) == 1 and len(ps["malloc"]) == 1 and
        ps["malloc"][0][0] == 0x1F00,
        "1.parser_emul.stock_alloc_close",
        f"malloc={ps['malloc']} free={len(ps['free'])} close={len(ps['closes'])}")
    chk(0x405AE854 in ps["trace"] and 0x405AEC08 in ps["trace"] and 0x405AEC18 in ps["trace"],
        "1.parser_emul.stock_trace", "prefix match / HW memcmp / 4th-byte store executed")
    chk(any(c[3] == 13 and c[4] for c in ps["memcmps"]) and
        [c[3] for c in ps["memcmps"]].count(13) == 1 and
        [c[3] for c in ps["memcmps"]] == [14, 9, 13],
        "1.parser_emul.memcmp_lengths",
        f"memcmp lengths (header, prefix, HW) = {[c[3] for c in ps['memcmps']]}")

    pcnd = run_parser(cand_app, seg_cand)
    chk(pcnd["status"] == "OK" and pcnd["pc"] == 0x70000000,
        "1.parser_emul.cand_finish", f"status={pcnd['status']} pc=0x{pcnd['pc']:08X} {pcnd['err']}")
    chk(pcnd["r0"] == 0x20000 and pcnd["major"] == 2 and pcnd["minor"] == 0 and
        pcnd["rev"] == 7 and pcnd["fourth"] == 1,
        "1.parser_emul.cand_outputs",
        f"r0=0x{pcnd['r0']:X} major={pcnd['major']} minor={pcnd['minor']} rev={pcnd['rev']} fourth={pcnd['fourth']}")

    # HW string: parser copies 14 bytes (0x9A2..0x9AF, 13 chars + NUL) and memcmp's
    # strlen("HW_KC36D10_B0") = 13 bytes. Mutant: last compared char '0' -> '1' at 0x9AE.
    app_hw = bytearray(app)
    hw_off = 0x984 + 0x1E + 12  # 0x9AE
    chk(bytes(app[0x984 + 0x1E:0x984 + 0x1E + 13]) == b"HW_KC36D10_B0" and
        app[0x984 + 0x1E + 13] == 0 and len(b"HW_KC36D10_B0") == 13 and
        struct.unpack_from("<I", app, 0x405AECFC - APP_VA)[0] == 0x40BE1341,
        "1.hw_string_location",
        f"APP 0x9A2 = HW_KC36D10_B0 + NUL (14 copied, 13 compared); mutant byte at 0x{hw_off:X}")
    app_hw[hw_off] = ord('1')
    phw = run_parser(bytes(app_hw), make_file_segments(hdr, bytes(app_hw)))
    chk(phw["status"] == "OK" and phw["r0"] == 0x20000 and
        phw["major"] == 2 and phw["minor"] == 0 and phw["rev"] == 6 and phw["fourth"] == 0,
        "1.parser_emul.hw_mutant",
        f"HW_KC36D10_B1 -> r0=0x{phw['r0']:X} outputs=({phw['major']},{phw['minor']},{phw['rev']}) fourth={phw['fourth']}")

    # magic negative control: SUNP BURN FILE -> SUNP BURN FILF
    hdr_bad = bytearray(hdr)
    hdr_bad[0x0D] = ord('F')
    pmag = run_parser(app, make_file_segments(bytes(hdr_bad), app))
    chk(pmag["status"] == "OK" and pmag["r0"] == 0 and pmag["fourth"] == 0xAA and
        len(pmag["open"]) == 1 and len(pmag["reads"]) == 1,
        "1.parser_emul.magic_negative_control",
        f"bad magic -> r0=0x{pmag['r0']:X} fourth=0x{pmag['fourth']:02X} reads={len(pmag['reads'])}")

    # ---- gate emulation ----
    section("Part 1 Unicorn gate emulation (0x40485F08 -> return; parser runs inline)")
    v3_word = 0xE3530000
    matrix = [
        ("stock_code/stock_file", app, 0x2B, seg_stock, 1, (8, 5), (2, 0, 6)),
        ("stock_code/stock_file", app, 0x2F, seg_stock, 1, (8, 5), (2, 0, 6)),
        ("stock_code/cand_file", app, 0x2B, seg_cand, 0, (0, 0), (2, 0, 7)),
        ("stock_code/cand_file", app, 0x2F, seg_cand, 0, (0, 0), (2, 0, 7)),
        ("v3_code/stock_file", app, 0x2B, seg_stock, 0, (0, 0), (2, 0, 6)),
        ("v3_code/stock_file", app, 0x2F, seg_stock, 0, (0, 0), (2, 0, 6)),
        ("v3_code/cand_file", app, 0x2B, seg_cand, 0, (0, 0), (2, 0, 7)),
        ("v3_code/cand_file", app, 0x2F, seg_cand, 0, (0, 0), (2, 0, 7)),
    ]
    gate_results = {}
    for label, base_app, flags, segs, exp_rc, exp_status, exp_new in matrix:
        patches = [(0x40486228, v3_word)] if label.startswith("v3_code") else []
        r = run_gate(base_app, flags, segs, patches)
        key = (label, flags)
        gate_results[key] = r
        ok = (r["status"] == "OK" and r["pc"] == 0x70000000 and
              r["r0"] == exp_rc and (r["b1"], r["b2"]) == exp_status and
              r["newver"] == exp_new and r["currver"] == (2, 0, 6) and
              r["fourth"] == 1 and
              r["currstr"] == b"2.0006" and
              r["newstr"] == (b"2.0006" if exp_new[2] == 6 else b"2.0007"))
        chk(ok, f"1.gate_emul.{label}.flags_{flags:02x}",
            f"rc={r['r0']} status=({r['b1']},{r['b2']}) currver={r['currver']} "
            f"newver={r['newver']} fourth={r['fourth']} currstr={r['currstr']!r} "
            f"newstr={r['newstr']!r} pc=0x{r['pc']:08X} {r['err']}")
        # path assertions: parser inline, ModelErr skipped, decision tree reached
        path_ok = (0x40486090 in r["trace"] and 0x405AE6E4 in r["trace"] and
                   0x404861B4 in r["trace"] and 0x404861F8 in r["trace"] and
                   0x404861D0 not in r["trace"])
        chk(path_ok, f"1.gate_emul_path.{label}.flags_{flags:02x}",
            "CurrVer prologue, parser, flags&0x20 test, decision tree; ModelErr skipped")
        # early env-flag pre-checks: bits 0,1,3 run; bit 2 only for 0x2f; bit 4 never
        early_ok = (0x40485F48 in r["trace"] and 0x40485F90 in r["trace"] and
                    0x40486030 in r["trace"] and 0x4048603C in r["trace"] and
                    0x40486060 in r["trace"] and 0x4048606C not in r["trace"] and
                    ((0x40486000 in r["trace"]) == (flags == 0x2F)))
        chk(early_ok, f"1.gate_emul_earlyflags.{label}.flags_{flags:02x}",
            "bits 0/1/3 executed; bit2 only for 0x2f; bit4 not set")
        if label == "v3_code/stock_file" and flags == 0x2B:
            chk(r["newstr"] == b"2.0006" and r["currstr"] == b"2.0006",
                "1.gate_emul_v3_accepts_stock_2.0.0.6",
                "V3 gate returns 0 on stock file (2,0,6) -> revert permitted")
        if label == "stock_code/stock_file" and flags == 0x2B:
            chk(r["newstr"] == b"2.0006" and r["currstr"] == b"2.0006",
                "1.gate_emul_stock_refuses_2.0.0.6",
                "stock gate returns 1 on stock file (2,0,6) -> same version refused")

    # ModelErr HW-string mutant (gate + parser inline): 4th byte 0 -> ModelErr return 1
    r = run_gate(bytes(app_hw), 0x2B, make_file_segments(hdr, bytes(app_hw)),
                 [(0x40486228, v3_word)])
    chk(r["status"] == "OK" and r["pc"] == 0x70000000 and r["r0"] == 1 and
        (r["b1"], r["b2"]) == (8, 6) and r["fourth"] == 0 and
        0x404861D0 in r["trace"] and 0x404861F8 not in r["trace"] and
        any(c[0] == 0x40BABF35 for c in r["logs"]),
        "1.gate_emul.hw_mutant_modelerr",
        f"HW_KC36D10_B1 -> rc={r['r0']} status=({r['b1']},{r['b2']}) fourth={r['fourth']} "
        f"ModelErr_block={0x404861D0 in r['trace']} decision_tree={0x404861F8 in r['trace']} "
        f"log_fmt_0x40BABF35={any(c[0] == 0x40BABF35 for c in r['logs'])}")

    # ModelErr second arm: parser failure (r6==0) with fourth seeded 1 by gate prologue
    rbad = run_gate(app, 0x2B, make_file_segments(bytes(hdr_bad), app),
                    [(0x40486228, v3_word)])
    chk(rbad["status"] == "OK" and rbad["pc"] == 0x70000000 and rbad["r0"] == 1 and
        (rbad["b1"], rbad["b2"]) == (8, 6) and rbad["fourth"] == 1 and
        0x404861C8 in rbad["trace"] and 0x404861D0 in rbad["trace"] and
        0x404861F8 not in rbad["trace"],
        "1.gate_emul.parser_fail_modelerr",
        f"bad SUNP magic -> parser r0=0, fourth={rbad['fourth']}: rc={rbad['r0']} "
        f"status=({rbad['b1']},{rbad['b2']}) ModelErr_block={0x404861D0 in rbad['trace']} "
        f"decision_tree={0x404861F8 in rbad['trace']}")

    # branch mutant: bne 0x404861F8 (0x1A000009) -> beq 0x404861F8 (0x0A000009)
    r = run_gate(app, 0x2B, seg_stock, [(0x40486228, v3_word), (0x404861CC, 0x0A000009)])
    chk(r["status"] == "OK" and r["r0"] == 1 and (r["b1"], r["b2"]) == (8, 6) and
        0x404861D0 in r["trace"] and 0x404861F8 not in r["trace"],
        "1.gate_mutant.branch_bne_to_beq",
        f"0x404861CC 1A000009->0A000009: rc={r['r0']} status=({r['b1']},{r['b2']}) "
        f"ModelErr_block={0x404861D0 in r['trace']} decision_tree={0x404861F8 in r['trace']}")

    # threshold value mutants at 0x40486228
    r5 = run_gate(app, 0x2B, seg_stock, [(0x40486228, 0xE3530005)])
    chk(r5["status"] == "OK" and r5["r0"] == 0 and (r5["b1"], r5["b2"]) == (0, 0),
        "1.gate_mutant.threshold_5_on_stock_206",
        f"cmp r3,#5: stock (2,0,6) -> rc={r5['r0']} status=({r5['b1']},{r5['b2']}) "
        f"(<=5 semantics: 6 accepted; prompt's 'must return 1' is inconsistent with bls)")
    # rev 5 file synthetic: v2.0x00.0x05
    app_rev5 = bytearray(app)
    app_rev5[0x9A0] = ord('5')
    r5b = run_gate(app, 0x2B, make_file_segments(hdr, bytes(app_rev5)), [(0x40486228, 0xE3530005)])
    chk(r5b["status"] == "OK" and r5b["r0"] == 1 and (r5b["b1"], r5b["b2"]) == (8, 5),
        "1.gate_mutant.threshold_5_on_stock_205",
        f"cmp r3,#5: (2,0,5) -> rc={r5b['r0']} status=({r5b['b1']},{r5b['b2']})")
    r6 = run_gate(app, 0x2B, seg_stock, [(0x40486228, 0xE3530006)])
    chk(r6["status"] == "OK" and r6["r0"] == 1 and (r6["b1"], r6["b2"]) == (8, 5),
        "1.gate_mutant.threshold_6_on_stock_206",
        f"cmp r3,#6 (stock threshold): (2,0,6) -> rc={r6['r0']} status=({r6['b1']},{r6['b2']})")
    r7 = run_gate(app, 0x2B, seg_cand, [(0x40486228, 0xE3530007)])
    chk(r7["status"] == "OK" and r7["r0"] == 1 and (r7["b1"], r7["b2"]) == (8, 5),
        "1.gate_mutant.threshold_7_on_cand_207",
        f"cmp r3,#7: (2,0,7) -> rc={r7['r0']} status=({r7['b1']},{r7['b2']})")

    # wrong-address patch mutant: write V3 word at 0x40486224 (ldrb rev) instead of 0x40486228
    rwa = run_gate(app, 0x2B, seg_stock, [(0x40486224, v3_word)])
    chk(rwa["status"] == "OK" and rwa["r0"] == 1 and (rwa["b1"], rwa["b2"]) == (8, 5),
        "1.gate_mutant.wrong_address_0x40486224",
        f"V3 word at 0x40486224 (instead of 0x40486228): stock (2,0,6) -> rc={rwa['r0']} "
        f"status=({rwa['b1']},{rwa['b2']})")

    # address/base mutant in the rev load: [r4,#9] -> [r4,#8] (0xE5D43008) with V3 code
    rld = run_gate(app, 0x2B, seg_cand, [(0x40486228, v3_word), (0x40486224, 0xE5D43008)])
    chk(rld["status"] == "OK" and rld["r0"] == 1 and (rld["b1"], rld["b2"]) == (8, 5),
        "1.gate_mutant.rev_load_addr_8",
        f"0x40486224 ldrb [r4,#9]->[r4,#8]: V3 gate on (2,0,7) -> rc={rld['r0']} "
        f"status=({rld['b1']},{rld['b2']})")

    # early-check control: seed [0x40F12BD8] != 0 -> flags & 1 error (8,8) before bit1/parser
    re0 = run_gate(app, 0x2B, seg_stock, [(0x40486228, v3_word)], seeds={0x40F12BD8: 1})
    chk(re0["status"] == "OK" and re0["r0"] == 1 and (re0["b1"], re0["b2"]) == (8, 8) and
        0x40485F90 not in re0["trace"] and 0x405AE6E4 not in re0["trace"] and
        any(c[0] == 0x40BABD5E for c in re0["logs"]),
        "1.gate_emul_early_bit0_error_control",
        f"seed [0x40F12BD8]=1 -> rc={re0['r0']} status=({re0['b1']},{re0['b2']}) "
        f"bit1_checked={0x40485F90 in re0['trace']} parser_run={0x405AE6E4 in re0['trace']} "
        f"log_0x40BABD5E={any(c[0] == 0x40BABD5E for c in re0['logs'])}")


# ---------------------------------------------------------------------------
# Part 2: op-3 chain re-verification (fresh)
# ---------------------------------------------------------------------------
def run_setter(app, slot_pool=None):
    app2 = bytearray(app)
    if slot_pool is not None:
        struct.pack_into("<I", app2, 0x405EFBB0 - APP_VA, slot_pool)
    emu = Emu(bytes(app2))
    emu.install_common_stubs()
    calls = []

    def stub_getter(mu, addr):
        calls.append(mu.reg_read(UC_ARM_REG_R0))
        emu.ret(mu, 0xDEADBEEF)

    emu.stubs[0x40021C7C] = stub_getter
    mu = emu.mu
    mu.reg_write(UC_ARM_REG_SP, 0x5007FF00)
    mu.reg_write(UC_ARM_REG_LR, 0x70000000)
    status, err, pc = emu.run(0x405EF86C, 0x405EF894)
    return {
        "status": status, "err": err, "pc": pc, "getter_calls": calls,
        "slot": emu.r32(0x413E4684), "slot_p4": emu.r32(0x413E4688),
    }


def run_registrar(app, dispatcher_pool=None):
    app2 = bytearray(app)
    if dispatcher_pool is not None:
        struct.pack_into("<I", app2, 0x400BD6C8 - APP_VA, dispatcher_pool)
    emu = Emu(bytes(app2))
    emu.install_common_stubs()
    mu = emu.mu
    mu.reg_write(UC_ARM_REG_SP, 0x5007FF00)
    status, err, pc = emu.run(0x400BD608, 0x400BD69C)
    sp_now = mu.reg_read(UC_ARM_REG_SP)
    return {
        "status": status, "err": err, "pc": pc, "sp": sp_now,
        "arg_r0": mu.reg_read(UC_ARM_REG_R0),
        "arg_r1": mu.reg_read(UC_ARM_REG_R1),
        "desc_p60": emu.r32(sp_now + 0x64),
        "desc_p0": emu.r32(sp_now + 4),
        "desc_p64": emu.r32(sp_now + 0x68),
    }


def run_updater_chain(app, ck1, ck2, size, index, patches=(), stage1_until=0x400C808C):
    """Emulate 0x405EF584..blx ip -> dispatcher 0x400BD434 -> stub 0x400BD4F0 -> handler entry.
    Stage 1 stops at handler entry 0x400C808C; stage 2 continues through prologue to 0x400C80A4."""
    app2 = bytearray(app)
    for va, word in patches:
        struct.pack_into("<I", app2, va - APP_VA, word)
    emu = Emu(bytes(app2))
    emu.install_common_stubs()
    # fake descriptor at 0x63000000 with method slot +0x60 = NAND dispatcher 0x400BD434
    emu.w32(0x63000060, 0x400BD434)
    emu.w32(0x413E4684, 0x63000000)
    sp = 0x5007F000
    emu.w32(sp + 0x14, ck2)
    emu.w32(sp + 0x18, index)
    emu.w32(sp + 0x20, size)
    mu = emu.mu
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_SL, ck1)
    mu.reg_write(UC_ARM_REG_R4, 0x413E4684)
    mu.reg_write(UC_ARM_REG_LR, 0x70000000)
    emu.watch |= {0x405EF584, 0x405EF588, 0x405EF598, 0x405EF5A8,
                  0x400BD434, 0x400BD440, 0x400BD44C, 0x400BD4F0,
                  0x400BD4F4, 0x400BD4F8, 0x400C808C, 0x400C80A4}
    status, err, pc = emu.run(0x405EF584, stage1_until)
    entry = (mu.reg_read(UC_ARM_REG_R0), mu.reg_read(UC_ARM_REG_R1),
             mu.reg_read(UC_ARM_REG_R2), mu.reg_read(UC_ARM_REG_R3))
    stage1_pc = pc
    trace1 = set(emu.trace)
    unpack = None
    if stage1_pc == 0x400C808C:
        status2, err2, pc2 = emu.run(0x400C808C, 0x400C80A4)
        unpack = {
            "status": status2, "err": err2, "pc": pc2,
            "r6": mu.reg_read(UC_ARM_REG_R6),
            "sb": mu.reg_read(UC_ARM_REG_SB),
            "sl": mu.reg_read(UC_ARM_REG_SL),
            "r8": mu.reg_read(UC_ARM_REG_R8),
        }
        status = status2
        err = err2
        pc = pc2
    return {
        "status": status, "err": err, "pc": pc,
        "stage1_pc": stage1_pc, "entry": entry, "unpack": unpack,
        "trace": trace1 | set(emu.trace),
        "trace_order": list(emu.trace_order),
    }


def run_handler(app, index, ck1, ck2, size, patches=()):
    app2 = bytearray(app)
    for va, word in patches:
        struct.pack_into("<I", app2, va - APP_VA, word)
    emu = Emu(bytes(app2))
    emu.install_common_stubs()
    # 0x400CBF18 returns distinct objects: (1) -> fixed descriptor, (-1) -> other object
    dev1 = 0x63000000
    dev2 = 0x63008000
    emu.w32(dev1 + 0x88, 1)
    for off, val in [(0x38, 0xBBBB0038), (0x16C, 0xBBBB016C),
                     (0x3C, 0xBBBB003C), (0x170, 0xBBBB0170)]:
        emu.w32(dev2 + off, val)
    emu.w32(0x40E66B34, 0)
    emu.w16(0x10004054, 0x0100)  # live unit flags; real 0x40057DCC reads it
    buf = 0x61000000
    state = {"dev_calls": [], "commit_calls": [], "read_header": [],
             "malloc": None, "free_calls": []}

    def stub_dev(mu, addr):
        key = mu.reg_read(UC_ARM_REG_R0)
        state["dev_calls"].append(key)
        emu.ret(mu, dev1 if key == 1 else dev2)

    def stub_malloc(mu, addr):
        n = mu.reg_read(UC_ARM_REG_R0)
        state["malloc"] = (n, buf)
        emu.ret(mu, buf)

    def stub_readhdr(mu, addr):
        state["read_header"].append((mu.reg_read(UC_ARM_REG_R0),
                                     mu.reg_read(UC_ARM_REG_R1)))
        mu.mem_write(buf, b"\xAA" * 0x4000)
        emu.w32(buf + 8, 0xbeef)
        emu.ret(mu, 0)

    def stub_commit(mu, addr):
        state["commit_calls"].append((mu.reg_read(UC_ARM_REG_R0),
                                      mu.reg_read(UC_ARM_REG_R1)))
        emu.ret(mu, 0)

    def stub_free(mu, addr):
        state["free_calls"].append(mu.reg_read(UC_ARM_REG_R0))
        emu.ret(mu, 0)

    emu.stubs[0x400CBF18] = stub_dev
    emu.stubs[0x40020D28] = stub_malloc
    emu.stubs[0x400C72A4] = stub_readhdr
    emu.stubs[0x400C7394] = stub_commit
    emu.stubs[0x40020ECC] = stub_free
    mu = emu.mu
    mu.reg_write(UC_ARM_REG_R0, size)
    mu.reg_write(UC_ARM_REG_R1, index)
    mu.reg_write(UC_ARM_REG_R2, ck1)
    mu.reg_write(UC_ARM_REG_R3, ck2)
    mu.reg_write(UC_ARM_REG_SP, 0x5007FF00)
    mu.reg_write(UC_ARM_REG_LR, 0x70000000)
    emu.watch |= {0x400C808C, 0x400C8120, 0x400C8124, 0x400C8144,
                  0x400C8148, 0x400C814C, 0x400C8150, 0x400C8154,
                  0x400C8168, 0x400C8180, 0x400C8184, 0x400C8190,
                  0x400C81C8, 0x400C81CC, 0x400C81D0, 0x400C81D4,
                  0x400C8210, 0x400C8214, 0x40057DCC}
    status, err, pc = emu.run(0x400C808C, 0x70000000)
    return {
        "status": status, "err": err, "pc": pc,
        "r0": mu.reg_read(UC_ARM_REG_R0),
        "state": state,
        "buf_1c": emu.r32(buf + 0x1C), "buf_20": emu.r32(buf + 0x20),
        "buf_42": emu.r16(buf + 0x42), "buf_44": emu.r16(buf + 0x44),
        "buf_46": emu.r16(buf + 0x46), "buf_48": emu.r16(buf + 0x48),
        "buf_38": emu.r32(buf + 0x38), "buf_16c": emu.r32(buf + 0x16C),
        "buf_3c": emu.r32(buf + 0x3C), "buf_170": emu.r32(buf + 0x170),
        "buf_8": emu.r16(buf + 8),
        "trace": set(emu.trace),
        "trace_order": list(emu.trace_order),
    }


def run_helper_size(app, handle_fields, patches=()):
    """Emulate 0x405EF0D8 (FW1/FW2 image size helper) on a fake handle struct at 0x63000000."""
    app2 = bytearray(app)
    for va, word in patches:
        struct.pack_into("<I", app2, va - APP_VA, word)
    emu = Emu(bytes(app2))
    emu.install_common_stubs()
    for off, val in handle_fields.items():
        emu.w32(0x63000000 + off, val)
    mu = emu.mu
    mu.reg_write(UC_ARM_REG_R0, 0x63000000)
    mu.reg_write(UC_ARM_REG_SP, 0x5007FF00)
    mu.reg_write(UC_ARM_REG_LR, 0x70000000)
    status, err, pc = emu.run(0x405EF0D8, 0x70000000)
    return {"status": status, "err": err, "pc": pc,
            "r0": mu.reg_read(UC_ARM_REG_R0)}


def run_boot_reader(app, flags, acc, hdr44, hdr48, patches=()):
    app2 = bytearray(app)
    for va, word in patches:
        struct.pack_into("<I", app2, va - APP_VA, word)
    emu = Emu(bytes(app2))
    emu.install_common_stubs()
    emu.w16(0x40000C80 + 0x44, hdr44)
    emu.w16(0x40000C80 + 0x48, hdr48)
    emu.w16(0x40000C00 + 0x40, acc)
    emu.w16(0x10004054, flags)   # real 0x40057DCC reads this word
    mu = emu.mu
    mu.reg_write(UC_ARM_REG_R0, 0xFFFFFFFF)
    mu.reg_write(UC_ARM_REG_SP, 0x5007FF00)
    mu.reg_write(UC_ARM_REG_LR, 0x70000000)
    status, err, pc = emu.run(0x4002A174, 0x70000000)
    return {"status": status, "err": err, "pc": pc,
            "r0": mu.reg_read(UC_ARM_REG_R0)}


def part2():
    section("Part 2 static pins — setter, registrar, updater, dispatcher, handler, commit, boot reader")
    app = open(APP_PATH, "rb").read()
    upd = open(UPD_PATH, "rb").read()
    stock = open(STOCK_CONTAINER, "rb").read()
    signed = open(SIGNED_CONTAINER, "rb").read()
    capture = open(CAPTURE_STRAP, "rb").read()

    # ---- 1. setter 0x405EF86C ----
    setter_pins = [
        (0x405EF86C, 0xE92D4FF0), (0x405EF870, 0xE59F3334), (0x405EF878, 0xE1A05000),
        (0x405EF87C, 0xE3A00001), (0x405EF884, 0xE12FFF33), (0x405EF888, 0xE59F4320),
        (0x405EF88C, 0xE3500000), (0x405EF890, 0xE5840000),
        (0x405EFBAC, 0x40021C7C), (0x405EFBB0, 0x413E4684),
    ]
    pin_words(app, "2.setter_words", setter_pins)
    chk(0x405EF870 + 8 + 0x334 == 0x405EFBAC and 0x405EF888 + 8 + 0x320 == 0x405EFBB0,
        "2.setter_pool_addrs",
        "ldr r3 -> 0x405EFBAC (getter 0x40021C7C); ldr r4 -> 0x405EFBB0 (slot 0x413E4684)")
    rs = run_setter(app)
    chk(rs["status"] == "OK" and rs["pc"] == 0x405EF894 and
        rs["getter_calls"] == [1] and rs["slot"] == 0xDEADBEEF,
        "2.setter_emul.store",
        f"getter(1) -> r0=0x{rs['slot']:08X} stored at [0x413E4684]; getter calls={rs['getter_calls']}")
    rsm = run_setter(app, slot_pool=0x413E4688)
    chk(rsm["status"] == "OK" and rsm["slot"] == 0 and rsm["slot_p4"] == 0xDEADBEEF,
        "2.setter_mutant.slot_address",
        f"pool 0x405EFBB0 0x413E4684->0x413E4688: [0x413E4684]=0x{rsm['slot']:X}, "
        f"[0x413E4688]=0x{rsm['slot_p4']:X}")

    # ---- 2. registrar 0x400BD608 ----
    reg_pins = [
        (0x400BD608, 0xE92D4010), (0x400BD640, 0xE59F2080), (0x400BD644, 0xE58D3034),
        (0x400BD648, 0xE3A01064), (0x400BD64C, 0xE3A03000), (0x400BD650, 0xE28D0004),
        (0x400BD654, 0xE58D3038), (0x400BD658, 0xE58D3044), (0x400BD65C, 0xE58D3048),
        (0x400BD660, 0xE58D3050), (0x400BD664, 0xE58D2064), (0x400BD69C, 0xEBFE3619),
        (0x400BD6A0, 0xE1A04000), (0x400BD6A8, 0xE1A00004), (0x400BD6AC, 0xE28DD068),
        (0x400BD6B0, 0xE8BD8010), (0x400BD6C8, 0x400BD434),
    ]
    pin_words(app, "2.registrar_words", reg_pins)
    chk(0x400BD640 + 8 + 0x80 == 0x400BD6C8 and
        bl_target(0x400BD69C, 0xEBFE3619) == 0x4004AF08,
        "2.registrar_pool_bl",
        "ldr r2 -> 0x400BD6C8 (0x400BD434); bl 0x4004AF08 (register r0=sp+4, r1=0x64)")
    rr = run_registrar(app)
    chk(rr["status"] == "OK" and rr["pc"] == 0x400BD69C and
        rr["arg_r0"] == rr["sp"] + 4 and rr["arg_r1"] == 0x64 and
        rr["desc_p60"] == 0x400BD434 and rr["desc_p0"] == 1,
        "2.registrar_emul.store",
        f"at bl 0x4004AF08: r0=sp+4=0x{rr['arg_r0']:08X}, r1=0x{rr['arg_r1']:X}; "
        f"descriptor +0x60=0x{rr['desc_p60']:08X} (want 0x400BD434), +0=0x{rr['desc_p0']:X}")
    rrm = run_registrar(app, dispatcher_pool=0x400BD420)
    chk(rrm["status"] == "OK" and rrm["desc_p60"] == 0x400BD420 and
        rrm["arg_r0"] == rrm["sp"] + 4 and rrm["arg_r1"] == 0x64,
        "2.registrar_mutant.pool",
        f"pool 0x400BD6C8 0x400BD434->0x400BD420: descriptor +0x60=0x{rrm['desc_p60']:08X}")

    # ---- 3. updater call site ----
    upd_pins = [
        (0x405EF1A4, 0xE58D0018), (0x405EF1B8, 0xEBFFFFC6), (0x405EF1BC, 0xE58D0020),
        (0x405EF0D8, 0xE590301C), (0x405EF0DC, 0xE3530000), (0x405EF0E0, 0x0A000009),
        (0x405EF0E4, 0xE5902024), (0x405EF0E8, 0xE3520000), (0x405EF0EC, 0x1A000005),
        (0x405EF0F0, 0xE5902028), (0x405EF0F4, 0xE3520000), (0x405EF0F8, 0x1A000002),
        (0x405EF0FC, 0xE590202C), (0x405EF100, 0xE3520000), (0x405EF104, 0x05902010),
        (0x405EF108, 0xE0633002), (0x405EF10C, 0xE1A00003), (0x405EF110, 0xE12FFF1E),
        (0x405EF330, 0xE59D201C), (0x405EF334, 0xE59D300C),
        (0x405EF360, 0xE59F32B4), (0x405EF364, 0xE12FFF33), (0x405EF368, 0xE08AA000),
        (0x405EF37C, 0xE59F3298), (0x405EF388, 0xE12FFF33), (0x405EF38C, 0xE59D3014),
        (0x405EF390, 0xE0833000), (0x405EF394, 0xE58D3014),
        (0x405EF584, 0xE59F4084), (0x405EF588, 0xE59D2014), (0x405EF58C, 0xE5943000),
        (0x405EF590, 0xE58D2000), (0x405EF594, 0xE593C060), (0x405EF598, 0xE59D2018),
        (0x405EF59C, 0xE1A0300A), (0x405EF5A0, 0xE3A00003), (0x405EF5A4, 0xE59D1020),
        (0x405EF5A8, 0xE12FFF3C),
        (0x405F03D4, 0xE3A00000), (0x405F03E4, 0xEBFFFB68),
        (0x405F0414, 0xE3550001), (0x405F0418, 0x1A00000C),
        (0x405F0424, 0xE1A00005), (0x405F0434, 0xEBFFFB54),
        (0x405EF610, 0x413E4684), (0x405EF61C, 0x40057D40),
    ]
    pin_words(app, "2.updater_words", upd_pins)
    chk(0x405EF584 + 8 + 0x84 == 0x405EF610 and
        0x405EF360 + 8 + 0x2B4 == 0x405EF61C and
        0x405EF37C + 8 + 0x298 == 0x405EF61C,
        "2.updater_pool_addrs",
        "r4 slot 0x413E4684; both checksum helpers 0x40057D40")
    chk(bl_target(0x405F03E4, 0xEBFFFB68) == 0x405EF18C and
        bl_target(0x405F0434, 0xEBFFFB54) == 0x405EF18C and
        bl_target(0x405EF1B8, 0xEBFFFFC6) == 0x405EF0D8,
        "2.updater_fw1_fw2_callers",
        "FW1 0x405F03D4 (r0=0) and FW2 0x405F0424 (r0=r5==1) both call 0x405EF18C; "
        "FW1 arm calls size helper 0x405EF0D8")
    hsz = run_helper_size(app, {0x1C: APP_OFF, 0x24: APP_OFF + APP_SIZE})
    chk(hsz["status"] == "OK" and hsz["pc"] == 0x70000000 and hsz["r0"] == APP_SIZE,
        "2.size_helper_emul.fw1",
        f"0x405EF0D8(handle +0x1c=0x{APP_OFF:X}, +0x24=0x{APP_OFF + APP_SIZE:X}) -> 0x{hsz['r0']:X}")
    hszm = run_helper_size(app, {0x1C: APP_OFF, 0x24: APP_OFF + APP_SIZE,
                                 0x28: APP_OFF + APP_SIZE + 0xE0},
                           patches=[(0x405EF0E4, 0xE5902028)])
    chk(hszm["status"] == "OK" and hszm["r0"] == APP_SIZE + 0xE0,
        "2.size_helper_mutant.load_offset",
        f"0x405EF0E4 ldr [r0,#0x24]->[r0,#0x28]: returns 0x{hszm['r0']:X} "
        f"(want 0x{APP_SIZE:X}; +0xE0 from +0x28 seed)")
    # count direct BL callers of 0x405EF18C
    bl_callers = []
    for off in range(0, len(app) - 3, 4):
        w = struct.unpack_from("<I", app, off)[0]
        if (w & 0x0F000000) == 0x0B000000:
            if bl_target(APP_VA + off, w) == 0x405EF18C:
                bl_callers.append(APP_VA + off)
    chk(bl_callers == [0x405F03E4, 0x405F0434],
        "2.updater_bl_census", f"direct BL callers of 0x405EF18C = {[hex(x) for x in bl_callers]}")
    chk(struct.unpack_from("<I", stock, 0x1C)[0] == APP_OFF and
        struct.unpack_from("<I", stock, 0x24)[0] == APP_OFF + APP_SIZE and
        struct.unpack_from("<I", stock, 0x24)[0] - struct.unpack_from("<I", stock, 0x1C)[0] == APP_SIZE,
        "2.updater_size_from_container",
        "container +0x1C=0x08FE3D20, +0x24=0x09E1C120 -> helper 0x405EF0D8 returns 0xE38400")

    # ---- 4. dispatcher / stub ----
    disp_pins = [
        (0x400BD434, 0xE92D000F), (0x400BD438, 0xE92D401F), (0x400BD43C, 0xE59D3018),
        (0x400BD440, 0xE28D201C), (0x400BD444, 0xE58D200C), (0x400BD448, 0xE3530014),
        (0x400BD44C, 0x979FF103),
        (0x400BD454, 0x400BD4B0), (0x400BD45C, 0x400BD4E0), (0x400BD460, 0x400BD4F0),
        (0x400BD47C, 0x400BD560),
        (0x400BD4F0, 0xE59D300C), (0x400BD4F4, 0xE893000F), (0x400BD4F8, 0xEB002AE3),
        (0x400BD4FC, 0xEA000029),
        (0x400BD5A8, 0xE28DD014), (0x400BD5AC, 0xE49DE004), (0x400BD5B0, 0xE28DD010),
        (0x400BD5B4, 0xE12FFF1E),
        (0x400BD560, 0xE59D300C), (0x400BD564, 0xE8930003), (0x400BD568, 0xEB00274D),
    ]
    pin_words(app, "2.dispatcher_words", disp_pins)
    chk(bl_target(0x400BD4F8, 0xEB002AE3) == 0x400C808C and
        bl_target(0x400BD568, 0xEB00274D) == 0x400C72A4,
        "2.dispatcher_bl_targets",
        "op-3 stub -> 0x400C808C; op-0xA stub -> 0x400C72A4 (reserved-header read)")
    chk(0x400BD454 + 3 * 4 == 0x400BD460 and
        struct.unpack_from("<I", app, 0x400BD460 - APP_VA)[0] == 0x400BD4F0,
        "2.dispatcher_table_entry3",
        "table base 0x400BD454 + 3*4 = 0x400BD460 -> 0x400BD4F0")

    # ---- 5. handler / commit / boot reader static ----
    handler_pins = [
        (0x400C808C, 0xE92D47F0), (0x400C8090, 0xE1A06000), (0x400C8094, 0xE3A00001),
        (0x400C8098, 0xE1A09001), (0x400C809C, 0xE1A0A002), (0x400C80A0, 0xE1A08003),
        (0x400C80A4, 0xEB000F9B), (0x400C80A8, 0xE1A07000), (0x400C80AC, 0xE3E00000),
        (0x400C80B0, 0xEB000F98), (0x400C80B4, 0xE1A05000), (0x400C80B8, 0xE3A00901),
        (0x400C80BC, 0xEBFD6319), (0x400C80C0, 0xE2504000),
        (0x400C80F0, 0xE1A00004), (0x400C80F4, 0xE3E01000), (0x400C80F8, 0xEBFFFC69),
        (0x400C80FC, 0xE5973088), (0x400C8100, 0xE3530000), (0x400C8104, 0x1A000005),
        (0x400C8120, 0xE5953038), (0x400C8124, 0xE3590000), (0x400C8128, 0xE5843038),
        (0x400C812C, 0xE595316C), (0x400C8130, 0xE584316C), (0x400C8134, 0xE595303C),
        (0x400C8138, 0xE584303C), (0x400C813C, 0xE5953170), (0x400C8140, 0xE5843170),
        (0x400C8144, 0x1A00001F),
        (0x400C8148, 0xE584601C), (0x400C814C, 0xE1C4A4B2), (0x400C8150, 0xE1C484B4),
        (0x400C8154, 0xEBFE3F1C), (0x400C8160, 0xE1A01005), (0x400C8164, 0xE1A00004),
        (0x400C8168, 0xEBFFFC89),
        (0x400C8180, 0xEBFE3F11), (0x400C8184, 0xE2005001),
        (0x400C8188, 0xE1A01005), (0x400C818C, 0xE1A00004),
        (0x400C8190, 0xEBFFFC7F),
        (0x400C81C8, 0xE5846020), (0x400C81CC, 0xE1C4A4B6), (0x400C81D0, 0xE1C484B8),
        (0x400C81D4, 0xEAFFFFDE),
        (0x400C8210, 0xE1A00004), (0x400C8214, 0xE8BD87F0),
    ]
    pin_words(app, "2.handler_words", handler_pins)
    chk(bl_target(0x400C80A4, 0xEB000F9B) == 0x400CBF18 and
        bl_target(0x400C80B0, 0xEB000F98) == 0x400CBF18 and
        bl_target(0x400C80BC, 0xEBFD6319) == 0x40020D28 and
        bl_target(0x400C80F8, 0xEBFFFC69) == 0x400C72A4 and
        bl_target(0x400C8154, 0xEBFE3F1C) == 0x40057DCC and
        bl_target(0x400C8168, 0xEBFFFC89) == 0x400C7394 and
        bl_target(0x400C8180, 0xEBFE3F11) == 0x40057DCC and
        bl_target(0x400C8190, 0xEBFFFC7F) == 0x400C7394,
        "2.handler_bl_targets",
        "dev getter, malloc, header read, flags (twice), commit (both calls) recomputed")
    chk(u32(app, 0x400C8160) == 0xE1A01005 and u32(app, 0x400C8164) == 0xE1A00004 and
        u32(app, 0x400C8188) == 0xE1A01005 and u32(app, 0x400C818C) == 0xE1A00004,
        "2.handler_commit_call_args",
        "both commit calls: r1=r5 (phase), r0=r4 (header buffer) before bl 0x400C7394")

    hdr_read_pins = [
        (0x400C72A4, 0xE92D40F7), (0x400C72A8, 0xE1A04001), (0x400C72AC, 0xE1A06000),
        (0x400C72B0, 0xEBFEA081), (0x400C72B4, 0xE3A03000), (0x400C72B8, 0xE3A00001),
        (0x400C72C0, 0xEB001314), (0x400C72C4, 0xE3740001), (0x400C72C8, 0xE1A05000),
        (0x400C72CC, 0xE590702C), (0x400C72D4, 0xEBFE42BC), (0x400C72D8, 0xE2004001),
        (0x400C72F8, 0xE3A00901), (0x400C72FC, 0xEBFD6689), (0x400C7300, 0xE2504000),
        (0x400C7320, 0xE595308C), (0x400C7324, 0xE59D1004), (0x400C7328, 0xE1A00005),
        (0x400C732C, 0xE1A01311), (0x400C7330, 0xE3A02020), (0x400C7334, 0xE1A03004),
        (0x400C733C, 0xE12FFF37), (0x400C7340, 0xE1A01004), (0x400C7344, 0xE1A05000),
        (0x400C7348, 0xE3A02901), (0x400C734C, 0xE1A00006), (0x400C7350, 0xEBFD060D),
        (0x400C7354, 0xE1A00004), (0x400C7358, 0xEBFD66DB),
    ]
    pin_words(app, "2.header_read_words", hdr_read_pins)
    chk(bl_target(0x400C72B0, 0xEBFEA081) == 0x4006F4BC and
        bl_target(0x400C72C0, 0xEB001314) == 0x400CBF18 and
        bl_target(0x400C72D4, 0xEBFE42BC) == 0x40057DCC and
        bl_target(0x400C72FC, 0xEBFD6689) == 0x40020D28 and
        bl_target(0x400C7350, 0xEBFD060D) == 0x40008B8C and
        bl_target(0x400C7358, 0xEBFD66DB) == 0x40020ECC,
        "2.header_read_bl_targets",
        "dev getter 0x400CBF18, flags, malloc 0x4000, device +0x2c read (0x20 sectors), memcpy 0x4000, free")

    commit_pins = [
        (0x400C7394, 0xE92D4FF0), (0x400C7398, 0xE24DD024), (0x400C739C, 0xE1A04000),
        (0x400C73A0, 0xE1A0A001), (0x400C73B0, 0xE1D420B8), (0x400C73B4, 0xE30B3EEF),
        (0x400C73B8, 0xE1520003), (0x400C73D0, 0xEB0012D0), (0x400C73D4, 0xE5D03002),
        (0x400C73F0, 0xE590C030), (0x400C73F4, 0xE5903028),
        (0x400C73F8, 0xE58DC010), (0x400C73FC, 0xE590C034), (0x400C7400, 0xE58D300C),
        (0x400C7404, 0xE58DC014),
        (0x400C767C, 0xE3A01901), (0x400C76C4, 0xE3A03000), (0x400C76C8, 0xE1C434B0),
        (0x400C76CC, 0xE1C434BA), (0x400C76D0, 0xEBFE419A), (0x400C7704, 0xE1C434BA),
        (0x400C7708, 0xE1C404B0),
        (0x400C7864, 0xE597308C), (0x400C7868, 0xE59D501C), (0x400C7870, 0xE1A05315),
        (0x400C7874, 0xE59DC014), (0x400C7878, 0xE1A01005), (0x400C787C, 0xE12FFF3C),
        (0x400C7898, 0xE28AAC7D), (0x400C789C, 0xE58DA000),
        (0x400C78A0, 0xE1A00007), (0x400C78A4, 0xE1A01005), (0x400C78A8, 0xE3A02020),
        (0x400C78AC, 0xE1A03004), (0x400C78B0, 0xE59DC010), (0x400C78B4, 0xE12FFF3C),
        (0x400C78B8, 0xE3500001), (0x400C78DC, 0xE3A00000), (0x400C78E0, 0xE28DD024),
        (0x400C78E4, 0xE8BD8FF0),
    ]
    pin_words(app, "2.commit_words", commit_pins)
    chk(bl_target(0x400C76D0, 0xEBFE419A) == 0x40057D40 and
        bl_target(0x400C73D0, 0xEB0012D0) == 0x400CBF18 and
        struct.unpack_from("<I", app, 0x400C739C - APP_VA)[0] == 0xE1A04000 and
        struct.unpack_from("<I", app, 0x400C78A8 - APP_VA)[0] == 0xE3A02020 and
        struct.unpack_from("<I", app, 0x400C78AC - APP_VA)[0] == 0xE1A03004 and
        struct.unpack_from("<I", app, 0x400C78B0 - APP_VA)[0] == 0xE59DC010 and
        struct.unpack_from("<I", app, 0x400C78B4 - APP_VA)[0] == 0xE12FFF3C and
        0x20 * 0x200 == 0x4000,
        "2.commit_final_write_mapping",
        "r4=buffer; dev=0x400CBF18(1) (method source); [sp+0x10]=[dev+0x30] write method; "
        "call (r0=dev,r1=[sp+0x1c]<<[dev+0x8c],r2=0x20 sectors=0x4000B,r3=r4 buffer,"
        "stack arg=phase+0x7d00) via blx ip @0x400C78B4; commit also recomputes "
        "header +0x40/+0x4a via 0x40057D40")

    br_pins = [
        (0x4002A174, 0xE3700001), (0x4002A178, 0xE92D4008), (0x4002A17C, 0xE1A02000),
        (0x4002A180, 0x1A00000B), (0x4002A184, 0xEB00B710), (0x4002A188, 0xE59F3060),
        (0x4002A18C, 0xE3100002), (0x4002A190, 0x13A01024), (0x4002A194, 0x03A01022),
        (0x4002A198, 0xE7D32081), (0x4002A19C, 0xE0833081), (0x4002A1A0, 0xE5D33001),
        (0x4002A1A4, 0xE1822403), (0x4002A1A8, 0xE59F3044), (0x4002A1AC, 0xE1D314B0),
        (0x4002A1B0, 0xEA000003), (0x4002A1B4, 0xE59F3038), (0x4002A1B8, 0xE3A00000),
        (0x4002A1BC, 0xE1D310B0), (0x4002A1C0, 0xE5830000), (0x4002A1C4, 0xE1510002),
        (0x4002A1C8, 0x0A000006), (0x4002A1CC, 0xE59F3024), (0x4002A1D0, 0xE1520003),
        (0x4002A1D4, 0x0A000003), (0x4002A1D8, 0xE59F001C), (0x4002A1DC, 0xEBFF67A0),
        (0x4002A1E0, 0xE3A00001), (0x4002A1E4, 0xE8BD8008), (0x4002A1E8, 0xE3A00000),
        (0x4002A1EC, 0xE8BD8008),
        (0x4002A1F0, 0x40000C80), (0x4002A1F4, 0x40000C00),
        (0x4002A1F8, 0x88888888), (0x4002A1FC, 0x40ADF984),
    ]
    pin_words(app, "2.boot_reader_words", br_pins)
    chk(bl_target(0x4002A184, 0xEB00B710) == 0x40057DCC and
        0x4002A188 + 8 + 0x60 == 0x4002A1F0 and
        0x4002A1A8 + 8 + 0x44 == 0x4002A1F4 and
        0x4002A1CC + 8 + 0x24 == 0x4002A1F8 and
        0x4002A1D8 + 8 + 0x1C == 0x4002A1FC,
        "2.boot_reader_pool_addrs",
        "flags 0x40057DCC; header 0x40000C80; acc 0x40000C00; sentinel; error fmt")
    pin_words(app, "2.flags_getter_words", [
        (0x40057DCC, 0xE59F3004), (0x40057DD0, 0xE1D305B4), (0x40057DD4, 0xE12FFF1E),
        (0x40057DD8, 0x10004000),
    ])

    def aligned_literal_addrs(data, val):
        return [APP_VA + off for off in range(0, len(data) - 3, 4)
                if struct.unpack_from("<I", data, off)[0] == val]

    slot_app = aligned_literal_addrs(app, 0x413E4684)
    slot_upd = aligned_literal_addrs(upd, 0x413E4684)
    disp_lit = aligned_literal_addrs(app, 0x400BD434)
    chk(len(slot_app) == 9 and all(0x405EE000 <= a < 0x405F1000 for a in slot_app) and
        len(slot_upd) == 0,
        "2.literal_census_slot_0x413E4684",
        f"APP aligned literal copies={len(slot_app)} (all 0x405EE..-0x405F0..); UPD={len(slot_upd)}")
    chk(disp_lit == [0x400BD6C8],
        "2.literal_census_dispatcher_0x400BD434",
        f"APP aligned literal copies of 0x400BD434 = {[hex(x) for x in disp_lit]}")

    # UPD mirror control (T-485 §7): dispatcher 0x4001BB80, stub bl 0x4002DCE8, strh sb/sl
    upd_pins = [
        (0x4001BB80, 0xE92D000F), (0x4001BC50, 0xEB004824), (0x4002DCE8, 0xE92D4FF8),
        (0x4002DDAC, 0xE1C494B2), (0x4002DDB0, 0xE1C4A4B4),
    ]
    pin_words(upd, "2.upd_mirror_words", upd_pins)
    chk(bl_target(0x4001BC50, 0xEB004824) == 0x4002DCE8,
        "2.upd_mirror_bl_target",
        "UPD stub 0x4001BC50 -> handler 0x4002DCE8; strh sb,[r4,#0x42] @0x4002DDAC; "
        "strh sl,[r4,#0x44] @0x4002DDB0")

    # fresh 16-bit byte sums at the T-483 split 0x40000 (not reusing T-483 code)
    def sum16(data, lo, hi):
        s = 0
        for b in data[lo:hi]:
            s = (s + b) & 0xFFFF
        return s

    cand_app = signed[APP_OFF:APP_OFF + APP_SIZE]
    chk(sum16(cand_app, 0, 0x40000) == 0x3823 and
        sum16(cand_app, 0x40000, APP_SIZE) == 0x3F9D and
        sum16(app, 0, 0x40000) == 0x3828 and
        sum16(app, 0x40000, APP_SIZE) == 0x3FA3,
        "2.checksums_at_split_0x40000",
        f"candidate 0x{sum16(cand_app, 0, 0x40000):04X}/0x{sum16(cand_app, 0x40000, APP_SIZE):04X}; "
        f"stock 0x{sum16(app, 0, 0x40000):04X}/0x{sum16(app, 0x40000, APP_SIZE):04X}")

    # ---- 6. container HDR1 storage type and live 0x10004054 value ----
    chk(stock[0xA2C00:0xA2C10] == b"SUNP BURN HDR 1\x00" and
        stock[0xA2C00 + 0x20] == 5 and signed[0xA2C00 + 0x20] == 5,
        "2.hdr1_storage_type_5",
        "HDR1 magic 'SUNP BURN HDR 1', HDR1+0x20 = 5 (Nand per T-302 §7); same in signed candidate")
    cap_txt = capture.decode("latin1")
    chk("round 1a src 0x10004054: 00000100" in cap_txt,
        "2.live_0x10004054_capture",
        "live capture reads [0x10004054] = 0x0100 (bit 1 clear)")
    live_flags = 0x0100
    chk((live_flags & 2) == 0,
        "2.live_flags_bit1_clear",
        "bit 1 = 0 -> 0x4002A174 takes moveq r1,#0x22 -> byte offset 0x44")

    # ---- 7. emulations: setter/registrar done above; op-3 chain ----
    section("Part 2 Unicorn emulation — updater call site -> dispatcher -> stub -> handler prologue")
    ck1, ck2, size = 0x3823, 0x3F9D, 0xE38400
    ch = run_updater_chain(app, ck1, ck2, size, 0)
    chk(ch["status"] == "OK" and ch["pc"] == 0x400C80A4,
        "2.chain.finish", f"status={ch['status']} pc=0x{ch['pc']:08X} {ch['err']}")
    chk(ch["trace"] >= {0x405EF584, 0x405EF588, 0x405EF598, 0x405EF5A8,
                        0x400BD434, 0x400BD44C, 0x400BD4F0, 0x400BD4F4,
                        0x400BD4F8, 0x400C808C},
        "2.chain.pc_trace",
        "PC path: 0x405EF584..0x405EF5A8 -> 0x400BD434 -> 0x400BD4F0 -> 0x400C808C")
    order = [a for a in ch["trace_order"] if a in
             (0x405EF584, 0x405EF588, 0x405EF598, 0x405EF5A8, 0x400BD434,
              0x400BD440, 0x400BD44C, 0x400BD4F0, 0x400BD4F4, 0x400BD4F8,
              0x400C808C)]
    dedup = []
    for a in order:
        if not dedup or dedup[-1] != a:
            dedup.append(a)
    chk(dedup == [0x405EF584, 0x405EF588, 0x405EF598, 0x405EF5A8, 0x400BD434,
                  0x400BD440, 0x400BD44C, 0x400BD4F0, 0x400BD4F4, 0x400BD4F8,
                  0x400C808C],
        "2.chain.pc_trace_order",
        "ordered watched PC sequence: " + " -> ".join(f"0x{a:08X}" for a in dedup) +
        " -> stop at 0x400C80A4")
    chk(ch["entry"] == (size, 0, ck1, ck2),
        "2.chain.handler_entry_regs",
        f"handler entry r0..r3 = ({ch['entry'][0]:#x},{ch['entry'][1]:#x},"
        f"{ch['entry'][2]:#x},{ch['entry'][3]:#x}) want (size,index,ck1,ck2)")
    u = ch["unpack"]
    chk(u is not None and u["r6"] == size and u["sb"] == 0 and
        u["sl"] == ck1 and u["r8"] == ck2,
        "2.chain.handler_unpack",
        f"r6=0x{u['r6']:X} sb=0x{u['sb']:X} sl=0x{u['sl']:X} r8=0x{u['r8']:X}" if u else "no unpack")

    ch2 = run_updater_chain(app, 0x1111, 0x2222, 0x4000, 1)
    u2 = ch2["unpack"]
    chk(ch2["entry"] == (0x4000, 1, 0x1111, 0x2222) and u2 is not None and
        u2["r6"] == 0x4000 and u2["sb"] == 1 and u2["sl"] == 0x1111 and u2["r8"] == 0x2222,
        "2.chain.nonzero_mapping",
        f"entry={tuple(hex(x) for x in ch2['entry'])} unpack="
        f"({u2['r6']:#x},{u2['sb']:#x},{u2['sl']:#x},{u2['r8']:#x})" if u2 else "no unpack")

    # base mutant: 0x400BD440 add r2,sp,#0x1c -> add r2,sp,#0x18 (saved r0 instead of saved r1)
    chm = run_updater_chain(app, ck1, ck2, size, 0, patches=[(0x400BD440, 0xE28D2018)])
    um = chm["unpack"]
    chk(chm["entry"] == (3, size, 0, ck1) and um is not None and
        um["r6"] == 3 and um["sb"] == size and um["sl"] == 0 and um["r8"] == ck1,
        "2.chain_mutant.base_add_sp_0x18",
        f"0x400BD440 add sp,#0x1c->#0x18: entry={tuple(hex(x) for x in chm['entry'])} "
        f"unpack=({um['r6']:#x},{um['sb']:#x},{um['sl']:#x},{um['r8']:#x})" if um else "no unpack")

    # table entry mutant: entry 3 -> op-2 stub 0x400BD4D0 -> handler 0x400C7930
    ch_tab = run_updater_chain(app, ck1, ck2, size, 0,
                               patches=[(0x400BD460, 0x400BD4D0)],
                               stage1_until=0x400C7930)
    chk(ch_tab["stage1_pc"] == 0x400C7930 and 0x400C808C not in ch_tab["trace"],
        "2.chain_mutant.table_entry3",
        f"table[3] 0x400BD4F0->0x400BD4D0: reached 0x{ch_tab['stage1_pc']:08X} "
        f"(op-2 handler 0x400C7930), 0x400C808C visited={0x400C808C in ch_tab['trace']}")

    # ---- 8. handler index arms ----
    section("Part 2 Unicorn emulation — handler 0x400C808C index-0/index-1 stores (commit stubbed)")
    h0 = run_handler(app, 0, ck1, ck2, size)
    st0 = h0["state"]
    chk(h0["status"] == "OK" and h0["pc"] == 0x70000000 and h0["r0"] == 0,
        "2.handler.idx0.finish", f"status={h0['status']} pc=0x{h0['pc']:08X} r0={h0['r0']} {h0['err']}")
    chk(h0["buf_1c"] == size and h0["buf_42"] == ck1 and h0["buf_44"] == ck2 and
        h0["buf_20"] == 0xAAAAAAAA and h0["buf_46"] == 0xAAAA and h0["buf_48"] == 0xAAAA,
        "2.handler.idx0.stores",
        f"buf+0x1c=0x{h0['buf_1c']:X} +0x42=0x{h0['buf_42']:04X} +0x44=0x{h0['buf_44']:04X}; "
        f"index-1 slots untouched (+0x20=0x{h0['buf_20']:X} +0x46=0x{h0['buf_46']:04X} +0x48=0x{h0['buf_48']:04X})")
    chk(h0["buf_38"] == 0xBBBB0038 and h0["buf_16c"] == 0xBBBB016C and
        h0["buf_3c"] == 0xBBBB003C and h0["buf_170"] == 0xBBBB0170,
        "2.handler.idx0.dev_fields",
        "fields from 0x400CBF18(-1) object copied into buffer +0x38/+0x16C/+0x3C/+0x170")
    flags_seen = h0["trace_order"].count(0x40057DCC)
    chk(st0["read_header"] == [(0x61000000, 0xFFFFFFFF)] and
        st0["malloc"] == (0x4000, 0x61000000) and
        st0["commit_calls"] == [(0x61000000, 1), (0x61000000, 0)] and
        st0["dev_calls"] == [1, 0xFFFFFFFF] and flags_seen == 2,
        "2.handler.idx0.calls",
        f"readhdr={[(hex(a), hex(b)) for a,b in st0['read_header']]} malloc={st0['malloc']} "
        f"commit={[(hex(a), b) for a,b in st0['commit_calls']]} dev={st0['dev_calls']} "
        f"real_flags_getter_calls={flags_seen} (live [0x10004054]=0x0100 -> phases 1,0)")
    chk(0x400C8124 in h0["trace"] and 0x400C8148 in h0["trace"] and
        0x400C814C in h0["trace"] and 0x400C8150 in h0["trace"] and
        0x400C8168 in h0["trace"] and 0x400C81C8 not in h0["trace"],
        "2.handler.idx0.trace", "index-0 arm executed, index-1 arm not taken")

    h1 = run_handler(app, 1, ck1, ck2, size)
    st1 = h1["state"]
    chk(h1["status"] == "OK" and h1["pc"] == 0x70000000 and h1["r0"] == 0,
        "2.handler.idx1.finish", f"status={h1['status']} pc=0x{h1['pc']:08X} r0={h1['r0']} {h1['err']}")
    chk(h1["buf_20"] == size and h1["buf_46"] == ck1 and h1["buf_48"] == ck2 and
        h1["buf_1c"] == 0xAAAAAAAA and h1["buf_42"] == 0xAAAA and h1["buf_44"] == 0xAAAA,
        "2.handler.idx1.stores",
        f"buf+0x20=0x{h1['buf_20']:X} +0x46=0x{h1['buf_46']:04X} +0x48=0x{h1['buf_48']:04X}; "
        f"index-0 slots untouched (+0x1c=0x{h1['buf_1c']:X} +0x42=0x{h1['buf_42']:04X} +0x44=0x{h1['buf_44']:04X})")
    chk(0x400C81C8 in h1["trace"] and 0x400C81CC in h1["trace"] and
        0x400C81D0 in h1["trace"] and 0x400C81D4 in h1["trace"] and
        0x400C8148 not in h1["trace"],
        "2.handler.idx1.trace", "index-1 arm executed, index-0 arm not taken")

    # store-offset mutant: index-0 strh sl,[r4,#0x42] -> [r4,#0x46] (0xE1C4A4B6)
    hm = run_handler(app, 0, ck1, ck2, size, patches=[(0x400C814C, 0xE1C4A4B6)])
    chk(hm["status"] == "OK" and hm["buf_42"] == 0xAAAA and hm["buf_46"] == ck1,
        "2.handler_mutant.idx0_store_offset",
        f"0x400C814C strh [r4,#0x42]->[r4,#0x46]: +0x42=0x{hm['buf_42']:04X} "
        f"+0x46=0x{hm['buf_46']:04X} (expected +0x42=0x3823)")

    # index-branch mutant: 0x400C8124 cmp sb,#0 (0xE3590000) -> cmp sb,#1 (0xE3590001)
    hb = run_handler(app, 0, ck1, ck2, size, patches=[(0x400C8124, 0xE3590001)])
    chk(hb["status"] == "OK" and hb["buf_1c"] == 0xAAAAAAAA and hb["buf_42"] == 0xAAAA and
        hb["buf_20"] == size and hb["buf_46"] == ck1 and hb["buf_48"] == ck2,
        "2.handler_mutant.index_cmp_1",
        f"0x400C8124 cmp sb,#0->#1 with index 0: +0x1c=0x{hb['buf_1c']:X} +0x42=0x{hb['buf_42']:04X}; "
        f"index-1 slots written +0x20=0x{hb['buf_20']:X} +0x46=0x{hb['buf_46']:04X} +0x48=0x{hb['buf_48']:04X}")

    # ---- 9. boot reader flags-bit-1 selection ----
    section("Part 2 Unicorn emulation — boot reader 0x4002A174 flags-bit-1 field selection")
    br_cases = [
        ("flags0_acc_3f9d_h44_3f9d", 0, 0x3F9D, 0x3F9D, 0x3FA3, 0, []),
        ("flags0_acc_3f9d_h44_3fa3_h48_3f9d", 0, 0x3F9D, 0x3FA3, 0x3F9D, 1, []),
        ("flags2_acc_3f9d_h44_3f9d_h48_3fa3", 2, 0x3F9D, 0x3F9D, 0x3FA3, 1, []),
        ("flags2_acc_3f9d_h44_3fa3_h48_3f9d", 2, 0x3F9D, 0x3FA3, 0x3F9D, 0, []),
        ("flags0_stock_acc_3fa3_h44_3fa3", 0, 0x3FA3, 0x3FA3, 0x3FA3, 0, []),
        ("flags0_stock_acc_3fa3_h44_3f9d", 0, 0x3FA3, 0x3F9D, 0x3FA3, 1, []),
        ("flags0_base_mutant_c80_to_c7e", 0, 0x3F9D, 0x3F9D, 0x3FA3, 1,
         [(0x4002A1F0, 0x40000C7E)]),
        ("flags2_mask_mutant_tst_1", 2, 0x3F9D, 0x3F9D, 0x3FA3, 0,
         [(0x4002A18C, 0xE3100001)]),
        ("live_flags_0100_acc_3f9d_h44_3f9d", 0x0100, 0x3F9D, 0x3F9D, 0x3FA3, 0, []),
        ("live_flags_bit1_set_0102_acc_3f9d_h44_3f9d_h48_3fa3",
         0x0102, 0x3F9D, 0x3F9D, 0x3FA3, 1, []),
    ]
    for name, flags, acc, h44, h48, exp_rc, patches in br_cases:
        rb = run_boot_reader(app, flags, acc, h44, h48, patches)
        chk(rb["status"] == "OK" and rb["pc"] == 0x70000000 and rb["r0"] == exp_rc,
            f"2.boot_reader.{name}",
            f"flags={flags} acc=0x{acc:04X} +0x44=0x{h44:04X} +0x48=0x{h48:04X} -> r0={rb['r0']} "
            f"(want {exp_rc})")


def main():
    check_pins()
    part1()
    part2()
    section("SUMMARY")
    print(f"SUMMARY: {N_PASS} PASS, {N_FAIL} FAIL")
    sys.exit(0 if N_FAIL == 0 else 1)


if __name__ == "__main__":
    main()
