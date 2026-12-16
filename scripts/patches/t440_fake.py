#!/usr/bin/env python3
"""T-440 fake-link harness (offline; no hardware) — POP-based model.

Mirrors tests/t437_fake.py's vehicle contract (arm() hook-slot write,
then io.cmd_data(0x1008) pops; there is no trigger API), adapted for
the alias route: the pop executes the transported alias/verify bytes
through the alias-translating interpreter (t440_emulator.Machine),
so writes land at PA through the alias VA only while the alias is
installed; the read vehicle (for pre-arm/invariant reads) is modeled
as in the T-437 fake (table-check + copy + seed+2 counter).

  python3 scripts/patches/t440_fake.py   # self-check (alias S1+S2+VERIFY per copy)
"""
import os, struct, sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))

import capstone
import t437_session_driver as D437
import t440_session_driver as D
import t440_emulator as E

CODE_VA = 0x40E4EF10
MERGED_GADGET = 0x40002740
ZP_WORKER = 0x4005B8C4
ZP_HOOK_OFF = 0x124A
JPG_FILETYPE = 0x3801
OK = 0x2001
GEN = 7
SLOT_A_VA = 0x3F004800


def rd32_of(ram, a):
    return ram.get(a, 0) | ram.get(a + 1, 0) << 8 | ram.get(a + 2, 0) << 16 | ram.get(a + 3, 0) << 24


def wr32_of(ram, a, v):
    for k in range(4):
        ram[a + k] = (v >> (8 * k)) & 0xFF


def wr_bytes(ram, a, b):
    for k, x in enumerate(b):
        ram[a + k] = x


def rd_bytes(ram, a, n):
    return bytes(ram.get(a + k, 0) for k in range(n))


class FakeMod:
    def brn_guard(self, io, print_fn=print):
        return True

    def _go_parse_handles(self, data):
        return ([0x3801], "fake")

    def _zp_restore(self, io, emit=print):
        code, blk = io.read16(ZP_HOOK_OFF)
        if code != OK or blk is None or len(blk) != 4:
            return False, None
        words = [ZP_WORKER, 0, 0, int(blk[3]) & 0xFFFFFFFF]
        code, _ = io.write16(ZP_HOOK_OFF, words)
        code2, back = io.read16(ZP_HOOK_OFF)
        ok = (code == OK and code2 == OK and back is not None
              and list(back) == words)
        return ok, (tuple(back) if back is not None else None)


class FakeIO:
    def __init__(self, link=None):
        self._link = link

    def generation(self):
        return GEN

    def read16(self, off):
        code_, params = self._link.read16(off)
        return code_, [int(w) & 0xFFFFFFFF for w in params[1:5]]

    def write16(self, off, words):
        assert (off == ZP_HOOK_OFF
                or 0x9FE <= off < 0x9FE + 0x600
                or 0xBFE <= off < 0xBFE + 64 * 16), f"fake io write window {off:#x}"
        return self._link.write16(off, list(words))

    def cmd_data(self, op, params, byte_cap=None):
        if op == 0x1007:
            return (OK, None, struct.pack("<4I", 1, 0x3801, 0, 0))
        if op == 0x1008:
            self._link.pop()
            return (OK, None, b"\0" * 4 + struct.pack("<H", JPG_FILETYPE))
        raise RuntimeError(f"fake io refuses op {op:#x}")


class FakeLink:
    def __init__(self, ram, read_code, sweep_code, alias_code, verify_code, vehicle="aware"):
        self.ram = ram
        self.log = []
        self.on_popup = []
        self.triggers = 0
        self.pops = 0
        self.vehicle = vehicle
        self._read_code = read_code
        self._sweep_code = sweep_code
        self._alias_code = alias_code
        self._verify_code = verify_code

    def write16(self, off, words):
        assert len(words) == 4, f"contract: write16 is exactly 4 words (got {len(words)})"
        va = D.REC_BASE + off
        for k, w in enumerate(words):
            wr32_of(self.ram, va + 4 * k, w)
        self.log.append(("write", off, tuple(words)))
        return (0x2001, [])

    def read16(self, off):
        va = D.REC_BASE + off
        words = tuple(rd32_of(self.ram, va + 4 * k) for k in range(4))
        return (0x2001, (0,) + words)

    def pop(self):
        self.pops += 1
        img = rd_bytes(self.ram, 0x40E4EF10, 512)
        if img[:len(self._alias_code)] == self._alias_code:
            E.emulate(self._alias_code, self.ram)
        elif img[:len(self._verify_code)] == self._verify_code:
            E.emulate(self._verify_code, self.ram)
        elif img[:len(self._read_code)] == self._read_code:
            self._read_model()
        elif img[:len(self._sweep_code)] == self._sweep_code:
            self._sweep_model()
        for cb in self.on_popup:
            cb(self, self.pops)

    def _read_model(self):
        """The t422 read vehicle model (identical to t437_fake's):
        table check + copy + seed+2 counter + status 1 on a seeded
        counter; 0xE0 on a bad descriptor; no-op when unseeded."""
        SEED = 0x5A5A0000
        if self.vehicle == "dead":
            return
        if rd32_of(self.ram, 0x40E4EB20) != SEED:
            return
        t = D.READ_TABLE_VA
        if rd32_of(self.ram, t) != 0x52475431:
            wr32_of(self.ram, 0x40E4EB24, 0xE0)
            return
        n = rd32_of(self.ram, t + 4)
        assert 0 <= n <= 8
        if rd32_of(self.ram, 0x3F004FC0) != 0x3F006401:
            wr32_of(self.ram, 0x40E4EB24, 0xE0)
            return
        out = 0x40E4EB40
        total = 0
        for i in range(n):
            e = t + 12 + 12 * i
            va, ln, desc = rd32_of(self.ram, e), rd32_of(self.ram, e + 4), rd32_of(self.ram, e + 8)
            if va == 0:
                break
            live = rd32_of(self.ram, 0x3F004000 + 4 * ((va >> 20) & 0xFFF))
            if live != desc:
                wr32_of(self.ram, 0x40E4EB24, 0xE0)
                return
            wr_bytes(self.ram, out, rd_bytes(self.ram, va, ln))
            out += ln
            total += ln
        wr32_of(self.ram, 0x40E4EB20, SEED + 2)
        wr32_of(self.ram, 0x40E4EB28, total)
        wr32_of(self.ram, 0x40E4EB24, 1)

    _DER = bytes([0x30, 0x82, 0x01, 0x22, 0x30, 0x0D, 0x06, 0x09, 0x2A,
                  0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05,
                  0x00, 0x03, 0x82, 0x01, 0x0F, 0x00])
    _B64 = b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
    _PEM = b"-----BEGIN PUBLIC KEY-----"

    def _sweep_model(self):
        SEED = 0x5A5A0000
        if self.vehicle == "dead":
            return
        if rd32_of(self.ram, 0x40E4EB20) != SEED:
            return
        hdr = 0x40E4EAC8
        if rd32_of(self.ram, hdr) != 0x31505753:
            wr32_of(self.ram, 0x40E4EB24, 0xE1)
            return
        base, chunk = rd32_of(self.ram, hdr + 4), rd32_of(self.ram, hdr + 8)
        end = base + chunk
        hits = []
        addrs = sorted(k for k in self.ram if base <= k < end)
        regions = []
        for a in addrs:
            if regions and a == regions[-1][0] + len(regions[-1][1]):
                regions[-1][1] += bytes([self.ram[a]])
            else:
                regions.append([a, bytes([self.ram[a]])])
        pem_pat = rd_bytes(self.ram, hdr + 12, 26)
        for start, buf in regions:
            for pat in (pem_pat, self._DER, self._B64):
                i = buf.find(pat)
                while i != -1:
                    hits.append(start + i)
                    i = buf.find(pat, i + 1)
        hits.sort()
        for i, h in enumerate(hits):
            wr32_of(self.ram, 0x40E4EB40 + 4 * i, h)
        wr32_of(self.ram, 0x40E4EB28, len(hits))
        wr32_of(self.ram, 0x40E4EB20, 0x5A5A0002)
        wr32_of(self.ram, 0x40E4EB2C, base + chunk)
        wr32_of(self.ram, 0x40E4EB24, 1)


def plant_l1(ram):
    import json as _j
    m = _j.loads(open(os.path.join(REPO, "research", "captures",
                                   "l1-map-complete.json")).read())
    for hx, w in m.items():
        wr32_of(ram, 0x3F004000 + 4 * int(hx, 16), int(w))


def plant(ram, va, data):
    wr_bytes(ram, va, data)


def make_link(ram, vehicle="aware"):
    read_code = open(os.path.join(REPO, "build", "payloads", "t422_read_code.bin"), "rb").read()
    sweep_code = open(os.path.join(REPO, "build", "payloads", "t424_sweep_code.bin"), "rb").read()
    alias_code = open(os.path.join(REPO, "build", "payloads", "t440_alias.bin"), "rb").read()
    verify_code = open(os.path.join(REPO, "build", "payloads", "t437_verify.bin"), "rb").read()
    return FakeLink(ram, read_code, sweep_code, alias_code, verify_code,
                    vehicle=vehicle)


def bootstrap(link):
    io = FakeIO(link)
    mod = FakeMod()
    guarded_at = [io.generation()]
    chosen = D437.jpg_handle(mod, io)
    assert chosen is not None
    return mod, io, guarded_at, chosen


def self_check():
    ram = {}
    plant_l1(ram)
    wr32_of(ram, D.REC_BASE + ZP_HOOK_OFF, ZP_WORKER)  # pristine hook baseline
    link = make_link(ram)
    mod, io, guarded_at, chosen = bootstrap(link)
    r40, r60 = 0x7CE00000, 0x7F60033E
    stock = open(os.path.join(REPO, "firmware", "extracted", "2.00",
                              "linux-rootfs.unpacked", "etc", ".bpub.pem"), "rb").read()
    plant(ram, r40, stock)
    plant(ram, r60, stock)
    pem = bytes((i * 11 + 7) & 0xFF for i in range(451))
    swap = D.leg_swap(mod, io, link, guarded_at, chosen, (r40, r60), pem, stock, print)
    assert swap["status"] == "SWAP_OK", swap
    assert len(swap["recs"]) == 6, swap["recs"]
    import json as _j
    m = _j.loads(open(os.path.join(REPO, "research", "captures",
                                   "l1-map-complete.json")).read())
    for pa in (r40, r60):
        slot = rd32_of(ram, 0x3F004000 + 4 * ((pa >> 20) & 0xFFF))
        assert slot == D.l1_word_for(pa), f"live slot changed: {slot:#x}"
        assert rd32_of(ram, SLOT_A_VA) == 0, "alias left installed"
        assert rd_bytes(ram, pa, 451) == pem, "span != PEM"
    # Requirement 3, fake layer: no live slot (either copy) was ever
    # written during the full sequence. (The emulator's own assert
    # is in t440_gates; here assert the end state.)
    print("t440_fake self-check PASS: leg_swap alias A1+A2+VERIFY per copy, "
          "both spans PEM, live slots stock, alias slot zero")


if __name__ == "__main__":
    self_check()
