#!/usr/bin/env python3
"""T-437 fake-link harness (offline; no hardware) — POP-based model.

The live vehicle fires through `io.cmd_data(0x1008, [chosen])` after
the driver's `arm()` hook-slot write — there is no `trigger` API
(the T-433 live-smoke divergence: the driver had a hasattr no-op
there and the payload never ran). This harness mirrors the shipped
vehicle contract exactly:

  * `FakeLink` — the raw REC-window word map (offsets from REC_BASE)
    shared RAM; `read16`/`write16` in Link shapes.
  * `FakeIO` — the _ZpLinkIO-shaped IO: `read16`/`write16` in the
    io shapes (4-word blk), `generation()`, and `cmd_data`:
      0x1007 → a handle blob (`FakeMod._go_parse_handles` decodes),
      0x1008 → the pop: dispatch on the hook slot's current word0
        (MERGED_GADGET → no-op; CODE_VA → run the transported image
        from RAM; anything else (baseline ZP_WORKER, un-armed) → the
        JPG discovery reply, fileType 0x3801).
  * `FakeMod` — `brn_guard` (True), `_go_parse_handles` (scripted
    handle), `_zp_restore(io, emit)` returning (ok, back) with the
    real read→write-back→verify semantics.

`vehicle="aware"` (default): the read/sweep contract models also
enforce the shipped guard (enter only on counter == SEED, else no-op).
`vehicle="dead"`: the contract models never enter.

  python3 tests/t437_fake.py   # self-check (leg_swap: S1+S2+VERIFY per copy)
"""
import os, struct, sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))

import capstone
import t437_session_driver as D

CODE_VA = 0x40E4EF10
MERGED_GADGET = 0x40002740
ZP_WORKER = 0x4005B8C4
ZP_HOOK_OFF = 0x124A
JPG_FILETYPE = 0x3801
OK = 0x2001
GEN = 7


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
    """The _ZpLinkIO-shaped IO over the fake link."""

    def __init__(self, link=None):
        # link=None is accepted for construction compatibility; the
        # live modes need the link before any call. (Sessions pass the
        # link explicitly: F.FakeIO(link).)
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
        # The driver pops (0x1008) after each 0x1007 discovery call.
        if op == 0x1007:
            return (OK, None, struct.pack("<4I", 1, 0x3801, 0, 0))
        if op == 0x1008:
            self._link.pop()
            # Post-pop reply; the payload's verdict is its OUT block.
            return (OK, None, b"\0" * 4 + struct.pack("<H", JPG_FILETYPE))
        raise RuntimeError(f"fake io refuses op {op:#x}")


class FakeLink:
    """Word-addressed fake link over shared RAM. Events are logged."""

    def __init__(self, ram, read_code, sweep_code, p1, p2, vehicle="aware"):  # p1=slice, p2=verify in T-437
        self.ram = ram
        self.log = []
        self.on_popup = []
        self.triggers = 0
        self.pops = 0
        self.vehicle = vehicle
        self._read_code = read_code
        self._sweep_code = sweep_code
        self._p1, self._p2 = p1, p2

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
        """The armed pop: execute the window image the slot points at.
        MERGED_GADGET → the merged-gadget phase does nothing in the
        fake world (the driver rewrites OUT-window material after it);
        baseline or anything else → no execution (discovery replies
        are served by FakeIO.cmd_data)."""
        self.pops += 1
        slot0 = rd32_of(self.ram, D.REC_BASE + ZP_HOOK_OFF)
        img = rd_bytes(self.ram, 0x40E4EF10, 512)
        if img[:len(self._p1)] == self._p1 or img[:len(self._p2)] == self._p2:
            code = self._p1 if img[:len(self._p1)] == self._p1 else self._p2
            arm_run(code, self.ram)
        elif img[:len(self._read_code)] == self._read_code:
            self._read_model()
        elif img[:len(self._sweep_code)] == self._sweep_code:
            self._sweep_model()
        for cb in self.on_popup:
            cb(self, self.pops)

    def _read_model(self):
        # Table at READ_TABLE_VA: hdr(3 words: magic, n, total) then
        # n*(va,len,desc). The payload checks L1[0x3F0]==0x3F006401
        # and per-entry live L1 word == desc, then copies to OUT+0x40.
        # The shipped guard: on an unseeded counter it never enters —
        # status/counter/data stay as they were (the stale no-op); on
        # a refused table it writes 0xE0. Mirrored exactly, so an
        # unseeded driver is caught by the status acceptance.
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
        # Live datum (T-433 run 2 + T-425/X122): one 0x1008 on a JPG
        # drives TWO k=1 AllocNode hook invocations (open #1 + stat
        # open #2, T-283) so a healthy round advances the counter
        # seed -> seed+2. Invocation #2 tail-exits (the n==1 guard);
        # its counter add still lands. The read vehicle therefore
        # records seed+2; the payload's body ran at invocation #1.
        wr32_of(self.ram, 0x40E4EB20, SEED + 2)
        wr32_of(self.ram, 0x40E4EB28, total)
        wr32_of(self.ram, 0x40E4EB24, 1)

    def _sweep_model(self):
        # Sweep contract: header at HDR_VA (magic 0x31505753, base,
        # chunk); status at OUT+0x24, count OUT+0x28, PAs at
        # OUT+0x40+4i. Scan the sparse planted world for the three
        # pinned patterns inside [base, base+chunk).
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
        # Group contiguous planted bytes into regions and search them.
        regions = []
        for a in addrs:
            if regions and a == regions[-1][0] + len(regions[-1][1]):
                regions[-1][1] += bytes([self.ram[a]])
            else:
                regions.append([a, bytes([self.ram[a]])])
        # The vehicle compares the payload-supplied PEM pattern at the
        # HDR (bytes [12, 38)) — read from the actual RAM header, NOT
        # from the planted world: a sweep request the driver corrupted
        # (e.g. zeros in place of the pattern) can never match (the
        # run-3 signature: B64 hits, zero PEM hits).
        pem_pat = rd_bytes(self.ram, 0x40E4EAC8 + 12, 26)
        for start, buf in regions:
            for pat in (pem_pat, DER_PAT, B64_PAT):
                i = buf.find(pat)
                while i != -1:
                    hits.append(start + i)
                    i = buf.find(pat, i + 1)
        hits.sort()
        for i, h in enumerate(hits):
            wr32_of(self.ram, 0x40E4EB40 + 4 * i, h)
        wr32_of(self.ram, 0x40E4EB28, len(hits))
        # Same live datum: the sweep vehicle's count lands at seed+2
        # (two hook invocations per 0x1008; see the read model).
        wr32_of(self.ram, 0x40E4EB20, 0x5A5A0002)
        wr32_of(self.ram, 0x40E4EB2C, base + chunk)
        wr32_of(self.ram, 0x40E4EB24, 1)


def arm_run(code, ram, maxsteps=200000):
    """Execute the transported swap-phase bytes on RAM (the t433
    interpreter subset: branches, ldr/str/ldrb/strb, add/subs/cmp,
    mov/movw/movt, and/bic/orr, lsl/lsr, mrs/msr/mcr NOP,
    tail ldr pc halts)."""
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    idx = {i.address: i for i in md.disasm(code, 0x40E4EF10)}
    R = [0] * 13
    lr = sp = 0
    pc = 0x40E4EF10
    N = Z = C = V = 0
    halted = False
    steps = 0

    def reg(n):
        return (pc + 8) if n == 15 else (sp if n == 13 else (lr if n == 14 else R[n]))

    def setreg(n, v):
        nonlocal pc, sp, lr, halted
        v &= 0xFFFFFFFF
        if n == 15:
            pc = v
            halted = True
        elif n == 13:
            sp = v
        elif n == 14:
            lr = v
        else:
            R[n] = v

    def rd8(a):
        return ram.get(a, 0)

    def rd32(a):
        return rd8(a) | rd8(a + 1) << 8 | rd8(a + 2) << 16 | rd8(a + 3) << 24

    def wr8(a, v):
        ram[a] = v & 0xFF

    def setflags(a, b, res):
        nonlocal N, Z, C
        Z = 1 if res == 0 else 0
        N = (res >> 31) & 1
        C = 1 if (a & 0xFFFFFFFF) >= (b & 0xFFFFFFFF) else 0

    def cond_ok(cc):
        return {"eq": Z == 1, "ne": Z == 0, "hs": C == 1, "lo": C == 0,
                "hi": C == 1 and Z == 0, "ls": C == 0 or Z == 1,
                "al": True}.get(cc, True)

    def parse_ops(s):
        out, depth, cur = [], 0, ""
        for ch in s:
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
            if ch == "," and depth == 0:
                out.append(cur.strip())
                cur = ""
            else:
                cur += ch
        if cur.strip():
            out.append(cur.strip())
        return out

    def regnum(tok):
        t = tok.strip().lower()
        return int(t[1:]) if t.startswith("r") else {"ip": 12, "sp": 13, "lr": 14, "pc": 15}[t]

    def val(tok):
        t = tok.strip()
        if t.startswith("#"):
            return int(t[1:], 0)
        return reg(regnum(t))

    while not halted and steps < maxsteps:
        steps += 1
        ins = idx.get(pc)
        if ins is None:
            break
        mn, op = ins.mnemonic, ins.op_str
        nxt = pc + 4
        parts = parse_ops(op)
        if mn == "bx":
            pc = reg(regnum(parts[0].strip()))
            continue
        elif mn in ("b", "beq", "bne", "bhs", "blo", "bhi", "bls"):
            if cond_ok(mn[1:]):
                nxt = int(op.strip().lstrip("#"), 16)
        elif mn == "ldr":
            mem = parts[1].strip()
            if mem.startswith("[pc"):
                off = int(mem[1:].split("]")[0].split(",")[1].strip().lstrip("#"), 0)
                v = rd32(pc + 8 + off)
            elif mem.startswith("["):
                segs = [s.strip() for s in mem[1:].split("]")[0].split(",")]
                base = reg(regnum(segs[0]))
                v = rd32(base + (val(segs[1]) if len(segs) > 1 else 0))
            else:
                v = rd32(val(mem))
            setreg(regnum(parts[0].strip()), v)
        elif mn == "str":
            mem = parts[1].strip()
            segs = [s.strip() for s in mem[1:].split("]")[0].split(",")]
            base = reg(regnum(segs[0]))
            off = val(segs[1]) if len(segs) > 1 else 0
            src = val(parts[0].strip())
            for k in range(4):
                wr8(base + off + k, (src >> (8 * k)) & 0xFF)
        elif mn in ("ldrb", "strb"):
            mem = parts[1].strip()
            segs = [s.strip() for s in mem[1:].split("]")[0].split(",")]
            base = reg(regnum(segs[0]))
            off = val(segs[1]) if len(segs) > 1 else 0
            post = len(parts) > 2 and parts[2].strip().startswith("#")
            if mn == "ldrb":
                v = rd8(base + off)
                if post:
                    setreg(regnum(segs[0]), base + off + val(parts[2].strip()))
                setreg(regnum(parts[0].strip()), v)
            else:
                wr8(base + off, val(parts[0].strip()))
                if post:
                    setreg(regnum(segs[0]), base + off + val(parts[2].strip()))
        elif mn in ("add", "adds"):
            if len(parts) == 3:
                res = (val(parts[1].strip()) + val(parts[2].strip())) & 0xFFFFFFFF
                setflags(val(parts[1].strip()), val(parts[2].strip()), res)
                setreg(regnum(parts[0].strip()), res)
            else:
                a = val(parts[0].strip())
                res = (a + val(parts[1].strip())) & 0xFFFFFFFF
                setflags(a, val(parts[1].strip()), res)
                setreg(regnum(parts[0].strip()), res)
        elif mn == "subs":
            res = (val(parts[1].strip()) - val(parts[2].strip())) & 0xFFFFFFFF
            setflags(val(parts[1].strip()), val(parts[2].strip()), res)
            setreg(regnum(parts[0].strip()), res)
        elif mn == "cmp":
            a, b = val(parts[0].strip()), val(parts[1].strip())
            setflags(a, b, (a - b) & 0xFFFFFFFF)
        elif mn in ("mov", "movw", "movt"):
            setreg(regnum(parts[0].strip()), val(parts[1].strip()))
        elif mn == "and":
            setreg(regnum(parts[0].strip()), val(parts[1].strip()) & val(parts[2].strip()))
        elif mn == "bic":
            setreg(regnum(parts[0].strip()),
                   val(parts[1].strip()) & ~val(parts[2].strip()) & 0xFFFFFFFF)
        elif mn == "orr":
            setreg(regnum(parts[0].strip()), val(parts[1].strip()) | val(parts[2].strip()))
        elif mn == "lsl":
            setreg(regnum(parts[0].strip()), (val(parts[1].strip()) << val(parts[2].strip())) & 0xFFFFFFFF)
        elif mn == "lsr":
            setreg(regnum(parts[0].strip()), val(parts[1].strip()) >> val(parts[2].strip()))
        elif mn == "mrs":
            setreg(regnum(parts[0].strip()), 0)
        elif mn in ("msr", "mcr"):
            pass
        else:
            raise RuntimeError(f"unmodeled {mn} {op}")
        pc = nxt
    return ram


PEM_PAT = b"-----BEGIN PUBLIC KEY-----"
DER_PAT = bytes([0x30, 0x82, 0x01, 0x22, 0x30, 0x0D, 0x06, 0x09, 0x2A,
                 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05,
                 0x00, 0x03, 0x82, 0x01, 0x0F, 0x00])
B64_PAT = b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"


def plant_slot(ram):
    """The pristine baseline the first arm() expects: word0=k1 worker,
    dword1/dword2 zero (dword3 = surviving tail, free)."""
    wr32_of(ram, D.REC_BASE + ZP_HOOK_OFF, ZP_WORKER)


def bootstrap(link):
    """Session bootstrap mirroring real_run: (mod, io, guarded_at,
    chosen) with a generation-anchored guarded_at and a JPG handle."""
    io = FakeIO(link)
    mod = FakeMod()
    guarded_at = [io.generation()]
    chosen = D.jpg_handle(mod, io)
    assert chosen is not None, "jpg_handle failed on the fake"
    return mod, io, guarded_at, chosen


def make_link(ram, vehicle="aware"):
    read_code = open(os.path.join(REPO, "build", "payloads", "t422_read_code.bin"), "rb").read()
    sweep_code = open(os.path.join(REPO, "build", "payloads", "t424_sweep_code.bin"), "rb").read()
    p1 = open(os.path.join(REPO, "build", "payloads", "t437_slice.bin"), "rb").read()
    p2 = open(os.path.join(REPO, "build", "payloads", "t437_verify.bin"), "rb").read()
    link = FakeLink(ram, read_code, sweep_code, p1, p2, vehicle=vehicle)
    return link, dict(read_code=read_code, sweep_code=sweep_code, p1=p1, p2=p2)


def plant_l1(ram):
    """Plant the full held L1 map (stock descriptors) at 0x3F004000."""
    import json as _j
    m = _j.loads(open(os.path.join(REPO, "research", "captures",
                                   "l1-map-complete.json")).read())
    for hx, w in m.items():
        wr32_of(ram, 0x3F004000 + 4 * int(hx, 16), int(w))


def plant_hook(ram):
    """The pristine hook baseline: [ZP_WORKER, 0, 0, 0]."""
    wr32_of(ram, D.REC_BASE + ZP_HOOK_OFF, ZP_WORKER)


def plant(ram, va, data):
    wr_bytes(ram, va, data)


def self_check():
    ram = {}
    plant_l1(ram)
    plant_slot(ram)
    link, codes = make_link(ram)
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
    for pa in (r40, r60):
        slot = rd32_of(ram, 0x3F004000 + 4 * ((pa >> 20) & 0xFFF))
        assert slot == D.l1_word_for(pa), f"slot {slot:#x} (a round ended remapped)"
        assert rd_bytes(ram, pa, 451) == pem, "span != PEM"
    print("t437_fake self-check PASS: leg_swap S1+S2+VERIFY per copy, both spans PEM, both slots stock")


if __name__ == "__main__":
    self_check()
