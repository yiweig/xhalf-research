#!/usr/bin/env python3
"""T-308: what does 0x4000F270 accept as a plain card file?  (static, read-only)

Run:  python3 -I -B scripts/disassembly/t308_f270_plainfile.py
Reads only the two hash-pinned 2.00 slices (and, optionally, the owner's
FPUPDATE.DAT *size/header bytes* for the container question).  Constructs no
file, writes nothing.  Fail closed: a bad hash, an unmodelled instruction, or
an unmapped read aborts.
"""
import collections
import hashlib
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import t308_a32 as A  # noqa: E402

import capstone as cs  # noqa: E402

UPD = A.load_pinned(A.UPD_PATH, A.UPD_SHA)
APP = A.load_pinned(A.APP_PATH, A.APP_SHA)
MD = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM)

F270 = 0x4000F270
F270_END = 0x4000FBE8          # exclusive: pool starts here
TASK = 0x4000F1B0
HND = 0x4001219C
PATH_PTR = 0x40FE0000
DEV = 0x40FF0000
DEVOP = 0xE0010000
HNDOFF_STRUCT = 0x400A2CB8
GOOD_PATH = "D:\\firmware.brn"

RESULTS = []
ALL_CPUS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print("%-4s %s%s" % ("PASS" if cond else "FAIL", name, (" -- " + detail) if detail else ""))
    return cond


def W(a):
    return struct.unpack("<I", UPD[a - A.BASE:a - A.BASE + 4])[0]


# --------------------------------------------------------------------------
# pinned words (every site the answers rely on)
# --------------------------------------------------------------------------
PINNED = {
    0x4000F274: 0xE3510000, 0x4000F278: 0x03A01101,   # cmp r1,#0 ; moveq r1,#0x40000000
    0x4000F288: 0xE58D101C,                           # str r1,[sp,#0x1c]
    0x4000F29C: 0xEB01E420,                           # bl strcmp(path,":RAWCBOOT0")
    0x4000F3FC: 0xE3A01000, 0x4000F408: 0xEB00C483,   # mov r1,#0 ; bl vfsOpen
    0x4000F40C: 0xE2504000,                           # subs r4,r0,#0   (fd)
    0x4000F434: 0xEB00C838, 0x4000F438: 0xE1A05000,   # bl vfsFileSizeGet ; mov r5,r0
    0x4000F514: 0xE214B207,                           # ands fp,r4,#0x70000000
    0x4000F5F4: 0xE3550000, 0x4000F5F8: 0x0AFFFFF1,   # cmp r5,#0 ; beq "file Size is 0"
    0x4000F61C: 0xE59D201C, 0x4000F620: 0xE0859002,   # ldr r2,[sp,#0x1c] ; add sb,r5,r2
    0x4000F65C: 0xE1500009, 0x4000F660: 0x3AFFFFF0,   # cmp r0,sb ; blo (burn loop)
    0x4000F6F4: 0xE2859F7F, 0x4000F700: 0xE3C99003,   # sb = align512(r5)
    0x4000F77C: 0xE35B0000, 0x4000F780: 0x0A0000AB,   # cmp fp,#0 ; beq 0x4000FA34 (plain-file arm)
    0x4000FA34: 0xE21410FF,                           # ands r1,r4,#0xff
    0x4000FA54: 0xEB00C371, 0x4000FA64: 0xE5961010,   # bl seek ; ldr r1,[r6,#0x10]
    0x4000FA68: 0xEB00C333,                           # bl vfsRead
    0x4000FA6C: 0xE050B005, 0x4000FA70: 0x13A0B001,   # subs fp,r0,r5 ; movne fp,#1
    0x4000FA74: 0xEA000024,                           # b 0x4000FB0C
    0x4000FAE0: 0xE5960010, 0x4000FAE8: 0xEB016D86,   # ldr r0,[r6,#0x10] ; bl 0x4006B108
    0x4000FAEC: 0xE59D2010, 0x4000FAF4: 0xE1500002,   # ldr r2,[sp,#0x10] ; cmp r0,r2
    0x4000FAF8: 0x0A000009,                           # beq 0x4000FB24
    0x4000FB0C: 0xE35B0000, 0x4000FB10: 0x0A000003,   # cmp fp,#0 ; beq 0x4000FB24
    0x4000FB24: 0xE2040407,                           # and r0,r4,#0x7000000
    0x4000FB3C: 0xEB016D98,                           # bl 0x4006B1A4 (0x10004054 modify)
    0x4000FB54: 0xE12FFF33,                           # blx r3  (op 0xA)
    0x4000FB58: 0xE3500000, 0x4000FB5C: 0x0A000001,   # cmp r0,#0 ; beq (skips the print)
    0x4000FB60: 0xE59F00F8,                           # ldr r0,="Header read error"
    0x4000FB74: 0xE5864000, 0x4000FB78: 0xE5865014, 0x4000FB7C: 0xE5863018,  # [S]=r4,[S+0x14]=r5,[S+0x18]=base
    0x4000FBAC: 0xEB01CA30,                           # bl task create "boot"
    0x4000FBC0: 0xEB01CB28,                           # bl sem wait(-1)
    0x4000FBD8: 0xE3A0B001, 0x4000FBE4: 0xE8BD8FF0,   # mov fp,#1 ; pop {...,pc}
    0x4000F994: 0xE596209C, 0x4000F9A4: 0xE59F02A8, 0x4000F9AC: 0xE3A0B001,   # record chksum arm
    0x4000FA18: 0xE35B0000, 0x4000FA1C: 0x1A00003C,   # cmp fp,#0 ; bne 0x4000FB14
    0x40012358: 0xE12FFF36, 0x40012368: 0xEAFFFFFE,   # blx r6 ; b .
    0x4001231C: 0xF10C0080,                           # cpsid i
    0x4001249C: 0xE3003B34, 0x400124A0: 0xE12FFF33,   # movw r3,#0xb34 ; blx r3
    0x400124B0: 0xE3540101, 0x400124B8: 0xE59F3018, 0x400124BC: 0xE12FFF33, 0x400124C0: 0xE12FFF34,
    0x400124A4: 0xE10F3000, 0x400124A8: 0xE203307F, 0x400124AC: 0xE121F003,
    0x400124D8: 0x40000200,                           # literal: entry when base == 0x40000000
    0x4000F1F4: 0xE3A0043F, 0x4000F200: 0xEB01E3EB,   # dst=0x3f000000 ; memcpy(0x3f000000, imem+0x800, 0x4000)
    0x40001084: 0xEB003879, 0x40001088: 0xE1A01000,   # caller: bl 0x4000f270 ; mov r1,r0
    0x4000107C: 0xE3A01000,                           # caller: mov r1,#0
    0x40001090: 0xEB01E6DB, 0x40001094: 0xEB01D382,
    0x400010BC: 0xEB021909, 0x400010C0: 0xEB01A0AB, 0x400010C4: 0xEA000006,
    0x40001390: 0xEBFFFD8B, 0x40001398: 0xEAFFFD15,
    # cache-maintenance wrappers used by the handoff: 0x4007E840 -> mode 2 ; 0x4007E8CC -> mode 0
    0x4007E8BC: 0xEB000DD6, 0x4008201C: 0xE3A02002, 0x40082020: 0xEAFFFFB4,
    0x4007E948: 0xEB000DB1, 0x40082014: 0xE3A02000, 0x40082018: 0xEAFFFFB6,
    0x40081F50: 0xE79FF103, 0x40081F58: 0x40081DB8, 0x40081F5C: 0x40081E08, 0x40081F60: 0x40081E58, 0x40081F64: 0x40081EA8,
    0x40081DC0: 0xEE070F36, 0x40081E10: 0xEE070F3E, 0x40081E60: 0xEE070F3A, 0x40081EB0: 0xEE070F3B,
    0x400007C8: 0xE59F3020, 0x400007CC: 0xE5832000, 0x400007EC: 0x0001D406, 0x400007F0: 0x3F004000,
    0x400007D8: 0xEE083F37, 0x400007DC: 0xEE073FD5,
    0x4000F920: 0xEB003378, 0x4000F938: 0xE12FFF33,
}


def pin_check():
    bad = [(hex(a), hex(W(a)), hex(v)) for a, v in PINNED.items() if W(a) != v]
    check("P0 %d pinned instruction/literal words match the hash-pinned slice" % len(PINNED), not bad, str(bad[:4]))


# --------------------------------------------------------------------------
# World: interpreter + named HLE models for callees
# --------------------------------------------------------------------------
def sum16(buf):
    return sum(buf) & 0xFFFF


def sum32(buf):
    n = len(buf)
    t = 0
    for i in range(n):
        t += buf[i] << (8 * (i & 3))
    return t & 0xFFFFFFFF


class World:
    def __init__(self, files=None, patches=None, heap_base=0x40400000, heap_top=0x7F000000,
                 read_cap=None, dev=None, rec=None, fd=3, sparse_over=None, name=""):
        self.files = files or {}
        self.dev = dev or {}
        self.rec = rec
        self.fd = fd
        self.read_cap = read_cap
        self.sparse_over = sparse_over
        self.heap = heap_base
        self.heap_top = heap_top
        self.mallocs = []
        self.events = []
        self.exec_pcs = set()
        mem = A.Mem(UPD, [(0x400A2A00, 0x40100000), (0x40100000, 0x80000000)])
        mem.mmio_read.update({0x10000064: 0, 0x10003008: 0, 0x10003000: 1, 0x10004054: 0x0000})
        self.mem = mem
        for a, v in (patches or {}).items():
            mem.w32(a, v)
        mem.mmio_log.clear()
        self.cpu = A.CPU(mem)
        ALL_CPUS.append(self.cpu)
        self.pos = 0
        self.blocked = False
        self.task = None
        self.handoff = None
        self.reg4054 = 0
        self._install()
        mem.w32(DEV + 0x60, DEVOP)

    # ----- helpers
    def ev(self, *x):
        self.events.append(x)

    def _install(self):
        h = self.cpu.hle
        m = self.mem

        def ret(c, v):
            c.r[0] = v & 0xFFFFFFFF

        def strcmp(c):
            a, b = m.cstr(c.r[0]), m.cstr(c.r[1])
            ret(c, (a.encode('latin1') > b.encode('latin1')) - (a.encode('latin1') < b.encode('latin1')))

        def strncmp(c):
            a, b, n = m.cstr(c.r[0]), m.cstr(c.r[1]), c.r[2]
            a, b = a.encode('latin1')[:n], b.encode('latin1')[:n]
            ret(c, 0 if a == b else (1 if a > b else -1))

        def strlen(c):
            ret(c, len(m.cstr(c.r[0])))

        def memcpy(c):
            n = c.r[2]
            data = bytes(m.rb(c.r[1] + i) for i in range(n))
            m.bulk_write(c.r[0], data)
            self.ev("memcpy", c.r[0], c.r[1], n)

        def printf(c):
            self.ev("print", m.cstr(c.r[0]).rstrip("\n"))

        def errlog(c):
            self.ev("errlog", c.r[0], m.cstr(c.r[2]), c.r[3])

        def dev_get(c):
            ret(c, DEV)

        def vfs_open(c):
            name = m.cstr(c.r[0])
            self.ev("open", name, c.r[1], c.r[2])
            ret(c, self.fd if name in self.files else 0)
            self.pos = 0

        def vfs_size(c):
            ret(c, len(self.files_by_fd(c.r[0])))
            self.ev("size", c.r[0])

        def vfs_seek(c):
            self.ev("seek", c.r[0], c.r[1], c.r[2], c.r[3], m.r32(c.r[13]))
            self.pos = 0
            ret(c, 0)

        def vfs_read(c):
            fd, buf, n = c.r[0], c.r[1], c.r[2]
            data = self.files_by_fd(fd)
            lim = len(data) - self.pos
            k = min(n, lim)
            if self.read_cap is not None:
                k = min(k, self.read_cap)
            chunk = data[self.pos:self.pos + k]
            if self.sparse_over and k > self.sparse_over:
                m.bulk_write(buf, chunk[:0x10000])
            else:
                m.bulk_write(buf, chunk)
            self.pos += k
            self.ev("read", fd, buf, n, k)
            ret(c, k)

        def vfs_close(c):
            self.ev("close", c.r[0])
            ret(c, 0)

        def malloc(c):
            n = (c.r[0] + 63) & ~63
            if self.heap + n > self.heap_top:
                self.ev("malloc_fail", c.r[0])
                ret(c, 0)
                return
            a = self.heap
            self.heap += n
            self.mallocs.append((c.r[0], a))
            ret(c, a)

        def free(c):
            self.ev("free", c.r[0])

        def sum16_(c):
            ret(c, sum16(bytes(m.rb(c.r[0] + i) for i in range(c.r[1]))))
            self.ev("sum16", c.r[0], c.r[1], c.r[0])

        def sum32_(c):
            ret(c, sum32(bytes(m.rb(c.r[0] + i) for i in range(c.r[1]))))
            self.ev("sum32", c.r[0], c.r[1])

        def reg4054(c):
            r0, r1 = c.r[0], c.r[1] & 0xFFFF
            old = self.reg4054
            self.reg4054 = (old & ~r1) | (r0 & r1)
            self.ev("mmio_10004054", old, self.reg4054, r0 & 0xFFFFFFFF, r1)

        def devop(c):
            op = c.r[0]
            if op == 4:
                self.ev("devop", 4, c.r[1])
                ret(c, self.dev.get(("op4", c.r[1]), 0))
            elif op == 5:
                buf, ln, idx, off = c.r[1], c.r[2], c.r[3], m.r32(c.r[13])
                self.ev("devop", 5, buf, ln, idx, off)
                data = self.dev.get("img", b"")
                data = (data + bytes([self.dev.get("pad", 0)]) * ln)[:ln]
                m.bulk_write(buf, data)
                ret(c, self.dev.get("op5ret", 0))
            elif op == 0xA:
                self.ev("devop", 0xA, c.r[1], c.r[2])
                m.bulk_write(c.r[1], self.dev.get("rsv", bytes(0x4000)))
                ret(c, self.dev.get("op0a", 0))
            elif op == 0x17:
                self.ev("devop", 0x17, c.r[1], c.r[2])
                ret(c, self.dev.get("op17", 0))
            else:
                raise A.Unmodelled("device op %#x not modelled" % op)

        def rawcbootget(c):
            idx, buf = c.r[0], c.r[1]
            self.ev("RawCBootGet", idx)
            if self.rec is None:
                ret(c, 1)
                return
            rec = self.rec
            m.bulk_write(buf, bytes(0x2A0))
            m.bulk_write(buf, rec["str"].encode() + b"\0")   # F270 compares r6+0 (strcmp ':NO_BOOT' at 0x4000F588)
            m.w32(buf + 0x20, rec["off"])
            m.w32(buf + 0x24, rec["size"])
            m.w32(buf + 0x38, rec["flags"])
            m.w32(buf + 0x9C, rec["cksum"])
            ret(c, 0)

        def tcreate(c):
            nm = m.cstr(c.r[0])
            self.task = (nm, c.r[2], c.r[1], c.r[3], m.r32(c.r[13]))
            self.ev("task_create", nm, c.r[2])
            ret(c, 0x77)

        def semcreate(c):
            self.ev("sem_create", m.cstr(c.r[0]))
            ret(c, 0x5E)

        def semwait(c):
            self.ev("sem_wait", c.r[0], c.r[1])
            self.blocked = True
            c.r[14] = A.SENT

        def logonly(name, rv=0):
            def f(c):
                self.ev(name, c.r[0], c.r[1], c.r[2])
                ret(c, rv)
            return f

        def ttb(c):
            # 0x400007C0: str [0x400007F0]=0x3f004000 <- [0x400007EC]=0x0001D406 ; TLBIMVA ; BPIALL (read from the slice words)
            self.ev("ttb_write", m.r32(0x400007F0), m.r32(0x400007EC))

        def cachefn(label):
            def f(c):
                a, n = c.r[0], c.r[1]
                ok = (a >> 30) == 1 and (a & 0x3F) == 0 and (((a + n - 1) >> 30) == 1)
                self.ev(label, a, n, ok)
                if not ok:
                    raise A.Halt("os_wrap_cache.c assertion -> bkpt (%s a=%#x n=%#x)" % (label, a, n))
                ret(c, a & ~0x40000000)
            return f

        def cache958(c):
            a = c.r[0]
            ok = (a >> 30) == 1 and (a & 0x3F) == 0
            self.ev("0x4007E958", a, ok)
            if not ok:
                raise A.Halt("os_wrap_cache.c assertion (0x4007E958)")
            ret(c, a & ~0x40000000)

        def dmacopy(c):
            dst, src, n = c.r[0], c.r[1], c.r[2]
            self.ev("0x40068ED0_dma_memcpy", dst, src, n)
            data = bytes(m.rb((src | 0x40000000) + i) for i in range(n))
            m.bulk_write(dst | 0x40000000, data)

        def jump_capture(c):
            self.handoff = c.r[15]
            c.r[14] = A.SENT

        h[0x40088324] = strcmp
        h[0x40088178] = strncmp
        h[0x400821AC] = strlen
        h[0x400881B4] = memcpy
        h[0x4007AC04] = printf
        h[0x4007D854] = errlog
        h[0x4001A874] = dev_get
        h[0x4004061C] = vfs_open
        h[0x4004151C] = vfs_size
        h[0x40040820] = vfs_seek
        h[0x4004073C] = vfs_read
        h[0x400406FC] = vfs_close
        h[0x4007F6DC] = malloc
        h[0x4007F830] = free
        h[0x4006B108] = sum16_
        h[0x4006B130] = sum32_
        h[0x4006B1A4] = reg4054
        h[DEVOP] = devop
        h[0x4001C78C] = rawcbootget
        h[0x40082474] = tcreate
        h[0x4008281C] = semcreate
        h[0x40082868] = semwait
        h[0x40066558] = lambda c: ret(c, 0x1234)
        h[0x40067A4C] = lambda c: ret(c, 0x1234)
        h[0x40066B34] = logonly("0x40066B34")
        h[0x4006A340] = logonly("0x4006A340")
        h[0x400662B0] = logonly("irqmask_0x400662B0")
        h[0x400662C4] = logonly("irqmask_0x400662C4")
        h[0x400662D8] = logonly("irqmask_0x400662D8")
        h[0x400007C0] = ttb
        h[0x40087568] = logonly("0x40087568")
        h[0x4007AC44] = logonly("0x4007AC44")
        h[0x4007AA54] = logonly("0x4007AA54")
        h[0x4007DA98] = logonly("0x4007DA98")
        h[0x400874E8] = logonly("0x400874E8_dram_mon_cfg")
        h[0x4006F2D4] = lambda c: (m.w32(c.r[0], 0x1111), self.ev("0x4006F2D4"))[0]
        h[0x40066B14] = lambda c: ret(c, 0x2222)
        h[0x4006F2B0] = logonly("0x4006F2B0")
        h[0x4007E840] = cachefn("cache_clean_0x4007E840")
        h[0x4007E8CC] = cachefn("cache_inval_0x4007E8CC")
        h[0x4007E958] = cache958
        h[0x40068ED0] = dmacopy
        h[0x4008202C] = logonly("icache_0x4008202C")
        h[0x400745E8] = logonly("0x400745E8")
        h[0x4007F5A4] = logonly("0x4007F5A4")
        def b34(c):
            self.ev("blx_0xB34", c.r[0], c.r[1])
            # after this call the image is in place: any pc outside the trampoline copy and outside HLE ends the run
            imem = self.S(4)
            c.stop_outside = (imem, imem + 0x800)
        h[0x00000B34] = b34

    def files_by_fd(self, fd):
        for v in self.files.values():
            return v
        return b""

    # ----- run
    def run_f270(self, path, r1, path_bytes=None):
        pb = (path.encode("latin1") if path_bytes is None else path_bytes) + b"\0"
        self.mem.bulk_write(PATH_PTR, pb)
        st = self.cpu.call(F270, (PATH_PTR, r1), max_steps=2_000_000)
        return st

    def run_task(self):
        c = self.cpu
        self.ev("task_run", hex(TASK))
        st = c.call(TASK, (0, 0, 0, 0), max_steps=2_000_000, sp=0x4FFE0000)
        if st.startswith("stop"):
            self.handoff = c.r[15]
        return st

    def S(self, off):
        return self.mem.r32(HNDOFF_STRUCT + off)

    def verdict(self):
        """what an outside observer would see: a comparable tuple."""
        evs = [e for e in self.events]
        prints = tuple(e[1] for e in evs if e[0] == "print")
        errs = tuple((e[2], e[3]) for e in evs if e[0] == "errlog")
        return {
            "prints": prints, "errlogs": errs,
            "open": tuple(e[1:3] for e in evs if e[0] == "open"),
            "read": tuple((e[3], e[4]) for e in evs if e[0] == "read"),
            "devops": tuple(e[1:2] + (e[2],) if e[1] == 4 else e[1:2] for e in evs if e[0] == "devop"),
            "task": self.task and (self.task[0], self.task[1]),
            "blocked": self.blocked,
            "mmio4054": tuple(e[2] for e in evs if e[0] == "mmio_10004054"),
        }


def dma_summary(w):
    """decode the three DMA length/address registers from the MMIO write log."""
    wl = [(k, a, v) for (k, a, v) in w.mem.mmio_log if k in ("W32",) and 0x10003000 <= a < 0x10003100]
    src = [v for (k, a, v) in wl if a == 0x10003048]
    dst = [v for (k, a, v) in wl if a == 0x1000304C]
    ln = [v + 1 for (k, a, v) in wl if a == 0x10003050]
    return src, dst, ln


def full_run(w, path=GOOD_PATH, r1=0, with_task=True):
    st = w.run_f270(path, r1)
    out = {"f270": st}
    if w.blocked and with_task and w.task is not None:
        out["task"] = w.run_task()
    return out


def mk_world(data, **kw):
    files = {GOOD_PATH: data}
    return World(files=files, **kw)


# --------------------------------------------------------------------------
# Section A: static census (CFG exits, call targets, device ops, CP15)
# --------------------------------------------------------------------------
def disasm(lo, hi):
    return list(MD.disasm(UPD[lo - A.BASE:hi - A.BASE], lo))


def census():
    ins = disasm(F270, F270_END)
    bl_t = collections.Counter()
    for i in ins:
        if i.mnemonic == "bl":
            bl_t[int(i.op_str.lstrip("#"), 16)] += 1
    print("\n[census] direct BL targets inside [0x4000F270,0x4000FBE8): %d distinct" % len(bl_t))
    names = {
        0x40088324: "strcmp", 0x40088178: "strncmp", 0x400821AC: "strlen", 0x400881B4: "memcpy",
        0x4004061C: "vfsOpen", 0x4004151C: "vfsFileSizeGet", 0x40040820: "vfsSeek(wrapper)",
        0x4004073C: "vfsRead", 0x400406FC: "vfsClose", 0x4007F6DC: "malloc", 0x4007F830: "free",
        0x4006B108: "sum16", 0x4006B130: "sum32", 0x4006B1A4: "mmio[0x10004054] mask-write",
        0x4001A874: "device-object getter", 0x4001C78C: "RawCBootGet", 0x4001C708: "MB hook getter",
        0x40082474: "task create", 0x4008281C: "sem create", 0x40082868: "sem wait",
        0x4007AC04: "printf", 0x4007D854: "error log", 0x400007C0: "TTB entry write + TLB/BP inval",
        0x40066558: "?cur-task/prio", 0x40067A4C: "?", 0x40066B34: "?", 0x4006A340: "?",
        0x400662B0: "?irq mask", 0x40087568: "?", 0x4007AC44: "?", 0x4007AA54: "?",
    }
    for t, n in sorted(bl_t.items()):
        print("   %08x x%-2d %s" % (t, n, names.get(t, "")))
    forbidden = {0x40040798: "vfsWrite", 0x4000FC70: "card ISP", 0x400172AC: "ISP engine"}
    hit = [hex(t) for t in bl_t if t in forbidden]
    check("A1 no direct BL from 0x4000F270 to vfsWrite 0x40040798 / ISP 0x4000FC70 / engine 0x400172AC",
          not hit, "scope: direct BL only in [0x4000F270,0x4000FBE8); indirect [r8+0x60] ops are enumerated next")
    # device op census: every `blx rX` where rX was loaded from [r8,#0x60]; op = last `mov r0,#imm` before it
    ops = []
    last_r0 = None
    ldr_dev = False
    for i in ins:
        if i.mnemonic == "mov" and i.op_str.startswith("r0, #"):
            last_r0 = int(i.op_str.split("#")[1], 0)
        if i.mnemonic == "ldr" and "[r8, #0x60]" in i.op_str:
            ldr_dev = True
        if i.mnemonic == "blx":
            if ldr_dev:
                ops.append((i.address, last_r0))
            ldr_dev = False
    print("\n[census] device-op calls ([r8,#0x60]) in 0x4000F270: (site, op)")
    print("   " + ", ".join("%08x:op%s" % (a, hex(o) if o is not None else "?") for a, o in ops))
    opset = sorted({o for _, o in ops if o is not None})
    check("A2 op numbers reachable from 0x4000F270 are only {4,5,0xA,0x17} (NAND table: 4=0x4002DEE0 query, 5=0x4002C88C 'nandFwRead', 0xA=0x4002CC34 rsv read, 0x17=0x4002C0C0)",
          opset == [4, 5, 0xA, 0x17], str([hex(o) for o in opset]))
    # NAND dispatch table words
    tbl = {i: W(0x4001BBA0 + 4 * i) for i in range(0x18)}
    check("A3 NAND ops: 4->0x4001BC58->0x4002DEE0, 5->0x4001BC68->0x4002C88C, 0xA->0x4001BCB8->0x4002CC34, 6->0x4001BC78->0x4002C9CC(nandFwWrite)",
          tbl[4] == 0x4001BC58 and tbl[5] == 0x4001BC68 and tbl[0xA] == 0x4001BCB8 and tbl[6] == 0x4001BC78
          and W(0x4001BC60) == 0xEB00489E and W(0x4001BC70) == 0xEB004305 and W(0x4001BCC0) == 0xEB0043DB
          and W(0x4001BC80) == 0xEB004351)
    # vfsOpen call-site flags across the whole slice (context for flags=0)
    words = []
    for o in range(0, len(UPD) & ~3, 4):
        for i in MD.disasm(UPD[o:o + 4], A.BASE + o):
            words.append(i)
    flg = collections.Counter()
    sites = {}
    for k, i in enumerate(words):
        if i.mnemonic == "bl" and i.op_str == "#0x4004061c":
            fl = None
            for j in range(k - 1, max(0, k - 10), -1):
                if words[j].mnemonic in ("mov", "movw") and words[j].op_str.startswith("r1,"):
                    fl = words[j].op_str.split("#")[1]
                    break
            flg[fl] += 1
            sites[i.address] = fl
    print("\n[census] vfsOpen(0x4004061C) call sites by flags (r1): %s ; F270's plain-file open 0x4000F408 uses %s; card-ISP read open 0x4000FD10 uses %s"
          % (dict(flg), sites.get(0x4000F408), sites.get(0x4000FD10)))
    check("A5 F270's plain-file open and the card-ISP's own read-open (0x4000FD10) use the same vfsOpen flags value (0)", sites.get(0x4000F408) == "0" and sites.get(0x4000FD10) == "0")
    # return-path census: branches to 0x4000FBD8 / FBDC / FBD4 and fallthrough
    exits = collections.defaultdict(list)
    for i in ins:
        if re.match(r"^b(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)?$", i.mnemonic) and i.op_str.startswith("#0x"):
            t = int(i.op_str.lstrip("#"), 16)
            if t in (0x4000FBD4, 0x4000FBD8, 0x4000FBDC, 0x4000F648, 0x4000FB14, 0x4000FB08, 0x4000F548):
                exits[t].append((i.address, i.mnemonic))
    print("\n[census] branches into the return block / error blocks:")
    for t, l in sorted(exits.items()):
        print("   ->%08x : %s" % (t, ", ".join("%08x(%s)" % x for x in l)))
    pops = [i.address for i in ins if i.mnemonic == "pop" and "pc" in i.op_str]
    check("A4 the only `pop {..,pc}` (return) in 0x4000F270 is 0x4000FBE4", pops == [0x4000FBE4], str([hex(p) for p in pops]))
    # r9/mov fp,#1 sites: every value written to fp / r0 right before return
    return ops


def cp15_scan():
    """direct-BL reachable (depth<=2) CP15 control/maintenance ops from the handoff routines"""
    print("\n[cp15] CP15 instruction census (mcr/mrc p15) inside the handoff chain's own code")
    spans = [("task 0x4000F1B0", 0x4000F1B0, 0x4000F26C), ("handoff 0x4001219C", 0x4001219C, 0x4001236C),
             ("trampoline 0x400123DC", 0x400123DC, 0x400124C8)]
    tot = 0
    for nm, lo, hi in spans:
        c = [i for i in disasm(lo, hi) if i.mnemonic in ("mcr", "mrc", "mcrr", "mrrc")]
        print("   %-24s %d CP15 ops in own code" % (nm, len(c)))
        tot += len(c)
    callee = [("0x4007E840 cache-clean wrapper", 0x4007E840, 0x4007E8C8), ("0x4007E8CC cache-inval wrapper", 0x4007E8CC, 0x4007E954),
              ("0x4008201C/14 -> 0x40081EF8 range op", 0x40081EF8, 0x40082000), ("0x400007C0", 0x400007C0, 0x400007EC)]
    for nm, lo, hi in callee:
        c = [i for i in disasm(lo, hi) if i.mnemonic in ("mcr", "mrc")]
        print("   %-34s %s" % (nm, "; ".join("%08x %s %s" % (i.address, i.mnemonic, i.op_str) for i in c[:6]) or "none"))
    sctlr = [i for lo, hi in [(0x4000F1B0, 0x4000F26C), (0x4001219C, 0x4001236C), (0x400123DC, 0x400124C8), (0x4007E840, 0x4007E9A8), (0x40081EF8, 0x40082000), (0x400007C0, 0x400007EC)]
             for i in disasm(lo, hi) if i.mnemonic == "mcr" and re.search(r"c1, c0, #0$", i.op_str)]
    check("C1 no SCTLR (mcr p15,0,Rt,c1,c0,0) write in the handoff chain's own code or its in-chain cache wrappers",
          not sctlr, "scope: those 6 spans only; the 0xB34 callee, 0x40068ED0, 0x40082868 etc. NOT scanned (indirect/other)")


def persist_scan():
    """bounded direct-call reachability from the F270 plain-file arm + the failure/return path: any known writer?"""
    print("\n[persist] direct BL/BLX-literal closure from roots, extent = forward-branch tracking (over-approx)")

    def fn_extent(a, limit=0x2000):
        end = a
        pending = a
        i = a
        while i < a + limit and i < A.BASE + len(UPD):
            w = W(i)
            end = i + 4
            cc = w >> 28
            if (w >> 25) & 7 == 5 and cc != 0xF:
                imm = w & 0xFFFFFF
                if imm & 0x800000:
                    imm -= 1 << 24
                t = i + 8 + (imm << 2)
                if not (w & 0x01000000) and t > pending and t < a + limit:
                    pending = t
            ret = (w & 0x0FFFFFF0) == 0x012FFF10 or ((w & 0x0FFF0000) == 0x08BD0000 and w & 0x8000)
            if ret and cc == 0xE and i >= pending:
                break
            if (w & 0xFFFFFFF0) == 0xE12FFF10 and i >= pending:
                break
            i += 4
        return a, i + 4

    def callees(a):
        lo, hi = fn_extent(a)
        out = set()
        L = disasm(lo, hi)
        for k, i in enumerate(L):
            if i.mnemonic == "bl":
                out.add(int(i.op_str.lstrip("#"), 16))
            if i.mnemonic == "b":
                t = int(i.op_str.lstrip("#"), 16)
                if t < lo or t >= hi:
                    out.add(t)
            # `ldr rX,[pc,#imm]` ... `blx rX` within 6 instructions: literal-pool indirect call
            m = re.match(r"(r\d+|ip|lr), \[pc, #(-?0x[0-9a-f]+)\]$", i.op_str) if i.mnemonic == "ldr" else None
            if m:
                reg = m.group(1)
                if any(x.mnemonic == "blx" and x.op_str == reg for x in L[k + 1:k + 7]):
                    v = W(i.address + 8 + int(m.group(2), 16))
                    if A.BASE <= v < A.BASE + len(UPD):
                        out.add(v)
        return out

    writers = {0x40040798: "vfsWrite", 0x4000FC70: "ISP entry", 0x400172AC: "ISP engine",
               0x4002C9CC: "nandFwWrite", 0x4002D4FC: "NAND rsv build (op1)", 0x4002CD2C: "NAND rsv (op7 area)",
               0x4002DCE8: "NAND op3"}
    roots = {"F270 body (not recursing into the boot task)": [F270],
             "task 0x4000F1B0": [TASK], "handoff 0x4001219C": [HND],
             "reboot block roots 0x40075EA4,0x400874E8,0x40069374": [0x40075EA4, 0x400874E8, 0x40069374],
             "CONTROL: monitor `isp` handler 0x40009DE4 (must hit)": [0x40009DE4]}
    res = {}
    for nm, rs in roots.items():
        seen, work, hits = set(), list(rs), set()
        # F270 body is scanned linearly (extent known); callees followed
        while work and len(seen) < 400:
            a = work.pop()
            if a in seen or not (A.BASE <= a < A.BASE + len(UPD)):
                continue
            seen.add(a)
            if a in writers:
                hits.add(a)
                continue
            if a == F270 and nm.startswith("F270"):
                cs_ = set(int(i.op_str.lstrip("#"), 16) for i in disasm(F270, F270_END) if i.mnemonic == "bl")
            else:
                cs_ = callees(a)
            for t in cs_:
                work.append(t)
        print("   %-52s funcs visited=%-3d known-writer hits=%s" % (nm, len(seen), sorted(hex(h) for h in hits) or "none"))
        res[nm] = hits
    check("P1 persistence scan has teeth: the control root (monitor `isp` handler 0x40009DE4) reaches the ISP entry 0x4000FC70/engine 0x400172AC",
          bool(res["CONTROL: monitor `isp` handler 0x40009DE4 (must hit)"] & {0x4000FC70, 0x400172AC}))
    check("P2 no known writer (vfsWrite/ISP/nandFwWrite/NAND rsv build/op3) reachable by direct BL / literal-blx from F270 body, the boot task, 0x4001219C, or the failure block roots",
          not any(res[k] for k in res if not k.startswith("CONTROL")),
          "scope: direct BL, tail B, and `ldr rX,=imm; blx rX`; NOT [r8+0x60] ops, NOT function-pointer tables (e.g. FS driver behind posix_*), NOT 0xB34")


# --------------------------------------------------------------------------
# Section B: scenarios
# --------------------------------------------------------------------------
def finish_fields(w):
    return {
        "desc_r4": w.S(0), "imem": w.S(4), "size_first": w.S(0xC), "buf": w.S(0x10),
        "size": w.S(0x14), "base": w.S(0x18), "sem": w.S(0x1C), "task_h": w.S(0x20),
    }


def good_flow(data, label, **kw):
    w = mk_world(data, **kw)
    out = full_run(w)
    return w, out


def scenario_plain():
    print("\n===== B. plain-file scenarios (r0=path 'D:\\firmware.brn', r1=0) =====")
    data = bytes((i * 7 + 3) & 0xFF for i in range(0x3010))
    w, out = good_flow(data, "good", sparse_over=None)
    v = w.verdict()
    f = finish_fields(w)
    print("   f270 status:", out["f270"], "| blocked in bootSem wait:", w.blocked, "| task:", out.get("task"))
    print("   prints:", v["prints"])
    print("   open:", v["open"], "devops:", v["devops"])
    print("   handoff struct @0x400A2CB8:", {k: hex(x) for k, x in f.items()})
    src, dst, ln = dma_summary(w)
    print("   DMA regs  src=%s dst=%s len=%s | blx 0xB34: %s | final jump: %s" % (
        [hex(x) for x in src], [hex(x) for x in dst], [hex(x) for x in ln],
        [e for e in w.events if e[0] == "blx_0xB34"], hex(w.handoff) if w.handoff else None))
    size_even = len(data) + (len(data) & 1)
    check("B1 plain file accepted by the model: open(path,flags=0) -> size -> seek(0) -> ONE read of the whole file -> task 'boot' -> sem wait",
          v["open"] == ((GOOD_PATH, 0),) and w.blocked and w.task[0] == "boot" and w.task[1] == TASK
          and ("read" in [e[0] for e in w.events]) and v["read"] == ((len(data), len(data)),))
    check("B2 load address = constant 0x40000000 for r1=0 (stored at [S+0x18]); no header field participates",
          f["base"] == 0x40000000 and f["size"] == len(data) and f["desc_r4"] == w.fd)
    check("B3 file bytes are read into a malloc'd buffer [S+0x10] (not directly to 0x40000000); buffer size = size rounded up to 0x200",
          f["buf"] != 0x40000000 and any(m[0] == ((len(data) + 0x1FF) & ~0x1FF) and m[1] == f["buf"] for m in w.mallocs),
          "buf=%#x" % f["buf"])
    check("B4 handoff: DMA phys src=buf&~0x40000000, dst=0, len=size rounded to even; final jump = 0x40000200 (not 0x40000000)",
          src == [f["buf"] & ~0x40000000] and dst == [0] and ln == [size_even] and w.handoff == 0x40000200
          and out.get("task") == "stop:jump")
    check("B5 on this arm the checksum arms 0x4000FAE0..FAFC (sum16) and 0x4000F984 (sum32) are NOT executed",
          not [e for e in w.events if e[0] in ("sum16", "sum32")])
    check("B6 every F270 print on the success arm: only the size print; no 'chksum', no 'Header read error' (op 0xA returned 0)",
          v["prints"][:1] == ("%s FW size [%d]Bytes",) and not any("chksum" in p or "Header" in p for p in v["prints"]))
    mm = [e for e in w.events if e[0] == "mmio_10004054"]
    check("B7 plain-file arm modifies MMIO 0x10004054 via 0x4006B1A4(r0=0x80,r1=0x82): sets bit7, clears bit1",
          mm and mm[0][3] == 0x80 and mm[0][4] == 0x82 and mm[0][2] == 0x80, str(mm))
    check("B8 device op used on the file arm: only op 0xA (reserved-block header READ); no op 5/4/0x17/6/1/3/7",
          v["devops"] == ((0xA,),) or v["devops"] == (0xA,) or [e[1] for e in w.events if e[0] == "devop"] == [0xA])
    ttb = [e for e in w.events if e[0] == "ttb_write"]
    print("   TTB write event:", ttb)
    return data


def scenario_invariance(data_main):
    print("\n--- B-controls: content invariance (the file arm makes no content decision) ---")
    base = None
    outs = []
    for lab, d in [("pattern", data_main), ("all-zero", bytes(len(data_main))), ("all-0xFF", b"\xFF" * len(data_main)),
                   ("ASCII 'SUNP BURN FILE' + zeros (BRN magic)", b"SUNP BURN FILE\0" + bytes(len(data_main) - 15)),
                   ("fake 'NAND RSV' header + junk", b" RSV" + bytes(len(data_main) - 4))]:
        w, out = good_flow(d, lab)
        v = w.verdict()
        f = finish_fields(w)
        key = (v["prints"], v["task"], v["devops"].__repr__(), f["size"], f["base"], w.handoff, out["f270"], out.get("task"))
        outs.append(key)
        print("   %-44s -> handoff=%s size=%#x" % (lab, hex(w.handoff) if w.handoff else None, f["size"]))
    check("B9 verdict identical for 5 different contents (incl. BRN magic, RSV header): the file arm is content-blind",
          len(set(outs)) == 1)
    # sensitivity: the same model DOES distinguish content on the checksum arms (see C-scenarios)


def scenario_errors(data):
    print("\n--- B-negatives: every rejection arm of the plain-file branch (model) ---")
    res = {}

    def run(label, **kw):
        files = kw.pop("files", {GOOD_PATH: data})
        w = World(files=files, **kw)
        st = w.run_f270(kw.get("path", GOOD_PATH), 0) if False else w.run_f270(GOOD_PATH, 0)
        v = w.verdict()
        res[label] = (st, w.cpu.r[0], v["prints"], w.blocked)
        print("   %-34s status=%-6s ret=%s blocked=%s prints=%s" % (label, st, w.cpu.r[0], w.blocked, v["prints"][-2:]))
        return w, st

    w, st = run("missing file", files={})
    check("N1 file absent -> '%s file open error' -> return 1 (never reaches handoff)", st == "return" and w.cpu.r[0] == 1 and not w.blocked
          and any("file open error" in p for p in w.verdict()["prints"]))
    w, st = run("empty file", files={GOOD_PATH: b""})
    check("N2 size 0 -> 'file Size is 0' -> return 1", st == "return" and w.cpu.r[0] == 1 and not w.blocked
          and any("Size is 0" in p for p in w.verdict()["prints"]))
    w, st = run("short read (cap 100 B)", read_cap=100)
    check("N3 vfsRead returns < size -> '%s read error' -> return 1", st == "return" and w.cpu.r[0] == 1 and not w.blocked
          and any("read error" in p for p in w.verdict()["prints"]))
    w, st = run("heap exhausted (top = base+0x20000)", heap_base=0x40400000, heap_top=0x40420000)
    check("N4 malloc failure on the burn loop / buffers -> 'Buffer create error' -> return 1",
          st == "return" and w.cpu.r[0] == 1 and not w.blocked and any(e[0] == "malloc_fail" for e in w.events))
    # file shorter heap but not tiny: imem buffer fail
    w, st = run("file bigger than heap", files={GOOD_PATH: bytes(0x200000)}, heap_base=0x40400000, heap_top=0x40500000)
    check("N5 image larger than the heap window -> malloc fail -> return 1 (size cap is the heap, not a constant)",
          st == "return" and w.cpu.r[0] == 1 and any(e[0] == "malloc_fail" for e in w.events))
    return res


def scenario_alt_r1(data):
    print("\n--- B-controls: r1 != 0 (monitor `boot <file> addr`) changes load/entry; r1==0 does not ---")
    w = mk_world(data)
    st = w.run_f270(GOOD_PATH, 0x40800000)
    w.run_task()
    src, dst, ln = dma_summary(w)
    print("   r1=0x40800000: base=%#x dst=%s final jump=%s" % (w.S(0x18), [hex(x) for x in dst], hex(w.handoff) if w.handoff else None))
    check("B10 r1=0x40800000 -> base 0x40800000, DMA dst phys 0x00800000, jump straight to r1 (no +0x200)",
          w.S(0x18) == 0x40800000 and dst == [0x800000] and w.handoff == 0x40800000)


def scenario_tokens():
    print("\n===== C. token / record scenarios (the same routine, other arms) =====")
    img = bytes((i * 5 + 1) & 0xFF for i in range(0x1000))
    exp = sum16(img)
    # :DEF_FW2 with correct 16-bit checksum
    dev = {("op4", 0xD): len(img), ("op4", 0xF): exp, "img": img}
    w = World(dev=dev)
    st = w.run_f270(":DEF_FW2", 0)
    blocked = w.blocked
    s16 = [e for e in w.events if e[0] == "sum16"]
    print("   :DEF_FW2 ok: blocked=%s sum16=%s devops=%s" % (blocked, s16, [e[1:] for e in w.events if e[0] == "devop"]))
    check("C2 :DEF_FW2 with matching byte-sum16 -> handoff (positive control for the checksum arm)", blocked and s16 and w.task)
    dev = {("op4", 0xD): len(img), ("op4", 0xF): (exp + 1) & 0xFFFF, "img": img}
    w = World(dev=dev)
    st = w.run_f270(":DEF_FW2", 0)
    print("   :DEF_FW2 sum off by one: status=%s ret=%s prints=%s" % (st, w.cpu.r[0], w.verdict()["prints"][-1:]))
    check("C3 :DEF_FW2 with expected sum16 off by one -> 'FW%d checksum error' -> return 1, no task (negative control bites)",
          st == "return" and not w.blocked and w.cpu.r[0] == 1 and any("checksum error" in p for p in w.verdict()["prints"]))
    # RAWCBOOT0 -> record string ':DEF_FW2', flags bit0 => word-sum compare at 0x4000F984..
    for lab, ck, expect_block in [("record sum32 ok", sum32(img), True), ("record sum32 off by one", (sum32(img) + 1) & 0xFFFFFFFF, False)]:
        rec = {"str": ":DEF_FW2", "off": 0, "size": len(img), "flags": 1, "cksum": ck}
        w = World(dev={"img": img}, rec=rec)
        st = w.run_f270(":RAWCBOOT0", 0x40000000)
        v = w.verdict()
        print("   :RAWCBOOT0 %-26s status=%s ret=%s blocked=%s prints=%s" % (lab, st, w.cpu.r[0], w.blocked, v["prints"][-2:]))
        check("C4 RAWCBOOT0/%s -> %s" % (lab, "handoff" if expect_block else "'chksum:%08x != %08x' then '%s read error', return 1 (record checksum mismatch REJECTS; it does not 'continue' to the handoff)"),
              w.blocked == expect_block and (expect_block or (st == "return" and w.cpu.r[0] == 1 and any("chksum" in p for p in v["prints"]) and any("read error" in p for p in v["prints"]))))
    # header read error is print-only
    dev = {("op4", 0xD): len(img), ("op4", 0xF): exp, "img": img, "op0a": 1}
    w = World(dev=dev)
    st = w.run_f270(":DEF_FW2", 0)
    check("C5 op 0xA returning nonzero prints 'Header read error' but the handoff still happens (print-only)",
          w.blocked and any("Header read error" in p for p in w.verdict()["prints"]))
    # plain file with header-read failing: same
    w = mk_world(bytes(0x1000), dev={"op0a": 1})
    st = w.run_f270(GOOD_PATH, 0)
    check("C6 plain file + op 0xA failure -> print-only, handoff still happens", w.blocked and any("Header read error" in p for p in w.verdict()["prints"]))


# --------------------------------------------------------------------------
# Section D: F107-lesson mutants: change WHAT IS READ, show the verdict changes
# --------------------------------------------------------------------------
def sig(w, out):
    f = finish_fields(w)
    src, dst, ln = dma_summary(w)
    v = w.verdict()
    rd_into = tuple(e[2] == f["buf"] for e in w.events if e[0] == "read")
    return (out["f270"], w.cpu.r[0] if out["f270"] == "return" else None, v["prints"], v["open"], v["read"], rd_into,
            f["size"], f["base"], f["desc_r4"], f["buf"] == f["imem"], tuple(src) and (src[0] == f["buf"] & ~0x40000000),
            tuple(dst), tuple(ln), w.handoff, len(w.mallocs), tuple(sorted(set(e[0] for e in w.events))))


def run_plain(data, patches=None, r1=0, **kw):
    w = mk_world(data, patches=patches, **kw)
    try:
        out = full_run(w, r1=r1)
    except A.Halt as e:
        out = {"f270": "HALT:" + str(e)[:40]}
    except A.Unmodelled as e:
        out = {"f270": "UNMODELLED:" + str(e)[:60]}
    return w, out


def enc_ldr_disp(word, newdisp):
    return (word & ~0xFFF) | newdisp


def mutants():
    print("\n===== D. mutants: change WHAT IS READ (offset/base/displacement/literal), not the branch =====")
    data = bytes((i * 7 + 3) & 0xFF for i in range(0x3010))
    w0, o0 = run_plain(data)
    base = sig(w0, o0)
    # no-op control
    w, o = run_plain(data, patches={0x4000F274: W(0x4000F274)})
    check("D0 control: patching a site with its own word leaves the verdict unchanged", sig(w, o) == base)
    cases = []

    def case(label, addr, newword, data_=None, r1=0, expect="differs", extra=None, **kw):
        d = data if data_ is None else data_
        wb, ob = run_plain(d, r1=r1, **kw)
        wm, om = run_plain(d, patches={addr: newword}, r1=r1, **kw)
        sb, sm = sig(wb, ob), sig(wm, om)
        ok = (sb != sm) if expect == "differs" else (sb == sm)
        print("   %-5s %08x %08x->%08x  %s" % ("PASS" if ok else "FAIL", addr, W(addr), newword, label))
        if not ok:
            print("        base:", sb); print("        mut :", sm)
        if extra:
            print("        ", extra(wb, ob, wm, om))
        RESULTS.append(("D:" + label, ok))
        cases.append((label, ok))
        return wb, ob, wm, om

    # M1 reads r0 (path ptr) instead of r1 in the 'default load address' test: r1=0 stays 0 -> load addr 0
    wb, ob, wm, om = case("M1 `cmp r1,#0`->`cmp r0,#0` (reads path ptr, not r1): load/entry address changes",
                          0x4000F274, 0xE3500000)
    print("          mutant base field = %#x (baseline %#x)" % (wm.S(0x18), wb.S(0x18)))
    # M2: the ':DEF_FW2' strcmp literal now points at the path string itself -> strcmp==0 -> token arm instead of file arm
    # literal at 0x4000F35C: ldr r1,[pc,#0x8a0] -> pool slot address:
    slot = 0x4000F35C + 8 + 0x8A0
    # write the path pointer into the pool slot (what is read changes, not the branch)
    case("M2 pool word read by strcmp(path,':DEF_FW2') := path pointer: path now 'equals' the token", slot, PATH_PTR)
    # M3: open result: subs r4,r0 -> subs r4,r1 (reads r1=0 not fd)
    case("M3 `subs r4,r0,#0`->`subs r4,r1,#0` (fd read from r1): open appears failed", 0x4000F40C, 0xE2514000)
    # M4: file size source: mov r5,r0 -> mov r5,r4 (size := fd)
    wb, ob, wm, om = case("M4 `mov r5,r0`->`mov r5,r4` (size read from fd reg): read length / handoff size change", 0x4000F438, 0xE1A05004)
    print("          mutant size field = %#x (baseline %#x)" % (wm.S(0x14), wb.S(0x14)))
    # M5: zero-size test reads fd instead of size
    case("M5 `cmp r5,#0`->`cmp r4,#0` with an EMPTY file: 'Size is 0' rejection disappears", 0x4000F5F4, 0xE3540000, data_=b"")
    # M6: load address read in the burn-loop bound: [sp,#0x1c] -> [sp,#0x18]
    case("M6 `ldr r2,[sp,#0x1c]`->`[sp,#0x18]` (loop bound reads 0 not load addr): heap burn count changes (3 MiB file)",
         0x4000F61C, enc_ldr_disp(W(0x4000F61C), 0x18), data_=bytes(0x300000), heap_base=0x40100000)
    # M7: read-length comparison base
    case("M7 `subs fp,r0,r5`->`subs fp,r0,r4`: read-count compare reads fd not size -> good read now rejected", 0x4000FA6C, 0xE050B004)
    # M8: read destination displacement: image buffer [r6+0x10] -> imem [r6+0x4]
    wb, ob, wm, om = case("M8 `ldr r1,[r6,#0x10]`->`[r6,#4]` at the vfsRead call: read lands in imem buffer, DMA src changes",
                          0x4000FA64, enc_ldr_disp(W(0x4000FA64), 4))
    # M9: size stored in handoff block
    case("M9 `str r5,[r6,#0x14]`->`str r5,[r6,#0x10]`: handoff size word not written where the task reads it", 0x4000FB78, enc_ldr_disp(W(0x4000FB78), 0x10))
    # M10: base stored in handoff block
    case("M10 `str r3,[r6,#0x18]`->`[r6,#0x1c]`: base word moved: task/stub read base 0", 0x4000FB7C, enc_ldr_disp(W(0x4000FB7C), 0x1C))
    # M11: the entry literal read by the stub (0x40000200) -> 0x40000300
    case("M11 literal word read by the stub `ldr r3,[pc,#0x18]` (0x400124D8) := 0x40000300: entry moves", 0x400124D8, 0x40000300)
    # M12: stub reads [struct+8] (base) instead of ... : `ldr r4,[r3,#8]` -> `[r3,#0xc]` in stub 0x400123E8
    case("M12 stub `ldr r4,[r3,#8]`->`[r3,#0xc]` (dest/entry read from the wrong handoff slot)", 0x400123E8, enc_ldr_disp(W(0x400123E8), 0xC))
    # M13: stub size slot
    case("M13 stub `ldr r5,[r3,#4]`->`[r3,#0]` (length read from the wrong slot)", 0x400123E4, enc_ldr_disp(W(0x400123E4), 0))
    # M14: the task passes [r4+0x10] as pispBuf: displacement 0x10 -> 0x4
    case("M14 task `ldr r0,[r4,#0x10]`->`[r4,#4]` at 0x4000F240 (image buffer slot read wrong): DMA src changes", 0x4000F240, enc_ldr_disp(W(0x4000F240), 4))
    # M15: the cmp #0x40000000 in the stub (which selects +0x200)
    case("M15 stub `cmp r4,#0x40000000`->`cmp r4,#0x40000004`: the +0x200 redirect no longer applies", 0x400124B0, 0xE3540103)
    # M16: fd test low byte -> use mask 0x7f0000 : fa34 ands r1,r4,#0xff -> ands r1,r4,#0xff00 (reads other bits): file arm now thinks fd==0 -> op5 arm
    case("M16 `ands r1,r4,#0xff`->`ands r1,r4,#0xff00` (fd byte read from wrong bits): file read arm replaced by device-op-5 arm",
         0x4000FA34, 0xE2141CFF)
    # M17: path pointer read for the token compares
    case("M17 (control, expected SAME) `mov r0,r7`->`mov r0,r8` at 0x4000F298: only the first token compare reads the device object; a path never matches either way",
         0x4000F298, 0xE1A00008, expect="same")
    case("M20 `ldr r1,[r6,#0x10]`->`[r7,#0x10]` at 0x4000FA64: read buffer BASE register changed (r6=state block -> r7=path string)", 0x4000FA64, 0xE5971010)
    case("M21 `str r4,[r6]`->`str r4,[r7]` at 0x4000FB74: descriptor stored through the wrong BASE register", 0x4000FB74, 0xE5874000)
    case("M18 `mov r1,#0`->`mov r1,#0x10` at 0x4000F3FC: vfsOpen flags read change (open event differs)", 0x4000F3FC, 0xE3A01010)
    case("M19 `mov r0,r7`->`mov r0,r8` at 0x4000F400: vfsOpen is given the device object, not the path -> open fails", 0x4000F400, 0xE1A00008)
    return cases


def mutants_checksum():
    print("\n--- D2: mutants on the checksum arms (token :DEF_FW2, matching sum16), reads changed ---")
    img = bytes((i * 5 + 1) & 0xFF for i in range(0x1000))
    exp = sum16(img)
    dev = {("op4", 0xD): len(img), ("op4", 0xF): exp, "img": img}

    def run(patches=None):
        w = World(dev=dict(dev), patches=patches)
        try:
            st = w.run_f270(":DEF_FW2", 0)
        except A.Unmodelled as e:
            return ("UNMODELLED", str(e)[:50]), w
        return (st, w.blocked, w.cpu.r[0] if st == "return" else None, tuple(w.verdict()["prints"][-1:])), w

    b, _ = run()
    ok0 = b[1] is True
    check("D2.0 baseline :DEF_FW2 matching checksum -> handoff", ok0, str(b))
    # cleaner: use a negative-checksum image so mutants that disable the compare are visible
    dev_bad = dict(dev)
    dev_bad[("op4", 0xF)] = (exp + 1) & 0xFFFF
    img2 = img[:0x0FF3]  # odd, unaligned length so sb != r5
    dev_odd = {("op4", 0xD): len(img2), ("op4", 0xF): sum16(img2), "img": img2, "pad": 0x55}

    def run2(devd, patches=None):
        w = World(dev=devd, patches=patches)
        try:
            st = w.run_f270(":DEF_FW2", 0)
        except A.Unmodelled as e:
            return "UNMODELLED", w
        return (st, w.blocked, w.cpu.r[0] if st == "return" else None), w

    g, _ = run2(dev_odd)
    check("D2.1 odd-length image with matching sum -> handoff (control)", g[1] is True, str(g))
    r, _ = run2(dev_odd, {0x4000FAE4: 0xE1A01009})
    check("D2.2 mutant `mov r1,r5`->`mov r1,sb` (sum length read from the aligned size): matching image now REJECTED", r[1] is False and r[0] == "return", str(r))
    r, _ = run2(dev_odd, {0x4000FAE0: enc_ldr_disp(W(0x4000FAE0), 4)})
    check("D2.3 mutant `ldr r0,[r6,#0x10]`->`[r6,#4]` (sum buffer base read wrong): matching image now REJECTED", r[1] is False and r[0] == "return", str(r))
    r, _ = run2(dev_odd, {0x4000FAEC: enc_ldr_disp(W(0x4000FAEC), 0x14)})
    check("D2.4 mutant `ldr r2,[sp,#0x10]`->`[sp,#0x14]` (expected value read from wrong slot): matching image now REJECTED", r[1] is False and r[0] == "return", str(r))
    r, _ = run2({**dev_odd, ("op4", 0xF): (sum16(img2) + 1) & 0xFFFF}, {0x4000FAF4: 0xE1500003})
    check("D2.5 mutant `cmp r0,r2`->`cmp r0,r3` with a WRONG expected sum: bad image now ACCEPTED (compare neutralised)", r[1] is True, str(r))
    # record arm mutants
    img3 = bytes((i * 3) & 0xFF for i in range(0x1000))
    ck = sum32(img3)

    def run3(rec, patches=None):
        w = World(dev={"img": img3}, rec=rec, patches=patches)
        st = w.run_f270(":RAWCBOOT0", 0x40000000)
        return (st, w.blocked), w

    rec = {"str": ":DEF_FW2", "off": 0, "size": len(img3), "flags": 1, "cksum": ck}
    g, _ = run3(rec)
    check("D3.0 RAWCBOOT0 record, matching sum32 -> handoff (control)", g[1] is True)
    r, _ = run3(rec, {0x4000F994: enc_ldr_disp(W(0x4000F994), 0x98)})
    check("D3.1 mutant `ldr r2,[r6,#0x9c]`->`[r6,#0x98]` (stored checksum read from wrong field): matching record now REJECTED", r[1] is False)
    r, _ = run3({**rec, "cksum": (ck + 1) & 0xFFFFFFFF}, {0x4000F994: enc_ldr_disp(W(0x4000F994), 0x98)})
    print("      (wrong checksum + mutated field read: blocked=%s)" % r[1])
    rec_nof = {**rec, "flags": 0, "cksum": (ck + 5) & 0xFFFFFFFF}
    g2, _ = run3(rec_nof)
    check("D3.2 flags bit0 clear => the record checksum is NOT checked (wrong cksum accepted)", g2[1] is True)
    r, _ = run3(rec_nof, {0x4000F978: enc_ldr_disp(W(0x4000F978), 0x3C)})
    print("      (mutant flags read from +0x3c instead of +0x38: blocked=%s)" % r[1])
    bad = {**rec, "cksum": (ck + 1) & 0xFFFFFFFF}
    g3, _ = run3(bad)
    r3, _ = run3(bad, {0x4000F978: enc_ldr_disp(W(0x4000F978), 0x3C)})
    check("D3.3 wrong-checksum record is REJECTED; mutant `ldr r3,[r6,#0x38]`->`[r6,#0x3c]` at 0x4000F978 (flags read from the wrong field) makes it ACCEPTED",
          g3[1] is False and r3[1] is True, "base blocked=%s mutant blocked=%s" % (g3[1], r3[1]))


def cap_class(m):
    if m in ("blo", "bls", "blt", "ble"):
        return "b"
    if re.match(r"^bl(eq|ne|cs|hs|cc|mi|pl|vs|vc|hi|ge|gt)?$", m):
        return "bl"
    if re.match(r"^b(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)?$", m):
        return "b"
    if re.match(r"^blx(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)?$", m):
        return "blx_reg"
    if re.match(r"^bx", m):
        return "bx"
    if re.match(r"^(ldr|str)(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)?b?(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)?$", m):
        return "ldst"
    if re.match(r"^(ldr|str)(h|sh|sb)", m):
        return "halfword"
    if re.match(r"^(push|pop|ldm|stm)", m):
        return "ldm"
    for k in ("movw", "movt", "ubfx", "mrs", "msr"):
        if m.startswith(k):
            return k
    if m.startswith("cps"):
        return "cps"
    if m in ("dsb", "isb", "dmb"):
        return "barrier"
    return "dp"


def decoder_crosscheck():
    print("\n===== G. interpreter vs Capstone on every word the interpreter executed =====")
    pcs = set()
    for c in ALL_CPUS:
        pcs |= c.pcs
    bad = []
    for pc in sorted(pcs):
        w = struct.unpack("<I", UPD[pc - A.BASE:pc - A.BASE + 4])[0] if pc - A.BASE < len(UPD) else None
        if w is None:
            continue
        ins = list(MD.disasm(UPD[pc - A.BASE:pc - A.BASE + 4], pc))
        if not ins:
            bad.append((hex(pc), hex(w), "capstone cannot decode"))
            continue
        if A.classify(w) != cap_class(ins[0].mnemonic):
            bad.append((hex(pc), hex(w), A.classify(w), ins[0].mnemonic))
    check("G1 class(interpreter) == class(Capstone) on all %d distinct executed UPD words" % len(pcs), not bad, str(bad[:5]))
    # tiny semantic self-tests of flag handling (hand-assembled words, run on a throw-away image)
    img = struct.pack("<8I", 0xE1500001,  # cmp r0,r1
                      0xE0502001,          # subs r2,r0,r1
                      0xE2903001,          # adds r3,r0,#1
                      0xE1A00000, 0xE1A00000, 0xE1A00000, 0xE1A00000, 0xE1A00000)

    def flags(r0, r1, word):
        m = A.Mem(struct.pack("<I", word) + bytes(60), [])
        c = A.CPU(m)
        c.r[0], c.r[1], c.r[15] = r0, r1, A.BASE
        c.step()
        return (c.N, c.Z, c.C, c.V, c.r[2], c.r[3])
    t = [
        (flags(5, 7, 0xE1500001)[:4], (1, 0, 0, 0)), (flags(7, 7, 0xE1500001)[:4], (0, 1, 1, 0)),
        (flags(0x80000000, 1, 0xE1500001)[:4], (0, 0, 1, 1)), (flags(0, 0, 0xE1500001)[:4], (0, 1, 1, 0)),
        (flags(0xFFFFFFFF, 0, 0xE2903001)[:4], (0, 1, 1, 0)), (flags(0x7FFFFFFF, 0, 0xE2903001)[:4], (1, 0, 0, 1)),
        (flags(3, 5, 0xE0502001)[4], 0xFFFFFFFE), (flags(0xF0, 0, 0xE2100003)[:4], (0, 1, 0, 0)),  # ands r0,r0,#3
    ]
    check("G2 interpreter flag self-tests (cmp/subs/adds/ands on 8 edge cases incl. borrow and signed overflow)", all(a == b for a, b in t), str([(a, b) for a, b in t if a != b]))


# --------------------------------------------------------------------------
# Section E: stock APP slice / container
# --------------------------------------------------------------------------
def scenario_app():
    print("\n===== E. stock APP slice as a plain file (model) =====")
    sz = len(APP)
    w = mk_world(APP, heap_base=0x40400000, heap_top=0x7F000000, sparse_over=0x400000)
    out = full_run(w)
    f = finish_fields(w)
    src, dst, ln = dma_summary(w)
    nburn = sum(1 for m in w.mallocs if m[0] == 0x10000)
    print("   size=%#x burn-loop mallocs(0x10000)=%d  base=%#x  jump=%s DMA chunks=%d first dst=%#x last len=%#x" % (sz, nburn, f["base"], hex(w.handoff), len(ln), dst[0], ln[-1]))
    contiguous = dst == [i * 0x100000 for i in range(len(dst))] and src == [(f["buf"] & ~0x40000000) + i * 0x100000 for i in range(len(src))]
    check("E1 APP slice (14,910,464 B) passes every check on the file arm in the model: DMA in %d chunks of <=1 MiB, contiguous, total %#x = size; jump 0x40000200 (heap window assumed 0x40400000..0x7F000000: UNKNOWN on hardware)" % (len(ln), sum(ln)),
          w.blocked and w.handoff == 0x40000200 and sum(ln) == sz and contiguous and f["size"] == sz)
    ent = struct.unpack("<II", APP[0x200:0x208])
    print("   APP file offset 0x200 words: %08x %08x ; UPD file offset 0x200 words: %08x %08x" % (ent + struct.unpack("<II", UPD[0x200:0x208])))
    check("E2 both slices carry a code stub at offset 0x200 (the +0x200 entry): `mov r0,#0x10000000; orr r2,r0,#0x1000`",
          ent == (0xE3A00201, 0xE3802A01) and struct.unpack("<II", UPD[0x200:0x208]) == (0xE3A00201, 0xE3802A01))
    # also : APP contains a 0x200 'header'? bytes 0x1f0..0x1ff are zero
    check("E3 APP/UPD bytes [0x1F0,0x200) are zero (consistent with a 0x200 pad, not a populated header)",
          APP[0x1F0:0x200] == bytes(16) and UPD[0x1F0:0x200] == bytes(16))
    # container
    cp = os.path.join(A.repo_root(), "firmware/original/2.00/FPUPDATE.DAT")
    if os.path.exists(cp):
        sz_c = os.path.getsize(cp)
        with open(cp, "rb") as fh:
            head = fh.read(0x210)
        print("   FPUPDATE.DAT 2.00: size=%d, first 16 B=%s, offset 0x200 words=%08x %08x" % (sz_c, head[:16].hex(), *struct.unpack("<II", head[0x200:0x208])))
        wc = World(files={GOOD_PATH: _Lazy(sz_c)}, heap_base=0x40400000, heap_top=0x7F000000, sparse_over=0x400000)
        out = full_run(wc)
        fc = finish_fields(wc)
        print("   model (container size, heap to 0x7F000000): blocked=%s size=%#x jump=%s" % (wc.blocked, fc["size"], hex(wc.handoff) if wc.handoff else None))
        check("E4 FPUPDATE.DAT (as a raw file) passes the file arm's checks in the model if the heap window permits its size; entry = container+0x200 (= first-stage slice offset 0)",
              wc.blocked and wc.handoff == 0x40000200 and fc["size"] == sz_c)
        wc2 = World(files={GOOD_PATH: _Lazy(sz_c)}, heap_base=0x40400000, heap_top=0x4C000000, sparse_over=0x400000)
        st = wc2.run_f270(GOOD_PATH, 0)
        check("E5 same container with a 192 MiB heap window: malloc fails -> return 1 (the cap is DRAM/heap size, UNKNOWN)", st == "return" and not wc2.blocked and wc2.cpu.r[0] == 1)
        # relocation argument: UPD literal pools hold absolute 0x4000xxxx addresses
        lits = sum(1 for i in range(0, 0x2000, 4) if (struct.unpack("<I", UPD[i:i + 4])[0] >> 24) == 0x40)
        print("   UPD first 0x2000 bytes: %d words with top byte 0x40 (absolute link-address literals)" % lits)
    else:
        print("   (FPUPDATE.DAT not present; container rows skipped)")


class _Lazy:
    """file of given size whose content is irrelevant (the arm is content-blind); first 64 KiB zero."""

    def __init__(self, n):
        self.n = n

    def __len__(self):
        return self.n

    def __getitem__(self, s):
        if isinstance(s, slice):
            a = s.start or 0
            b = min(s.stop if s.stop is not None else self.n, self.n)
            return bytes(max(0, min(b - a, 0x10000)))
        raise TypeError


# --------------------------------------------------------------------------
# Section F: caller side (Q4)
# --------------------------------------------------------------------------
def caller_side():
    print("\n===== F. after 'FW boot error %x' (caller 0x40001084 ...) =====")
    seq = [0x40001084, 0x40001088, 0x4000108C, 0x40001090, 0x40001094, 0x40001098, 0x400010BC, 0x400010C0, 0x400010C4, 0x400010E4, 0x400010E8]
    for a in seq:
        i = list(MD.disasm(UPD[a - A.BASE:a - A.BASE + 4], a))[0]
        print("   %08x %08x %s %s" % (a, W(a), i.mnemonic, i.op_str))
    # direct MMIO stores in the block
    st = [(i.address, i.mnemonic, i.op_str) for i in disasm(0x40001094, 0x400010C4) if i.mnemonic.startswith("str")]
    print("   direct stores 0x40001094..0x400010C4:", st)
    check("F1 the block after 'FW boot error' contains no 'reboot' print and no store to [0x1000003C] (the cardISP-success reset trigger at 0x40001064..6C is on another path)",
          W(0x40001068) == 0xE3A03201 and W(0x4000106C) == 0xE583203C and not any(a in (0x40001068, 0x4000106C) for a, _, _ in st)
          and not any("#0x3c" in o for _, _, o in st))
    # 0x400874E8 nature: 0x4006A064 -> 0x40069ECC writes the 0x10015000 bank with strings hal_dram_mon.c
    strs = [W(0x40069FB4 + 0), ]
    has = b"hal_dram/hal_dram_mon.c" in UPD and b"$unp_0.7.14_sysboot" in UPD
    check("F2 0x400874E8 -> 0x4006A064 -> 0x40069ECC is DRAM-monitor channel config (strings 'hal_dram/hal_dram_mon.c', 'low(0x%08x)>high(0x%08x)', channel name '$unp_0.7.14_sysboot'; MMIO bank 0x10015000): not a reset (PROVISIONAL role)", has)
    # the dispatch returns into the thread entry which tail-calls 0x400007F4 (monitor)
    check("F3 0x400009C4 returns to 0x40001394 -> tail `b 0x400007F4` (monitor 'Cmd' creation 0x40009CA0) : no reset in the direct path", W(0x40001398) == 0xEAFFFD15)


def main():
    pin_check()
    census()
    cp15_scan()
    persist_scan()
    d = scenario_plain()
    scenario_invariance(d)
    scenario_errors(d)
    scenario_alt_r1(d)
    scenario_tokens()
    mutants()
    mutants_checksum()
    scenario_app()
    caller_side()
    decoder_crosscheck()
    n_fail = [n for n, ok in RESULTS if not ok]
    print("\nSUMMARY: %d checks, %d FAIL" % (len(RESULTS), len(n_fail)))
    for n in n_fail:
        print("  FAIL:", n)
    sys.exit(1 if n_fail else 0)


if __name__ == "__main__":
    main()
