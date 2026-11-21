#!/usr/bin/env python3
"""T-136 helpers: read-only ELF32/ARM census and call-graph utilities for
`AbilityWiFi` from the approved 2.00 SquashFS slice.

Design constraints
------------------
* Fail closed on BOTH the SquashFS slice SHA-256 and the extracted
  `AbilityWiFi` SHA-256 before any analysis.
* Build on the existing T-125 ELF32 parser (`t125_elflib.Elf`) instead of a
  second copy; the A32 primitives used for assertions live there and were
  independently validated in T-125/T-128.
* No Capstone dependency is required by this module: every structural fact
  (PLT mapping, branch targets, literal targets, move-wide immediates) is
  decoded from raw little-endian words with explicit masks.  Capstone is only
  used by the exploratory helpers.
* Nothing here writes files; all output is stdout or returned data.

Function-start heuristic (recorded as a limitation, not a claim):
  BL / BLX(imm) targets, `push {..., lr}` prologues, and pointers stored in
  `.data.rel.ro` / `.data` that fall inside `.text`.
  A function-start set built this way can include literal-pool words that
  happen to look like a prologue and can miss functions reached only through
  computed or register-indirect calls.  Every report claim that depends on a
  boundary is cross-checked against an explicit BL edge or prologue.
"""
import hashlib
import struct
import sys
import os

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from t125_elflib import (  # noqa: E402
    Elf, is_bl, is_b, branch_target, is_movw, is_movt, movw_imm, movt_imm,
    is_ldr_literal, ldr_literal_target, mov_imm,
)

SLICE_PATH = "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"
SLICE_SHA256 = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"

# Extracted with:
#   unsquashfs -no-xattrs -no-progress -d <approved temp>/rootfs \
#     firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin
# Path recorded here is the approved temp path; --binary may override it, but
# the hash is always enforced.
BINARY_PATH = ("/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/"
               "T/opencode/abilitywifi-t136/rootfs/usr/sbin/AbilityWiFi")
BINARY_SHA256 = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_inputs(binary_path=BINARY_PATH):
    """Fail closed. Returns (slice_hash, binary_hash)."""
    if not os.path.exists(SLICE_PATH):
        raise SystemExit("FATAL: missing SquashFS slice %s" % SLICE_PATH)
    sh = sha256_file(SLICE_PATH)
    if sh != SLICE_SHA256:
        raise SystemExit("FATAL: slice hash mismatch %s != %s"
                         % (sh, SLICE_SHA256))
    if not os.path.exists(binary_path):
        raise SystemExit("FATAL: missing extracted binary %s" % binary_path)
    bh = sha256_file(binary_path)
    if bh != BINARY_SHA256:
        raise SystemExit("FATAL: AbilityWiFi hash mismatch %s != %s"
                         % (bh, BINARY_SHA256))
    return sh, bh


class Image:
    def __init__(self, path=BINARY_PATH):
        self.elf = Elf(path)
        self.data = self.elf.data
        self.text_va, self.text = self.elf.text()
        self.text_lo = self.text_va
        self.text_hi = self.text_va + len(self.text)
        self.words = [struct.unpack_from("<I", self.text, 4 * k)[0]
                      for k in range(len(self.text) // 4)]
        self._build_plt()
        self._build_funcs()

    # ---------------------------------------------------------------- PLT map
    def _build_plt(self):
        sym = self.elf.dynsym()
        rel = self.elf.sec(".rel.plt")
        self.import_names = []
        for j in range(rel["size"] // 8):
            info = struct.unpack_from("<I", self.data, rel["off"] + j * 8 + 4)[0]
            self.import_names.append(sym[info >> 8]["name"])
        # PLT0 is 20 bytes (4 insns + GOT offset); entries are 12 bytes.
        self.plt_base = self.elf.sec(".plt")["addr"] + 20
        assert self.plt_base + 12 * len(self.import_names) == \
            self.elf.sec(".plt")["addr"] + self.elf.sec(".plt")["size"], \
            "PLT geometry mismatch"
        self.name2stub = {n: self.plt_base + 12 * j
                          for j, n in enumerate(self.import_names)}
        self.stub2name = {v: k for k, v in self.name2stub.items()}

        # call sites: direct BL to a PLT stub
        self.import_sites = {}
        for k, w in enumerate(self.words):
            if is_bl(w):
                tgt = branch_target(w, self.text_lo + 4 * k)
                if tgt in self.stub2name:
                    self.import_sites.setdefault(self.stub2name[tgt], []).append(
                        self.text_lo + 4 * k)

    # ------------------------------------------------------ function indexing
    def _build_funcs(self):
        starts = set()
        self.direct_calls = []  # (insn_va, target_va)
        for k, w in enumerate(self.words):
            va = self.text_lo + 4 * k
            if is_bl(w):
                t = branch_target(w, va)
                self.direct_calls.append((va, t))
                if self.text_lo <= t < self.text_hi:
                    starts.add(t)
            # BLX(imm): cond != 0xF, 1111 101H imm24
            if (w >> 25) & 0x7F == 0b1111101 and (w >> 28) != 0xF:
                imm = w & 0xFFFFFF
                if imm & 0x800000:
                    imm -= 1 << 24
                t = ((va + 8) & ~3) + (imm << 2) + (((w >> 24) & 1) << 1)
                self.direct_calls.append((va, t))
                if self.text_lo <= t < self.text_hi:
                    starts.add(t)
            # STMDB sp!, {..., lr}
            if (w & 0xFFFF4000) == 0xE92D4000:
                starts.add(va)
        # pointer tables that can be resolved statically
        for secname in (".data.rel.ro", ".data"):
            s = self.elf.sec(secname)
            for off in range(0, s["size"] - 3, 4):
                v = struct.unpack_from("<I", self.data, s["off"] + off)[0]
                if self.text_lo <= v < self.text_hi:
                    starts.add(v)
        self.func_starts = sorted(starts)
        import bisect

        def func_of(va):
            i = bisect.bisect_right(self.func_starts, va) - 1
            return self.func_starts[i] if i >= 0 else None

        self.func_of = func_of
        # callers/callees per *containing function* (direct edges only)
        self.callers = {}
        self.callees = {}
        for va, t in self.direct_calls:
            f = func_of(va)
            if f is None:
                continue
            self.callees.setdefault(f, set()).add(t)
            if self.text_lo <= t < self.text_hi:
                self.callers.setdefault(t, set()).add(f)
        self.callers = {k: sorted(v) for k, v in self.callers.items()}
        self.callees = {k: sorted(v) for k, v in self.callees.items()}

    def direct_callers(self, target):
        return sorted(self.callers.get(target, []))

    def call_sites_to(self, target):
        """BL sites whose target is exactly `target`."""
        return sorted(va for va, t in self.direct_calls if t == target)

    # ------------------------------------------------------------- scanning
    def movwide_pairs(self):
        """(insn_va, value) for movw/movt pairs within 6 instructions."""
        out = []
        n = len(self.words)
        for k in range(n):
            if not is_movw(self.words[k]):
                continue
            rd = (self.words[k] >> 12) & 0xF
            lo = movw_imm(self.words[k])
            for j in range(1, 7):
                if k + j >= n:
                    break
                w = self.words[k + j]
                if is_movt(w) and ((w >> 12) & 0xF) == rd:
                    out.append((self.text_lo + 4 * k,
                                (movt_imm(w) << 16) | lo))
                    break
        return out

    def ldr_literals(self):
        """(insn_va, value) for LDR-literal whose pool word is file-backed."""
        out = []
        for k, w in enumerate(self.words):
            if not is_ldr_literal(w):
                continue
            _, tgt = ldr_literal_target(w, self.text_lo + 4 * k)
            try:
                out.append((self.text_lo + 4 * k, self.elf.u32(tgt)))
            except KeyError:
                pass
        return out

    def cstr(self, va, n=120):
        return self.elf.cstr_at(va, n)

    def section_words(self, name):
        s = self.elf.sec(name)
        return [struct.unpack_from("<I", self.data, s["off"] + o)[0]
                for o in range(0, s["size"] - 3, 4)]

    # ------------------------------------------------------------- graph ops
    def reachable(self, roots, max_depth=40, limit=200000):
        """Forward reachability over direct BL edges only (not transitive
        through register-indirect calls). Returns set of function starts."""
        seen = set()
        frontier = list(roots)
        depth = 0
        while frontier and depth < max_depth and len(seen) < limit:
            nxt = []
            for va in frontier:
                if va in seen:
                    continue
                seen.add(va)
                for t in self.callees.get(va, []):
                    if self.text_lo <= t < self.text_hi and t not in seen:
                        nxt.append(t)
            frontier = nxt
            depth += 1
        return seen

    def ancestors(self, target, max_depth=40):
        """Backward reachability over direct BL edges."""
        seen = set()
        frontier = [target]
        depth = 0
        while frontier and depth < max_depth:
            nxt = []
            for va in frontier:
                if va in seen:
                    continue
                seen.add(va)
                for c in self.callers.get(va, []):
                    if c not in seen:
                        nxt.append(c)
            frontier = nxt
            depth += 1
        return seen

    def path(self, src, dst, max_depth=30):
        """Shortest direct-call path src -> dst (function starts), or None."""
        if src == dst:
            return [src]
        seen = {src}
        q = [[src]]
        for _ in range(max_depth):
            nq = []
            for p in q:
                for t in self.callees.get(p[-1], []):
                    if t == dst:
                        return p + [t]
                    if t not in seen and self.text_lo <= t < self.text_hi:
                        seen.add(t)
                        nq.append(p + [t])
            q = nq
            if not q:
                break
        return None
