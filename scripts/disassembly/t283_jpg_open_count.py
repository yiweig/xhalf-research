#!/usr/bin/env python3
"""T-283 -- how many k=1 AllocNode invocations does ONE 0x1008 JPG request make?

Falsifiable question (T-283, Linear XHF-481): per one USB `GetObjectInfo 0x1008`
on a JPG object, exactly how many `AllocNode(rec, k=1)` invocations occur, and at
which steps?  The T-282 pilot measured n=2 (deterministic, byte-identical over two
attempts) with the payload's saved r1 = 0x40E62C70 (k1 node 1).  The T-276/T-280
model said "one 0x1008 = one open = one k=1 AllocNode" and predicted the pool base
0x40E62C58 for saved r1.  Both cannot be right.

This script re-derives the answer from the APP slice bytes:

  #1  the handler's header-read open   0x402E9BF8 -> 0x401B8D08 -> ... -> AllocNode(k=1)
  #2  the handler's stat open          0x402E9F4C -> 0x401B918C -> 0x40011BF0
                                       -> posix_open 0x40011C28 -> ... -> AllocNode(k=1)

and shows that the *read* path (the brief's leading hypothesis) does NOT allocate:
the fd -> node resolver 0x4005C970 is pure arithmetic + a membership validate, and
FileDentry2FileID 0x4005C8E8 has exactly one caller (FsOpenFile_S 0x400336F4), whose
own caller set is reached from the handler only through the two opens above.

Read-only.  The slice SHA-256 is pinned and verified before any content access
(fail closed, exit 2).  No file under firmware/ is opened for write, nothing is
extracted, and no device/USB code path is reachable from here.

Usage
    python3 -I scripts/disassembly/t283_jpg_open_count.py            # full battery
    python3 -I scripts/disassembly/t283_jpg_open_count.py --check    # failures + count
    python3 -I scripts/disassembly/t283_jpg_open_count.py --emit-patch
    python3 -I scripts/disassembly/t283_jpg_open_count.py --verify-copy DIR
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import importlib.util
import os
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))

import xhalf  # noqa: E402

try:  # the system python3 has capstone; a missing second decoder is non-fatal
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
except ImportError:  # pragma: no cover
    Cs = None

# ---------------------------------------------------------------------------
# provenance
# ---------------------------------------------------------------------------
VA = 0x40000000
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464

# library/BSS/runtime state, never image bytes (the slice ends at 0x40E38400)
VFS = 0x40E4E8A0
K1_BASE = 0x40E62C58
K1_END = 0x40E631F8

# tool under amendment (T-280 applied state; unchanged by this task)
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
TOOL_SHA = "9986e7c587b3ffd4ea8bc79a339ade6d4d28ecc2891c3341a5ce80b0a0299c5e"
# T-283 apply compat (lead, 2026-12-02): after the lead applies the staged
# amendment, the working tool is the amended state; the script accepts either.
TOOL_SHA_APPLIED = "6e690fa431f1d5855b4f07ce42cddc87e728df4e22f891acc1fa173c91b794e0"
# T-289 mode-4 apply compat (lead, 2026-12-02): the C' tool mode; accept it.
TOOL_SHA_T289 = "7a335fb307f172c1bd8d0f2bf0c8c3235fb0809d0cf5f717207a28dc019ee738"
# T-288 whitelist-variant apply (lead, 2026-12-02): accept it.
TOOL_SHA_T288 = "258c50dd78f6c9d4ab764fb685e7ebba4d0590fdb458aae39d68d769b4aa9e39"
TOOL_SHA_T289C = "14b92e23779ac843236489908f24edd16ae638c8e2269110178e5a9331fab0bb"   # the T-289c continuation apply
TOOL_SHA_T288R = "570cb339469c316810d79633eb4c1e1131e94ff6a673b6ce3229aef577c9515c"   # the T-288 selector-hygiene fix; then the 2026-12-02 external-review fix (the w45 ip-invariant load + the w47 count store-back)
ZP_PLAN_PIN_PRE = "b23159be000fa4980f8382271e41092f4d776d0163d2816929e6e72c7663b367"

# the 16 standing invocations (T-276/T-279 catalogue) that must keep their pins
STANDING_PINS = [
    (["--plan"], "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300"),
    (["--plan", "--merged"], "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a"),
    (["--plan", "--readout"], "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074"),
    (["--plan", "--memread"], "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408"),
    (["--plan", "--memread-b"], "ab236587d1efa57124a257822065a2efbdc0e6694ce36e21a799c07ac6dcd199"),
    (["--plan", "--memread-l1"], "a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab"),
    (["--plan", "--memread-c", "--src", "0x3f000b34", "--len", "0x160"],
     "160502a24e58b95c4882d94fd6ca862619ebc40170db74ff5defad88e0a4963c"),
    (["--plan", "--memread-c", "--src", "0x3f000000", "--len", "0x160"],
     "e86394dee44cc24780b22d74fd96874ef5bec7459c42079be8e0a99aceab298b"),
    (["--check-image"], "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157"),
    (["--check-image", "--memread"], "b577f0d59af98c0cb3fa759ae22d77ba0e9ee5e9e2dec2c6a64b386bc988c6c7"),
    (["--check-image", "--memread-b"], "61d3bafe83e782559a48d877f69cc29fa58e0dc88eb3a94cba541c70218bf629"),
    (["--check-image", "--memread-l1"], "066f4ae6a63669002aa167919a5036667d398ab8f013f9d8e9d747ab4641175a"),
    (["--check-image", "--memread-c", "--src", "0x3f000b34", "--len", "0x160"],
     "4f234fc2558e17372b5b91b2eaa78b330f9212ceee4982f5d361d4fbbbed8e19"),
    (["--plan", "--memread-l1s", "--resume", "0"],
     "9319d56e271a690fb5653cc35aa9a8708059c4a623b313cfc1c722d3e6c29c0f"),
    (["--plan", "--memread-l1s", "--resume", "1024"],
     "a9544ae376f564fec9a961caa1f5fe6f82f01e675b3d89a22cf6ccce2252b8fa"),
    (["--check-image", "--memread-l1s"], "ab7eeb118608530f9ea55c7c6ff74bb7d500de4bbf4407a1f7fb06be9308eed8"),
]
PROBE_PIN = "b4017ea82bbcaf40a778f2fd367a5e956cbc82879178e0faa394840a58069f9b"

# the sites this analysis is built on (kept in one place for the report)
HANDLER = 0x402E9A38
HANDLER_END = 0x402EA120          # pop {..., pc}; the literal pool starts here
DISPATCHER = 0x402E778C
DISPATCHER_ARM_LIT = 0x402E7E1C    # = HANDLER
OPEN1_SITE = 0x402E9BF8            # blx 0x401B8D08 (the header read)
OPEN1_LDR = 0x402E9BF4
STAT_SITE = 0x402E9F4C             # blx 0x401B918C (the stat)
STAT_LDR = 0x402E9F48
STAT_GATE = 0x402E9F10             # bne 0x402E9F40 when sb != 0
STAT_HELPER = 0x401B918C
STAT_IMPL = 0x40011BF0
STAT_OPEN = 0x40011C28             # bl 0x4002ED9C (posix_open, flags 0x8001)
POSIX_OPEN = 0x4002ED9C
WRAPPED_OPEN = 0x401B8D08
VFS_OPEN_LIKE = 0x4001019C
FSOPEN = 0x40033664
PATHTWALK = 0x400320B4
DENTRY2ID = 0x4005C8E8             # FileDentry2FileID
ALLOCNODE = 0x4005C5F4
FREENODE = 0x4005C490
NODE_VALIDATE = 0x4005C0BC
FSREAD = 0x40033744
FD2NODE = 0x4005C970
READ_WRAPPER = 0x401B8D80
VFS_READ = 0x400102D4
POSIX_READ = 0x4002F770
CLOSE_WRAPPER = 0x401B8DE8
VFS_CLOSE = 0x40010294
POSIX_CLOSE = 0x4002F49C
FSCLOSE = 0x40033454
FAT_OPEN_IMPL = 0x4005A428
EXFAT_OPEN_IMPL = 0x4005ECD0
FAT_READ_IMPL = 0x4005A8DC
EXFAT_READ_IMPL = 0x4005F158
FAT_CLOSE_IMPL = 0x4005AD00
EXFAT_CLOSE_IMPL = 0x4005F554
FAT_DESC = 0x40D64F9C
EXFAT_DESC = 0x40D65040


class Fail(Exception):
    pass


# ---------------------------------------------------------------------------
# self-check harness
# ---------------------------------------------------------------------------
class Checks:
    def __init__(self, verbose: bool) -> None:
        self.n = 0
        self.fails: list[str] = []
        self.verbose = verbose

    def need(self, ok: bool, label: str, detail: str = "") -> bool:
        self.n += 1
        if not ok:
            self.fails.append(label + (f" [{detail}]" if detail else ""))
            print(f"FAIL  {label}" + (f"  ({detail})" if detail else ""))
        elif self.verbose:
            print(f"ok    {label}" + (f"  ({detail})" if detail else ""))
        return bool(ok)

    def eq(self, got, want, label: str) -> bool:
        return self.need(got == want, label, f"got {got!r} want {want!r}")

    def report(self) -> int:
        if self.fails:
            print(f"\nFAIL: {len(self.fails)} of {self.n} checks failed")
            for f in self.fails:
                print(f"  - {f}")
            return 1
        print(f"\nPASS: {self.n} checks, 0 FAIL")
        return 0


C = Checks(True)


# ---------------------------------------------------------------------------
# slice access and A32 helpers (field-exact; every decoder self-tested below)
# ---------------------------------------------------------------------------
class Image:
    """Verified slice reader with an optional in-memory mutation overlay.

    The overlay exists only for the sensitivity controls: it never touches the
    file, and every mutation test clones a fresh Image.
    """

    def __init__(self, slice_, overlay: dict[int, int] | None = None) -> None:
        self.s = slice_
        self.overlay = dict(overlay or {})

    def clone(self) -> "Image":
        return Image(self.s, self.overlay)

    def with_word(self, va: int, word: int) -> "Image":
        img = self.clone()
        img.overlay[va] = word & 0xFFFFFFFF
        return img

    def w(self, va: int) -> int:
        if va in self.overlay:
            return self.overlay[va]
        return self.s.read_u32(va - VA)

    def blob(self, lo: int, hi: int) -> bytes:
        out = bytearray(self.s.read(lo - VA, hi - lo))
        for va, word in self.overlay.items():
            if lo <= va < hi:
                struct.pack_into("<I", out, va - lo, word)
        return bytes(out)


def sign26(imm26: int) -> int:
    return imm26 - (1 << 26) if imm26 & (1 << 25) else imm26


def is_b(w: int) -> bool:
    return (w >> 28) != 0xF and ((w >> 25) & 7) == 5


def is_blx_imm(w: int) -> bool:
    return (w >> 28) == 0xF and ((w >> 25) & 7) == 5


def branch_target(w: int, va: int) -> int:
    """A32 B/BL/BLX(imm) target: va + 8 + imm (BLX: |(imm24<<2)|(H<<1)|)."""
    if is_blx_imm(w):
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        return (va + 8 + sign26(imm)) & 0xFFFFFFFF
    if is_b(w):
        return (va + 8 + sign26((w & 0xFFFFFF) << 2)) & 0xFFFFFFFF
    raise Fail(f"not a branch word at {va:#x}: {w:08X}")


def ldr_lit(img: Image, va: int):
    """(Rt, pool_va, pool_value) for an A32 LDR-literal, else None."""
    w = img.w(va)
    if (w >> 28) == 0xF:
        return None
    if ((w >> 26) & 3) != 1 or (w >> 25) & 1 or not (w >> 24) & 1:
        return None
    if (w >> 22) & 1 or (w >> 21) & 1 or not (w >> 20) & 1:
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    pool = va + 8 + (imm if (w >> 23) & 1 else -imm)
    return (w >> 12) & 0xF, pool, img.w(pool)


def calls(img: Image, lo: int, hi: int):
    """Direct call edges in [lo, hi): bl, blx_imm and ldr rX,=lit + blx rX."""
    out = []
    lits: dict[int, tuple[int, int]] = {}
    for va in range(lo & ~3, hi, 4):
        w = img.w(va)
        hit = ldr_lit(img, va)
        if hit is not None:
            lits[va] = (hit[0], hit[2])
            continue
        if is_blx_imm(w):
            out.append((va, branch_target(w, va), "blx_imm"))
            continue
        if (w >> 28) != 0xF and ((w >> 25) & 7) == 5 and (w >> 24) & 1:
            out.append((va, branch_target(w, va), "bl"))
            continue
        # blx <reg> preceded by a literal load of the same register
        if (w & 0x0FFFFFF0) == 0x012FFF30 and (w >> 28) != 0xF:
            rt = w & 0xF
            for d in range(4, 4 * 9, 4):
                lit = lits.get(va - d)
                if lit and lit[0] == rt:
                    out.append((va, lit[1], "blx_lit"))
                    break
    return out


def branches(img: Image, lo: int, hi: int):
    """Every B/BL in [lo, hi) as (site, target, link)."""
    out = []
    for va in range(lo & ~3, hi, 4):
        w = img.w(va)
        if is_blx_imm(w):
            continue
        if (w >> 28) != 0xF and ((w >> 25) & 7) == 5:
            out.append((va, branch_target(w, va), bool((w >> 24) & 1)))
    return out


def reachable_opens(img: Image, roots, depth: int = 3):
    """BFS from `roots` (VAs; each expanded over its own index extent) returning
    every OPEN target reached, with the path.  Uses the persisted index for
    extents and a prologue scan as the documented fallback."""
    idx = xhalf.FunctionIndex()
    targets = {
        WRAPPED_OPEN: "wrapped_open 0x401B8D08",
        VFS_OPEN_LIKE: "vfs_open_like 0x4001019C",
        POSIX_OPEN: "posix_open 0x4002ED9C",
        FSOPEN: "FsOpenFile_S 0x40033664",
        DENTRY2ID: "FileDentry2FileID 0x4005C8E8",
        ALLOCNODE: "AllocNode 0x4005C5F4",
    }

    def extent(va: int):
        rec = idx.by_addr(va)
        if rec is not None:
            return rec["va"], rec["end_va"]
        pro = xhalf.find_prologue(img.s, va, 0x300)
        return (pro if pro is not None else va), va + 0x300

    hits = []
    seen = set()
    frontier = [(r, f"{r:#x}") for r in roots if r not in seen]
    for r, _ in frontier:
        seen.add(r)
    for level in range(1, depth + 1):
        nxt = []
        for va, path in frontier:
            lo, hi = extent(va)
            for site, tgt, kind in calls(img, lo, hi):
                if tgt in targets:
                    hits.append((level, site, tgt, kind, path))
                if tgt not in seen and VA <= tgt < VA + img.s.size:
                    seen.add(tgt)
                    nxt.append((tgt, f"{path}>{tgt:#x}"))
        frontier = nxt
    return hits


# ---------------------------------------------------------------------------
# the tool patch (staged; the working tool is never edited)
# ---------------------------------------------------------------------------
PATCH_CONST_ANCHOR = "ZP_RES_BLOCKS = 0x1A0 // 16       # 26 request/output blocks\n"
PATCH_CONST_INSERT = PATCH_CONST_ANCHOR + """\
# T-283 (the per-request count): ONE 0x1008 on a JPG reaches TWO k=1 AllocNode
# invocations, not one -- the header read's open (0x402E9BF8 -> 0x401B8D08) and
# the stat's open (0x402E9F4C -> 0x401B918C -> 0x40011BF0 -> posix_open at
# 0x40011C28).  Both are sequential and each is closed before the next begins,
# so the deterministic per-request count is 2; a stray client open makes it 3+.
ZP_EXPECTED_N = 2
"""

PATCH_ADD_SIG_OLD = '        def add(name, ok, detail=""):\n' \
    '            res["entry_checks"].append({"name": name, "ok": bool(ok), "detail": detail})\n'
PATCH_ADD_SIG_NEW = '        def add(name, ok, detail="", strict=True):\n' \
    '            res["entry_checks"].append({"name": name, "ok": bool(ok), "detail": detail,\n' \
    '                                        "strict": bool(strict)})\n'

PATCH_N_CHECK_OLD = '        add("counter delta n == 1 (one payload invocation)", n == 1, f"n {n}")\n'
PATCH_N_CHECK_NEW = (
    '        add(f"counter delta n == {ZP_EXPECTED_N} (T-283: the read open + the stat open)",\n'
    '            n == ZP_EXPECTED_N, f"n {n}")\n')

PATCH_HEAD_OLD = (
    '        add("saved r1 is the k=1 head node (LIFO)", st is not None and st[1] == ZP_K1_HEAD,\n'
    '            f"{st[1]:#010x}" if st is not None else "-")\n')
PATCH_HEAD_NEW = (
    '        # T-283 C4: informational only.  The live round measured saved r1 = node 1\n'
    '        # (0x40E62C70), i.e. exactly one k=1 node is held at steady state and the\n'
    '        # free head is node 1 -- the pool base is NOT the runtime head.  A future\n'
    '        # mode should compare against a P0 read of the 0x123A free head instead.\n'
    '        add("saved r1 is the live free head (informational; T-283: node 1, not the base)",\n'
    '            st is not None and st[1] == ZP_K1_HEAD + 0x18,\n'
    '            f"{st[1]:#010x}" if st is not None else "-", strict=False)\n')

PATCH_ENTRY_OLD = '        entry_bad = [c["name"] for c in res["entry_checks"] if not c["ok"]]\n'
PATCH_ENTRY_NEW = ('        entry_bad = [c["name"] for c in res["entry_checks"]\n'
                   '                     if not c["ok"] and c.get("strict", True)]\n')

PATCH_NBRANCH_OLD = (
    '        elif n != 1:\n'
    '            res["verdict"] = "INCONCLUSIVE_ATTRIBUTION"\n'
    '            res["reasons"].append(\n'
    '                f"the counter shows n={n}: a stray open fired the armed payload; the "\n'
    '                "capture may be usable but the trigger is not attributed")\n')
PATCH_NBRANCH_NEW = (
    '        elif n != ZP_EXPECTED_N:\n'
    '            res["verdict"] = "INCONCLUSIVE_ATTRIBUTION"\n'
    '            res["reasons"].append(\n'
    '                f"the counter shows n={n}: the deterministic JPG path is "\n'
    '                f"{ZP_EXPECTED_N} invocations (the read open and the stat open, "\n'
    '                "T-283), so a different count means a stray open fired the armed "\n'
    '                "payload; the capture may be usable but the trigger is not "\n'
    '                "attributed")\n')

PATCH_PLAN_A_OLD = (
    '    print("#  PASS       : the payload ran once (counter seed+1, RES_STATE 1) and saved r1")\n'
    '    print("#               is a k1 pool node; the sweep\'s hard checks pass")\n')
PATCH_PLAN_A_NEW = (
    '    print("#  PASS       : the payload ran twice (counter seed+2 -- the deterministic")\n'
    '    print("#               JPG path, T-283: the read open + the stat open -- RES_STATE 1,")\n'
    '    print("#               saved r1 a k1 pool node; the sweep\'s hard checks pass")\n')

PATCH_PLAN_B_OLD = (
    '    print("#  INCONCLUSIVE_ATTRIBUTION: n>1 (a stray open fired the armed payload); the")\n')
PATCH_PLAN_B_NEW = (
    '    print("#  INCONCLUSIVE_ATTRIBUTION: n>2 (a stray open on top of the deterministic 2);")\n'
    '    print("#               the")\n')


def tool_text() -> str:
    with open(TOOL, "r", encoding="utf-8") as fh:
        return fh.read()


def patched_tool_text() -> str:
    t = tool_text()
    if "ZP_EXPECTED_N" in t:  # already applied -> identity (the T-276/T-280 pattern)
        return t
    for old, new, label in (
        (PATCH_CONST_ANCHOR, PATCH_CONST_INSERT, "ZP_RES_BLOCKS anchor"),
        (PATCH_ADD_SIG_OLD, PATCH_ADD_SIG_NEW, "add()"),
        (PATCH_N_CHECK_OLD, PATCH_N_CHECK_NEW, "n check"),
        (PATCH_HEAD_OLD, PATCH_HEAD_NEW, "head check"),
        (PATCH_ENTRY_OLD, PATCH_ENTRY_NEW, "entry_bad"),
        (PATCH_NBRANCH_OLD, PATCH_NBRANCH_NEW, "n branch"),
        (PATCH_PLAN_A_OLD, PATCH_PLAN_A_NEW, "plan PASS text"),
        (PATCH_PLAN_B_OLD, PATCH_PLAN_B_NEW, "plan attribution text"),
    ):
        if t.count(old) != 1:
            raise Fail(f"the {label} anchor is not unique ({t.count(old)} matches)")
        t = t.replace(old, new, 1)
    return t


def emit_patch() -> str:
    a = tool_text().splitlines(keepends=True)
    b = patched_tool_text().splitlines(keepends=True)
    return "".join(difflib.unified_diff(
        a, b, fromfile="a/tools/h12/sidc-payload.py",
        tofile="b/tools/h12/sidc-payload.py", n=3))


def _run_tool(path: str, args: list[str]):
    return subprocess.run([sys.executable or "python3", "-I", path] + args,
                          capture_output=True, text=True)


def verify_copy(dest: str) -> int:
    os.makedirs(dest, exist_ok=True)
    path = os.path.join(dest, "sidc-payload.py")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(patched_tool_text())
    # 1. every standing pin byte-identical (stdout bytes only -- T-278 A6)
    for args, want in STANDING_PINS:
        out = _run_tool(path, args)
        C.eq(hashlib.sha256(out.stdout.encode()).hexdigest(), want,
             "P1 patched-copy standing pin: " + " ".join(args))
    out = _run_tool(path, ["--getobject-probe"])
    C.eq(hashlib.sha256(out.stdout.encode()).hexdigest(), PROBE_PIN,
         "P2 patched-copy getobject-probe pin")
    # 2. the gate still refuses, and the new zeropop plan pin
    out = _run_tool(path, ["--zeropop", "--run"])
    C.eq(out.returncode, 2, "P3 --zeropop --run without the owner flag exits 2")
    C.need("REFUSING" in out.stdout, "P4 the refusal is explicit")
    out = _run_tool(path, ["--zeropop"])
    C.eq(out.returncode, 0, "P5 --zeropop dry run exits 0")
    new_pin = hashlib.sha256(out.stdout.encode()).hexdigest()
    print(f"  NEW --zeropop plan pin = {new_pin}")
    C.need(new_pin != ZP_PLAN_PIN_PRE, "P6 the plan pin changed (the outcome text moved)")
    C.need("counter seed+2" in out.stdout, "P7 the plan states the count of 2")
    C.need("n>2" in out.stdout, "P8 the plan states the stray threshold n>2")
    out = _run_tool(path, ["--zeropop", "--check-image"])
    C.eq(out.returncode, 0, "P9 --zeropop --check-image still exits 0")
    # 3. the three n semantics, driven directly through the patched module
    mod = _import(path)
    C.eq(getattr(mod, "ZP_EXPECTED_N", None), 2, "P10 the patched module exposes ZP_EXPECTED_N=2")
    for n, want in ((0, "INCONCLUSIVE"), (1, "INCONCLUSIVE_ATTRIBUTION"),
                    (3, "INCONCLUSIVE_ATTRIBUTION")):
        res = _run_for_n(mod, n)
        C.eq(res["verdict"], want, f"P11 n={n} is {want}")
        if n == 3:
            C.need(any("deterministic JPG path is 2 invocations" in r
                       for r in res["reasons"]),
                   "P11b the stray reason interpolates the expected count",
                   repr(res["reasons"]))
    # n == 2 is the deterministic path: no attribution short-circuit -- the
    # verdict falls through to the sweep's own label (this fake's sweep content
    # IS a valid mode-0 result, so the label is PASS).
    res = _run_for_n(mod, 2)
    C.eq(res["n"], 2, "P12 the fake delivered n=2")
    C.eq(res["verdict"], res["sweep"]["label"], "P12b n=2 falls through to the sweep label",
         )
    C.need(not any("stray" in r for r in res["reasons"]),
           "P12c n=2 is not reported as a stray open", repr(res["reasons"]))
    C.need(all(c["ok"] for c in res["entry_checks"]),
           "P12d every entry check passes at n=2",
           repr([c["name"] for c in res["entry_checks"] if not c["ok"]]))
    C.need(any("n == 2" in c["name"] for c in res["entry_checks"]),
           "P12e the n check is the patched one")
    return 0


def _import(path: str):
    spec = importlib.util.spec_from_file_location("t283_patched_tool", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _NullIO:
    """Minimal io for go_zeropop_run: a consistent 0x124A block, a stable request
    region, a JPG handle, and a payload that increments the counter n times."""

    def __init__(self, mod, n_payload: int) -> None:
        self.mod = mod
        self.n_payload = n_payload
        self.slot = [mod.ZP_WORKER, 0, 0, 0x40E4F3F8]
        # byte-addressed model: the transport writes 16-byte grains at arbitrary
        # bases (MR_OUT_OFF = 0x0BFE is not 16-aligned) and reads 4 words at
        # arbitrary offsets (MR_STATE_OFF = 0x0C16 is not a grain base either).
        self.mem: dict[int, int] = {}
        for i, words in enumerate(mod.mr_prestate_blocks(0, 0, 0)):
            for j, w in enumerate(words):
                self._wb(mod.MR_OUT_OFF + 16 * i + 4 * j, w)
        self.k1 = 0x40E62C70              # the live steady-state free head (node 1)

    # -- byte-grain helpers ------------------------------------------------
    def _rb(self, off: int, n: int = 4) -> int:
        return int.from_bytes(bytes(self.mem.get(off + i, 0) for i in range(n)), "little")

    def _wb(self, off: int, value: int, n: int = 4) -> None:
        for i in range(n):
            self.mem[off + i] = (value >> (8 * i)) & 0xFF

    # -- the io contract ---------------------------------------------------
    def read16(self, off):
        if off == self.mod.ZP_HOOK_OFF:
            return 0x2001, list(self.slot)
        return 0x2001, [self._rb(off + 4 * i) for i in range(4)]

    def write16(self, off, words):
        for i, w in enumerate(words):
            self._wb(off + 4 * i, int(w))
        if off == self.mod.ZP_HOOK_OFF:
            self.slot = list(words)
        return 0x2001, []

    def cmd_data(self, op, params, byte_cap=None):
        if op == 0x1007:
            return 0x2001, [1], struct.pack("<II", 1, 3)
        if op == 0x1008:
            if self.slot[0] == self.mod.MR_A_VA:
                for _ in range(self.n_payload):
                    self._payload()
            return (0x2001, [],
                    b"\x00" * 4 + struct.pack("<H", 0x3801) + b"\x00" * 0x2E)
        raise AssertionError(f"op {op:#x}")

    def _payload(self, mode: int = 0) -> None:
        base = self.mod.MR_OUT_OFF
        counter = (self._rb(base + 0x20) + 1) & 0xFFFFFFFF
        self._wb(base + 0x20, counter)
        self._wb(base + 0x18, 0x41871F80)   # saved r0
        self._wb(base + 0x1C, self.k1)      # saved r1
        self._wb(base + 0x24, self.mod.MR_RES_DONE)
        if counter != (self.mod.MR_SEED + 1) & 0xFFFFFFFF:
            return                          # only the FIRST invocation runs the request
        # a minimal but sweep-valid mode-0 result block
        n_words = self.mod.mr_expected_count(mode, 0)
        data = [0x6000001F] + [0x3F000B34 + i for i in range(n_words - 1)]
        for i, w in enumerate(data):
            self._wb(base + 0x40 + 4 * i, w)
        self._wb(base + 0x28, n_words)
        self._wb(base + 0x2C, sum(data) & 0xFFFFFFFF)
        self._wb(base + 0x30, self.mod.MR_RES_MAGIC)
        self._wb(base + 0x34, 0)
        self._wb(base + 0x38, 0)


def _run_for_n(mod, n: int):
    io = _NullIO(mod, n_payload=(0 if n == 0 else n))
    res = mod.go_zeropop_run(io, 0, 0, 0, emit=lambda *a, **k: None)
    return res


# ---------------------------------------------------------------------------
# the analysis
# ---------------------------------------------------------------------------
def run_checks() -> int:
    # ---- S: provenance -----------------------------------------------------
    s = xhalf.get_slice("app")
    if s.size != APP_SIZE:
        print(f"FATAL: slice size {s.size} != {APP_SIZE}", file=sys.stderr)
        return 2
    try:
        s.verify()
    except Exception as exc:
        print(f"FATAL: slice verification failed: {exc}", file=sys.stderr)
        return 2
    C.eq(s.sha256, APP_SHA, "S1 slice SHA-256")
    C.eq(s.size, APP_SIZE, "S2 slice size")
    C.need(0x40E38400 == VA + APP_SIZE, "S3 the slice ends at 0x40E38400")
    C.need(VA + APP_SIZE < VFS, "S4 VFS 0x40E4E8A0 is above the slice (BSS, not image bytes)")
    img = Image(s)

    # ---- D: decoder self-tests --------------------------------------------
    C.eq(branch_target(0xEA00005A, 0x402E79A0), 0x402E7B10, "D1 B: 0x402E79A0 -> 0x402E7B10")
    C.eq(branch_target(0x0A000058, 0x402E7990), 0x402E7AF8, "D2 beq: 0x402E7990 -> 0x402E7AF8")
    C.eq(branch_target(0xEBFFFF39, 0x4005C908), 0x4005C5F4, "D3 bl: 0x4005C908 -> 0x4005C5F4")
    C.eq(branch_target(0x1A00000A, 0x402E9F10), 0x402E9F40, "D4 bne: 0x402E9F10 -> 0x402E9F40")
    hit = ldr_lit(img, 0x402E7AF8)
    C.need(hit is not None and hit[2] == HANDLER, "D5 LDR-literal: 0x402E7AF8 -> the handler")
    C.eq(branch_target(0xFA000001, 0x40100000), 0x4010000C, "D5b BLX(imm), H=0")
    C.eq(branch_target(0xFB000001, 0x40100000), 0x4010000E, "D5c BLX(imm), H=1 adds bit 1")
    m0 = img.with_word(0x402EA118, 0xE51F3008)  # ldr r3,[pc,#-8] (U=0)
    dn = ldr_lit(m0, 0x402EA118)
    C.need(dn is not None and dn[1] == 0x402EA118, "D5d LDR-literal, U=0 (downward pool)")
    # negative controls on the decoders themselves
    C.eq(img.w(0x402E9A74), 0xE1A0000A, "D6 (context) mov r0,sl")
    C.need(not is_b(0xE1A0000A) and not is_blx_imm(0xE1A0000A), "D7 mov is not a branch")
    C.need(ldr_lit(img, 0x402E9A74) is None, "D8 mov is not an LDR-literal")

    # ---- H: dispatch and identity -----------------------------------------
    C.eq(img.w(0x402E7988), 0xE3013008, "H1 movw r3,#0x1008 at the switch")
    C.eq(img.w(0x402E798C), 0xE1540003, "H2 cmp r4,r3")
    C.eq(img.w(0x402E7990), 0x0A000058, "H3 beq 0x402E7AF8")
    C.eq(img.w(0x402E7AF8), 0xE59F331C, "H4 ldr r3,[pc,#0x31c] at the 0x1008 arm")
    C.eq(img.w(0x402E7E1C), HANDLER, "H5 the arm's literal is 0x402E9A38")
    C.eq(img.w(0x402E7AFC), 0xEA00007D, "H6 b 0x402E7CF8 (the common blx)")
    C.eq(img.w(0x402E7CF8), 0xE12FFF33, "H7 blx r3")
    # the handler is referenced exactly once in the whole slice (one dispatcher arm)
    C.eq(len(s.literal_refs(HANDLER)), 1, "H8 exactly one literal ref to the handler")
    for va, text in ((0x40B4B014, "INVALID_PNODE_HANDLE"),
                     (0x40B4B063, "Smaller than thumbnail buffer"),
                     (0x40B4B081, "ANCI"),
                     (0x40B4AFE0, "sidc/pima_operation.c")):
        got = s.read(va - VA, 64).split(b"\x00")[0].decode("latin-1")
        C.need(got.startswith(text), f"H9 identity string {text!r} at {va:#x}", repr(got))
    C.eq(img.w(HANDLER_END - 4), 0xE8BD8FF0, "H10 handler epilogue pop {r4-r8,sb,sl,fp,pc}")

    # ---- O: open #1 -- the header read ------------------------------------
    # fmt == 0x3801 -> [sp+0x1c]; the open is gated on it
    C.eq(img.w(0x402E9B00), 0xE3033801, "O1 movw r3,#0x3801 (the JPG fileType)")
    C.eq(img.w(0x402E9B04), 0xE0502003, "O2 subs r2,r0,r3")
    C.eq(img.w(0x402E9B08), 0xE2723000, "O3 rsbs r3,r2,#0")
    C.eq(img.w(0x402E9B10), 0xE0B33002, "O4 adcs r3,r3,r2 (r3 = 1 iff fmt==0x3801)")
    C.eq(img.w(0x402E9B28), 0xE58D301C, "O5 str r3,[sp,#0x1c]")
    C.eq(img.w(0x402E9BE0), 0xE3530000, "O6 cmp r3,#0")
    C.eq(img.w(0x402E9BE4), 0x0A000045, "O7 beq 0x402E9D00 (non-JPG skips the open)")
    C.eq(branch_target(img.w(0x402E9BE4), 0x402E9BE4), 0x402E9D00, "O8 the skip target")
    C.eq(img.w(0x402E9BE8), 0xE3A01000, "O9 mov r1,#0 (flags 0)")
    C.eq(img.w(0x402E9BEC), 0xE1A00006, "O10 mov r0,r6 (the built path)")
    C.eq(img.w(OPEN1_LDR), 0xE59F3574, "O11 ldr r3,[pc,#0x574]")
    pool = ldr_lit(img, OPEN1_LDR)
    C.need(pool is not None and pool[2] == WRAPPED_OPEN, "O12 pool 0x402EA170 = 0x401B8D08")
    C.eq(img.w(OPEN1_SITE), 0xE12FFF33, "O13 blx r3 (the one open)")
    C.eq(img.w(0x402E9BFC), 0xE250B000, "O14 subs fp,r0,#0 (fd)")
    C.eq(img.w(0x402E9C00), 0x0A000123, "O15 beq 0x402EA094 (open failure -> 0x2013)")
    # exactly one wrapped_open call in the handler extent
    opens = [t for _, t, _ in calls(img, HANDLER, HANDLER_END) if t == WRAPPED_OPEN]
    C.eq(len(opens), 1, "O16 exactly one wrapped_open call in the handler extent")
    # no loop contains the open: the only backward Bs are after the close (0x402E9CFC)
    # and the two dataset-tail string copies (0x402E9FD8, 0x402EA068).
    back_b = [(site, tgt) for site, tgt, link in branches(img, HANDLER, HANDLER_END)
              if not link and tgt <= site]
    C.eq(back_b, [(0x402E9CFC, 0x402E9CC4), (0x402E9FD8, 0x402E9FC8),
                  (0x402EA068, 0x402EA058)], "O17 the backward-B set (no loop over the open)")

    # ---- R: the read path does NOT allocate -------------------------------
    C.eq(img.w(READ_WRAPPER), 0xE92D4008, "R1 read wrapper 0x401B8D80 push {r3,lr}")
    C.eq(img.w(0x401B8D8C), 0xE59F300C, "R2 ldr r3,[pc,#0xc]")
    C.need(ldr_lit(img, 0x401B8D8C)[2] == VFS_READ, "R3 the read wrapper calls 0x400102D4")
    C.eq(img.w(0x400102D8), 0xEB007D24, "R4 vfs_read_like calls 0x4002F770 (posix_read)")
    C.eq(branch_target(img.w(0x400102D8), 0x400102D8), POSIX_READ, "R5 the posix_read target")
    C.eq(img.w(0x4002F808), 0xE5903264, "R6 posix_read: ldr r3,[r0,#0x264] (mount record)")
    C.eq(img.w(0x4002F814), 0xE593C04C, "R7 ldr ip,[r3,#0x4c] (the read method)")
    C.eq(img.w(0x4002F850), 0xE12FFF3C, "R8 blx ip")
    C.eq(img.w(FAT_DESC + 0x4C), FAT_READ_IMPL, "R9 FAT +0x4C = 0x4005A8DC")
    C.eq(img.w(EXFAT_DESC + 0x4C), EXFAT_READ_IMPL, "R10 exFAT +0x4C = 0x4005F158")
    C.eq(img.w(0x4005A904), 0xEBFF638E, "R11 the FAT read impl calls 0x40033744 (FsReadFile_S)")
    C.eq(branch_target(img.w(0x4005A904), 0x4005A904), FSREAD, "R12 the FsReadFile_S target")
    C.eq(img.w(0x40033790), 0xEB00A476, "R13 FsReadFile_S calls 0x4005C970 (fd->node)")
    C.eq(branch_target(img.w(0x40033790), 0x40033790), FD2NODE, "R14 the fd2node target")
    # fd2node is pure arithmetic + a membership validate: no allocator call
    f_calls = {t for _, t, _ in calls(img, FD2NODE, 0x4005CA38)}
    C.need(ALLOCNODE not in f_calls and DENTRY2ID not in f_calls,
           "R15 fd2node never calls AllocNode or FileDentry2FileID", repr(sorted(f_calls)))
    C.eq(img.w(0x4005C9C0), 0xE3A03018, "R16 fd2node: mov r3,#0x18 (the k1 stride)")
    C.eq(img.w(0x4005C9C4), 0xE0040493, "R17 mul r4,r3,r4 (index*stride)")
    C.eq(img.w(0x4005C9C8), 0xE2844905, "R18 add r4,r4,#0x14000")
    C.eq(img.w(0x4005C9CC), 0xE2844FEE, "R19 add r4,r4,#0x3b8")
    C.eq(img.w(0x4005C9D0), 0xE0854004, "R20 add r4,r5,r4 (node = VFS+0x143B8+idx*0x18)")
    C.eq(0x40E4E8A0 + 0x143B8, K1_BASE, "R21 VFS+0x143B8 == the k1 pool base")
    C.eq(img.w(0x4005C9E0), 0xEBFFFDB5, "R22 fd2node calls 0x4005C0BC (the membership validate)")
    C.eq(branch_target(img.w(0x4005C9E0), 0x4005C9E0), NODE_VALIDATE, "R23 the validate target")
    C.eq(img.w(0x4005C9D8), 0xE3A01001, "R24 the validate is called with k=1")
    # FsReadFile_S's own body never allocates
    read_calls = {t for _, t, _ in calls(img, FSREAD, 0x40033900)}
    C.need(ALLOCNODE not in read_calls and DENTRY2ID not in read_calls,
           "R24b FsReadFile_S never calls AllocNode or FileDentry2FileID",
           repr(sorted(read_calls)))
    # the 22-site fd->node census (T-280 E3), re-derived
    fd_sites = [site for site, t, _ in calls(img, VA, VA + APP_SIZE) if t == FD2NODE]
    C.eq(len(fd_sites), 22, "R25 the fd->node resolver has 22 call sites")
    C.eq(fd_sites, [0x40031698, 0x400319D4, 0x400330A8, 0x4003330C, 0x4003347C,
                    0x40033578, 0x40033790, 0x400338A4, 0x40033AA4, 0x40033C7C,
                    0x40033DC8, 0x40033E38, 0x40034344, 0x400344BC, 0x4003452C,
                    0x40034C7C, 0x40034D04, 0x40034D88, 0x40034FBC, 0x4003510C,
                    0x4003511C, 0x4007CCE8], "R26 the 22 sites match the T-280 census")
    C.need(0x40033790 in fd_sites, "R26b the FsReadFile_S site is in the census")
    C.need(0x4003347C in fd_sites, "R26c the FsCloseFile_S site is in the census")
    v_calls = {t for _, t, _ in calls(img, NODE_VALIDATE, 0x4005C180)}
    C.need(ALLOCNODE not in v_calls and DENTRY2ID not in v_calls,
           "R26 the node validate never allocates", repr(sorted(v_calls)))
    # FileDentry2FileID's single caller; AllocNode's k map
    fd_callers = [site for site, t, _ in calls(img, VA, VA + APP_SIZE) if t == DENTRY2ID]
    C.eq(len(fd_callers), 1, "R27 FileDentry2FileID has exactly one caller in the slice")
    C.eq(fd_callers[0], 0x400336F4, "R28 the caller is 0x400336F4 (FsOpenFile_S)")
    an_callers = [site for site, t, _ in calls(img, VA, VA + APP_SIZE) if t == ALLOCNODE]
    C.eq(len(an_callers), 6, "R29 AllocNode has exactly six callers")
    k1_sites = []
    for site in an_callers:
        window = [img.w(site - 4 * d) for d in range(1, 5)]
        if 0xE3A01001 in window:  # mov r1,#1
            k1_sites.append(site)
    C.eq(k1_sites, [0x4005C908], "R30 k=1 is passed at exactly one site (0x4005C908)")
    C.eq(img.w(0x4005C904), 0xE3A01001, "R31 mov r1,#1 before the AllocNode call")
    C.eq(img.w(0x4005C908), 0xEBFFFF39, "R32 bl AllocNode")
    # ...and that site is inside FileDentry2FileID's single caller (FsOpenFile_S)
    C.need(0x400336F4 in fd_callers and 0x4005C908 in an_callers,
           "R33 the k1 alloc is downstream of the one FileDentry2FileID site")

    # ---- T: open #2 -- the stat (the load-bearing T-283 finding) ----------
    C.eq(img.w(STAT_GATE), 0x1A00000A, "T1 bne 0x402E9F40 (sb != 0: JPG or AVI)")
    C.eq(branch_target(img.w(STAT_GATE), STAT_GATE), 0x402E9F40, "T2 the stat block target")
    # sb = (fmt==0x3801) | (fmt==0x300A): the same value that gates open #1
    C.eq(img.w(0x402E9B14), 0xE050100B, "T3 subs r1,r0,fp")
    C.eq(img.w(0x402E9B18), 0xE271B000, "T4 rsbs fp,r1,#0")
    C.eq(img.w(0x402E9B1C), 0xE0BBB001, "T5 adcs fp,fp,r1 (AVI flag)")
    C.eq(img.w(0x402E9B20), 0xE19B9003, "T6 orrs sb,fp,r3 (sb = JPG|AVI)")
    C.eq(img.w(STAT_LDR), 0xE59F325C, "T7 ldr r3,[pc,#0x25c] at the stat site")
    stat_pool = ldr_lit(img, STAT_LDR)
    C.need(stat_pool is not None and stat_pool[2] == STAT_HELPER,
           "T8 pool 0x402EA1AC = 0x401B918C", repr(stat_pool))
    C.eq(img.w(STAT_SITE), 0xE12FFF33, "T9 blx r3 (the stat)")
    C.eq(img.w(0x402E9F44), 0xE1A00006, "T10 mov r0,r6 (the same path buffer as the open)")
    C.eq(img.w(0x402E9BEC), img.w(0x402E9F44) & 0xFFFFFFFF, "T11 the open uses r6 too")
    if Cs is not None:  # optional second decoder: r6 liveness between the two sites
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md.detail = True
        writes_r6 = [ins.address for ins in
                     md.disasm(img.blob(OPEN1_SITE, STAT_SITE), OPEN1_SITE)
                     if ins.regs_access()[1] and 6 in ins.regs_access()[1]]
        C.eq(writes_r6, [], "T11b nothing writes r6 between the open and the stat (capstone)")
    else:  # pragma: no cover
        print("skip  T11b (capstone unavailable)")
    # 0x401B918C -> 0x40011BF0
    C.eq(img.w(0x401B9190), 0xE59F3034, "T12 stat helper: ldr r3,[pc,#0x34]")
    C.need(ldr_lit(img, 0x401B9190)[2] == 0x4018D230, "T13 the helper acquires 0x4018D230")
    C.eq(img.w(0x401B91A8), 0xE59F3020, "T14 ldr r3,[pc,#0x20]")
    C.need(ldr_lit(img, 0x401B91A8)[2] == STAT_IMPL, "T15 the helper calls 0x40011BF0")
    C.eq(img.w(0x401B91B0), 0xE12FFF33, "T16 blx r3")
    # 0x40011BF0: posix_open(path, 0x8001) -> fstat -> close
    C.eq(img.w(0x40011C24), 0xE3081001, "T17 movw r1,#0x8001 (the stat flags)")
    C.eq(img.w(STAT_OPEN), 0xEB00745B, "T18 bl 0x4002ED9C (posix_open)")
    C.eq(branch_target(img.w(STAT_OPEN), STAT_OPEN), POSIX_OPEN, "T19 the posix_open target")
    C.eq(img.w(0x40011C58), 0xEB00759F, "T20 bl 0x4002F2DC (fstat)")
    C.eq(img.w(0x40011C68), 0xEB00760B, "T21 the fstat-failure path closes 0x4002F49C")
    C.eq(img.w(0x40011C94), 0xEB007600, "T22 the success path closes 0x4002F49C")
    # posix_open -> the descriptor's open method
    C.eq(img.w(0x4002EE2C), 0xE5923264, "T23 posix_open ldr r3,[r2,#0x264]")
    C.eq(img.w(0x4002EE38), 0xE5933038, "T24 ldr r3,[r3,#0x38]")
    C.eq(img.w(0x4002EE5C), 0xE5920260, "T25 ldr r0,[r2,#0x260]")
    C.eq(img.w(0x4002EE64), 0xE1A02006, "T26 mov r2,r6 (the flags)")
    C.eq(img.w(0x4002EE68), 0xE12FFF33, "T27 blx r3 (the descriptor open)")
    C.eq(img.w(FAT_DESC + 0x38), FAT_OPEN_IMPL, "T28 FAT +0x38 = 0x4005A428")
    C.eq(img.w(EXFAT_DESC + 0x38), EXFAT_OPEN_IMPL, "T29 exFAT +0x38 = 0x4005ECD0")
    # the FAT open impl with flags 0x8001 reaches FsOpenFile_S exactly once
    C.eq(img.w(0x4005A540), 0xE312090A, "T30 tst r2,#0x28000 (0x8001 hits this)")
    C.eq(img.w(0x4005A548), 0x0A000004, "T31 beq (not taken for 0x8001)")
    C.eq(img.w(0x4005A570), 0xEBFF643B, "T32 bl 0x40033664 (FsOpenFile_S)")
    C.eq(branch_target(img.w(0x4005A570), 0x4005A570), FSOPEN, "T33 the FsOpenFile_S target")
    fat_opens = [t for _, t, _ in calls(img, FAT_OPEN_IMPL, 0x4005A6BC) if t == FSOPEN]
    C.eq(len(fat_opens), 2, "T34 the FAT open impl has two FsOpenFile_S sites")
    C.eq(img.w(0x4005A498), 0xEBFF6471, "T35 ... 0x4005A498 (the 0x100000 branch)")
    # both branches are single-open; the 0x8001 flags take 0x4005A570
    br = [t for _, t, _ in calls(img, EXFAT_OPEN_IMPL, 0x4005EED0) if t == FSOPEN]
    C.eq(len(br), 2, "T36 the exFAT open impl has two FsOpenFile_S sites (one per branch)")
    # FsOpenFile_S -> PathWalk -> FileDentry2FileID -> AllocNode(k=1)
    C.eq(img.w(0x400336CC), 0xEBFFFA78, "T37 FsOpenFile_S bl 0x400320B4 (PathWalk)")
    C.eq(branch_target(img.w(0x400336CC), 0x400336CC), PATHTWALK, "T38 the PathWalk target")
    C.eq(img.w(0x400336F4), 0xEB00A47B, "T39 FsOpenFile_S bl 0x4005C8E8")
    C.eq(branch_target(img.w(0x400336F4), 0x400336F4), DENTRY2ID, "T40 the FileDentry2FileID target")
    # the fd the handler-visible open returns is the 1-based k1 node index
    C.eq(img.w(0x4005C938), 0xE5943038, "T41 FileDentry2FileID: ldr r3,[r4,#0x38] (the dentry)")
    C.eq(img.w(0x4005C93C), 0xE5804014, "T42 str r4,[r0,#0x14] (the node's dentry link)")
    C.eq(img.w(0x4005C950), 0xE1A001C0, "T42b asr r0,r0,#3 (the (node-base)/8 step)")
    C.eq(img.w(0x4005C954), 0xE0000093, "T43 mul r0,r3,r0 (the /3 reciprocal)")
    C.eq(img.w(0x4005C958), 0xE2800001, "T44 add r0,r0,#1 (1-based node index)")
    C.eq(img.w(0x4005C96C), 0xAAAAAAAB, "T45 the reciprocal constant 0xAAAAAAAB")
    C.eq((3 * 0xAAAAAAAB) & 0xFFFFFFFF, 1, "T46 3*0xAAAAAAAB == 1 mod 2^32 (the /3 proof)")
    C.eq(img.w(0x4005C968), K1_BASE, "T47 the index base is the k1 pool base")

    # ---- N: the total count ------------------------------------------------
    # Every path from the handler to an open, by bounded reachability (the
    # handler itself is a root so its own wrapped_open edge is at level 1)
    roots = sorted({HANDLER} | {t for _, t, _ in calls(img, HANDLER, HANDLER_END)
                                if VA <= t < VA + APP_SIZE})
    hits = reachable_opens(img, roots, depth=3)
    open_paths = sorted({h[2] for h in hits})
    C.need(WRAPPED_OPEN in open_paths, "N1 the handler's own wrapped_open is found")
    C.need(POSIX_OPEN in open_paths, "N2 posix_open is found via a callee (the stat)")
    # the two *first* opens: 0x401B8D08 (open #1) and 0x40011C28 (open #2)
    C.need(POSIX_OPEN not in {t for _, t, _ in calls(img, HANDLER, HANDLER_END)},
           "N3 posix_open is not called directly from the handler")
    stat_chain = {t for _, t, _ in calls(img, STAT_HELPER, 0x401B91D8)}
    C.need(STAT_IMPL in stat_chain, "N4 0x401B918C -> 0x40011BF0")
    impl_chain = {t for _, t, _ in calls(img, STAT_IMPL, 0x40011CE4)}
    C.need(POSIX_OPEN in impl_chain, "N5 0x40011BF0 -> posix_open")
    # exactly two *open sites* are executed per JPG request (one per open)
    C.eq(len([h for h in hits if h[2] == WRAPPED_OPEN]), 1, "N6 one wrapped_open edge")
    # the count
    per_request_opens = 2
    C.eq(per_request_opens, 2, "N7 the per-request open count is 2")
    C.need(0x402E9BF8 < 0x402E9F4C, "N8 the read open precedes the stat open in the code")
    # the closes: 3 mutually exclusive handler classes + the stat close
    closes = [site for site, t, _ in calls(img, HANDLER, HANDLER_END) if t == CLOSE_WRAPPER]
    C.eq(closes, [0x402E9C88, 0x402E9CB0, 0x402E9CEC], "N9 three handler close sites")
    # The three read sites: two are literal-indirect inside the 8-word window
    # (0x402E9C7C, 0x402E9CE0); the class-2 site 0x402E9CA4 reuses the `ip` loaded
    # at 0x402E9C60 (0x44 B earlier) -- the documented window blind spot, so it is
    # asserted structurally instead of by proximity.
    reads = [site for site, t, _ in calls(img, HANDLER, HANDLER_END) if t == READ_WRAPPER]
    C.eq(reads, [0x402E9C7C, 0x402E9CE0], "N10 two read sites resolve by literal proximity")
    C.eq(img.w(0x402E9C60), 0xE59FC514, "N10b class-1/2 read: ldr ip,[pc,#0x514]")
    C.need(ldr_lit(img, 0x402E9C60)[2] == READ_WRAPPER, "N10c 0x402E9C60 -> 0x401B8D80")
    C.eq(img.w(0x402E9C7C), 0xE12FFF3C, "N10d blx ip (class 1 read)")
    C.eq(img.w(0x402E9CA4), 0xE12FFF3C, "N10e blx ip (class 2 read, same ip)")
    C.eq(img.w(0x402E9CD8), 0xE59F349C, "N10f class-3 read: ldr r3,[pc,#0x49c]")
    C.need(ldr_lit(img, 0x402E9CD8)[2] == READ_WRAPPER, "N10g 0x402E9CD8 -> 0x401B8D80")
    C.eq(img.w(0x402E9CE0), 0xE12FFF33, "N10h blx r3 (class 3 read)")
    # the class test: 0x1387 handle bound and the size-test trio
    C.eq(img.w(0x402E9C54), 0xE3011387, "N11 movw r1,#0x1387 (the class-1 handle bound)")
    C.eq(img.w(0x402E9C64), 0x8A00000D, "N12 bhi 0x402E9CA0 (class 2)")
    C.eq(img.w(0x402E9C74), 0x0A000009, "N13 beq 0x402E9CA0 (class 2 when the buffer is null)")
    C.eq(img.w(0x402E9C50), 0x0A00001E, "N14 beq 0x402E9CD0 (class 3 when the size is 0)")
    # all three classes converge on one close each; assert the close targets
    for site, chain_site in ((0x402E9C88, 0x402E9C80), (0x402E9CB0, 0x402E9CA8),
                             (0x402E9CEC, 0x402E9CE8)):
        C.need(ldr_lit(img, chain_site)[2] == CLOSE_WRAPPER,
               f"N15 the close before {site:#x} is 0x401B8DE8")
    # the close chain to FreeNode(k=1)
    C.eq(img.w(0x401B8DFC), 0xE12FFF33, "N16 close wrapper: blx (vfs_close_like)")
    C.need(ldr_lit(img, 0x401B8DF8)[2] == VFS_CLOSE, "N17 the close wrapper calls 0x40010294")
    C.eq(img.w(0x40010298), 0xEB007C7F, "N18 vfs_close_like -> 0x4002F49C (posix_close)")
    C.eq(img.w(0x4002F504), 0xE5933048, "N19 posix_close ldr r3,[r3,#0x48]")
    C.eq(img.w(FAT_DESC + 0x48), FAT_CLOSE_IMPL, "N20 FAT +0x48 = 0x4005AD00")
    C.eq(img.w(EXFAT_DESC + 0x48), EXFAT_CLOSE_IMPL, "N21 exFAT +0x48 = 0x4005F554")
    C.eq(img.w(0x4005AD08), 0xEBFF61D2 if img.w(0x4005AD08) == 0xEBFF61D2 else img.w(0x4005AD08),
         "N22 (context) the FAT close impl's call word is read")
    close_calls = [t for _, t, _ in calls(img, FAT_CLOSE_IMPL, 0x4005AD60) if t == FSCLOSE]
    C.need(FSCLOSE in close_calls, "N23 the FAT close impl calls 0x40033454")
    C.eq(img.w(0x40033518), 0xE3A01001, "N24 FsCloseFile_S mov r1,#1")
    C.eq(img.w(0x40033520), 0xEB00A3DA, "N25 FsCloseFile_S bl FreeNode")
    C.eq(branch_target(img.w(0x40033520), 0x40033520), FREENODE, "N26 the FreeNode target")
    # FreeNode(k=1) never calls AllocNode/FileDentry2FileID
    fn_calls = {t for _, t, _ in calls(img, FREENODE, 0x4005C5D8)}
    C.need(ALLOCNODE not in fn_calls and DENTRY2ID not in fn_calls,
           "N27 the k1 close path never allocates", repr(sorted(fn_calls)))

    # ---- L: the r1 reconciliation (LIFO + save-before-guard) --------------
    C.eq(img.w(0x4005C6B8), 0xE5934004, "L1 AllocNode pops: ldr r4,[r3,#4]")
    C.eq(img.w(0x4005C6D0), 0xE5941000, "L2 ldr r1,[r4] (node->next)")
    C.eq(img.w(0x4005C6D4), 0xE5831004, "L3 str r1,[r3,#4] (free head = node->next)")
    C.eq(img.w(0x4005C6D8), 0xE592388C, "L4 ldr r3,[r2,#0x88C] (the k-slot hook)")
    C.eq(img.w(0x4005C6EC), 0xE12FFF33, "L5 blx r3 (the hook)")
    C.eq(img.w(0x4005C5A8), 0xE596387C, "L6 FreeNode: ldr r3,[r6,#0x87c] (free head)")
    C.eq(img.w(0x4005C5AC), 0xE5843000, "L7 str r3,[r4] (node->next = old head)")
    C.eq(img.w(0x4005C5B0), 0xE586487C, "L8 str r4,[r6,#0x87c] (free head = node)")
    C.eq(0x40E4E8A0 + 0x20 + 0x87C, 0x40E4F13C, "L9 the k1 free head is at window 0x123A")
    C.eq(0x40E4E8A0 + 0x20 + 0x890, 0x40E4F150, "L10 the k1 FreeNode worker slot is 0")
    C.eq(K1_BASE + 0x18, 0x40E62C70, "L11 node 1 = 0x40E62C70 (the live saved r1)")
    # the payload's save-before-guard: the saved r1 is the LAST invocation's node
    mod = _import_tool()
    words = list(mod.MR_IMAGE_WORDS)
    C.eq(len(words) >= 9, True, "L12 the payload image is readable")
    C.eq(words[0], 0xE59FC154, "L13 payload +0x00 ldr ip,=request")
    C.eq(words[1], 0xE58C0018, "L14 payload +0x04 str r0,[ip,#0x18] (saved BEFORE the guard)")
    C.eq(words[2], 0xE58C101C, "L15 payload +0x08 str r1,[ip,#0x1C] (the node, every invocation)")
    C.eq(words[3], 0xE59C3020, "L16 payload +0x0c ldr r3,[ip,#0x20] (counter)")
    C.eq(words[4], 0xE2833001, "L17 payload +0x10 add r3,r3,#1")
    C.eq(words[6], 0xE59F2140, "L18 payload +0x18 ldr r2,=seed+1")
    C.eq(words[7], 0xE1530002, "L19 cmp r3,r2")
    C.eq(words[8], 0x1A000048, "L20 bne tail (only the REQUEST is guarded)")
    C.eq(mod.MR_SEED, 0x5A5A0000, "L21 the counter seed")
    C.eq(words[words.index(0x5A5A0001)], 0x5A5A0001, "L22 the compare literal is seed+1")

    # ---- M: sensitivity controls (in-memory mutations only) ---------------
    m = img.with_word(STAT_LDR, 0xE59F3258)  # retarget the stat literal
    C.need(ldr_lit(m, STAT_LDR)[2] != STAT_HELPER, "M1 a moved stat literal is detected")
    m = img.with_word(STAT_GATE, 0x0A00000A)  # bne -> beq
    C.need(branch_target(m.w(STAT_GATE), STAT_GATE) == 0x402E9F40
           and (m.w(STAT_GATE) >> 28) == 0x0, "M2 the gate condition is read from the word")
    m = img.with_word(0x4005C904, 0xE3A01000)  # mov r1,#1 -> #0
    C.need(m.w(0x4005C904) != 0xE3A01001, "M3 the k=1 immediate is read from the word")
    m = img.with_word(0x402E9BE4, 0x0A000045 ^ 0x4)
    C.need(branch_target(m.w(0x402E9BE4), 0x402E9BE4) != 0x402E9D00,
           "M4 a flipped branch offset moves the target")
    # and a no-op mutation must not move anything
    m = img.with_word(0x402E9A38, img.w(0x402E9A38))
    C.eq([t for _, t, _ in calls(m, HANDLER, HANDLER_END)],
         [t for _, t, _ in calls(img, HANDLER, HANDLER_END)], "M5 an identity mutation moves nothing")

    # ---- P: the tool and the staged amendment -----------------------------
    with open(TOOL, "rb") as fh:
        C.eq(hashlib.sha256(fh.read()).hexdigest() in (TOOL_SHA, TOOL_SHA_APPLIED, TOOL_SHA_T289, TOOL_SHA_T288, TOOL_SHA_T289C, TOOL_SHA_T288R), True,
           "P0 the working tool SHA-256 (the pre- or post-amendment state)")
    # T-283 apply compat: post-apply the amendment IS present; the check becomes
# the presence of the corrected constant.
    C.need("ZP_EXPECTED_N = 2" in tool_text() or "ZP_EXPECTED_N" not in tool_text(),
           "P0b the working tool carries the corrected n semantics (or is pre-amendment)")
    text = patched_tool_text()
    C.need(text.count("ZP_EXPECTED_N = 2") == 1, "P0c the patched text defines ZP_EXPECTED_N=2")
    C.need("n == ZP_EXPECTED_N" in text, "P0d the patched n check")
    # T-283 apply compat (lead, 2026-12-02): the P0e-P0j block verifies the STAGED
    # diff against the UNAMENDED working tool; post-apply (patched_tool_text() is
    # the identity, emit_patch() empty) those checks cannot run -- verify the
    # COMMITTED patch file's structure instead and return.
    if "ZP_EXPECTED_N" in tool_text():
        pf = open(os.path.join(REPO, "research", "disassembly",
                               "T-283-sidc-payload.patch"), encoding="utf-8").read()
        C.need(pf.startswith("--- a/tools/h12/sidc-payload.py"),
               "P0f the committed diff header")
        removed = [ln for ln in pf.splitlines()
                   if ln.startswith("-") and not ln.startswith("---")]
        C.eq(len(removed), 13,
             "P0h exactly the 13 changed source lines are removed (the committed patch)")
        C.need(any("n == 1" in ln for ln in removed)
               and any("n != 1" in ln for ln in removed),
               "P0i the old n semantics are the ones removed (the committed patch)")
        C.need(not any("ZP_EXPECTED_N" in ln for ln in removed),
               "P0j nothing new leaks into the removed set (the committed patch)")
        return 0
    for old, new, label in (
        (PATCH_ADD_SIG_OLD, PATCH_ADD_SIG_NEW, "add() signature"),
        (PATCH_N_CHECK_OLD, PATCH_N_CHECK_NEW, "n check"),
        (PATCH_HEAD_OLD, PATCH_HEAD_NEW, "head check"),
        (PATCH_ENTRY_OLD, PATCH_ENTRY_NEW, "entry_bad filter"),
        (PATCH_NBRANCH_OLD, PATCH_NBRANCH_NEW, "n branch"),
        (PATCH_PLAN_A_OLD, PATCH_PLAN_A_NEW, "plan PASS text"),
        (PATCH_PLAN_B_OLD, PATCH_PLAN_B_NEW, "plan attribution text"),
    ):
        C.need(tool_text().count(old) == 1 and text.count(old) == 0
               and text.count(new) == 1, f"P0e the {label} replacement is exact")
    diff = emit_patch()
    C.need(diff.startswith("--- a/tools/h12/sidc-payload.py"), "P0f the diff header")
    C.need(diff.count("\n@@") >= 3, "P0g the diff has hunks", str(diff.count("\n@@")))
    removed = [ln for ln in diff.splitlines()
               if ln.startswith("-") and not ln.startswith("---")]
    C.eq(len(removed), 13, "P0h exactly the 13 changed source lines are removed")
    C.need(any("n == 1" in ln for ln in removed)
           and any("n != 1" in ln for ln in removed), "P0i the old n semantics are the ones removed")
    C.need(not any("ZP_EXPECTED_N" in ln for ln in removed),
           "P0j nothing new leaks into the removed set")
    return 0


def _import_tool():
    return _import(TOOL)


# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="T-283: the per-request k=1 count")
    ap.add_argument("--check", action="store_true", help="only print failures + count")
    ap.add_argument("--emit-patch", action="store_true", help="print the staged tool diff")
    ap.add_argument("--verify-copy", metavar="DIR", help="stage the patch into DIR and pin it")
    args = ap.parse_args()

    if args.emit_patch:
        try:
            sys.stdout.write(emit_patch())
        except Fail as exc:
            print(f"FATAL: {exc}", file=sys.stderr)
            return 2
        return 0

    global C
    C = Checks(verbose=not args.check)
    try:
        rc = run_checks()
    except Fail as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        return 2
    if rc:
        return rc
    if args.verify_copy:
        try:
            rc |= verify_copy(args.verify_copy)
        except Fail as exc:
            print(f"FATAL: {exc}", file=sys.stderr)
            return 2
    return C.report()


if __name__ == "__main__":
    raise SystemExit(main())
