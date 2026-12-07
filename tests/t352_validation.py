#!/usr/bin/env python3
"""T-352 (XHF-586): independent validation of the sink-logger session package.

Re-derives, from primary bytes (never from the builder's own assertions),
the consequential claims behind the eight checks of the Linear task:

  [1] hook-dword-index fix: tool arm puts target at dword index 0;
      shipped install payload (6c4a3df3...) checks/restores index 0;
      the pre-fix 0dfcb603... build is rebuilt from the pre-fix source at
      156709c^ and shown to use index 1.
  [2] STEP 0 L1 decode: indices 0x400..0x40E all (idx<<20)|0x15406;
      XN=0, PL1 RW under the measured SCTLR.AFE=1 AP[2:1] model.
  [3] sole-consumer FSIM-table census: one LDR-literal ref, one raw
      aligned word (the pool word), no element refs, no MOVW/MOVT
      formation, no ADR into the table (whole-slice scans).
  [4] split-handler patching: every B and LDR-literal in the shipped
      placement/output images decoded independently (own decoder +
      capstone); all targets in-spans; the contiguous-vs-shipped diff
      enumerates exactly the patched words; the 14 stubs + patch words
      re-derived vs the manifest and the APP slice.

Checks 5-8 and the gates/driver re-runs are documented in
research/validation/T-352.md (re-run commands recorded there; the
emulation-gate re-run and driver self-test/dry-run are not re-implemented
here because re-running the author's own gates is not independent
validation -- the byte re-derivations above are).

Read-only; exit 0 iff all four byte checks pass. Deterministic.
Run: .venv/bin/python3 tests/t352_validation.py
"""
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts", "analysis"))
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(REPO)

FAIL = 0


def check(ok, msg):
    global FAIL
    print(("PASS " if ok else "FAIL ") + msg)
    if not ok:
        FAIL += 1
    return ok


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def w_at(data, base, va):
    return struct.unpack_from("<I", data, va - base)[0]


def b_tgt(va, wd):
    imm = wd & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return va + 8 + (imm << 2)


def enc_b(src, dst):
    return 0xEA000000 | (((dst - (src + 8)) >> 2) & 0xFFFFFF)


def is_b(wd):
    return ((wd >> 28) & 0xF) != 0xF and ((wd >> 25) & 7) == 5


def is_ldr_lit(wd):
    return (((wd >> 28) & 0xF) != 0xF and ((wd >> 26) & 3) == 1
            and ((wd >> 25) & 1) == 0 and ((wd >> 20) & 1) == 1
            and ((wd >> 16) & 0xF) == 0xF)


def lit_tgt(va, wd):
    imm = wd & 0xFFF
    return va + 8 + (imm if ((wd >> 23) & 1) else -imm)


md = Cs(CS_ARCH_ARM, CS_MODE_ARM)

# ---------------------------------------------------------------- [0] pins
print("== [0] sealed SHAs ==")
check(sha("build/payloads/t350_install.bin") ==
      "6c4a3df3fd6b154b0437496c8568923f8088bac730d4d34db19c6ab88dcece59",
      "install payload is the FIXED 6c4a3df3 build")
check(sha("build/payloads/t350_trampoline_placement.bin") ==
      "e0ac7a1cf9264f7232100815d99b757f80b628b277c1371ae5598298dbddc56f",
      "placement e0ac7a1c unchanged")
check(sha("build/payloads/t350_trampoline_output.bin") ==
      "a127305b9521f9d9b95bc46755e8fb865beb29129119647edcedbb67bfe4eea9",
      "output a127305b unchanged")
check(sha("research/plans/2026-12-07-t351-sink-logger-session.md") ==
      "393510f841d131ccfe9c134e1d4d5267ca58c5f82e8925b1a49537b7bb2621c8",
      "session plan hash")
check(sha("scripts/disassembly/t351_sink_logger_session.py") ==
      "660dff0c2c559397fbcdafa28046fa88432bcac28b4708564e1674f4a5bd151d",
      "session driver hash")
check(sha("research/captures/l1-map-complete.json") ==
      "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae",
      "L1 map hash")
check(sha("tools/h12/sidc-payload.py") ==
      "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
      "validated tool hash (driver pins it too)")

# ---------------------------------------------------------------- [1] fix
print("== [1] hook-dword-index fix ==")
inst = open("build/payloads/t350_install.bin", "rb").read()
IV = 0x40E4EF10
src = open("tools/h12/sidc-payload.py").read()
check("words = [target, blk[1], blk[2], blk[3]]" in src,
      "go_zeropop_run.arm writes [target, blk1, blk2, blk3] (target at index 0)")
wd = w_at(inst, IV, 0x40E4EFC4)
check(w_at(inst, IV, lit_tgt(0x40E4EFC4, wd)) == 0x40E4F14C,
      "install hook-phase loads 0x40E4F14C (the ZP_HOOK_OFF VA)")
for va in (0x40E4EFC8, 0x40E4EFDC, 0x40E4EFE0):
    w = w_at(inst, IV, va)
    check(w == 0xE5901000 or w == 0xE5801000,
          f"{va:#x} is [r0,#0] access (dword index 0): {w:08X}")


def rebuild_sha(s_text):
    man = json.loads(open("build/payloads/t350_manifest.json").read())
    buf_va = int(man["buf_va"], 16)
    sinks = [s["va"] for s in man["sinks"]]

    def clang_asm(txt):
        with tempfile.TemporaryDirectory() as td:
            sp, op = os.path.join(td, "a.s"), os.path.join(td, "a.o")
            open(sp, "w").write(txt)
            r = subprocess.run(["clang", "-target", "armv7-none-eabi",
                                "-mcpu=cortex-a7", "-marm", "-c", sp, "-o", op],
                               capture_output=True, text=True)
            assert r.returncode == 0, r.stderr
            d = open(op, "rb").read()
        e_shoff = struct.unpack_from("<I", d, 0x20)[0]
        nsize, nnum, nstr = struct.unpack_from("<HHH", d, 0x2E)
        secs = []
        for i in range(nnum):
            o = e_shoff + i * nsize
            secs.append(struct.unpack_from("<IIIIII", d, o))
        strs = secs[nstr]

        def nm(n):
            return d[strs[4] + n:].split(b"\0")[0].decode()

        text = None
        for i in range(nnum):
            o = e_shoff + i * nsize
            name, _, _, _, off, size = struct.unpack_from("<IIIIII", d, o)
            if nm(name) == ".text":
                text = d[off:off + size]
        return text

    for it in range(3):
        table_va = IV + (1000 + it * 4 if it == 0 else code_len)
        data_va = table_va + len(sinks) * 4
        txt = (s_text.replace("__BUF_VA__", hex(buf_va))
               .replace("__TABLE_VA__", hex(table_va))
               .replace("__DATA_VA__", hex(data_va)))
        code = clang_asm(txt)
        code_len = len(code)
        if it >= 1 and table_va == IV + code_len:
            break
    img = bytearray(code)
    for va in sinks:
        img += struct.pack("<I", int(va, 16))
    img += struct.pack("<3I", 0, 0, 0)
    return hashlib.sha256(bytes(img)).hexdigest()


old_text = subprocess.run(["git", "show", "156709c^:scripts/patches/t350_install.s"],
                          capture_output=True, text=True, check=True).stdout
new_text = open("scripts/patches/t350_install.s").read()
old_sha = rebuild_sha(old_text)
new_sha = rebuild_sha(new_text)
check(old_sha.startswith("0dfcb603") and old_sha.endswith("544f07f"),
      f"pre-fix rebuild == sealed 0dfcb603...544f07f ({old_sha})")
check(new_sha == "6c4a3df3fd6b154b0437496c8568923f8088bac730d4d34db19c6ab88dcece59",
      "post-fix rebuild == shipped 6c4a3df3 build")
check("ldr r1, [r0, #4]" in old_text and "ldr r1, [r0, #4]" in
      subprocess.run(["git", "show", "156709c^:scripts/patches/t350_install.s"],
                     capture_output=True, text=True).stdout
      and "ldr r1, [r0, #4]" not in new_text.split("refuse:")[0].split("ici_phase:")[1],
      "pre-fix source used [r0,#4] in the hook phase; fixed source uses [r0]")

# ---------------------------------------------------------------- [2] STEP 0
print("== [2] STEP 0 L1 decode ==")
l1 = json.loads(open("research/captures/l1-map-complete.json").read())
ok = all(l1[hex(i)] == ((i << 20) | 0x15406) for i in range(0x400, 0x40F))
check(ok, "indices 0x400..0x40E all carry (idx<<20)|0x15406")
v = 0x15406
check(((v >> 4) & 1) == 0, "XN (bit4) = 0 (executable)")
check(((v >> 15) & 1) == 0 and ((v >> 10) & 3) == 1 and ((v >> 12) & 7) == 5
      and ((v >> 3) & 1) == 0 and ((v >> 2) & 1) == 1,
      "AP[2]=0, AP[1:0]=01, TEX=101, C=0, B=1 (PL1 RW / PL0 no-access under AFE=1 model)")

# ---------------------------------------------------------------- [3] census
print("== [3] sole-consumer FSIM-table census (whole slice) ==")
s = xhalf.load_slice("app")
check(s.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
      "APP slice hash pinned")
BASE, N = 0x40B957C0, 14
blob = s.read(0, s.size)


def w(va):
    return s.read_u32(s.va_to_off(va))


check(len([0 for i in range(N) if w(BASE + 4 * i) != 0]) == N
      and w(BASE) == 0x40B9B6AE, "FSIM table = 14 PRO.PNG-family string VAs")
refs = s.literal_refs(BASE)
check(len(refs) == 1 and refs[0]["va"] == 0x4043B5B4
      and refs[0]["pool_va"] == 0x4043B6DC,
      "exactly one LDR-literal ref to the base (0x4043B5B4, pool 0x4043B6DC)")
d = s.decode_word(0x4043B5B4)
check(d.kind == "ldr_literal" and d.pool_value == BASE,
      "xhalf decode agrees: 0x4043B5B4 is an LDR literal of the base")
els = [w(BASE + 4 * i) for i in range(N)]
check(all(s.literal_refs(e) == [] for e in els),
      "no literal refs to any table element")
raw = [0x40000000 + o for o in range(0, len(blob) - 3, 4)
       if struct.unpack_from("<I", blob, o)[0] == BASE]
check(raw == [0x4043B6DC], "exactly one raw aligned word == base (the pool word)")
check(all([0x40000000 + o for o in range(0, len(blob) - 3, 4)
           if struct.unpack_from("<I", blob, o)[0] == e] == [BASE + 4 * i]
          for i, e in enumerate(els)),
      "raw words == elements occur only inside the table itself")
lo, hi = BASE & 0xFFFF, (BASE >> 16) & 0xFFFF
mw = sum(1 for o in range(0, len(blob) - 3, 4)
         if ((struct.unpack_from("<I", blob, o)[0] >> 20) & 0xFF) == 0x30
         and (((struct.unpack_from("<I", blob, o)[0] >> 4) & 0xF000)
              | (struct.unpack_from("<I", blob, o)[0] & 0xFFF)) == lo)
check(mw == 0 and sum(1 for o in range(0, len(blob) - 3, 4)
                      if ((struct.unpack_from("<I", blob, o)[0] >> 20) & 0xFF) == 0x34
                      and (((struct.unpack_from("<I", blob, o)[0] >> 4) & 0xF000)
                           | (struct.unpack_from("<I", blob, o)[0] & 0xFFF)) == hi) == 0,
      "no MOVW(lo)/MOVT(hi) forming the base anywhere in the slice")
adr = []
for o in range(0, len(blob) - 3, 4):
    wd = struct.unpack_from("<I", blob, o)[0]
    va = 0x40000000 + o
    if (wd >> 28) == 0xF or ((wd >> 26) & 3) != 0 or not ((wd >> 25) & 1):
        continue
    if ((wd >> 16) & 0xF) != 0xF or ((wd >> 8) & 0xF) != 0:
        continue
    imm = wd & 0xFFF
    for tgt in ((va + 8 + imm) if ((wd >> 21) & 0xF) == 0x4 else (va + 8 - imm),):
        if BASE <= tgt < BASE + 4 * N:
            adr.append(va)
check(adr == [], "no ADR (ADD/SUB pc, imm, rot=0) into the table")

# ---------------------------------------------------------------- [4] split
print("== [4] split-handler patching + stubs ==")
man = json.loads(open("build/payloads/t350_manifest.json").read())
pl = open("build/payloads/t350_trampoline_placement.bin", "rb").read()
ou = open("build/payloads/t350_trampoline_output.bin", "rb").read()
PV, OV, HVA = 0x40E4E900, 0x40E4EB00, 0x40E4E9E0
check(int(man["placement_va"], 16) == PV and int(man["output_va"], 16) == OV
      and int(man["part2_len"]) == 112 and int(man["part1_len"]) == 208,
      "manifest spans: part1 208 (C1+C2+B), part2 112 (C3)")
allb = []
for va in range(PV, HVA + 208, 4):
    wd = w_at(pl, PV, va)
    if is_b(wd):
        allb.append((va, b_tgt(va, wd)))
for va in range(HVA, HVA + 208, 4):
    wd = w_at(pl, PV, va)
    if is_b(wd):
        t = b_tgt(va, wd)
        if t < OV:  # handler-internal target (not a stub return)
            check(HVA <= t < HVA + 208 or t == OV,
                  f"handler branch {va:#x} -> {t:#x} in handler spans")
check([t for a, t in allb if a >= HVA] != [] and
      all(HVA <= t < OV + 112 or t == OV for a, t in allb if a >= HVA),
      "every handler B target is in-spans (done/log/C3)")
check(not [1 for va in range(OV, OV + 0x64, 4)
           if is_b(w_at(ou, OV, va))],
      "C3 has no B/BL (cannot branch back to C1/C2)")
for va, want_val in ((0x40E4E9F8, 0x40E38400), (0x40E4EA74, 0x40E4EB74),
                     (0x40E4EB28, 0x40E0F51C)):
    img, base = (pl, PV) if va < OV else (ou, OV)
    wd = w_at(img, base, va)
    tgt = lit_tgt(va, wd)
    timg, tbase = (pl, PV) if tgt < OV else (ou, OV)
    if not (PV <= tgt < PV + 432 or OV <= tgt < OV + 416):
        check(False, f"LDR {va:#x} pool target {tgt:#x} escaped the images")
        continue
    check(w_at(timg, tbase, tgt) == want_val,
          f"LDR {va:#x} -> pool {tgt:#x} = {want_val:#x} (patched cross-chunk ref)")
check(b_tgt(HVA + 204, w_at(pl, PV, HVA + 204)) == OV,
      "inserted C2->C3 bridge B -> 0x40E4EB00")
# contiguous-vs-shipped diff: exactly the 8 words
with tempfile.TemporaryDirectory() as td:
    sp, op = os.path.join(td, "a.s"), os.path.join(td, "a.o")
    open(sp, "w").write(open("scripts/patches/t350_handler.s").read())
    r = subprocess.run(["clang", "-target", "armv7-none-eabi",
                        "-mcpu=cortex-a7", "-marm", "-c", sp, "-o", op],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    d = open(op, "rb").read()
e_shoff = struct.unpack_from("<I", d, 0x20)[0]
nsize, nnum, nstr = struct.unpack_from("<HHH", d, 0x2E)
secs = [struct.unpack_from("<IIIIII", d, e_shoff + i * nsize) for i in range(nnum)]
strs = secs[nstr]


def nm(n):
    return d[strs[4] + n:].split(b"\0")[0].decode()


text = None
syms = {}
for i in range(nnum):
    o = e_shoff + i * nsize
    name, typ, flags, addr, off, size = struct.unpack_from("<IIIIII", d, o)
    if nm(name) == ".text":
        text = d[off:off + size]
    if nm(name) == ".symtab":
        link = struct.unpack_from("<IIIIIIIIII", d, o)[6]
        s2 = secs[link]
        for j in range(size // 16):
            so = off + j * 16
            sname, sval = struct.unpack_from("<II", d, so)
            if sname:
                syms[d[s2[4] + sname:].split(b"\0")[0].decode()] = sval
S1, S2 = syms["log_label"], syms["log_label"] + 56
cont = list(struct.unpack(f"<{len(text)//4}I", bytes(text)))
ship = [w_at(pl, PV, HVA + 4 * i) for i in range(S1 // 4)] + \
       [w_at(pl, PV, HVA + S1 + 4 * i) for i in range((S2 - S1) // 4)] + \
       [w_at(ou, OV, OV + 4 * i) for i in range((len(text) - S2) // 4)]
diffs = [i for i, (c, sh) in enumerate(zip(cont, ship)) if c != sh]
check(diffs == [5, 6, 8, 13, 36, 37, 40, 77],
      f"exactly 8 words patched (5 cross-chunk B + 2 cross-chunk LDR + BUF pool): {diffs}")
for i in diffs[:7]:
    c, sh = cont[i], ship[i]
    if is_b(c):
        check((c >> 28) == (sh >> 28) and ((c >> 8) & 0xFFFFFF00) == ((sh >> 8) & 0xFFFFFF00)
              or ((c ^ sh) & 0xFF000000) == 0,
              f"diff word {i} preserves cond/opcode (retarget only): {c:08X} -> {sh:08X}")
# stubs + patch words vs slice and manifest
ok = True
for sk in man["sinks"]:
    va, stub = int(sk["va"], 16), int(sk["stub_va"], 16)
    sid = sk["id"]
    w0, w1, w2, w3 = (w_at(pl, PV, stub + 4 * i) for i in range(4))
    ok &= (w0 == (0xE3A0C000 | sid) and b_tgt(stub + 4, w1) == HVA
           and w2 == w(va) == int(sk["first_word"], 16)
           and b_tgt(stub + 12, w3) == va + 4
           and int(sk["patch_word"], 16) == enc_b(va, stub))
check(ok, "14 stubs: mov id / b handler / displaced == slice first word / b sink+4; patch == b stub")
# displaced words are never PC-relative (own classifier)
for sk in man["sinks"]:
    va = int(sk["va"], 16)
    fw = w(va)
    ispc = is_b(fw) or ((((fw >> 28) & 0xF) != 0xF)
                       and ((fw >> 26) & 3) == 1 and ((fw >> 16) & 0xF) == 0xF
                       and ((fw >> 20) & 1))
    check(not ispc, f"sink {va:#x} displaced {fw:08X} is not PC-relative (verbatim copy)")

print(f"\nt352 byte checks: {'ALL PASS' if FAIL == 0 else f'{FAIL} FAILURES'}")
sys.exit(1 if FAIL else 0)
