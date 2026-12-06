#!/usr/bin/env python3
"""Checkpoint-3 (2026-12-06) independent validation -- validator's own decoders.

Deterministic, read-only, offline.  Re-derives, from the pinned held bytes,
the load-bearing claims of research/checkpoints/2026-12-06-checkpoint-3.md:
  R1  the 0x80/0x82 write condition at UPD 0x4000FB24..0x4000FB34
  R2  the working-boot exclusion given the captured header ([hdr+0x20]=0)
  R3  the two-case argument (card path writes 0x80; measured bit 1 = 0)
  S1  the card-loaded APP gate reads the NAND RSV header and bails on zero
  S2  the held post-handoff routes (verifier hang, reset sites, no retry,
      no direct BL/B in the APP to a card-path VA; scoped negative)
  U   the update-path stage order (FW1 worker before the FW2 guard)
  ROM the ROM identity / media-strap bit 8 / second-copy bit 8 readers
  H12 textual citation spot-checks (runbook / tool / T-216 window)
  Q32 the B1 2%-scan fix, imm-form store scan over [0,0xD000) + control
  C   checkpoint structure: every section-3 chunk graded + linked;
      every section-5 ledger row names wrong + replacement + record

Pins are fail-closed: a missing file or a size/SHA mismatch exits 2 before
any content check.  A failed content check exits 1.  Success exits 0.
No file is written.  Two consecutive runs are byte-identical (no timestamps,
no randomness, fixed order).

Run: python3 -I tests/checkpoint3-validation.py
"""
import ast, hashlib, importlib.util, os, re, struct, sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def P(*a): return os.path.join(REPO, *a)

# ---------------- pins (checkpoint section 6 + captured inputs) ----------------
PINS = {
    "scripts/disassembly/t323_pa0_tail_probe.py": (None, "e42e449906b1cc1ec2eeca6e12bfa2178906c823d5e6b22e78e1fab5bc4da13b"),
    "scripts/disassembly/t326_pa0_tail_gates2.py": (None, "db6012a7ff69d8ae150221b4a88569e63beaa8a7075d12df3b1798da44931d9f"),
    "tools/h12/sidc-payload.py": (None, "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"),
    "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin": (14910464, "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin": (666112, "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
    "research/captures/cprime-round1-capture-2026-12-02.txt": (1383, "7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd"),
    "firmware/extracted/t326-pa0-readback-2026-12-05.bin": (20128, "cc959fe0cc48e2f3786f34b4dd55907d99c9312e8457da747189a257a5992fdf"),
    "firmware/extracted/t326-pa0-readback-hi-2026-12-05.bin": (45056, "94aafee6f81ee6ac45fb511c29b79da4b2b58ad3411d0937659bdcc3e3e2212e"),
    "firmware/extracted/pa0-page-composed-2026-12-05.bin": (65536, "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"),
    "research/captures/colddata-backup-2026-12-02.bin": (1024, "9657f8000efe79d4566f4060b142a4f8265cd6e0ee6959c3d37e7c997fbaf036"),
    "firmware/extracted/t326-pa0-tail-2026-12-05.txt": (82339, "b7f95e66b1f4da9aa7fb333e85b7be26c0e1d460f7fbacab2f7edfb039985832"),
    "firmware/extracted/t326-pa0-tail-hi-2026-12-05.txt": (181435, "6a3be980fd1df11be6c086a53c3992a2039be5d8a462611c6faf8ec6f97387cd"),
    "research/captures/f100-discriminator-2026-12-03.txt": (2926, "b1bf5fd3de3aac4e0bb006ff03f664e875729565f74b0a25696374dfd1a65fb9"),
    "research/captures/t300-strap-block-2026-12-03.txt": (1899, "711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6"),
}
M4C2_SHA = "80f4f0ac341848637ee1f62502af71987f572c07fa19ec0e2cb038c34afd29db"
M4C_SHA = "76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72"

def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""): h.update(c)
    return h.hexdigest()

def gate():
    bad = []
    for rel, (size, sha) in PINS.items():
        p = P(rel)
        if not os.path.isfile(p): bad.append("MISSING " + rel); continue
        if size is not None and os.path.getsize(p) != size: bad.append(f"SIZE {rel} {os.path.getsize(p)}!={size}")
        if sha_file(p) != sha: bad.append("SHA " + rel)
    # m4c: derive from the tool's own pinned constants (AST, no import)
    try:
        tree = ast.parse(open(P("tools/h12/sidc-payload.py"), encoding="utf-8").read())
        words = None
        for n in tree.body:
            if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "MR4C_IMAGE_WORDS":
                words = ast.literal_eval(n.value)
        if words is None: bad.append("M4C constants not found")
        else:
            b = b"".join(struct.pack("<I", w) for w in words)
            if len(words) != 107 or len(b) != 428 or hashlib.sha256(b).hexdigest() != M4C_SHA:
                bad.append("M4C derived sha/size mismatch")
    except Exception as e: bad.append(f"M4C parse error: {e}")
    # m4c2: derive from the builder module's assembled IMAGE_BYTES (import only)
    try:
        spec = importlib.util.spec_from_file_location("t326_m4c2_image_cp3", P("scripts/disassembly/t326_m4c2_image.py"))
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        if len(mod.WORDS) != 105 or mod.IMAGE_LEN != 420 or mod.IMAGE_SHA256 != M4C2_SHA:
            bad.append("M4C2 derived sha/size mismatch")
    except Exception as e: bad.append(f"M4C2 import error: {e}")
    if bad:
        print("GATE: " + "; ".join(bad)); raise SystemExit(2)

# ---------------- own A32 helpers ----------------
def ror32(v, n):
    n &= 31; return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF if n else v & 0xFFFFFFFF
def dp_imm(w):
    # returns (opcode, S, Rn, Rd, imm) for DP-immediate class, else None
    # A32 DP-imm: bits[27:26]=00, I(bit25)=1 (MOVW/MOVT excluded by opcode use sites)
    if ((w >> 26) & 3) != 0 or ((w >> 25) & 1) != 1: return None
    if ((w >> 20) & 0xFF) in (0x30, 0x34): return None  # MOVW/MOVT are not DP-imm
    return ((w >> 21) & 0xF, (w >> 20) & 1, (w >> 16) & 0xF, (w >> 12) & 0xF,
            ror32(w & 0xFF, ((w >> 8) & 0xF) * 2))
def sx24(v):
    v &= 0xFFFFFF; return v - 0x1000000 if v & 0x800000 else v
def branch_target(pc, w): return (pc + 8 + (sx24(w) << 2)) & 0xFFFFFFFF
def ldr_lit_target(pc, w):
    off = w & 0xFFF; return (pc + 8 + (off if (w >> 23) & 1 else -off)) & 0xFFFFFFFF
def is_ldr_lit(w): return (w & 0x0F7F0000) == 0x051F0000 and (w >> 28) != 0xF
def is_branch(w): return ((w >> 25) & 7) == 0b101 and (w >> 28) != 0xF
def str_imm(w):
    # (Rd, Rn, signed_disp) for STR immediate (L=0), else None
    if (w >> 28) == 0xF or ((w >> 26) & 3) != 1 or ((w >> 20) & 1) != 0: return None
    d = w & 0xFFF; return ((w >> 12) & 0xF, (w >> 16) & 0xF, d if (w >> 23) & 1 else -d)

N = 0; FAILS = []
def ck(ok, label, detail=""):
    global N; N += 1
    print(("ok   " if ok else "FAIL ") + label + (f" [{detail}]" if detail else ""))
    if not ok: FAILS.append(label)

def main():
    gate()
    upd = open(P("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"), "rb").read()
    app = open(P("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"), "rb").read()
    page = open(P("firmware/extracted/pa0-page-composed-2026-12-05.bin"), "rb").read()
    def uw(va): return struct.unpack_from("<I", upd, va - 0x40000000)[0]
    def aw(va): return struct.unpack_from("<I", app, va - 0x40000000)[0]
    def pw(a): return struct.unpack_from("<I", page, a)[0]

    # ---------- R1: the 0x80/0x82 condition ----------
    w24, w28, w30, w34, w38 = uw(0x4000FB24), uw(0x4000FB28), uw(0x4000FB30), uw(0x4000FB34), uw(0x4000FB38)
    ck((w24, w28, w30, w34, w38) == (0xE2040407, 0xE3500402, 0x13A00080, 0x03A00082, 0xE3A01082),
       "R1a FB24/FB28/FB30/FB34/FB38 encodings", f"{w24:08x} {w28:08x} {w30:08x} {w34:08x} {w38:08x}")
    d = dp_imm(w24); ck(d == (0x0, 0, 4, 0, 0x07000000), "R1b FB24 decodes AND r0,r4,#0x07000000", str(d))
    d = dp_imm(w28); ck(d == (0xA, 1, 0, 0, 0x02000000), "R1c FB28 decodes CMP r0,#0x02000000", str(d))
    ck((w30 >> 28) == 1 and dp_imm(w30)[4] == 0x80 and (w34 >> 28) == 0 and dp_imm(w34)[4] == 0x82,
       "R1d FB30 MOVNE #0x80 / FB34 MOVEQ #0x82 (cond 1/0)")
    def write_for(desc, mask=0x07000000, cmpv=0x02000000):
        return 0x82 if (desc & mask) == cmpv else 0x80
    # descriptor assignments enumerated from the UPD bytes (moveq/orreq sites)
    sites = [(0x4000F350, 0x01000000), (0x4000F36C, 0x02000000), (0x4000F394, 0x08000000),
             (0x4000F3B0, 0x81000000), (0x4000F3CC, 0x82000000), (0x4000F3F4, 0x88000000),
             (0x4000F800, 0x01000000), (0x4000F824, 0x81000000), (0x4000F848, 0x02000000),
             (0x4000F86C, 0x82000000), (0x4000F88C, 0x08000000), (0x4000F8B4, 0x88000000)]
    allok = True
    for va, desc in sites:
        w = uw(va); dd = dp_imm(w)
        if dd is None or dd[4] != desc: allok = False
    ck(allok, "R1e all 12 descriptor sites carry the claimed immediates (6 moveq + 4 orreq + 2 rawc)")
    got = {desc: write_for(desc) for _, desc in sites}
    ck(got == {0x01000000: 0x80, 0x02000000: 0x82, 0x08000000: 0x80,
               0x81000000: 0x80, 0x82000000: 0x82, 0x88000000: 0x80},
       "R1f only [26:24]==010 writes 0x82; FW1/file/rawc classes write 0x80", str({hex(k): hex(v) for k, v in sorted(got.items())}))
    # file-arm fallback: r4 = fd from 0x4004061C; its OR immediates stay in low bits
    ck(uw(0x4000F40C) == 0xE2504000 and uw(0x40040628) == 0x13A04003,
       "R1g file fallback: F40C subs r4,r0 (fd); 40628 movne r4,#3 (fd base)")
    fd_or = [dp_imm(uw(va))[4] for va in (0x40040634, 0x40040640, 0x40040654, 0x40040660, 0x40040668, 0x40040670, 0x40040678)]
    ck(all((v & 0x07000000) == 0 for v in fd_or), "R1h fd descriptor ORs never set bits [26:24] -> always 0x80", str([hex(v) for v in fd_or]))
    # RMW helper: bic/orr/strh at 0x4006B1A4, pool 0x10004000, mask r1=0x82 at FB38
    ck((uw(0x4006B1B4), uw(0x4006B1B8), uw(0x4006B1BC), uw(0x4006B1C4)) == (0xE1C22001, 0xE1822000, 0xE1C325B4, 0x10004000),
       "R1i RMW helper 6B1A4: bic r2,r2,r1; orr r2,r2,r0; strh [r3,#0x54]; pool 0x10004000")
    def rmw(old, val, mask=0x82): return ((old & ~mask) | (val & mask)) & 0xFFFF
    ck(rmw(0x0102, 0x80) == 0x0180 and rmw(0x0100, 0x82) == 0x0182,
       "R1j RMW clears-then-sets: value 0x80 forces bit1=0 (0x0102->0x0180), 0x82 forces bit1=1")
    # Failure F107 address/base mutants (must bite; changing the mask/compare, not the branch)
    ck(write_for(0x02000000, mask=0x01000000) == 0x80 and write_for(0x01000000, cmpv=0x01000000) == 0x82,
       "R1k mutants: mask 0x07000000->0x01000000 flips FW2 to 0x80; cmp 0x02000000->0x01000000 flips FW1 to 0x82")

    # ---------- captured header (own parse of the committed F100 text) ----------
    txt = open(P("research/captures/f100-discriminator-2026-12-03.txt"), encoding="utf-8").read()
    words = []
    inwin = False
    for line in txt.splitlines():
        if line.startswith("---") and "window_snapshot" in line: inwin = True; continue
        if inwin and line.startswith("---"): break
        if inwin and line.strip().startswith("+"):
            toks = line.split()[1:]
            words += [int(t, 16) for t in toks]
    ck(len(words) == 128, "HDRa F100 window_snapshot parses to 128 words (0x200 B)", str(len(words)))
    def hdr(off): return words[off // 4]
    ck((hdr(0x14), hdr(0x1C), hdr(0x20)) == (0x31B, 0xE38400, 0),
       "HDRb captured header +0x14=0x31B +0x1C=0xE38400 +0x20=0", f"{hdr(0x14):x}/{hdr(0x1C):x}/{hdr(0x20):x}")
    # ---------- R2: working-boot exclusion ----------
    ck(uw(0x4002DF3C) == 0x4002DFE4 and uw(0x4002DF40) == 0x4002DFEC
       and uw(0x4002DFE4) == 0xE594001C and uw(0x4002DFEC) == 0xE5940020,
       "R2a op-4 table: sub 12 -> ldr r0,[r4,#0x1C]; sub 13 -> ldr r0,[r4,#0x20]")
    ck((uw(0x4002F910), uw(0x4002F914)) == (0xE3A02C02, 0xEB016226),
       "R2b op-4 context: mov r2,#0x200; bl memcpy (verbatim 0x200-B header copy)")
    ck(uw(0x4000F5F4) == 0xE3550000 and branch_target(0x4000F5F8, uw(0x4000F5F8)) == 0x4000F5C4
       and ldr_lit_target(0x4000F5C4, uw(0x4000F5C4)) == 0x4000FC34 and uw(0x4000FC34) == 0x4009377C,
       "R2c size-0: F5F4 cmp r5,#0; beq F5C4 -> pool -> 'file Size is 0' string pointer")
    off = 0x4009377C - 0x40000000; ck(upd[off:off + 14] == b"file Size is 0", "R2d 'file Size is 0' bytes held at 0x4009377C")
    ck(hdr(0x20) == 0 and hdr(0x1C) == 0xE38400,
       "R2e FW2-class size = [hdr+0x20] = 0 -> size-0 rejection, cannot boot; FW1 size = [hdr+0x1C] nonzero")
    # ---------- R3: two-case + measured read ----------
    t300 = open(P("research/captures/t300-strap-block-2026-12-03.txt"), encoding="utf-8").read()
    m = re.search(r"0x10004054 \(LDRH\) = 0x([0-9a-fA-F]+)", t300)
    meas = int(m.group(1), 16) if m else -1
    ck(meas == 0x0100 and ((meas >> 1) & 1) == 0 and ((meas >> 7) & 1) == 0 and ((meas >> 8) & 1) == 1,
       "R3a T-300 measured [0x10004054]=0x0100 (bit1=0, bit7=0, bit8=1)", f"{meas:04x}")
    ck(write_for(3) == 0x80 and rmw(0x0100, write_for(3)) & 2 == 0,
       "R3b card/file arm writes 0x80; RMW result bit1=0 regardless of prior low byte")
    ck(write_for(0x01000000) == 0x80 and write_for(0x02000000) == 0x82,
       "R3c case (a) FW1-class working boot writes 0x80 (identical); case (b) FW2-class would write 0x82 (excluded by R2)")

    # ---------- S1: APP gate ----------
    ck(aw(0x40000340) == 0xEB000135 and branch_target(0x40000340, aw(0x40000340)) == 0x4000081C,
       "S1a verifier bl at 0x40000340 -> gate 0x4000081C (branch arithmetic)")
    ck((aw(0x400007F4), aw(0x400007F8), aw(0x40000800)) == (0xE59F3004, 0xE1D305B4, 0x10004000),
       "S1b gate input helper 7F4: ldrh r0,[0x10004000,#0x54] = [0x10004054]")
    gw = [aw(0x40000824), aw(0x40000828), aw(0x4000082C), aw(0x40000830), aw(0x40000834), aw(0x40000838), aw(0x4000083C)]
    ck(gw == [0xE3A0343F, 0xE3100002, 0xE593200C, 0x15930018, 0x05930014, 0x15931020, 0x0593101C],
       "S1c gate 081C: mov r3,#0x3F000000; tst r0,#2; ldreq/ne [r3,#0x14/#0x18/#0x1C/#0x20]")
    ad4 = (hdr(0x1C) + 0x1FF) >> 9
    ck(ad4 == 0x71C2 and ad4 != 0, "S1d bit1=0 arm AD4=(0xE38400+0x1FF)>>9=0x71C2 (accept); zero field -> AD4=0 -> bail", f"{ad4:04x}")
    ck(aw(0x40000344) == 0xE5961004 and aw(0x40000348) == 0xE3510000
       and branch_target(0x4000034C, aw(0x4000034C)) == 0x40000768,
       "S1e verifier: ldr r1,[r6,#4]; cmp #0; beq 0x40000768 (the message/hang arm)")
    ad4_mut = (hdr(0x3C) + 0x1FF) >> 9
    ck(ad4_mut == 0, "S1f base mutant: header base +0x20 reads +0x3C=0 -> AD4=0 (accept flips to bail)")

    # ---------- S2a: verifier arms -> print -> 0x31D8 hang ----------
    ck((aw(0x40000768), aw(0x40000778), aw(0x40000788)) == (0xE3A03002, 0xE59F206C, 0xE59F3060),
       "S2a1 0768 mov r3,#2; 0778 ldr r2,[pc,#0x6c]; 0788 ldr r3,[pc,#0x60]")
    ck(ldr_lit_target(0x40000788, aw(0x40000788)) == 0x400007F0 and aw(0x400007F0) == 0x31D8,
       "S2a2 ldr at 0788 -> pool 0x400007F0 = low 0x31D8 (not 0x400031D8)")
    ck(ldr_lit_target(0x40000780, aw(0x40000780)) == 0x400007C4 and aw(0x400007C4) == 0x2700,
       "S2a3 print call at 0784 blx r3 with r3=0x2700 (ROM printf)")
    ck((pw(0x31D8), pw(0x31DC), pw(0x31E4), pw(0x31E8)) == (0xE92D4008, 0xE59F0008, 0xEBFFFF03, 0xEAFFFFFD),
       "S2a4 ROM 0x31D8: push; ldr r0,[pc,#8]; bl 0x2DF8; b 0x31E4 (key-wait hang loop, not a reset)")
    ck(page[0xE163:0xE163 + 16] == b"Entering SP-Boot", "S2a5 ROM 0x31D8 prints 'Entering SP-Boot'")

    # ---------- S2b: reset sites, no card-path return (scoped) ----------
    sites = [0x40000000 + a for a in range(0, len(app), 4) if struct.unpack_from("<I", app, a)[0] == 0xE583203C]
    real = [va for va in sites if aw(va - 8) == 0xE3A02001 and aw(va - 4) == 0xE3A03201]
    ck(real == [0x400005C8, 0x4000F28C, 0x4000F358],
       f"S2b1 exactly 3 reset sites carry mov r2,#1; mov r3,#0x10000000; str r2,[r3,#0x3C] (of {len(sites)} word matches)", str([hex(v) for v in real]))
    ck(aw(0x4000F290) == 0xEAFFFFFE and branch_target(0x4000F290, aw(0x4000F290)) == 0x4000F290
       and aw(0x4000F35C) == 0xEAFFFFFE,
       "S2b2 F290/F35C are b . (hang after the reset request)")
    def branch_hits(buf, targets):
        out = []
        for a in range(0, len(buf), 4):
            w = struct.unpack_from("<I", buf, a)[0]; va = 0x40000000 + a
            if is_branch(w) and branch_target(va, w) in targets: out.append(va)
        return out
    ck(branch_hits(app, {0x4000F270, 0x40001048, 0x4000FC70, 0x400172AC}) == [],
       "S2b3 no direct BL/B in the APP slice to 0x4000F270/0x40001048/0x4000FC70/0x400172AC (scoped: direct edges only)")
    lit = [a for a in range(0, len(app), 4) if struct.unpack_from("<I", app, a)[0] == 0x1000003C]
    ck(lit == [], "S2b5 no literal word 0x1000003C anywhere in the APP slice")
    mut = bytearray(app); struct.pack_into("<I", mut, 0x400005C4 - 0x40000000, 0xE3A03210)
    mreal = [0x40000000 + a for a in range(0, len(mut), 4)
             if struct.unpack_from("<I", mut, a)[0] == 0xE583203C
             and struct.unpack_from("<I", mut, a - 8)[0] == 0xE3A02001
             and struct.unpack_from("<I", mut, a - 4)[0] == 0xE3A03201]
    ck(len(mreal) == 2, "S2b6 base mutant: r3 #0x10000000->#0x10000010 at 05C4 drops the reset-site census 3->2")
    ck(uw(0x40000980) == 0xE2855001 and uw(0x40000984) == 0xE3550006
       and branch_target(0x40000988, uw(0x40000988)) == 0x400008AC,
       "S2b7 record loop: add r5,#1; cmp #6; bne 0x400008AC (forward only, no retry)")
    ck(ldr_lit_target(0x4000108C, uw(0x4000108C)) == 0x40001148 and uw(0x40001148) == 0x4008F0F3
       and uw(0x400010E8) == 0xE8BD8FF0,
       "S2b8 'FW boot error' print at 0108C, then pop {..,pc} at 010E8 (returns, no loop to F270)")

    # ---------- U: update-path order ----------
    def bl_tgt(va): return branch_target(va, uw(va))
    ck(uw(0x40018AE0) == 0xE594501C and uw(0x40018AE8) == 0xE3550000
       and branch_target(0x40018AF4, uw(0x40018AF4)) == 0x40018B2C and bl_tgt(0x40018B10) == 0x400176CC,
       "U1 FW1 guard: ldr r5,[r4,#0x1C]; cmp #0; beq skip; bl 0x400176CC at 0x40018B10")
    ck(uw(0x40018B38) == 0xE5945234 and uw(0x40018B40) == 0xE3550001
       and branch_target(0x40018B44, uw(0x40018B44)) == 0x40018B7C and bl_tgt(0x40018B60) == 0x400176CC,
       "U2 FW2 guard: ldr r5,[r4,#0x234]; cmp #1; bne skip; bl 0x400176CC at 0x40018B60")
    ck(0x40018B10 < 0x40018B38 < 0x40018B60, "U3 FW1 worker executes before the FW2 guard is even loaded")
    ck(b"IBACKUP" in upd, "U4 backup stage string 'IBACKUP' held in UPD (preceding stage, T-119 table)")

    # ---------- ROM identity / bit-8 distinction ----------
    ck(page[0x4B8:0x4D4] == b"SPCA6500V13 \x00ROM CODE\xab\xcd\xbe\xef\x00\x00\x00",
       "ROM1 identity bytes at [0x4B8,0x4D4)")
    t321 = open(P("research/disassembly/T-321-linux-dtb.md"), encoding="utf-8").read()
    ck('"SPCA6500"' in t321, "ROM2 T-321 machine_desc name \"SPCA6500\" matches the ROM string's SoC token")
    ck((pw(0x0E1C), pw(0x0E2C)) == (0xE2056C01, 0xE3560000) and branch_target(0x0E34, pw(0x0E34)) == 0x0E4C,
       "ROM3 media strap: and r6,r5,#0x100 at 0x0E1C; cmp #0 at 0x0E2C; beq 0x0E4C (bit 8 of [0x10000058])")
    ok8 = all(pw(a + 4) == 0xE3100C01 and branch_target(a, pw(a)) == 0x25D0 for a in (0x0D1C, 0x1060, 0x11BC, 0x12E4))
    ck(ok8, "ROM4 second-copy bit-8 readers: bl 0x25D0; tst r0,#0x100 (E3100C01) at 0x0D1C/0x1060/0x11BC/0x12E4")

    # ---------- H12 citation spot-checks (textual; live proof is the runbook) ----------
    rb = open(P("research/runbooks/h12-live-session-log.md"), encoding="utf-8").read()
    ck(all(s in rb for s in ("EnablePTPAP.txt", "0x1027", "0x40E4E900")), "H12a runbook carries EnablePTPAP / op 0x1027 / payload 0x40E4E900")
    tool = open(P("tools/h12/sidc-payload.py"), encoding="utf-8").read()
    ck("OP_RDWR = 0x1027" in tool, "H12b tool pins OP_RDWR = 0x1027")
    t216 = open(P("research/disassembly/T-216-0x1027-window-map.md"), encoding="utf-8").read()
    ck("[0x40E4DF02, 0x40E5DF12)" in t216 and (0x40E4DF02 + 0xFFFF + 16) == 0x40E5DF11,
       "H12c window base 0x40E4DF02 held (T-216); REC+0xFFFF+16 = 0x40E5DF11 end-exclusive")

    # ---------- Q32: B1 fix (imm-form scan + planted control) ----------
    def imm_store_hits(buf, lo, hi):
        hits = []
        for a in range(lo, hi, 4):
            w = struct.unpack_from("<I", buf, a)[0]; s = str_imm(w)
            if s and 0xB0 <= abs(s[2]) <= 0xC8: hits.append((a, s[2]))
        return hits
    ck(imm_store_hits(page, 0, 0xD000) == [], "Q32a no imm-form STR with |disp| in [0xB0,0xC8] in page [0,0xD000)")
    ctl = struct.pack("<II", 0xE58100B4, 0xE50100B4)
    ch = imm_store_hits(ctl, 0, 8)
    ck([d for _, d in ch] == [0xB4, -0xB4], "Q32b planted control: +0xB4 and -0xB4 stores both flagged (negative bites)")
    t334 = open(P("scripts/disassembly/t334_full_page_decode.py"), encoding="utf-8").read()
    ck("Q3.2b planted control" in t334 and "word-by-word" in t334, "Q32c t334 source carries the dated Q3.2/Q3.2b fix")

    # ---------- C: checkpoint structure ----------
    cp = open(P("research/checkpoints/2026-12-06-checkpoint-3.md"), encoding="utf-8").read()
    chunks = re.split(r"^### 3\.", cp, flags=re.M)[1:]
    grades = ("CONFIRMED", "PROVISIONAL", "UNKNOWN", "STATIC")
    links = ("Finding F", "T-1", "T-2", "T-3", "XHF-", "research/", "scripts/", "Failure F")
    ck(len(chunks) >= 6 and all(any(g in c for g in grades) and any(l in c for l in links) for c in chunks),
       f"C1 every section-3 chunk carries a grade and a link ({len(chunks)} chunks)")
    sec5 = cp.split("## 5. Corrections", 1)[1].split("## 6.", 1)[0]
    rows = [l for l in sec5.splitlines() if l.startswith("| **")]
    ck(len(rows) == 8 and all(l.count("|") >= 4 and len(l) > 60 for l in rows),
       f"C2 section-5 ledger has 8 rows, each with wrong/replacement/record columns ({len(rows)} rows)")
    for needle in ("X113", "0xB34", "link address", "0xB44", "strap block", "2%-scan", "bit-1", "F115 reconciliation"):
        ck(needle in sec5, f"C3 ledger names: {needle}")
    sec7 = cp.split("## 7. Standing rules", 1)[1]
    ck(all(s in sec7 for s in ("0x1021", "[0x000, 0x400)", "firmware/original/", "playground", "icdd")),
       "C4 section-7 carries the op/window/original/playground/icdd rules")

    print(); print(f"checks={N} failed={len(FAILS)}")
    return 1 if FAILS else 0

if __name__ == "__main__":
    sys.exit(main())
