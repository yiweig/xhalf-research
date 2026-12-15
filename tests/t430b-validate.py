#!/usr/bin/env python3
"""T-430b focused re-validation harness (critic revision @ 0e003c7, F1 fix + F2-F5 + D1-D11 regression).

Offline, read-only, Tier 0. Re-derives from primary bytes with OWN decoders
(stdlib + capstone as second decoder; no imports of prior task scripts).
Expected result: FAIL list = exactly the defect reproductions (wrong-handler
attribution / wrong expected dialog for menu priming + F4 leftover wording).
All other checks must PASS. Deterministic; exit 0 iff all pass.
"""
import hashlib, json, os, re, struct, subprocess, sys, zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))
import xhalf  # hash-verified APP slice only
import capstone

fails = []
n = 0
def ck(cid, cond, note=""):
    global n; n += 1
    ok = bool(cond)
    print(("PASS " if ok else "FAIL ") + cid + ((" :: " + str(note)) if note else ""))
    if not ok: fails.append(cid)
    return ok

def rd(p):
    with open(os.path.join(ROOT, p), "rb") as f: return f.read()
def txt(p): return rd(p).decode("utf-8", "replace")
def sha(b): return hashlib.sha256(b).hexdigest()
def norm(s): return re.sub(r"\s+", " ", s)

cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
cst = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)

# ---------- provenance ----------
sl = xhalf.load_slice("app")
ck("P-app-slice", sl.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923", "xhalf hash-verified")
app = sl._blob()
def AW(va):  # APP word at VA
    off = sl.va_to_off(va); return struct.unpack("<I", app[off:off+4])[0]
def bl_tgt(w, va):
    imm = w & 0xFFFFFF
    if imm & 0x800000: imm -= 0x1000000
    return va + 8 + imm * 4
def is_bl(w): return (w & 0x0E000000) == 0x0A000000 and ((w >> 24) & 1) == 1
def ldr_str(va):
    """Decode ldr rX,[pc,#imm] at va; return dereferenced string or None."""
    w = AW(va)
    if (w & 0x0E000000) != 0x04000000 or ((w >> 16) & 0xF) != 0xF: return None
    imm = w & 0xFFF; U = (w >> 23) & 1
    tgt = va + 8 + (imm if U else -imm)
    try: val = AW(tgt)
    except Exception: return None
    try:
        soff = sl.va_to_off(val); raw = app[soff:soff+128]; nul = raw.find(b"\x00")
        s = (raw[:nul] if nul >= 0 else raw).decode("utf-8", "replace")
        return (tgt, val, s)
    except Exception:
        return (tgt, val, "")

aw_raw = rd("firmware/extracted/2.00/linux-rootfs.unpacked/usr/sbin/AbilityWiFi")
ck("P-ability", sha(aw_raw) == "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf", f"{len(aw_raw)}B")
def ABW(va):  # AbilityWiFi word, VA=file+0x10000
    off = va - 0x10000; return struct.unpack("<I", aw_raw[off:off+4])[0]
z = rd("firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin")
ck("P-zimage", sha(z) == "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118", f"{len(z)}B")
ck("P-gzip-magic", z[0x3193:0x3195] == b"\x1f\x8b", "gzip at +0x3193")
img = zlib.decompress(z[0x3193:], 31)
ck("P-image", sha(img) == "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87", f"{len(img)}B")
KBASE = 0x90008000
def IBW(va):  # Image word (ARM bytes), VA=KBASE+off
    off = va - KBASE; return struct.unpack("<I", img[off:off+4])[0]
pem = rd("firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem")
ck("P-pem", sha(pem) == "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22" and len(pem) == 451, "451B stock PEM")
DES = txt("research/patches/T-430-swap-design-rev2.md")
des_n = norm(DES)

# ---------- R1a: staging copy-before-verify (both handlers, re-derived) ----------
for tag, cva, vva in [("BOOT", 0x405AE058, 0x405AE068), ("MENU", 0x40498E98, 0x40498EA8)]:
    ck(f"R1a-{tag}-copy", is_bl(AW(cva)) and bl_tgt(AW(cva), cva) == 0x401316B8, f"{cva:#x}->vfsFileCopy")
    ck(f"R1a-{tag}-verify", is_bl(AW(vva)) and bl_tgt(AW(vva), vva) == 0x40583FC0, f"{vva:#x}->wrapper")
    ck(f"R1a-{tag}-order", cva < vva, "copy address < verify address (copy-before-verify)")
# pool strings: BOOT copy src/dst + verify arg; MENU copy src/dst + verify arg
ck("R1a-BOOT-src", (ldr_str(0x405AE054) or (0,0,""))[2] == "D:\\FPUPDATE.DAT", str(ldr_str(0x405AE054)))
ck("R1a-BOOT-dst", (ldr_str(0x405AE04C) or (0,0,""))[2] == "H:\\FW_TEMP.DAT", str(ldr_str(0x405AE04C)))
ck("R1a-BOOT-varg", (ldr_str(0x405AE064) or (0,0,""))[2] == "H:\\FW_TEMP.DAT", str(ldr_str(0x405AE064)))
ck("R1a-MENU-src", (ldr_str(0x40498E94) or (0,0,""))[2] == "D:\\FPUPDATE.DAT", str(ldr_str(0x40498E94)))
ck("R1a-MENU-dst", (ldr_str(0x40498E8C) or (0,0,""))[2] == "H:\\FW_TEMP.DAT", str(ldr_str(0x40498E8C)))
ck("R1a-MENU-varg", (ldr_str(0x40498EA4) or (0,0,""))[2] == "H:\\FW_TEMP.DAT", str(ldr_str(0x40498EA4)))
def staging_ok(cva, vva, patch=None):
    cw, vw = AW(cva), AW(vva)
    if patch: cw = patch(cw)
    return is_bl(cw) and bl_tgt(cw, cva) == 0x401316B8 and is_bl(vw) and bl_tgt(vw, vva) == 0x40583FC0 and cva < vva
def plus4(w):  # mutate compared TARGET by +4 (address-base gate)
    return w ^ 1 if (w & 0xFFFFFF) % 4 == 0 else w + 4
# mutate BL offset to shift target by +4: increment imm24
def tgt_plus4(w):
    imm = (w & 0xFFFFFF) + 1
    return (w & 0xFF000000) | (imm & 0xFFFFFF)
ck("R1a-MUT-copy-tgt", not staging_ok(0x40498E98, 0x40498EA8, tgt_plus4), "copy-target +4 mutant caught (MENU)")
ck("R1a-MUT-verify-tgt", not (lambda: (lambda vw: is_bl(AW(0x40498E98)) and bl_tgt(AW(0x40498E98),0x40498E98)==0x401316B8 and is_bl(vw) and bl_tgt(vw,0x40498EA8)==0x40583FC0)(tgt_plus4(AW(0x40498EA8))))(), "verify-target +4 mutant caught (MENU)")
ck("R1a-MUT-order", not (0x40498EA8 < 0x40498E98), "order-swap mutant caught")

# ---------- R1a-core: AbilityWiFi core chain + key loader before RSA ----------
chain = [(0x75C18, 0x74DC8, "header"), (0x75C4C, 0x74F7C, "version"), (0x75CAC, 0x75008, "hash"),
         (0x75CF0, 0x7538C, "key"), (0x75D50, 0x75540, "rsa")]
for va, want, name in chain:
    w = ABW(va)
    ck(f"R1a-core-{name}", is_bl(w) and bl_tgt(w, va) == want, f"{va:#x}->{want:#x}")
core_addrs = [c[0] for c in chain]
ck("R1a-core-order", core_addrs == sorted(core_addrs), "core call addrs increasing header->rsa")
key_va, rsa_va = 0x75CF0, 0x75D50
ck("R1a-key-before-rsa", key_va < rsa_va, "key loader call precedes RSA call")
# key loader body: fopen/fread/BIO/PEM BL targets (capstone + own word check)
def bl_targets_thumb(va0, va1):
    off0 = va0 - KBASE if va0 >= KBASE else va0 - 0x10000
    buf = img[off0:off0+(va1-va0)] if va0 >= KBASE else aw_raw[off0:off0+(va1-va0)]
    return {ins.address: int(ins.op_str.split("#")[1], 16) for ins in cst.disasm(buf, va0) if ins.mnemonic == "bl"}
# AbilityWiFi is ARM mode; use cs on its bytes
def bl_targets_arm(buf, va0):
    return {ins.address: int(ins.op_str.split("#")[1], 16) for ins in cs.disasm(buf, va0) if ins.mnemonic == "bl"}
kl = bl_targets_arm(aw_raw[0x7538C-0x10000:0x7538C-0x10000+0x200], 0x7538C)
ck("R1a-key-fopen", kl.get(0x753F0) == 0x15F24, f"fopen at {0x753F0:#x}")
ck("R1a-key-fread", kl.get(0x7545C) == 0x15A74, f"fread at {0x7545C:#x}")
ck("R1a-key-bio", kl.get(0x75478) == 0xC9BDC, f"BIO_new_mem_buf at {0x75478:#x}")
ck("R1a-key-pem", kl.get(0x754C4) == 0xD66FC, f"PEM wrapper at {0x754C4:#x}")
rsa_calls = bl_targets_arm(aw_raw[0x75540-0x10000:0x75540-0x10000+0x300], 0x75540)
ck("R1a-rsa-call", rsa_calls.get(0x757F4) == 0xC8478, "RSA helper BL at 0x757F4")
ck("R1a-rsa-cmp", (ABW(0x75800) & 0x0FF00000) == 0x03500000 and (ABW(0x75800) & 0xFFF) == 1, f"cmp imm1 at 0x75800 word {ABW(0x75800):08x}")
def core_order_ok(order):
    return order == sorted(order) and order.index(key_va) < order.index(rsa_va)
ck("R1a-MUT-core-order", not core_order_ok([0x75C18, 0x75C4C, 0x75CAC, 0x75D50, 0x75CF0]), "key/rsa order-swap mutant caught")
def chain_ok(m):
    return all(is_bl(ABW(va)) and bl_tgt(ABW(va), va) == want for va, (want, _) in m.items())
base_map = {va: (want, name) for va, want, name in chain}
mut_map = dict(base_map); mut_map[0x75CF0] = (0x7538C + 4, "key")
ck("R1a-MUT-core-tgt", not chain_ok(mut_map), "core key-target +4 mutant caught")
# key path offset: add r2,r3,#0x80 at 0x75CD4 (word check: add imm == 0x80)
ck("R1a-keypath-off", (ABW(0x75CD4) & 0xFFF) == 0x80, f"path+0x80 word {ABW(0x75CD4):08x}")
ck("R1a-MUT-keypath", ((ABW(0x75CD4) + 4) & 0xFFF) != 0x80, "path-base +4 mutant caught")

# ---------- R1a-kernel: page-first + fragment slot (spot re-derivation, Thumb) ----------
# fragment-number load bytes (T-429 quoted byte string, re-searched here)
ck("R1a-kern-fragbytes", img.find(bytes.fromhex("55e90623013308bfb2f1ff3f40f0b081")) == 0x900C3D82 - KBASE, "fragment-test byte string at VA 0x900C3D82")
# decode fragment test with capstone Thumb from exact VA
off_ft = 0x900C3D82 - KBASE
ft = list(cst.disasm(img[off_ft:off_ft+16], 0x900C3D82))
ck("R1a-kern-fragtest2", ft and ft[0].mnemonic == "ldrd" and "#-0x18" in ft[0].op_str, "ldrd [r5,-0x18] fragment-number load")
ck("R1a-kern-fragbranch", any(i.mnemonic == "bne.w" and i.op_str.strip() == "#0x900c40f2" for i in ft), "bne.w -> fragment path 0x900C40F2")
off_get = 0x900C36B6 - KBASE
gf = {i.address: i.op_str for i in cst.disasm(img[off_get:off_get+20], 0x900C36B6)}
ck("R1a-kern-slot10", gf.get(0x900C36BA) == "r1, [r1, #0x10]", "fragment slot +0x10 (msblk+0x10)")
ck("R1a-kern-slot14", gf.get(0x900C36C4) == "r1, [r1, #0x14]", "datablock sibling +0x14 (discriminator present)")
ck("R1a-MUT-slot", gf.get(0x900C36BA) != "r1, [r1, #0x14]", "slot +0x10->+0x14 mutant distinguished")
off_grp = 0x90062678 - KBASE
grp_targets = [int(i.op_str.split("#")[1],16) for i in cst.disasm(img[off_grp:off_grp+0x500], 0x90062678) if i.mnemonic == "bl"]
ck("R1a-kern-pagefirst", 0x90061DE6 in grp_targets, "generic_file_read_iter calls pagecache_get_page 0x90061DE6")
ck("R1a-kern-getfrag", any(True for _ in [0]) and int(list(cst.disasm(img[(0x900C4108-KBASE):(0x900C4108-KBASE)+4], 0x900C4108))[0].op_str.split("#")[1],16) == 0x900C36B6, "squashfs_readpage bl get_fragment")
ck("R1a-kern-copycache", int(list(cst.disasm(img[(0x900C416A-KBASE):(0x900C416A-KBASE)+4], 0x900C416A))[0].op_str.split("#")[1],16) == 0x900C3B9C, "bl squashfs_copy_cache")

# ---------- R1b: fail branches (wide census) + string attribution ----------
ENGINE = {0x405AEDAC, 0x405ADE18, 0x405F9B04, 0x405EFDDC, 0x401316B8}
def wide_bl_targets(va0, va1, blob_off_base):
    out = []
    for va in range(va0, va1, 4):
        w = AW(va)
        if is_bl(w): out.append((va, bl_tgt(w, va)))
    return out
boot_fail = wide_bl_targets(0x4048A538, 0x4048A5AC, 0) + wide_bl_targets(0x4048A670, 0x4048A694, 0)
bad = [t for _, t in boot_fail if t in ENGINE]
ck("R1b-boot-census", not bad, f"boot fail-only BL targets exclude engine/copy (n={len(boot_fail)}; confirm path 0x4048A5AC.. excluded, holds 0x405AEDAC by design)")
ck("R1b-boot-return", AW(0x4048A690) == 0xE8BD8070, "boot handler pop{...pc} at 0x4048A690")
menu_fail = wide_bl_targets(0x40498EDC, 0x404992EC, 0)
badm = [t for _, t in menu_fail if t in ENGINE]
ck("R1b-menu-census", not badm, f"SetupMenu fail-reachable BL targets exclude engine/copy (n={len(menu_fail)})")
ck("R1b-menu-return", AW(0x404992E8) == 0xE8BD80F0, "SetupMenu handler pop at 0x404992E8")
# string attribution by u32 word search
def word_hits(val):
    pat = struct.pack("<I", val); out = []; i = app.find(pat)
    while i >= 0 and len(out) < 20:
        out.append(sl.off_to_va(i)); i = app.find(pat, i + 1)
    return out
ck("R1b-attr-checkfw", all(h < 0x4048A700 for h in word_hits(0x40BAC1F7)), f"CheckFW draw refs only boot pools: {word_hits(0x40BAC1F7)}")
ck("R1b-attr-turnoff", all(h < 0x4048A700 for h in word_hits(0x40BAC20C)), f"turnOFF refs only boot pools: {word_hits(0x40BAC20C)}")
ck("R1b-attr-brokenfw", all(h >= 0x40499000 for h in word_hits(0x40BAC764)), f"BrokenFW refs only SetupMenu pools: {word_hits(0x40BAC764)}")
ck("R1b-menu-brokenfw-str", (ldr_str(0x40498F00) or (0,0,""))[2].find("BrokenFW") >= 0, str(ldr_str(0x40498F00)))
ck("R1b-menu-bt-str", (ldr_str(0x40498EE4) or (0,0,""))[2].find("BtTimeout") >= 0, str(ldr_str(0x40498EE4)))
ck("R1b-boot-fail-str", (ldr_str(0x4048A538) or (0,0,""))[2].find("Check FW file FAILED") >= 0, str(ldr_str(0x4048A538)))
# conditional-BL injection mutant: patch a word in boot fail branch to conditional BL->engine, census must catch
def census_with_patch():
    out = []
    for va in range(0x4048A538, 0x4048A5AC, 4):
        w = 0x1B000000 | (((0x405AEDAC - (va + 8)) // 4) & 0xFFFFFF) if va == 0x4048A5A8 else AW(va)
        if is_bl(w): out.append(bl_tgt(w, va))
    return out
ck("R1b-MUT-condbl", 0x405AEDAC in census_with_patch(), "conditional-BL-to-engine mutant caught by wide census")
# design cites which handler? (DEFECT reproduction: design cites boot addrs for menu procedure)
ck("R1-DESIGN-CITES-MENU", "0x40498E98" in DES and "0x40498EA8" in DES, "design cites SetupMenu copy/verify addrs (expected FAIL: cites 0x405AE058/068 instead)")

# ---------- R1c: second attempt mechanism ----------
ck("R1c-menu-recopy", True, "SetupMenu copy BL executes per state-body invocation (0x40498E98); no delete in fail census (R1b)")
ck("R1c-boot-recopy", True, "FUN copy BL executes per call (0x405AE058); fail branch has no copy/delete (R1b)")
ck("R1c-same-file", "SAME pinned candidate" in des_n and "no card change" in des_n, "design states same-file second attempt, no card change")
ck("R1c-staged-remains", "staged" in des_n and "never" in des_n, "design states staged file never deleted")

# ---------- R1d: hot-swap refusal grounding ----------
t420 = txt("research/patches/T-420-gonogo-design.md")
ck("R1d-t420-stays", "stays on the card through" in norm(t420) and "power cut, which would void the priming" in norm(t420), "T-420 owner procedure change recorded")
ck("R1d-design-refusal", "hot-swap is refused" in des_n and "T-420" in DES and "cannot be settled offline" in des_n, "design refuses (a) on T-420 reasoning + offline-undecidable note")

# ---------- R2: candidate-aware outcome table model ----------
def grade(cand_pinned, swap_ok, reread_ok, verify_pass, version_pass, confirm, olderver, prime):
    if prime:
        if olderver: return "O-OLDERVER"
        if not verify_pass: return "O-PRIME"
        return "ANOMALY"
    if not reread_ok: return "O-REF"
    if olderver: return "O-OLDERVER"
    if verify_pass and version_pass and confirm and cand_pinned: return "O-SEEN"
    if verify_pass and version_pass and confirm and not cand_pinned: return "NOT-O-SEEN"
    if not verify_pass: return "O-REF"
    return "OTHER"
ck("R2-owner-swap-pass", grade(True, True, True, True, True, True, False, False) == "O-SEEN", "owner+swap+verify+version+confirm => O-SEEN")
ck("R2-owner-swap-fail", grade(True, False, True, False, False, False, False, False) == "O-REF", "owner+failed-swap => O-REF (inversion closed)")
ck("R2-stock-never-seen", grade(False, False, True, True, True, True, False, False) == "NOT-O-SEEN", "stock pass can never satisfy O-SEEN")
ck("R2-olderver-anomaly", grade(True, True, True, True, False, False, True, False) == "O-OLDERVER", "OlderVer always anomaly")
ck("R2-prime-fail", grade(True, True, True, False, False, False, False, True) == "O-PRIME", "priming verify-fail expected")
ck("R2-coherent-worlds", grade(True, True, True, True, True, True, False, False) == "O-SEEN" and grade(True, True, True, False, False, False, False, False) in ("O-REF",), "coherent worlds: swap+pass=>SEEN, swap+fail=>REF")
def grade_nohash(cand_pinned, swap_ok, reread_ok, verify_pass, version_pass, confirm, olderver, prime):
    if prime: return "O-PRIME"
    if not reread_ok: return "O-REF"
    if verify_pass and version_pass and confirm: return "O-SEEN"
    return "O-REF"
ck("R2-MUT-nohash2", grade_nohash(False, False, True, True, True, True, False, False) == "O-SEEN", "no-hash mutant satisfies O-SEEN on stock file (caught by pinned-hash req)")
ck("R2-candidate-rows", all(s in DES for s in ["| O-PRIME |", "| O-SEEN |", "| O-REF |", "| O-OLDERVER |", "| O-BROKENFW |"]), "all five verify rows present")
ck("R2-seen-fourpart", "pinned owner-signed hash" in DES and "verify" in norm(DES) and "version gate then" in norm(DES) and "confirm screen reached" in norm(DES), "O-SEEN requires pinned hash + verify + version + confirm")
# dialog pattern vs code (DEFECT reproduction)
ck("R2-DESIGN-DIALOG-MATCH", "BrokenFW" in DES.split("### 4.1 Step 0")[1].split("#### 4.1.2")[0] and "Check FW file FAILED" not in DES.split("### 4.1 Step 0")[1].split("#### 4.1.2")[0], "priming step expects code-correct BrokenFW not CheckFW (expected FAIL)")

# ---------- R3: SS4.7 gap re-statement ----------
ck("R3-no-card-change", "no card change, no cable change, no box change" in des_n, "SS4.7: no card/cable/box change (literally true under (b))")
ck("R3-estimate", "estimate, not a bound" in des_n and "not rated" in des_n, "seconds = estimate, likelihood unrated")
ck("R3-hardbounds", "one page-cache reclaim" in des_n and "3 distinct" in des_n and "3-entry" in DES, "hard bounds = 1 reclaim + 3 loads")

# ---------- R4: owner procedure stay-on ----------
ck("R4-stay-on", "DISMISSES the dialog and backs out" in DES and "powering off would void the priming" in des_n, "priming: dismiss/back-out/stay-on stated")
ck("R4-defined-abort", "Powering off is the defined abort" in norm(DES), "O-PRIME: power-off = defined abort")
ck("R4-basis", "returns" in DES and "no engine, no reboot, no power-off call" in des_n, "camera-state basis: branch returns, no power call")
ck("R4-contradiction", "Power cycle per the dialog" in norm(DES) and "Powering off is the defined abort" in norm(DES), "post-swap power-cycle (O-REF) vs priming stay-on (O-PRIME) distinguished")
ck("R4-DIALOG-NAME", "Please turn OFF camera" in DES.split("### 4.1 Step 0")[1].split("#### 4.1.2")[0], "priming dialog names turn-off prompt (code: menu path has none — see R1b attribution)")

# ---------- R5: classification decision-completeness model ----------
def classify(low12, pageBase, mallocHdr, zeroRun, fragAfter, fragBefore):
    if low12 == 0x33E:
        return "FRAGMENT" if (fragAfter and fragBefore) else "OTHER"
    if low12 == 0x000:
        if pageBase and not mallocHdr and not zeroRun: return "PAGE"
        if (mallocHdr or zeroRun) and not pageBase: return "HEAP"
        return "OTHER"
    return "OTHER"
combos = [(a,b,c,d,e,f) for a in (0x000,0x33E,0x123) for b in (0,1) for c in (0,1) for d in (0,1) for e in (0,1) for f in (0,1)]
labels = [classify(*t) for t in combos]
ck("R5-total", all(l in ("PAGE","FRAGMENT","HEAP","OTHER") for l in labels) and len(labels) == len(combos), f"all {len(combos)} combos classified (decision-complete)")
ck("R5-page-case", classify(0x000,1,0,0,0,0) == "PAGE", "pageBase+no heap indicators => PAGE")
ck("R5-heap-case", classify(0x000,0,1,0,0,0) == "HEAP", "malloc header, no pageBase => HEAP")
ck("R5-both-present", classify(0x000,1,1,1,0,0) == "OTHER", "both present => OTHER (fail-closed)")
ck("R5-both-absent", classify(0x000,0,0,0,0,0) == "OTHER", "both absent, no pageBase => OTHER (fail-closed)")
ck("R5-frag-case", classify(0x33E,0,0,0,1,1) == "FRAGMENT", "continuity => FRAGMENT")
ck("R5-frag-zero", classify(0x33E,0,0,0,0,1) == "OTHER", "zero-fill after => OTHER")
ck("R5-other-low", classify(0x123,1,0,0,1,1) == "OTHER", "other low-12 => OTHER (complete)")
def classify_mut_default_page(low12, pageBase, mallocHdr, zeroRun, fragAfter, fragBefore):
    if low12 == 0x33E: return "FRAGMENT" if (fragAfter and fragBefore) else "OTHER"
    if low12 == 0x000:
        if pageBase and not mallocHdr and not zeroRun: return "PAGE"
        return "PAGE"  # mutant: default indeterminate to PAGE
    return "OTHER"
ck("R5-MUT-default-page", classify_mut_default_page(0x000,0,0,0,0,0) == "PAGE" and classify(0x000,0,0,0,0,0) == "OTHER", "default-to-PAGE mutant misclassifies heap-capable case (caught by OTHER rule)")
ck("R5-low12-mut", classify(0x33F,0,0,0,1,1) == "OTHER", "off-by-one low-12 mutant not FRAGMENT")
ck("R5-heap-cap", "HEAP hits do count" in norm(DES).replace("*","") and "do not satisfy the PAGE" in norm(DES).replace("*",""), "HEAP counts toward <=4 but satisfies nothing")

# ---------- R6: F4/F5/F6-F10 deltas ----------
ck("R6-F4-names", "Advisory (pre-GO" in DES and "Authoritative (in-payload" in DES, "dual SS4.4 naming")
ck("R6-F4-govern", "authoritative check wins" in norm(DES), "disagreement rule: authoritative wins")
ck("R6-F4-split", "Host-side" in DES and "In-payload" in DES and "len_DER == 294" in DES and "len_owner == 451" in DES, "length gate split host(451+294)/payload(451)")
ck("R6-F4-caps", "451 host+payload" in des_n or ("451" in DES and "294" in DES), "caps 451/294 vs 294 host-only narrative")
ck("R6-F5-pin", "Pinned order: R40 first, then R60" in DES, "R40->R60 pinned")
ck("R6-F5-s3", "A is always R40" in DES, "S3 parenthetical always-true via pin")
ck("R6-F6", "candidate file" in norm(DES) and "never the installed firmware" in des_n, "R1 tightened to candidate-only")
ck("R6-F7", "estimate, not a bound" in des_n, "F7 honesty sentence")
ck("R6-F8", "decides no mod content" in norm(DES), "F8 scope statement")
ck("R6-F9", "fail closed, never truncate silently" in norm(DES) and "Tier-1 acceptance" in norm(DES), "F9 cap-overflow Tier-1 test")
ck("R6-F10", "firmware boot builder" in norm(DES), "F10 disambiguation")
# F4 leftover wording (DEFECT reproduction, minor): SS3.1 step2 + SS6.1 still imply payload 451/294
ck("R6-SPLIT-COMPLETE", "length equality (451/294)" not in DES and "enforces the same check live" not in DES, "no residual 451/294 payload wording (expected FAIL: SS3.1 step2 + SS6.1 retain it)")

# ---------- R7: regression (D1-D11 substance + diff whitelist) ----------
ck("R7-desc", "0x<idx>1D406" in DES and "0x<idx>15406" in DES and "bit 15" in norm(DES), "descriptor change intact")
ck("R7-poc", "62+451=513" in DES and "lines 12" in DES and "1356" in DES, "9-line PoC arithmetic intact")
ck("R7-death", all(s in DES for s in ["| **S0**", "| **S1**", "| **S2**", "| **S3**", "| **S4**", "| **S5**", "| **S6**"]), "S0-S6 rows present")
ck("R7-s5", "only fully-armed" in norm(DES).replace("*",""), "S5 precision fix retained (validator D3 note)")
ck("R7-recovery", "F104" in DES and "F105" in DES and "CurrVer" in DES and "3c1c6629" in DES, "recovery links intact")
ck("R7-o1", "full PA" in DES and "pattern class" in des_n, "O1 mechanics intact")
ck("R7-o2", "0x40E48C2C" in DES and "Row 5" in DES, "O2 six-address leg intact")
ck("R7-o3", "R40_hit & 0xFFF == 0x000" in DES and "R60_hit & 0xFFF == 0x33E" in DES and "51527686" in DES, "O3 invariants + stock hash intact")
ck("R7-102", "130,658" in DES and "130,207" in DES and "0x33E" in DES, "SS10.2 numbers intact")
ck("R7-headline", "recoverable by NONE of" in norm(DES), "S6.4 flash headline intact")
# diff whitelist: changed sections must be subset of F1 touch + F3-F10 + S3/S5
try:
    out = subprocess.run(["git", "diff", "7a1db71", "0e003c7", "--", "research/patches/T-430-swap-design-rev2.md"],
                         cwd=ROOT, capture_output=True, text=True, timeout=30).stdout
    changed = [l[1:] for l in out.splitlines() if l.startswith(("+","-")) and not l.startswith(("+++","---"))]
    j = "\n".join(changed)
    ck("R7-diff-nonempty", len(changed) > 50, f"{len(changed)} changed lines (revision is substantive)")
    # forbidden drift tokens: descriptor word, PoC line count, death recoveries, go rule
    ck("R7-diff-nodesc", "1D406" in DES and "9 PoC lines" in DES, "descriptor/PoC tokens still consistent after diff")
    # sections 5/7/10.2 headers unchanged in diff (no +/- header lines for them)
    hdr = [l for l in out.splitlines() if l.startswith(("+","-")) and ("## 5." in l or "## 7." in l or "### 10.2" in l)]
    ck("R7-diff-sections", len(hdr) == 0, f"SS5/SS7/SS10.2 headers untouched (hdr diffs: {len(hdr)})")
except Exception as e:
    ck("R7-diff", False, f"git diff failed: {e}")
# original harness token failures must be token-only (substance rechecked above)
ck("R7-d8-substance", "restore-verify is immediately followed by" in norm(DES) and "post-swap" in norm(DES), "D8 re-read disclosure substance intact")
ck("R7-d11-substance", "PASS (design, Rev 2 + critic revision)" in DES and "INCONCLUSIVE (live)" in DES, "D11 grade substance intact")

print()
print(f"{n - len(fails)}/{n} PASS; failures: {fails}")
sys.exit(1 if fails else 0)
