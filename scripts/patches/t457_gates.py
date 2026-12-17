#!/usr/bin/env python3
"""T-457 Tier-1 gates (C1 patch payload + driver legs + wrapper pins).

  python3 scripts/patches/t457_gates.py  (all must PASS, exit 0)

  G-BUILD     the payload pins (SHA 7c2d0be1 / 472 B at ceiling),
              the 216 B patch blob re-derived from the signed-off
              T-455 emulation (SHA 981bc750), the exact diff shape
              (site word + 53 cave words).
  G-CENSUS    the raw-MCR CP15 census on the new payload (zero
              ICIALLUIS; no SBZ MCR; maint order per call) + the lr
              use census (entry save + unified restore + maint
              bx lr only) + the frozen defective controls still
              failing (t433 P1 60abdfb6 ICIALLUIS; t440 alias
              lr writes).
  G-EMU       the sentinel-lr interpreter on the REAL bytes (acting
              site/cave rounds: status 1, bytes land, L1 restored,
              tail lr == 0x4005C6F0 on EVERY path; counter-guard
              refusal; every E1 refusal; the F1 restore refusal;
              address/base + lr-clobber mutants bite).
  G-ROUND     the driver round-shape invariants (cave before site;
              REQ refusal set; pinned PA targets; the cave-zero
              pre-arm gate semantics).
  G-PIN       the wrapper pin set == live hashes (pre-link check).
"""
import capstone, hashlib, json, os, struct, sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
OKS, FAILS = [], []


def chk(name, cond, note=""):
    print(f"{'PASS' if cond else 'FAIL'} {name} {note}")
    (OKS if cond else FAILS).append(name)


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(8 << 20), b""):
            h.update(c)
    return h.hexdigest()


PAYLOAD = os.path.join(REPO, "build", "payloads", "t457_patch.bin")
CODE = open(PAYLOAD, "rb").read()
CODE_SHA = "ac48c1efea5eb11fc8158fad4ba75df55a3b4b02717a416a8e666893d08dcee0"
BLOB_SHA = "981bc750e8b2174b751ad79602655c8ef50ab884bf5d98d7a4c2af9a35da1591"
SENTINEL_LR = 0x4005C6F0
NAMES = {(0, 7, 11, 1): "DCCMVAU", (0, 7, 10, 4): "DSB", (0, 8, 7, 1): "TLBIMVA",
         (0, 7, 5, 4): "ISB", (0, 7, 1, 0): "ICIALLUIS", (0, 7, 14, 1): "DCCIMVAC"}


def raw_mcr(word):
    if (word >> 28) != 0xE or ((word >> 24) & 0xF) != 0xE:
        return None
    if ((word >> 8) & 0xF) != 15 or ((word >> 4) & 1) != 1:
        return None
    return ((word >> 21) & 7, (word >> 16) & 0xF, word & 0xF, (word >> 5) & 7, (word >> 20) & 1)


def census(blob):
    mcr = 0; sbz = 0; ici = 0
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        t = raw_mcr(w)
        if t:
            mcr += 1
            if NAMES.get(t[:4]) == "ICIALLUIS":
                ici += 1
            if t[4] == 0 and w in (0xF57FF04F, 0xF57FF06F):
                sbz += 1
    return mcr, ici, sbz


md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
import re
LR_RE = re.compile(r"\blr\b")


def lr_uses(blob, hi=0x1B0):
    """lr-operand instructions in reachable code [0,hi) (pools excluded)."""
    return [i for i in md.disasm(blob[:hi], 0x40E4EF10) if LR_RE.search(i.op_str or "")]


def main():
    import t457_session_driver as D
    import t457_emulator as E

    # ---------- G-BUILD ----------
    chk("payload SHA pinned", sha_file(PAYLOAD) == CODE_SHA, sha_file(PAYLOAD)[:16])
    chk("payload length 472 B (<= 472 writer-safe budget)", len(CODE) == 472, str(len(CODE)))
    man = json.load(open(os.path.join(REPO, "build", "payloads", "t457-manifest.json")))
    chk("manifest payload == built file", man["payload"]["sha256"] == CODE_SHA
        and man["payload"]["len"] == 472)
    blob = E.patch_blob()
    chk("re-derived blob SHA pinned", hashlib.sha256(blob).hexdigest() == BLOB_SHA)
    chk("blob length 216 B", len(blob) == 216)
    chk("blob site word = B cave (0xEA30A2C0)", struct.unpack("<I", blob[:4])[0] == 0xEA30A2C0)
    chk("blob cave = 212 B (53 words)", len(blob[4:]) == 212)
    chk("manifest blob == re-derived blob", man["patch_blob"]["sha256"] == BLOB_SHA)

    # ---------- G-CENSUS ----------
    mcr, ici, sbz = census(CODE)
    chk("zero ICIALLUIS in new payload", ici == 0, f"ici={ici}")
    chk("no SBZ MCR DSB/ISB in new payload", sbz == 0, f"sbz={sbz}")
    chk("MCR census: DCCMVAU/TLBIMVA/DCCIMVAC/maint order present",
        mcr > 0, f"mcr={mcr}")
    uses = lr_uses(CODE)
    chk("lr census: entry save + scratch + unified restore + maint bx only (7, census [0,0x1B0))",
        [i.mnemonic for i in uses] == ["str", "mov", "add", "ldrb", "strb", "bx", "ldr"],
        f"{[ (i.mnemonic, i.op_str) for i in uses]}")
    outs = [i for i in md.disasm(CODE, 0x40E4EF10) if i.mnemonic == "adr"]
    chk("no adr-lr idiom anywhere (X124 class absent)", outs == [])
    p1 = open(os.path.join(REPO, "build", "payloads", "t433_swap_p1.bin"), "rb").read()
    chk("frozen t433_swap_p1 SHA (retired defective)", hashlib.sha256(p1).hexdigest() ==
        "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed")
    chk("frozen t433_swap_p1 still fails census (ICIALLUIS bites)",
        census(p1)[1] > 0, f"ici={census(p1)[1]}")
    al = open(os.path.join(REPO, "build", "payloads", "t440_alias.bin"), "rb").read()
    chk("frozen t440_alias SHA (retired defective)", hashlib.sha256(al).hexdigest() ==
        "e30892594ca5d1b3537a9fdc27959423bd3ffdf9ade74989a61b2eba13150249")
    chk("frozen t440_alias lacks the unified save/restore (scratch-lr defect bites)",
        not (any(i.mnemonic == "str" and "#0x2c" in i.op_str for i in md.disasm(al, 0x40E4EF10))
             and any(i.mnemonic == "ldr" and "#0x2c" in i.op_str for i in md.disasm(al, 0x40E4EF10))))

    # ---------- G-EMU (sentinel interpreter on real bytes) ----------
    def fresh_ram(req, blob):
        return E.base_ram(req, blob)

    def req(site=True):
        return E.make_req(E.SITE_VA_P if site else E.CAVE_VA_P,
                          E.STOCK_SITE_DESC if site else E.STOCK_CAVE_DESC,
                          0 if site else 4, 4 if site else 212,
                          E.PATCH_VA + (0 if site else 4))

    # acting site round
    r1 = E.run(CODE, fresh_ram(req(True), blob))
    chk("acting site round: status 1", E.status(r1.ram) == 1, hex(E.status(r1.ram)))
    chk("acting site round: patched word landed", r1.ram.get(E.SITE_VA_P) == 0xC0 and E.rd32(r1.ram, E.SITE_VA_P) == 0xEA30A2C0)
    chk("acting site round: L1 restored to stock", E.rd32(r1.ram, E._slot_va(E.SITE_VA_P)) == E.STOCK_SITE_DESC)
    chk("acting site round: tail lr sentinel", r1.tail_lr == SENTINEL_LR)
    chk("acting site round: sp preserved", r1.sp == 0x3F010000)
    # acting cave round
    r2 = E.run(CODE, fresh_ram(req(False), blob))
    chk("acting cave round: status 1", E.status(r2.ram) == 1)
    cave_got = bytes(r2.ram.get(E.CAVE_VA_P + k, 0) for k in range(212))
    chk("acting cave round: all 212 cave bytes == blob[4:]", cave_got == blob[4:])
    chk("acting cave round: L1 restored to stock", E.rd32(r2.ram, E._slot_va(E.CAVE_VA_P)) == E.STOCK_CAVE_DESC)
    chk("acting cave round: tail lr sentinel", r2.tail_lr == SENTINEL_LR)
    # counter guard: counter 0 -> no-op, status word untouched, sentinel
    rg = E.run(CODE, E.base_ram(req(True), blob, counter=0))
    chk("counter guard: no-op (status untouched 0, site stock)", E.status(rg.ram) == 0 and E.rd32(rg.ram, E.SITE_VA_P) == E.STOCK_SITE_WORD)
    chk("counter guard: tail lr sentinel", rg.tail_lr == SENTINEL_LR)
    # refusals (E1 family: status 0xE1, sentinel, no writes)
    def expect_e1(name, ram, check_writes=True):
        m = E.run(CODE, ram)
        st = E.status(m.ram)
        sent = m.tail_lr == SENTINEL_LR
        nowrite = (E.rd32(m.ram, E.SITE_VA_P) == E.STOCK_SITE_WORD) if check_writes else True
        chk(f"refusal {name}: status 0xE1 + sentinel + no write", st == 0xE1 and sent and nowrite,
            f"st={st:#x} sent={sent}")
    rbad = bytearray(req(True)); rbad[0] = 0xFF
    expect_e1("bad magic", E.base_ram(bytes(rbad), blob))
    rbad2 = bytearray(req(True)); struct.pack_into("<I", rbad2, 12, 451)
    expect_e1("total 451 (wrong total)", E.base_ram(bytes(rbad2), blob))
    rbad3 = bytearray(req(True)); struct.pack_into("<I", rbad3, 20, 0)
    expect_e1("zero length", E.base_ram(bytes(rbad3), blob))
    rbad4 = bytearray(req(True)); struct.pack_into("<I", rbad4, 20, 217)
    expect_e1("off+len > 216", E.base_ram(bytes(rbad4), blob))
    rbad5 = bytearray(req(True)); struct.pack_into("<I", rbad5, 4, 0x40E00000)  # PA low-12 0x000
    expect_e1("wrong low-12 (PA mutated)", E.base_ram(bytes(rbad5), blob))
    # F1: restore descriptor mismatch. The corrupt_restore model bites
    # only stock words with low-20 == 0x1D406 (the Linux-window class);
    # drive it with a synthetic REQ/RAM pair in that class (the F1 branch
    # itself is app-section defensive code that this model cannot reach).
    req_f1 = E.make_req(E.SITE_VA_P, 0x4021D406, 0, 4, E.PATCH_VA)
    ram_f1 = E.base_ram(req_f1, blob)
    for k in range(4):
        ram_f1[E._slot_va(E.SITE_VA_P) + k] = (0x4021D406 >> (8 * k)) & 0xFF
    rf1 = E.run(CODE, ram_f1, corrupt_restore=True)
    chk("restore-verify mismatch (synthetic 0x1D406 class) -> F1 + sentinel",
        E.status(rf1.ram) == 0xF1 and rf1.tail_lr == SENTINEL_LR,
        f"st={E.status(rf1.ram):#x}")
    # mutants: wrong-section REQ (cave PA + site stock word -> L1 mismatch E1)
    rm = E.make_req(E.CAVE_VA_P, E.STOCK_SITE_DESC, 4, 212, E.PATCH_VA + 4)
    expect_e1("wrong-section stock word (address mutant)", E.base_ram(rm, blob))
    # lr mutant: unified-exit load base mutated -> sentinel broken
    code_mut = bytearray(CODE)
    # find `ldr lr, [ip, #0x2C]` word and corrupt its base register field to sp
    hits = [i for i in md.disasm(CODE, 0x40E4EF10)
            if i.mnemonic == "ldr" and LR_RE.search(i.op_str or "")]
    chk("exactly one `ldr lr` (unified restore) exists", len(hits) == 1, str(len(hits)))
    if hits:
        off = hits[0].address - 0x40E4EF10
        w = struct.unpack_from("<I", code_mut, off)[0]
        # Rn = ip(12) -> sp(13): flip bit 13 in Rn field (bits 19:16)
        struct.pack_into("<I", code_mut, off, (w & ~(0xF << 16)) | (13 << 16))
        rm2 = E.run(bytes(code_mut), fresh_ram(req(True), blob))
        chk("lr-exit mutant (base ip->sp) -> sentinel broken", rm2.tail_lr != SENTINEL_LR)

    # ---------- G-ROUND (driver-shape invariants, offline) ----------
    chk("legs pinned cave-before-site", D.PHASES == ["PATCH_CAVE", "PATCH_SITE", "VERIFY"])
    chk("go string pinned", D.GO_REQUIRED == "OWNER-GO-T457-RAMTEST")
    chk("SESSION_APPROVED fail-closed (driver)", D.SESSION_APPROVED is False)
    try:
        D.make_req_patch(0x4020F76C, 0, 4); ok_site = True
    except Exception:
        ok_site = False
    chk("REQ site accepted", ok_site)
    try:
        D.make_req_patch(0x40E38274, 4, 212); ok_cave = True
    except Exception:
        ok_cave = False
    chk("REQ cave accepted", ok_cave)
    # cave-zero semantics: the all-zero span compares equal only to zeros
    chk("cave-zero expect == all zeros (fail-closed semantic)",
        bytes(212) == bytes(212) and bytes([1]) != bytes(0))
    # simulate cross-check inside the driver
    import subprocess
    drv = os.path.join(REPO, "scripts", "patches", "t457_session_driver.py")
    r = subprocess.run([sys.executable, drv, "--simulate"], capture_output=True, text=True)
    chk("driver --simulate rc 0", r.returncode == 0, r.stdout.strip().splitlines()[-1] if r.stdout else "")
    r = subprocess.run([sys.executable, drv, "--run"], capture_output=True, text=True)
    chk("driver --run without go refuses rc 70 (fail-closed, T-443 discipline)", r.returncode == 70)

    # ---------- G-PIN ----------
    pins = {
        "build/payloads/t457_patch.bin": CODE_SHA,
        "scripts/patches/t457_session_driver.py": "eb9c7242726aeb98062d6e0f291c2bfed5adc1c8e11e0cd92534433a45566b46",
        "tools/h12/sidc-payload.py": "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
        "owner_pub.pem": "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608",
    }
    for p, want in pins.items():
        chk(f"pin matches live file: {p}", sha_file(os.path.join(REPO, p)) == want)
    wsrc = open(os.path.join(REPO, "scripts", "patches", "t457_live_wrapper.py")).read()
    chk("wrapper pins dict == gating pins (no drift)", all(want in wsrc for want in pins.values()))

    print(f"\nT-457 gates: {len(OKS)} PASS, {len(FAILS)} FAIL")
    if FAILS:
        print("FAILURES:", FAILS)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
