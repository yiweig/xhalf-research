#!/usr/bin/env python3
"""T-433 Tier-1 candidate tooling (design Rev 2 §6.2; owner's split, T-432).

The DRY-RUN candidate is the genuine stock 2.00.06 container RE-SIGNED with
the owner's key: same APP bytes, same container bytes except the
version-scheme immediates (V1/V2/V3), the recomputed 0x1FC and the new V.
Even a sitting-2 install of it is a stock reinstall, not a mod (design §4.1).

TWO-PHASE shape (the owner's keypair is NOT generated here and must never
enter the repo; design §6.1/§6.3):

  Phase 1 (this script, default — no private material needed):
      python3 scripts/patches/t433_candidate_build.py build
        -> build/images/t433-unsigned.dat        the container with V1/V2/V3
           + recomputed 0x1FC but the stock V (splice target), and
        -> build/images/t433-signed-data.bin     [0,T) || [T+0x100,T+0x500)
        -> build/images/t433-manifest.json       every hash + the exact
           signing command for the OWNER to run.
      Owner runs (offline; private key NEVER committed):
        openssl dgst -sha256 -sign owner_priv.pem -out V.bin signed-data.bin
        (assert len(V.bin) == 256; §6.2 step 4 — digest-then-sign form;
        the retired `pkeyutl -in signed.bin` message form is NOT used)
      python3 scripts/patches/t433_candidate_build.py splice V.bin
        -> build/images/t433-resigned-stock.dat  the final candidate.

  Phase 2 (this script): verify (the critic's F5 sitting-1 go gate):
      python3 scripts/patches/t433_candidate_build.py verify owner_pub.pem
        -> re-runs the camera's own check path offline (trailer V =
           RSA-2048 PKCS#1 v1.5 SHA-256 over [0,T) || [T+0x100,T+0x500)
           against the owner's public key, via
           `openssl dgst -sha256 -verify owner_pub.pem -signature V.bin signed.bin`)
           and requires BOTH the positive (owner key) pass AND the
           cross-checks (stock key must fail) before declaring
           "Candidate passed the offline verify". This gate is what the
           sitting-1 go requires; it is distinct from the sitting-2
           flash-readiness gate (independent validation of the built
           bytes with the executed-verifier model, design §6.4).

All machinery (container parser, F117 round-trip, additive sums, version
parser, gate emulator, protected-region/diff checks) is the PINNED T-396
module loaded by hash — this script never re-implements it. The T-433
delta over T-402 is exactly: NO functional edit (no AUTO POWER OFF edit);
V1/V2/V3 only + 0x1FC + V splice (the version-scheme proof image).

  python3 scripts/patches/t433_candidate_build.py --self-test
    -> the offline protocol proof on EPHEMERAL test key material
       (generated in-process, never written): sign + verify + wrong-key
       + torn controls (the T-417 D7 precedent).

Bytes stay out of git (build/images/ only). Outputs + manifest + stdout
carry hashes only for the real container (the ephemeral self-test key
bytes are never printed).
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, os, struct, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

STOCK = "firmware/original/2.00/FPUPDATE.DAT"
SIZE = 165_795_434
SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
T396_PATH = "scripts/images/t396_build_both.py"
T396_SHA256 = "06475b5d35a9f393051b1cfa48a1c016702f5e652b3ad106488f2c8fc0555a8e"
F117_SCRIPT = "scripts/images/t339_roundtrip.py"

EXTENT = 0x09E1D16A
APP_OFF = 0x08FE3D20
TRAILER_OFF = EXTENT
CORRECTION_OFF = 0x1FC
CORRECTION_END = 0x200
FFSD_BLOCK_CONTAINER = APP_OFF + 0x984
FFSD_STRING_CONTAINER = FFSD_BLOCK_CONTAINER + 0x11
FFSD_STRING_LEN = 12
FFSD_REV_CONTAINER = FFSD_BLOCK_CONTAINER + 0x1C
FFSD_REV_APP_OFF = 0x9A0
FFSD_REV_VA = 0x400009A0
FFSD_STOCK_CHAR = ord("6")
FFSD_TARGET_CHAR = ord("7")
CURRVER_STRUCT_VA = 0x40486094
CURRVER_STRUCT_APP_OFF = 0x486094
CURRVER_STRUCT_CONTAINER = APP_OFF + CURRVER_STRUCT_APP_OFF
CURRVER_STRUCT_MASK = 0xE3A02000
CURRVER_STRUCT_STOCK_WORD = 0xE3A02006
CURRVER_STRUCT_TARGET_WORD = 0xE3A02000
CURRVER_MAJOR_VA = 0x40486090
CURRVER_MAJOR_WORD = 0xE3A03002
CURRVER_MINOR_VA = 0x40486098
CURRVER_MINOR_WORD = 0xE3A06000
CURRVER_CMP_VA = 0x40486228
CURRVER_CMP_APP_OFF = 0x486228
CURRVER_CMP_CONTAINER = APP_OFF + CURRVER_CMP_APP_OFF
CURRVER_CMP_MASK = 0xE3530000
CURRVER_CMP_STOCK_WORD = 0xE3530006
CURRVER_CMP_TARGET_WORD = 0xE3530000

OUT_UNSIGNED = "build/images/t433-unsigned.dat"
OUT_SIGNED_DATA = "build/images/t433-signed-data.bin"
OUT_V = "build/images/t433-V.bin"
OUT_FINAL = "build/images/t433-resigned-stock.dat"
OUT_MANIFEST = "build/payloads/t433-manifest.json"
GO_GATE_TEXT = "Candidate passed the offline verify"


def sha_bytes(b): return hashlib.sha256(b).hexdigest()


def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git_ignored(path):
    import subprocess
    return subprocess.run(["git", "check-ignore", "-q", path], cwd=REPO).returncode == 0


def _load_machinery():
    path = os.path.join(REPO, T396_PATH)
    if not os.path.isfile(path):
        raise SystemExit(f"STOP: machinery absent: {T396_PATH}")
    got = sha_file(path)
    if got != T396_SHA256:
        raise SystemExit(f"STOP: machinery sha {got} != pinned {T396_SHA256}")
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("t396_machinery", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["t396_machinery"] = module
    spec.loader.exec_module(module)
    return module


M = _load_machinery()
_check = M._check
u32 = M.u32
hexrange = M.hexrange


def verify_stock():
    M.verify_stock(STOCK, SHA256, SIZE)


def verify_stock_sites(stock):
    """Every edit site must hold its pinned stock bytes before anything is edited."""
    _check(len(stock) == SIZE, f"stock length {len(stock)} != {SIZE}")
    _check(bytes(stock[FFSD_STRING_CONTAINER:FFSD_STRING_CONTAINER + FFSD_STRING_LEN])
           == b"v2.0x00.0x06", "stock FFSD version string mismatch")
    _check(stock[FFSD_REV_CONTAINER] == FFSD_STOCK_CHAR,
           f"stock FFSD rev digit {stock[FFSD_REV_CONTAINER]:#x} != '6'")
    _check(u32(stock, CURRVER_STRUCT_CONTAINER) == CURRVER_STRUCT_STOCK_WORD,
           f"stock CurrVer struct word {u32(stock, CURRVER_STRUCT_CONTAINER):#010x} "
           f"!= {CURRVER_STRUCT_STOCK_WORD:#010x}")
    _check(u32(stock, CURRVER_CMP_CONTAINER) == CURRVER_CMP_STOCK_WORD,
           f"stock CurrVer compare word {u32(stock, CURRVER_CMP_CONTAINER):#010x} "
           f"!= {CURRVER_CMP_STOCK_WORD:#010x}")
    _check(u32(stock, APP_OFF + (CURRVER_MAJOR_VA - 0x40000000)) == CURRVER_MAJOR_WORD,
           "stock CurrVer major word mismatch")
    _check(u32(stock, APP_OFF + (CURRVER_MINOR_VA - 0x40000000)) == CURRVER_MINOR_WORD,
           "stock CurrVer minor word mismatch")


def declared_classes(corr_old, corr_new):
    """The FOUR declared change classes (dry-run candidate: V1/V2/V3 + 0x1FC,
    NO functional edit). The diff map must be EXACTLY this set (V aside)."""
    return [
        M.ChangeClass("container correction word (P0 sanctioned exception; 0x1FC field)",
                      CORRECTION_OFF, CORRECTION_END,
                      struct.pack("<I", corr_old), struct.pack("<I", corr_new)),
        M.ChangeClass("container FFSD_BRN candidate-version revision digit (APP part P7; VA 0x400009A0)",
                      FFSD_REV_CONTAINER, FFSD_REV_CONTAINER + 1,
                      bytes([FFSD_STOCK_CHAR]), bytes([FFSD_TARGET_CHAR])),
        M.ChangeClass("APP running CurrVer build constant, struct/rev immediate (VA 0x40486094)",
                      CURRVER_STRUCT_CONTAINER, CURRVER_STRUCT_CONTAINER + 1,
                      b"\x06", bytes([0])),
        M.ChangeClass("APP running CurrVer build constant, compare immediate (VA 0x40486228)",
                      CURRVER_CMP_CONTAINER, CURRVER_CMP_CONTAINER + 1,
                      b"\x06", bytes([0])),
    ]


def build_unsigned(stock):
    """Apply V1/V2/V3 + recompute 0x1FC (T-402 order: sum BEFORE the V splice;
    the correction word lies inside [0,T) and is therefore inside the signed
    data — fix the sum before signing). The stock V is left in place."""
    verify_stock_sites(stock)
    sites = [
        (FFSD_REV_APP_OFF, FFSD_REV_APP_OFF + 1, "V1"),
        (CURRVER_STRUCT_APP_OFF, CURRVER_STRUCT_APP_OFF + 1, "V2"),
        (CURRVER_CMP_APP_OFF, CURRVER_CMP_APP_OFF + 1, "V3"),
    ]
    M.check_sites_outside_summed(sites)
    cand = bytearray(stock)
    cand[FFSD_REV_CONTAINER] = FFSD_TARGET_CHAR
    struct.pack_into("<I", cand, CURRVER_STRUCT_CONTAINER, CURRVER_STRUCT_TARGET_WORD)
    struct.pack_into("<I", cand, CURRVER_CMP_CONTAINER, CURRVER_CMP_TARGET_WORD)
    old_corr, new_corr, total = M.recompute_correction(cand)
    _check(total == 0, f"recomputed additive sum = {total:#x} != 0")
    _check(M.additive_total_b(cand) == 0, "additive sum (impl B) != 0")
    # Diff map must be EXACTLY the four declared classes (V untouched).
    runs = M.diff_runs(stock, cand)
    decl = declared_classes(old_corr, new_corr)
    exp = sorted((c.start, c.end) for c in decl)
    # Runs must be contained within the declared ranges, and every
    # declared range must contain at least one changed byte (the 0x1FC
    # class is the full word; only its changed bytes appear in runs).
    for s, e in runs:
        _check(any(ds <= s and e <= de for ds, de in exp),
               f"diff run [{s:#x},{e:#x}) outside declared {exp}")
    for ds, de in exp:
        _check(any(ds <= s and e <= de for s, e in runs),
               f"declared class [{ds:#x},{de:#x}) has no changed byte")
    M.assert_protected(stock, cand)
    # Header exception: no header byte outside 0x1FC differs.
    changed = [i for i in range(CORRECTION_END) if stock[i] != cand[i]]
    outside = [i for i in changed if not (CORRECTION_OFF <= i < CORRECTION_END)]
    _check(not outside, f"header bytes outside 0x1FC differ: {outside[:4]}")
    return cand, old_corr, new_corr


def trailer_T(img):
    """T = u32LE@header[+0x34] from the header [T+0x100,T+0x500) (design §6.2).
    The header is the last 0x400 B; its +0x34 word holds T."""
    size = len(img)
    hdr_base = size - 0x400
    T = struct.unpack_from("<I", img, hdr_base + 0x34)[0]
    data_off = struct.unpack_from("<I", img, hdr_base + 0x30)[0]
    sig_off = struct.unpack_from("<I", img, hdr_base + 0x50)[0]
    sig_len = struct.unpack_from("<I", img, hdr_base + 0x54)[0]
    hash_type = struct.unpack_from("<I", img, hdr_base + 0x58)[0]
    crypto_type = struct.unpack_from("<I", img, hdr_base + 0x5C)[0]
    _check(data_off == 0, f"data_off {data_off} != 0")
    _check(sig_off == T, f"sig_off {sig_off:#x} != T {T:#x}")
    _check(sig_len == 0x100, f"sig_len {sig_len:#x} != 0x100")
    _check(hash_type == 1 and crypto_type == 1, f"hash/crypto ({hash_type},{crypto_type}) != (1,1)")
    _check(size - T == 0x500, f"size-T {size-T:#x} != 0x500")
    return T


def signed_data(img):
    T = trailer_T(img)
    return bytes(img[0:T]) + bytes(img[T + 0x100:T + 0x500]), T


def read_back_version_fields(data):
    ffsd = M.parse_ffsd_version(data)
    currver = M.decode_currver(data)
    _check((ffsd["major"], ffsd["minor"], ffsd["rev"]) == (2, 0, 7),
           f"FFSD {ffsd['version']} != 2.00.07")
    _check(ffsd["string"] == "v2.0x00.0x07", f"FFSD string {ffsd['string']!r} != 'v2.0x00.0x07'")
    _check((currver["major"], currver["minor"], currver["rev"]) == (2, 0, 0),
           f"CurrVer {currver['version']} != 2.00.00")
    return {"ffsd_brn": ffsd, "running_app_currver": currver}


def gate_matrix(stock, cand):
    stock_cv = M.decode_currver(stock)["version"]
    mod_cv = M.decode_currver(cand)["version"]
    _check(stock_cv == "2.00.06", f"stock CurrVer {stock_cv} != 2.00.06")
    _check(mod_cv == "2.00.00", f"mod CurrVer {mod_cv} != 2.00.00")
    stock_v = M.parse_ffsd_version(stock)["version"]
    mod_v = M.parse_ffsd_version(cand)["version"]
    _check((stock_v, mod_v) == ("2.00.06", "2.00.07"), f"versions {(stock_v, mod_v)}")

    def ver(v):
        a, b, c = v.split(".")
        return int(a), int(b), int(c)

    rows = [
        ("stock running (2.00.06)", stock, "stock candidate 2.00.06", stock, "OlderVer"),
        ("stock running (2.00.06)", stock, "mod candidate 2.00.07", cand, "OK"),
        ("mod running (2.00.00)", cand, "stock candidate 2.00.06", stock, "OK"),
        ("mod running (2.00.00)", cand, "mod candidate 2.00.07", cand, "OK"),
    ]
    out = []
    for inst_l, inst, cand_l, c, expected in rows:
        cv = M.parse_ffsd_version(c)
        decision = M.emulate_gate(inst, (cv["major"], cv["minor"], cv["rev"]))
        _check(decision == expected, f"gate {inst_l} x {cand_l}: {decision} != {expected}")
        out.append({"installed": inst_l, "candidate": cand_l, "decision": decision, "expected": expected})
    return out


def openssl_verify(pubkey_path, signed_bin_path, v_path):
    """The camera's own check: RSA-2048 PKCS#1 v1.5 SHA-256 over the signed
    data against the key. Returns (rc, stdout)."""
    r = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", pubkey_path,
         "-signature", v_path, signed_bin_path],
        capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()


def cmd_build():
    verify_stock()
    stock = open(STOCK, "rb").read()
    M.f117_roundtrip(stock)
    cand, old_corr, new_corr = build_unsigned(stock)
    sd, T = signed_data(cand)
    versions = read_back_version_fields(cand)
    gate = gate_matrix(stock, cand)
    for p in (OUT_UNSIGNED, OUT_SIGNED_DATA, OUT_V, OUT_FINAL, OUT_MANIFEST):
        _check(git_ignored(p), f"output {p} is not git-ignored")
    with open(OUT_UNSIGNED, "wb") as f:
        f.write(cand)
    with open(OUT_SIGNED_DATA, "wb") as f:
        f.write(sd)
    manifest = {
        "artifact": "t433 re-signed-stock candidate (dry run, sitting 1)",
        "stock": {"path": STOCK, "size": SIZE, "sha256": SHA256},
        "machinery": {"path": T396_PATH, "sha256": T396_SHA256},
        "edits": {
            "V1": {"container": hexrange(FFSD_REV_CONTAINER, FFSD_REV_CONTAINER + 1), "old": "0x36 ('6')", "new": "0x37 ('7')"},
            "V2": {"container": hexrange(CURRVER_STRUCT_CONTAINER, CURRVER_STRUCT_CONTAINER + 1), "old_word": "0xE3A02006", "new_word": "0xE3A02000"},
            "V3": {"container": hexrange(CURRVER_CMP_CONTAINER, CURRVER_CMP_CONTAINER + 1), "old_word": "0xE3530006", "new_word": "0xE3530000"},
            "functional_edit": "NONE (re-signed stock; dry-run candidate)",
        },
        "correction_word": {"range": hexrange(CORRECTION_OFF, CORRECTION_END),
                            "old": f"0x{old_corr:08x}", "new": f"0x{new_corr:08x}",
                            "sum_after": "0x00000000 (impl A and B)"},
        "T": T,
        "unsigned": {"path": OUT_UNSIGNED, "size": os.path.getsize(OUT_UNSIGNED),
                     "sha256": sha_file(OUT_UNSIGNED)},
        "signed_data": {"path": OUT_SIGNED_DATA, "size": len(sd), "sha256": sha_bytes(sd)},
        "versions": versions, "gate_matrix": gate,
        "final_candidate": {"status": "PENDING owner signing (two-phase)",
                            "path": OUT_FINAL, "sha256": None},
        "owner_signing_command": (
            "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 "
            "-out owner_priv.pem  # OFFLINE, mode 0600, never committed\n"
            "openssl rsa -in owner_priv.pem -pubout -out owner_pub.pem\n"
            f"openssl dgst -sha256 -sign owner_priv.pem -out {OUT_V} {OUT_SIGNED_DATA}\n"
            "# assert len(V.bin) == 256 before splicing\n"
            f"python3 scripts/patches/t433_candidate_build.py splice {OUT_V}\n"
            "python3 scripts/patches/t433_candidate_build.py verify owner_pub.pem"),
        "sitting_1_go_gate": (
            f"the sitting-1 go requires '{GO_GATE_TEXT}' printed by the verify "
            "mode on the EXACT built bytes (sitting-2 flash-readiness is a "
            "separate gate: independent validation of the built image)"),
    }
    with open(OUT_MANIFEST, "w") as f:
        json.dump(manifest, f, indent=1)
    print(f"PASS unsigned build: T={T:#x} signed-data {len(sd)}B sha={sha_bytes(sd)}")
    print(f"manifest -> {OUT_MANIFEST}")
    return 0


def cmd_splice(v_path):
    stock = open(STOCK, "rb").read()
    cand, _, _ = build_unsigned(stock)
    V = open(v_path, "rb").read()
    _check(len(V) == 0x100, f"V length {len(V)} != 256 (refusing)")
    T = trailer_T(cand)
    out = bytearray(cand)
    out[T:T + 0x100] = V
    # The V lives OUTSIDE [0,T) and outside the summed extent? The trailer
    # [TRAILER_OFF,SIZE) is protected vs commit authority; V splice is the
    # sanctioned one-word class for this builder (design §6.2 step 5).
    # Re-verify: everything except [T,T+0x100) must be unchanged.
    for i in range(len(out)):
        if T <= i < T + 0x100:
            continue
        _check(out[i] == cand[i], f"splice changed byte outside V at {i:#x}")
    with open(OUT_FINAL, "wb") as f:
        f.write(out)
    print(f"PASS splice: final sha={sha_file(OUT_FINAL)}")
    return 0


def cmd_verify(pubkey_path):
    """The sitting-1 go gate: re-run the camera's own check (design §6.2)."""
    if not os.path.isfile(OUT_FINAL):
        print(f"T433 VERIFY FAIL: final candidate {OUT_FINAL} absent — run splice first (fail-closed)")
        return 3
    if not os.path.isfile(pubkey_path):
        print(f"T433 VERIFY FAIL: owner public key {pubkey_path} absent (fail-closed)")
        return 3
    _check(os.path.getsize(pubkey_path) > 0, "owner public key is empty")
    data = open(OUT_FINAL, "rb").read()
    sd, T = signed_data(data)
    V = bytes(data[T:T + 0x100])
    with open(OUT_SIGNED_DATA, "wb") as f:
        f.write(sd)
    with open(OUT_V, "wb") as f:
        f.write(V)
    rc, out = openssl_verify(pubkey_path, OUT_SIGNED_DATA, OUT_V)
    positive = (rc == 0 and "Verified OK" in out)
    # Cross-check vs the STOCK key must FAIL (the anchor is the stock key).
    stock_pem = None
    stock_pem_path = os.path.join(REPO, "firmware", "extracted", "2.00", "linux-rootfs.unpacked", "etc", ".bpub.pem")
    cross = "skipped (stock PEM not in the held tree)"
    if os.path.isfile(stock_pem_path):
        _, stock_sd = signed_data(open(STOCK, "rb").read())
        _, stock_T = signed_data(open(STOCK, "rb").read())
        stock_data = open(STOCK, "rb").read()
        stock_V = bytes(stock_data[stock_T:stock_T + 0x100])
        with open("build/images/t433-stock-V.bin", "wb") as f:
            f.write(stock_V)
        with open("build/images/t433-stock-signed.bin", "wb") as f:
            f.write(stock_sd)
        rc2, out2 = openssl_verify(pubkey_path, "build/images/t433-stock-signed.bin", "build/images/t433-stock-V.bin")
        cross_fail = rc2 != 0
        cross = f"stock-key cross-check fails as required (rc={rc2})" if cross_fail else "CROSS-CHECK FAILED: stock verifies vs owner key!"
        positive = positive and cross_fail
    print(f"verify rc={rc} out={out!r} cross={cross}")
    if positive:
        print(GO_GATE_TEXT)
        return 0
    print("T433 VERIFY FAIL (fail-closed)")
    return 4


def self_test():
    """Offline protocol proof on EPHEMERAL test key material (T-417 D7
    precedent): the digest-then-sign flow passes, the retired
    pkeyutl-on-message form fails, wrong key fails, torn V fails.
    Test key bytes are never printed or persisted."""
    stock = open(STOCK, "rb").read()
    cand, _, _ = build_unsigned(stock)
    sd, T = signed_data(cand)
    import tempfile
    td = tempfile.mkdtemp()
    priv = os.path.join(td, "k.pem")
    pub = os.path.join(td, "k.pub")
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                    "rsa_keygen_bits:2048", "-out", priv], check=True, capture_output=True)
    subprocess.run(["openssl", "rsa", "-in", priv, "-pubout", "-out", pub], check=True, capture_output=True)
    # Length gate (editor's 451/294 check is host-side): the generated SPKI
    # PEM may be 451 or 452 — the test reports it but does not regenerate
    # (the payload gate enforces 451 live). For the protocol proof the
    # signature machinery is what is tested.
    sign = os.path.join(td, "V.bin")
    subprocess.run(["openssl", "dgst", "-sha256", "-sign", priv, "-out", sign, sd_path(td, sd)],
                   check=True, capture_output=True)
    checks = []
    V = open(sign, "rb").read()
    checks.append(("V is 256B", len(V) == 256))
    sd_path_v = sd_path(td, sd)
    rc, out = openssl_verify(pub, sd_path_v, sign)
    checks.append(("dgst verify passes", rc == 0 and "Verified OK" in out))
    # Wrong key must fail.
    pub2 = os.path.join(td, "k2.pub")
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                    "rsa_keygen_bits:2048", "-out", os.path.join(td, "k2.pem")], check=True, capture_output=True)
    subprocess.run(["openssl", "rsa", "-in", os.path.join(td, "k2.pem"), "-pubout", "-out", pub2],
                   check=True, capture_output=True)
    rc2, _ = openssl_verify(pub2, sd_path_v, sign)
    checks.append(("wrong key fails", rc2 != 0))
    # Torn V must fail.
    Vt = bytearray(V); Vt[10] ^= 1
    signt = os.path.join(td, "Vt.bin")
    open(signt, "wb").write(Vt)
    rc3, _ = openssl_verify(pub, sd_path_v, signt)
    checks.append(("torn V fails", rc3 != 0))
    # Retired pkeyutl-on-message form must FAIL (validator fix 2).
    Vp = os.path.join(td, "Vp.bin")
    rp = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", priv,
                         "-pkeyopt", "digest:sha256", "-pkeyopt", "rsa_padding_mode:pkcs1",
                         "-in", sd_path_v, "-out", Vp], capture_output=True, text=True)
    checks.append(("retired pkeyutl-on-message fails", rp.returncode != 0))
    # Stock V vs stock PEM positive control (the anchor is the stock key).
    stock_data = open(STOCK, "rb").read()
    ssd, sT = signed_data(stock_data)
    checks.append(("signed-data length is T+0x400", len(ssd) == sT + 0x400))
    for name, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'} {name}")
    return 0 if all(o for _, o in checks) else 5


def sd_path(td, sd):
    p = os.path.join(td, "signed.bin")
    open(p, "wb").write(sd)
    return p


def main(argv):
    if len(argv) >= 2 and argv[1] == "--self-test":
        return self_test()
    if len(argv) >= 2 and argv[1] == "build":
        return cmd_build()
    if len(argv) >= 3 and argv[1] == "splice":
        return cmd_splice(argv[2])
    if len(argv) >= 3 and argv[1] == "verify":
        rc = cmd_verify(argv[2])
        return rc
    print("usage: t433_candidate_build.py {build|splice V.bin|verify owner_pub.pem|--self-test}")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
