#!/usr/bin/env python3
"""T-461 (XHF-708) — the post-signature splice and signed-candidate proof.

The owner signed the T-461 signed-data blob (build/images/t461-signed-data.bin,
sha256 1a787cb8…c5de) with his key: build/images/t461-V.bin, 256 B, sha256
f5e446fd…f742.  This script performs ONLY the staged splice step:

  * splice [T, T+0x100) <- V (T = 0x09E1D16A) into the unsigned C1 mod
    candidate (build/images/t461-c1-lever-fix-candidate.dat, 59d66541…) ->
    the SIGNED C1 candidate build/images/t461-c1-lever-fix-signed.dat;
  * the signed candidate's SHA-256;
  * the two-directional verify: (a) V verifies against the owner's public key
    over [0,T) || [T+0x100,T+0x500), and (b) the refusal against a WRONG key —
    a throwaway RSA keypair generated temp-only — confirms the signature is
    genuinely the owner's key's;
  * the post-splice integrity re-check: full-file diff vs the unsigned image is
    exactly the 256 B at [T, T+0x100); the executed verifier 0x40000338 over
    the signed APP (stock == unsigned == signed; in-range flip bites); the
    version readbacks (FFSD (2,0,7) / CurrVer (2,0,0)) and the cycle matrix
    unchanged; the protected regions still byte-identical to stock except the
    sanctioned 0x1FC word and the spliced V slot; the additive sum still 0;
  * a hashes-only manifest into research/images/t461-signed-manifest.json.

NOTHING ELSE CHANGES: the unsigned artifacts stay as provenance; nothing
deploys, no card copy, no camera, no live work.  The flash-readiness review on
the exact signed hash is the next independent step.

Usage:
    .venv/bin/python3 scripts/images/t461_splice_signed.py
    .venv/bin/python3 scripts/images/t461_splice_signed.py --self-test

Exit codes: 0 = PASS, 1 = a check failed, 2 = STOP on input provenance.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile

# ---------------------------------------------------------------------------- pins

STOCK = "firmware/original/2.00/FPUPDATE.DAT"
SHA256SUMS = "firmware/original/2.00/SHA256SUMS"
SIZE = 165_795_434
SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

UNSIGNED_IMAGE = "build/images/t461-c1-lever-fix-candidate.dat"
UNSIGNED_SHA = "59d66541a6966a6be20fae6f5e460dd019836db2fc43f6b96994cd3b5b558db0"
SIGNED_DATA = "build/images/t461-signed-data.bin"
SIGNED_DATA_SIZE = 165_795_178
SIGNED_DATA_SHA = "1a787cb8b8bdcbf0fa138b8117b757421e354aa28eaaac92cb6743bd9670c5de"
V_PATH = "build/images/t461-V.bin"
V_LEN = 256
V_SHA256 = "f5e446fdd316c0e5c384a381bba3593508a147e127b0a8b0c16e1da9326af742"
OWNER_PUB = "owner_pub.pem"
OWNER_PUB_SHA = "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608"

OUT_SIGNED = "build/images/t461-c1-lever-fix-signed.dat"
OUT_MANIFEST = "research/images/t461-signed-manifest.json"

T_HDR = 0x09E1D16A               # EXTENT: the trailer starts here; V = [T, T+0x100)
EXTENT = T_HDR
APP_OFF = 0x08FE3D20
APP_SIZE = 0x00E38400
SITE_VA = 0x4020F76C
CAVE_VA = 0x40E38274
SITE_CONTAINER = APP_OFF + (SITE_VA - 0x40000000)
CAVE_CONTAINER = APP_OFF + (CAVE_VA - 0x40000000)
CAVE_LEN = 212
BLOB_SHA256 = "981bc750e8b2174b751ad79602655c8ef50ab884bf5d98d7a4c2af9a35da1591"
LOOP_START_APP_OFF = 0x20000
LOOP_END_APP_OFF = 0x40000
LOOP_SUM_STOCK = 0xDEFAF5
LOOP_FLIP_APP_OFF = 0x30000

# Pinned machinery / sources (same pins as the T-461 builder).
T396_PATH = "scripts/images/t396_build_both.py"
T396_SHA256 = "06475b5d35a9f393051b1cfa48a1c016702f5e652b3ad106488f2c8fc0555a8e"
EMU_PATH = "scripts/patches/t455_c1_emulation.py"
EMU_SHA256 = "f18d4e22dc2d92161d9ce8cfccd452e7652f127d51742f1034b531afbfe7f158"
T377_PATH = "tests/t377_verifier_emulation.py"
T377_SHA256 = "6254cfb4f95e3bb70b1a325b96a4bfa856e67bc8d50130d998f158c780f97836"
XHALF_PATH = "scripts/analysis/xhalf.py"
XHALF_SHA256 = "aace83714471dea11c6872cfe0b6923eeb512ef1557758f53ba9eaa3f957d885"

# Protected regions other than the trailer (end-exclusive; same as T-396/T-402).
PROTECTED_NO_TRAILER = [
    ("P0_header_except_correction_word", [0x000, 0x1FC]),
    ("P1_updater_code_UPD", [0x200, 0x000A2C00]),
    ("P2_hdr1", [0x000A2C00, 0x000A3C00]),
    ("P3_hdr2", [0x000A3C00, 0x000A3D20]),
    ("P8_hdr3", [0x09E1C120, 0x09E1CA70]),
]


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


_LOADED: dict[str, object] = {}


def _load_pinned(path: str, pin: str, name: str):
    if not os.path.isfile(path):
        raise SystemExit(f"STOP: required module absent: {path}")
    got = _sha256_file(path)
    if got != pin:
        raise SystemExit(f"STOP: module {path} sha256 {got} != pinned {pin}")
    if name in _LOADED:
        return _LOADED[name]
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    _LOADED[name] = module
    return module


M = _load_pinned(T396_PATH, T396_SHA256, "t396_machinery")
StopInput = M.StopInput
CheckFail = M.CheckFail
_check = M._check
u32 = M.u32
sha256_bytes = M.sha256_bytes
hexrange = M.hexrange


# ---------------------------------------------------------------------------- helpers


def sha_bytes(b) -> str:
    return hashlib.sha256(b).hexdigest()


def openssl_verify(pubkey_path: str, signed_data_path: str, sig_path: str):
    r = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", pubkey_path,
         "-signature", sig_path, signed_data_path],
        capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()


def trailer_T(img: bytes | bytearray) -> int:
    size = len(img)
    hdr_base = size - 0x400
    T = u32(img, hdr_base + 0x34)
    data_off = u32(img, hdr_base + 0x30)
    sig_off = u32(img, hdr_base + 0x50)
    sig_len = u32(img, hdr_base + 0x54)
    hash_type = u32(img, hdr_base + 0x58)
    crypto_type = u32(img, hdr_base + 0x5C)
    _check(data_off == 0, f"data_off {data_off} != 0")
    _check(sig_off == T, f"sig_off {sig_off:#x} != T {T:#x}")
    _check(sig_len == 0x100, f"sig_len {sig_len:#x} != 0x100")
    _check(hash_type == 1 and crypto_type == 1, f"hash/crypto ({hash_type},{crypto_type}) != (1,1)")
    _check(size - T == 0x500, f"size-T {size - T:#x} != 0x500")
    _check(T == T_HDR, f"T {T:#x} != {T_HDR:#x}")
    return T


def signed_data_of(img: bytes | bytearray) -> tuple[bytes, int]:
    T = trailer_T(img)
    return bytes(img[0:T]) + bytes(img[T + 0x100:T + 0x500]), T


def splice(unsigned: bytes | bytearray, V: bytes) -> tuple[bytearray, dict]:
    """Splice [T, T+0x100) <- V; assert nothing else changed."""
    _check(len(unsigned) == SIZE, f"unsigned size {len(unsigned)} != {SIZE}")
    _check(len(V) == V_LEN, f"V length {len(V)} != {V_LEN}")
    T = trailer_T(unsigned)
    out = bytearray(unsigned)
    out[T:T + 0x100] = V
    # Full-file comparison vs the unsigned image: every differing byte inside V.
    diffs = [i for i in range(SIZE) if unsigned[i] != out[i]]
    outside = [i for i in diffs if not (T <= i < T + 0x100)]
    _check(not outside,
           "spliced image differs outside [T,T+0x100): "
           + ", ".join(f"0x{i:x}" for i in outside[:8]))
    _check(bytes(out[0:T]) == bytes(unsigned[0:T])
           and bytes(out[T + 0x100:]) == bytes(unsigned[T + 0x100:]),
           "splice changed bytes outside the 256 B V slot")
    _check(bytes(out[T:T + 0x100]) == V, "spliced V bytes != V")
    runs = M.diff_runs(unsigned, out)
    for s, e in runs:
        _check(T <= s and e <= T + 0x100,
               f"diff run [{s:#x},{e:#x}) outside V slot [{T:#x},{T + 0x100:#x})")
    return out, {
        "T": f"0x{T:08x}",
        "v_slot": hexrange(T, T + 0x100),
        "changed_bytes_vs_unsigned": len(diffs),
        "diff_runs_vs_unsigned": [
            {"start": f"0x{s:08x}", "end": f"0x{e:08x}", "size": e - s} for s, e in runs],
        "pre_trailer_identical_to_unsigned": True,
        "trailer_header_0x100_0x500_identical_to_unsigned": True,
        "v_bytes_equal_owner_signature": True,
    }


def regenerate_temp_keypair(td: str) -> tuple[str, str]:
    priv = os.path.join(td, "throwaway_priv.pem")
    pub = os.path.join(td, "throwaway_pub.pem")
    r1 = subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                         "rsa_keygen_bits:2048", "-out", priv],
                        capture_output=True, text=True)
    _check(r1.returncode == 0, f"throwaway keygen failed: {r1.stderr[:200]}")
    r2 = subprocess.run(["openssl", "rsa", "-in", priv, "-pubout", "-out", pub],
                        capture_output=True, text=True)
    _check(r2.returncode == 0, f"throwaway pubout failed: {r2.stderr[:200]}")
    return priv, pub


def two_directional_verify(sd_path: str, v_path: str, owner_pub: str) -> dict:
    """(a) owner key must verify; (b) a throwaway WRONG key must refuse; plus a
    torn-V control must refuse under the owner key."""
    rc_ok, out_ok = openssl_verify(owner_pub, sd_path, v_path)
    positive = (rc_ok == 0 and "Verified OK" in out_ok)
    _check(positive, f"owner-key verify did not pass: rc={rc_ok} {out_ok!r}")
    with tempfile.TemporaryDirectory() as td:
        _, wrong_pub = regenerate_temp_keypair(td)
        # NOTE: the throwaway key's own hash is deliberately NOT recorded (it is
        # random per run; the manifest stays deterministic).
        rc_bad, out_bad = openssl_verify(wrong_pub, sd_path, v_path)
        wrong_refused = (rc_bad != 0 and "Verified OK" not in out_bad)
        _check(wrong_refused,
               f"WRONG-key verify did NOT fail (vacuously valid?): rc={rc_bad} {out_bad!r}")
        # Torn-V control: flip one signature byte and verify against the owner key.
        V = open(v_path, "rb").read()
        torn = bytearray(V)
        torn[10] ^= 0x01
        torn_path = os.path.join(td, "torn_v.bin")
        with open(torn_path, "wb") as f:
            f.write(torn)
        rc_torn, out_torn = openssl_verify(owner_pub, sd_path, torn_path)
        torn_refused = (rc_torn != 0 and "Verified OK" not in out_torn)
        _check(torn_refused, f"torn-V verify did not fail: rc={rc_torn} {out_torn!r}")
    return {
        "positive_owner_key": {
            "command": f"openssl dgst -sha256 -verify {owner_pub} -signature "
                       f"{v_path} {sd_path}",
            "returncode": rc_ok, "output": out_ok, "verified_ok": positive,
        },
        "negative_wrong_key": {
            "key": "throwaway RSA-2048 keypair generated temp-only (never persisted)",
            "command": "openssl dgst -sha256 -verify <throwaway_pub.pem> -signature "
                       f"{v_path} {sd_path}",
            "returncode": rc_bad, "output": out_bad, "refused": wrong_refused,
        },
        "negative_torn_v": {
            "mutation": "V byte 10 XOR 0x01 (temp copy)",
            "command": f"openssl dgst -sha256 -verify {owner_pub} -signature <torn_v> {sd_path}",
            "returncode": rc_torn, "output": out_torn, "refused": torn_refused,
        },
    }


def verify_readbacks(data: bytes | bytearray, blob: bytes) -> dict:
    ffsd = M.parse_ffsd_version(data)
    currver = M.decode_currver(data)
    _check((ffsd["major"], ffsd["minor"], ffsd["rev"]) == (2, 0, 7),
           f"FFSD parse {(ffsd['major'], ffsd['minor'], ffsd['rev'])} != (2,0,7)")
    _check(ffsd["string"] == "v2.0x00.0x07", f"FFSD string {ffsd['string']!r}")
    _check((currver["major"], currver["minor"], currver["rev"]) == (2, 0, 0),
           f"CurrVer decode {(currver['major'], currver['minor'], currver['rev'])} != (2,0,0)")
    _check(u32(data, APP_OFF + 0x486094) == 0xE3A02000, "CurrVer struct word != 0xE3A02000")
    _check(u32(data, APP_OFF + 0x486228) == 0xE3530000, "CurrVer compare word != 0xE3530000")
    site = bytes(data[SITE_CONTAINER:SITE_CONTAINER + 4])
    cave = bytes(data[CAVE_CONTAINER:CAVE_CONTAINER + CAVE_LEN])
    _check(site + cave == blob, "C1 site+cave != re-derived blob")
    pad_tail = bytes(data[CAVE_CONTAINER + CAVE_LEN:APP_OFF + 0x00E38400])
    _check(len(pad_tail) == 184 and all(b == 0 for b in pad_tail),
           "pad tail after cave not zero")
    return {
        "ffsd_brn": {"version": ffsd["version"], "string": ffsd["string"],
                     "rev_digit_container_offset": f"0x{M.FFSD_REV_CONTAINER:08x}"},
        "running_app_currver": {"version": currver["version"],
                                "struct_word": currver["struct_word"],
                                "compare_word": currver["compare_word"]},
        "c1_site_word": f"0x{u32(data, SITE_CONTAINER):08x}",
        "c1_blob_sha256": sha_bytes(site + cave),
        "pad_tail_zero_bytes": len(pad_tail),
    }


def gate_matrix(stock: bytes, signed: bytes | bytearray) -> list[dict]:
    rows = [
        ("stock running (CurrVer 2.00.06)", stock, "stock candidate 2.00.06", stock, "OlderVer"),
        ("stock running (CurrVer 2.00.06)", stock, "mod candidate 2.00.07", signed, "OK"),
        ("mod running (CurrVer 2.00.00)", signed, "stock candidate 2.00.06", stock, "OK"),
        ("mod running (CurrVer 2.00.00)", signed, "mod candidate 2.00.07", signed, "OK"),
    ]
    out = []
    for inst_l, inst, cand_l, cdata, expected in rows:
        cv = M.parse_ffsd_version(cdata)
        decision = M.emulate_gate(inst, (cv["major"], cv["minor"], cv["rev"]))
        _check(decision == expected, f"gate {inst_l} x {cand_l}: {decision} != {expected}")
        out.append({"installed": inst_l, "candidate": cand_l,
                    "candidate_ffsd_version": cv["version"],
                    "decision": decision, "expected": expected})
    _check(M.emulate_gate(signed, (2, 0, 0)) == "OlderVer",
           "mod gate must refuse equal 2.00.00")
    return out


def run_executed_verifier(stock: bytes, unsigned: bytes, signed: bytes | bytearray) -> dict:
    _load_pinned(XHALF_PATH, XHALF_SHA256, "xhalf")
    emu = _load_pinned(T377_PATH, T377_SHA256, "t377_verifier_emulation")

    def app_of(container) -> bytearray:
        return bytearray(container[APP_OFF:APP_OFF + APP_SIZE])

    def one(img: bytearray, label: str) -> dict:
        v, log, visited = emu.run(img, label)
        return {"verdict": v, "log": list(log), "visited_len": len(visited),
                "visited": tuple(visited)}

    stock_r = one(app_of(stock), "stock")
    unsigned_r = one(app_of(unsigned), "unsigned")
    signed_r = one(app_of(signed), "signed")
    # Negative control on the SIGNED APP: flip inside the executed loop range.
    mut = app_of(signed)
    mut[LOOP_FLIP_APP_OFF] ^= 0xFF
    ctl = one(mut, "signed-mut-loop")
    # Boundary controls on the signed APP: blob, cave, site.
    controls = {}
    for label, off in (("blob_0xE37C10", 0x0E37C10),
                       ("cave_0xE38274", CAVE_VA - 0x40000000),
                       ("site_0x20F76C", SITE_VA - 0x40000000)):
        m = app_of(signed)
        m[off] ^= 0xFF
        v, log, visited = emu.run(m, label)
        controls[label] = {"log": list(log), "holds": list(log) == signed_r["log"]}

    _check(stock_r["visited"] == unsigned_r["visited"] == signed_r["visited"]
           and stock_r["verdict"] == unsigned_r["verdict"] == signed_r["verdict"]
           and stock_r["log"] == unsigned_r["log"] == signed_r["log"],
           "executed verifier: stock/unsigned/signed differ on an image-driven leg")
    _check(signed_r["log"] == [f"rom-entry r7=0x{LOOP_SUM_STOCK:X}"],
           f"unexpected signed ROM-entry log: {signed_r['log']}")
    _check(ctl["log"] != signed_r["log"] and ctl["log"] == ["rom-entry r7=0xDEFBA2"],
           f"in-signature in-range control did not bite: {ctl['log']}")
    for k, v in controls.items():
        _check(v["holds"], f"signed-APP {k} flip moved the accumulator: {v['log']}")
    return {
        "harness": {"path": T377_PATH, "sha256": T377_SHA256,
                    "xhalf_sha256": XHALF_SHA256},
        "stock": {"verdict": stock_r["verdict"][:120], "log": stock_r["log"],
                  "visited_len": stock_r["visited_len"]},
        "unsigned": {"verdict": unsigned_r["verdict"][:120], "log": unsigned_r["log"],
                     "visited_len": unsigned_r["visited_len"]},
        "signed": {"verdict": signed_r["verdict"][:120], "log": signed_r["log"],
                   "visited_len": signed_r["visited_len"]},
        "stock_equals_unsigned_equals_signed": True,
        "negative_control_in_loop_VA_0x40030000": {
            "log": ctl["log"], "diverges_and_bites": True,
            "expected": "r7 0xDEFAF5 -> 0xDEFBA2"},
        "boundary_controls_signed_app": controls,
        "note": "the signature lives in the trailer [T,T+0x100), outside the APP "
                "part P7 and outside the verifier's sum regions; the signed APP "
                "part is byte-identical to the unsigned APP part",
        "rom_leg_bound": "carried as the owner-accepted residual (T-391/T-399/T-401; "
                         "T-402 flash-readiness §2; T-461 build §7.3)",
    }


def protected_check(stock: bytes, unsigned: bytes, signed: bytes | bytearray,
                    V: bytes) -> dict:
    _check(bytes(signed[0:EXTENT]) == bytes(unsigned[0:EXTENT]),
           "signed pre-trailer bytes != unsigned pre-trailer bytes")
    rep = {}
    for name, (s, e) in PROTECTED_NO_TRAILER:
        same = bytes(stock[s:e]) == bytes(signed[s:e])
        rep[name] = {"range": hexrange(s, e), "size": e - s, "identical_to_stock": same}
        _check(same, f"protected region {name} differs in the signed candidate")
    T = EXTENT
    _check(bytes(signed[T:T + 0x100]) == V, "signed trailer V slot != owner V")
    hdr_same = bytes(stock[T + 0x100:SIZE]) == bytes(signed[T + 0x100:SIZE])
    _check(hdr_same, "signed trailer header [T+0x100,T+0x500) differs from stock")
    rep["P10_trailer"] = {
        "range": hexrange(T, SIZE), "size": SIZE - T,
        "identical_to_stock": False,
        "note": "differs from stock ONLY within the sanctioned V slot [T,T+0x100); "
                "the [T+0x100,T+0x500) trailer header is byte-identical to stock and "
                "the V slot holds the owner's 256 B signature",
        "v_slot_equals_owner_v": True,
        "trailer_header_identical_to_stock": True,
    }
    # \u00b10x1FC word + additive sum still 0 (V is outside [0,T)).
    _check(u32(signed, 0x1FC) == 0x02989A2CB, "signed 0x1FC word != 0x02989A2CB")
    _check(M.additive_total(signed) == 0 and M.additive_total_b(signed) == 0,
           "signed additive sum != 0")
    # Header exception (same as the build).
    changed_hdr = [i for i in range(0x200) if stock[i] != signed[i]]
    outside = [i for i in changed_hdr if not (0x1FC <= i < 0x200)]
    _check(not outside, "signed header byte(s) outside 0x1FC differ")
    return {
        "regions": rep,
        "header_exception": {
            "changed_header_bytes": [f"0x{i:03x}" for i in changed_hdr],
            "all_inside_0x1fc_word": True,
            "correction_word": f"0x{u32(signed, 0x1FC):08x}",
        },
        "additive_sum_32": "0x00000000 (impl A and impl B; V outside [0,T))",
        "signed_vs_stock_changed_bytes": sum(
            1 for i in range(SIZE) if stock[i] != signed[i]),
    }


# ---------------------------------------------------------------------------- main


def git_ignored(path: str) -> bool:
    return M.git_ignored(path)


def self_test(stock: bytes, unsigned: bytes, V: bytes, blob: bytes) -> int:
    """Fail-closed mutant gates: wrong V pin, out-of-slot change, wrong-key refusal,
    torn-V refusal."""
    failures = []

    def expect_fail(label, fn, exc=(CheckFail, StopInput)):
        try:
            fn()
        except exc as e:
            print(f"PASS mutant gate: {label} -> rejected ({type(e).__name__}: {e})")
            return
        failures.append(label)
        print(f"FAIL mutant gate: {label} -> was NOT rejected")

    # 1. a corrupted V (one byte) fails the splice's own V equality check.
    def bad_v():
        v = bytearray(V)
        v[0] ^= 0xFF
        # splice() itself does not pin V; the pin lives in main. Simulate both:
        c, _ = splice(unsigned, bytes(v))
        _check(sha_bytes(bytes(v)) == V_SHA256, "V sha pin")
        _check(bytes(c[EXTENT:EXTENT + 0x100]) == V, "spliced V != owner V")
    expect_fail("wrong V bytes (pin check)", bad_v)

    # 2. a change outside [T, T+0x100) is refused by the diff check.
    def outside_slot():
        s, _ = splice(unsigned, V)
        s[EXTENT + 0x100] ^= 0x01
        diffs = [i for i in range(SIZE) if unsigned[i] != s[i]]
        outside = [i for i in diffs if not (EXTENT <= i < EXTENT + 0x100)]
        _check(not outside, "spliced image differs outside V slot")
    expect_fail("change outside the V slot", outside_slot)

    # 3. negative controls: the owner's signature against a throwaway key must
    #    fail; a throwaway-key signature against the owner key must fail; a torn
    #    V must fail under the owner key.
    try:
        with tempfile.TemporaryDirectory() as td:
            wrong_priv, wrong_pub = regenerate_temp_keypair(td)
            rc, out = openssl_verify(wrong_pub, SIGNED_DATA, V_PATH)
            _check(rc != 0 and "Verified OK" not in out,
                   f"WRONG key verified the owner's signature! rc={rc} {out!r}")
            print("PASS control: owner's V refuses under a throwaway public key")
            wrong_sig = os.path.join(td, "wrong_sig.bin")
            r = subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", wrong_priv,
                 "-out", wrong_sig, SIGNED_DATA], capture_output=True, text=True)
            _check(r.returncode == 0, f"throwaway signing failed: {r.stderr[:200]}")
            rc2, out2 = openssl_verify(OWNER_PUB, SIGNED_DATA, wrong_sig)
            _check(rc2 != 0 and "Verified OK" not in out2,
                   f"owner key verified a throwaway signature! rc={rc2} {out2!r}")
            print("PASS control: throwaway-key signature refuses under the owner key")
            torn = bytearray(V)
            torn[10] ^= 0x01
            p = os.path.join(td, "torn_v.bin")
            with open(p, "wb") as f:
                f.write(torn)
            rc3, out3 = openssl_verify(OWNER_PUB, SIGNED_DATA, p)
            _check(rc3 != 0 and "Verified OK" not in out3, "torn V verified")
            print("PASS control: torn V refuses under the owner key")
    except CheckFail as e:
        failures.append("negative-controls")
        print(f"FAIL control: {e}")

    # 4. clean splice control.
    try:
        s, info = splice(unsigned, V)
        _check(len(s) == SIZE and bytes(s[EXTENT:EXTENT + 0x100]) == V, "clean splice shape")
        _check(bytes(s[:EXTENT]) == unsigned[:EXTENT], "clean splice pre-trailer drift")
        print("PASS mutant gate control: clean splice changes only [T,T+0x100)")
    except CheckFail as e:
        failures.append("clean-splice")
        print(f"FAIL mutant gate: clean splice -> {e}")
    if failures:
        print(f"FAIL self-test: {len(failures)} gate(s) did not bite: {failures}")
        return 1
    print("PASS self-test: all mutant gates rejected")
    return 0


def main(argv: list[str]) -> int:
    try:
        M.verify_stock(STOCK, SHA256, SIZE)
        # Pins.
        _check(os.path.isfile(UNSIGNED_IMAGE), f"unsigned image absent: {UNSIGNED_IMAGE}")
        _check(_sha256_file(UNSIGNED_IMAGE) == UNSIGNED_SHA,
               f"unsigned image sha != pinned {UNSIGNED_SHA}")
        _check(os.path.isfile(SIGNED_DATA), f"signed-data absent: {SIGNED_DATA}")
        _check(os.path.getsize(SIGNED_DATA) == SIGNED_DATA_SIZE, "signed-data size mismatch")
        _check(_sha256_file(SIGNED_DATA) == SIGNED_DATA_SHA,
               f"signed-data sha != pinned {SIGNED_DATA_SHA}")
        _check(os.path.isfile(V_PATH), f"V absent: {V_PATH}")
        _check(os.path.getsize(V_PATH) == V_LEN, f"V size {os.path.getsize(V_PATH)} != {V_LEN}")
        _check(_sha256_file(V_PATH) == V_SHA256, f"V sha != pinned {V_SHA256}")
        _check(os.path.isfile(OWNER_PUB), f"owner public key absent: {OWNER_PUB}")
        _check(_sha256_file(OWNER_PUB) == OWNER_PUB_SHA,
               f"owner_pub.pem sha != pinned {OWNER_PUB_SHA}")
        print(f"PASS pins: unsigned {UNSIGNED_SHA[:12]}…, signed-data {SIGNED_DATA_SHA[:12]}…, "
              f"V {V_SHA256[:12]}… ({V_LEN} B), owner_pub {OWNER_PUB_SHA[:12]}…")

        with open(STOCK, "rb") as f:
            stock = f.read()
        with open(UNSIGNED_IMAGE, "rb") as f:
            unsigned = f.read()
        with open(V_PATH, "rb") as f:
            V = f.read()
        with open(SIGNED_DATA, "rb") as f:
            sd_file = f.read()

        emu = _load_pinned(EMU_PATH, EMU_SHA256, "t455_c1_emulation")
        words = emu.assemble_patch_fixups()
        _check(len(words) == 53, f"cave words {len(words)} != 53")
        blob = struct.pack("<I", 0xEA000000 | (((CAVE_VA - (SITE_VA + 8)) >> 2) & 0xFFFFFF)) \
            + struct.pack(f"<{len(words)}I", *words)
        _check(sha_bytes(blob) == BLOB_SHA256, "re-derived blob sha mismatch")
        _load_pinned(T377_PATH, T377_SHA256, "t377_verifier_emulation")  # pin check only
        _load_pinned(XHALF_PATH, XHALF_SHA256, "xhalf")
        print(f"PASS blob re-derived: {len(blob)} B sha256={BLOB_SHA256}")

        if "--self-test" in argv:
            return self_test(stock, unsigned, V, blob)

        # 1. Sanity: the signed-data blob is exactly the unsigned image's signed data.
        sd_recomputed, T = signed_data_of(unsigned)
        _check(T == T_HDR, f"T {T:#x} != {T_HDR:#x}")
        _check(sd_recomputed == sd_file, "signed-data file != [0,T)||[T+0x100,T+0x500) of unsigned")
        print(f"PASS signed-data matches the unsigned image's [0,T)||[T+0x100,T+0x500) "
              f"(T=0x{T:x}, {len(sd_file)} B)")

        # 2. The splice.
        signed, splice_info = splice(unsigned, V)
        _check(signed != unsigned, "splice changed nothing")

        # 3. Signed-data form over the SIGNED image (V excluded => same blob).
        sd_signed, T2 = signed_data_of(signed)
        _check(sd_signed == sd_file and T2 == T, "signed image's signed-data != blob")

        # 4. Write the signed candidate (git-ignored, non-deployable name).
        _check(OUT_SIGNED.startswith("build/images/"), "output outside build/images/")
        _check(not os.path.basename(OUT_SIGNED).startswith(("FPUPDATE", "firmware"))
               and not OUT_SIGNED.endswith(".brn"), "deployable-looking output name")
        _check(git_ignored(OUT_SIGNED), "output path not git-ignored")
        os.makedirs(os.path.dirname(OUT_SIGNED), exist_ok=True)
        with open(OUT_SIGNED, "wb") as f:
            f.write(signed)
        out_size = os.path.getsize(OUT_SIGNED)
        out_sha = _sha256_file(OUT_SIGNED)
        _check(out_size == SIZE, f"signed candidate size {out_size} != {SIZE}")
        with open(OUT_SIGNED, "rb") as f:
            disk = f.read()
        _check(disk == bytes(signed), "on-disk signed bytes differ from built splice")
        print(f"PASS splice: {OUT_SIGNED} size={out_size} sha256={out_sha} "
              f"(changed {splice_info['changed_bytes_vs_unsigned']} B in "
              f"{len(splice_info['diff_runs_vs_unsigned'])} run(s), all inside [T,T+0x100))")

        # 5. Two-directional verify.
        tdver = two_directional_verify(SIGNED_DATA, V_PATH, OWNER_PUB)
        print(f"PASS verify positive: owner_pub.pem -> {tdver['positive_owner_key']['output']!r}")
        print(f"PASS verify negative (wrong throwaway key): refused rc="
              f"{tdver['negative_wrong_key']['returncode']} ({tdver['negative_wrong_key']['output']!r})")
        print(f"PASS verify negative (torn V): refused rc="
              f"{tdver['negative_torn_v']['returncode']} ({tdver['negative_torn_v']['output']!r})")

        # 6. Post-splice integrity.
        protected = protected_check(stock, unsigned, signed, V)
        readbacks = verify_readbacks(signed, blob)
        matrix = gate_matrix(stock, signed)
        ev = run_executed_verifier(stock, unsigned, signed)
        print("PASS post-splice readbacks: FFSD 2.00.07, CurrVer 2.00.00, "
              "C1 blob/site intact, pad tail zero; gate matrix unchanged")
        print("PASS post-splice executed verifier: stock == unsigned == signed "
              "(r7=0xDEFAF5); in-range flip 0x40030000 -> 0xDEFBA2; blob/cave/site flips hold")
        print(f"PASS post-splice protected regions: byte-identical except the 0x1FC word "
              f"and the V slot [T,T+0x100); additive sum 0; signed vs stock changed bytes="
              f"{protected['signed_vs_stock_changed_bytes']}")

        # 7. Final stock re-hash.
        _check(_sha256_file(STOCK) == SHA256, "stock container changed during the run")

        # 8. Signed manifest (hashes/provenance only).
        script_sha = _sha256_file(__file__) if os.path.isfile(__file__) else "unknown"
        manifest = {
            "task": "T-461",
            "linear": "XHF-708",
            "date": "2026-12-17",
            "title": "T-461 signed C1 candidate (post-signature splice): the owner's "
                     "256 B V spliced at [T,T+0x100); two-directional verify; "
                     "post-splice integrity re-check; SIGNED — signed hash pinned",
            "status": "SIGNED — the owner's V.bin received and spliced; the signed hash pinned",
            "splicer": {"path": "scripts/images/t461_splice_signed.py", "sha256": script_sha,
                        "machinery": {"path": T396_PATH, "pinned_sha256": T396_SHA256},
                        "pins": {"t455_c1_emulation": EMU_SHA256,
                                 "t377_verifier_harness": T377_SHA256,
                                 "xhalf": XHALF_SHA256}},
            "inputs": {
                "stock": {"path": STOCK, "size": SIZE, "sha256": SHA256,
                          "rehashed_after_run": True},
                "unsigned_image": {"path": UNSIGNED_IMAGE, "size": SIZE,
                                   "sha256": UNSIGNED_SHA,
                                   "untouched_provenance": True},
                "owner_signature_V": {"path": V_PATH, "size": V_LEN, "sha256": V_SHA256},
                "signed_data": {"path": SIGNED_DATA, "size": SIGNED_DATA_SIZE,
                                "sha256": SIGNED_DATA_SHA,
                                "form": "[0,T) || [T+0x100,T+0x500)",
                                "T": f"0x{T:x}"},
                "owner_pub": {"path": OWNER_PUB, "sha256": OWNER_PUB_SHA},
                "c1_blob": {"sha256": BLOB_SHA256, "len": len(blob),
                            "source": EMU_PATH, "source_sha256": EMU_SHA256},
            },
            "splice": splice_info,
            "two_directional_verify": tdver,
            "post_splice_integrity": {
                "protected_regions": protected["regions"],
                "header_exception": protected["header_exception"],
                "additive_sum_32": protected["additive_sum_32"],
                "signed_vs_stock_changed_bytes": protected["signed_vs_stock_changed_bytes"],
                "readbacks": readbacks,
                "gate_matrix": matrix,
                "executed_verifier": ev,
                "signed_data_recomputed_from_signed_equals_blob": True,
            },
            "output": {"path": OUT_SIGNED, "size": out_size, "sha256": out_sha,
                       "git_ignored": True, "deployable_name": False,
                       "unsigned_artifact_stays": UNSIGNED_IMAGE,
                       "note": "the exact hash the flash-readiness review and every go pin"},
            "not_done_here": ["flash-readiness review on the signed hash",
                              "independent validation", "merged sitting-2 plan",
                              "plan-critic", "Tier-3 go", "deployment/card copy/flash"],
            "verdict": "PASS — signed C1 candidate spliced; two-directional verify "
                       "(owner key OK; wrong throwaway key refused; torn V refused); "
                       "post-splice diff exactly the V slot; verifier/readbacks unchanged; "
                       "SIGNED — the signed hash pinned",
        }
        os.makedirs(os.path.dirname(OUT_MANIFEST), exist_ok=True)
        with open(OUT_MANIFEST, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"PASS signed manifest: {OUT_MANIFEST}")
        print(f"RETURN signed candidate: {OUT_SIGNED} sha256={out_sha}")
        return 0
    except StopInput as e:
        print(str(e), file=sys.stderr)
        return 2
    except CheckFail as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
