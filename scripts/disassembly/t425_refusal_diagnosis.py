#!/usr/bin/env python3
"""T-425 — diagnosis of the T-424 §5 sweep refusal at chunk 0x78000000.

Offline, read-only, deterministic.  Answers the four ordered causes:
  D1  REQ-range ownership / firmware clobber (the lead suspect)
  D2  descriptor index/base arithmetic vs live L1 map
  D3  built payload literals vs assembler source
  D4  counter semantics (seed + two invocations per 0x1008 round)

--self-test applies byte/word-level address/base/operand mutants in memory and
requires each to bite its named check.  Exit 0 = all checks pass.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "analysis"))
import xhalf  # noqa: E402

# ---------------------------------------------------------------- provenance
P_APP = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
P_L1 = ROOT / "research/captures/l1-map-complete.json"
P_CODE = ROOT / "build/payloads/t424_sweep_code.bin"
P_REQ = ROOT / "build/payloads/t424_example_req.bin"
P_MAN = ROOT / "build/payloads/t424_manifest.json"
P_BMAN = ROOT / "research/patches/T-424-build-manifest.json"
P_DRIVER = ROOT / "scripts/patches/t424_session_driver.py"
P_SWEEP_S = ROOT / "scripts/patches/t424_sweep.s"
P_BUILDER = ROOT / "scripts/patches/t424_build.py"
P_LOG424 = ROOT / "research/sessions/logs/t424-run-2026-12-14.log"
P_LOG422_2 = ROOT / "research/sessions/logs/t422-run-2026-12-14-attempt2.log"
P_LOG422_3 = ROOT / "research/sessions/logs/t422-run-2026-12-14-attempt3.log"
P_PRESTATE350 = ROOT / "build/payloads/t350_buffer_prestate.bin"
P_PRESTATE354 = ROOT / "build/payloads/t354_buffer_prestate.bin"
P_READOUT = ROOT / "research/captures/readout-capture-2026-12-01.txt"
P_FORENSICS = ROOT / "research/captures/memread-stage1-forensics-2026-12-01.txt"
P_T422_CODE = ROOT / "build/payloads/t422_read_code.bin"
P_SWEEP_DRIVER = ROOT / "scripts/patches/t424_session_driver.py"

SHA_APP = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SIZE_APP = 14910464
SHA_L1 = "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"
SHA_CODE = "ad41a50ae5977f0210e6379ecb3f067c7a7a0f2979ceb12b338d2b59508bb5a1"
SHA_REQ = "273bb3de3149696ec790eba0e7084d535b9b088516c1c0f6bb4086db7c70e325"
SHA_DRIVER = "a1d308888b62f0d13c3648b56c4a707db1660a80f433a14cca21760d3e6c8396"
SHA_SWEEP_S = "f8fb231ea8655ccd24fc6d9c27b941c64b09a931f82b4f927f28317296f17d99"
SHA_BUILDER = "eab4f7fc1a6931417cc7a3203100fad6fd08279cbc99b9299c2ecab2e7267e33"
SHA_LOG424 = "70fb7e82bcd07612603f3c894c2ecfd2e6aa53a85661a9239097ab74c7939576"
SHA_T422_CODE = "79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2"

APP_BASE = 0x40000000
REC_BASE = 0x40E4DF02
REQ_VA = 0x40E4ECE0
REQ_LEN = 128
REQ_END = REQ_VA + REQ_LEN
VFS = 0x40E4E8A0
OBJ0 = 0x40E4E8B8
OBJ1 = 0x40E4ECE8
STRIDE = 0x430
L1_TABLE = 0x3F004000
LINUX_LO = 0x78000000
CHUNK = 0x200000
NCHUNKS = 62
SEED = 0x5A5A0000
REQ_MAGIC = 0x31505753
REFUSE = 0xE0


def sha(b):
    return hashlib.sha256(b).hexdigest()


def u32(d, off):
    return struct.unpack_from("<I", d, off)[0]


def w_at(d, base, va):
    return u32(d, va - base)


def btarget(word, va):
    return xhalf.branch_target(word, va)


def ldr_lit(word, va):
    if (word >> 28) == 0xF or ((word >> 26) & 3) != 1:
        return None
    if (word >> 25) & 1 or not ((word >> 24) & 1) or ((word >> 22) & 1):
        return None
    if (word >> 21) & 1 or not ((word >> 20) & 1) or ((word >> 16) & 0xF) != 0xF:
        return None
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    return rt, va + 8 + (imm if (word >> 23) & 1 else -imm)


def mem_imm(word):
    if (word >> 28) == 0xF or ((word >> 26) & 3) != 1 or ((word >> 25) & 1):
        return None
    p = (word >> 24) & 1
    u = (word >> 23) & 1
    b = (word >> 22) & 1
    wb = (word >> 21) & 1
    l = (word >> 20) & 1
    if not p or wb:
        return None
    rn = (word >> 16) & 0xF
    rt = (word >> 12) & 0xF
    off = word & 0xFFF
    if not u:
        off = -off
    return rn, rt, off, l, b


def dp_imm(word):
    if (word >> 28) == 0xF or ((word >> 25) & 7) != 1:
        return None
    op = (word >> 21) & 0xF
    rn = (word >> 16) & 0xF
    rd = (word >> 12) & 0xF
    imm8 = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return op, rn, rd, val


def load_inputs():
    sl = xhalf.load_slice("app")
    app = bytearray(sl.read(0, SIZE_APP))
    l1_raw = P_L1.read_bytes()
    assert sha(l1_raw) == SHA_L1, "L1 map hash"
    l1 = json.loads(l1_raw.decode())
    code = bytearray(P_CODE.read_bytes())
    req = bytearray(P_REQ.read_bytes())
    assert sha(code) == SHA_CODE and len(code) == 488, "T-424 code hash"
    assert sha(req) == SHA_REQ and len(req) == 128, "T-424 REQ hash"
    assert sha(P_DRIVER.read_bytes()) == SHA_DRIVER, "driver hash"
    assert sha(P_SWEEP_S.read_bytes()) == SHA_SWEEP_S, "sweep.s hash"
    assert sha(P_BUILDER.read_bytes()) == SHA_BUILDER, "builder hash"
    assert sha(P_LOG424.read_bytes()) == SHA_LOG424, "sitting log hash"
    assert sha(P_T422_CODE.read_bytes()) == SHA_T422_CODE, "T-422 code hash"
    return {
        "app": app, "l1": l1, "l1_raw": l1_raw, "code": code, "req": req,
        "man": json.loads(P_MAN.read_text()),
        "bman": json.loads(P_BMAN.read_text()),
        "driver": P_DRIVER.read_text(),
        "sweep_s": P_SWEEP_S.read_text(),
        "builder": P_BUILDER.read_text(),
        "log424": P_LOG424.read_text(),
        "pre350": bytearray(P_PRESTATE350.read_bytes()),
        "pre354": bytearray(P_PRESTATE354.read_bytes()),
        "readout": P_READOUT.read_text(),
        "forensics": P_FORENSICS.read_text(),
        "t422_code": bytearray(P_T422_CODE.read_bytes()),
    }


class Checks:
    def __init__(self):
        self.r = {}

    def eq(self, cid, got, want, detail=""):
        ok = got == want
        if cid not in self.r:
            self.r[cid] = [ok, detail if ok else f"{detail} got={got!r} want={want!r}"]
        else:
            self.r[cid][0] = self.r[cid][0] and ok
            if not ok:
                self.r[cid][1] += f"; {detail} got={got!r} want={want!r}"

    def true(self, cid, ok, detail=""):
        self.eq(cid, bool(ok), True, detail)


# ---------------------------------------------------------------- log parsing
def parse_t422_log_counts():
    counts = []
    for p in (P_LOG422_2, P_LOG422_3):
        captured = sweep = fail = stale = 0
        with p.open("r", errors="replace") as f:
            for line in f:
                if "CAPTURED" in line:
                    captured += 1
                if "SWEEP RECORD" in line:
                    sweep += 1
                    if '"status": 1' not in line:
                        fail += 1
                if "FAIL" in line or "REFUSED/STALE" in line:
                    stale += 1
        counts.append((p.name, captured, sweep, fail, stale))
    return counts


# ---------------------------------------------------------------- D1
def payload_gate(req_bytes, l1_map, *, l1_slot_lit=0x3F004000,
                 expected_lit=0x1D406, magic_lit=REQ_MAGIC,
                 chunk_len_lit=CHUNK):
    """Exact structural model of the T-424 entry gates (D1/D2/D3 compare claims)."""
    r = lambda off: struct.unpack_from("<I", req_bytes, off)[0]
    magic = r(0)
    base = r(4)
    length = r(8)
    if magic != magic_lit:
        return "REFUSE_MAGIC"
    if length != chunk_len_lit:
        return "REFUSE_LEN"
    idx = (base >> 20) & 0xFFF
    slot = (l1_slot_lit + ((idx << 2) & 0xFFFFFFFF)) & 0xFFFFFFFF
    desc = l1_map.get(hex(idx), 0)  # model: slot holds table slot idx
    expected = ((idx << 20) | expected_lit) & 0xFFFFFFFF
    if desc != expected:
        return "REFUSE_DESC"
    return "SCAN"


def check_d1(inp, chk: Checks):
    app = inp["app"]
    code = inp["code"]
    req = inp["req"]
    # selector geometry
    chk.eq("D1-01", w_at(app, APP_BASE, 0x4005C444), VFS, "VFS literal")
    chk.eq("D1-01", w_at(app, APP_BASE, 0x4005C448), OBJ1, "OBJ1 literal")
    chk.eq("D1-01", w_at(app, APP_BASE, 0x4005C488), OBJ0, "OBJ0 literal")
    chk.eq("D1-01", OBJ1 - OBJ0, STRIDE, "stride 0x430")
    chk.eq("D1-01", OBJ0 + 2 * STRIDE, 0x40E4F118, "object table end")
    # selector state dispatch (raw words)
    chk.eq("D1-01", w_at(app, APP_BASE, 0x4005C404), 0xE3530002, "cmp state,#2")
    chk.eq("D1-01", btarget(w_at(app, APP_BASE, 0x4005C408), 0x4005C408), 0x4005C438, "state2 -> OBJ1 branch")
    chk.eq("D1-01", ldr_lit(w_at(app, APP_BASE, 0x4005C438), 0x4005C438), (0, 0x4005C448), "OBJ1 literal load")
    chk.eq("D1-01", w_at(app, APP_BASE, 0x4005C430), 0xE2840018, "add r0,r4,#0x18 => OBJ0 for state3")
    # REQ geometry
    chk.eq("D1-02", REQ_VA, 0x40E4ECE0, "REQ VA")
    chk.eq("D1-02", REQ_VA - REC_BASE, 0xDDE, "REQ window offset")
    chk.eq("D1-02", REQ_END - REC_BASE, 0xE5E, "REQ end window offset")
    chk.eq("D1-02", inp["man"]["req_va"], "0x40e4ece0", "manifest req_va")
    chk.eq("D1-02", inp["bman"]["sweep_payload"]["req_blob_sha256"], SHA_REQ, "build manifest req sha")
    # overlaps
    chk.true("D1-02", OBJ0 + 0x400 <= REQ_VA < OBJ0 + 0x430, "REQ starts inside OBJ0 tail")
    chk.eq("D1-02", OBJ0 + 0x428, REQ_VA, "REQ start == OBJ0+0x428")
    chk.true("D1-02", OBJ1 <= REQ_END and REQ_END <= OBJ1 + 0x200,
             "REQ [8..128) inside OBJ1 long-name buffer")
    chk.eq("D1-02", REQ_END - OBJ1, 0x78, "REQ end == OBJ1+0x78")
    # writer FUN_40034D48 raw facts
    chk.eq("D1-03", w_at(app, APP_BASE, 0x40034E0C), 0xE5C43000, "strb r3,[r4] always")
    chk.eq("D1-03", w_at(app, APP_BASE, 0x40034E10), 0xE5951014, "ldr r1,[r5,#0x14]")
    chk.eq("D1-03", w_at(app, APP_BASE, 0x40034E14), 0xE5913030, "ldr r3,[r1,#0x30] gate")
    chk.eq("D1-03", w_at(app, APP_BASE, 0x40034E18), 0xE3530020, "cmp gate,#0x20")
    chk.eq("D1-03", btarget(w_at(app, APP_BASE, 0x40034E1C), 0x40034E1C), 0x40034E2C, "bls skips long-name copy")
    chk.eq("D1-03", w_at(app, APP_BASE, 0x40034E20), 0xE1A00004, "mov r0,r4 status base")
    chk.eq("D1-03", w_at(app, APP_BASE, 0x40034E24), 0xE281109C, "add r1,r1,#0x9c node long-name")
    chk.eq("D1-03", w_at(app, APP_BASE, 0x40034E28), 0xEBFF4FB8, "bl strcpy")
    chk.eq("D1-03", btarget(w_at(app, APP_BASE, 0x40034E28), 0x40034E28), 0x40008D10, "strcpy target")
    chk.eq("D1-03", [w_at(app, APP_BASE, a) for a in range(0x40008D10, 0x40008D28, 4)],
           [0xE1A03000, 0xE4D12001, 0xE4C32001, 0xE3520000, 0x1AFFFFFB, 0xE12FFF1E],
           "0x40008D10 is unbounded byte strcpy")
    # +0x428 store: E5843428 = str r3,[r4,#0x428]; value from ldrb node+0x71
    chk.eq("D1-03", w_at(app, APP_BASE, 0x40034E60), 0xE5D13071, "ldrb r3,[r1,#0x71]")
    chk.eq("D1-03", w_at(app, APP_BASE, 0x40034E64), 0xE3A02010, "mov r2,#0x10")
    chk.eq("D1-03", w_at(app, APP_BASE, 0x40034E68), 0xE5843428, "str r3,[r4,#0x428]")
    chk.eq("D1-03", w_at(app, APP_BASE, 0x40034EE0), 0xE5D13071, "second path ldrb node+0x71")
    chk.eq("D1-03", w_at(app, APP_BASE, 0x40034EE8), 0xE5843428, "second path str +0x428")
    mn = mem_imm(w_at(app, APP_BASE, 0x40034E68))
    chk.eq("D1-03", mn, (4, 3, 0x428, 0, 0), "decode store: base r4, Rt r3, offset 0x428, store")
    # full writer fields map (known spans)
    chk.eq("D1-03", [w_at(app, APP_BASE, a) for a in (0x40034E38, 0x40034E3C, 0x40034E58, 0x40034E5C, 0x40034E70, 0x40034F70)],
           [0xE2840B01, 0xE2800006, 0xE3A0CE42, 0xE18420FC, 0xEBFF4F45, 0xE5843418],
           "writer fields +0x400 attrs/+0x406 memcpy/+0x418/+0x420")
    # path 0x1008 -> handler -> open #1 -> writer; stat -> open #2 -> writer
    chk.eq("D1-04", w_at(app, APP_BASE, 0x402E7988), 0xE3013008, "dispatcher movw #0x1008")
    chk.eq("D1-04", btarget(w_at(app, APP_BASE, 0x402E7990), 0x402E7990), 0x402E7AF8, "0x1008 arm")
    chk.eq("D1-04", ldr_lit(w_at(app, APP_BASE, 0x402E7AF8), 0x402E7AF8), (3, 0x402E7E1C), "arm literal slot")
    chk.eq("D1-04", w_at(app, APP_BASE, 0x402E7E1C), 0x402E9A38, "handler 0x402E9A38")
    chk.eq("D1-04", ldr_lit(w_at(app, APP_BASE, 0x402E9BF4), 0x402E9BF4), (3, 0x402EA170), "open #1 literal slot")
    chk.eq("D1-04", w_at(app, APP_BASE, 0x402EA170), 0x401B8D08, "wrapped open")
    chk.eq("D1-04", w_at(app, APP_BASE, 0x402E9BF8), 0xE12FFF33, "open #1 blx r3")
    chk.eq("D1-04", ldr_lit(w_at(app, APP_BASE, 0x402E9F48), 0x402E9F48), (3, 0x402EA1AC), "stat call literal slot")
    chk.eq("D1-04", w_at(app, APP_BASE, 0x402EA1AC), 0x401B918C, "stat helper 0x401B918C")
    chk.eq("D1-04", w_at(app, APP_BASE, 0x402E9F4C), 0xE12FFF33, "stat call blx r3")
    chk.eq("D1-04", w_at(app, APP_BASE, 0x40011C24), 0xE3081001, "stat movw r1,#0x8001")
    chk.eq("D1-04", btarget(w_at(app, APP_BASE, 0x40011C28), 0x40011C28), 0x4002ED9C, "stat open #2 -> posix_open")
    # posix_open -> descriptor +0x38 -> FAT/exFAT open impls
    chk.eq("D1-04", w_at(app, APP_BASE, 0x4002EE2C), 0xE5923264, "ldr [rec+0x264]")
    chk.eq("D1-04", w_at(app, APP_BASE, 0x4002EE38), 0xE5933038, "ldr [desc+0x38]")
    chk.eq("D1-04", w_at(app, APP_BASE, 0x4002EE68), 0xE12FFF33, "blx open impl")
    chk.eq("D1-04", w_at(app, APP_BASE, 0x40D64FD4), 0x4005A428, "FAT desc +0x38 -> 0x4005A428")
    chk.eq("D1-04", w_at(app, APP_BASE, 0x40D65078), 0x4005ECD0, "exFAT desc +0x38 -> 0x4005ECD0")
    # FAT open: FsOpenFile_S at 0x4005A498, selector 0x4005A58C, writer 0x4005A59C
    chk.eq("D1-05", btarget(w_at(app, APP_BASE, 0x4005A498), 0x4005A498), 0x40033664, "FAT open calls FsOpenFile_S")
    chk.eq("D1-05", btarget(w_at(app, APP_BASE, 0x4005A58C), 0x4005A58C), 0x4005C3B4, "FAT open calls status selector")
    chk.eq("D1-05", btarget(w_at(app, APP_BASE, 0x4005A59C), 0x4005A59C), 0x40034D48, "FAT open calls writer")
    # exFAT open: FsOpenFile_S at 0x4005ED40/0x4005EE18, selector 0x4005EE34, writer 0x4005EE44
    chk.eq("D1-05", btarget(w_at(app, APP_BASE, 0x4005ED40), 0x4005ED40), 0x40033664, "exFAT open calls FsOpenFile_S (path 1)")
    chk.eq("D1-05", btarget(w_at(app, APP_BASE, 0x4005EE18), 0x4005EE18), 0x40033664, "exFAT open calls FsOpenFile_S (path 2)")
    chk.eq("D1-05", btarget(w_at(app, APP_BASE, 0x4005EE34), 0x4005EE34), 0x4005C3B4, "exFAT open calls status selector")
    chk.eq("D1-05", btarget(w_at(app, APP_BASE, 0x4005EE44), 0x4005EE44), 0x40034D48, "exFAT open calls writer")
    chk.eq("D1-06", u32(req, 0), REQ_MAGIC, "example REQ starts with valid magic")
    chk.eq("D1-06", payload_gate(req, inp["l1"]), "SCAN", "unclobbered REQ passes gates (baseline)")
    # magic clobber proof independent of node byte value (0..255 vs 32-bit magic)
    all_clobber_fail = all((v & 0xFFFFFFFF) != REQ_MAGIC for v in range(256))
    chk.true("D1-06", all_clobber_fail, "any 0..255 written at OBJ0+0x428 cannot equal magic 0x31505753")
    # object0 writer simulation
    seed_req = bytearray(req)
    struct.pack_into("<I", seed_req, 0, 0x67)  # example node+0x71 byte
    chk.eq("D1-06", payload_gate(seed_req, inp["l1"]), "REFUSE_MAGIC",
           "clobbered magic -> REFUSE_MAGIC")
    # object1 path proof: long name copy overwrites lengths for nonempty ASCII name
    name = b"DSCF0001.JPG\x00"
    obj1_req = bytearray(req)
    struct.pack_into("<I", obj1_req, 8, struct.unpack("<I", (name + b"\0"*4)[:4])[0])
    chk.eq("D1-06", payload_gate(obj1_req, inp["l1"]), "REFUSE_LEN",
           "object1 long-name head overwrites len -> REFUSE_LEN")
    # T-424 round ordering from the driver source
    drv = inp["driver"]
    m = re.search(r"def run_sweep_round\(.*?\n(.*?)\ndef simulate", drv, re.S)
    chk.true("D1-07", m is not None, "run_sweep_round located")
    body = m.group(1) if m else ""
    pos_req = body.find("wr_blocks(link, REQ_OFF, req_blob)")
    pos_warm = body.find("io.cmd_data(0x1008, [chosen])", pos_req)
    pos_arm_gadget = body.find("arm(mod, link, io, guarded_at, MERGED_GADGET", pos_req)
    pos_seed = body.find("wr(link, BUF_OFF + 0x20, seeded)", pos_req)
    pos_arm_payload = body.find("arm(mod, link, io, guarded_at, 0x40E4EF10", pos_req)
    pos_trig = body.find("io.cmd_data(0x1008, [chosen])", pos_arm_payload)
    chk.true("D1-07", 0 <= pos_req < pos_warm < pos_arm_gadget < pos_seed < pos_arm_payload < pos_trig,
             "driver order: REQ write -> warm-up 0x1008 -> gadget -> seed -> arm payload -> trigger")
    chk.eq("D1-07", body.count("wr_blocks(link, REQ_OFF"), 1, "REQ written only once per round")
    chk.eq("D1-07", body.count("io.cmd_data(0x1008, [chosen])"), 3, "three 0x1008 calls in round")
    chk.eq("D1-07", body.find("wr_blocks(link, REQ_OFF, req_blob)"), pos_req, "REQ write precedes warm-up")
    # sitting log signature
    log = inp["log424"]
    m2 = re.search(r"REFUSED/STALE \(status (\d+), counter (\d+), count (\d+)\)", log)
    chk.true("D1-08", m2 is not None, "T-424 sitting log has the REFUSED/STALE record")
    if m2:
        status, counter, count = map(int, m2.groups())
        chk.eq("D1-08", status, REFUSE, "logged status 0xE0")
        chk.eq("D1-08", counter, 0x5A5A0002, "logged counter seed+2")
        chk.eq("D1-08", count, 0, "logged count 0")
    chk.true("D1-08", "R1: wrote code 496B + REQ chunk base 0x78000000 + readback PASS" in log,
             "log shows write+readback before warm-up (no later REQ readback)")
    # true object selection evidence: payload code tail overlaps OBJ1+0x400 fields
    chk.true("D1-08", OBJ1 + 0x400 <= 0x40E4F0E8 < 0x40E4EF10 + len(code),
             "T-424 code [0x40E4EF10,+488) extends into OBJ1+0x400 fields")
    chk.eq("D1-08", OBJ1 + 0x400, 0x40E4F0E8, "OBJ1+0x400 = 0x40E4F0E8")
    chk.eq("D1-08", 0x40E4F0E8 - 0x40E4EF10, 0x1D8, "safe gap from code start to OBJ1+0x400 = 472B")
    chk.true("D1-08", len(code) == 488 and len(code) > 0x1D8, "payload 488B exceeds 472B safe gap by 16B")
    # previous live captures / prestates
    pre350_lo, pre350_hi = 0x40E4EB70, 0x40E4EB70 + len(inp["pre350"])
    pre354_lo, pre354_hi = 0x40E4EB00, 0x40E4EB00 + len(inp["pre354"])
    chk.eq("D1-09", (len(inp["pre350"]), len(inp["pre354"])), (304, 304), "prestate artifact sizes")
    chk.true("D1-09", pre350_hi <= REQ_VA and pre354_hi <= REQ_VA,
             "T-350/T-354 prestates end below REQ range")
    chk.eq("D1-09", max(pre350_hi, pre354_hi), 0x40E4ECA0, "highest prestate end 0x40E4ECA0 < REQ 0x40E4ECE0")
    chk.true("D1-09", "0x40e4ec90" in inp["readout"] and "0x40e4ed00" not in inp["readout"],
             "2026-12-01 readout capture ends at 0x40E4EC9F (no REQ blocks)")
    chk.true("D1-09", "0x40e4ed00" in inp["forensics"], "old forensics capture has only 0x40E4ED00 block, not REQ range")
    # only constant in range is the OBJ1 selector literal
    raw_hits = [(APP_BASE + o, u32(app, o)) for o in range(0, len(app) - 3, 4)
                if REQ_VA <= u32(app, o) < REQ_END]
    chk.eq("D1-01", raw_hits, [(0x4005C448, OBJ1)], "only APP raw literal in REQ range is OBJ1 base at 0x4005C448")
    # relocation safe spans (T-255) and live-proven T-422 span
    chk.eq("D1-10", (OBJ1 + 0x210, OBJ1 + 0x400), (0x40E4EEF8, 0x40E4F0E8), "OBJ1 writer-safe middle")
    chk.eq("D1-10", (OBJ0 + 0x210, OBJ0 + 0x400), (0x40E4EAC8, 0x40E4ECB8), "OBJ0 writer-safe middle")
    chk.eq("D1-10", (0x40E4ECE4, 0x40E4ECE8), (OBJ0 + 0x42C, OBJ0 + 0x430), "4B tail gap")
    chk.eq("D1-10", REQ_VA >= OBJ0 + 0x400 and REQ_VA < OBJ0 + 0x428, False, "REQ start is not in OBJ0-safe region")
    chk.true("D1-10", OBJ0 <= OBJ0 + 0x428 < OBJ0 + 0x430, "REQ magic lies in OBJ0+0x400 writer field")


# ---------------------------------------------------------------- D2
def check_d2(inp, chk: Checks):
    l1 = inp["l1"]
    def cw2(code, va):
        return u32(code, va - 0x40E4EF10)
    chk.eq("D2-01", l1.get("0x780"), 0x7801D406, "held L1[0x780]")
    chk.eq("D2-01", l1.get("0x781"), 0x7811D406, "held L1[0x781]")
    # all 124 Linux window sections
    bad = []
    for idx in range(0x780, 0x7FC):
        if l1.get(hex(idx)) != ((idx << 20) | 0x1D406):
            bad.append((hex(idx), l1.get(hex(idx))))
    chk.eq("D2-01", bad, [], "all 124 Linux window L1 entries = idx|0x1D406")
    bad2 = []
    for idx in range(0x7FC, 0x800):
        if l1.get(hex(idx)) != ((idx << 20) | 0x15406):
            bad2.append((hex(idx), l1.get(hex(idx))))
    chk.eq("D2-01", bad2, [], "sharemem 4 sections = idx|0x15406")
    # payload index/slot arithmetic
    bases = [LINUX_LO + i * CHUNK for i in range(NCHUNKS)]
    chk.eq("D2-01", len(bases), 62, "62 chunk bases")
    chk.eq("D2-01", bases[-1], 0x7FA00000, "last chunk base")
    out = []
    for base in bases:
        idx = (base >> 20) & 0xFFF
        slot = (L1_TABLE + ((idx << 2) & 0xFFFFFFFF)) & 0xFFFFFFFF
        exp = ((idx << 20) | 0x1D406) & 0xFFFFFFFF
        out.append((hex(base), hex(idx), hex(slot), exp, l1.get(hex(idx))))
    chk.true("D2-01", all(o[3] == o[4] for o in out), "all 62 sweep chunk base descriptors match held map")
    chk.eq("D2-02", (0x78000000 >> 20), 0x780, "index for base 0x78000000")
    chk.eq("D2-02", L1_TABLE + 0x780 * 4, 0x3F005E00, "slot address for 0x780")
    chk.eq("D2-02", ((0x780 << 20) | 0x1D406), 0x7801D406, "expected descriptor arithmetic")
    # payload instruction words for descriptor path
    code = inp["code"]
    def pw(va):
        return u32(code, va - 0x40E4EF10)
    chk.eq("D2-03", [hex(pw(a)) for a in (0x40E4EF58, 0x40E4EF5C, 0x40E4EF60, 0x40E4EF64, 0x40E4EF68, 0x40E4EF6C, 0x40E4EF70, 0x40E4EF74, 0x40E4EF78, 0x40E4EF7C, 0x40E4EF80, 0x40E4EF84)],
           ["0xe5901004", "0xe1a03a21", "0xe1a03103", "0xe59f217c", "0xe0822003", "0xe5922000",
            "0xe1a03123", "0xe1a03a03", "0xe59f116c", "0xe1831001", "0xe1520001", "0x1a00004e"],
           "payload descriptor check instruction words")
    # pool literals used by the gate (so pool mutants bite D2-03)
    chk.eq("D2-03", cw2(inp["code"], 0x40E4F0E8), 0x3F004000, "pool L1 base literal")
    chk.eq("D2-03", cw2(inp["code"], 0x40E4F0EC), 0x1D406, "pool expected descriptor literal")
    # emulate gate with held map and the payload's own literals
    chk.eq("D2-03", payload_gate(inp["req"], l1, l1_slot_lit=cw2(inp["code"], 0x40E4F0E8),
                                  expected_lit=cw2(inp["code"], 0x40E4F0EC)),
           "SCAN", "all three gates pass with held map at 0x78000000")
    # T-413 / T-416 / T-422 live re-confirmation anchors: held map covers 0x780 base; T-422 logs first sweep status=1
    chk.true("D2-04", "D2: captured 352B status=1" not in inp["log424"], "sitting log has no R0/descriptor live read")
    # T-290 AFE=1 AP decode note: 0x1D406 AP bits 101 -> PL1 RO / PL0 no access; check bits only
    desc = 0x7801D406
    chk.eq("D2-05", ((desc >> 15) & 1, (desc >> 10) & 3, (desc >> 4) & 1), (1, 1, 0),
           "0x7801D406 AP=101 (AP[2:1]=10 under AFE=1 -> PL1 RO/PL0 no access; PL1 read allowed), XN=0")
    # no record capture with different L1[0x780]: the map file is the one live fingerprint
    chk.eq("D2-05", (len(l1), sum(l1.values()) & 0xFFFFFFFF), (1030, 0x75339074),
           "F99 map fingerprint count/sum")


# ---------------------------------------------------------------- D3
def check_d3(inp, chk: Checks):
    code = inp["code"]
    man = inp["man"]
    bman = inp["bman"]
    chk.eq("D3-01", (len(code), sha(code)), (488, SHA_CODE), "payload bytes")
    chk.eq("D3-01", (man["code_len"], man["code_sha"], man["code_end_off"]), (488, SHA_CODE, 456), "manifest")
    chk.eq("D3-01", (bman["sweep_payload"]["code_len"], bman["sweep_payload"]["code_sha256"]),
           (488, SHA_CODE), "tracked build manifest")
    chk.eq("D3-01", man["req_va"], "0x40e4ece0", "manifest req_va")
    def cw(va):
        return u32(code, va - 0x40E4EF10)
    pool = {0x40E4F0D8: 0x40E4EB00, 0x40E4F0DC: 0x5A5A0001, 0x40E4F0E0: 0x40E4ECE0,
            0x40E4F0E4: 0x31505753, 0x40E4F0E8: 0x3F004000, 0x40E4F0EC: 0x1D406,
            0x40E4F0F0: 0x52454144, 0x40E4F0F4: 0x4005B8C4}
    for va, val in pool.items():
        chk.eq("D3-02", cw(va), val, f"pool word @{va:#x}")
    # literal loads in code resolve to the expected pool values
    loads = [(0x40E4EF10, 0x40E4EB00), (0x40E4EF28, 0x5A5A0001), (0x40E4EF34, 0x40E4ECE0),
             (0x40E4EF3C, 0x31505753), (0x40E4EF64, 0x3F004000), (0x40E4EF78, 0x1D406),
             (0x40E4EF88, 0x40E4ECE0), (0x40E4F0B0, 0x52454144), (0x40E4F0D4, 0x4005B8C4)]
    resolved = []
    for va, want in loads:
        lit = ldr_lit(cw(va), va)
        got = cw(lit[1]) if lit else None
        resolved.append((hex(va), lit[0] if lit else None, hex(lit[1]) if lit else None, hex(got) if got is not None else None, hex(want)))
        if got != want:
            break
    chk.eq("D3-02", resolved, [(hex(va), ldr_lit(cw(va), va)[0], hex(ldr_lit(cw(va), va)[1]), hex(want), hex(want)) for va, want in loads],
           "all LDR-literal loads resolve to expected values")
    # 0x200000 is a MOV immediate (E3A03602) consistent with ldr r3,=0x200000
    mv = cw(0x40E4EF4C)
    chk.eq("D3-03", mv, 0xE3A03602, "mov r3,#0x200000 word")
    chk.eq("D3-03", dp_imm(mv), (13, 0, 3, 0x200000), "decode mov r3,#0x200000")
    chk.true("D3-03", "ldr r3, =0x200000" in inp["sweep_s"], "source has ldr r3,=0x200000")
    chk.true("D3-03", "ldr r0, =__REQ_VA__" in inp["sweep_s"], "source has REQ_VA placeholder")
    # source and builder literal values
    subs = {
        "REQ_VA": "ldr r0, =__REQ_VA__" in inp["sweep_s"] and "REQ_VA=0x40E4ECE0" in inp["builder"],
        "magic": "0x31505753" in inp["sweep_s"] and "0x31505753" in inp["builder"],
        "chunk": "0x200000" in inp["sweep_s"] and "CHUNK=0x200000" in inp["builder"],
        "L1": "0x3F004000" in inp["sweep_s"],
        "expected": "0x1D406" in inp["sweep_s"],
    }
    chk.eq("D3-04", subs, {"REQ_VA": True, "magic": True, "chunk": True, "L1": True, "expected": True},
           "source/builder contain REQ VA/magic/chunk/L1/expected literals")
    chk.true("D3-01", "LAYOUTB_VA=0x40E4EF10" in inp["builder"] and "REQ_VA=0x40E4ECE0" in inp["builder"],
             "builder constants")
    # example REQ blob
    req = inp["req"]
    chk.eq("D3-05", [u32(req, o) for o in (0, 4, 8)], [REQ_MAGIC, 0x78000000, CHUNK], "REQ blob header")
    chk.eq("D3-05", req[40:66], b"-----BEGIN PUBLIC KEY-----", "PEM literal bytes")
    chk.eq("D3-05", req[66:90], bytes([0x30,0x82,0x01,0x22,0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01,0x05,0x00,0x03,0x82,0x01,0x0F,0x00]), "DER prefix bytes")
    chk.eq("D3-05", req[90:122], b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A", "B64 literal bytes")
    chk.eq("D3-05", sha(req), SHA_REQ, "REQ blob sha")


# ---------------------------------------------------------------- D4
def check_d4(inp, chk: Checks):
    code = inp["code"]
    def cw(va):
        return u32(code, va - 0x40E4EF10)
    # counter guard in T-424 payload
    chk.eq("D4-01", [hex(cw(a)) for a in (0x40E4EF1C, 0x40E4EF20, 0x40E4EF24, 0x40E4EF28, 0x40E4EF2C, 0x40E4EF30)],
           ["0xe59c3020", "0xe2833001", "0xe58c3020", "0xe59f21ac", "0xe1530002", "0x1a000065"],
           "counter increment + guard instructions")
    chk.eq("D4-01", ldr_lit(cw(0x40E4EF28), 0x40E4EF28), (2, 0x40E4F0DC), "threshold literal slot")
    chk.eq("D4-01", cw(0x40E4F0DC), 0x5A5A0001, "threshold 0x5A5A0001")
    chk.eq("D4-01", btarget(cw(0x40E4EF30), 0x40E4EF30), 0x40E4F0CC, "bne exit_tail")
    chk.eq("D4-01", cw(0x40E4F0C4), 0xE3A030E0, "refuse mov r3,#0xE0")
    chk.eq("D4-01", cw(0x40E4F0C8), 0xE58C3024, "str status [ip,#0x24]")
    # T-422 payload same guard shape
    t422 = inp["t422_code"]
    chk.eq("D4-01", w_at(t422, 0x40E4EF10, 0x40E4EF1C), 0xE59C3020, "T-422 payload counter load")
    chk.eq("D4-01", w_at(t422, 0x40E4EF10, 0x40E4EF28), 0xE59F2100, "T-422 payload guard literal load")
    chk.eq("D4-01", w_at(t422, 0x40E4EF10, 0x40E4F030), 0x5A5A0001, "T-422 guard threshold 0x5A5A0001")
    # model two invocations on clobbered REQ: seed -> first refuses, second no-op
    words = [SEED, 0, 0, 0]
    def invoke(blob_status, blob_count):
        ctr = (words[0] + 1) & 0xFFFFFFFF
        words[0] = ctr
        if ctr != 0x5A5A0001:
            return  # bne exit_tail, no status/count change
        # gate fails at magic on clobbered REQ
        words[1] = REFUSE
        # count left zero (D4 the sweep writes count only while scanning)
    invoke(None, None)
    invoke(None, None)
    chk.eq("D4-02", tuple(words[:3]), (0x5A5A0002, REFUSE, 0), "two invocations: seed+2, status 0xE0, count 0")
    # T-424 driver acceptance condition
    drv = inp["driver"]
    chk.true("D4-02", "if _status != 1 or _ctr == COUNTER_SEED" in drv, "driver accepts any counter != seed")
    chk.true("D4-02", "seeded = [COUNTER_SEED, 0, 0, 0]" in drv, "driver seeds [seed,0,0,0]")
    # T-283 / T-422 round count evidence
    chk.eq("D4-03", w_at(inp["app"], APP_BASE, 0x402E9BF8), 0xE12FFF33, "0x1008 open #1 call")
    chk.eq("D4-03", btarget(w_at(inp["app"], APP_BASE, 0x40011C28), 0x40011C28), 0x4002ED9C, "stat open #2")
    # parse T-422 logs
    counts = inp.get("t422_counts")
    chk.eq("D4-04", [(x[1], x[2], x[3], x[4]) for x in counts],
           [(168464, 168463, 0, 0), (14618, 14617, 0, 0)],
           "T-422 logs: captured/sweep/fail/stale per attempt")
    chk.eq("D4-04", sum(x[2] for x in counts), 183080, "183,080 accepted sweep rounds")


# ---------------------------------------------------------------- driver
def run_baseline():
    inp = load_inputs()
    inp["t422_counts"] = parse_t422_log_counts()
    chk = Checks()
    check_d1(inp, chk)
    check_d2(inp, chk)
    check_d3(inp, chk)
    check_d4(inp, chk)
    print("T-425 baseline checks")
    for cid in sorted(chk.r):
        ok, detail = chk.r[cid]
        print(f"  [{'PASS' if ok else 'FAIL'}] {cid} {detail}")
    print(f"TOTAL {len(chk.r)} unique checks, {sum(1 for v in chk.r.values() if v[0])} passed, "
          f"{sum(1 for v in chk.r.values() if not v[0])} failed")
    return inp, chk


def set32(buf, off, val):
    struct.pack_into("<I", buf, off, val)


def copy_inputs(inp):
    out = dict(inp)
    out["app"] = bytearray(inp["app"])
    out["code"] = bytearray(inp["code"])
    out["req"] = bytearray(inp["req"])
    out["l1"] = dict(inp["l1"])
    out["pre350"] = bytearray(inp["pre350"])
    out["pre354"] = bytearray(inp["pre354"])
    out["t422_code"] = bytearray(inp["t422_code"])
    return out


def run_self_test(inp):
    print("T-425 self-test mutants (each must bite its named check)")
    tests = []

    def add(name, target, fn, group):
        tests.append((name, target, fn, group))

    def app_w(i, va, val):
        set32(i["app"], va - APP_BASE, val)

    # D1 mutants
    add("writer store offset +0x428 -> +0x42C", "D1-03",
        lambda i: app_w(i, 0x40034E68, 0xE584342C), "d1")
    add("OBJ1 selector literal 0x40E4ECE8 -> 0x40E4ECE4", "D1-01",
        lambda i: app_w(i, 0x4005C448, 0x40E4ECE4), "d1")
    add("FAT open writer call site redirected", "D1-05",
        lambda i: app_w(i, 0x4005A59C, 0xEBFF69E8), "d1")
    add("REQ magic word clobbered in example blob", "D1-06",
        lambda i: set32(i["req"], 0, 0x67), "d1")
    add("REQ base/slot map descriptor 0x780 low bit", "D2-03",
        lambda i: i["l1"].__setitem__("0x780", 0x7801D407), "d2_emul")  # handled separately
    add("L1 map 0x780 entry changed", "D2-01",
        lambda i: i["l1"].__setitem__("0x780", 0x7801D406 ^ 1), "d2")
    add("payload descriptor literal 0x1D406 -> 0x1D407", "D2-03",
        lambda i: set32(i["code"], 0x1DC, 0x1D407), "d2_lit")
    add("payload L1 base literal 0x3F004000 -> 0x3F005000", "D2-03",
        lambda i: set32(i["code"], 0x1D8, 0x3F005000), "d2_lit")
    add("payload chunk base REQ field 0x78000000 -> 0x80000000", "D2-03",
        lambda i: set32(i["req"], 4, 0x80000000), "d2_emul")
    add("payload magic literal pool 0x31505753 -> 0x31505799", "D3-02",
        lambda i: set32(i["code"], 0x1D4, 0x31505799), "d3")
    add("payload chunk immediate E3A03602 -> E3A03601", "D3-03",
        lambda i: set32(i["code"], 0x40E4EF4C - 0x40E4EF10, 0xE3A03601), "d3")
    add("payload REQ VA pool word 0x40E4ECE0 -> 0x40E4ECE4", "D3-02",
        lambda i: set32(i["code"], 0x1D0, 0x40E4ECE4), "d3")
    add("payload counter threshold 0x5A5A0001 -> 0x5A5A0002", "D4-01",
        lambda i: set32(i["code"], 0x1CC, 0x5A5A0002), "d4")
    add("payload counter comparison bne target changed", "D4-01",
        lambda i: set32(i["code"], 0x40E4EF30 - 0x40E4EF10, 0x1A000064), "d4")
    add("T-350 prestate extended to overlap REQ (len 384)", "D1-09",
        lambda i: i.__setitem__("pre350", bytearray(384)), "d1")

    passed = 0
    for name, target, fn, group in tests:
        mi = copy_inputs(inp)
        fn(mi)
        chk = Checks()
        if group == "d1":
            check_d1(mi, chk)
        elif group == "d2":
            check_d2(mi, chk)
        elif group == "d3":
            check_d3(mi, chk)
        elif group == "d4":
            check_d4(mi, chk)
        elif group == "d2_lit":
            # check_d3 literal assertions plus D2 gate model with mutated code
            check_d3(mi, chk)
            check_d2(mi, chk)
        elif group == "d2_emul":
            # explicit gate simulation using mutated payload/map
            check_d2(mi, chk)
        else:
            raise AssertionError(group)
        ok = target in chk.r and not chk.r[target][0]
        if ok:
            passed += 1
            print(f"  [BITE] {target}: {name} -> {chk.r[target][1]}")
        else:
            print(f"  [MISS] {target}: {name} result={chk.r.get(target)}")
    print(f"TOTAL {passed}/{len(tests)} mutants bit their target check")
    return passed == len(tests)


def main():
    inp, base = run_baseline()
    all_ok = all(v[0] for v in base.r.values())
    if "--self-test" in sys.argv:
        all_ok = run_self_test(inp) and all_ok
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
