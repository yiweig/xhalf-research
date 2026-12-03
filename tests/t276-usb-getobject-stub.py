#!/usr/bin/env python3
"""T-276 stub test: the read-only GetObject probe mode + the 16 standing pins.

Static/offline.  tools/h12/sidc-payload.py is not writable from the T-276
session, so the amendment is staged: this test runs
`scripts/disassembly/t276_usb_getobject.py --verify-copy DIR`, which writes a
patched copy of the tool (from the exact diff) and re-hashes all 16 standing
CLI pins against it, then imports that copy and drives `go_probe_run()` with a
scripted transport.  The working tool is never touched.

    python3 -I tests/t276-usb-getobject-stub.py            # full report
    python3 -I tests/t276-usb-getobject-stub.py --check    # failures + count

Exit codes: 0 = pass; 1 = a check failed; 2 = dependency/subprocess problem.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import os
import struct
import subprocess
import sys
import tempfile
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
STATIC = os.path.join(REPO, "scripts", "disassembly", "t276_usb_getobject.py")
LIVE_TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")

VFS = 0x40E4E8A0
REC = 0x40E4DF02
K0_BASE = 0x40E4F158
K1_BASE = 0x40E62C58
# T-279 live model correction (2026-12-02): the GO_FIXED[0x124A] fourth word is
# the K1 pool base (measured live), so the probe plan text changed: the pin moves
# 6cb08cb1… (the model with the k0 pool base) -> 9d541595… (the corrected model).
# T-279 live model correction v2: the 0x124A fourth word is a DYNAMIC pool pointer
# (measured 0x40E4F3F8 = K0_BASE+0x2A0), unpinned like the heads; the plan pin
# moves again: 6cb08cb1 (the k0-pool-base model) -> 9d541595 (the v1 k1-pool-base
# model, wrong) -> 32822989 (the v2 unpinned model, measured-verified).
# T-279 live fix v3 (the JPEG-filtered object selection): the plan pin moves
# 32822989 -> the v3 pin below (the filtered 0x1007 query is in the plan text).
# T-279 live fix v3 (the JPEG-filtered selection): the plan printer now
# describes the filtered-first flow, so the plan pin moves 32822989 -> below.
# T-279 live fix v4 (the owner-approved 0x1008 sweep): the plan pin moves
# b97c695b -> below (the sweep step is in the plan contract).
# T-279 live fix v5 (the post-sweep reference double-read): the plan pin
# moves 3c09c6b1 -> below (step 2 is now the double post-sweep reference).
PLAN_SHA = "b4017ea82bbcaf40a778f2fd367a5e956cbc82879178e0faa394840a58069f9b"
LIVE_SHA = "ad70b7e38fc555abc5ec5fd8713d73103b176c11085e8b669be8d6bf3eea09a3"
# T-276 apply compat (lead, 2026-12-02): the amendment was staged when this stub was
# written, so the live tool had to be the unpatched T-271 state; after the lead applied
# the patch verbatim, the live tool is the post-apply state. Accept either.
APPLIED_SHA = "6ca965f073b5d7e04956a39d91b43fb117c90d186fdab32c597a60f0b9adfd3b"
# T-279 live fix (lead, 2026-12-02): the reader-contract fix moved the tool again;
# accept the three known-good states (pre-apply / T-276-applied / reader-fixed).
READER_FIX_SHA = "a33265db52f2662c3be3c2961cc6ac1f1037391b9d7676d60270f19506d2385d"
GO_FIX_SHA = "6eb98034fcf9117f4092b74cc5d35ed4e7819384c9ebc246d50924a638cb7b28"
GO_FIX2_SHA = "34a9d781042e4c9842aa1ed5b854e09be248da628d066d4847fef5208820988a"
GO_FIX3_SHA = "4c7c50fa6e9739ca73c55dc42aab0f87c51f7b82f613d29fb5bbe0f89325cf17"
GO_FIX3B_SHA = "265648d8419f21d2e94d61376ba0a289fd49a583e1160b13589b119d4e34dbaa"
GO_FIX4_SHA = "ecb6124b095fe843cc2d81561c5f6bdf0e368183ee10fc95c9335d236176b972"
GO_FIX5_SHA = "e51e9e0dc370f285cb6794267765589208bc9d233ac8c0d5c5ad315d75c765a3"
# T-280 apply compat (lead, 2026-12-02): the lead applied the zeropop amendment;
# accept the T-280 applied state as a known-good tool.
T280_SHA = "9986e7c587b3ffd4ea8bc79a339ade6d4d28ecc2891c3341a5ce80b0a0299c5e"
T283_SHA = "6e690fa431f1d5855b4f07ce42cddc87e728df4e22f891acc1fa173c91b794e0"
T289_SHA = "7a335fb307f172c1bd8d0f2bf0c8c3235fb0809d0cf5f717207a28dc019ee738"    # the T-289 mode-4 C' tool-mode apply
T288_SHA = "258c50dd78f6c9d4ab764fb685e7ebba4d0590fdb458aae39d68d769b4aa9e39"    # the T-288 whitelist-variant apply
T289C_SHA = "14b92e23779ac843236489908f24edd16ae638c8e2269110178e5a9331fab0bb"   # the T-289c continuation apply
T288R_SHA = "c073ad8d4ac94201e136ff7354e3c54dbe8d9471bfb2b7e8f108c956d2f035da"  # the T-288 selector-hygiene fix; then the 2026-12-02 external-review fix (the w45 ip-invariant load + the w47 count store-back)

CHECKS = 0
FAILS: list[str] = []


def check(cond: bool, label: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILS.append(label)


def eq(got, want, label: str) -> None:
    check(got == want, f"{label}: got {got!r}, want {want!r}")


def good_blocks():
    return {
        0x121A: [K0_BASE, 0, 0x2A0, 0x78],
        0x122A: [0x4005B8E4, 0x4005B90C, 0x4005B72C, K1_BASE],
        0x123A: [K1_BASE, 0, 0x18, 0x3C],
        0x124A: [0x4005B8C4, 0, 0, 0x40E4F3F8],  # T-279 live fix v2: the fourth word is a DYNAMIC pool pointer (measured K0_BASE+0x2A0); unpinned
    }


class FakeIO:
    """Scripted probe adapter: 0x1027 Send reads and command/data phases."""

    def __init__(self, pre, post=None, handles=None, obj_data=b"",
                 getobject_code=0x2001, handles_code=0x2001, extra=None,
                 jpeg_handles=None, objinfo=None):
        self.pre = {k: list(v) for k, v in pre.items()}
        self.post = {k: list(v) for k, v in (post or pre).items()}
        self.handles = handles if handles is not None else struct.pack("<III", 2, 5, 3)
        # T-279 live fix v3/v4: the JPEG-filtered reply. COUNT-PREFIXED like the
        # real GetObjectHandles data (u32 count, then the handles): count 2,
        # handles [5, 3] -- the sweep asks 3 first and it is a file.
        self.jpeg_handles = (jpeg_handles if jpeg_handles is not None
                             else struct.pack("<III", 2, 5, 3))
        # T-279 live fix v4: scripted ObjectInfo replies (u32 storage, u16 format,
        # u16 protection). Handle 2 is an ASSOCIATION so the sweep exercises
        # skipping; handles 3/5 are files.
        self.objinfo = (objinfo if objinfo is not None else
                        {2: struct.pack("<IHH", 0x00010001, 0x3001, 0),
                         3: struct.pack("<IHH", 0x00010001, 0x3800, 0),
                         5: struct.pack("<IHH", 0x00010001, 0x3800, 0)})
        self.obj_data = obj_data
        self.getobject_code = getobject_code
        self.handles_code = handles_code
        self.extra = extra or {}
        self.phase = "pre"
        self.reads: list[int] = []
        self.cmds: list[tuple[int, tuple[int, ...]]] = []

    def read16(self, off):
        self.reads.append(off)
        if off in self.extra:
            return 0x2001, list(self.extra[off])
        src = self.pre if self.phase == "pre" else self.post
        return 0x2001, list(src[off])

    def cmd_data(self, op, params):
        self.cmds.append((op, tuple(params)))
        if op == 0x1007:
            # T-279 live fix v3: the filtered query (format 0x3800) is issued first
            if params[1] == 0x3800:
                return self.handles_code, [], self.jpeg_handles
            return self.handles_code, [], self.handles
        if op == 0x1008:
            info = self.objinfo.get(params[0])
            if info is None:
                return 0x2019, [], b""
            return 0x2001, [], info
        if op == 0x1009:
            self.phase = "post"
            return self.getobject_code, [], self.obj_data
        raise AssertionError(f"unexpected command {op:#06x}")


class _Buf:
    """pyusb's read() returns an array-like with .tobytes(); emulate that."""

    def __init__(self, raw):
        self.raw = raw

    def tobytes(self):
        return self.raw


class FakeEp:
    def __init__(self, packets):
        self.packets = list(packets)

    def read(self, size, timeout=None):
        if not self.packets:
            raise AssertionError("no more packets")
        return _Buf(self.packets.pop(0))


class FakeTransport:
    def __init__(self, packets):
        self.ep_in = FakeEp(packets)
        self.sent = []

    def cmd(self, code, params):
        self.sent.append((code, tuple(params)))


def frame(typ, code, tid, payload=b""):
    ln = 12 + len(payload)
    return struct.pack("<IHHI", ln, typ, code, tid) + payload


def load_module(path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="t276-stub-")
    print("# T-276 stub test (staged patch; the working tool is untouched)")

    # --- 1. the staged patch: write a patched copy and re-hash the 16 pins ----
    proc = subprocess.run([sys.executable, "-I", STATIC, "--verify-copy", tmp],
                          capture_output=True, text=True)
    out = proc.stdout
    check(proc.returncode == 0, f"static --verify-copy rc {proc.returncode}: {proc.stderr[-300:]}")
    check("17/17 pins" in out, "static --verify-copy reports 17/17 pins")
    check(out.count("PASS") >= 17, "at least 17 PASS lines")
    for line in out.splitlines():
        if line.startswith("FAIL"):
            FAILS.append(f"pin failed: {line}")
    patched = os.path.join(tmp, "sidc-payload.py")
    check(os.path.isfile(patched), "patched copy written")
    if not os.path.isfile(patched):
        print(f"FAIL: {len(FAILS)} failure(s)")
        return 1
    with open(LIVE_TOOL, "rb") as fh:
        live_sha = hashlib.sha256(fh.read()).hexdigest()
    # T-276 apply compat (lead, 2026-12-02): accept the pre-apply T-271 state or
    # the lead-applied T-276 state (the stub drives the probe from its own patched
    # tmp copy either way; this guard only proves the working tool was not
    # half-edited).
    eq(live_sha in (LIVE_SHA, APPLIED_SHA, READER_FIX_SHA, GO_FIX_SHA, GO_FIX2_SHA, GO_FIX3_SHA, GO_FIX3B_SHA, GO_FIX4_SHA, GO_FIX5_SHA, T280_SHA, T283_SHA, T289_SHA, T288_SHA, T289C_SHA, T288R_SHA), True,
       "the working tool is the pre-apply T-271 state or the lead-applied T-276 state")
    mod = load_module(patched, "t276_patched_tool")
    check(hasattr(mod, "go_probe_run") and hasattr(mod, "plan_getobject_probe"),
          "the patched copy carries the new mode")

    # --- 2. the new plan: read-only, no write arm, no 0x1021..0x1026 ---------
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = mod.plan_getobject_probe()
    plan = buf.getvalue()
    eq(rc, 0, "plan rc")
    eq(hashlib.sha256(plan.encode()).hexdigest(), PLAN_SHA,
       "plan hash (recorded; drift guard)")
    check("No window writes" in plan, "plan states no window writes")
    check("op=0x1007" in plan and "op=0x1009" in plan, "plan has 0x1007 and 0x1009")
    check("op=0x1014" in plan and "op=0x1002" in plan, "plan opens/closes the session")
    for bad in (0x1021, 0x1022, 0x1023, 0x1024, 0x1025, 0x1026):
        check(f"op=0x{bad:04X}" not in plan, f"plan never sends 0x{bad:04x}")
    send_offsets = set()
    for line in plan.splitlines():
        if line.startswith("CMD op=0x1027"):
            p1 = int(line.split("p1=0x")[1].split()[0], 16)
            send_offsets.add(p1)
            check(p1 < 0x10000, f"0x1027 Send offset {p1:#x} has no write bit")
    eq(send_offsets, {0x121A, 0x122A, 0x123A, 0x124A, 0x121E},
       "the plan reads only the four blocks and the k0 in-use head")

    # --- 3. happy path: k=1 heads stable, min handle chosen -------------------
    io_ok = FakeIO(good_blocks(), obj_data=b"X" * 0x1234)
    res = mod.go_probe_run(io_ok, emit=lambda *_: None)
    eq(res["verdict"], "K1_STABLE", "happy path verdict")
    eq(res["handle"], 3, "min handle chosen")
    eq(res["getobject"], {"code": 0x2001, "bytes": 0x1234}, "GetObject data discarded")
    eq([c[0] for c in io_ok.cmds], [0x1007, 0x1008, 0x1009],
       "the filtered query, ONE sweep ask (3 is a file), one GetObject")
    eq(io_ok.cmds[0][1], (0x00010001, 0x3800, 0), "GetObjectHandles params (the JPEG-filtered query)")
    eq(io_ok.cmds[1][1], (3,), "the sweep asks the smallest handle first (3 < 5)")
    eq(io_ok.cmds[2][1], (3,), "GetObject params = the chosen handle")
    check(all(off < 0x10000 for off in io_ok.reads), "every 1027 read is a Send")

    # --- 3b. the filtered-empty fallback: the unfiltered list is used --------
    io_f = FakeIO(good_blocks(), jpeg_handles=b"",
                  handles=struct.pack("<IIII", 3, 2, 5, 3))
    res_f = mod.go_probe_run(io_f, emit=lambda *_: None)
    eq(res_f["verdict"], "K1_STABLE", "fallback verdict")
    eq(res_f["handle"], 3, "fallback handle from the unfiltered list (2 is an association)")
    eq([c[0] for c in io_f.cmds], [0x1007, 0x1007, 0x1008, 0x1008, 0x1009],
       "the filtered query, the unfiltered fallback, the sweep (assoc 2 skipped, "
       "3 chosen), one GetObject")

    # --- 3c. no gettable object: every handle is an association -------------
    io_a = FakeIO(good_blocks(),
                  jpeg_handles=struct.pack("<III", 2, 5, 3),
                  objinfo={h: struct.pack("<IHH", 0x00010001, 0x3001, 0)
                           for h in (3, 5)})
    res_a = mod.go_probe_run(io_a, emit=lambda *_: None)
    eq(res_a["verdict"], "INCONCLUSIVE", "all-associations verdict")
    check(any("no non-association" in r for r in res_a["reasons"]),
          "the no-gettable-object reason")
    eq([c[0] for c in io_a.cmds], [0x1007, 0x1008, 0x1008],
       "the full sweep of the filtered list, no GetObject")

    # --- 4. K0_ACTIVITY: a dentry insertion persists ------------------------
    post = good_blocks()
    post[0x121A] = [K0_BASE + 0x2A0, K0_BASE, 0x2A0, 0x78]
    node0 = K0_BASE
    extra = {
        (node0 - REC) & 0xFFFF: [0, 0, 0, 0],
        ((node0 - REC) + 0x80) & 0xFFFF: [0, 0, 0x00000000, 0],
    }
    io_k0 = FakeIO(good_blocks(), post=post, extra=extra, obj_data=b"x")
    res = mod.go_probe_run(io_k0, emit=lambda *_: None)
    eq(res["verdict"], "K0_ACTIVITY", "k0 delta verdict")
    check(res["walk"] is not None and len(res["walk"][0]) == 1, "k0 in-use walk found node0")
    eq(res["walk"][0][0]["ref"], 0, "walked node refcount")
    eq(res["deltas"]["0x121a.free"], True, "k0 free head moved")
    eq(res["deltas"]["0x121a.inuse"], True, "k0 in-use head moved")

    # --- 5. K1_HEADS_MOVED: the net-zero model is falsified ----------------
    post = good_blocks()
    post[0x123A] = [K1_BASE + 0x18, 0, 0x18, 0x3C]
    res = mod.go_probe_run(FakeIO(good_blocks(), post=post), emit=lambda *_: None)
    eq(res["verdict"], "K1_HEADS_MOVED", "k1 head drift verdict")
    check(any("k=1" in r for r in res["reasons"]), "k1 drift reason names k=1")

    # --- 6. baseline mismatch aborts before any GetObject -------------------
    bad = good_blocks()
    bad[0x122A] = [0xDEADBEEF, 0x4005B90C, 0x4005B72C, K1_BASE]
    io_bad = FakeIO(bad)
    res = mod.go_probe_run(io_bad, emit=lambda *_: None)
    eq(res["verdict"], "INCONCLUSIVE", "bad baseline verdict")
    eq(io_bad.cmds, [], "no command is sent after a bad baseline")
    check(any("baseline" in r for r in res["reasons"]), "bad baseline reason")

    # --- 7. GetObjectHandles failure aborts before GetObject ---------------
    io_h = FakeIO(good_blocks(), handles_code=0x2013)
    res = mod.go_probe_run(io_h, emit=lambda *_: None)
    eq(res["verdict"], "INCONCLUSIVE", "handles failure verdict")
    eq([c[0] for c in io_h.cmds], [0x1007, 0x1007], "no 0x1009 after both handles queries fail")

    # --- 8. GetObject failure is recorded, not silently PASS --------------
    io_g = FakeIO(good_blocks(), getobject_code=0x2013)
    res = mod.go_probe_run(io_g, emit=lambda *_: None)
    eq(res["verdict"], "INCONCLUSIVE", "GetObject failure verdict")
    check(any("0x2013" in r for r in res["reasons"]), "GetObject failure reason")

    # --- 9. the data-phase parser (packet framing) -------------------------
    p = FakeTransport([
        frame(2, 0x0000, 7, b"ABCDEFGH"),
        frame(3, 0x2001, 7),
    ])
    code, params, data = mod._go_cmd_data(p, 0x1009, [9])
    eq(code, 0x2001, "data-phase response code")
    eq(data, b"ABCDEFGH", "data-phase bytes collected")
    eq(p.sent, [(0x1009, (9,))], "data-phase command sent once")
    p2 = FakeTransport([frame(1, 0x0000, 1)])
    try:
        mod._go_cmd_data(p2, 0x1009, [9])
        check(False, "unexpected packet type must abort")
    except mod.ProbeAbort:
        check(True, "unexpected packet type aborts")
    p3 = FakeTransport([frame(2, 0x0000, 1, b"Z" * 8), frame(2, 0x0000, 1, b"Z" * 8)])
    try:
        mod._go_cmd_data(p3, 0x1009, [9], byte_cap=4)
        check(False, "data cap must abort")
    except mod.ProbeAbort:
        check(True, "data cap aborts")

    # --- 10. every plan 0x1027 line is a Send (no write arm) ---------------
    for line in plan.splitlines():
        if line.startswith("CMD op=0x1027"):
            p1 = int(line.split("p1=0x")[1].split()[0], 16)
            check((p1 >> 16) == 0, "no 0x1027 write arm (bit 16 clear)")

    # --- 11. the live tool, if the lead has applied the patch --------------
    proc = subprocess.run([sys.executable, "-I", LIVE_TOOL, "--getobject-probe"],
                          capture_output=True, text=True)
    if proc.returncode == 0:
        eq(hashlib.sha256(proc.stdout.encode()).hexdigest(), PLAN_SHA,
           "live tool plan hash")
        print("# note: the live tool carries the amendment; plan hash matches")
    else:
        print("# note: the live tool is unpatched (staged diff); pin identity was "
              "proved on the patched copy")

    print()
    if FAILS:
        print(f"FAIL: {len(FAILS)} of {CHECKS} checks failed")
        for f in FAILS:
            print(f"  - {f}")
        return 1
    print(f"PASS: {CHECKS} checks, 0 FAIL")
    return 0


if __name__ == "__main__":
    sys.exit(main())
