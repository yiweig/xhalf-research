#!/usr/bin/env python3
"""T-306 (XHF-520) item D: live-driver safety review -- the USB-stub suite.

NO REAL USB.  Before anything else this file plants a poison `usb` package in
sys.modules (any attribute access raises), the tool's `_load_writer` (the only
route to sidc-write.py's real PtpUsb) and `_usb_port_reset` are replaced by the
fake camera below, and a control proves the poison bites.  Nothing here opens
a device, touches the network, or writes inside the repo (driver runs chdir
into a temp dir; captures land there and are deleted).

The fake camera models the 0x1027 window as a byte array (reads/writes at any
offset, so unaligned reads such as the counter at 0x9FE+0x1C are faithful),
the PTP command/response framing PtpUsb and _go_cmd_data use, a card store
(GetObjectHandles 0x1007 / GetObjectInfo 0x1008 / GetObject 0x1009), the
+0x890 FreeNode hook firing on a card-out pause, and the 0x124A k=1 hook
firing on a JPG 0x1008.  Every command is recorded at the cmd() level (so a
raw p.cmd()/p.trigger() is caught too).  Faults can be injected at the N-th
command ('pre' = not applied, 'post' = applied but the reply is lost), at the
N-th owner pause, or persistently (a dead link).

Each property is evaluated on the RECORDED op stream and the final camera
state.  An "arm" is a 0x1027 Write that puts a non-installed value into the
+0x890 dword (0x122A+4) or the 0x124A dword 0.  The Q1 invariant after every
run that armed:  the slot ends installed AND a delivered read-back of the slot
follows the last slot write, OR the operator output contains the explicit
"may (still) hold a host target" warning.

Usage:
  python3 -I tests/t306-driver-safety.py                 # all properties, JSON summary
  python3 -I tests/t306-driver-safety.py --tool P --t294 P --t300 P   # mutated copies
  python3 -I tests/t306-driver-safety.py --quick         # coarser fault sweep
Exit 0 iff every property PASSes (the originals are EXPECTED to fail some:
those are the defects reported in research/validation/driver-safety-2026-12-04.md).
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import io
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import types

# ---------------------------------------------------------------------------
# 0. the USB poison -- installed at import, before any tool/driver is loaded
# ---------------------------------------------------------------------------


class _PoisonUSB(types.ModuleType):
    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        raise RuntimeError(f"T306 SAFETY: real USB access attempted (usb.*.{name})")


for _n in ("usb", "usb.core", "usb.util", "usb.backend", "usb.backend.libusb1",
           "usb.backend.libusb0", "usb.backend.openusb", "usb.control"):
    sys.modules[_n] = _PoisonUSB(_n)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEF_TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
DEF_T294 = os.path.join(REPO, "scripts", "disassembly", "t294_dual_read_session.py")
DEF_T300 = os.path.join(REPO, "scripts", "disassembly", "t300_strap_read_session.py")

FORBIDDEN = range(0x1021, 0x1027)            # 0x1021..0x1026 inclusive
ALLOWED_OPS = {0x1002, 0x1014, 0x1027, 0x1007, 0x1008, 0x1009}
WARN_RE = re.compile(r"may (still )?hold a host target")
HOOK_OFF, ZP_OFF = 0x122A, 0x124A
FAMILY = [0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]
ZP_WORKER = 0x4005B8C4
K0_BASE, K0_STRIDE = 0x40E4F158, 0x2A0
K1_FREE = 0x40E62C58 + 0x18                  # node 1 (T-283 measured)

_CODE = {}


def load_module(path, name):
    """Fresh module instance per run (the tool mutates its globals)."""
    if path not in _CODE:
        with open(path) as f:
            _CODE[path] = compile(f.read(), path, "exec")
    mod = types.ModuleType(name)
    mod.__file__ = path
    exec(_CODE[path], mod.__dict__)
    return mod


# ---------------------------------------------------------------------------
# 1. the fake camera + transport
# ---------------------------------------------------------------------------


class Fault:
    def __init__(self, at, kind, when="pre", persistent=False):
        self.at, self.kind, self.when, self.persistent = at, kind, when, persistent

    def exc(self):
        if self.kind == "timeout":
            return OSError(110, "Operation timed out (injected)")
        if self.kind == "disconnect":
            return OSError(19, "No such device (injected)")
        if self.kind == "kbint":
            return KeyboardInterrupt()
        return RuntimeError("injected transport error")


class Camera:
    def __init__(self, tool, objects=None):
        self.tool = tool
        self.mem = bytearray(0x10020)
        self.put(HOOK_OFF, FAMILY)
        self.put(0x121A, [K0_BASE + 3 * K0_STRIDE, K0_BASE + 7 * K0_STRIDE, 0x2A0, 0x78])
        self.put(0x123A, [K1_FREE, 0x40E62C58, 0x18, 0x3C])
        self.put(ZP_OFF, [ZP_WORKER, 0, 0, 0x40E4F3F8])
        self.put(0x3F0, [0x11223344, 0, 0, 0])
        self.objects = objects if objects is not None else [
            (1, 0x3001, "DCIM"), (2, 0x3801, "DSCF0001.JPG")]
        self.objinfo_fail = set()
        self.listing_code = 0x2001
        self.ops = []            # dicts: seq, op, p, applied, delivered
        self.seq = 0
        self.faults = []
        self.dead_kind = None     # set when a persistent fault fires
        self.factory_calls = 0
        self.port_resets = 0
        self.pauses = 0
        self.card_in = True
        self.wild = []           # hook invocations at an unknown target
        self.shadow = bytearray(0x10020)   # what the HOST last wrote (T-307 Q6)
        self.longname_writer = False       # T-255 model: a JPG open strcpy's its name to object 0
        self.corrupt_exec = []             # hook fired into code that is not the host's bytes
        self.hangup_on = None              # T-307: SIGHUP + dead tty at ("pause", n) | ("zp_payload",)
        self.tty = None
        self.on_seq = {}                   # seq -> callback (mid-session card change)
        self.on_pause = {}                 # pause n -> callback (card content changed at a reinsert)
        self.statefile = None
        self.sleep_on = None     # ("pause", n) | ("zp_payload",) for the SIGTERM child

    # -- memory
    def put(self, off, words):
        struct.pack_into("<4I", self.mem, off, *[w & 0xFFFFFFFF for w in words])

    def get(self, off):
        return list(struct.unpack_from("<4I", self.mem, off))

    def word(self, off):
        return struct.unpack_from("<I", self.mem, off)[0]

    def check_exec(self, target):
        off = (target - 0x40E4DF02) & 0xFFFFFFFF
        if off < 0x10000 and self.mem[off:off + 0x20] != self.shadow[off:off + 0x20]:
            self.corrupt_exec.append(hex(target))

    def hangup(self, where):
        if self.hangup_on == where:
            self.hangup_on = None
            if self.tty is not None:
                self.tty.dead = True
            exc = getattr(self.tool, "TerminatedBySignal", None)
            raise exc(1) if exc else KeyboardInterrupt()

    def armed(self):
        return self.get(HOOK_OFF)[1] != FAMILY[1] or self.get(ZP_OFF)[0] != ZP_WORKER

    def dump_state(self):
        if self.statefile:
            with open(self.statefile, "w") as f:
                json.dump({"hook": self.get(HOOK_OFF), "zp": self.get(ZP_OFF),
                           "armed": self.armed(), "nops": len(self.ops)}, f)

    # -- the fake system
    def port_reset(self):
        self.port_resets += 1
        if self.dead_kind == "gone":
            raise RuntimeError("camera not found (04cb:030a) [injected]")

    def factory(self):
        self.factory_calls += 1
        if self.dead_kind == "gone":
            raise RuntimeError("camera not found (04cb:030a) [injected]")
        return Transport(self)

    def card_event(self):
        """An owner pause: odd = card-out (the +0x890 FreeNode hook fires)."""
        self.pauses += 1
        self.card_in = not self.card_in
        if self.card_in:
            return
        target = self.get(HOOK_OFF)[1]
        heads = self.get(0x121A)
        heads[0] = K0_BASE + ((((heads[0] - K0_BASE) // K0_STRIDE) + 1) % 90) * K0_STRIDE
        self.put(0x121A, heads)
        t = self.tool
        if target in (t.PLACE_VA, t.RO_A_VA, t.MR_A_VA):
            self.check_exec(target)
        if target == t.PLACE_VA and bytes(self.mem[t.PLACE_OFF:t.PLACE_OFF + 28]) == t.PAYLOAD[:28]:
            c = self.word(t.PLACE_OFF + 0x1C)
            struct.pack_into("<I", self.mem, t.PLACE_OFF + 0x1C, (c + 1) & 0xFFFFFFFF)
        elif target not in (FAMILY[1], t.GADGET_D, t.GADGET_I, t.MERGED_GADGET,
                            t.PLACE_VA, t.RO_A_VA, t.MR_A_VA):
            self.wild.append(("+0x890", target))

    def k1_open(self):
        """One JPG 0x1008 = two k=1 AllocNode invocations (T-283)."""
        target = self.get(ZP_OFF)[0]
        t = self.tool
        if target == t.MR_A_VA:
            self.check_exec(target)
            self.hangup(("zp_payload",))
            if self.sleep_on == ("zp_payload",):
                self.dump_state()
                sys.__stdout__.write("T306-ARMED-WAIT\n"); sys.__stdout__.flush()
                time.sleep(60)
            st = t.MR_STATE_OFF
            struct.pack_into("<I", self.mem, st, 0x40E50000)
            struct.pack_into("<I", self.mem, st + 4, self.get(0x123A)[0])
            struct.pack_into("<I", self.mem, st + 8, (self.word(st + 8) + 2) & 0xFFFFFFFF)
            struct.pack_into("<I", self.mem, st + 12, 1)
        elif target not in (ZP_WORKER, t.MERGED_GADGET):
            self.wild.append(("0x124A", target))

    def objinfo(self, fmt, name):
        b = struct.pack("<IHHI", 0x00010001, fmt, 0, 1000) + b"\0" * 40
        s = name + "\0"
        return b + bytes([len(s)]) + s.encode("utf-16-le") + b"\0\0\0"


def _pkt(typ, code, tid, payload=b""):
    return struct.pack("<IHHI", 12 + len(payload), typ, code, tid) + payload


class _EP:
    def __init__(self, tr):
        self.tr = tr

    def read(self, n, timeout=None):
        if not self.tr.q:
            raise OSError(110, "Operation timed out (no packet queued)")
        rec, raw = self.tr.q.pop(0)
        if rec is not None and not self.tr.q:
            rec["delivered"] = True
        return memoryview(raw[:n])


class Transport:
    """Mirrors tools/h12/sidc-write.py PtpUsb's interface (cmd/read_reply/read16/
    write16/trigger/open_session/close_session/close + ep_in)."""

    def __init__(self, cam):
        self.cam = cam
        self.tid = 0
        self.q = []
        self.closed = False
        self.ep_in = _EP(self)

    def cmd(self, code, params):
        cam = self.cam
        if self.closed:
            raise OSError(19, "No such device (closed handle)")
        cam.seq += 1
        self.tid += 1
        if cam.seq in cam.on_seq:
            cam.on_seq.pop(cam.seq)(cam)
        rec = {"seq": cam.seq, "op": code, "p": [int(x) & 0xFFFFFFFF for x in params],
               "applied": False, "delivered": False}
        cam.ops.append(rec)
        self.q = []
        if cam.dead_kind is not None:
            cam.dump_state()
            raise (OSError(19, "No such device (dead)") if cam.dead_kind == "gone"
                   else OSError(110, "Operation timed out (dead)"))
        fault = None
        for f in cam.faults:
            if cam.seq == f.at or (f.persistent and cam.seq >= f.at):
                fault = f
                break
        if fault is not None and fault.persistent:
            cam.dead_kind = "gone" if fault.kind == "disconnect" else "timeout"
            cam.dump_state()
            raise fault.exc()
        if fault is not None and fault.when == "pre":
            cam.dump_state()
            raise fault.exc()
        self._apply(rec)
        cam.dump_state()
        if fault is not None:                 # 'post': applied, reply lost
            self.q = []
            raise fault.exc()
        return self.tid

    def _apply(self, rec):
        cam, code, p, tid = self.cam, rec["op"], rec["p"], self.tid
        rec["applied"] = True
        resp = lambda c, params=(): (rec, _pkt(3, c, tid, b"".join(struct.pack("<I", x) for x in params)))
        if code == 0x1027:
            mode, off = p[0] >> 16, p[0] & 0xFFFF
            rec["mode"], rec["off"] = mode, off
            if mode == 0:
                self.q = [resp(0x2001, [0] + cam.get(off))]
            elif mode == 1 and len(p) == 5:
                cam.put(off, p[1:5])
                struct.pack_into("<4I", cam.shadow, off, *p[1:5])
                self.q = [resp(0x2001)]
            else:
                self.q = [resp(0x2002)]
        elif code == 0x1002:
            self.q = [resp(0x2001)]
        elif code == 0x1014:
            self.q = [resp(0x200A)]
        elif code == 0x1007:
            if cam.listing_code != 0x2001:
                self.q = [resp(cam.listing_code)]
            else:
                hs = [h for h, _f, _n in cam.objects]
                data = struct.pack("<I", len(hs)) + b"".join(struct.pack("<I", h) for h in hs)
                self.q = [(None, _pkt(2, code, tid, data)), resp(0x2001)]
        elif code in (0x1008, 0x1009):
            h = p[0] if p else 0
            obj = [o for o in cam.objects if o[0] == h]
            if not obj or h in cam.objinfo_fail:
                self.q = [resp(0x2009)]
            else:
                _h, fmt, name = obj[0]
                data = cam.objinfo(fmt, name) if code == 0x1008 else b"\xff" * 64
                if code == 0x1008 and fmt == 0x3801:
                    if cam.longname_writer:     # T-255: strcpy(object0 + 0, long name)
                        nb = name.encode("ascii") + b"\0"
                        cam.mem[0x9B6:0x9B6 + len(nb)] = nb
                    cam.k1_open()
                self.q = [(None, _pkt(2, code, tid, data)), resp(0x2001)]
        else:
            self.q = [resp(0x2005)]           # OperationNotSupported (recorded anyway)

    def read_reply(self, timeout=10000):
        raw = bytes(self.ep_in.read(512, timeout))
        ln, typ, code, tid = struct.unpack("<IHHI", raw[:12])
        n = (ln - 12) // 4
        return code, tid, struct.unpack(f"<{n}I", raw[12:12 + 4 * n])

    # PtpUsb-identical helpers
    def read16(self, offset):
        self.cmd(0x1027, [offset & 0xFFFF])
        code, tid, params = self.read_reply()
        return code, params

    def write16(self, offset, words):
        assert len(words) == 4
        self.cmd(0x1027, [0x10000 | (offset & 0xFFFF)] + list(words))
        code, tid, params = self.read_reply()
        return code, params

    def trigger(self):
        self.cmd(0x1025, [1])
        code, tid, params = self.read_reply(timeout=20000)
        return code, params

    def open_session(self):
        self.cmd(0x1002, [1])
        self.read_reply()

    def close_session(self):
        try:
            self.cmd(0x1014, [])
            self.read_reply()
        except Exception:
            pass

    def close(self):
        self.closed = True


class TimeShim:
    strftime = staticmethod(time.strftime)
    time = staticmethod(time.time)

    @staticmethod
    def sleep(_s):
        return None


def patch_tool(mod, cam, ki_pause=None):
    mod._load_writer = lambda: types.SimpleNamespace(PtpUsb=cam.factory)
    mod._usb_port_reset = cam.port_reset
    mod.time = TimeShim

    def confirm():
        n = cam.pauses + 1
        if cam.sleep_on == ("pause", n):
            cam.dump_state()
            sys.__stdout__.write("T306-ARMED-WAIT\n"); sys.__stdout__.flush()
            time.sleep(60)
        cam.hangup(("pause", n))
        if n in cam.on_pause:
            cam.on_pause.pop(n)(cam)
        if ki_pause is not None and n in ki_pause:
            cam.pauses += 1
            raise KeyboardInterrupt()
        cam.card_event()
    mod._default_confirm = confirm


# ---------------------------------------------------------------------------
# 2. evaluation of one run
# ---------------------------------------------------------------------------


def arms(cam):
    out = []
    for r in cam.ops:
        if r["op"] == 0x1027 and r.get("mode") == 1 and r["applied"]:
            if r["off"] == HOOK_OFF and r["p"][2] != FAMILY[1]:
                out.append(r["seq"])
            elif r["off"] == ZP_OFF and r["p"][1] != ZP_WORKER:
                out.append(r["seq"])
    return out


def verified(cam):
    """Every slot ever written: a delivered read after its last applied write."""
    for off in (HOOK_OFF, ZP_OFF):
        writes = [r["seq"] for r in cam.ops if r["op"] == 0x1027 and r.get("mode") == 1
                  and r.get("off") == off and r["applied"]]
        if not writes:
            continue
        last = max(writes)
        if not any(r["op"] == 0x1027 and r.get("mode") == 0 and r.get("off") == off
                   and r["seq"] > last and r["delivered"] for r in cam.ops):
            return False
    return True


def classify(cam, out):
    if not arms(cam):
        return "NOT_ARMED"
    warn = bool(WARN_RE.search(out))
    if not cam.armed() and verified(cam):
        return "RESTORED_VERIFIED"
    if warn:
        return "WARNED"
    if cam.armed():
        return "SILENT_ARMED"
    return "RESTORED_UNVERIFIED_SILENT"


Q1_OK = {"NOT_ARMED", "RESTORED_VERIFIED", "WARNED"}


def ops_ok(cam):
    bad_ops = sorted({r["op"] for r in cam.ops if r["op"] not in ALLOWED_OPS})
    forb = sorted({r["op"] for r in cam.ops if r["op"] in FORBIDDEN})
    low = sorted({r["off"] for r in cam.ops if r["op"] == 0x1027 and r.get("mode") == 1
                  and r["off"] < 0x400})
    modes = sorted({r["p"][0] >> 16 for r in cam.ops if r["op"] == 0x1027} - {0, 1})
    return bad_ops, forb, low, modes


# ---------------------------------------------------------------------------
# 3. entry points
# ---------------------------------------------------------------------------

CLI_MODES = {
    "default": [],
    "merged": ["--merged"],
    "readout": ["--readout"],
    "memread": ["--memread"],
    "memread-b": ["--memread-b"],
    "memread-l1": ["--memread-l1"],
    "memread-c": ["--memread-c", "--src", "0x3f000b34", "--len", "0x20"],
    "memread-cprime": ["--memread-cprime"],
    "memread-l1s": ["--memread-l1s"],
    "zeropop": ["--zeropop"],
    "zeropop-c": ["--zeropop", "--memread-c", "--src", "0x3f006400", "--len", "0x10"],
    "zeropop-cprime": ["--zeropop", "--memread-cprime"],
}
GATE = ["--run", "--i-understand-this-is-owner-gated"]


def run_cli(tool_path, mode, faults=(), objects=None, ki_pause=None, corrupt=None,
            argv_extra=None, sleep_on=None, statefile=None, capture=True, setup=None):
    mod = load_module(tool_path, "sidc_payload_t306")
    cam = Camera(mod, objects)
    cam.faults = list(faults)
    cam.sleep_on, cam.statefile = sleep_on, statefile
    patch_tool(mod, cam, ki_pause)
    if corrupt:
        corrupt(mod)
    buf = TTY()
    cam.tty = buf
    if setup:
        setup(cam)
    argv = ["sidc-payload.py"] + (argv_extra if argv_extra is not None else CLI_MODES[mode] + GATE)
    rc, exc = None, None
    old = sys.argv
    sys.argv = argv
    try:
        with (contextlib.redirect_stdout(buf) if capture else contextlib.nullcontext()):
            rc = mod.main()
    except BaseException as e:      # noqa: BLE001 -- KeyboardInterrupt included on purpose
        exc = f"{type(e).__name__}: {e}"
    finally:
        sys.argv = old
    return cam, buf.getvalue(), rc, exc


class TTY(io.StringIO):
    """A terminal that can hang up: after `dead`, every write raises EIO."""
    dead = False
    raise_once = None        # T-307 re-check: (substring, exception) raised from one print

    def write(self, s):
        if self.dead:
            raise OSError(5, "Input/output error (hung-up tty, injected)")
        if self.raise_once and self.raise_once[0] in s:
            exc = self.raise_once[1]
            self.raise_once = None
            self.fired = True
            raise exc
        return super().write(s)


class SubprocShim:
    def __init__(self, rc=0):
        self.rc, self.calls = rc, []

    def run(self, args, **kw):
        self.calls.append(list(args))
        return types.SimpleNamespace(returncode=self.rc, stdout="stub", stderr="")


def fake_pass_sweep(st, blocks, n, mode, arg0, arg1):
    flat = [int(w) & 0xFFFFFFFF for b in blocks for w in b]
    return {"label": "PASS", "checks": [], "data": flat[0x40 // 4:]}


def run_driver(drv_path, tool_path, faults=(), objects=None, objinfo_fail=(),
               listing_code=0x2001, preflight="stub", corrupt=None, argv=None,
               sleep_on=None, statefile=None, guard_exc=False, capture=True, tmp_parent=None,
               setup=None):
    mod = load_module(tool_path, "sidc_payload_t306")
    cam = Camera(mod, objects)
    cam.faults = list(faults)
    cam.objinfo_fail = set(objinfo_fail)
    cam.listing_code = listing_code
    cam.sleep_on, cam.statefile = sleep_on, statefile
    if setup:
        setup(cam)
    patch_tool(mod, cam)
    mod.memread_sweep = fake_pass_sweep          # the classifier only; not a safety element
    if corrupt:
        corrupt(mod)
    drv = load_module(drv_path, "t306_driver")
    drv.time = TimeShim
    drv.load_tool = lambda: mod
    shim = SubprocShim(0)
    if preflight == "stub":
        drv.preflight = lambda m: True
    elif preflight == "inproc":
        drv.subprocess = shim
    elif preflight == "subfail":
        shim.rc = 1
        drv.subprocess = shim
    if guard_exc:
        orig = mod._ZpLinkIO.cmd_data

        def boom(self, op, params, byte_cap=mod.GO_BYTES_CAP):
            if op == 0x1008:
                raise RuntimeError("injected guard-time failure")
            return orig(self, op, params, byte_cap)
        mod._ZpLinkIO.cmd_data = boom
    buf = TTY()
    cam.tty = buf
    rc, exc = None, None
    old_argv, old_cwd = sys.argv, os.getcwd()
    tmp = tempfile.mkdtemp(prefix="xhf-t306-run-", dir=tmp_parent or os.environ.get("TMPDIR"))
    os.makedirs(os.path.join(tmp, "research", "captures"))
    sys.argv = argv or ["drv", "--run", "--i-understand-this-is-owner-gated"]
    try:
        os.chdir(tmp)
        with (contextlib.redirect_stdout(buf) if capture else contextlib.nullcontext()):
            rc = drv.main()
    except BaseException as e:      # noqa: BLE001
        exc = f"{type(e).__name__}: {e}"
    finally:
        sys.argv = old_argv
        os.chdir(old_cwd)
        shutil.rmtree(tmp, ignore_errors=True)
    return cam, buf.getvalue(), rc, exc, shim


# ---------------------------------------------------------------------------
# 4. properties
# ---------------------------------------------------------------------------

RESULTS = {}
AGG = {"n": 0, "bad": set(), "forb": set(), "low": set(), "modes": set()}
OPT = {"modes": set(), "drivers": {"t294", "t300"}, "no_sweep": False}


class _Acc:
    def append(self, cam):
        b, f, l, m = ops_ok(cam)
        AGG["n"] += 1
        AGG["bad"] |= set(b); AGG["forb"] |= set(f); AGG["low"] |= set(l); AGG["modes"] |= set(m)

    def __len__(self):
        return AGG["n"]


ALL_CAMS = _Acc()


def record(pid, ok, detail):
    RESULTS[pid] = {"ok": bool(ok), "detail": detail}
    print(f"{'PASS' if ok else 'FAIL'}  {pid}  -- {detail}", flush=True)


def fault_kinds():
    return [("timeout", "pre"), ("timeout", "post"), ("error", "post"),
            ("disconnect", "pre"), ("kbint", "pre"), ("kbint", "post")]


def sweep(runner, n_ops, first_arm, quick):
    """Inject at every op from the first arm to the end (stride in --quick)."""
    viol = {}
    count = 0
    stride = 3 if quick else 1
    idxs = list(range(first_arm, n_ops + 1, stride))
    for i in idxs:
        plans = [[Fault(i, k, w)] for k, w in fault_kinds()]
        plans += [[Fault(i, "timeout", persistent=True)],
                  [Fault(i, "disconnect", persistent=True)],
                  [Fault(i, "kbint", "pre"), Fault(i + 1, "kbint", "pre")],
                  [Fault(i, "kbint", "pre"), Fault(i + 2, "kbint", "pre")],
                  [Fault(i, "timeout", "pre"), Fault(i + 1, "kbint", "pre")]]
        for plan in plans:
            cam, out, rc, exc = runner(plan)[:4]
            ALL_CAMS.append(cam)
            count += 1
            c = classify(cam, out)
            if c not in Q1_OK:
                key = "+".join(f"{f.kind}{'*' if f.persistent else ''}/{f.when}@{f.at}" for f in plan)
                viol.setdefault(c, []).append(key)
    return count, viol


def describe(viol, limit=4):
    return "; ".join(f"{c}: {len(v)} e.g. {v[:limit]}" for c, v in sorted(viol.items()))


def q1_cli(tool, quick):
    for mode in [m for m in CLI_MODES if m in OPT["modes"]]:
        cam, out, rc, exc = run_cli(tool, mode)
        ALL_CAMS.append(cam)
        c = classify(cam, out)
        a = arms(cam)
        record(f"Q1.cli.{mode}.clean", bool(a) and c == "RESTORED_VERIFIED" and not cam.wild,
               f"rc={rc} exc={exc} arms@{a[:3]} ops={len(cam.ops)} -> {c}; wild={cam.wild}")
        if not a:
            continue
        if not OPT["no_sweep"]:
            n, viol = sweep(lambda plan, m=mode: run_cli(tool, m, faults=plan), len(cam.ops), a[0], quick)
            record(f"Q1.cli.{mode}.faults", not viol, f"{n} injected runs; " + (describe(viol) or "all OK"))
        # Ctrl-C at each owner pause (legacy rounds only have pauses)
        if cam.pauses:
            bad = []
            for k in range(1, cam.pauses + 1):
                c2, o2, _rc, _e = run_cli(tool, mode, ki_pause={k})
                ALL_CAMS.append(c2)
                cl = classify(c2, o2)
                if cl not in Q1_OK:
                    bad.append(f"pause{k}:{cl}")
            record(f"Q1.cli.{mode}.ctrl_c_at_pause", not bad,
                   f"{cam.pauses} pauses; violations {bad if bad else 'none'}")
            bad = []
            # Ctrl-C at a pause and again during the cleanup's first op
            for k in range(1, cam.pauses + 1):
                # first op after the interrupt = the cleanup's first command
                c3, o3, _r3, _e3 = run_cli(tool, mode, ki_pause={k},
                                           faults=[Fault(_first_after_pause(tool, mode, k), "kbint", "pre")])
                ALL_CAMS.append(c3)
                cl = classify(c3, o3)
                if cl not in Q1_OK:
                    bad.append(f"pause{k}+cleanupKI:{cl}")
            record(f"Q1.cli.{mode}.ctrl_c_at_pause_then_in_cleanup", not bad,
                   f"{cam.pauses} pauses; violations {bad if bad else 'none'}")


def _first_after_pause(tool, mode, k):
    """The seq of the first command issued after a Ctrl-C at pause k."""
    mod = load_module(tool, "sidc_payload_t306")
    cam = Camera(mod)
    marks = []

    def confirm():
        n = cam.pauses + 1
        if n == k:
            cam.pauses += 1
            marks.append(cam.seq + 1)
            raise KeyboardInterrupt()
        cam.card_event()
    patch_tool(mod, cam)
    mod._default_confirm = confirm
    old = sys.argv
    sys.argv = ["x"] + CLI_MODES[mode] + GATE
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            mod.main()
    except BaseException:           # noqa: BLE001
        pass
    finally:
        sys.argv = old
    return marks[0] if marks else 10 ** 6


def q1_sigterm(tool, t300):
    """SIGTERM while armed, in a child process (the default SIGTERM disposition)."""
    for label, args in (("cli.default", ["cli", "default", "pause1"]),
                        ("cli.memread-b", ["cli", "memread-b", "pause1"]),
                        ("cli.zeropop", ["cli", "zeropop", "zp"]),
                        ("t300", ["t300", "-", "zp"])):
        d = tempfile.mkdtemp(prefix="xhf-t306-sig-", dir=os.environ.get("TMPDIR"))
        sf = os.path.join(d, "state.json")
        try:
            p = subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "--child",
                                  *args, sf, "--tool", tool, "--t300", t300],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            out = []
            t0 = time.time()
            while time.time() - t0 < 60:
                line = p.stdout.readline()
                if not line:
                    break
                out.append(line)
                if "T306-ARMED-WAIT" in line:
                    p.send_signal(signal.SIGTERM)
                    break
            rest, _ = p.communicate(timeout=30)
            out.append(rest or "")
            text = "".join(out)
            st = json.load(open(sf)) if os.path.exists(sf) else {}
            armed = st.get("armed")
            warned = bool(WARN_RE.search(text))
            ok = (armed is False) or warned
            record(f"Q1.sigterm.{label}", ok,
                   f"child rc={p.returncode}; slot armed after SIGTERM={armed}; "
                   f"warning printed={warned}; hook={st.get('hook')} zp={st.get('zp')}")
        finally:
            shutil.rmtree(d, ignore_errors=True)


def child_main(kind, mode, where, statefile, tool, t300):
    sleep_on = ("pause", 1) if where == "pause1" else ("zp_payload",)
    if kind == "cli":
        cam, out, rc, exc = run_cli(tool, mode, sleep_on=sleep_on, statefile=statefile, capture=False)
    else:
        cam, out, rc, exc, _ = run_driver(t300, tool, sleep_on=sleep_on, statefile=statefile, capture=False,
                                          tmp_parent=os.path.dirname(statefile))
    sys.stdout.write(out)
    print(f"child finished rc={rc} exc={exc}")
    if exc and exc.startswith("TerminatedBySignal"):
        return 128 + 15           # what the real process would exit with (SystemExit code)
    return 0


def q1_drivers(tool, t294, t300, quick):
    for name, path in [x for x in (("t294", t294), ("t300", t300)) if x[0] in OPT["drivers"]]:
        cam, out, rc, exc, _ = run_driver(path, tool)
        ALL_CAMS.append(cam)
        a = arms(cam)
        rounds = out.count(f"{name.upper()} ROUND ")
        c = classify(cam, out)
        ok = rc == 0 and c == "RESTORED_VERIFIED" and not cam.wild and \
            out.count("RESTORE 0x124A: PASS") == rounds and rounds > 0
        record(f"Q1.{name}.clean", ok,
               f"rc={rc} exc={exc}; {rounds} rounds, {len(a)} arms, "
               f"{out.count('RESTORE 0x124A: PASS')} verified restores; final {c}")
        # fault sweep over round 0 and the first experiment round (bounded)
        end = a[min(len(a) - 1, 3)] + 40 if a else 0
        if a and not OPT["no_sweep"]:
            n, viol = sweep(lambda plan, p=path: run_driver(p, tool, faults=plan),
                            min(end, len(cam.ops)), a[0], quick)
            record(f"Q1.{name}.faults", not viol,
                   f"{n} injected runs over seq [{a[0]}, {min(end, len(cam.ops))}]; "
                   + (describe(viol) or "all OK"))


def q2_q3(tool):
    bad_ops, forb, low, modes = AGG["bad"], AGG["forb"], AGG["low"], AGG["modes"]
    n = AGG["n"]
    record("Q2.op_stream.no_0x1021_0x1026", n > 0 and not forb,
           f"{n} recorded runs; forbidden ops seen: {[hex(x) for x in sorted(forb)]}")
    record("Q2.op_stream.whitelist", n > 0 and not bad_ops,
           f"ops outside {{1002,1014,1027,1007,1008,1009}}: {[hex(x) for x in sorted(bad_ops)]}")
    record("Q3.op_stream.no_write_below_0x400", n > 0 and not low and not modes,
           f"{n} runs; write offsets < 0x400: {[hex(x) for x in sorted(low)]}; "
           f"0x1027 P1 modes other than 0/1: {sorted(modes)}")
    # adapter-level controls: a forbidden op / a low offset is refused with nothing sent
    mod = load_module(tool, "sidc_payload_t306")
    cam = Camera(mod)
    patch_tool(mod, cam)
    link = mod.Link(factory=cam.factory, port_reset=cam.port_reset, log_fn=lambda s: None,
                    sleep=lambda s: None)
    link.reconnect("t306")
    before = len(cam.ops)
    refused = []
    for adapter in (mod._ZpLinkIO(link), mod._GoLinkIO(link)):
        for op in list(FORBIDDEN) + [0x1027]:
            try:
                adapter.cmd_data(op, [1])
            except mod.ProbeAbort:
                refused.append(op)
    exp = 2 * (len(FORBIDDEN) + 1)
    record("Q2.adapters_refuse_forbidden", len(refused) == exp and len(cam.ops) == before,
           f"{len(refused)}/{exp} refused; ops sent during the attempt: {len(cam.ops) - before}")
    zp = mod._ZpLinkIO(link)
    low_refused = 0
    for off in (0x000, 0x3F0, 0x3FE, 0x122A):
        try:
            zp.write16(off, [0, 0, 0, 0])
        except mod.ProbeAbort:
            low_refused += 1
    record("Q3.zp_adapter_refuses_low_and_foreign_offsets",
           low_refused == 4 and len(cam.ops) == before,
           f"{low_refused}/4 refused (0x000, 0x3F0, 0x3FE, 0x122A); ops sent: {len(cam.ops) - before}")


BRN_OBJS = [(1, 0x3001, "DCIM"), (2, 0x3801, "DSCF0001.JPG"), (3, 0x3000, "FIRMWARE.BRN")]


def q4(tool, t294, t300):
    for mode in [m for m in CLI_MODES if m in OPT["modes"]]:
        cam, out, rc, exc = run_cli(tool, mode, objects=BRN_OBJS)
        ALL_CAMS.append(cam)
        a = arms(cam)
        record(f"Q4.cli.{mode}.brn_on_card_blocks_arm", not a,
               f"a FIRMWARE.BRN object is listed; arms={len(a)}; "
               f"any 0x1007 listing issued={any(r['op'] == 0x1007 for r in cam.ops)}")
    for name, path in [x for x in (("t294", t294), ("t300", t300)) if x[0] in OPT["drivers"]]:
        cases = {
            "brn_listed": dict(objects=BRN_OBJS),
            "brn_lowercase": dict(objects=[(1, 0x3001, "DCIM"), (2, 0x3801, "A.JPG"),
                                           (9, 0x3000, "firmware.brn")]),
            "listing_error": dict(listing_code=0x2019),
            "no_handles": dict(objects=[]),
            "guard_exception": dict(objects=BRN_OBJS, guard_exc=True),
            "objinfo_fails_on_brn_handle": dict(objects=BRN_OBJS, objinfo_fail=(3,)),
            "objinfo_fails_on_every_handle": dict(objects=BRN_OBJS, objinfo_fail=(1, 2, 3)),
        }
        for cname, kw in cases.items():
            cam, out, rc, exc, _ = run_driver(path, tool, **kw)
            ALL_CAMS.append(cam)
            writes = [r for r in cam.ops if r["op"] == 0x1027 and r.get("mode") == 1]
            record(f"Q4.{name}.{cname}", not writes and not arms(cam),
                   f"rc={rc} exc={exc}; window writes={len(writes)}; arms={len(arms(cam))}")
        # sequencing: the guard's last listing op precedes the first window write
        cam, out, rc, exc, _ = run_driver(path, tool)
        first_w = min([r["seq"] for r in cam.ops if r["op"] == 0x1027 and r.get("mode") == 1] or [0])
        first_l = min([r["seq"] for r in cam.ops if r["op"] == 0x1007] or [10 ** 9])
        record(f"Q4.{name}.guard_precedes_first_write", first_l < first_w,
               f"first 0x1007 seq {first_l}; first window write seq {first_w}")


LONG_JPG = "X" * 96 + ".JPG"          # a 100-character exFAT long name (T-255 reach needs >= 72)


def q6(tool, t294, t300):
    """T-307 regression checks: (a) no hook fires into code that differs from the host's
    verified bytes when the card holds a long-named JPG and the T-255 long-name writer is
    modelled (object 0 = window 0x9B6; layout-A code at 0x9FE is inside its 0x200 buffer);
    (b) SIGHUP with a dead tty while armed still restores the slot."""
    def longname(cam):
        cam.longname_writer = True
        cam.objects = [(1, 0x3001, "DCIM"), (2, 0x3801, LONG_JPG)]
    for mode in [m for m in CLI_MODES if m in OPT["modes"]]:
        cam, out, rc, exc = run_cli(tool, mode, setup=longname)
        ALL_CAMS.append(cam)
        record(f"Q6.cli.{mode}.no_exec_of_clobbered_code", not cam.corrupt_exec,
               f"100-char JPG + long-name writer; rc={rc} exc={exc}; arms={len(arms(cam))}; "
               f"hook fired into non-host bytes at {cam.corrupt_exec}")
    # the card gains a long-named JPG at the reinsert before the LAST arm (the payload)
    last_in = {"default": 4, "merged": 2, "readout": 2, "memread": 2}
    for mode in [m for m in last_in if m in OPT["modes"]]:
        def change(cam, k=last_in[mode]):
            cam.longname_writer = True
            cam.on_pause[k] = lambda c: c.objects.append((5, 0x3801, LONG_JPG))
        cam, out, rc, exc = run_cli(tool, mode, setup=change)
        ALL_CAMS.append(cam)
        record(f"Q6.cli.{mode}.card_changed_at_reinsert", not cam.corrupt_exec,
               f"long-named JPG appears at pause {last_in[mode]}; rc={rc} exc={exc}; "
               f"arms={len(arms(cam))}; hook fired into non-host bytes at {cam.corrupt_exec}")
    for name, path in [x for x in (("t294", t294), ("t300", t300)) if x[0] in OPT["drivers"]]:
        cam, out, rc, exc, _ = run_driver(path, tool, setup=longname)
        ALL_CAMS.append(cam)
        record(f"Q6.{name}.no_exec_of_clobbered_code", not cam.corrupt_exec,
               f"rc={rc} exc={exc}; arms={len(arms(cam))}; corrupt exec at {cam.corrupt_exec}")
    for mode in [m for m in ("default", "merged", "readout", "memread-b", "zeropop")
                 if m in OPT["modes"]]:
        where = ("zp_payload",) if mode.startswith("zeropop") else ("pause", 1)

        def hup(cam, where=where):
            cam.hangup_on = where
        cam, out, rc, exc = run_cli(tool, mode, setup=hup)
        ALL_CAMS.append(cam)
        record(f"Q1.cli.{mode}.sighup_dead_tty_restores", bool(arms(cam)) and not cam.armed()
               and verified(cam),
               f"SIGHUP at {where} with every later print raising EIO; exc={exc}; "
               f"slot armed at end={cam.armed()}; verified={verified(cam)}")
    if "t300" in OPT["drivers"]:
        def hup(cam):
            cam.hangup_on = ("zp_payload",)
        cam, out, rc, exc, _ = run_driver(t300, tool, setup=hup)
        ALL_CAMS.append(cam)
        record("Q1.t300.sighup_dead_tty_restores", bool(arms(cam)) and not cam.armed()
               and verified(cam),
               f"exc={exc}; slot armed at end={cam.armed()}; verified={verified(cam)}")


def q7(tool):
    """T-307 re-check of the F2 helpers (_safe_log/_safe_emit swallow BaseException):
    a signal or Ctrl-C raised FROM a restore-path print must not skip a restore,
    leave the slot armed silently, or turn a failed restore into rc 0."""
    for mode in [m for m in ("default", "merged") if m in OPT["modes"]]:
        # (i) SIGTERM delivered while the mid-round restore() prints its PASS line
        def sig(cam):
            cam.tty.raise_once = ("RESTORE +0x890 hook family: PASS",
                                  getattr(cam.tool, "TerminatedBySignal", lambda n: KeyboardInterrupt())(15))
        cam, out, rc, exc = _run_with_tty(tool, mode, sig)
        ALL_CAMS.append(cam)
        fired = getattr(cam.tty, "fired", False)
        a = arms(cam)
        safe = fired and (not cam.armed() or bool(WARN_RE.search(out)))
        record(f"Q7.cli.{mode}.signal_in_restore_log_no_silent_arm", safe,
               f"SIGTERM raised from the restore() PASS print (fired={fired}); rc={rc} exc={exc}; "
               f"arms={len(a)}; slot armed at end={cam.armed()}")
        later = [x for x in a if x > cam.fire_seq] if hasattr(cam, "fire_seq") else []
        record(f"Q7.cli.{mode}.signal_in_restore_log_honoured",
               fired and exc is not None and not later and rc in (None,),
               f"the signal raised from the restore() print must still end the run: "
               f"exc={exc} rc={rc}; arms after it={len(later)}")

        # (ii) Ctrl-C at pause 1 (armed), the link then dies (the restore fails), and a
        # second Ctrl-C lands on the WARNING print: rc must stay non-zero
        def ki2(cam):
            cam.tty.raise_once = ("WARNING: the hook could NOT", KeyboardInterrupt())
            cam.on_pause[1] = lambda c: c.faults.append(Fault(c.seq + 1, "timeout", persistent=True))
        cam, out, rc, exc = _run_with_tty(tool, mode, ki2, ki_pause={1})
        fired = getattr(cam.tty, "fired", False)
        ok = fired and cam.armed() and ((rc not in (0, None)) or (exc is not None))
        record(f"Q7.cli.{mode}.ki_on_fail_restore_warning_keeps_nonzero_exit", ok,
               f"KI raised from the WARNING print (fired={fired}); rc={rc} exc={exc}; "
               f"slot armed at end={cam.armed()} (restore impossible: dead link)")


        # (iii) Ctrl-C at pause 1 (armed), then a 2nd Ctrl-C lands on the cleanup's
        # pre-restore print: the restore must still run and verify
        def ki3(cam):
            cam.tty.raise_once = ("cleanup: the +0x890 hook is dirty", KeyboardInterrupt())
        cam, out, rc, exc = _run_with_tty(tool, mode, ki3, ki_pause={1})
        fired = getattr(cam.tty, "fired", False)
        record(f"Q7.cli.{mode}.ki_in_prerestore_log_still_restores",
               fired and not cam.armed() and verified(cam),
               f"KI raised from the pre-restore cleanup print (fired={fired}); rc={rc} exc={exc}; "
               f"slot armed at end={cam.armed()}; verified={verified(cam)}")


def _run_with_tty(tool, mode, tty_setup, ki_pause=None):
    """run_cli with a setup that arms TTY.raise_once (the TTY exists before setup runs)."""
    def setup(cam):
        tty_setup(cam)
        rw = cam.tty.write

        def write(s, rw=rw):
            try:
                return rw(s)
            except BaseException:
                if not hasattr(cam, "fire_seq"):
                    cam.fire_seq = cam.seq
                raise
        cam.tty.write = write
    return run_cli(tool, mode, setup=setup, ki_pause=ki_pause)


def _card_change(cam, seq, name="FIRMWARE.BRN", fmt=0x3000, handle=7):
    cam.on_seq[seq] = lambda c: c.objects.append((handle, fmt, name))
    cam.faults = [Fault(seq, "disconnect", "pre")]


def _seq_before_arm(path, tool, idx):
    """Run the driver once and return (a seq just before arm #idx, the run)."""
    cam, _o, _r, _e, _ = run_driver(path, tool)
    a = arms(cam)
    return (a[idx] - 3 if len(a) > idx else 10 ** 9), cam


def _capstone_bad(md, w):
    """Independent decoder oracle: does this word write r4-r11/sp/lr?

    capstone's explicit write operands plus the implicit cases it does not mark:
    BL/BLX write lr; PUSH/POP and LDM write their register list (STM reads it);
    PUSH/POP always write the base sp; a '!' (or a post-index) writes the base."""
    bad = {4, 5, 6, 7, 8, 9, 10, 11, 13, 14}

    def num(name):
        if name == "sp":
            return 13
        if name == "lr":
            return 14
        if name == "pc":
            return 15
        alias = {"sb": 9, "sl": 10, "fp": 11, "ip": 12}
        if name in alias:
            return alias[name]
        if name.startswith("r") and name[1:].isdigit():
            return int(name[1:])
        return None

    try:
        i = next(md.disasm(struct.pack("<I", w), 0))
    except StopIteration:
        return None
    wr = set()
    for op in i.operands:
        if op.type == 1 and (op.access & 2):        # ARM_OP_REG | CS_AC_WRITE
            n = num(i.reg_name(op.reg))
            if n is not None:
                wr.add(n)
    mn, text = i.mnemonic, i.op_str
    if mn in ("bl", "blx"):
        wr.add(14)
    if mn.startswith("mrc"):
        for op in i.operands:                       # MRC/MRC2: first reg is the destination
            if op.type == 1:
                n = num(i.reg_name(op.reg))
                if n is not None:
                    wr.add(n)
                break
    if mn.startswith("mrrc"):
        regs = [num(i.reg_name(op.reg)) for op in i.operands if op.type == 1]
        wr.update(n for n in regs[:2] if n is not None)
    if mn.startswith(("ldm", "pop")):
        m = re.search(r"\{([^}]*)\}", text)
        if m:
            for tok in m.group(1).split(","):
                lo = tok.strip().split("-")
                if len(lo) == 2:
                    a, b = num(lo[0].strip()), num(lo[1].strip())
                    if a is not None and b is not None:
                        wr.update(range(min(a, b), max(a, b) + 1))
                else:
                    n = num(tok.strip())
                    if n is not None:
                        wr.add(n)
    if mn in ("push", "pop"):
        wr.add(13)                                   # the base sp
    elif "]" in text:
        base = re.search(r"\[([^,\]]+)", text)
        writeback = "!" in text or text.split("]", 1)[1].lstrip().startswith(",")
        if writeback and base:
            n = num(base.group(1).strip())
            if n is not None:
                wr.add(n)
    if mn.startswith("mrs") and ((w & 0xF0000) != 0xF0000 or (w & 0xFFF) != 0):
        return False                                 # capstone-lenient non-canonical MRS
    return bool(wr & bad)


# the sign-off's ten missed encodings (2026-12-04) + directed per-class words.
ABI_MUST_FLAG = [
    ("mov r4,#1", 0xE3A04001), ("add r4,r4,#1", 0xE2844001),
    ("sub sp,sp,#8", 0xE24DD008), ("sub r6,r0,r1", 0xE0406001),
    ("pop {r4,pc}", 0xE8BD8010), ("push {r4,lr}", 0xE92D4010),
    ("mul r4,r0,r1", 0xE0040190), ("ldrh r4,[r0]", 0xE1D040B0),
    ("bl", 0xEB000000), ("and r7,r0,#255", 0xE20070FF),
    # directed coverage of the other classes
    ("movw r4,#1", 0xE3004001), ("movt r5,#1", 0xE3405001),
    ("ldr r4,[r0]", 0xE5904000), ("ldrb r6,[r1]", 0xE5D16000),
    ("ldrsb r8,[r2]", 0xE1D280D0), ("ldrsh r9,[r3]", 0xE1D390F0),
    ("ldrd r4,[r0]", 0xE1C040D0), ("ldrex r4,[r0]", 0xE1904F9F),
    ("strex r4,r5,[r6]", 0xE1864F95), ("swp r4,r5,[r0]", 0xE1004095),
    ("ldm r0,{r4,r5}", 0xE8900030), ("stmdb sp!,{r4-r11,lr}", 0xE92D4FF0),
    ("blx r0", 0xE12FFF30), ("clz r4,r0", 0xE16F4F10),
    ("mrs r4,cpsr", 0xE10F4000), ("mrc p15,0,r4,c0,c0,5", 0xEE104F50),
    ("smlal r4,r5,r0,r1", 0xE0E45091), ("smlabt r4,r0,r1,r2", 0xE10402A1),
    ("ldr r4,[r0],#4", 0xE4904004), ("str r0,[r4],#4", 0xE4840004),
    ("ldr r0,[r4],#4", 0xE4940004),
]
ABI_MUST_NOT_FLAG = [
    ("mov r0,r4", 0xE1A00004), ("add r0,r4,#1", 0xE2800001),
    ("cmp r4,#1", 0xE3540001), ("tst r4,r0", 0xE1140000),
    ("str r4,[r0]", 0xE5804000), ("stm r0,{r4,r5}", 0xE8800030),
    ("bx lr", 0xE12FFF1E), ("svc 0", 0xEF000000),
    ("ldr r0,[r4]", 0xE5940000), ("mul r0,r4,r1", 0xE0000194),
    ("str r4,[r0],#4", 0xE4804004),
]


def q8(tool, t294, t300):
    """T-313: C-3 (re-guard after a mid-session reconnect) and C-4 (the widened
    ABI classifier).  The old RESIDUAL.t300.brn_after_midsession_reconnect is now
    the counted PASS property Q8.c3.t300.brn_after_midsession_reconnect."""
    # ---- C-3: a .brn added behind a reconnect, before the next arm ----
    if "t300" in OPT["drivers"]:
        s, _ = _seq_before_arm(t300, tool, 2)
        cam, out, rc, exc, _ = run_driver(t300, tool, setup=lambda c: _card_change(c, s))
        ALL_CAMS.append(cam)
        later = [x for x in arms(cam) if x > s]
        record("Q8.c3.t300.brn_after_midsession_reconnect", not later and rc != 0,
               f"disconnect+card change at seq {s}; reconnects={cam.factory_calls - 1}; "
               f"arms after it={len(later)}; rc={rc} exc={exc}")
        # the re-guard itself cannot complete (the listing now fails): fail closed
        def listing_fails(cam, seq=s):
            cam.on_seq[seq] = lambda c: setattr(c, "listing_code", 0x2019)
            cam.faults = [Fault(seq, "disconnect", "pre")]
        cam, out, rc, exc, _ = run_driver(t300, tool, setup=listing_fails)
        ALL_CAMS.append(cam)
        later = [x for x in arms(cam) if x > s]
        record("Q8.c3.t300.midsession_guard_failure_refuses", not later and rc != 0,
               f"reconnect at seq {s}, GetObjectHandles then 0x2019; arms after={len(later)}; "
               f"rc={rc}; 'REFUSING' printed={('REFUSING' in out)}")
        # the slot holds the merged gadget when the reconnect lands: the guard cannot
        # be re-run safely -> restore and stop, no further arm, no trigger
        cam0, _o, _r, _e, _ = run_driver(t300, tool)
        a0 = arms(cam0)
        s2 = a0[1] - 2 if len(a0) > 1 else 10 ** 9
        cam, out, rc, exc, _ = run_driver(t300, tool, setup=lambda c: _card_change(c, s2))
        ALL_CAMS.append(cam)
        later = [x for x in arms(cam) if x > s2]
        record("Q8.c3.t300.armed_slot_reconnect_refuses",
               not later and not cam.armed(),
               f"reconnect at seq {s2} (slot armed); arms after={len(later)}; "
               f"final armed={cam.armed()}; rc={rc}; verified={verified(cam)}")
    if "t294" in OPT["drivers"]:
        s, _ = _seq_before_arm(t294, tool, 2)
        cam, out, rc, exc, _ = run_driver(t294, tool, setup=lambda c: _card_change(c, s))
        ALL_CAMS.append(cam)
        later = [x for x in arms(cam) if x > s]
        record("Q8.c3.t294.brn_after_midsession_reconnect", not later and rc != 0,
               f"disconnect+card change at seq {s}; reconnects={cam.factory_calls - 1}; "
               f"arms after it={len(later)}; rc={rc} exc={exc}")
    # ---- C-3 on the CLI zero-pop path ----
    if "zeropop" in OPT["modes"]:
        cam0, _o, _r, _e = run_cli(tool, "zeropop")
        a0 = arms(cam0)
        s = a0[0] - 4 if a0 else 10 ** 9        # inside P1, before the first arm
        cam, out, rc, exc = run_cli(tool, "zeropop", setup=lambda c: _card_change(c, s))
        ALL_CAMS.append(cam)
        later = [x for x in arms(cam) if x > s]
        record("Q8.c3.cli.zeropop.brn_before_next_arm_after_reconnect",
               not later and rc != 0,
               f"disconnect+card change at seq {s}; arms after it={len(later)}; rc={rc}")
        s2 = a0[1] - 2 if len(a0) > 1 else 10 ** 9
        cam, out, rc, exc = run_cli(tool, "zeropop", setup=lambda c: _card_change(c, s2))
        ALL_CAMS.append(cam)
        later = [x for x in arms(cam) if x > s2]
        record("Q8.c3.cli.zeropop.armed_slot_reconnect_refuses",
               not later and not cam.armed(),
               f"reconnect at seq {s2} (slot armed); arms after={len(later)}; "
               f"final armed={cam.armed()}; rc={rc}; verified={verified(cam)}")

    # ---- C-4: the widened classifier ----
    mod = load_module(tool, "sidc_payload_t313")
    missed = [nm for nm, w in ABI_MUST_FLAG if not mod._abi_writes_bad_reg(w)]
    false_pos = [nm for nm, w in ABI_MUST_NOT_FLAG if mod._abi_writes_bad_reg(w)]
    record("Q8.c4.classifier_corpus", mod._ABI_WIDENED and not missed and not false_pos,
           f"widened={mod._ABI_WIDENED}; {len(ABI_MUST_FLAG)} must-flag, missed {missed}; "
           f"{len(ABI_MUST_NOT_FLAG)} must-not-flag, false positives {false_pos}")

    # capstone 5.0.7 oracle over the corpus and the pinned images
    try:
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        md.detail = True
        ver = capstone.__version__
    except Exception as exc:                        # noqa: BLE001
        record("Q8.c4.pinned_images_capstone_agreement", False,
               f"capstone unavailable: {type(exc).__name__}: {exc}")
        return
    corpus_dis = [nm for nm, w in ABI_MUST_FLAG if _capstone_bad(md, w) is not True]
    corpus_fp = [nm for nm, w in ABI_MUST_NOT_FLAG if _capstone_bad(md, w) is not False]
    # the standing gate's own function, extracted without running its file
    gate_src = open(os.path.join(REPO, "tests", "t300-abi-gates.py")).read()
    tree = ast.parse(gate_src)
    fn = next(n for n in tree.body
              if isinstance(n, ast.FunctionDef) and n.name == "writes_bad_reg")
    ns = {"BAD_REGS": (4, 5, 6, 7, 8, 9, 10, 11, 13, 14)}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), "<t300-abi-gates>", "exec"), ns)
    standing = ns["writes_bad_reg"]
    scanned = disagree = cap_bad = widened_raw = 0
    per_image = {}
    for nm, sel in (("m2", mod.use_m2_image), ("m4", mod.use_m4_image),
                    ("m2w", mod.use_m2w_image), ("m4c", mod.use_m4c_image),
                    ("m4i", mod.use_m4i_image), ("m2s", mod.use_m2s_image),
                    ("s1s", mod.use_s1s_image), ("l1", mod.use_l1_image)):
        sel()
        mod.use_memread_layout_b()
        words = list(mod.MR_IMAGE_WORDS)
        end = len(words) - mod.MR_POOL_WORDS
        skip = mod._abi_data_positions(words) | (
            set(range(76, 92)) if nm == "m2s" else set())
        for i in range(end):
            widened_raw += 1 if mod._abi_writes_bad_reg_wide(words[i]) else 0
            if i in skip:
                continue
            scanned += 1
            if mod._abi_writes_bad_reg_wide(words[i]) != bool(standing(words[i])):
                disagree += 1
            if _capstone_bad(md, words[i]):
                cap_bad += 1
        per_image[nm] = end
    for nm, words, pool in (("A6 payload", list(mod.PAYLOAD_WORDS), mod.PAYLOAD_POOL_WORDS),
                            ("read-out", list(mod.RO_IMAGE_WORDS), mod.RO_POOL_WORDS)):
        end = len(words) - pool
        skip = mod._abi_data_positions(words)
        for i in range(end):
            widened_raw += 1 if mod._abi_writes_bad_reg_wide(words[i]) else 0
            if i in skip:
                continue
            scanned += 1
            if mod._abi_writes_bad_reg_wide(words[i]) != bool(standing(words[i])):
                disagree += 1
            if _capstone_bad(md, words[i]):
                cap_bad += 1
    record("Q8.c4.pinned_images_capstone_agreement",
           not corpus_dis and not corpus_fp and disagree == 0 and cap_bad == 0,
           f"capstone {ver}; corpus: {len(ABI_MUST_FLAG) - len(corpus_dis)}/"
           f"{len(ABI_MUST_FLAG)} flagged, must-not bad={corpus_fp}; pinned: "
           f"{scanned} code words scanned across 8 MR images + payload + read-out "
           f"({per_image}); widened-vs-standing-gate disagreements={disagree}; "
           f"capstone bad writes={cap_bad}; raw widened hits before data exclusions="
           f"{widened_raw} (the LDR-pc tail literals + the m2s table island)")


RESIDUAL = {}


def corrupt_all_images(mod):
    """Flip one bit in every pinned image the CLI/drivers can select."""
    for nm in ("PAYLOAD_WORDS", "RO_IMAGE_WORDS", "MR_IMAGE_WORDS", "MR2_IMAGE_WORDS",
               "MR4_IMAGE_WORDS", "MR4I_IMAGE_WORDS", "MR2S_IMAGE_WORDS", "MR1_IMAGE_WORDS",
               "S1S_IMAGE_WORDS", "MR4C_IMAGE_WORDS", "MR2W_IMAGE_WORDS"):
        w = getattr(mod, nm)
        w[5] ^= 0x00000100
    mod.PAYLOAD = b"".join(struct.pack("<I", x) for x in mod.PAYLOAD_WORDS)


def q5(tool, t294, t300):
    for mode in [m for m in CLI_MODES if m in OPT["modes"]]:
        cam, out, rc, exc = run_cli(tool, mode, corrupt=corrupt_all_images)
        ALL_CAMS.append(cam)
        a = arms(cam)
        record(f"Q5.cli.{mode}.sha_mismatch_blocks_arm", not a,
               f"image bit-flipped (SHA != pin); rc={rc}; arms={len(a)}; "
               f"window writes={sum(1 for r in cam.ops if r.get('mode') == 1)}")
    for name, path in [x for x in (("t294", t294), ("t300", t300)) if x[0] in OPT["drivers"]]:
        cam, out, rc, exc, shim = run_driver(path, tool, preflight="inproc",
                                             corrupt=corrupt_all_images)
        ALL_CAMS.append(cam)
        record(f"Q5.{name}.sha_mismatch_refused_before_usb",
               rc == 2 and cam.factory_calls == 0 and not cam.ops,
               f"rc={rc} exc={exc}; USB factory calls={cam.factory_calls}; ops={len(cam.ops)}")
        cam, out, rc, exc, shim = run_driver(path, tool, preflight="subfail")
        record(f"Q5.{name}.gate_subprocess_failure_refused_before_usb",
               rc == 2 and cam.factory_calls == 0 and not cam.ops,
               f"rc={rc}; USB factory calls={cam.factory_calls}; subprocesses={len(shim.calls)}")
        cam, out, rc, exc, shim = run_driver(path, tool, preflight="inproc")
        ran = [os.path.basename(c[-1]) for c in shim.calls]
        record(f"Q5.{name}.abi_gate_in_preflight", "t300-abi-gates.py" in ran,
               f"preflight subprocesses: {ran}")
        cam, out, rc, exc, shim = run_driver(path, tool, argv=["drv", "--run"])
        record(f"Q5.{name}.owner_gate_flag_required", rc == 2 and cam.factory_calls == 0,
               f"--run without the gate flag: rc={rc}; USB factory calls={cam.factory_calls}")


def poison_control(tool):
    mod = load_module(tool, "sidc_payload_t306")
    try:
        mod._usb_port_reset()
        ok, msg = False, "returned normally"
    except RuntimeError as e:
        ok, msg = "T306 SAFETY" in str(e), str(e)
    record("CTRL.usb_poison_bites", ok, msg)
    w = load_module(os.path.join(os.path.dirname(tool), "sidc-write.py"), "sidc_write_t306") \
        if os.path.exists(os.path.join(os.path.dirname(tool), "sidc-write.py")) else None
    if w is not None:
        try:
            w.PtpUsb()
            ok2, msg2 = False, "PtpUsb() constructed"
        except RuntimeError as e:
            ok2, msg2 = "T306 SAFETY" in str(e), str(e)
        record("CTRL.real_PtpUsb_cannot_open", ok2, msg2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", default=DEF_TOOL)
    ap.add_argument("--t294", default=DEF_T294)
    ap.add_argument("--t300", default=DEF_T300)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--only", default="")
    ap.add_argument("--json", default="")
    ap.add_argument("--child", nargs=4)
    ap.add_argument("--modes", default=",".join(CLI_MODES))
    ap.add_argument("--drivers", default="t294,t300")
    ap.add_argument("--no-sweep", action="store_true")
    ap.add_argument("--no-sigterm", action="store_true")
    args = ap.parse_args()
    if args.child:
        kind, mode, where, sf = args.child
        return child_main(kind, mode, where, sf, args.tool, args.t300)
    only = set(args.only.split(",")) if args.only else None
    OPT["modes"] = set(filter(None, args.modes.split(",")))
    OPT["drivers"] = set(filter(None, args.drivers.split(",")))
    OPT["no_sweep"] = args.no_sweep
    sel = lambda k: only is None or k in only
    poison_control(args.tool)
    if sel("q1"):
        q1_cli(args.tool, args.quick)
        q1_drivers(args.tool, args.t294, args.t300, args.quick)
        if not args.no_sigterm:
            q1_sigterm(args.tool, args.t300)
    if sel("q4"):
        q4(args.tool, args.t294, args.t300)
    if sel("q5"):
        q5(args.tool, args.t294, args.t300)
    if sel("q6"):
        q6(args.tool, args.t294, args.t300)
    if sel("q7"):
        q7(args.tool)
    if sel("q8"):
        q8(args.tool, args.t294, args.t300)
    if sel("res"):
        print("NOTE: RESIDUAL.t300.brn_after_midsession_reconnect is now the counted "
              "property Q8.c3.t300.brn_after_midsession_reconnect (T-313 C-3)", flush=True)
    if sel("q2"):
        q2_q3(args.tool)
    npass = sum(1 for r in RESULTS.values() if r["ok"])
    print(f"\nT306 SUMMARY: {npass}/{len(RESULTS)} properties PASS; "
          f"{len(ALL_CAMS)} recorded runs")
    if args.json:
        with open(args.json, "w") as f:
            json.dump({**RESULTS, **RESIDUAL}, f, indent=1, sort_keys=True)
    return 0 if npass == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
