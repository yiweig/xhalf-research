#!/usr/bin/env python3
"""T-349 stub-arc dry run against the FIXED T-348 driver (commit 9dfd4f2, XHF-583).

Executes the driver's full main() round logic -- backup, M1 control (+120 s
wait, shortened by patching time.sleep in this harness only), M2 write, the
owner's prompt, the replug reconnect, the read + outcome classification, and
the restore -- against a stub Link that mimics the validated transport
shape: read16 returns (0x2001, [pad, w0..w3]), write16 returns (0x2001, _).

Scenarios (each is a fresh main() run with a fresh stub):
  S-A persist    : nothing changes across the arc -> OUTCOME 1, rc 0,
                   store restored to the zero-fill backup.
  S-B lost       : the stub clears the marker blocks on the replug reconnect
                   (RAM did not survive) -> OUTCOME 2 (ambiguous), rc 0,
                   restored; the printed text must NOT say "restart" as a
                   conclusion and must carry the heads fingerprint.
  S-C control    : the stub corrupts the primary block during the wait ->
                   OUTCOME: CONTROL FAILS, rc 1, restore attempted.
  S-D aux-diff   : only the auxiliary block is cleared on replug ->
                   OUTCOME 2 (auxiliary differential), rc 0.

No USB, no camera, no driver modification (WAIT_S stays 120 in the driver;
time.sleep is no-opped in this harness). Exit 0 iff all scenarios behave.
"""
from __future__ import annotations

import builtins
import contextlib
import importlib.util
import io
import os
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DRIVER = os.path.join(REPO, "scripts", "disassembly", "t348_marker_round.py")

spec = importlib.util.spec_from_file_location("t348_driver", DRIVER)
drv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drv)

fails = []


def chk(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f" -- {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


class StubLink:
    """Mimics Link over PtpUsb: the 5-word [pad, w0..w3] reply shape."""

    def __init__(self, store, on_reconnect=None, corrupt_in_wait=None):
        self.store = dict(store)
        self.on_reconnect = on_reconnect or (lambda n, s: None)
        self.corrupt_in_wait = corrupt_in_wait
        self.reconnects = 0
        self.wait_mutated = False

    def reconnect(self, reason: str):
        self.reconnects += 1
        self.on_reconnect(self.reconnects, self.store)

    def read16(self, offset):
        return 0x2001, [0xDEADBEEF] + list(self.store.get(offset, [0, 0, 0, 0]))

    def write16(self, offset, words):
        self.store[offset] = [int(w) & 0xFFFFFFFF for w in words]
        return 0x2001, [0]

    def close(self):
        pass


def run_scenario(name, stub):
    """Run drv.main() with the go argv, fake module/writer, stubbed input/sleep."""

    class FakeWriter:
        class PtpUsb:  # only used as factory=; main() calls mod.Link below
            pass

    class FakeMod:
        def _load_writer(self):
            return FakeWriter()

        _usb_port_reset = staticmethod(lambda: None)

        def brn_guard(self, io, emit=None):
            return True

        class _ZpLinkIO:
            def __init__(self, link):
                self._link = link

    def FakeLink(factory=None, port_reset=None, log_fn=None):
        return stub

    FakeMod.Link = staticmethod(FakeLink)

    orig_load = drv._load_module
    drv._load_module = lambda: FakeMod()
    orig_input = builtins.input
    builtins.input = lambda prompt="": ""
    orig_sleep = time.sleep
    time.sleep = lambda s: None
    # S-C: corrupt the primary during the first wait sleep.
    if stub.corrupt_in_wait is not None:

        def sleep_mutate(s):
            if not stub.wait_mutated:
                stub.wait_mutated = True
                stub.store[drv.MARK_OFF] = list(stub.corrupt_in_wait)

        time.sleep = sleep_mutate
    argv = ["t348_marker_round.py", "--run", "--go", drv.GO_REQUIRED]
    old_argv = sys.argv
    sys.argv = argv
    try:
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc = drv.main()
        out = buf.getvalue()
    finally:
        drv._load_module = orig_load
        builtins.input = orig_input
        time.sleep = orig_sleep
        sys.argv = old_argv
    print(f"--- scenario {name}: rc={rc} ---")
    return rc, out


zero4 = [0, 0, 0, 0]

# S-A: everything persists.
stub = StubLink({drv.MARK_OFF: zero4, drv.MARK_OFF_ALT: zero4})
rc, out = run_scenario("S-A persist", stub)
chk("S-A rc 0", rc == 0, str(rc))
chk("S-A OUTCOME 1 printed", "OUTCOME 1:" in out and "M2 INTACT" in out)
chk("S-A restore verified", "RESTORE+VERIFY: PASS" in out)
chk("S-A store restored to backup",
    stub.store.get(drv.MARK_OFF) == zero4 and stub.store.get(drv.MARK_OFF_ALT) == zero4,
    str(stub.store))
chk("S-A reconnected twice (initial + replug)", stub.reconnects == 2, str(stub.reconnects))
chk("S-A SESSION_APPROVED back to False", drv.SESSION_APPROVED is False)

# S-B: RAM does not survive the arc (both blocks re-zeroed on replug).
def wipe(n, store):
    if n == 2:  # the replug reconnect
        store[drv.MARK_OFF] = [0, 0, 0, 0]
        store[drv.MARK_OFF_ALT] = [0, 0, 0, 0]

stub = StubLink({drv.MARK_OFF: zero4, drv.MARK_OFF_ALT: zero4}, on_reconnect=wipe)
rc, out = run_scenario("S-B lost", stub)
chk("S-B rc 0", rc == 0, str(rc))
chk("S-B OUTCOME 2 ambiguous printed",
    "OUTCOME 2: M2 LOST/CHANGED" in out and "AMBIGUOUS" in out)
chk("S-B never concludes restart",
    "Do NOT conclude 'restart'" in out and "restart proven" not in out)
chk("S-B heads fingerprint printed (before/after)",
    "HEADS before" in out and "HEADS after" in out)
chk("S-B restore verified", "RESTORE+VERIFY: PASS" in out)
chk("S-B store restored", stub.store.get(drv.MARK_OFF) == zero4
    and stub.store.get(drv.MARK_OFF_ALT) == zero4, str(stub.store))

# S-C: the control does not hold through the wait.
stub = StubLink({drv.MARK_OFF: zero4, drv.MARK_OFF_ALT: zero4},
                corrupt_in_wait=[0x99, 0x99, 0x99, 0x99])
rc, out = run_scenario("S-C control fails", stub)
chk("S-C rc 1", rc == 1, str(rc))
chk("S-C CONTROL FAILS printed", "OUTCOME: CONTROL FAILS" in out)
chk("S-C restore attempted", "RESTORE+VERIFY:" in out)
chk("S-C store restored to backup", stub.store.get(drv.MARK_OFF) == zero4,
    str(stub.store))

# S-D: only the auxiliary is lost (the region-reuse differential).
def wipe_alt(n, store):
    if n == 2:
        store[drv.MARK_OFF_ALT] = [0, 0, 0, 0]

stub = StubLink({drv.MARK_OFF: zero4, drv.MARK_OFF_ALT: zero4}, on_reconnect=wipe_alt)
rc, out = run_scenario("S-D aux differential", stub)
chk("S-D rc 0", rc == 0, str(rc))
chk("S-D auxiliary differential printed",
    "OUTCOME 2 (auxiliary differential)" in out)
chk("S-D not a restart conclusion",
    "NOT a restart conclusion" in out and "OUTCOME 1" not in out)
chk("S-D restore verified", "RESTORE+VERIFY: PASS" in out)

print(f"\nstub-arc: {'' if not fails else fails} "
      f"({'all scenarios behave' if not fails else 'SCENARIO FAILURES'})")
sys.exit(0 if not fails else 1)
