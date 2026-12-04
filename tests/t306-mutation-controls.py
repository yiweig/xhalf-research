#!/usr/bin/env python3
"""T-306 controls that bite: mutate THROWAWAY COPIES of the drivers under
$TMPDIR/xhf-t306-*/ and show the t306 stub suite flips the targeted property.
The originals are never edited (their SHA-256 is checked before and after).

Each control: (name, file to mutate, exact old text, new text, suite args,
property, expected on the original, expected on the mutant).  The exact old
text must occur exactly once (asserted) so a mutation cannot silently miss.
The positive-fix control (C6) applies the report's proposed fix to a copy and
shows the Ctrl-C-at-pause property flips FAIL -> PASS.

Usage: python3 -I tests/t306-mutation-controls.py      (exit 0 iff every control bites)
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUITE = os.path.join(REPO, "tests", "t306-driver-safety.py")
ORIG = {
    "tool": os.path.join(REPO, "tools", "h12", "sidc-payload.py"),
    "t294": os.path.join(REPO, "scripts", "disassembly", "t294_dual_read_session.py"),
    "t300": os.path.join(REPO, "scripts", "disassembly", "t300_strap_read_session.py"),
}
PINS = {
    "tool": "570cb339469c316810d79633eb4c1e1131e94ff6a673b6ce3229aef577c9515c",
    "t294": "78293778fb44657b26731c068637141cf4cab6daa21801b34b996061491287cc",
    "t300": "8300da12f464956866d4c5feda847780c16acda0fbf54e87382180784c6ec7be",
}

CONTROLS = [
    ("C1 delete the zero-pop restore call", "tool",
     "            ok, back = _zp_restore(io, emit)\n",
     "            ok, back = True, None\n",
     ["--only", "q1", "--modes", "zeropop", "--drivers", "t300", "--no-sweep", "--no-sigterm"],
     ["Q1.cli.zeropop.clean", "Q1.t300.clean"], True, False),
    ("C2 bypass the t300 .brn guard", "t300",
     "        if not _brn_guard(mod, io):\n",
     "        if False and not _brn_guard(mod, io):\n",
     ["--only", "q4", "--modes", "", "--drivers", "t300"],
     ["Q4.t300.brn_listed"], True, False),
    ("C3 send 0x1025 at every OpenSession", "tool",
     "        p.cmd(OP_OPEN, [1])\n",
     "        p.cmd(0x1025, [1]); p.read_reply()\n        p.cmd(OP_OPEN, [1])\n",
     ["--only", "q1,q2", "--modes", "default", "--drivers", "", "--no-sweep", "--no-sigterm"],
     ["Q2.op_stream.no_0x1021_0x1026"], True, False),
    ("C4 write the shim into the COLDDATA record (0x3F0)", "tool",
     "    code, _ = link.write16(PLACE_OFF, PAYLOAD_WORDS[0:4])\n    code2, _ = link.write16(PLACE_OFF + 0x10, PAYLOAD_WORDS[4:8])\n    if code != 0x2001 or code2 != 0x2001 or not payload_ok(\"write verify\"):\n        log(\"ABORT: payload write/verify failed\")\n        return 12\n    log(\"payload written and verified\")\n\n    for idx",
     "    code, _ = link.write16(0x3F0, PAYLOAD_WORDS[0:4])\n    code, _ = link.write16(PLACE_OFF, PAYLOAD_WORDS[0:4])\n    code2, _ = link.write16(PLACE_OFF + 0x10, PAYLOAD_WORDS[4:8])\n    if code != 0x2001 or code2 != 0x2001 or not payload_ok(\"write verify\"):\n        log(\"ABORT: payload write/verify failed\")\n        return 12\n    log(\"payload written and verified\")\n\n    for idx",
     ["--only", "q1,q2", "--modes", "default", "--drivers", "", "--no-sweep", "--no-sigterm"],
     ["Q3.op_stream.no_write_below_0x400"], True, False),
    ("C5 skip the t294 preflight (pins + gates)", "t294",
     "    if not preflight(mod):\n        return 2\n",
     "    if False:\n        return 2\n",
     ["--only", "q5", "--modes", "", "--drivers", "t294"],
     ["Q5.t294.sha_mismatch_refused_before_usb"], True, False),
    ("C6 POSITIVE: the proposed fix (an armed slot stays dirty) in all four bodies", "tool",
     None, None,
     ["--only", "q1", "--modes", "default,merged", "--drivers", "", "--no-sweep", "--no-sigterm"],
     ["Q1.cli.default.ctrl_c_at_pause", "Q1.cli.merged.ctrl_c_at_pause"], False, True),
    ("C7 POSITIVE: C6 + _cleanup catches BaseException (a 2nd Ctrl-C still warns)", "tool",
     "FIX+CLEANUP", None,
     ["--only", "q1", "--modes", "default,merged", "--drivers", "", "--no-sweep", "--no-sigterm"],
     ["Q1.cli.default.ctrl_c_at_pause_then_in_cleanup",
      "Q1.cli.merged.ctrl_c_at_pause_then_in_cleanup"], False, True),
]
CLEANUP_OLD = ('        except Exception as exc:\n            ok = False\n'
               '            log(f"cleanup: the restore attempt failed: {exc}")\n')
CLEANUP_NEW = CLEANUP_OLD.replace("except Exception", "except BaseException")
FIX_OLD = ('list(params[1:5]) == list(words)\n'
           '        state["hook_dirty"] = not ok\n')            # write_hook only (not _cleanup)
FIX_NEW = ('list(params[1:5]) == list(words)\n'
           '        state["hook_dirty"] = (not ok) or list(words) != FAMILY\n')


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def run_suite(paths, args, jpath):
    cmd = [sys.executable, "-I", SUITE, "--tool", paths["tool"], "--t294", paths["t294"],
           "--t300", paths["t300"], "--json", jpath] + args
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    return json.load(open(jpath)), r.stdout


def main():
    for k, p in ORIG.items():
        assert sha(p) == PINS[k], f"{k} hash drifted: {sha(p)}"
    base = tempfile.mkdtemp(prefix="xhf-t306-", dir=os.environ.get("TMPDIR"))
    bites = 0
    try:
        for name, key, old, new, args, props, want_orig, want_mut in CONTROLS:
            d = os.path.join(base, name.split()[0])
            os.makedirs(os.path.join(d, "h12"))
            paths = dict(ORIG)
            mp = os.path.join(d, "h12" if key == "tool" else "", os.path.basename(ORIG[key]))
            shutil.copy(ORIG[key], mp)
            if key == "tool":    # sidc-payload loads sidc-write.py from its own directory
                shutil.copy(os.path.join(os.path.dirname(ORIG["tool"]), "sidc-write.py"),
                            os.path.join(d, "h12", "sidc-write.py"))
            src = open(mp).read()
            if old in (None, "FIX+CLEANUP"):
                assert src.count(FIX_OLD) == 4, src.count(FIX_OLD)
                src = src.replace(FIX_OLD, FIX_NEW)
                if old == "FIX+CLEANUP":
                    assert src.count(CLEANUP_OLD) == 1, src.count(CLEANUP_OLD)
                    src = src.replace(CLEANUP_OLD, CLEANUP_NEW)
            else:
                assert src.count(old) == 1, f"{name}: mutation anchor count {src.count(old)}"
                src = src.replace(old, new)
            open(mp, "w").write(src)
            paths[key] = mp
            r0, _ = run_suite(dict(ORIG), args, os.path.join(d, "orig.json"))
            r1, out1 = run_suite(paths, args, os.path.join(d, "mut.json"))
            ok = True
            for prop in props:
                o = r0.get(prop, {}).get("ok")
                m = r1.get(prop, {}).get("ok")
                good = (o is want_orig) and (m is want_mut)
                ok &= good
                print(f"{'BITES' if good else 'NO-BITE'}  {name}: {prop}: original "
                      f"{'PASS' if o else 'FAIL' if o is False else 'MISSING'} -> mutant "
                      f"{'PASS' if m else 'FAIL' if m is False else 'MISSING'}"
                      f"  [{r1.get(prop, {}).get('detail', '')[:140]}]")
            bites += ok
    finally:
        shutil.rmtree(base, ignore_errors=True)
    for k, p in ORIG.items():
        assert sha(p) == PINS[k], f"{k} hash changed during the controls!"
    print(f"\nT306 CONTROLS: {bites}/{len(CONTROLS)} bite; originals unchanged "
          f"(SHA-256 re-verified); scratch {base} removed={not os.path.exists(base)}")
    return 0 if bites == len(CONTROLS) else 1


if __name__ == "__main__":
    sys.exit(main())
