#!/usr/bin/env python3
"""T-306/T-307 controls that bite: mutate THROWAWAY COPIES of the drivers under
$TMPDIR/xhf-t306-*/ and show the t306 stub suite flips the targeted property.
The originals are never edited (their SHA-256 is checked before and after).

Each control: (name, file, edits, suite args, properties, expected on the original,
expected on the mutant).  `edits` is a list of (old, new, count): `old` must occur
exactly `count` times (asserted), so a mutation cannot silently miss.
  C1-C5   T-306 negative controls (break a safety property -> PASS flips to FAIL).
  R1-R8   T-307 REVERT controls: undo one D-fix on a copy -> its property PASS -> FAIL.
  R9-R10  T-307 F1/F2 follow-up revert controls (P1 retired: F2 is fixed; R10 reverts it).
  R11-R12 T-307 F3 revert controls (P2 retired: F3 is fixed; R11/R12 revert its two halves).
  R13-R14 T-313 C-3/C-4 revert controls (owner requirements: re-guard after a
          reconnect; the widened ABI classifier).

Usage: python3 -I tests/t306-mutation-controls.py [--only C1,R3,...]
       (exit 0 iff every selected control bites)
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
PINS = {   # the T-307/T-313 fixed files under review
    "tool": "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
    "t294": "145fabd112fc891bca063fd4b8490415cf2f2af4e374c9593c826015cd670055",
    "t300": "9eb693be3a6d8039f3d364953f86373ded30cb58baf940ed78b8d0fa458e7cbc",
}
Q1_LEGACY = ["--only", "q1", "--modes", "default,merged", "--drivers", "", "--no-sweep",
             "--no-sigterm"]
D1_NEW = 'state["hook_dirty"] = (not ok) or list(words) != FAMILY'
D6_NEW = "            unread.append(hex(cand))       # T-307 D6: fail-closed -- never skip a handle\n"
F1_CHECK = ('            if state.get("guard") is not None and not payload_ok(f"{label} post-guard"):\n'
            '                log(f"{label}: NOT installed (the staged image changed after the .brn guard)")\n'
            '                return False\n')
SAFE_LOG = "    try:\n        log(msg)\n    except Exception:\n        pass\n"
SAFE_EMIT = "    try:\n        emit(msg)\n    except Exception:\n        pass\n"
F3_CLEAN = ('        try:        # T-307 F3: the one pre-restore message swallows even a signal, so the restore runs\n'
            '            log("cleanup: the +0x890 hook is dirty \u2014 attempting the family restore")\n'
            '        except BaseException:\n            pass\n')
SIGHUP = ["Q1.cli.default.sighup_dead_tty_restores", "Q1.cli.merged.sighup_dead_tty_restores",
          "Q1.cli.readout.sighup_dead_tty_restores", "Q1.cli.memread-b.sighup_dead_tty_restores"]

CONTROLS = [
    ("C1 delete the zero-pop restore call", "tool",
     [("                ok, back = _zp_restore(io, emit)\n",
       "                ok, back = True, None\n", 1)],
     ["--only", "q1", "--modes", "zeropop", "--drivers", "t300", "--no-sweep", "--no-sigterm"],
     ["Q1.cli.zeropop.clean", "Q1.t300.clean"], True, False),
    ("C2 bypass the t300 .brn guard", "t300",
     [("        if not _brn_guard(mod, io):\n", "        if False and not _brn_guard(mod, io):\n", 1)],
     ["--only", "q4", "--modes", "", "--drivers", "t300"],
     ["Q4.t300.brn_listed"], True, False),
    ("C3 send 0x1025 at every OpenSession", "tool",
     [("        p.cmd(OP_OPEN, [1])\n",
       "        p.cmd(0x1025, [1]); p.read_reply()\n        p.cmd(OP_OPEN, [1])\n", 1)],
     ["--only", "q1,q2", "--modes", "default", "--drivers", "", "--no-sweep", "--no-sigterm"],
     ["Q2.op_stream.no_0x1021_0x1026"], True, False),
    ("C4 write the shim into the COLDDATA record (0x3F0)", "tool",
     [("    code, _ = link.write16(PLACE_OFF, PAYLOAD_WORDS[0:4])\n",
       "    code, _ = link.write16(0x3F0, PAYLOAD_WORDS[0:4])\n"
       "    code, _ = link.write16(PLACE_OFF, PAYLOAD_WORDS[0:4])\n", 2)],
     ["--only", "q1,q2", "--modes", "default", "--drivers", "", "--no-sweep", "--no-sigterm"],
     ["Q3.op_stream.no_write_below_0x400"], True, False),
    ("C5 skip the t294 preflight (pins + gates)", "t294",
     [("    if not preflight(mod):\n        return 2\n", "    if False:\n        return 2\n", 1)],
     ["--only", "q5", "--modes", "", "--drivers", "t294"],
     ["Q5.t294.sha_mismatch_refused_before_usb"], True, False),
    # ---- T-307 revert controls: one per fix ----
    ("R1 REVERT D1 (an armed write clears hook_dirty)", "tool",
     [(D1_NEW, 'state["hook_dirty"] = not ok', 4)],
     Q1_LEGACY, ["Q1.cli.default.ctrl_c_at_pause", "Q1.cli.merged.ctrl_c_at_pause"], True, False),
    ("R2 REVERT D2 (the zero-pop finally lets a restore exception escape)", "tool",
     [("            except BaseException as exc:\n                ok, back = False, None\n",
       "            except ZeroDivisionError as exc:\n                ok, back = False, None\n", 1)],
     ["--only", "q1", "--modes", "zeropop", "--drivers", "", "--no-sigterm", "--quick"],
     ["Q1.cli.zeropop.faults"], True, False),
    ("R3 REVERT D3 (no SIGTERM/SIGHUP handlers)", "tool",
     [("    prev: dict = {}\n", "    prev: dict = {}\n    return prev\n", 1)],
     ["--only", "q1", "--modes", "default", "--drivers", "", "--no-sweep"],
     ["Q1.sigterm.cli.default", "Q1.sigterm.cli.memread-b"], True, False),
    ("R4 REVERT D4 (_cleanup catches only Exception)", "tool",
     [("except BaseException as exc:      # T-307 D4", "except Exception as exc:      # T-307 D4", 1)],
     Q1_LEGACY, ["Q1.cli.default.ctrl_c_at_pause_then_in_cleanup",
                 "Q1.cli.merged.ctrl_c_at_pause_then_in_cleanup"], True, False),
    ("R5 REVERT D5 (no .brn guard in the tool: run_round, install, zero-pop)", "tool",
     [("    if not guard():\n        return False\n",
       "    state[\"guard_gen\"] = getattr(link, \"generation\", None)\n    return True\n", 1),
      ("        if not brn_guard(io, log):\n", "        if False:\n", 1)],
     ["--only", "q4", "--modes", "default,merged,zeropop", "--drivers", ""],
     ["Q4.cli.default.brn_on_card_blocks_arm", "Q4.cli.merged.brn_on_card_blocks_arm",
      "Q4.cli.zeropop.brn_on_card_blocks_arm"], True, False),
    ("R6a REVERT D6 in t300 (a failed GetObjectInfo is skipped)", "t300",
     [(D6_NEW, "            pass\n", 1)],
     ["--only", "q4", "--modes", "", "--drivers", "t300"],
     ["Q4.t300.objinfo_fails_on_brn_handle"], True, False),
    ("R6b REVERT D6 in t294 (a failed GetObjectInfo is skipped)", "t294",
     [(D6_NEW, "            pass\n", 1)],
     ["--only", "q4", "--modes", "", "--drivers", "t294"],
     ["Q4.t294.objinfo_fails_on_brn_handle"], True, False),
    ("R7 REVERT D7 (no image pin/ABI preflight on CLI --run)", "tool",
     [("def preflight_images(zeropop: bool, readout: bool, memread: bool) -> bool:\n",
       "def preflight_images(zeropop: bool, readout: bool, memread: bool) -> bool:\n"
       "    return True\n", 1)],
     ["--only", "q5", "--modes", "default,readout,memread,zeropop", "--drivers", ""],
     ["Q5.cli.default.sha_mismatch_blocks_arm", "Q5.cli.readout.sha_mismatch_blocks_arm",
      "Q5.cli.memread.sha_mismatch_blocks_arm", "Q5.cli.zeropop.sha_mismatch_blocks_arm"],
     True, False),
    ("R8 REVERT D8 (t294 preflight without the ABI gate)", "t294",
     [('                 "tests/t300-abi-gates.py"):', '                 ):', 1)],
     ["--only", "q5", "--modes", "", "--drivers", "t294"],
     ["Q5.t294.abi_gate_in_preflight"], True, False),
    # ---- T-307 F1/F2 re-check: revert controls for the follow-up fixes ----
    ("R9 REVERT F1 (no post-guard re-verify in the default/merged install)", "tool",
     [(F1_CHECK, "", 2)],
     ["--only", "q6", "--modes", "default,merged", "--drivers", ""],
     ["Q6.cli.default.card_changed_at_reinsert", "Q6.cli.merged.card_changed_at_reinsert"],
     True, False),
    ("R10 REVERT F2 (restore-path logs may raise)", "tool",
     [(SAFE_LOG, "    log(msg)\n", 1), (SAFE_EMIT, "    emit(msg)\n", 1),
      # since F3 the pre-restore cleanup message is guarded on its own; the pre-F2 code
      # was a bare log() there, so the revert restores that too
      (F3_CLEAN, '        log("cleanup: the +0x890 hook is dirty \u2014 attempting the family restore")\n', 1)],
     ["--only", "q6", "--modes", "default,merged,readout,memread-b", "--drivers", ""],
     SIGHUP, True, False),
    # ---- F3 re-check: revert the narrowing (helpers back to BaseException) ----
    ("R11 REVERT F3 (_safe_log/_safe_emit swallow BaseException again)", "tool",
     [(SAFE_LOG, SAFE_LOG.replace("Exception", "BaseException"), 1),
      (SAFE_EMIT, SAFE_EMIT.replace("Exception", "BaseException"), 1)],
     ["--only", "q7", "--modes", "default,merged", "--drivers", ""],
     ["Q7.cli.default.signal_in_restore_log_honoured",
      "Q7.cli.merged.signal_in_restore_log_honoured"], True, False),
    # ---- and the half of F3 that must stay: the pre-restore cleanup message swallows all ----
    ("R12 REVERT F3's cleanup carve-out (pre-restore message catches Exception only)", "tool",
     [(F3_CLEAN, F3_CLEAN.replace("except BaseException", "except Exception"), 1)],
     ["--only", "q7", "--modes", "default,merged", "--drivers", ""],
     ["Q7.cli.default.ki_in_prerestore_log_still_restores",
      "Q7.cli.merged.ki_in_prerestore_log_still_restores"], True, False),
    # ---- T-313 C-3/C-4: revert controls for the two owner-approved requirements ----
    ("R13 REVERT C-4 (the narrow T-300 classifier)", "tool",
     [("_ABI_WIDENED = True", "_ABI_WIDENED = False", 1)],
     ["--only", "q8", "--modes", "", "--drivers", "", "--no-sweep", "--no-sigterm"],
     ["Q8.c4.classifier_corpus"], True, False),
    ("R14 REVERT C-3 (no zero-pop re-guard after a reconnect)", "tool",
     [("_C3_REGUARD = True", "_C3_REGUARD = False", 1)],
     ["--only", "q8", "--modes", "zeropop", "--drivers", "t300", "--no-sweep", "--no-sigterm"],
     ["Q8.c3.t300.brn_after_midsession_reconnect"], True, False),
]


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
    only = set(sys.argv[sys.argv.index("--only") + 1].split(",")) if "--only" in sys.argv else None
    sel = [c for c in CONTROLS if only is None or c[0].split()[0] in only]
    base = tempfile.mkdtemp(prefix="xhf-t306-", dir=os.environ.get("TMPDIR"))
    bites = 0
    try:
        for name, key, edits, args, props, want_orig, want_mut in sel:
            d = os.path.join(base, name.split()[0])
            os.makedirs(os.path.join(d, "h12"))
            paths = dict(ORIG)
            mp = os.path.join(d, "h12" if key == "tool" else "", os.path.basename(ORIG[key]))
            shutil.copy(ORIG[key], mp)
            if key == "tool":    # sidc-payload loads sidc-write.py from its own directory
                shutil.copy(os.path.join(os.path.dirname(ORIG["tool"]), "sidc-write.py"),
                            os.path.join(d, "h12", "sidc-write.py"))
            src = open(mp).read()
            for old, new, cnt in edits:
                assert src.count(old) == cnt, f"{name}: anchor count {src.count(old)} != {cnt}"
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
    print(f"\nT306 CONTROLS: {bites}/{len(sel)} bite; originals unchanged "
          f"(SHA-256 re-verified); scratch {base} removed={not os.path.exists(base)}")
    return 0 if bites == len(sel) else 1


if __name__ == "__main__":
    sys.exit(main())
