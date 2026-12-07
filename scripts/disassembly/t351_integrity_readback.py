#!/usr/bin/env python3
"""T-351 addendum B (owner GO 2026-12-07): the integrity readback - READ-ONLY.

A separate pass (NOT the validated session driver) that re-reads the installed
sink-logger blocks via the validated op 0x1027 read path and compares them to
the manifest images, after Phase C's buffer read and before the owner's power
cycle.  Any mismatch => the round's outcome is INCONCLUSIVE (integrity),
whatever the buffer shows.

    python3 -I scripts/disassembly/t351_integrity_readback.py            # usage
    python3 -I scripts/disassembly/t351_integrity_readback.py --check   # constants only
    python3 -I scripts/disassembly/t351_integrity_readback.py --run      # the read-only pass

No write path exists in this script. The .brn guard runs first. Fail-closed.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
MANIFEST = os.path.join(REPO, "build", "payloads", "t350_manifest.json")
IMG = lambda name: os.path.join(REPO, "build", "payloads", name)

REC_BASE = 0x40E4DF02
OK = 0x2001

def load_json_manifest():
    with open(MANIFEST) as f:
        return json.load(f)

def _load_module():
    spec = importlib.util.spec_from_file_location("sidc_payload_mod", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def _rd16(link, off: int):
    code, params = link.read16(off)
    if code != OK or params is None or len(params) < 5:
        return None
    return [int(w) & 0xFFFFFFFF for w in params[1:5]]

def read_region(link, off: int, length: int):
    """Read length bytes at window offset off via 16-byte blocks; return words or None."""
    assert off >= 0x400, "read below 0x400 would be a violation (and is not needed)"
    words = []
    for i in range(0, length, 16):
        blk = _rd16(link, off + i)
        if blk is None:
            return None
        words.extend(blk)
    return words

def words_to_bytes(words):
    out = bytearray()
    for w in words:
        out.extend(int(w & 0xFFFFFFFF).to_bytes(4, "little"))
    return bytes(out)

def compare(name, got: bytes, want: bytes, exempt: set):
    """Byte compare with an exemption set of absolute byte offsets in got."""
    mism = []
    n = min(len(got), len(want))
    if len(got) != len(want):
        return False, [(-1, f"length {len(got)} != {len(want)}")]
    for i in range(n):
        if i in exempt:
            continue
        if got[i] != want[i]:
            mism.append((i, f"{got[i]:02x} != {want[i]:02x}"))
            if len(mism) >= 8:
                break
    return (len(mism) == 0), mism

def do_check() -> int:
    m = load_json_manifest()
    fails = 0
    def chk(name, ok):
        nonlocal fails
        print(("PASS " if ok else "FAIL ") + name)
        if not ok:
            fails += 1
    for key, fn in (("placement_sha", "t350_trampoline_placement.bin"),
                    ("output_sha", "t350_trampoline_output.bin"),
                    ("install_sha", "t350_install.bin")):
        with open(IMG(fn), "rb") as f:
            b = f.read()
        chk(f"{fn} sha matches manifest ({key})", _sha(b) == m[key])
    # layout invariants (the manifest VAs are hex strings; parse them)
    place_va = int(m["placement_va"], 16)
    outp_va = int(m["output_va"], 16)
    inst_va = int(m["install_va"], 16)
    buf_va = int(m["buf_va"], 16)
    chk("buffer VA sits inside the output image span",
        buf_va == outp_va + m["part2_len"])
    chk("window offsets above 0x400",
        (place_va - REC_BASE) >= 0x400
        and (outp_va - REC_BASE) >= 0x400
        and (inst_va - REC_BASE) >= 0x400)
    chk("cap/record sizes", m["cap"] == 12 and m["rec_len"] == 24)
    print(f"integrity self-check: {4 - fails}/4 pass")
    return 0 if fails == 0 else 1

def do_run() -> int:
    m = load_json_manifest()
    # pinned artifact hashes first (fail closed)
    for key, fn in (("placement_sha", "t350_trampoline_placement.bin"),
                    ("output_sha", "t350_trampoline_output.bin"),
                    ("install_sha", "t350_install.bin")):
        with open(IMG(fn), "rb") as f:
            b = f.read()
        if _sha(b) != m[key]:
            print(f"INTEGRITY REFUSED (fail-closed): {fn} does not match the manifest {key}")
            return 2
    with open(IMG("t350_trampoline_placement.bin"), "rb") as f:
        PLACE = f.read()
    with open(IMG("t350_trampoline_output.bin"), "rb") as f:
        OUTP = f.read()
    with open(IMG("t350_install.bin"), "rb") as f:
        INST = f.read()

    place_off = int(m["placement_va"], 16) - REC_BASE
    outp_off = int(m["output_va"], 16) - REC_BASE
    inst_off = int(m["install_va"], 16) - REC_BASE
    buf_off = int(m["buf_va"], 16) - REC_BASE

    mod = _load_module()
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset, log_fn=print)
    link.reconnect("the T-351 integrity readback (read-only)")
    if not mod.brn_guard(mod._ZpLinkIO(link), print):
        print("INTEGRITY REFUSED: the .brn guard refused; nothing read")
        return 2

    overall = True
    # 1. the placement region - no exemptions
    got = read_region(link, place_off, len(PLACE))
    if got is None:
        print("INTEGRITY INCONCLUSIVE: the placement read failed (transport)")
        return 3
    ok, mism = compare("placement", words_to_bytes(got), PLACE, set())
    print("PLACEMENT 0x40E4E900 (432 B): " + ("MATCH" if ok else f"MISMATCH {mism}"))
    overall = overall and ok

    # 2. the output region - exemptions: the live header words + the WRITTEN records
    #    (the owner's rule: exclude the buffer's written records)
    hdr = read_region(link, buf_off, 16)
    if hdr is None:
        print("INTEGRITY INCONCLUSIVE: the buffer header read failed (transport)")
        return 3
    count = hdr[1]
    status = hdr[3]
    print(f"HEADER: SLOG={hdr[0]:#010x} count={count} cap={hdr[2]} status={status:#010x}")
    if hdr[0] != 0x474F4C53 or hdr[2] != 12:
        print("HEADER: not SLOG/cap-12 - INTEGRITY MISMATCH (the buffer region is not ours)")
        overall = False
    got = read_region(link, outp_off, len(OUTP))
    if got is None:
        print("INTEGRITY INCONCLUSIVE: the output read failed (transport)")
        return 3
    g = words_to_bytes(got)
    exempt = set()
    # live header words: count (offset 4) and status (offset 12) within the buffer
    base = buf_off - outp_off
    exempt.update({base + 4 + i for i in range(4)})      # count word
    exempt.update({base + 12 + i for i in range(4)})     # status word
    # the written records [0, count)
    for r in range(min(count, 12)):
        rbase = base + 16 + r * 24
        exempt.update(range(rbase, rbase + 24))
    # record 0 W0 when count==0 is the install counter (expect seed+2)
    if count == 0:
        exempt.update(range(base + 16, base + 20))
    ok, mism = compare("output", g, OUTP, exempt)
    print(f"OUTPUT 0x40E4EB00 (416 B, exempting the live header words + records [0,{count}) "
          + ("MATCH" if ok else f"MISMATCH {mism}"))
    overall = overall and ok
    if count == 0:
        # the install counter word must be seed+2 (0x5A5A0002) - checked, not exempted blindly
        ctr = int.from_bytes(g[base + 16: base + 20], "little")
        cok = ctr == 0x5A5A0002
        print(f"INSTALL COUNTER (record-0 W0, count==0): {ctr:#010x} "
              + ("== seed+2 OK" if cok else "UNEXPECTED"))
        overall = overall and cok
    # the unwritten records must still hold the NOTHING-COPIED sentinel
    for r in range(count, 12):
        rbase = base + 16 + r * 24
        words = [int.from_bytes(g[rbase + 4 * w: rbase + 4 * w + 4], "little") for w in range(6)]
        sent_ok = all(w == 0xA5C3C3A5 for w in words)
        if not sent_ok:
            print(f"UNWRITTEN RECORD {r}: sentinel broken {['%08x' % w for w in words]}")
            overall = False
    if count < 12:
        print(f"UNWRITTEN RECORDS [{count},12): sentinel " + ("INTACT" if overall else "see above"))

    # 3. the install image - no exemptions
    got = read_region(link, inst_off, len(INST))
    if got is None:
        print("INTEGRITY INCONCLUSIVE: the install read failed (transport)")
        return 3
    ok, mism = compare("install", words_to_bytes(got), INST, set())
    print("INSTALL 0x40E4EF10 (384 B): " + ("MATCH" if ok else f"MISMATCH {mism}"))
    overall = overall and ok

    print("=" * 60)
    print("INTEGRITY VERDICT: " + ("PASS - all installed blocks byte-identical "
          "(the exemptions being exactly the live buffer words)" if overall
          else "MISMATCH - the round's outcome is INCONCLUSIVE (integrity), "
               "whatever the buffer shows"))
    try:
        link.close()
    except Exception:
        pass
    return 0 if overall else 1

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run", action="store_true", help="the read-only pass")
    ap.add_argument("--check", action="store_true", help="constants only, no USB")
    args = ap.parse_args()
    if args.check:
        return do_check()
    if not args.run:
        print(__doc__)
        return 0
    return do_run()

if __name__ == "__main__":
    sys.exit(main())
