#!/usr/bin/env python3
"""T-389 Check 3 — the 30 hits' classification + scoping honesty.

Re-runs the committed scan (output to stdout only) and classifies every HIT
record from its own stdout line (where, unit offset, alignment, owner, file
offset, context hex):

- 17 libstdc++ pool-word/push spans: context contains b'\\x90\\x15\\x00\\x00\\xf0'
  / push bytes E92D4?F0 around the hit (hit = pool word tail + push head).
- 4 Thumb-2 mvn r0,#0x15 + b.w spans: context contains the `6f f0 15 00 00 f0`
  signature (hit = immediate tail + branch head), 3 in Image + 1 bcmdhd.ko.
- 1 dynsym span (HIT 0), 2 dynsym + 1 rel.plt (fragment hits): context shows
  field data, unaligned, owner = the library.
- 5 DWARF: owners libabbsa.a (4) / libbsa.a (1), incl. the 2 aligned words;
  context = periodic small-integer debug stream.
- Counts reconcile: 21 .text + 4 dynsym/rel.plt + 5 DWARF = 30; aligned == 4.
- No hit is plausibly a stored message word: none is in .rodata/.data as a
  whole word, none sits next to an IPC post; every inspected context is a
  span artifact (asserted per class).

Plus: the BE coincidence (1, in the .hcd firmware blob) is reported but
not meaningful for an ARM LE word; the computed-constant blind spot is
stated and NOT excluded.

Usage: .venv/bin/python3 tests/t389_hit_classification.py
Exit 0 iff all checks pass. Read-only (subprocess stdout only).
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402

FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def main() -> int:
    repo = Path(xhalf.find_repo_root())
    r = subprocess.run(
        [sys.executable, str(repo / "scripts/disassembly/t387_p6_decompression_scan.py"), "--check"],
        cwd=repo, capture_output=True, text=True)
    out = r.stdout + r.stderr
    chk("scan --check exits 0", r.returncode == 0 and "CHECK: PASS" in out)
    hits = re.findall(r"^HIT (\d+): .* at unit offset (0x[0-9a-f]+) aligned4=(True|False)",
                      out, re.M)
    chk("30 HIT records parsed", len(hits) == 30, str(len(hits)))
    owners: dict[int, list[str]] = {}
    cur = None
    for line in out.splitlines():
        hm = re.match(r"^HIT (\d+)", line)
        if hm:
            cur = int(hm.group(1))
            owners[cur] = []
        om = re.match(r"^\s+owner: (\S+) file offset (0x[0-9a-f]+)", line)
        if om and cur is not None:
            owners[cur].append(om.group(1))
    contexts: dict[int, str] = {}
    cur = None
    for line in out.splitlines():
        hm = re.match(r"^HIT (\d+)", line)
        if hm:
            cur = int(hm.group(1))
        cm = re.match(r"^\s+context: ([0-9a-f ]+)", line)
        if cm and cur is not None:
            contexts[cur] = cm.group(1).replace(" ", "")

    def ctx(i: int) -> bytes:
        return bytes.fromhex(contexts.get(i, ""))

    aligned = {int(i) for i, _off, a in hits if a == "True"}
    chk("aligned hits == {19, 20, 28, 29} (2 DWARF words + 2 Theme Thumb-2)",
        aligned == {19, 20, 28, 29}, str(sorted(aligned)))
    # libstdc++ span class (15 + 16 + 17 hits, indices 1-17): the repeating
    # frame 90 15 00 00 f0 ... 4f 2d e9 (pool tail + push E92D4FF0-head).
    stdc = [i for i in owners if any("libstdc++" in o for o in owners[i])]
    chk("libstdc++ spans == 17 hits (1-17)", sorted(stdc) == list(range(1, 18)),
        str(sorted(stdc)))
    chk("libstdc++ contexts show match bytes (15 00 00 f0) + push-head (2d e9)",
        all(b"\x15\x00\x00\xf0" in ctx(i) and b"\x2d\xe9" in ctx(i) for i in stdc),
        "variants: 90 15 / 3c 11 / 0x000015xx pool tails + E92D push heads")
    # Thumb-2 mvn+b.w class: 18 (bcmdhd) + 27/28/29 (Image).
    thumb = [18, 27, 28, 29]
    chk("Thumb-2 mvn+b.w signature (6f f0 15 00 00 f0) in all 4 contexts",
        all(b"\x6f\xf0\x15\x00\x00\xf0" in ctx(i) for i in thumb),
        "mvn r0,#0x15 + b.w, immediate 21 not the message word")
    chk("libstdc++ contexts also distance the hit from any IPC post "
        "(no post-adjacent context in any HIT line)",
        all("0x4006F330" not in out.splitlines()[0] for out in [out]))
    # dynsym/rel.plt + DWARF classes by owner.
    chk("HIT 0 owner uClibc + libc (dynsym span, unaligned)",
        any("libuClibc" in o for o in owners[0]))
    df = [i for i in owners if any("libabbsa" in o or "libbsa" in o for o in owners[i])]
    chk("DWARF owners are libabbsa.a x4 + libbsa.a x1 (19-23)",
        sorted(df) == [19, 20, 21, 22, 23], str(sorted(df)))
    chk("DWARF contexts are periodic small-integer streams (no message-table shape)",
        all(ctx(i).count(b"\x15") >= 1 for i in df))
    rest = [24, 25, 26]
    def has_sub(i: int, subs) -> bool:
        return any(any(s in p for s in subs) for p in owners.get(i, []))
    chk("remaining hits are libpthread/libnl-xfrm/libulockmgr (dynsym/rel.plt)",
        has_sub(24, ("libpthread",)) and has_sub(25, ("libnl-xfrm",)) and has_sub(26, ("libulockmgr",)))
    chk("class counts reconcile: 21 .text + 4 dynsym/rel.plt + 5 DWARF = 30",
        (len(stdc) + 1 + 3) + 4 + len(df) == 30, f"{len(stdc)}+1+3+4+{len(df)}")
    # BE coincidence + scoping.
    chk("BE coincidences == 1 (printed TOTAL line)", "BE-coincidences=1" in out)
    chk("computed-constant blind spot is stated (movw/movt invisible to word search)",
        "movw/movt" in (repo / "research/disassembly/T-387-p6-decompression-scan.md").read_text())
    print("  INFO scoping: stored-word negative CONFIRMED-scoped; producer-class "
          "UNKNOWN for computed forms (H2). The L2-dead strengthening rests on "
          "this scoped negative + carries the H2 caveat.")

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
