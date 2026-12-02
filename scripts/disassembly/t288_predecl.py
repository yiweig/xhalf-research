#!/usr/bin/env python3
"""T-288: the static pre-declaration for the F100 discriminator round.

The loader's own record (T-284 sections 4-5): the gate outputs AD0..ADC at
0x40000AD0, the ADC snapshot word at 0x40000C40, the 0x200-byte staged-window
snapshot at 0x40000C80, and the 0x24-byte second snapshot at 0x40000E80.
All four sit inside the APP image's first page, so the slice holds their
static (power-on) contents. This script computes those bytes, plus the APP
blob's first 0x200 bytes (the T-284 5.3-(b) comparison), and emits the
pre-declared decision table for the live round. Hash-gated, fail-closed.

Run: python3 -I scripts/disassembly/t288_predecl.py
"""
import hashlib
import json
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf

RANGES = [
    ("gate_outputs_AD0..ADC", 0x40000AD0, 0x40000AE0),
    ("adc_snapshot", 0x40000C40, 0x40000C44),
    ("window_snapshot_0x200", 0x40000C80, 0x40000E80),
    ("second_snapshot_0x24", 0x40000E80, 0x40000EA4),
]
BLOB_HEAD = (0x40E37C00, 0x40E37E00)   # the APP blob's first 0x200 (the (b) branch)
OUT = "research/disassembly/T-288-predecl.json"


def gate_parse(buf):
    """T-284 C4: the gate's arithmetic over a candidate 0x200-B header snapshot.

    AD0 = (w0C * wX) >> 9 ; AD4 = (wY + 0x1FF) >> 9 ; AD8 = w0C >> 9, with the
    knob-selected pair (w14, w1C) [knob bit1 = 0] or (w18, w20) [bit1 = 1].
    Returns both knob variants for pre-declaration; the live comparison uses
    the branch whose AD4 != 0 matches the runtime AD0..ADC words.
    """
    import struct
    if len(buf) < 0x24:
        return None
    w = struct.unpack_from("<9I", buf, 0)
    w0C, w14, w18, w1C, w20 = w[3], w[5], w[6], w[7], w[8]
    out = {}
    for tag, wx, wy in (("knob0", w14, w1C), ("knob1", w18, w20)):
        ad0 = ((w0C * wx) & 0xFFFFFFFF) >> 9
        ad4 = ((wy + 0x1FF) & 0xFFFFFFFF) >> 9
        ad8 = w0C >> 9
        out[tag] = {"AD0": ad0, "AD4": ad4, "AD8": ad8, "AD4_nonzero": ad4 != 0}
    return out


def main() -> int:
    sl = xhalf.get_slice("app")
    sl.verify()
    print(f"slice verified {sl.sha256} size {sl.size}")
    data = {"slice_sha256": sl.sha256, "ranges": {}, "blob_head": {},
            "decision_table": {
                "1_runtime_equals_slice_all_four":
                    "the loader's snapshot/gate did NOT run this boot => (a) is not the "
                    "measured-boot writer; REOPEN the writer question",
                "2_runtime_differs_and_window_parses_gate_consistent_AD4_ne_0":
                    "the gate ran on a real header => (a) CONFIRMED; T267-S1n flips",
                "3_runtime_differs_and_window_equals_blob_head":
                    "(b) - the T-284 5.3 loophole is real (the staged header embeds the blob)",
                "4_anything_else": "ANOMALY - stop and record",
            }}
    for name, lo, hi in RANGES:
        b = sl.read(sl.va_to_off(lo), hi - lo)
        entry = {"va": [f"{lo:#010x}", f"{hi:#010x}"], "len": hi - lo,
                 "hex": b.hex(), "sha256": hashlib.sha256(b).hexdigest()}
        if name == "window_snapshot_0x200":
            entry["gate_parse_of_static_bytes"] = gate_parse(b)
        data["ranges"][name] = entry
        print(f"{name}: [{lo:#010x},{hi:#010x}) {hi-lo} bytes "
              f"sha256 {entry['sha256'][:16]}...  head: {b[:16].hex()}")
        if entry.get("gate_parse_of_static_bytes"):
            print(f"   static gate-parse: {entry['gate_parse_of_static_bytes']}")
    b = sl.read(sl.va_to_off(BLOB_HEAD[0]), BLOB_HEAD[1] - BLOB_HEAD[0])
    data["blob_head"] = {"va": [f"{BLOB_HEAD[0]:#010x}", f"{BLOB_HEAD[1]:#010x}"],
                         "len": len(b), "hex_head_64": b[:64].hex(),
                         "sha256": hashlib.sha256(b).hexdigest()}
    print(f"blob head [{BLOB_HEAD[0]:#010x},+0x200): sha256 "
          f"{data['blob_head']['sha256'][:16]}...  head: {b[:16].hex()}")
    with open(OUT, "w") as fh:
        json.dump(data, fh, indent=1)
    print(f"pre-declaration written {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
