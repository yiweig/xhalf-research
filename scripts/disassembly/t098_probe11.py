#!/usr/bin/env python3
"""T-098 probe 11: (a) GET_DESCRIPTOR config branch (is the selected set served?);
(b) the mode-4 personality arm's USBHIDE.TXT use and what the parser writes."""
import sys
sys.path.insert(0, "scripts/disassembly")
from t098_lib import load, w, b, dis, check, FAIL, APP_BASE

buf = load()
print("=== A. GET_DESCRIPTOR dispatcher 0x401B98B4..0x401B9A10 ===")
dis(buf, 0x401B98B4, 0x401B9A10)

print("\n=== B. mode-4 personality arm 0x40523630..0x40523690 ===")
dis(buf, 0x40523630, 0x40523690)

print("\n=== C. sibling arm 0x405E2D00..0x405E2D60 ===")
dis(buf, 0x405E2D00, 0x405E2D60)

print("\n=== D. parser 0x4015CA94 head (USBHIDE/USBSTR loader) ===")
dis(buf, 0x4015CA94, 0x4015CB60)

print("\n%d failure(s)" % FAIL)
sys.exit(1 if FAIL else 0)
