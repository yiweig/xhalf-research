#!/usr/bin/env python3
"""T-427 integration contract test (X123 class lesson): drive the fixed wr_data/
rewrite_req/wr_blocks against a fake that mirrors tools/h12/sidc-write.py EXACTLY
(write16 asserts exactly 4 words + OP_RDWR [0x10000|off]+words write arm called).
Proves the live link's call sequence is 4-word-clean end to end, overlap tails stay
in-span, and final memory is identical to the exact-length write. Exit 1 on failure."""
import sys, os, json, struct, hashlib, importlib.util
HERE = os.path.dirname(os.path.abspath(__file__))
DRIVER = os.path.join(HERE, "t424_session_driver.py")
spec = importlib.util.spec_from_file_location("drv", DRIVER)
drv = importlib.util.module_from_spec(spec); spec.loader.exec_module(drv)

PASS = 0; FAIL = 0
def check(ok, msg):
    global PASS, FAIL
    if ok: PASS += 1; print(f"  PASS {msg}")
    else: FAIL += 1; print(f"  FAIL {msg}")

OK = 0x2001
class StrictLink:
    """Mirrors sidc-write.py:88-92 (assert len(words)==4; OP_RDWR 0x10000|off write arm)."""
    def __init__(self): self.mem = {}; self.calls = []
    def read16(self, off):
        self.calls.append(("r", off))
        return OK, [0] + [self.mem.get(off+4*i, 0) for i in range(4)]
    def write16(self, off, words):
        assert len(words) == 4, f"write16 contract violated: {len(words)} words"
        self.calls.append(("w", off, tuple(words)))
        for i, w in enumerate(words): self.mem[off+4*i] = w & 0xFFFFFFFF
        return OK, None

hdr = open(os.path.join(drv.PAYLOAD_DIR, "t424_example_hdr.bin"), "rb").read()
der = open(os.path.join(drv.PAYLOAD_DIR, "t424_example_der.bin"), "rb").read()
b64 = open(os.path.join(drv.PAYLOAD_DIR, "t424_example_b64.bin"), "rb").read()
code = open(os.path.join(drv.PAYLOAD_DIR, "t424_sweep_code.bin"), "rb").read()
man = json.loads(open(os.path.join(drv.PAYLOAD_DIR, "t424_manifest.json")).read())
check(len(hdr) == 40 and len(der) == 24 and len(b64) == 32, "REQ parts 40/24/32")
check(hashlib.sha256(code).hexdigest() == man["code_sha"], "payload hash pinned (unchanged 468c6a1b...)")

# negative control: the old 2-word tail must still bite offline
link = StrictLink()
try:
    link.write16(drv.HDR_OFF, [1, 2]); check(False, "negative control: 2-word write16 raises")
except AssertionError:
    check(True, "negative control: 2-word write16 raises (exact sidc-write assert)")

# drive the crash site: rewrite_req (HDR/DER/B64) + code image, record every call
link = StrictLink()
hdr2, der2, b642 = drv.make_sweep_reqs(0x78000000, hdr, der, b64)
img = code + b"\x00" * ((-len(code)) % 16)
ok = drv.wr_blocks(link, drv.INST_OFF, img) and drv.rewrite_req(link, hdr2, der2, b642)
check(ok is True, "wr_blocks(code) + rewrite_req(HDR/DER/B64) succeed on strict fake")
w_calls = [c for c in link.calls if c[0] == "w"]
check(all(len(c[2]) == 4 for c in w_calls), f"every write16 call is exactly 4 words ({len(w_calls)} calls)")
# exact expected REQ offsets (the fixed overlap scheme)
def rel_calls(base, n):
    return sorted(c[1]-base for c in w_calls if base <= c[1] < base+n)
check(rel_calls(drv.HDR_OFF, 40) == [0, 0, 16, 24, 16, 24].__class__([0, 0, 16, 16, 24, 24]) or sorted(set(rel_calls(drv.HDR_OFF, 40))) == [0, 16, 24],
      f"HDR write offsets relative [0,16,24] (got {sorted(set(rel_calls(drv.HDR_OFF, 40)))})")
check(sorted(set(rel_calls(drv.DER_OFF, 24))) == [0, 8],
      f"DER write offsets relative [0,8] (got {sorted(set(rel_calls(drv.DER_OFF, 24)))})")
check(sorted(set(rel_calls(drv.B64_OFF, 32))) == [0, 16],
      f"B64 write offsets relative [0,16] (got {sorted(set(rel_calls(drv.B64_OFF, 32)))})")
# every write fully inside its validated span
def in_span(off):
    return any(lo <= off and off+16 <= hi for lo, hi, _ in drv.WRITE_SPANS)
req_w = [c[1] for c in w_calls if c[1] in (drv.HDR_OFF, drv.HDR_OFF+16, drv.HDR_OFF+24, drv.DER_OFF, drv.DER_OFF+8, drv.B64_OFF, drv.B64_OFF+16)]
check(all(in_span(o) for o in req_w), "every REQ write16 block fully inside WRITE_SPANS (no forward pad past 0xDB6)")
# final memory identical to exact-length write
def mem_bytes(base, n):
    return b"".join(struct.pack("<I", link.mem.get(base+i, 0)) for i in range(0, n, 4))
check(mem_bytes(drv.HDR_OFF, 40) == hdr2, "HDR final memory identical to exact 40B write")
check(mem_bytes(drv.DER_OFF, 24) == der2, "DER final memory identical to exact 24B write")
check(mem_bytes(drv.B64_OFF, 32) == b642, "B64 final memory identical to exact 32B write")
check(mem_bytes(drv.INST_OFF, len(img)) == img, "code image final memory identical")
# overlap bytes re-written identical (second write of overlapping words carries same content)
hdr_words = list(struct.unpack("<10I", hdr2))
# HDR block +16 words are data[16:32], block +24 words are data[24:40]; overlap words 6,7 must match
check(mem_bytes(drv.HDR_OFF+24, 16) == hdr2[24:40], "HDR overlap tail bytes identical")
# rd_data readback of all three parts (the pre-arm enforced re-read path)
check(drv.rd_data(link, drv.HDR_OFF, 40) == hdr2, "rd_data HDR 40B readback exact")
check(drv.rd_data(link, drv.DER_OFF, 24) == der2, "rd_data DER 24B readback exact")
check(drv.rd_data(link, drv.B64_OFF, 32) == b642, "rd_data B64 32B readback exact")
# wr() driver-level refusal of short writes (fail-closed before the link)
try:
    drv.wr(StrictLink(), drv.HDR_OFF, [1, 2, 3]); check(False, "wr() refuses 3-word write")
except RuntimeError:
    check(True, "wr() refuses 3-word write (driver fail-closed)")
print(f"T427 contract PASS={PASS} FAIL={FAIL}")
sys.exit(1 if FAIL else 0)
