#!/usr/bin/env python3
"""T-305 N8 control: "0x400874E8 shows no reset sequence (no self-branch)".

Scanner under audit: tests/t302-validation.py check_v8() over
[0x400874E8, 0x40087568): no B/BL/BLX(imm) targets the entry, every
unconditional B is forward (or the tail to 0x4006A064), BL targets exactly
{0x40069E64, 0x4006A064}.  Re-invoked unchanged on planted in-memory copies:
  P1 `b 0x400874E8` (loop to entry) at 0x40087548          -> must bite
  P2 `b .` (self-loop) at 0x40087548                        -> must bite
  P3 `bne .` (conditional spin) at 0x40087548               -> must bite
  P4 a store to a hypothetical reset register in place of `mov r2,r0`
     (str r0,[r3]) at 0x4008754C                            -> BLIND (expected):
     a reset requested by an MMIO write is not a control-flow feature, which
     is why the N8 grade is a scoped UNKNOWN and must stay one.
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True  # never leave caches beside imported originals
spec = importlib.util.spec_from_file_location("t305c", os.path.join(HERE, "t305-common.py"))
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


def enc_b(va, target, cond=0xE):
    return (cond << 28) | (0b101 << 25) | (((target - va - 8) >> 2) & 0xFFFFFF)


def main():
    R = C.Report()
    upd = C.load("upd")
    f = C.t302_run(upd, ["check_v8"])
    R.check("t302 V8 on original", f == [], str(f))
    for name, word, want_bite in (("P1 b entry", enc_b(0x40087548, 0x400874E8), True),
                                  ("P2 b .", enc_b(0x40087548, 0x40087548), True),
                                  ("P3 bne .", enc_b(0x40087548, 0x40087548, cond=0x1), True)):
        p = bytearray(upd); C.put32(p, 0x40087548, word)
        f = C.t302_run(bytes(p), ["check_v8"])
        R.check(name + " -> V8 bites", (f != []) == want_bite, str(f))
    p = bytearray(upd); C.put32(p, 0x4008754C, 0xE5830000)      # str r0,[r3]
    f = C.t302_run(bytes(p), ["check_v8"])
    R.check("P4 MMIO-store reset request -> V8 BLIND (expected)", f == [], str(f))
    return R.finish()


if __name__ == "__main__":
    sys.exit(main())
