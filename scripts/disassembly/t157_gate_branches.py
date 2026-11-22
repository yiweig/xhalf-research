#!/usr/bin/env python3
"""T-157: reachability of the two cmdTaskInit call sites.

The sealed T-143/T-145 reading treats 0x400F8758 as a "resume path" call that
is independent of the boot byte.  This script checks the actual CFG:

  sysAppInit 0x40003498
    ldrb r4,[0x40E38074]
    cmp  r4,#0
    beq  0x4000361C          ; byte == 0  -> full init branch
    bl   cmdTaskInit         ; byte != 0
    b    0x40003740          ; skip the full init branch entirely

  0x4000361C .. 0x400036FC   ; byte == 0 branch (long init)
    bl   appInit 0x400F86F4  ; at 0x40003700
        ...
        bl cmdTaskInit       ; at 0x400F8758, unconditional inside appInit

Checks:
  * the exact words of both decision points;
  * the only branch into [0x4000361C,0x40003704) is 0x40003608 (beq);
  * the only branch into appInit's body is 0x40003700;
  * cmdTaskInit's only B/BL/BLX callers are 0x4000360C and 0x400F8758;
  * appInit has no conditional branch/return before 0x400F8758;
  * the boot byte's only writer (0x400039BC) precedes the sysAppInit queueing
    (0x40003B40/0x40003B48) inside the same boot function;
  * the shell enable word [0x40FD1210+0x2AC] has one writer, in the Cmd task
    body (0x401EFC74), which both paths reach by creating the same task.
"""

from __future__ import annotations

import hashlib
import sys

import t157_lib as L

FAIL = 0


def chk(name, ok, detail=""):
    global FAIL
    if not L.check(name, ok, detail):
        FAIL += 1
    return ok


RANGES = {
    "sysAppInit decision [0x40003600,0x4000361C)": (
        0x40003600, 0x4000361C,
        "44b62d90669ecabace5505e0bd108819c3949edc70d71a0cca7db1d200d25715"),
    "sysAppInit call to appInit [0x400036F0,0x40003708)": (
        0x400036F0, 0x40003708, None),
    "appInit head..cmdTaskInit [0x400F86F4,0x400F875C)": (
        0x400F86F4, 0x400F875C,
        "6faa8497ed117f66b939f9a851323b545fb752aae60751b43b7a86c5dbc8e3d6"),
    "boot byte write + queue [0x400039A0,0x400039C4)": (
        0x400039A0, 0x400039C4,
        "6021f235390487b6b7c4e34efc91841332a61d9e438bc7c1d92ed3d05c7d37fa"),
    "sysAppInit queue tail [0x40003B34,0x40003B4C)": (
        0x40003B34, 0x40003B4C,
        "68978e9499acfca5f04b270a7deefd15317ad8639b279599b79979526f21f358"),
}


def check_ranges(s):
    print("== exact bytes")
    for name, (lo, hi, want) in RANGES.items():
        got = hashlib.sha256(s.read(s.va_to_off(lo), hi - lo)).hexdigest()
        if want is None:
            print("INFO  %s  sha256 %s" % (name, got))
            continue
        chk(name, got == want, got[:16] + "...")


def check_decision(s):
    print("== the sysAppInit decision")
    for va, want in {
        0x400035FC: 0xE59F3148,   # ldr r3,=0x40E38074
        0x40003600: 0xE5D34000,   # ldrb r4,[r3]
        0x40003604: 0xE3540000,   # cmp r4,#0
        0x40003608: 0x0A000003,   # beq 0x4000361C
        0x4000360C: 0xEB07B19F,   # bl cmdTaskInit
        0x40003618: 0xEA000048,   # b 0x40003740
        0x400036FC: 0xEB0003A6,   # bl 0x4000F688 (preceding call)
        0x40003700: 0xEB03D3FB,   # bl appInit 0x400F86F4
        0x400F8758: 0xEB03DD4C,   # bl cmdTaskInit (inside appInit)
    }.items():
        chk("word 0x%08X = 0x%08X" % (va, want), L.u32(s, va) == want,
            "0x%08X" % L.u32(s, va))

    # beq condition and target.
    br = L.branch(L.u32(s, 0x40003608), 0x40003608)
    chk("0x40003608 is beq 0x4000361C",
        br is not None and br[0] == "b" and br[1] == 0x0 and br[2] == 0x4000361C,
        repr(br))
    # Fallthrough goes to the direct call; the taken edge to the full init.
    br = L.branch(L.u32(s, 0x4000360C), 0x4000360C)
    chk("byte!=0 edge calls cmdTaskInit",
        br is not None and br[0] == "bl" and br[2] == L.CMD_TASK_INIT, repr(br))
    br = L.branch(L.u32(s, 0x40003618), 0x40003618)
    chk("byte!=0 edge jumps over the full-init block",
        br is not None and br[0] == "b" and br[2] == 0x40003740, repr(br))
    br = L.branch(L.u32(s, 0x40003700), 0x40003700)
    chk("byte==0 edge calls appInit 0x400F86F4",
        br is not None and br[0] == "bl" and br[2] == L.APPINIT, repr(br))
    br = L.branch(L.u32(s, 0x400F8758), 0x400F8758)
    chk("appInit calls cmdTaskInit unconditionally",
        br is not None and br[0] == "bl" and br[2] == L.CMD_TASK_INIT, repr(br))


def branches_in(s, lo, hi):
    out = []
    for va in range(lo, hi, 4):
        br = L.branch(L.u32(s, va), va)
        if br is not None:
            out.append((va, br))
    return out


def check_cfg(s):
    print("== branch-target membership")
    # 1. Every branch whose target lands inside the byte==0 block.
    lo, hi = 0x4000361C, 0x40003704
    inside = []
    for h in L.branch_census(s, range(lo, hi)):
        inside.append(h)
    chk("only beq 0x40003608 enters the byte==0 block",
        len(inside) == 1 and inside[0]["va"] == 0x40003608
        and inside[0]["target"] == 0x4000361C,
        repr([(hex(h["va"]), hex(h["target"])) for h in inside]))

    # 2. Every branch whose target lands inside appInit before the call.
    lo, hi = 0x400F86F4, 0x400F8758
    inside = L.branch_census(s, range(lo, hi))
    chk("only 0x40003700 enters appInit's body",
        len(inside) == 1 and inside[0]["va"] == 0x40003700
        and inside[0]["target"] == 0x400F86F4,
        repr([(hex(h["va"]), h["target"]) for h in inside]))
    chk("no branch/return in appInit before 0x400F8758",
        all(h["kind"] == "bl" for h in inside),
        repr([(hex(h["va"]), h["kind"]) for h in inside]))
    body = branches_in(s, 0x400F86F4, 0x400F8758)
    chk("every control-flow instruction before 0x400F8758 is a BL call",
        bool(body) and all(br[0] == "bl" for _, br in body),
        "%d branches, %d non-BL" % (len(body),
                                    sum(1 for _, br in body if br[0] != "bl")))

    # 2b. The byte==0 arm itself is straight-line (calls only) up to appInit.
    arm = branches_in(s, 0x4000361C, 0x40003700)
    chk("byte==0 arm reaches appInit through calls only",
        bool(arm) and all(br[0] == "bl" for _, br in arm),
        "%d branches, %d non-BL" % (len(arm),
                                    sum(1 for _, br in arm if br[0] != "bl")))

    # 3. cmdTaskInit callers, direct and pointer forms.
    calls = L.branch_census(s, [L.CMD_TASK_INIT])
    chk("cmdTaskInit has exactly two direct callers",
        sorted((h["va"], h["kind"]) for h in calls)
        == [(0x4000360C, "bl"), (0x400F8758, "bl")],
        repr([(hex(h["va"]), h["kind"]) for h in calls]))
    chk("no literal pointer to cmdTaskInit",
        s.literal_refs(L.CMD_TASK_INIT) == [])
    chk("no MOVW/MOVT pointer to cmdTaskInit",
        L.movw_movt_refs(s, [L.CMD_TASK_INIT]) == [])

    # 4. appInit callers, direct and pointer forms.
    calls = L.branch_census(s, [L.APPINIT])
    chk("appInit has exactly one direct caller (0x40003700)",
        [(h["va"], h["kind"]) for h in calls] == [(0x40003700, "bl")],
        repr([(hex(h["va"]), h["kind"]) for h in calls]))
    chk("no literal pointer to appInit", s.literal_refs(L.APPINIT) == [])
    chk("no MOVW/MOVT pointer to appInit",
        L.movw_movt_refs(s, [L.APPINIT]) == [])


def check_write_before_queue(s):
    print("== the boot byte is written before sysAppInit is queued")
    gate = L.access_census(s, L.GATE_BYTE, 1)
    stores = [h for h in gate if not h["is_load"]]
    chk("sole writer of 0x40E38074", [h["va"] for h in stores] == [0x400039BC],
        repr([(hex(h["va"]), h["op"]) for h in stores]))

    # No branch from before the write jumps past it.
    skipping = []
    for h in L.branch_census(s, range(0x400039BC + 1, 0x40003B4C)):
        if h["va"] < 0x400039BC and h["kind"] in ("b",):
            skipping.append(h)
    chk("no pre-write branch skips 0x400039BC",
        skipping == [], repr([(hex(h["va"]), hex(h["target"])) for h in skipping]))

    # The queue site: ldr r0,=sysAppInit; pop; b queue-helper.
    lit = L.ldr_literal(s, L.u32(s, 0x40003B40), 0x40003B40)
    chk("0x40003B40 loads sysAppInit", lit is not None and lit[2] == L.SYSAPPINIT,
        repr(lit))
    br = L.branch(L.u32(s, 0x40003B48), 0x40003B48)
    chk("0x40003B48 enqueues via 0x4001F8CC",
        br is not None and br[0] == "b" and br[2] == 0x4001F8CC, repr(br))

    # The queue helper stores the callback pointer.
    lit = L.ldr_literal(s, L.u32(s, 0x4001F8CC), 0x4001F8CC)
    chk("queue helper targets 0x40E4AEB4",
        lit is not None and lit[2] == 0x40E4AEB4, repr(lit))
    chk("queue helper 0x4001F8CC has one caller (0x40003B48)",
        [(h["va"], h["kind"]) for h in L.branch_census(s, [0x4001F8CC])]
        == [(0x40003B48, "b")])
    chk("job dispatcher 0x40049D88 has one caller (0x4001F8D4)",
        [(h["va"], h["kind"]) for h in L.branch_census(s, [0x40049D88])]
        == [(0x4001F8D4, "b")])

    # sysAppInit has no direct caller and exactly one pointer reference.
    chk("sysAppInit has no direct B/BL caller",
        L.branch_census(s, [L.SYSAPPINIT]) == [])
    refs = s.literal_refs(L.SYSAPPINIT)
    chk("sysAppInit pointer only at 0x40003B40",
        sorted(h["va"] for h in refs) == [0x40003B40],
        repr([hex(h["va"]) for h in refs]))
    chk("no MOVW/MOVT reference to sysAppInit",
        L.movw_movt_refs(s, [L.SYSAPPINIT]) == [])

    # Both boot-byte reads inside the boot function follow the write.
    after = [h["va"] for h in gate if h["is_load"] and h["va"] > 0x400039BC
             and h["va"] < 0x40003B4C]
    chk("in-function readers follow the write",
        after == [0x40003A18, 0x40003A70], repr([hex(x) for x in after]))


def check_task_body(s):
    print("== the enable word is set by the Cmd task body on either path")
    chk("cmdTaskInit creates a task named Cmd",
        L.ldr_literal(s, L.u32(s, 0x401EFCD4), 0x401EFCD4)[2] == 0x40B311BA,
        read_cstr(s, 0x40B311BA))
    chk("Cmd string is exactly 'Cmd'", read_cstr(s, 0x40B311BA) == "Cmd")
    lit = L.ldr_literal(s, L.u32(s, 0x401EFCCC), 0x401EFCCC)
    chk("cmdTaskInit task body is 0x401EFC38",
        lit is not None and lit[2] == 0x401EFC38, repr(lit))
    br = L.branch(L.u32(s, 0x401EFC44), 0x401EFC44)
    chk("task body calls 0x40295888",
        br is not None and br[0] == "bl" and br[2] == 0x40295888, repr(br))
    br = L.branch(L.u32(s, 0x402958F8), 0x402958F8)
    chk("0x40295888 tails to 0x401EFC70",
        br is not None and br[0] == "b" and br[2] == 0x401EFC70, repr(br))
    lit = L.ldr_literal(s, L.u32(s, 0x401EFC70), 0x401EFC70)
    chk("0x401EFC70 loads 0x40FD1210",
        lit is not None and lit[2] == 0x40FD1210, repr(lit))
    d = L._single_transfer(L.u32(s, 0x401EFC74))
    chk("0x401EFC74 stores the enable word at +0x2AC",
        d is not None and d["op"] == "str" and d["rn"] == 3 and d["imm"] == 0x2AC,
        repr(d))

    hits = L.access_census(s, 0x40FD1210 + 0x2AC, 4)
    chk("sole writer of the shell enable word",
        sorted(h["va"] for h in hits if not h["is_load"]) == [0x401EFC74],
        repr([(hex(h["va"]), h["op"]) for h in hits]))


def read_cstr(s, va, limit=64):
    out = bytearray()
    off = s.va_to_off(va)
    for i in range(limit):
        b = s.read(off + i, 1)[0]
        if b == 0:
            break
        out.append(b)
    return out.decode("ascii", "replace")


def main():
    s = L.load_slice()
    print("# T-157 gate-branch checks")
    print("# slice app sha256 %s (%d B)" % (s.sha256, s.size))
    check_ranges(s)
    check_decision(s)
    check_cfg(s)
    check_write_before_queue(s)
    check_task_body(s)
    print("\n# result: %s" % ("PASS" if FAIL == 0 else "FAIL (%d checks)" % FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
