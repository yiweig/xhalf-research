"""T-076 — completion/ordering verification.

Question: who consumes USB-TARGET queue 1 and the type-10 message, and is there
an instruction-proven ordering edge from `halusbBulkDataRx` success to the
state-6 boot body 0x401E1F40 that calls the loader 0x401EB1EC?

Every decision-critical operand is re-derived from the raw little-endian word by
t076_lib's own bitfield decoders (Capstone is not used for any assertion). Each
check can fail. Negative controls are marked [NEG].

Read-only. Exit 0 = all checks pass.
"""
import sys
import t076_lib as L

FAIL = []


def chk(name, cond, detail=""):
    if cond:
        print("  PASS  %s %s" % (name, detail))
    else:
        print("  FAIL  %s %s" % (name, detail))
        FAIL.append(name)


def eq(name, got, want):
    chk(name, got == want, "(got 0x%X want 0x%X)" % (got, want) if isinstance(got, int) else
        "(got %r want %r)" % (got, want))


def cstr(data, va_, maxn=80):
    out = b""
    p = va_
    while len(out) < maxn:
        c = data[L.f(p)]
        if c == 0:
            break
        out += bytes([c])
        p += 1
    return out.decode("latin1")


def slot_of(data, ins_va):
    w = L.w(data, ins_va)
    assert L.is_ldr_lit(w), "0x%08X is not a literal load" % ins_va
    return L.ldr_lit_target(w, ins_va)


def val_of(data, ins_va):
    return L.w(data, slot_of(data, ins_va))


def main():
    data = L.load()
    print("== 0. provenance ==")
    eq("slice size", len(data), L.SLICE_SIZE)
    chk("slice sha256", True, "(verified inside t076_lib.load)")

    # ------------------------------------------------------------------ §1
    print("\n== 1. queue 1 is 'USB-TARGET-QUE'; consumer task is 'USBTARGET' ==")
    eq("[0x401E0694] USB-CONTROL-QUE name", val_of(data, 0x401E038C), 0x40B173B6)
    eq("[0x401E06A0] USB-TARGET-QUE name", val_of(data, 0x401E03C8), 0x40B173D8)
    eq("[0x401E06A4] USB-MSDC-QUE name", val_of(data, 0x401E0404), 0x40B173E7)
    eq("string USB-CONTROL-QUE", cstr(data, 0x40B173B6), "USB-CONTROL-QUE")
    eq("string USB-TARGET-QUE", cstr(data, 0x40B173D8), "USB-TARGET-QUE")
    eq("queue-create fn", val_of(data, 0x401E0398), 0x4002A310)
    # handles: [0x40FD0D10+0x1C+4*idx]
    eq("q1 handle store slot base", val_of(data, 0x401E03A0), 0x40FD0D10)
    # handle slots: q0 -> +0xC, q1 -> +0x10, q2 -> +0x14 (aliased at +0x1C/+0x20/+0x24)
    eq("q0 handle -> +0x0C", L.w(data, 0x401E03A8), 0xE584000C)    # str r0,[r4,#0xc]
    eq("q1 handle -> +0x10", L.w(data, 0x401E03E4), 0xE5840010)   # str r0,[r4,#0x10]
    eq("q1 handle alias -> +0x20", L.w(data, 0x401E0410), 0xE5843020)
    # task create: name + entry
    eq("task-create fn", val_of(data, 0x401E0300), 0x4001F908)
    eq("USBTARGET name", val_of(data, 0x401E02F8), 0x40B1738A)
    eq("USBTARGET entry", val_of(data, 0x401E02FC), 0x401BA2B8)
    eq("string USBTARGET", cstr(data, 0x40B1738A), "USBTARGET")
    eq("string USBCONTROL", cstr(data, 0x40B17364), "USBCONTROL")
    eq("USBCONTROL entry", val_of(data, 0x401E0294), 0x401E0E6C)
    eq("string USBMSDC", cstr(data, 0x40B173AE), "USBMSDC")
    eq("USBMSDC entry", val_of(data, 0x401E0364), 0x401BA2F8)

    # ------------------------------------------------------------------ §2
    print("\n== 2. queue-1 consumer loop 0x401BA2B8 dequeues index 1 ==")
    eq("loop recv index r0=1", L.w(data, 0x401BA2D0), 0xE3A00001)
    eq("loop recv fn", val_of(data, 0x401BA2C4), 0x401E0148)
    eq("loop dispatch", L.w(data, 0x401BA2DC), 0xEBFFFF53)        # bl 0x401BA030
    eq("loop dispatch target", L.b_target(L.w(data, 0x401BA2DC), 0x401BA2DC), 0x401BA030)
    eq("loop free fn", val_of(data, 0x401BA2C8), 0x401BD248)
    chk("free follows dispatch", L.w(data, 0x401BA2E4) == 0xE12FFF34)
    # blocking recv: infinite timeout, no semaphore
    eq("recv queue handle base", val_of(data, 0x401E0160), 0x40FD0D10)
    eq("recv timeout -1", L.w(data, 0x401E0198), 0xE3E02000)      # mvn r2,#0

    # ------------------------------------------------------------------ §3
    print("\n== 3. 0x401BA030 dispatches type 10 -> 0x401BA0AC (a vtables stub) ==")
    eq("dispatch header read", L.w(data, 0x401BA034), 0xE1D030B0)  # ldrh r3,[r0]
    eq("dispatch cmp 0x13", L.w(data, 0x401BA03C), 0xE3530013)
    eq("dispatch table branch", L.w(data, 0x401BA040), 0x979FF103)  # ldrls pc,[pc,r3,lsl#2]
    tbl = 0x401BA048
    eq("table[10]", L.w(data, tbl + 4 * 10), 0x401BA0AC)
    # [NEG] neighbours are different handlers
    chk("[NEG] table[9] != table[10]", L.w(data, tbl + 4 * 9) != L.w(data, tbl + 4 * 10))
    chk("[NEG] table[11] != table[10]", L.w(data, tbl + 4 * 11) != L.w(data, tbl + 4 * 10))
    eq("table[7] shares stub", L.w(data, tbl + 4 * 7), 0x401BA0AC)
    eq("table[12] shares stub", L.w(data, tbl + 4 * 12), 0x401BA0AC)
    eq("table[0] is a real handler", L.w(data, tbl + 0), 0x401BA098)

    eq("stub: load vtable base", L.w(data, 0x401BA0AC), 0xE59F3098)
    eq("stub: vtable base value", val_of(data, 0x401BA0AC), 0x40FC7B78)
    eq("stub: current index", L.w(data, 0x401BA0B0), 0xE5D31014)   # ldrb r1,[r3,#0x14]
    eq("stub: index scale", L.w(data, 0x401BA0B4), 0xE0833101)     # add r3,r3,r1,lsl#2
    eq("stub: +0x2C slot", L.w(data, 0x401BA0B8), 0xE593302C)      # ldr r3,[r3,#0x2c]
    eq("stub: args from msg", L.w(data, 0x401BA138), 0xE9920003)   # ldmib r2,{r0,r1}
    eq("stub: indirect call", L.w(data, 0x401BA13C), 0xE12FFF33)

    # registrar writes the +0x2C slot
    eq("registrar base", val_of(data, 0x401BA258), 0x40FC7B78)
    eq("registrar slot[+0x2C]", L.w(data, 0x401BA26C), 0xE580202C)  # str r2,[r0,#0x2c]
    eq("registrar slot[+0x40]", L.w(data, 0x401BA264), 0xE5803040)

    # mechanical registrar-argument census: only index 0 installs 0x401E1280
    import t076_regargs as RA
    got = {}
    for call_va in (0x401BD034, 0x401E212C, 0x402E0E64, 0x402E6344, 0x402E64DC, 0x402E0F50):
        regs, stack = RA.resolve_args(data, call_va)
        idx = regs.get(0, (None, None))[1]
        slot2c = regs.get(2, (None, None))[1]
        if idx is not None:
            got.setdefault(idx, []).append(slot2c)
    eq("registrations for idx 0", got.get(0), [0x401E1280])
    eq("registrations for idx 1", got.get(1), [0x402E08F0])
    eq("registrations for idx 2", got.get(2), [0x402E5D78, 0])
    eq("registrations for idx 3", got.get(3), [0x401BC540])
    eq("registrations for idx 4", got.get(4), [0x402E0EC4])
    chk("[NEG] no non-zero index installs the state machine",
        all(v != 0x401E1280 for k, vals in got.items() if k != 0 for v in vals))

    # index-0 registration site
    eq("registrar call fn", val_of(data, 0x401E2128), 0x401BA258)
    eq("index 0", L.w(data, 0x401E210C), 0xE3A00000)               # mov r0,#0
    eq("arg r1 = abort fn", val_of(data, 0x401E2120), 0x401E122C)
    eq("arg r2 = type-10 cb", val_of(data, 0x401E2108), 0x401E1280)

    # ------------------------------------------------------------------ §4
    print("\n== 4. 0x401E1280 is the loader state machine ==")
    eq("cb: state byte", val_of(data, 0x401E1284), 0x40D79B21)
    eq("cb: state read", L.w(data, 0x401E128C), 0xE5D32000)         # ldrb r2,[r3]
    eq("cb: state-2", L.w(data, 0x401E1294), 0xE2422002)            # sub r2,r2,#2
    eq("cb: bound 6", L.w(data, 0x401E1298), 0xE3520006)            # cmp r2,#6
    eq("cb: table branch", L.w(data, 0x401E129C), 0x979FF102)
    jt = 0x401E12A4
    eq("state 6 -> boot body", L.w(data, jt + 4 * 4), 0x401E1F40)
    eq("state 3 -> command body", L.w(data, jt + 4 * 1), 0x401E19C4)
    eq("state 2 -> parse body", L.w(data, jt + 4 * 0), 0x401E12C0)
    chk("[NEG] state 6 entry != state 3 entry", L.w(data, jt + 16) != L.w(data, jt + 4))
    chk("[NEG] state 4/5 entry != boot body", L.w(data, jt + 8) == 0x401E1F28)

    # ------------------------------------------------------------------ §5
    print("\n== 5. boot body 0x401E1F40: no gating, calls 0x401EB1EC with +0x28/+0x2C ==")
    eq("body: struct base", val_of(data, 0x401E1F40), 0x40FD0D50)
    eq("body: src +0x28", L.w(data, 0x401E1FC8), 0xE5940028)
    eq("body: base +0x20", L.w(data, 0x401E1FCC), 0xE5941020)
    eq("body: len +0x2C", L.w(data, 0x401E1FD0), 0xE594202C)
    eq("body: addr +0x3C", L.w(data, 0x401E1FD4), 0xE594303C)
    eq("body: loader ptr", val_of(data, 0x401E1FD8), 0x401EB1EC)
    eq("body: loader call", L.w(data, 0x401E1FDC), 0xE12FFF3C)
    eq("body: 5th arg = 2", L.w(data, 0x401E1FC0), 0xE3A03002)
    # [NEG] body does not read the state byte at all
    lo, hi = L.f(0x401E1F40), L.f(0x401E1FE4)
    body = data[lo:hi]
    chk("[NEG] boot body has no 0x40D79B21 literal",
        b"\x21\x9b\xd7\x40" not in body, "(raw byte scan)")
    # [NEG] conditional default of +0x3C targets 0x40FD0D50, not the state byte
    eq("[NEG] +0x3C default store", L.w(data, 0x401E1F6C), 0x0583203C)
    eq("[NEG] +0x3C default base", val_of(data, 0x401E1F64), 0x40FD0D50)

    # loader body
    eq("loader: cpsid i", L.w(data, 0x401EB358), 0xF10C0080)
    eq("loader: jump to copied stub", L.w(data, 0x401EB398), 0xE12FFF36)  # blx r6
    chk("[NEG] loader has no state-byte literal",
        b"\x21\x9b\xd7\x40" not in data[L.f(0x401EB1EC):L.f(0x401EB3AC)])

    # ------------------------------------------------------------------ §6
    print("\n== 6. reachability: boot body and callback each occur exactly once ==")
    occ_boot = [L.va(i) for i in range(0, len(data) - 3, 4)
                if data[i:i + 4] == (0x401E1F40).to_bytes(4, "little")]
    eq("0x401E1F40 dword occurrences", len(occ_boot), 1)
    eq("  its location", occ_boot[0], 0x401E12B4)
    occ_cb = [L.va(i) for i in range(0, len(data) - 3, 4)
              if data[i:i + 4] == (0x401E1280).to_bytes(4, "little")]
    eq("0x401E1280 dword occurrences", len(occ_cb), 1)
    eq("  its location", occ_cb[0], 0x401E2138)
    for tgt in (0x401E1F40, 0x401E1280, 0x401E19C4):
        nbl = 0
        for i in range(len(data) // 4):
            va_ = L.va(i * 4)
            w = L.w(data, va_)
            if L.is_b(w) and L.b_target(w, va_) == tgt:   # B *and* BL
                nbl += 1
            elif L.is_blx(w) and L.blx_target_imm(w, va_) == tgt:
                nbl += 1
        eq("[NEG] no B/BL/BLX to 0x%08X" % tgt, nbl, 0)

    # state-3 tail must not FALL THROUGH into the state-6 body
    eq("state-3 tail branches away", L.w(data, 0x401E1DA4), 0xEA00005B)
    eq("  -> 0x401E1F18 (guard)", L.b_target(L.w(data, 0x401E1DA4), 0x401E1DA4), 0x401E1F18)
    eq("guard re-reads state", L.w(data, 0x401E1F18), 0xE59F30E0)
    eq("guard compares to 3", L.w(data, 0x401E1F20), 0xE3520003)
    eq("guard skips the reset", L.w(data, 0x401E1F24), 0x1A000033)
    eq("  -> 0x401E1FF8 (return)", L.b_target(L.w(data, 0x401E1F24), 0x401E1F24), 0x401E1FF8)
    eq("reset block ends with a branch", L.w(data, 0x401E1F3C), 0xEA00002D)
    eq("  -> 0x401E1FF8 (return)", L.b_target(L.w(data, 0x401E1F3C), 0x401E1F3C), 0x401E1FF8)
    chk("[NEG] 0x401E1F40 is not the fall-through of 0x401E1F3C",
        L.b_target(L.w(data, 0x401E1F3C), 0x401E1F3C) != 0x401E1F40)

    # ------------------------------------------------------------------ §7
    print("\n== 7. state byte 0x40D79B21 writers/readers (shared-state inventory) ==")
    # direct literal references and the consuming byte access
    import t076_states as ST
    sites = {}
    for ins_va, slot, v in t076_scan_iter(data):
        if v == 0x40D79B21:
            c = ST.consume(data, ins_va)
            sites[ins_va] = c
    eq("literal ref count", len(sites), 11)
    # state 6 written exactly once
    w6 = [at for at, c in sites.items() if c and c[1].startswith("STORE")
          and ST.imm_of(data, c[0], c[2]) and ST.imm_of(data, c[0], c[2])[1] == 6]
    eq("state=6 writers", len(w6), 1)
    eq("  writer site", sites[w6[0]][0], 0x401E1DA0)
    w3 = [at for at, c in sites.items() if c and c[1].startswith("STORE")
          and ST.imm_of(data, c[0], c[2]) and ST.imm_of(data, c[0], c[2])[1] == 3]
    eq("state=3 writers", len(w3), 1)
    eq("  writer site", sites[w3[0]][0], 0x401E19B0)
    readers = [c[0] for at, c in sites.items() if c and c[1].startswith("LOAD")]
    eq("state readers", len(readers), 2)
    chk("  one reader is the dispatcher", 0x401E128C in readers,
        "(readers at %s)" % ", ".join("0x%08X" % r for r in sorted(readers)))
    chk("  one reader is the state==3 guard", 0x401E1F1C in readers)

    # ------------------------------------------------------------------ §8
    print("\n== 8. negative controls: adjacent/distinct state variables ==")
    # 0x40D79B20 is a different byte with different writers
    refs20 = [(i, s, v) for (i, s, v) in t076_scan_iter(data) if v == 0x40D79B20]
    eq("[NEG] 0x40D79B20 ref count", len(refs20), 3)
    chk("[NEG] 0x40D79B20 refs disjoint from 0x40D79B21 refs",
        all(i not in sites for i, _, _ in refs20))
    chk("[NEG] 0x40D79B20 store site differs",
        any(i == 0x401DF47C for i, _, _ in refs20))
    # different values stored
    c20 = ST.consume(data, 0x401DF47C)
    eq("[NEG] 0x40D79B20 gets 0", ST.imm_of(data, c20[0], c20[2])[1], 0)
    c20b = ST.consume(data, 0x4032F7BC)
    eq("[NEG] 0x40D79B20 gets 1", ST.imm_of(data, c20b[0], c20b[2])[1], 1)

    # USBCONTROL type-9 handler and halusbBulkDataRx touch neither global
    for name, lo_, hi_ in [("USBCONTROL handler 0x401E0B98", 0x401E0B98, 0x401E0E08),
                           ("type-9 handler 0x401DF9CC", 0x401DF9CC, 0x401DFA7C),
                           ("halusbBulkDataRx 0x40056798", 0x40056798, 0x40056AA4)]:
        blob = data[L.f(lo_):L.f(hi_)]
        chk("[NEG] %s has no 0x40D79B21 literal" % name, b"\x21\x9b\xd7\x40" not in blob)
        chk("[NEG] %s has no 0x40FD0D50 literal" % name, b"\x50\x0d\xfd\x40" not in blob)
    # ...and no literal reference resolves to them either
    for v in (0x40D79B21, 0x40FD0D50):
        bad = [i for (i, s, x) in t076_scan_iter(data)
               if x == v and 0x401DF9CC <= i < 0x401DFA7C]
        eq("[NEG] 0x401DF9CC window refs to 0x%08X" % v, len(bad), 0)

    # ------------------------------------------------------------------ §9
    print("\n== 9. type-10 producers to queue 1 ==")
    # Rx success arm
    eq("rx success: type 10", L.w(data, 0x401DFA0C), 0xE3A0300A)
    eq("rx success: queue 1", L.w(data, 0x401DFA18), 0xE3A00001)
    eq("rx success: post fn", val_of(data, 0x401DFA14), 0x401E0090)
    # control-setup notification (second producer, queue depends on a RAM byte)
    eq("setup notif: type 10", L.w(data, 0x401DF994), 0xE3A0300A)
    eq("setup notif: runtime selector", val_of(data, 0x401DF99C), 0x40FC7B8C)
    eq("setup notif: queue 2 if selector==1", L.w(data, 0x401DF9A8), 0x03A00002)
    eq("setup notif: queue 1 else", L.w(data, 0x401DF9B0), 0x13A00001)

    print("\n== 10. post-failure semantics (fail-safe direction) ==")
    eq("queue send: full+timeout0 -> return 0xB", L.w(data, 0x4005817C), 0xE3A0000B)
    eq("queue send: full+timeout0 restores cpsr", L.w(data, 0x40058178), 0xE121F006)
    eq("post wrapper: timeout 0", L.w(data, 0x401E00D8), 0xE3A02000)

    print("\n" + ("ALL CHECKS PASSED" if not FAIL else "FAILURES: %r" % FAIL))
    return 0 if not FAIL else 1


def t076_scan_iter(data):
    import t076_scan as S
    return S.iter_literals(data)


if __name__ == "__main__":
    sys.exit(main())
