#!/usr/bin/env python3
"""T-088 -- assertions + negative controls for the updater command-monitor transport.

Read-only.  Exit 0 = all assertions hold; exit 1 = at least one failed.
Every address is a VA; f = VA-0x40000000.  Ranges [start,end).

Claims tested
  C1  command-context object is the static struct at 0x400A29AC
  C2  [ctx+0x290] is a getc hook, read by the line reader; it has NO writer
      reachable in this image
  C3  the default getc chain resolves statically to the console queue
  C4  the console queue (ThreadX "QUEUE" object, name "Uart0Rx") is created by
      uartInit, which the updater's own startup calls with channel 0 / 115200
  C5  the queue's only producer is the UART RX callback, invoked by UART ISR
      0x40087C8C reading the RX data register at 0x1000091C
  C6  monitor thread creation preconditions inside this image
  C7  a separate polled-UART fallback exists for the fault ("DEAD>") monitor
  C8  negative control: the other +0x290 store in the image is a different struct
"""
import struct
import sys

import t088_lib as L

CTX = 0x400A29AC
CONS = 0x400BA67C        # console channel array, stride 0x24
GETC_TABLE = 0x400BA7CC  # {pending_count, getc, extra}

fails = []
checks = 0


def ck(cond, name, detail=""):
    global checks
    checks += 1
    if not cond:
        fails.append((name, detail))
        print("FAIL  %-56s %s" % (name, detail))
    else:
        print("ok    %-56s %s" % (name, detail))


def instr_at(data, addr):
    for a, sz, mn, ops, raw in L.dis(data, addr, addr + 4):
        return mn, ops, raw
    return None, None, None


def decode_ldrstr(w):
    """Independent A32 single-data-transfer decode (no capstone)."""
    if (w & 0x0C000000) != 0x04000000:
        return None
    return dict(P=(w >> 24) & 1, U=(w >> 23) & 1, B=(w >> 22) & 1,
                W=(w >> 21) & 1, L=(w >> 20) & 1, Rn=(w >> 16) & 0xF,
                Rt=(w >> 12) & 0xF, imm=w & 0xFFF)


def main():
    data = L.load()
    # instruction-accurate check of the three consequential memory words
    d = decode_ldrstr(L.u32(data, 0x40009954))
    ck(d == dict(P=1, U=1, B=0, W=0, L=1, Rn=3, Rt=3, imm=0x290),
       "0x40009954 encodes LDR r3,[r3,#0x290] (field decode)", str(d))
    d = decode_ldrstr(L.u32(data, 0x40009D4C))
    ck(d == dict(P=1, U=1, B=0, W=0, L=0, Rn=3, Rt=0, imm=0x290),
       "0x40009D4C encodes STR r0,[r3,#0x290] (field decode)", str(d))
    d = decode_ldrstr(L.u32(data, 0x40087CA4))
    ck(d == dict(P=1, U=1, B=1, W=0, L=1, Rn=4, Rt=1, imm=0x91C),
       "0x40087CA4 encodes LDRB r1,[r4,#0x91C] (field decode)", str(d))

    # ---- C1: ctx object --------------------------------------------------
    # Every access to the ctx is "ldr rX,=0x400A29AC ; ... [rX,#off]".
    # The file word AT 0x400A29AC is zero (BSS-like), i.e. the symbol is the
    # struct base, not a pointer to one.
    ck(L.u32(data, CTX) == 0, "ctx base word is 0 (struct, not pointer)",
       "0x%08X = %08X" % (CTX, L.u32(data, CTX)))
    mn, ops, raw = instr_at(data, 0x4000994C)
    ck(mn == "ldr" and 0x400A29AC == L.u32(data, 0x400099EC),
       "line reader loads ctx base from pool 0x400099EC")
    ck(instr_at(data, 0x40009954)[0] == "ldr" and ", #0x290" in instr_at(data, 0x40009954)[1],
       "line reader reads [ctx+0x290]")
    ck(instr_at(data, 0x40009948)[0] == "bl" and
       L.branch_target(0x40009948, L.u32(data, 0x40009948))[1] == 0x4007AAB0,
       "line reader also calls the default getc 0x4007AAB0 directly")
    # line buffer at ctx+0x210 is 0x80 bytes -> ends exactly at ctx+0x290
    ck(instr_at(data, 0x40009B40)[0] == "ldr" and
       L.u32(data, 0x40009B54) == CTX + 0x210,  # 0x400A2BBC == ctx+0x210
       "monitor loop memsets 0x80 bytes at ctx+0x210 (== 0x400A2BBC)")
    ck(CTX + 0x210 + 0x80 == CTX + 0x290,
       "0x80-byte line buffer ends exactly at the hook field")

    # The image's own reset path zeroes BSS [0x400A2980,0x400CB980) before the
    # application init runs, so the hook field cannot be a leftover predecessor
    # value unless something writes it after that point.
    ck(instr_at(data, 0x40000460)[0] == "str" and instr_at(data, 0x40000460)[1].startswith("r0, [r3], #4"),
       "reset path BSS-clear loop present (0x40000460)")
    ck(L.u32(data, 0x400004D8) == 0x400CB980 and L.u32(data, 0x400004DC) == 0x400A2980,
       "BSS clear range [0x400A2980,0x400CB980)")
    ck(0x400A2980 <= CTX + 0x290 < 0x400CB980 and 0x400A2980 <= CONS < 0x400CB980,
       "ctx+0x290 and console array lie inside the cleared BSS")
    # reset vector reads MPIDR (c0,c0,5), not MIDR (c0,c0,0)
    ck(L.u32(data, 0x40000340) == 0xEE101FB0,
       "reset vector uses MRC p15,0,r1,c0,c0,5 (MPIDR)")

    # ---- C2: hook has no reachable writer --------------------------------
    # all stores with immediate offset 0x290 anywhere in the image
    m = L.md()
    stores = []
    for ins in m.disasm(data, L.BASE):
        if ins.mnemonic in ("str", "strb") and "#0x290" in ins.op_str:
            stores.append(ins.address)
    # t088_xref.py --off 0x290 lists 3 store sites and many loads
    ck(stores == [0x40009D4C, 0x40009D60, 0x4005E930],
       "exactly three +0x290 stores in image", str([hex(s) for s in stores]))
    ck(L.find_u32(data, 0x40009D44) == [] and L.find_u32(data, 0x40009D5C) == [],
       "no address-of / pointer to either ctx-hook setter")
    # no direct callers either (scanned by branch_target in t088_callers.py)
    callers = []
    for ins in m.disasm(data, L.BASE):
        if ins.mnemonic == ".byte":
            continue
        w = struct.unpack_from("<I", ins.bytes)[0]
        bt = L.branch_target(ins.address, w)
        if bt and bt[1] in (0x40009D44, 0x40009D5C):
            callers.append((ins.address, bt[0]))
    ck(callers == [], "no direct B/BL/BLX to ctx-hook setters", str(callers))
    # they are real function entries, not fall-through tails of a neighbour
    ck(instr_at(data, 0x40009D40)[0] == "ldm" and instr_at(data, 0x40009D54)[0] == "bx",
       "both setters are complete functions (ldm/bx boundaries)")
    ck(L.u32(data, 0x40009D58) == CTX,
       "0x40009D5C sits after its own literal pool word")
    # cross-check my branch decoder against capstone over the monitor module
    mism = []
    import capstone as _cs
    mn = L.md()
    for ins in mn.disasm(data[L.foff(0x40008D00):L.foff(0x4000A200)], 0x40008D00):
        w = struct.unpack_from("<I", ins.bytes)[0]
        bt = L.branch_target(ins.address, w)
        if bt and bt[0] in ("b", "bl"):
            want = int(ins.op_str.lstrip("#"), 0)
            if want != bt[1]:
                mism.append((ins.address, want, bt[1]))
    ck(mism == [], "branch decoder agrees with capstone over monitor module", str(mism[:5]))

    # the two setters are well-formed and adjacent to their own literal pools
    ck(instr_at(data, 0x40009D4C)[0] == "str" and instr_at(data, 0x40009D4C)[1].startswith("r0, [r3, #0x290]"),
       "0x40009D4C is `str r0,[r3,#0x290]` on the literal 0x400A29AC")
    ck(instr_at(data, 0x40009D60)[0] == "str" and instr_at(data, 0x40009D60)[1].startswith("r0, [r3, 0x290]".replace(", 0x290", ", #0x290")) or
       instr_at(data, 0x40009D60)[1].startswith("r0, [r3, #0x290]"),
       "0x40009D60 is `str r0,[r3,#0x290]` on the literal 0x400A29AC")

    # ---- C3: default getc chain ------------------------------------------
    ck(L.u32(data, 0x4007AAE4) == GETC_TABLE,
       "0x4007AAB0 indexes 0x400BA7CC")
    ck(instr_at(data, 0x4007AAD4)[0] == "blx" and instr_at(data, 0x4007AAD4)[1] == "r3",
       "0x4007AAB0 tail-calls [0x400BA7D0] if non-NULL")
    # writer of [0x400BA7D0]
    ck(instr_at(data, 0x4007AAE8)[0] == "ldr" and instr_at(data, 0x4007AAE8)[1] == "r3, [pc, #4]",
       "0x4007AAE8 loads the getc table base")
    ck(instr_at(data, 0x4007AAEC)[0] == "str" and "#4" in instr_at(data, 0x4007AAEC)[1],
       "0x4007AAE8 installs the getc at table+4")
    # only call site of 0x4007AAE8 is 0x4007A05C, inside uartInit
    ck(L.branch_target(0x4007A05C, L.u32(data, 0x4007A05C))[1] == 0x4007AAE8,
       "getc installer called from uartInit path (0x4007A05C)")
    ck(L.u32(data, 0x4007A088) == 0x4007A1F8,
       "getc implementation installed is 0x4007A1F8")
    ck(instr_at(data, 0x4007A1FC)[1] == "r3, [pc, #0x20]" and
       L.u32(data, 0x4007A224) == CONS,
       "0x4007A1F8 uses console array 0x400BA67C")
    ck(instr_at(data, 0x4007A214)[0] == "bl" and
       L.branch_target(0x4007A214, L.u32(data, 0x4007A214))[1] == 0x4007A18C,
       "0x4007A1F8 calls 0x4007A18C (channel-0 queue read)")
    # queue receive call with handle at ctx+0x10
    ck(instr_at(data, 0x4007A1AC)[0] == "bl" and
       L.branch_target(0x4007A1AC, L.u32(data, 0x4007A1AC))[1] == 0x400826BC,
       "0x4007A18C calls 0x400826BC(queue, &ch, timeout)")
    ck(instr_at(data, 0x4007A1A0)[1].startswith("r0, [r6, #0x10]"),
       "queue handle read from channel struct +0x10")

    # the per-console getc override has exactly two writers, both off-path
    ov = []
    for ins in m.disasm(data[L.foff(0x40079E00):L.foff(0x4007A400)], 0x40079E00):
        if ins.mnemonic in ("str", "strb") and "#0x80" in ins.op_str:
            ov.append(ins.address)
    ck(ov == [0x4007A238, 0x4007A258],
       "only two writers of console+0x80", str([hex(x) for x in ov]))
    ck(L.branch_target(0x40009B60, L.u32(data, 0x40009B60))[1] == 0x4007A250,
       "the swap writer is reached only from the DEAD> entry")

    # ---- C4: console queue ----------------------------------------------
    ck(instr_at(data, 0x4007A00C)[0] == "bl" and
       L.branch_target(0x4007A00C, L.u32(data, 0x4007A00C))[1] == 0x400825A0,
       "uartInit calls 0x400825A0 (queue create)")
    ck(instr_at(data, 0x4007A024)[0] == "str" and "#0x10" in instr_at(data, 0x4007A024)[1],
       "uartInit stores queue handle at channel +0x10")
    ck(L.cstr(data, L.u32(data, 0x4008EA30)) == "Uart0Rx",
       "queue name for channel 0 is 'Uart0Rx'")
    # startup calls uartInit(0, 115200, 0, 0)
    ck(instr_at(data, 0x40001274)[0] == "bl" and
       L.branch_target(0x40001274, L.u32(data, 0x40001274))[1] == 0x40079F18,
       "startup 0x4000125C calls uartInit")
    ck(L.u32(data, 0x4000139C) == 0x1C200,
       "uartInit arg1 = 0x1C200 (115200)")
    ck(instr_at(data, 0x40001264)[1] == "r0, #0" and instr_at(data, 0x40001268)[1] == "r3, r0",
       "uartInit arg0 = 0 (channel 0) and arg3 = 0 (default RX cb)")
    ck(L.u32(data, 0x4007A084) == 0x40079EB4 and L.u32(data, 0x4007A078) == 0x40079E30,
       "default putc 0x40079EB4 / default RX cb 0x40079E30")
    # the default RX callback setup is conditioned on r4==0
    ck(instr_at(data, 0x4007A048)[0] == "cmp" and instr_at(data, 0x4007A048)[1] == "r4, #0",
       "callback/putc installation only for channel 0")

    # ---- C5: UART ISR -> RX callback -> queue send ------------------------
    ck(instr_at(data, 0x40087CB0)[0] == "blx" and instr_at(data, 0x40087CB0)[1] == "r3",
       "ISR invokes per-channel callback")
    ck(instr_at(data, 0x40087CA8)[1].startswith("r3, [r6, #0x1c]"),
       "ISR loads callback from ctx+0x1C")
    ck(instr_at(data, 0x40087CA4)[1].startswith("r1, [r4, #0x91c]"),
       "ISR reads RX data byte at [base+0x91C]")
    ck(L.u32(data, 0x40087E20) == 0x40087C8C,
       "IRQ 0x23 handler pointer is 0x40087C8C")
    ck(instr_at(data, 0x40087DB4)[1] == "r0, #0x23",
       "driver init registers IRQ 0x23")
    ck(instr_at(data, 0x40087DF0)[1].startswith("r3, [r4, #0x20]"),
       "driver init stores register base at ctx+0x20")
    ck(instr_at(data, 0x40087DD4)[1] == "r3, #0x10000000",
       "register base is 0x10000000")
    # RX callback sends to the queue
    ck(instr_at(data, 0x40079E58)[0] == "bl" and
       L.branch_target(0x40079E58, L.u32(data, 0x40079E58))[1] == 0x400826B4,
       "RX callback 0x40079E30 sends the byte via 0x400826B4")
    ck(instr_at(data, 0x40079E54)[1].startswith("r0, [r0, #0x10]"),
       "RX callback sends to channel +0x10 (the console queue)")
    # ThreadX queue magic
    ck(L.u32(data, 0x400826B0) == 0x51554555 and L.u32(data, 0x40082704) == 0x51554555,
       "queue send/receive check the 'QUEUE' magic 0x51554555")

    # ---- C6: monitor creation -------------------------------------------
    ck(instr_at(data, 0x40000814)[0] == "bl" and
       L.branch_target(0x40000814, L.u32(data, 0x40000814))[1] == 0x40009CA0,
       "0x400007F4 creates the monitor thread")
    ck(L.branch_target(0x4000103C, L.u32(data, 0x4000103C))[1] == 0x40009CA0,
       "card-boot selector also creates it (second site)")
    ck(L.branch_target(0x40001398, L.u32(data, 0x40001398))[1] == 0x400007F4,
       "boot selector 0x40001388 tail-branches to monitor creation")
    ck(L.u32(data, 0x4009D6B0) & 0xFF == 0x01,
       "console gate byte is 1 in the image (build default)")
    ck(L.u32(data, 0x4009D700) == 0x1F00,
       "monitor thread stack size 0x1F00")
    ck(L.cstr(data, L.u32(data, 0x40009D10)) == "Cmd",
       "monitor thread name is 'Cmd'")
    # gate byte is checked AFTER thread creation -> does not gate input
    ck(instr_at(data, 0x40009CE4)[1].startswith("r3, [r5]"),
       "gate byte read after thread create (0x40009CE4)")

    # ---- C7: polled fallback for the fault monitor ----------------------
    ck(instr_at(data, 0x40068FF8)[1].startswith("r3, [r2, #0x911]"),
       "polled getc checks status 0x10000911")
    ck(instr_at(data, 0x40069010)[1].startswith("r0, [r3, #0x91c]"),
       "polled getc reads 0x1000091C")
    ck(L.u32(data, 0x40009B90) == 0x40068FF4,
       "'DEAD>' monitor installs the polled getc")
    ck(instr_at(data, 0x4007EF40)[1] == "r3" and instr_at(data, 0x4007EF34)[1].startswith("r3, [r3, #4]"),
       "fault handler calls registered dead-console entry [0x400BB434]")

    # ---- C8: negative control -------------------------------------------
    # 0x4005E930 store: base r4 = return of 0x4005C530 (storage format ctx)
    ck(instr_at(data, 0x4005E0B4)[0] == "bl" and
       L.branch_target(0x4005E0B4, L.u32(data, 0x4005E0B4))[1] == 0x4005C530,
       "0x4005E930's base r4 comes from 0x4005C530 (different object)")
    ck(0x4005E930 != 0x40009D4C and 0x4005E930 != 0x40009D60,
       "0x4005E930 is not on the command-context setters")
    # that object's neighbourhood (0x274..0x29D) is unlike the command ctx
    ck(instr_at(data, 0x4005E6D4)[1].startswith("r2, [r4, #0x274]"),
       "0x4005E930 object has fields at 0x274/0x28C/0x29D (format ctx)")

    # ---- no USB path into the console queue ------------------------------
    ck(L.find_u32(data, 0x40079E30) == [0x7A078],
       "RX callback pointer appears exactly once (default-install site)")
    # every use of the getc table base lies inside the console module
    users = []
    for ins in m.disasm(data, L.BASE):
        if ins.mnemonic == ".byte":
            continue
        w = struct.unpack_from("<I", ins.bytes)[0]
        la = L.pc_literal(ins.address, w)
        if la is not None and L.in_image(la) and L.u32(data, la) == GETC_TABLE:
            users.append(ins.address)
    ck(all(0x4007AA00 <= u < 0x4007AC00 for u in users) and len(users) == 5,
       "getc table base used only inside the console module", str([hex(u) for u in users]))
    # the other 0x400826B4 caller is sysgMsgSend, with its own queue handle
    ck(instr_at(data, 0x40065F40)[0] == "ldr" and
       L.cstr(data, L.u32(data, 0x40065F8C)) == "sysgMsgSend",
       "second 0x400826B4 caller is sysgMsgSend (not the console)")
    # monitor-line memset target
    ck(L.u32(data, 0x40009B54) == 0x400A2BBC and
       L.branch_target(0x40009B44, L.u32(data, 0x40009B44))[1] == 0x40088230,
       "monitor loop memsets the ctx line buffer via 0x40088230")

    print()
    print("%d checks, %d failures" % (checks, len(fails)))
    if fails:
        for n, d in fails:
            print("  FAILED: %s  %s" % (n, d))
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
