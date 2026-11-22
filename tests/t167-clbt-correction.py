#!/usr/bin/env python3
"""T-167 independent validation: T-163 clbt premise correction (operator-gated).

Own implementation (not a re-run of t163_connection_source.py/t163_trigger_chain.py).
Fails closed on slice size/hash via xhalf.load_slice. Raw-word + Capstone checks.
Deterministic, read-only.

Slice: firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin (hash-pinned).
VA = 0x40000000 + file_offset (PROVISIONAL). Ranges end-exclusive.
"""
import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs  # noqa: E402

B = 0x40000000
FAILURES = []
PASSED = 0


def check(name, cond, detail=""):
    global PASSED
    if cond:
        PASSED += 1
        print(f"PASS {name} {detail}")
    else:
        FAILURES.append(name)
        print(f"FAIL {name} {detail}")


s = xhalf.load_slice("app")
blob = s.read(0, s.size)


def word(va):
    return s.read_u32(s.va_to_off(va))


def dis_one(va):
    return next(Cs(CS_ARCH_ARM, CS_MODE_ARM).disasm(s.read(s.va_to_off(va), 4), va))


def expect_word(va, expected):
    check(f"word@{va:#x}", word(va) == expected, f"got {word(va):#010x} want {expected:#010x}")


def cstr(va):
    off = s.va_to_off(va)
    data = s.read(off, 96)
    i = data.find(b"\x00")
    return data[:i].decode("ascii", errors="replace") if i >= 0 else data.decode("ascii", errors="replace")


def branch_sites(tgt):
    out = []
    for i in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        va = B + i
        if ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 7) == 0x5:
            kind = "BLX"
        elif ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 0x5:
            kind = "BL" if (w >> 24) & 1 else "B"
        else:
            continue
        if xhalf.branch_target(w, va) == tgt:
            out.append((va, kind))
    return out


md = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def classify_r0(site):
    data = s.read(s.va_to_off(site - 16), 20)
    for ins in reversed(list(md.disasm(data, site - 16))[:-1]):
        op = ins.op_str.strip()
        if ins.mnemonic != "mov":
            if op.startswith("r0,"):
                return ("other", f"{ins.mnemonic} {op}")
            continue
        if op.startswith("r0, #"):
            return ("imm", int(op.split("#")[1], 0))
        if op.startswith("r0, r"):
            return ("reg", op)
        if op.startswith("r0,"):
            return ("other", f"{ins.mnemonic} {op}")
    return ("other", "no-write")


def func_text(va, n):
    return "\n".join(f"{i.mnemonic} {i.op_str}" for i in md.disasm(s.read(s.va_to_off(va), n * 4), va))


def main():
    # ---- T163-C1/C2: strings + refs ----
    check("str-input", cstr(0x40BC9163) == "Input: usb mode: %d, connection: %d\n")
    check("str-pccam", cstr(0x40BC9188) == "SP5K_USB_MODE_PCCAM!!\n")
    check("str-help", cstr(0x40BC7536) == "clbt usb [USBMode] [EnConnect]\n")
    refs = sorted(h["va"] for h in s.literal_refs(0x40BC9163))
    check("log-refs-2", refs == [0x405234C0, 0x4052369C], str([hex(r) for r in refs]))
    check("log-pool", s.decode_word(0x405234C0).pool_value == 0x40BC9163
          and s.decode_word(0x4052369C).pool_value == 0x40BC9163)
    # operands: [r5+8] / [r5+0xc] + log call
    expect_word(0x405234B8, 0xE5951008)
    expect_word(0x405234BC, 0xE595200C)
    expect_word(0x405234C0, 0xE59F0714)
    check("log-call", xhalf.branch_target(word(0x405234C4), 0x405234C4) == 0x40004064)
    # mode table: 6 entries (sub#1 then ldrls)
    entries = [word(0x405234E8 + 4 * i) for i in range(6)]
    check("mode-table", entries == [0x40523500, 0x40523540, 0x405235C4, 0x4052363C, 0x40523668, 0x40523668],
          str([hex(e) for e in entries]))
    # argv[1]=="usb" dispatch
    check("usb-str", s.decode_word(0x405234A8).pool_value == 0x40BC915F and cstr(0x40BC915F) == "usb")
    check("usb-cmp-call", xhalf.branch_target(word(0x405234AC), 0x405234AC) == 0x4015BB4C)
    txt = func_text(0x4015BB4C, 40)
    check("strcasecmp-fold", "#0x20" in txt and "addeq" in txt, "case-fold present")
    # ---- T163-C3: registry ----
    check("reg-clbt", word(0x40E18094) == 0x40CE569B and word(0x40E18098) == 0x40CE56A0
          and word(0x40E1809C) == 0x40522BA8)
    check("reg-index", 0x40E17AC4 + 12 * 124 == 0x40E18094)
    check("reg-handler-litrefs", len(s.literal_refs(0x40522BA8)) <= 1, "scoped")
    # handler range: clbt usb block inside it
    check("handler-range", 0x405234B8 >= 0x40522BA8 and 0x40523698 < 0x40523AF4)
    # ---- T163-C4/C5/C6: ctx = strtol(argv) ----
    expect_word(0x40295968, 0xE28D00B8)  # add r0,sp,#0xb8
    expect_word(0x40295970, 0xE3A02090)  # mov r2,#0x90
    check("ctx-memset", xhalf.branch_target(word(0x40295974), 0x40295974) == 0x4000CDF0)
    expect_word(0x40295984, 0xE7940105)  # ldr r0,[r4,r5,lsl#2]
    check("ctx-strtol", xhalf.branch_target(word(0x4029598C), 0x4029598C) == 0x4004B428)
    expect_word(0x40295994, 0xE7830105)  # str r0,[r3,r5,lsl#2]
    check("strtol-minus", word(0x4004B4A0) == 0xE353002D, f"{word(0x4004B4A0):#x}")
    # indirect handler call with (argc,argv,ctx)
    expect_word(0x40296810, 0xE59F31E0)
    expect_word(0x40296818, 0xE5933000)
    expect_word(0x40296820, 0xE28D20B8)
    expect_word(0x40296824, 0xE12FFF33)
    check("dispatcher-pool", s.decode_word(0x40296810).pool_value == 0x412C702C)
    # ---- T163-C7/C8: no P in handler ----
    cnt = 0
    for i in range(0, len(blob) - 3, 4):
        va = B + i
        if 0x40522BA8 <= va < 0x40523AF4:
            w = struct.unpack_from("<I", blob, i)[0]
            if (w & 0xFFF) == 0x17A and ((w >> 25) & 1) == 0 and ((w >> 26) & 3) == 1:
                cnt += 1
    check("no-0x17a-in-handler", cnt == 0, f"cnt={cnt}")
    sentinel = any(struct.unpack_from("<I", blob, i)[0] == 0x1000517A
                   for i in range(0x40522BA8 - B, 0x40523AF4 - B, 4))
    check("no-psentinel-word", not sentinel)
    # the P getter itself (control: the census method CAN find 0x17a where it exists)
    check("p-getter", s.decode_word(0x40056F1C).pool_value == 0x10005000
          and word(0x40056F20) == 0xE5D3017A)
    i = dis_one(0x40056F20)
    check("p-getter-cap", i.mnemonic == "ldrb" and "#0x17a" in i.op_str, f"{i.mnemonic} {i.op_str}")
    # ---- T163-C9/C10/C11: trigger chain ----
    check("installer-pools", s.decode_word(0x4067D3D8).pool_value == 0x4067880C
          and s.decode_word(0x4067D3DC).pool_value == 0x412C702C)
    expect_word(0x4067D3E0, 0xE5832000)
    check("installer-callers", sorted(va for va, _ in branch_sites(0x4067D3D8)) == [0x4001CDC8, 0x40158DB8])
    readers = sorted(h["va"] for h in s.literal_refs(0x412C702C))
    check("sole-reader", readers == [0x40296810, 0x4067D3DC], str([hex(r) for r in readers]))
    # UART: getchar install + sole BL caller + trampoline
    check("uart-getchar-pool", s.decode_word(0x4000E428).pool_value == 0x4000E5C8)
    check("uart-install-bl", xhalf.branch_target(word(0x4000E42C), 0x4000E42C) == 0x4002A688)
    check("uart-sole-caller", branch_sites(0x4002A688) == [(0x4000E42C, "BL")])
    check("uart-putchar-bl", xhalf.branch_target(word(0x4000E434), 0x4000E434) == 0x4002A6D4)
    # Cmd task: init then loop, loop reads+executes+prints cmd>
    check("cmd-init-bl", xhalf.branch_target(word(0x401EFC44), 0x401EFC44) == 0x40295888)
    check("cmd-loop-bl", xhalf.branch_target(word(0x401EFC58), 0x401EFC58) == 0x401EFB1C)
    check("cmd-loop-back", xhalf.branch_target(word(0x401EFC5C), 0x401EFC5C) == 0x401EFC58)
    check("loop-read", xhalf.branch_target(word(0x401EFB20), 0x401EFB20) == 0x401EF994)
    check("loop-exec", xhalf.branch_target(word(0x401EFB2C), 0x401EFB2C) == 0x401EFACC)
    check("loop-prompt", s.decode_word(0x401EFB38).pool_value == 0x40D7ABB0 and cstr(0x40D7ABB0) == "cmd>")
    # gate: init sets [base+0x2ac]=1 ; dispatcher tests it before fallback
    expect_word(0x402958F0, 0xE3A00001)
    check("gate-tail", xhalf.branch_target(word(0x402958F8), 0x402958F8) == 0x401EFC70)
    check("gate-pool", s.decode_word(0x401EFC70).pool_value == 0x40FD1210)
    expect_word(0x401EFC74, 0xE58302AC)  # str r0,[r3,#0x2ac]
    expect_word(0x401EFAF4, 0xE592C2AC)  # ldr ip,[r2,#0x2ac]
    # worker / spawner / appBkCmd
    check("worker-bl", xhalf.branch_target(word(0x40296A18), 0x40296A18) == 0x40295948)
    check("appb-string", blob.find(b"appBkCmd") >= 0)
    # ---- T163-C15/C16/C17: census + arg facts + P-gated disable ----
    sites = branch_sites(0x4038D764)
    bls = [va for va, k in sites if k == "BL"]
    bs = [va for va, k in sites if k == "B"]
    check("census-59", len(sites) == 59, f"got {len(sites)}")
    check("census-50bl-9b", len(bls) == 50 and len(bs) == 9, f"{len(bls)}/{len(bs)}")
    inclbt = sorted(va for va in bls if 0x40522BA8 <= va < 0x40523AF4)
    check("inclbt-5", inclbt == [0x4052350C, 0x4052354C, 0x405235D0, 0x40523640, 0x40523698],
          str([hex(v) for v in inclbt]))
    for va in [0x4052350C, 0x4052354C, 0x405235D0, 0x40523640]:
        k, v = classify_r0(va)
        check(f"inmap-{va:#x}", k == "imm" and v == 0, f"{k}={v}")
    k5, v5 = classify_r0(0x40523698)
    check("inmap-last-bool", k5 == "reg", f"{k5}={v5}")
    # final call reads [r5+0xc] -> bool(connection)
    expect_word(0x40523674, 0xE595500C)
    expect_word(0x40523678, 0xE2955000)
    expect_word(0x4052367C, 0x13A05001)  # movne r5,#1
    expect_word(0x40523694, 0xE1A00005)  # mov r0,r5
    check("final-call", xhalf.branch_target(word(0x40523698), 0x40523698) == 0x4038D764)
    # whole-slice lexical census (heuristic, informational for the scope note)
    n1 = n0 = nreg = nother = 0
    for va in bls:
        k, v = classify_r0(va)
        if k == "imm" and v == 1:
            n1 += 1
        elif k == "imm" and v == 0:
            n0 += 1
        elif k == "reg":
            nreg += 1
        else:
            nother += 1
    check("census-lexical-sum", n1 + n0 + nreg + nother == 50, f"1:{n1} 0:{n0} reg:{nreg} other:{nother}")
    print(f"INFO lexical: imm-1={n1} imm-0={n0} reg={nreg} other={nother} (report heuristic: 24/22/13)")
    check("lexical-many-imm1", n1 >= 10, f"n1={n1} (refutes whole-slice uniqueness)")
    # P-gated disable
    check("pg-call", xhalf.branch_target(word(0x4038E308), 0x4038E308) == 0x40056F1C)
    expect_word(0x4038E30C, 0xE3500000)
    expect_word(0x4038E310, 0x1A000001)  # bne skip (P!=0)
    check("pg-site", xhalf.branch_target(word(0x4038E314), 0x4038E314) == 0x4038D764)
    # on fall-through r0==0 (cmp result 0) -> disable
    # ---- T163-C19: residual candidates exist, unresolved ----
    check("cand-uimode-str", blob.find(b"UIMode_UsbMassCreate") >= 0)
    check("cand-uimode-fn", word(0x405C8918) == 0xE92D4010)
    check("cand-dispatch", word(0x405E2A44) == 0xE92D45F0)
    check("cand-uimode-cmp", word(0x405C892C) == 0xE35402FF, f"{word(0x405C892C):#x}")
    print(f"\n{PASSED} passed, {len(FAILURES)} failed: {FAILURES}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except xhalf.ArtifactError as exc:
        print(f"ARTIFACT-ERROR (fail closed): {exc}", file=sys.stderr)
        sys.exit(2)
