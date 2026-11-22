#!/usr/bin/env python3
"""T-167 independent validation: T-159 shell census + sys-4 composition (fork-decider).

Own implementation (not a re-run of t159_census.py/t159_compose.py). Fails closed
on slice size/hash via xhalf.load_slice. Assertions are on raw A32 words (masks)
with Capstone 5.0.7 as second decoder for key sites only. Deterministic, read-only.

Slice: firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
  [0x8FE3D20,0x9E1C120), 14,910,464 B, SHA-256 80350bd2...2f1d923 (pinned).
Address model (PROVISIONAL): VA = 0x40000000 + file_offset. Ranges end-exclusive.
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


s = xhalf.load_slice("app")  # raises (exit 2 path in main guard) on hash mismatch
blob = s.read(0, s.size)


def word(va):
    return s.read_u32(s.va_to_off(va))


def cstr(va):
    off = s.va_to_off(va)
    data = s.read(off, 128)
    i = data.find(b"\x00")
    return data[:i].decode("ascii", errors="replace") if i >= 0 else data.decode("ascii", errors="replace")


def dis_one(va):
    data = s.read(s.va_to_off(va), 4)
    return next(Cs(CS_ARCH_ARM, CS_MODE_ARM).disasm(data, va))


def expect_word(va, expected):
    check(f"word@{va:#x}", word(va) == expected, f"got {word(va):#010x} want {expected:#010x}")


def branch_sites(tgt):
    """Independent B/BL/BLX(imm) census over the whole slice."""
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
        t = xhalf.branch_target(w, va)
        if t == tgt:
            out.append((va, kind))
    return out


md = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def classify_r0(site):
    """Classify r0 setup for a BL site: ('imm',v) / ('reg',text) / ('other',text)."""
    data = s.read(s.va_to_off(site - 16), 20)
    insns = list(md.disasm(data, site - 16))
    # walk backwards from the BL
    for ins in reversed(insns[:-1]):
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
    return ("other", "no-r0-write-in-window")


def main():
    # ---- T159-C1: dispatcher + table geometry ----
    # dispatcher stride/loop words (raw)
    expect_word(0x40678828, 0xE59FAE0C)  # ldr sl,[pc,#0xe0c]
    expect_word(0x4067885C, 0xE3A0200C)  # mov r2,#0xc
    expect_word(0x40678860, 0xE0283892)  # mla r8,r2,r8,r3
    expect_word(0x40678870, 0xE598300C)  # ldr r3,[r8,#0xc]  (biased-base handler load)
    expect_word(0x40678880, 0xE12FFF33)  # blx r3
    expect_word(0x4067888C, 0xE3580088)  # cmp r8,#0x88
    expect_word(0x40678890, 0xE28AA00C)  # add sl,sl,#0xc
    check("disp-pool-sl", word(0x4067963C) == 0x40E17AC4, f"pool={word(0x4067963C):#x}")
    check("disp-pool-biased", word(0x40679640) == 0x40E17AC0, f"pool={word(0x40679640):#x}")
    check("biased+0xC==handler", (0x40E17AC0 + 0xC) == (0x40E17AC4 + 8), "slot+8")
    # header word
    check("table-header", word(0x40E17AC0) == 0x00010101, f"{word(0x40E17AC0):#x}")
    base = 0x40E17AC4
    slots = []
    for i in range(136):
        name, help_, handler = struct.unpack("<3I", s.read(s.va_to_off(base + 12 * i), 12))
        slots.append((name, help_, handler))
    check("count-136", len(slots) == 136)
    check("terminator", slots[135][2] == 0 and slots[135][0] == slots[135][1] == 0x40CDFED6)
    check("terminator-empty", cstr(slots[135][0]) == "")
    check("populated-135", all(h != 0 for _, _, h in slots[:135]))
    check("wifi-115", slots[115][0] == 0x40CE5600 and base + 12 * 115 == 0x40E18028
          and cstr(slots[115][0]) == "wifi" and slots[115][2] == 0x4067D380)
    # negative controls: neighbours are not wifi
    check("slot114-not-wifi", cstr(slots[114][0]) == "dm")
    check("slot116-not-wifi", cstr(slots[116][0]) == "bt")
    # sys/clbt/DPC rows
    check("row111-sys", cstr(slots[111][0]) == "sys" and slots[111][1] == 0x40CE55C2 and slots[111][2] == 0x40673548)
    check("row123-DPC", cstr(slots[123][0]) == "DPC" and slots[123][2] == 0x4051D24C)
    check("row124-clbt", cstr(slots[124][0]) == "clbt" and slots[124][2] == 0x40522BA8)
    # duplicates + unreachable (first strcmp wins)
    check("dup-mtr", cstr(slots[25][0]) == "mtr" and cstr(slots[32][0]) == "mtr" and slots[25][2] == slots[32][2])
    check("dup-halation", cstr(slots[7][0]) == "test_Halation" and cstr(slots[18][0]) == "test_Halation")
    # 19 no-ops
    noop = [i for i, (_, _, h) in enumerate(slots[:135]) if 0x4066C160 <= h < 0x4066C1AC]
    check("noop-count", len(noop) == 19, str(noop))
    off = s.va_to_off(0x4066C160)
    words = struct.unpack("<19I", s.read(off, 76))
    check("noop-words", all(w == 0xE12FFF1E for w in words), f"{len(words)} words")
    check("cmd1-not-noop", slots[108][2] == 0x4066C1AC, "end-exclusive bound")
    # negative control: word after range is not bx lr
    check("after-noop-not-bxlr", word(0x4066C1AC) != 0xE12FFF1E, f"{word(0x4066C1AC):#x}")
    # LDR-literal independent recomputation for the two dispatcher loads
    for va, want_pool in [(0x40678828, 0x4067963C), (0x40678858, 0x40679640)]:
        w = word(va)
        imm = w & 0xFFF
        pool = va + 8 + (imm if (w >> 23) & 1 else -imm)
        check(f"ldr-recompute@{va:#x}", pool == want_pool, f"pool={pool:#x}")

    # ---- T159-C2: sys case-4 + mode setter + USBTARGET ----
    # jump-table entry 4 (absolute target)
    check("sys-jt-case4", word(0x40673570 + 16) == 0x40673780, f"{word(0x40673570+16):#x}")
    check("sys-dispatch", word(0x40673564) == 0xE3530026 and word(0x40673568) == 0x979FF103)
    # case-4 body raw words
    expect_word(0x40673784, 0xE3013008)  # movw r3,#0x1008
    expect_word(0x40673788, 0xE3A00000)  # mov r0,#0
    expect_word(0x40673790, 0xEBF467F3)  # bl UsbStart(0) -- branch_target checked below
    check("case4-usbstart0-tgt", xhalf.branch_target(word(0x40673790), 0x40673790) == 0x4038D764)
    check("case4-resld-imm", word(0x40673798) == 0xE3A00050, "mov r0,#0x50")
    check("case4-resld-tgt", xhalf.branch_target(word(0x4067379C), 0x4067379C) == 0x4015CA94)
    d = s.decode_word(0x40673794)
    check("case4-filename", d.pool_value == 0x40CDFCCD and cstr(0x40CDFCCD) == "USBTEST.TXT")
    expect_word(0x406737A0, 0xE3A00004)  # mov r0,#4
    expect_word(0x406737A4, 0xEBF467C9)  # bl ModeSet
    check("case4-modeset-tgt", xhalf.branch_target(word(0x406737A4), 0x406737A4) == 0x4038D6D0)
    expect_word(0x406737A8, 0xE3A00001)  # mov r0,#1
    check("case4-usbstart1-tgt", xhalf.branch_target(word(0x406737AC), 0x406737AC) == 0x4038D764)
    # second-decoder ground truth on the two BL sites
    i1 = dis_one(0x406737A4)
    check("capstone-modeset", i1.mnemonic == "bl" and i1.op_str == "#0x4038d6d0", f"{i1.mnemonic} {i1.op_str}")
    # mode-setter census: 31 B/BL (30 BL + 1 tail B), 13 pass 4
    sites = branch_sites(0x4038D6D0)
    check("modeset-census-31", len(sites) == 31, f"got {len(sites)}")
    check("modeset-30bl-1b", sum(1 for _, k in sites if k == "BL") == 30 and sum(1 for _, k in sites if k == "B") == 1)
    check("modeset-tail-b", (0x4031D57C, "B") in sites)
    mode4 = [va for va, _ in sites if classify_r0(va) == ("imm", 4) if classify_r0(va)[0] == "imm"]
    # classify_r0 returns tuple; recompute cleanly
    mode4 = []
    hist = {}
    for va, _ in sites:
        kind, val = classify_r0(va)
        key = val if kind == "imm" else kind
        hist[key] = hist.get(key, 0) + 1
        if kind == "imm" and val == 4:
            mode4.append(va)
    check("modeset-mode4-13", len(mode4) == 13, f"{mode4!r} hist={hist}")
    check("modeset-mode4-list", sorted(mode4) == sorted([0x4031D50C, 0x404D4FEC, 0x404D6200, 0x404D68B4,
          0x404D7550, 0x404D8804, 0x404D9C7C, 0x404DAAB4, 0x405181D8, 0x40523654, 0x405C88F0,
          0x405DD6CC, 0x406737A4]), str(mode4))
    check("modeset-hist", hist.get(1) == 4 and hist.get(2) == 5 and hist.get(3) == 5
          and hist.get(4) == 13 and hist.get(5) == 2 and hist.get("reg") == 1 and hist.get("other") == 1,
          str(hist))
    shell4067 = [va for va in mode4 if 0x40670000 <= va < 0x40680000]
    check("single-4067-mode4", shell4067 == [0x406737A4], str(shell4067))
    check("clbt-second-mode4", 0x40523654 in mode4)
    # map bytes FF 03 01 02 00 01 04 ; map[4]=0
    map_bytes = list(s.read(s.va_to_off(0x40B74837), 7))
    check("map-bytes", map_bytes == [255, 3, 1, 2, 0, 1, 4], str(map_bytes))
    # ModeSet body: memcpy (r2=7, src map, dst sp), map read, (mode==4) idiom, bl 0x401B9FCC
    expect_word(0x4038D6D4, 0xE3A02007)  # mov r2,#7
    check("modeset-memcpy-tgt", xhalf.branch_target(word(0x4038D6E4), 0x4038D6E4) == 0x40008B8C)
    check("map-src-pool", s.decode_word(0x4038D6DC).pool_value == 0x40B74837)
    expect_word(0x4038D72C, 0xE2543004)  # subs r3,r4,#4
    expect_word(0x4038D730, 0xE2731000)  # rsbs r1,r3,#0
    expect_word(0x4038D734, 0xE0B11003)  # adcs r1,r1,r3  (1 iff mode==4)
    check("modeset-idx-call", xhalf.branch_target(word(0x4038D738), 0x4038D738) == 0x401B9FCC)
    # 0x401B9FCC stores idx byte to [0x40FC7B78+0x14]
    expect_word(0x401B9FFC, 0xE5C34014)  # strb r4,[r3,#0x14]
    check("idx-pool", s.decode_word(0x401B9FF4).pool_value == 0x40FC7B78)
    check("idx-sole-caller", branch_sites(0x401B9FCC) == [(0x4038D738, "BL")])
    # dispatch: idx -> *(base + idx*4 + 0x2C)
    expect_word(0x401BA0B0, 0xE5D31014)  # ldrb r1,[r3,#0x14]
    expect_word(0x401BA0B4, 0xE0833101)  # add r3,r3,r1,lsl#2
    expect_word(0x401BA0B8, 0xE593302C)  # ldr r3,[r3,#0x2c]
    # registration: 0x401E2104 loads 0x401E1280, calls registrar 0x401BA258 with idx 0
    check("reg-arg-401E1280", s.decode_word(0x401E2108).pool_value == 0x401E1280)
    expect_word(0x401E210C, 0xE3A00000)  # mov r0,#0 (idx 0)
    expect_word(0x401BA26C, 0xE580202C)  # str r2,[r0,#0x2c] inside registrar
    # resource dispatch: ID 0x50 -> jmp-table idx 78 -> 0x4015CDBC -> 0x4015CDC0 -> 0x4018B960
    check("res-jt-idx78", word(0x4015CB84 + 78 * 4) == 0x4015CDBC)
    check("res-staging-tgt", xhalf.branch_target(word(0x4015CDC0), 0x4015CDC0) == 0x4018B960)
    d2 = s.decode_word(0x4018B970)
    check("staging-default", d2.pool_value == 0x40D7369C and cstr(0x40D7369C).startswith("A:\\RO_RES\\USBSTR.TXT"))
    check("staging-memcpy", s.decode_word(0x4018B96C).pool_value == 0x40008B8C)
    check("table-prefix", cstr(0x40AFF16F) == "A:\\RO_RES\\")
    # parser pools = USB_VENDOR_ID...
    for va, want in [(0x4018BA34, "USB_VENDOR_ID"), (0x4018BA80, "USB_PCCAM_PRODUCT_ID"),
                     (0x4018BAC4, "USB_VNDR_PRODUCT_ID"), (0x4018BB10, "USB_MSDC_PRODUCT_ID")]:
        dd = s.decode_word(va)
        check(f"parser-key@{va:#x}", dd.pool_value is not None and cstr(dd.pool_value) == want,
              str(dd.pool_value))
    # who parses staged path: 0x401E0D5C loads staging addr + parser 0x4018B988
    check("parser-call", s.decode_word(0x401E0D5C).pool_value == 0x40D7369C
          and s.decode_word(0x401E0D60).pool_value == 0x4018B988)
    # clbt/DPC reach mode setter (sites already in census); DPC site passes 3
    ms = dict(branch_sites(0x4038D6D0))
    check("dpc-modeset3-site", 0x4051D7E4 in ms and classify_r0(0x4051D7E4) == ("imm", 3),
          str(classify_r0(0x4051D7E4)))
    # ---- T159-C3: scoped negatives ----
    for t in [0x401E1F40, 0x401EB1EC, 0x401ED070, 0x401E1280]:
        check(f"no-direct-{t:#x}", branch_sites(t) == [], "")
    for v, want in [(0x401E1F40, []), (0x401EB1EC, [0x401E1FD8]),
                    (0x401ED070, [0x401EB310]), (0x401E1280, [0x401E2108])]:
        refs = sorted(h["va"] for h in s.literal_refs(v))
        check(f"litrefs-{v:#x}", refs == sorted(want), str(refs))
    check("json-0", blob.count(b"json") == 0)
    check("usbeth-0", blob.count(b"usbeth") == 0)
    names = [cstr(n) for n, _, _ in slots[:135]]
    for bad in ["updater", "firmware", "upgrade", "recovery", "boot"]:
        check(f"no-row-{bad}", not any(bad in n.lower() for n in names), "")
    d3 = s.decode_word(0x406738A0)
    check("sys11-poweroff", "power off" in cstr(d3.pool_value).lower(), cstr(d3.pool_value))
    check("sys11-callee", xhalf.branch_target(word(0x406738A8), 0x406738A8) == 0x401251B4)
    check("kdeb-intent-string", cstr(0x40CE1397).startswith("sp5kSystemCfgSet(SP5K_SYS_HALT_OPERAT_CFG"))
    expect_word(0x406768B8, 0xE3A00011)  # mov r0,#0x11
    expect_word(0x406768AC, 0xE3A01001)  # mov r1,#1
    check("kdeb-callee", xhalf.branch_target(word(0x406768BC), 0x406768BC) == 0x400BBF50)
    check("kdeb-arg-4000000", s.decode_word(0x406768B0).pool_value == 0x3D0900)
    # clbt reboot strings
    check("reboot-strings", cstr(0x40BC9231).startswith("Reboot to 1st power on")
          and b"Reboot to View" in blob and b"Reboot to Playback" in blob and b"Reboot to Clbt" in blob)
    expect_word(0x40522148, 0xE582029C)  # str r0,[r2,#0x29c]
    check("reboot-callee", xhalf.branch_target(word(0x40522150), 0x40522150) == 0x40159668)

    # ---- T159-C4: persistence (PROVISIONAL execution) ----
    expect_word(0x40673CBC, 0xE59F5164)  # ldr r5,[pc,#0x164] (see probe; pool check below)
    expect_word(0x40673CDC, 0xE1C516BA)  # strh r1,[r5,#0x6a]
    check("sys37-save", xhalf.branch_target(word(0x40673CF8), 0x40673CF8) == 0x40125E4C)
    expect_word(0x40673CB4, 0xE1D416BA)  # ldrh r1,[r4,#0x6a]
    check("sys36-read", xhalf.branch_target(word(0x40673CAC), 0x40673CAC) == 0x40125D94)
    expect_word(0x4052309C, 0xE1C436BA)  # strh r3,[r4,#0x6a]  (clbt usbmode)
    expect_word(0x40523010, 0xE1C436B8)  # strh r3,[r4,#0x68]  (clbt boottype)
    expect_word(0x4051D524, 0xE1C536BA)  # strh r3,[r5,#0x6a]  (DPC, low-nibble)
    expect_word(0x4051D50C, 0xE3C3300F)  # bic r3,r3,#0xf
    check("pow-modeset4", xhalf.branch_target(word(0x405181D8), 0x405181D8) == 0x4038D6D0
          and word(0x405181D4) == 0xE3A00004)
    check("pow-usbstart1", xhalf.branch_target(word(0x405181E0), 0x405181E0) == 0x4038D764
          and word(0x405181DC) == 0xE3A00001)
    check("pow-pool", s.decode_word(0x405181B8).pool_value == 0x40E65950)
    expect_word(0x405181BC, 0xE301301D)  # movw r3,#0x101d
    check("pow-no-direct-caller", branch_sites(0x40517B1C) == [])
    print(f"\n{PASSED} passed, {len(FAILURES)} failed: {FAILURES}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except xhalf.ArtifactError as exc:
        print(f"ARTIFACT-ERROR (fail closed): {exc}", file=sys.stderr)
        sys.exit(2)
