"""T-079 deterministic reconstruction test for the `boot <file>` op-0xA device call.

Question: at UPD 0x4000FB40 the boot handler performs an unconditional indirect call
`dev->fn(0xA, bufA+0x800, -1)` through [dev+0x60]. This script re-derives, from the
UPD slice alone, which function can be at [dev+0x60] and what op 0xA dispatches to.

Read-only, offline. Exit 0 = all assertions pass; exit 1 = assertion failure;
exit 2 = hash/input mismatch.

Negative controls included:
  * op 5 and op 0xB must NOT resolve to the same callee as op 0xA;
  * an unsupported media strap (0x60) must have no key-1 registration branch.
"""
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

from t079_lib import BASE, UPD, UPD_SHA, load, off_of, raw, u32

FAIL = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        FAIL.append(msg)


def insn(data, va):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    out = list(md.disasm(raw(data, va, 4), va))
    return out[0] if len(out) == 1 else None


def pool_word(data, va):
    """Resolve `ldr Rt,[pc,#d]` at va -> (literal address, value)."""
    i = insn(data, va)
    assert i.mnemonic == "ldr", (hex(va), i.mnemonic)
    mem = i.operands[1].mem
    lit = va + 8 + mem.disp
    return lit, u32(data, lit)


def bl_target(data, va):
    i = insn(data, va)
    assert i.mnemonic in ("bl", "b"), (hex(va), i.mnemonic)
    return i.operands[0].imm


def jump_table(data, loader_va, n):
    """Entries of `ldrls pc,[pc,Rn,lsl#2]` at loader_va; table base = loader_va+8."""
    return [u32(data, loader_va + 8 + 4 * k) for k in range(n)]


def find_op_switch(data, fn_va, scan=0x80):
    """Find `cmp rX,#N` followed by `ldrls pc,[pc,rX,lsl#2]` in fn_va..fn_va+scan."""
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    ins = list(md.disasm(raw(data, fn_va, scan), fn_va))
    for k in range(len(ins) - 1):
        a, b = ins[k], ins[k + 1]
        if a.mnemonic == "cmp" and a.operands[1].type == 2 \
                and b.mnemonic == "ldrls" and b.op_str.startswith("pc, [pc,"):
            return a.operands[1].imm, b.address
    return None, None


def reconstruct_descriptor(data, start, end):
    """Replay the straight-line stack template build up to the first bl."""
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    regs, stack, base_k = {}, {}, None
    for i in md.disasm(raw(data, start, end - start), start):
        m, ops = i.mnemonic, i.operands
        if m in ("bl", "b") and ops and ops[0].type == 2:
            return base_k, stack
        if m == "ldr" and len(ops) == 2 and ops[1].type == 3:
            mem = ops[1].mem
            if md.reg_name(mem.base) == "pc" and mem.index == 0:
                regs[i.reg_name(ops[0].reg)] = u32(data, i.address + 8 + mem.disp)
        elif m in ("mov", "movw") and len(ops) == 2 and ops[1].type == 2:
            regs[i.reg_name(ops[0].reg)] = ops[1].imm
        elif m == "movt" and len(ops) == 2 and ops[1].type == 2:
            r = i.reg_name(ops[0].reg)
            regs[r] = ((ops[1].imm << 16) | (regs.get(r, 0) & 0xFFFF)) & 0xFFFFFFFF
        elif m == "str" and len(ops) == 2 and ops[1].type == 3:
            mem = ops[1].mem
            if md.reg_name(mem.base) == "sp" and mem.index == 0:
                stack[mem.disp] = regs.get(i.reg_name(ops[0].reg))
        elif m == "add" and len(ops) == 3 and i.reg_name(ops[0].reg) == "r0" \
                and md.reg_name(ops[1].reg) == "sp" and ops[2].type == 2:
            base_k = ops[2].imm
    raise AssertionError("no bl found in %x..%x" % (start, end))


def strings_in(data, start, end):
    """Strings *referenced* by pc-relative pool loads inside [start,end)."""
    import re
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    out = []
    for i in md.disasm(raw(data, start, end - start), start):
        if i.mnemonic != "ldr" or len(i.operands) != 2 or i.operands[1].type != 3:
            continue
        mem = i.operands[1].mem
        if md.reg_name(mem.base) != "pc" or mem.index != 0:
            continue
        v = u32(data, i.address + 8 + mem.disp)
        if v is None or not (0x40080000 <= v < BASE + len(data)):
            continue
        o = off_of(v)
        e = data.find(b"\x00", o)
        if e < 0:
            continue
        try:
            out.append((i.address, data[o:e].decode("ascii")))
        except UnicodeDecodeError:
            pass
    return out


def main():
    data = load(UPD, UPD_SHA)  # exits 2 on mismatch
    print("UPD slice %s sha256 OK, %d bytes, VA 0x%08x..0x%08x" %
          (UPD, len(data), BASE, BASE + len(data)))

    # --- 1. the unconditional op-0xA call site ------------------------------
    check(u32(data, 0x4000F28C) == 0xEB002D78 and
          insn(data, 0x4000F28C).op_str == "#0x4001a874",
          "0x4000F28C is the BL that obtains the key-1 device object (0x4001A874)")
    check(insn(data, 0x4000F294).op_str == "r8, r0",
          "0x4000F294 keeps it in r8 (mov r8,r0)")

    exp = {0x4000FB40: ("ldr", "r1, [r6, #4]"),
           0x4000FB44: ("ldr", "r3, [r8, #0x60]"),
           0x4000FB48: ("mov", "r0, #0xa"),
           0x4000FB4C: ("add", "r1, r1, #0x800"),
           0x4000FB50: ("mvn", "r2, #0"),
           0x4000FB54: ("blx", "r3")}
    ok = True
    for va, (m, s) in exp.items():
        i = insn(data, va)
        if i.mnemonic != m or i.op_str != s:
            ok = False
            print("   mismatch at 0x%08x: %s %s" % (va, i.mnemonic, i.op_str))
    check(ok, "op-0xA call block 0x4000FB40..0x4000FB54 decodes exactly as expected")
    check(u32(data, 0x4000FC3C) == 0x400A2CB8,
          "0x4000FC3C pool word == boot struct 0x400A2CB8 (so [r6,#4] is bufA)")

    # no conditional branch between the read result check and the call
    branch = False
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    for i in md.disasm(raw(data, 0x4000FB24, 0x4000FB54 - 0x4000FB24), 0x4000FB24):
        if i.mnemonic in ("b", "bx", "blx") or i.mnemonic.startswith("b") and i.mnemonic not in ("bl", "bic"):
            branch = True
    check(not branch, "no control-flow instruction inside 0x4000FB24..0x4000FB54 "
                      "(op 0xA call is unconditional on this block)")

    # --- 2. object resolution chain ----------------------------------------
    lit, val = pool_word(data, 0x4001A844)
    check(val == 0x400A39D0, "0x4001A844 key-table literal == 0x400A39D0")
    check(insn(data, 0x4001A848).op_str.startswith("r2, [r3, r0, lsl #1]"),
          "0x4001A844 indexes the key table by 2*key")
    lit, val = pool_word(data, 0x4001ADC8)
    check(val == 0x4009DE2C, "0x4001ADC8 base-pointer literal == 0x4009DE2C")
    check(insn(data, 0x4001ADCC).op_str == "r2, #0x64" and
          insn(data, 0x4001ADD4).mnemonic == "mla",
          "0x4001ADC8 computes base + 0x64*index")
    check(u32(data, 0x4009DE2C) == 0xFFFFFFFF,
          "shipped [0x4009DE2C] == 0xFFFFFFFF (runtime-initialised sentinel)")

    # the only initialiser: 0x4001AAAC (disk_logi table alloc)
    lit, val = pool_word(data, 0x4001AB4C)
    check(val == 0x4009DE2C and insn(data, 0x4001AB54).op_str == "r1, [r2]",
          "0x4001AAAC stores the malloc'd table base into 0x4009DE2C")
    check(insn(data, 0x4001AAE0).op_str == "r6, r6, r0" and
          insn(data, 0x4001AAE4).op_str == "r0, r6",
          "0x4001AAAC allocates 0x64*count bytes")
    check(u32(data, 0x4001AB98) == 0x400A3A28,
          "0x4001AAAC keeps count/used/last in the control block at 0x400A3A28")

    # callers of the allocator: the boot selector
    check(bl_target(data, 0x40000C74) == 0x4001AAAC and
          insn(data, 0x40000C70).op_str == "r0, #3",
          "0x400009C4 calls 0x4001AAAC(3) (three descriptor slots)")
    check(bl_target(data, 0x40001390) == 0x400009C4,
          "0x40001388 (boot selector) calls 0x400009C4 before creating the monitor")

    # key-table write (validity byte = 1, index byte = descriptor index)
    lit, val = pool_word(data, 0x4001A7C8)
    check(val == 0x400A39D0, "0x4001A7C8 writes the key table at 0x400A39D0")
    check(insn(data, 0x4001A7CC).op_str == "r2, #1",
          "0x4001A7C8 sets the validity byte to 1")

    # --- 3. the four key-1 registrants -------------------------------------
    # (start, end-at-first-bl, expected module hint, expected dispatch fn)
    regs = [
        (0x4001BAA8, 0x4001BB40, "libsd", 0x4001B810),     # strap 0x80
        (0x4001BE6C, 0x4001BF04, "libnand", 0x4001BB80),   # strap 0x00/0x20/0x40
        (0x4001D7F0, 0x4001D888, "libemmc", 0x4001D5A8),   # strap 0xA0
        (0x4001DBE8, 0x4001DC80, "libspi", 0x4001D8C8),    # strap 0xC0
    ]
    descs = {}
    for start, end, mod, disp in regs:
        base_k, stack = reconstruct_descriptor(data, start, end)
        check(base_k == 4, "0x%08x descriptor base is sp+4" % start)
        key = stack.get(base_k)
        field60 = stack.get(base_k + 0x60)
        modfn = stack.get(base_k + 0x3C)
        check(key == 1, "0x%08x registers key 1 (word0=%r)" % (start, key))
        check(field60 == disp, "0x%08x sets desc[+0x60] = 0x%08x" % (start, disp))
        check(modfn is not None and 0x4001E000 <= modfn < 0x4003D000,
              "0x%08x desc[+0x3c] = 0x%08x (media-module method)" % (start, modfn or 0))
        # module hint by address range, purely documentary
        lo, hi = {"libsd": (0x4001E000, 0x40027000),
                  "libnand": (0x4002A000, 0x40032000),
                  "libemmc": (0x40033000, 0x40036000),
                  "libspi": (0x40037000, 0x4003C000)}[mod]
        check(lo <= modfn < hi, "0x%08x desc[+0x3c] lies in the %s range" % (start, mod))
        descs[disp] = mod

    # --- 4. strap -> registrant mapping (negative control on 0x60) ---------
    # decode the compare chain at 0x40000C80..0x40000CF8
    cmp_sites = {0x40000C8C: 0x40, 0x40000C98: 0x00, 0x40000CA0: 0x20,
                 0x40000CAC: 0xA0, 0x40000CB4: 0xC0, 0x40000CBC: 0x80}
    ok = True
    for va, imm in cmp_sites.items():
        i = insn(data, va)
        if i.mnemonic != "cmp" or i.op_str not in ("r3, #0x%x" % imm, "r3, #%d" % imm):
            ok = False
            print("   cmp mismatch at 0x%08x: %s %s" % (va, i.mnemonic, i.op_str))
    check(ok, "media-strap compare chain matches {0x00,0x20,0x40,0x80,0xA0,0xC0}")
    check(bl_target(data, 0x40000CD8) == 0x4001BE6C and
          bl_target(data, 0x40000CE8) == 0x4001BAA8 and
          bl_target(data, 0x40000CF0) == 0x4001D7F0 and
          bl_target(data, 0x40000CE0) == 0x4001DBE8,
          "strap branches register nand/sd/emmc/spi key-1 drivers")
    check(insn(data, 0x40000CF8).mnemonic == "ldr" and
          bl_target(data, 0x40000CFC) == 0x4007AC04,
          "unhandled strap (e.g. 0x60) goes to an error print, not a registration")

    # --- 5. dispatch tables ------------------------------------------------
    expected_op_a = {0x4001B810: 0x40025F10, 0x4001BB80: 0x4002CC34,
                     0x4001D5A8: 0x40033DB0, 0x4001D8C8: 0x4003A884}
    for disp, handler in expected_op_a.items():
        n, loader = find_op_switch(data, disp)
        check(n is not None, "0x%08x has a cmp/ldrls pc op switch" % disp)
        tbl = jump_table(data, loader, n + 1)
        tgt_a = tbl[0x0A]
        # the handler block is a stub: ldr r3,[sp,#0xc]; ldm r3,{r0,r1}; bl <handler>
        blk_ok = (insn(data, tgt_a).op_str == "r3, [sp, #0xc]" and
                  insn(data, tgt_a + 8).mnemonic == "bl")
        callee = bl_target(data, tgt_a + 8)
        check(blk_ok and callee == handler,
              "0x%08x op 0xA -> block 0x%08x -> 0x%08x" % (disp, tgt_a, callee))
        # negative controls
        check(tbl[0x05] != tgt_a, "op 5 does not alias op 0xA at 0x%08x" % disp)
        default = bl_target(data, loader + 4)  # out-of-range fallthrough `b`
        check(tbl[0x0B] == default,
              "op 0xB maps to the default/unsupported block 0x%08x" % default)
        print("      table n=%d  op5=0x%08x  opA=0x%08x  default=0x%08x" %
              (n, tbl[5], tbl[10], default))

    # --- 6. op-0xA handlers are reads --------------------------------------
    # SD: handler tail-calls 0x40020978; that function references "sdRead"
    check(bl_target(data, 0x40025F7C) == 0x40020978,
          "SD op-0xA handler calls 0x40020978 with (dev,lba,0x20,buf)")
    sd_tags = [s for _, s in strings_in(data, 0x40020978, 0x40021A78)]
    check(any("sdRead" in s for s in sd_tags),
          "0x40020978 carries the 'sdRead' error tag")
    h_tags = [t for _, t in strings_in(data, 0x40025F10, 0x40025FA4)]
    check(not any(("write" in t.lower() or "erase" in t.lower()) for t in h_tags),
          "SD op-0xA handler body references no write/erase tag (bounded to 0x94 bytes)")

    # NAND: 0x4002CC34 -> tag 'nandRsvHeaderRead'
    nand_tags = [s for _, s in strings_in(data, 0x4002CC34, 0x4002CD20)]
    check("nandRsvHeaderRead" in nand_tags,
          "0x4002CC34 carries the 'nandRsvHeaderRead' tag")
    check(insn(data, 0x4002CCE4).mnemonic == "bl" and
          insn(data, 0x4002CCE0).op_str == "r0, r6",
          "0x4002CC34 copies the filled malloc buffer into the caller buffer (memcpy)")

    # eMMC: 0x40033DB0 tail-calls 0x40033004 which references CMD 17/18
    check(insn(data, 0x40033E10).op_str == "#0x40033004",
          "eMMC op-0xA handler tail-calls 0x40033004")
    emmc_tags = [s for _, s in strings_in(data, 0x40033004, 0x40033120)]
    check(any("CMD 17/18" in s for s in emmc_tags),
          "0x40033004 references the eMMC CMD 17/18 (read) error path")

    # SPI: 0x4003A884 -> 'spiRsvHeaderRead' + spiSectRead
    spi_tags = [s for _, s in strings_in(data, 0x4003A884, 0x4003A964)]
    check("spiRsvHeaderRead" in spi_tags,
          "0x4003A884 carries the 'spiRsvHeaderRead' tag")
    check(bl_target(data, 0x4003A934) == 0x40036210,
          "0x4003A884 reads with spiSectRead (0x40036210)")

    # --- summary -----------------------------------------------------------
    print()
    if FAIL:
        print("RESULT: FAIL (%d assertions)" % len(FAIL))
        return 1
    print("RESULT: PASS (all assertions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
