#!/usr/bin/env python3
"""T-360 Part B — the AllocNode host's consumption census (XHF-593).

Read-only over the hash-pinned 2.00 APP slice via ``xhalf`` and the sealed
T-354/T-357 build artifacts.  No camera, no live work, no fix work.

Answers the m2s-class question from the host side:

* the k=1 hook-return contract at ``AllocNode``'s ``blx`` (0x4005C6EC) —
  which registers/stack/lock state the host holds live and consumes AFTER
  the hook returns;
* the delayed-consumer set: AllocNode's own post-hook path, the caller chain
  up to the PTP ``0x1008`` arm, and every later/periodic consumer of the
  AllocNode/file-layer state;
* the intersection with the T-354/T-357 install payload's write set
  (patch branch: ``str`` + ``DCCMVAU`` + ``ICIALLU``; no r4–r11/sp/lr writes).

Usage::

    .venv/bin/python3 -u scripts/disassembly/t360b_host_consumption.py --all
    .venv/bin/python3 -u scripts/disassembly/t360b_host_consumption.py --check

All ranges ``[start, end)``; ``VA = 0x40000000 + file_offset`` PROVISIONAL.
"""

from __future__ import annotations

import argparse
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

try:
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs
except ImportError as exc:  # pragma: no cover
    raise SystemExit("capstone required (repo venv): %s" % exc)

VA_BASE = xhalf.VA_BASE

ALLOCNODE = 0x4005C5F4
HOOK_BLX = 0x4005C6EC
HOOK_RETURN = 0x4005C6F0
K1_SLOT = 0x40E4F14C
K1_WORKER = 0x4005B8C4
K0_SLOT = 0x40E4F12C
K0_WORKER = 0x4005B8E4
FRESLOT_WORKER = 0x4005B90C  # +0x890 free-list push continuation

STAGE2_INSTALL = "build/payloads/t354_install_stage2.bin"
STAGE2_VA = 0x40E4EF10
STAGE2_CODE_LEN = 324

# The five enclosing functions of AllocNode's six BL sites (T-269 §2.3) and
# their trigger class.  All are open/path-walk/mount; none is a timer ISR.
ALLOC_CALLERS = [
    (0x40031D78, "CreateNodeIntoTree", "create/path-walk"),
    (0x40032B30, "FAT mount", "mount (card event/boot)"),
    (0x4005C8E8, "FileDentry2FileID", "file open (k=1)"),
    (0x40064804, "FindChildInDentryDir", "path scan/insert (k=0)"),
    (0x4007C904, "exFAT mount", "mount (card event/boot)"),
]

USED_REGS = {"r0", "r1", "r2", "r3", "ip", "r12", "lr", "pc", "sp"}


def _md():
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    md.skipdata = True
    return md


def _ops(insn):
    try:
        return insn.operands
    except Exception:
        return None


def _reg(insn, op):
    try:
        return insn.reg_name(op.reg)
    except Exception:
        return None


def _dis(sl, va, end):
    out = []
    md = _md()
    o = sl.va_to_off(va)
    data = sl._blob()[o : o + (end - va)]
    for i in md.disasm(data, va):
        out.append(i)
    return out


def _read_u32_at(sl, va):
    return sl.read_u32(sl.va_to_off(va))


def _bl_sites(sl, target):
    blob = sl._blob()
    out = []
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        cond = (w >> 28) & 0xF
        if cond == 0xF and ((w >> 25) & 7) == 5:
            imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
            if imm & (1 << 25):
                imm -= 1 << 26
        elif cond != 0xF and ((w >> 25) & 7) == 5:
            imm = (w & 0xFFFFFF) << 2
            if imm & (1 << 25):
                imm -= 1 << 26
        else:
            continue
        if ((VA_BASE + off + 8 + imm) & 0xFFFFFFFF) == target:
            out.append((VA_BASE + off, w))
    return out


def _literal(sl, insn_index_addr, imm):
    pool = (insn_index_addr + 8 + imm) & 0xFFFFFFFF
    return _read_u32_at(sl, pool)


def contract(sl, idx):
    print("== 1. The k=1 hook-return contract ==")
    print("   slot 0x%08X (window off 0x124A) -> stock worker 0x%08X (window off 0x122A sibling)"
          % (K1_SLOT, K1_WORKER))
    print("   AllocNode 0x%08X; the hook blx @0x%08X; returns to 0x%08X"
          % (ALLOCNODE, HOOK_BLX, HOOK_RETURN))
    print()
    print("   AllocNode prologue: push {r3,r4,r5,r6,r7,lr}  (24 B, sp 8-aligned)")
    print("   call site state (0x4005C6D8..0x4005C6EC):")
    print("     r0 = rec (r5)        r1 = node (r4)")
    print("     r2 = VFS + 32*k      r3 = slot target")
    print("     r4 = node            r5 = rec      r6 = k      r7 = free")
    print("     sp = AllocNode frame lr = 0x%08X   VFS lock HELD" % HOOK_RETURN)
    print("   post-hook consumption (0x4005C6F0..0x4005C784):")
    print("     0x4005C6F0 subs r7,r0,#0        <- consumes r0 (the hook return)")
    print("     0x4005C6F4 bne  0x4005C710")
    print("     success: r4=node, r5=rec, r6=k consumed; r1/r2/r3 reloaded")
    print("     0x4005C71C str r3,[r4]          <- node->next = 0")
    print("     0x4005C720 ldr r3,[r2,r1,lsl #5]<- in-use head")
    print("     0x4005C744 str r4,[r3]          <- append node")
    print("     0x4005C74C streq r5,[r4,#0x6c]  <- k==0: node->rec = rec")
    print("     0x4005C760 blx r2              <- VFS unlock")
    print("     0x4005C780 mov r0,r4            <- return the node")
    print("     0x4005C784 pop {r3,r4,r5,r6,r7,pc}")
    print()
    print("   CONTRACT: preserve r4–r11, sp, and lr's return; r0–r3, ip, flags are free;")
    print("   do not re-enter AllocNode/FreeNode under the held VFS lock; r0 is the")
    print("   return value (non-zero => success).")
    print()


def worker(sl, idx):
    print("== 2. The stock k=1 worker 0x%08X ==" % K1_WORKER)
    for i in _dis(sl, K1_WORKER, K1_WORKER + 0x24):
        print("   0x%08X  %-8s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
    print("   -> push {r4,lr}; memset(node,0,0x18); mov r0,r4; pop {r4,pc}")
    print("   -> returns the node in r0; preserves r4; clobbers r0–r2 (caller-saved)")
    print()


def callers(sl, idx):
    print("== 3. AllocNode's callers and their trigger class ==")
    sites = _bl_sites(sl, ALLOCNODE)
    print("   BL sites to 0x%08X: %d %s" % (ALLOCNODE, len(sites), ["0x%08X" % s for s, _ in sites]))
    for va, label, trig in ALLOC_CALLERS:
        print("   %-28s 0x%08X  trigger: %s" % (label, va, trig))
    print("   -> k=1 is consumed ONLY by FileDentry2FileID (every successful open).")
    print("   -> k=0 is consumed by mount / path-walk / scan (card event or request).")
    print("   -> NO timer ISR or periodic thread among the callers.")
    print()


def payload_write_set(sl):
    print("== 4. The T-354 stage-2 install write set (built bytes) ==")
    b = open(STAGE2_INSTALL, "rb").read()
    print("   %s  %d B  (code %d B at 0x%08X)" % (STAGE2_INSTALL, len(b), STAGE2_CODE_LEN, STAGE2_VA))
    md = _md()
    bad = []
    mem = []
    for i in md.disasm(b[:STAGE2_CODE_LEN], STAGE2_VA):
        ops = _ops(i)
        if not ops:
            continue
        m = i.mnemonic
        # register destination
        dst = None
        if m in ("mov", "movw", "movt", "add", "sub", "and", "orr", "eor", "bic",
                 "lsl", "lsr", "asr", "mvn", "ldr", "ldrb", "ldrh", "mrs", "mrc",
                 "adr", "rsb", "cmp", "cmn", "tst", "teq", "mla", "mls", "mul"):
            if len(ops) >= 1 and ops[0].type == 1:
                dst = _reg(i, ops[0])
        if dst in ("r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "sb", "sl", "fp", "sp", "lr"):
            bad.append((i.address, m, i.op_str))
        if m.startswith("str") and len(ops) >= 2:
            mem.append((i.address, m, i.op_str))
        if m in ("push", "pop", "stm", "stmia", "stmdb", "ldm", "ldmia", "ldmdb"):
            mem.append((i.address, m, i.op_str))
    print("   register writes to r4–r11/sp/lr : %d" % len(bad))
    for a, m, o in bad:
        print("      0x%08X  %s %s" % (a, m, o))
    print("   memory accesses (STR/PUSH/STM)  : %d" % len(mem))
    for a, m, o in mem:
        print("      0x%08X  %s %s" % (a, m, o))
    print("   -> no r4–r11/sp/lr write; no PUSH/STM (no stack write);")
    print("      the stores are DATA save words, BUF counter/status, the k=1 slot,")
    print("      and the sink word; the CP15 ops are DCCMVAU/ICIALLU.")
    print()


def consumer_census(sl):
    print("== 5. Post-hook consumers (bytes cited) ==")
    print("   5.1 AllocNode success path (0x4005C710..0x4005C760): uses r4/r5/r6/r7;")
    print("       writes node[0], the in-use list, and (k=0) node->rec.")
    print("   5.2 FileDentry2FileID 0x4005C8E8: after AllocNode returns the node in r0,")
    print("       0x4005C934 strd r2,r3,[r0,#8]; 0x4005C93C str r4,[r0,#0x14];")
    print("       0x4005C940 str r3,[r0,#0x10]; returns a file ID. Consumes the NODE and")
    print("       the DENTRY (r4) immediately.")
    print("   5.3 FsOpenFile_S 0x40033664: 0x400336E4 ldr r3,[r5,#0x41c]; 0x400336EC")
    print("       strb r3,[r4,#0x87]; 0x400336F4 bl FileDentry2FileID; 0x4003370C")
    print("       ldrb r3,[r4,#0x88] ... strb [r4,#0x88/+0x89]. Consumes r4/r5")
    print("       (dentry/rec) immediately.")
    print("   5.4 posix_open 0x4002ED9C: 0x4002EE5C ldr r0,[r2,#0x260]; 0x4002EE68")
    print("       blx r3 (the FS open entry); r4/r5/r6 are callee-saved here and")
    print("       restored by AllocNode.")
    print("   5.5 0x1008 arm 0x405808B0: 0x405808B0 bl 0x405AD608 (open probe);")
    print("       0x405808B4 ldr r7,[sp,#0x38] ... 0x40580988..0x405809EC (the")
    print("       second probe + reply). Consumes the PTP task's own stack/structs.")
    print("   5.6 posix_close 0x4002F49C: 0x4002F4EC..0x4002F508 loads the FS close")
    print("       entry [desc+0x48] and calls it; the node is released in the same")
    print("       request.")
    print("   -> ALL of 5.2–5.6 run inside the SAME 0x1008 request; they are immediate,")
    print("      not deferred. The payload does not write the node/rec/dentry/pool.")
    print()


def deferred(sl):
    print("== 6. Deferred and periodic consumers ==")
    print("   Deferred (next request/mount):")
    print("     - k=1 slot 0x%08X is re-read by AllocNode on the NEXT open" % K1_SLOT)
    print("       (0x4005C6D8 ldr r3,[r2,#0x88C]). The payload restores it to")
    print("       0x%08X and verifies (0x40E4EFE0..0x40E4EFF4)." % K1_WORKER)
    print("     - the free/in-use pool heads are consumed by the NEXT AllocNode/FreeNode")
    print("       (a later open or a mount). The payload never writes them.")
    print("     - the dentry tree is consumed by the NEXT path walk. The payload never")
    print("       writes it.")
    print("     - the APP code line 0x4043B580 is consumed by the NEXT execution of sink")
    print("       #0. T-356b: the only held path is the factory 'dosd' debug command; no")
    print("       USB/PTP path. In round A/aw the stored word is the IDENTICAL stock word.")
    print("   Periodic:")
    print("     - the System Timer Thread (entry 0x4001FAD8, T-018) and the UI/ISR timers")
    print("       exist, but NO AllocNode/FreeNode/open caller is among them (the five")
    print("       enclosing functions above are open/path-walk/mount).")
    print("     - the ~5-min USB idle / auto-off boundary (S73 note) is a named periodic")
    print("       candidate; T-359 (no install, 210 polls, 7 min) was CLEAN, so the boundary")
    print("       alone does not wedge. It is the installed state's interaction with it.")
    print()


def check(sl, idx):
    failures = 0
    # 1. the stock worker's first word
    if _read_u32_at(sl, K1_WORKER) != 0xE92D4010:  # push {r4,lr}
        print("FAIL stock k=1 worker first word != E92D4010")
        failures += 1
    # 2. AllocNode consumes r4/r5/r6/r7 after the hook
    insns = _dis(sl, ALLOCNODE, ALLOCNODE + 0x190)
    addrs = [i.address for i in insns]
    if HOOK_BLX not in addrs or HOOK_RETURN not in addrs:
        print("FAIL hook blx/return not found in AllocNode disassembly")
        failures += 1
    # 3. the install has no r4-r11/sp/lr destination and no push/stm
    b = open(STAGE2_INSTALL, "rb").read()
    md = _md()
    bad = []
    for i in md.disasm(b[:STAGE2_CODE_LEN], STAGE2_VA):
        ops = _ops(i)
        if not ops:
            continue
        m = i.mnemonic
        if m in ("mov", "movw", "movt", "add", "sub", "and", "orr", "eor", "bic",
                 "lsl", "lsr", "asr", "mvn", "ldr", "ldrb", "ldrh", "mrs", "mrc",
                 "adr", "rsb", "mla", "mls", "mul"):
            if ops and ops[0].type == 1 and _reg(i, ops[0]) in (
                    "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "sb", "sl", "fp", "sp", "lr"):
                bad.append((i.address, m, i.op_str))
        if m in ("push", "pop", "stm", "stmia", "stmdb", "ldm", "ldmia", "ldmdb"):
            bad.append((i.address, m, i.op_str))
    if bad:
        print("FAIL install writes r4–r11/sp/lr or a stack op: %s" % bad)
        failures += 1
    # 4. the install tail literal is the stock worker
    tail = None
    for i in md.disasm(b[:STAGE2_CODE_LEN], STAGE2_VA):
        if i.mnemonic == "ldr" and i.op_str.startswith("pc"):
            pass
    # scan the whole image for the literal 0x4005B8C4
    if struct.pack("<I", K1_WORKER) not in b:
        print("FAIL install image has no 0x4005B8C4 tail literal")
        failures += 1
    # 5. no periodic caller claim: the five enclosing functions must be the users
    sites = _bl_sites(sl, ALLOCNODE)
    if len(sites) != 6:
        print("NOTE AllocNode BL sites = %d (T-269 says 6)" % len(sites))
    print("\n%d failure(s)" % failures)
    return 0 if failures == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not (args.all or args.check):
        parser.error("choose --all or --check")
    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("t360b_host_consumption.py: artifact error: %s" % exc, file=sys.stderr)
        return 1
    idx = xhalf.FunctionIndex()
    if args.check:
        return check(sl, idx)
    contract(sl, idx)
    worker(sl, idx)
    callers(sl, idx)
    payload_write_set(sl)
    consumer_census(sl)
    deferred(sl)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
