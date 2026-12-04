#!/usr/bin/env python3
"""T-309 (XHF-525): persistence scan for 0x4000F270's plain-file arm and its rejection arm.

Static, offline, read-only.  Recursive-descent call closure (own code, Capstone 5.0.7) over the
hash-pinned 2.00 UPD slice.  Roots are DERIVED from tests/t309-f270-validate.py's path
exploration (every direct callee actually called on a file-arm path), plus the boot task chain
and the dispatch failure block 0x40001094..0x400010C4.

Scope/blind spots: direct BL/B and `ldr rX,=imm; blx rX` edges and in-function jump tables only.
Unresolved indirect calls (device ops via [ops+0x60], FS driver ops) are listed, not followed.

Run:  python3 -I -B tests/t309-persistence-closure.py
"""
import importlib.util, os, struct, sys
import capstone
from capstone import arm

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('t309v', os.path.join(HERE, 't309-f270-validate.py'))
V = importlib.util.module_from_spec(spec); spec.loader.exec_module(V)
B = V.load(V.UPD, V.UPD_SHA)
BASE, END = 0x40000000, 0x40000000 + len(B)
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM); md.detail = True
w = lambda a: struct.unpack_from('<I', B, a - BASE)[0]
_c = {}
def dec(a):
    if a not in _c:
        l = list(md.disasm(B[a - BASE:a - BASE + 4], a)); _c[a] = l[0] if l else None
    return _c[a]

def closure(roots):
    seen, calls, unres = set(), {}, []
    work = list(roots)
    while work:
        a = work.pop()
        while BASE <= a < END and a not in seen:
            seen.add(a); i = dec(a)
            if i is None: unres.append((a, 'undecodable')); break
            al = i.cc in (arm.ARM_CC_AL, arm.ARM_CC_INVALID)
            if i.id in (arm.ARM_INS_BL, arm.ARM_INS_BLX) and i.operands[0].type == arm.ARM_OP_IMM:
                t = i.operands[0].imm; calls.setdefault(t, set()).add(a); work.append(t)
            elif i.id == arm.ARM_INS_BLX:
                r = i.reg_name(i.operands[0].reg); t = None
                for k in (4, 8, 12, 16):
                    p = dec(a - k)
                    if p and p.id == arm.ARM_INS_LDR and p.op_str.startswith(r + ', [pc'):
                        t = w(p.address + 8 + p.operands[1].mem.disp); break
                    if p and p.op_str.startswith(r + ','): break
                if t is not None:
                    calls.setdefault(t, set()).add(a)
                    if BASE <= t < END: work.append(t)
                else: unres.append((a, i.mnemonic + ' ' + i.op_str))
            elif i.id == arm.ARM_INS_B:
                t = i.operands[0].imm
                if t == a: break
                if t in WRITERS: calls.setdefault(t, set()).add(a)
                work.append(t)
                if al: break
            elif i.id == arm.ARM_INS_BX:
                if i.op_str != 'lr': unres.append((a, 'bx ' + i.op_str))
                if al: break
            elif i.id in (arm.ARM_INS_POP, arm.ARM_INS_LDM) and 'pc' in i.op_str:
                if al: break
            elif i.id == arm.ARM_INS_LDR and i.op_str.startswith('pc'):
                if '[pc, r' in i.op_str:
                    k = a + 8
                    while BASE <= w(k) < END and abs(w(k) - a) < 0x2000: work.append(w(k)); k += 4
                else: unres.append((a, i.mnemonic + ' ' + i.op_str))
                if al: break
            elif i.id in (arm.ARM_INS_BKPT, arm.ARM_INS_UDF): break
            a += 4
    return seen, calls, unres

WRITERS = {0x40040798: 'vfsWrite', 0x4004B49C: 'posix_write', 0x4000FC70: 'card ISP', 0x400172AC: 'ISP engine',
           0x4002C9CC: 'NAND op6 nandFwWrite', 0x4002D4FC: 'NAND op1', 0x4002DCE8: 'NAND op3', 0x4002DB7C: 'NAND op7',
           0x40069210: 'RTC register write', 0x40069374: 'RTC init', 0x1000003C: '-'}
def hits(seen, calls):
    h = {WRITERS[t]: sorted(hex(x) for x in calls[t]) for t in calls if t in WRITERS}
    # direct MMIO stores to the RTC command register 0x10000984 (mov rX,#0x10000000 ... strb [rX,#0x984])
    for a in seen:
        i = dec(a)
        if i and i.id == arm.ARM_INS_STRB and i.op_str.endswith('#0x984]'):
            h.setdefault('RTC cmd store 0x10000984', []).append(hex(a))
        if i and i.id == arm.ARM_INS_STR and i.op_str.endswith('#0x3c]'):
            for k in (4, 8, 12, 16, 20):
                p = dec(a - k)
                if p and p.op_str.endswith('#0x10000000') and p.op_str.split(',')[0] == i.op_str.split('[')[1].split(',')[0]:
                    h.setdefault('SoC reset store 0x1000003C', []).append(hex(a))
    return h

RES = []
def check(cid, ok, d):
    RES.append(ok); print(f"{'PASS' if ok else 'FAIL'} {cid} {d}")

def main():
    upd = bytes(B)
    ps = V.run_f270(upd)
    fp = [p for p in ps if any(e[0] == 'CALL' and e[1] == 0x4000F434 for e in p.ev)]
    roots = sorted({e[2] for p in fp for e in p.ev if e[0] == 'CALL' and isinstance(e[2], int)})
    print('file-arm direct callees (derived from the path exploration):', [hex(r) for r in roots])
    sets = {
        'P1 file arm (F270 callees)': roots,
        'P2 boot task + handoff + stub': [0x4000F1B0, 0x400123DC],
        'P3 failure block 0x40001094..C4': [0x40075EA4, 0x400874E8, 0x40069374],
        'P4 failure block without 0x40069374': [0x40075EA4, 0x400874E8],
        'K1 CONTROL monitor "isp" handler': [0x40009DE4],
    }
    out = {}
    for k, r in sets.items():
        seen, calls, unres = closure(r)
        h = hits(seen, calls)
        out[k] = h
        ind = sorted({hex(a) for a, _ in unres})
        print(f'   {k}: {len(seen)} instrs, {len(calls)} call targets, {len(unres)} unresolved indirect: {ind[:12]}{"..." if len(ind) > 12 else ""}')
        print(f'      writer/RTC/reset hits: {h}')
    check('P1', not out['P1 file arm (F270 callees)'], 'file arm: no direct path to vfsWrite/posix_write/ISP/NAND writers/RTC/SoC reset')
    check('P2', not out['P2 boot task + handoff + stub'], 'task/handoff/stub: none of the above')
    h3 = out['P3 failure block 0x40001094..C4']
    check('P3', 'RTC register write' in h3 and 'RTC cmd store 0x10000984' in h3,
          f'FAILURE BLOCK REACHES RTC REGISTER WRITES via 0x40069374 (contradicts T-308 "no RTC write on the rejection arm"): {h3.get("RTC register write")}')
    check('P4', not out['P4 failure block without 0x40069374'], 'negative control: the same block without 0x40069374 reaches none')
    check('K1', 'vfsWrite' in out['K1 CONTROL monitor "isp" handler'] or 'posix_write' in out['K1 CONTROL monitor "isp" handler'],
          'positive control: the monitor isp handler closure does reach the FS writer (the scan can see writers)')
    # SoC reset store control: the card-ISP 'reboot' block 0x40001054..0x4000106C must be found
    s5, c5, _ = closure([0x40001054])
    check('K2', 'SoC reset store 0x1000003C' in hits(s5, c5), 'positive control: [0x1000003C]=1 at 0x4000106C is detected by the reset-store scan')
    # the failure block itself does not store 0x1000003C
    blk = [dec(a) for a in range(0x40001094, 0x400010C8, 4)]
    check('P5', not any(i.op_str.endswith('#0x3c]') for i in blk), 'failure block 0x40001094..0x400010C4 has no store to 0x1000003C')
    # once-guard: the RTC init writes only on the first call; other callers of 0x40069374 exist
    callers = [a for a in range(BASE, END - 4, 4) if (lambda x: ((x >> 25) & 7) == 5 and (x >> 28) != 0xF and
               (a + 8 + (((x & 0xFFFFFF) ^ 0x800000) - 0x800000) * 4) == 0x40069374)(w(a))]
    check('P6', sorted(callers) == [0x400010C0, 0x40065AC8, 0x40065BC4],
          f'0x40069374 direct BL/B callers: {[hex(c) for c in sorted(callers)]} (0x400010C0 is also the target of the dispatch early exit 0x400009D8; 0x40065AC8/BC4 are time getters) -> whether the guard is already set at the failure block is UNKNOWN')
    print(f'\nSUMMARY: {len(RES)} checks, {RES.count(False)} FAIL')
    return RES.count(False)

if __name__ == '__main__':
    sys.exit(1 if main() else 0)
