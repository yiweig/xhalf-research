#!/usr/bin/env python3
"""T-033 independent targeted scanner. Deterministic, read-only.

Heuristic but explicit: aligned A32 decode, local constant tracking, no dataflow
solver. Used to find candidate stores to a named address and to inventory
indirect transfers. Every hit must be manually confirmed in context.
"""
import sys, struct, argparse
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_MEM, ARM_OP_IMM, ARM_OP_REG

ART = {
    "upd": ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin", 0x200),
    "app": ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin", 0x8FE3D20),
}
BASE = 0x40000000
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True


def load(k):
    p, s = ART[k]
    with open(p, "rb") as f:
        return f.read(), s


def imm_of(op):
    if op.type == ARM_OP_IMM:
        return op.imm
    return None


def rd_of(ins):
    return ins.reg_name(ins.operands[0].reg) if ins.operands and ins.operands[0].type == ARM_OP_REG else None


def mem_info(ins):
    for op in ins.operands:
        if op.type == ARM_OP_MEM:
            return op.mem
    return None


def cmd_writes(a):
    data, s = load(a.art)
    target = a.addr
    consts = {}
    hits = []
    for f in range(0, len(data) - 3, 4):
        w = struct.unpack_from("<I", data, f)[0]
        gen = list(md.disasm(data[f:f+4], BASE + f, 1))
        if not gen:
            continue
        ins = gen[0]
        mn = ins.mnemonic
        # update simple register constants
        try:
            ops = ins.operands
        except Exception:
            ops = []
        # resolve ldr rX,[pc,#imm]
        if mn == "ldr" and len(ops) >= 2 and ops[0].type == ARM_OP_REG and ops[1].type == ARM_OP_MEM:
            m = ops[1].mem
            if ins.reg_name(m.base) == "pc" and m.index == 0:
                lit = BASE + f + 8 + m.disp
                lf = lit - BASE
                if 0 <= lf <= len(data) - 3:
                    val = struct.unpack_from("<I", data, lf)[0]
                    consts[ins.reg_name(ops[0].reg)] = val
                    continue
        if mn in ("mov", "movw") and len(ops) == 2 and ops[0].type == ARM_OP_REG:
            v = imm_of(ops[1])
            if v is not None:
                consts[ins.reg_name(ops[0].reg)] = v & 0xFFFFFFFF
                continue
        if mn == "movt" and len(ops) == 2 and ops[0].type == ARM_OP_REG:
            v = imm_of(ops[1])
            r = ins.reg_name(ops[0].reg)
            if v is not None and r in consts:
                consts[r] = (consts[r] & 0xFFFF) | ((v & 0xFFFF) << 16)
                continue
        if mn in ("add", "sub") and len(ops) >= 3 and ops[0].type == ARM_OP_REG and ops[1].type == ARM_OP_REG:
            v = imm_of(ops[2])
            src = ins.reg_name(ops[1].reg)
            r = ins.reg_name(ops[0].reg)
            if v is not None and src in consts:
                consts[r] = (consts[src] + (v if mn == "add" else -v)) & 0xFFFFFFFF
                continue
        # candidate store:
        m = mem_info(ins)
        if m is not None and (mn.startswith("str") or mn in ("stm", "stmdb", "stmia", "push")):
            b = ins.reg_name(m.base)
            if b in consts:
                ea = (consts[b] + m.disp) & 0xFFFFFFFF
                if ea == target:
                    hits.append((f, w, ins.mnemonic, ins.op_str, b, consts[b], m.disp))
        # invalidate destination regs for non-tracked instruction
        if mn.startswith(("ldr", "ldrb", "ldrh", "pop", "mov", "add", "sub", "and", "orr", "bic", "lsl", "lsr", "rsb", "mul", "bl", "blx")):
            # blunt invalidation: any register written beyond the tracked forms
            if not (mn in ("mov", "movw", "movt", "add", "sub")):
                for op in ops:
                    if op.type == ARM_OP_REG and op.access and (op.access & 2):
                        consts.pop(ins.reg_name(op.reg), None)
    print(f"{a.art}: candidate stores with effective address == {target:#x}: {len(hits)}")
    for f, w, mn, ops_, b, bv, disp in hits:
        print(f"  f={f:#x} va={BASE+f:#x} orig={s+f:#x} word={w:#010x} {mn} {ops_}  [{b}={bv:#x}+{disp:#x}]")


def cmd_indirect(a):
    data, s = load(a.art)
    rows = []
    for f in range(0, len(data) - 3, 4):
        if not (a.lo <= BASE + f < a.hi):
            continue
        w = struct.unpack_from("<I", data, f)[0]
        gen = list(md.disasm(data[f:f+4], BASE + f, 1))
        if not gen:
            continue
        ins = gen[0]
        if ins.mnemonic in ("bx", "blx") and ins.operands and ins.operands[0].type == ARM_OP_REG:
            rows.append((f, w, ins.mnemonic, ins.op_str))
        elif ins.mnemonic == "ldr" and ins.op_str.startswith("pc,"):
            rows.append((f, w, ins.mnemonic, ins.op_str))
        elif ins.mnemonic in ("mov", "add") and ins.op_str.startswith("pc,"):
            rows.append((f, w, ins.mnemonic, ins.op_str))
    print(f"{a.art}: indirect transfers in [{a.lo:#x},{a.hi:#x}): {len(rows)}")
    for f, w, mn, ops_ in rows[:a.limit]:
        print(f"  f={f:#x} va={BASE+f:#x} orig={s+f:#x} word={w:#010x} {mn} {ops_}")
    if len(rows) > a.limit:
        print(f"  ... {len(rows)-a.limit} more")


def cmd_disp(a):
    data, s = load(a.art)
    rows = []
    for f in range(0, len(data) - 3, 4):
        w = struct.unpack_from("<I", data, f)[0]
        gen = list(md.disasm(data[f:f+4], BASE + f, 1))
        if not gen:
            continue
        ins = gen[0]
        m = mem_info(ins)
        if m is not None and m.disp == a.disp:
            rows.append((f, w, ins.mnemonic, ins.op_str))
    print(f"{a.art}: instructions with memory displacement {a.disp:#x}: {len(rows)}")
    for f, w, mn, ops_ in rows:
        print(f"  f={f:#x} va={BASE+f:#x} orig={s+f:#x} word={w:#010x} {mn} {ops_}")


def cmd_refs(a):
    data, s = load(a.art)
    rows = []
    for f in range(0, len(data) - 3, 4):
        w = struct.unpack_from("<I", data, f)[0]
        gen = list(md.disasm(data[f:f+4], BASE + f, 1))
        if not gen:
            continue
        ins = gen[0]
        if ins.mnemonic not in ("b", "bl", "blx") or not ins.operands:
            continue
        t = imm_of(ins.operands[0])
        if t is not None and a.lo <= t < a.hi:
            rows.append((f, w, ins.mnemonic, t))
    print(f"{a.art}: direct b/bl/blx targets in [{a.lo:#x},{a.hi:#x}): {len(rows)}")
    for f, w, mn, t in rows:
        print(f"  f={f:#x} va={BASE+f:#x} orig={s+f:#x} word={w:#010x} {mn} {t:#x}")


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("writes"); q.add_argument("art", choices=ART); q.add_argument("addr", type=lambda x: int(x, 0)); q.set_defaults(fn=cmd_writes)
    q = sub.add_parser("indirect"); q.add_argument("art", choices=ART); q.add_argument("--limit", type=int, default=40); q.add_argument("--lo", type=lambda x: int(x, 0), default=0); q.add_argument("--hi", type=lambda x: int(x, 0), default=1 << 32); q.set_defaults(fn=cmd_indirect)
    q = sub.add_parser("disp"); q.add_argument("art", choices=ART); q.add_argument("disp", type=lambda x: int(x, 0)); q.set_defaults(fn=cmd_disp)
    q = sub.add_parser("refs"); q.add_argument("art", choices=ART); q.add_argument("lo", type=lambda x: int(x, 0)); q.add_argument("hi", type=lambda x: int(x, 0)); q.set_defaults(fn=cmd_refs)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
