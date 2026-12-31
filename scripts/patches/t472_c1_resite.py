#!/usr/bin/env python3
"""T-472 (XHF-721) offline re-site of the T-455 C1 lever fix.

Re-assembles the 53-word C1 cave blob at the new .text cave
0x4093DB1C (was .bss cave 0x40E38274, Failure X127), simulates the
APP accept tail's .bss zeroing [0x40E37C00, 0x40E68880) on the patched
image, then emulates (own A32-subset interpreter over capstone-decoded
instructions; clang assembler; no unicorn):

  * the boot-1 register state (2026-12-30 UART log) must take the stock
    fallback and arrive at 0x402093CC bit-identical (r0-r3, ip, lr, sp);
  * active lever-review inputs (screen 0x2050, PB section/family/mode
    gates) must call PB_DrawFilmSimuFilter once with marker 0x29 and
    produce the converter index obtained by *interpreting* the stock
    converter at 0x40561F64 on emulated memory;
  * every refusal lands on the stock fallback with stock registers;
  * address/base, lr, marker/comparator and X127 (.bss cave) mutants bite;
  * the flags-dependency gate: the stock target's first basic block is
    proven (decode + exhaustive NZCV-invariance run) to set flags before
    consuming them, and the four direct dispatcher callers likewise.

One deliberate delta from T-455: the four compares that used ip as a
scratch now use r2 (already saved/restored by the push/pop). ip is never
written, so the fallback handover is bit-identical including ip, at
unchanged word count (53) and unchanged 440 B frame. See
research/patches/T-472-c1-resite.md.

Outputs (only on full PASS): build/payloads/t472-c1-blob-212.bin,
build/payloads/t472-c1-resite-216.bin (site word + blob),
build/payloads/t472-manifest.json. No image is built; HOLD stands.
"""
import hashlib, json, os, re, struct, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

PASS = 0; FAIL = 0; FAILURES = []
def chk(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1; print(f"PASS {name} {detail}")
    else:
        FAIL += 1; FAILURES.append(name); print(f"FAIL {name} {detail}")
    return bool(cond)

# ---------------------------------------------------------------- constants
SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SITE_VA = 0x4020F76C; STOCK_SITE_WORD = 0xEAFFE716; STOCK_TGT = 0x402093CC
CAVE_VA = 0x4093DB1C; CAVE_END = 0x4093E000; BLOB_LEN = 212
OLD_CAVE_VA = 0x40E38274
SCREEN_BASE = 0x40E65950; SCREEN_OFF = 0x1008; SCREEN_VA = SCREEN_BASE + SCREEN_OFF
PB_BASE = 0x40E0F514; PB_SLOT_OFF = 8
PB_DRAW = 0x405621D4; CONVERTER = 0x40561F64
BSS_LO_TABLE_OFF = 0x1C; BSS_HI_TABLE_OFF = 0x2C  # table words w7 / w11 offsets in 0x40000B00 table
TEXT_LO, TEXT_HI = 0x40001820, 0x40D5EFD0
# boot-1 crash state (UART log 2026-12-30): site handover state (see report)
BOOT_REGS = {0: 5, 1: 14, 2: 0, 3: 0x40E65930, 4: 1, 5: 1, 6: 0, 7: 0x40D65418,
             8: 0xBF1CA335, 9: 0, 10: 0x418531C0, 11: 0, 12: 0x00A0000E,
             13: 0x41854068, 14: 0x404BE9E4}
BOOT_CPSR = 0x8000001F  # N=1 Z=C=V=0, System mode
IDX_NAME = {0: "PRO", 1: "VE", 2: "AT", 3: "CC", 4: "RE", 5: "CNEG", 6: "NNEG",
            7: "ER", 8: "AR_S", 9: "AR_Y", 10: "AR_R", 11: "AR_G", 12: "SE"}

PATCH_ASM = r"""
.syntax unified
.text
.globl cave
cave:
 push {r0, r1, r2, lr}
 movw r0, #0x5950
 movt r0, #0x40e6
 movw r2, #0x1008
 ldrh r1, [r0, r2]
 movw r2, #0x2050
 cmp r1, r2
 bne fallback
 movw r0, #0xf514
 movt r0, #0x40e0
 ldr r1, [r0]
 ldrb r1, [r1, #0x886]
 cmp r1, #5
 bne fallback
 ldr r0, [r0, #8]
 cmp r0, #0
 beq fallback
 mov r1, r0
 lsr r1, r1, #20
 movw r2, #0x413
 cmp r1, r2
 bne fallback
 ldrh r1, [r0, #6]
 movw r2, #0x8000
 cmp r1, r2
 beq pass
 cmp r1, #0x310
 beq pass
 cmp r1, #0x500
 beq pass
 movw r2, #0x501
 cmp r1, r2
 beq pass
 add r2, r2, #1
 cmp r1, r2
 beq pass
 add r2, r2, #1
 cmp r1, r2
 beq pass
 b fallback
pass:
 sub sp, sp, #0x1a8
 mov r1, #0
 strb r1, [sp, #0xc0]
 mov r1, #0x29
 strb r1, [sp, #0x1a0]
 mov r0, #1
 mov r1, sp
 bl 0x405621d4
 add sp, sp, #0x1a8
 pop {r0, r1, r2, lr}
 bx lr
fallback:
 pop {r0, r1, r2, lr}
 b 0x402093cc
"""

def elf_text_bytes(path):
    data = open(path, "rb").read(); assert data[:4] == b"\x7fELF"
    (shoff,) = struct.unpack_from("<I", data, 32)
    (shentsize, shnum, shstrndx) = struct.unpack_from("<HHH", data, 46)
    secs = []
    for i in range(shnum):
        name, typ, flags, addr, offset, size = struct.unpack_from("<IIIIII", data, shoff + i * shentsize)
        secs.append((name, typ, offset, size))
    shstr_off = secs[shstrndx][2]
    for name, typ, offset, size in secs:
        end = data.find(b"\x00", shstr_off + name); nm = data[shstr_off + name:end].decode()
        if nm == ".text":
            return data[offset:offset + size]
    raise RuntimeError("no .text")

def b_word(pc, target):
    return 0xEA000000 | (((target - (pc + 8)) >> 2) & 0xFFFFFF)

def assemble_blob():
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "p.s"); obj = os.path.join(td, "p.o")
        open(src, "w").write(PATCH_ASM)
        r = subprocess.run(["clang", "-target", "armv7-unknown-unknown", "-c", "-x", "assembler", src, "-o", obj],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"clang failed: {r.stderr}")
        text = elf_text_bytes(obj)
    words = list(struct.unpack(f"<{len(text)//4}I", text))
    def patch_b(idx, target):
        pc = CAVE_VA + idx * 4
        words[idx] = b_word(pc, target)
    def patch_bl(idx, target):
        pc = CAVE_VA + idx * 4
        words[idx] = 0xEB000000 | (((target - (pc + 8)) >> 2) & 0xFFFFFF)
    patch_bl(47, PB_DRAW)
    patch_b(52, STOCK_TGT)
    return words

# ---------------------------------------------------------------- memory model
class Mem:
    """Slice image (bytearray) + sparse runtime overlay beyond the slice.
    Reads default to 0 (zeroed .bss / uninitialised RAM model)."""
    def __init__(self, image):
        self.img = bytearray(image)
        self.base = 0x40000000
        self.end = self.base + len(self.img)
        self.ov = {}
        self.wlog = []   # (addr, size, tag)
        self.rlog = []   # (addr, size, tag)
        self.tag = "setup"
    def _in(self, a): return self.base <= a < self.end
    def read(self, a, n, tag=None):
        if tag: self.rlog.append((a, n, tag))
        out = bytearray(n)
        for i in range(n):
            aa = a + i
            out[i] = self.img[aa - self.base] if self._in(aa) else self.ov.get(aa, 0)
        return bytes(out)
    def write(self, a, data, tag=None):
        if tag: self.wlog.append((a, len(data), tag))
        for i, b in enumerate(data):
            aa = a + i
            if self._in(aa): self.img[aa - self.base] = b
            else: self.ov[aa] = b
    def u8(self, a, tag=None): return self.read(a, 1, tag)[0]
    def u16(self, a, tag=None): return struct.unpack("<H", self.read(a, 2, tag))[0]
    def u32(self, a, tag=None): return struct.unpack("<I", self.read(a, 4, tag))[0]
    def w8(self, a, v, tag=None): self.write(a, bytes([v & 0xFF]), tag)
    def w16(self, a, v, tag=None): self.write(a, struct.pack("<H", v & 0xFFFF), tag)
    def w32(self, a, v, tag=None): self.write(a, struct.pack("<I", v & 0xFFFFFFFF), tag)
    def clear_logs(self): self.wlog.clear(); self.rlog.clear()

# ---------------------------------------------------------------- A32 subset interpreter
REGMAP = {f"r{i}": i for i in range(16)}
REGMAP.update({"ip": 12, "sp": 13, "lr": 14, "pc": 15, "sl": 10, "fp": 11, "sb": 9})
COND_SUFFIX = {0: ["eq"], 1: ["ne"], 2: ["hs", "cs"], 3: ["lo", "cc"], 4: ["mi"], 5: ["pl"],
               6: ["vs"], 7: ["vc"], 8: ["hi"], 9: ["ls"], 10: ["ge"], 11: ["lt"], 12: ["gt"], 13: ["le"], 14: ["al"]}
class Undef(Exception): pass

def split_ops(op):
    parts, depth, cur = [], 0, ""
    for ch in op:
        if ch in "[{": depth += 1
        if ch in "]}": depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur.strip()); cur = ""
        else: cur += ch
    if cur.strip(): parts.append(cur.strip())
    return parts

class Interp:
    def __init__(self, mem, md, regs=None, flags=(0, 0, 0, 0)):
        self.mem = mem; self.md = md
        self.r = list(regs) if regs else [0] * 16
        self.N, self.Z, self.C, self.V = flags
        self.tag = "cave"
        self.reg_writes = set()
        self.hook = None      # callable(interp, pc) -> next_pc or None
        self.steps = 0
    def setr(self, i, v):
        self.r[i] = v & 0xFFFFFFFF
        if self.tag == "cave": self.reg_writes.add(i)
    def cond_ok(self, cond):
        N, Z, C, V = self.N, self.Z, self.C, self.V
        return {0: Z == 1, 1: Z == 0, 2: C == 1, 3: C == 0, 4: N == 1, 5: N == 0,
                6: V == 1, 7: V == 0, 8: C == 1 and Z == 0, 9: C == 0 or Z == 1,
                10: N == V, 11: N != V, 12: Z == 0 and N == V, 13: Z == 1 or N != V,
                14: True}[cond]
    def set_flags_sub(self, a, b):
        res = (a - b) & 0xFFFFFFFF
        self.N = (res >> 31) & 1; self.Z = int(res == 0)
        self.C = int(a >= b)
        self.V = ((a ^ b) & (a ^ res)) >> 31 & 1
        return res
    def op2(self, tok):
        tok = tok.strip()
        if tok.startswith("#"): return int(tok[1:], 0) & 0xFFFFFFFF
        return self.r[REGMAP[tok]]
    def memaddr(self, tok, pc):
        # tok like "[r0, #8]" / "[r0, r2]" / "[pc, #0x250]" / "[sp, #-0xc]"
        inner = tok.strip()[1:-1]
        parts = [p.strip() for p in inner.split(",")]
        base = self.r[REGMAP[parts[0]]]
        if len(parts) == 1: return base
        if parts[1].startswith("#"): return (base + int(parts[1][1:], 0)) & 0xFFFFFFFF
        off = self.r[REGMAP[parts[1]]]
        if len(parts) == 3:  # shift, e.g. "lsl #2" (not used by cave/converter paths hit)
            m = re.match(r"(lsl|lsr|asr|ror) #(.+)", parts[2])
            sh = int(m.group(2), 0); k = m.group(1)
            off = {"lsl": (off << sh), "lsr": (off >> sh), "asr": (off >> sh), "ror": off}[k] & 0xFFFFFFFF
        return (base + off) & 0xFFFFFFFF
    def decode(self, pc):
        word = self.mem.u32(pc)
        ins = list(self.md.disasm(struct.pack("<I", word), pc))
        if not ins: raise Undef(f"capstone cannot decode {word:#010x} @{pc:#x}")
        return word, ins[0]
    def step(self, pc):
        word, ins = self.decode(pc)
        cond = (word >> 28) & 0xF
        if cond == 0xF: raise Undef(f"cond=NV word {word:#010x} @{pc:#x}")
        mn = ins.mnemonic
        base = mn
        if cond != 0xE:
            for suf in COND_SUFFIX.get(cond, []):
                if mn.endswith(suf) and len(mn) > len(suf):
                    base = mn[:-len(suf)]; break
        if not self.cond_ok(cond):
            return pc + 4
        ops = split_ops(ins.op_str) if ins.op_str else []
        self.r[15] = pc + 8  # pipeline PC for literal offsets
        npc = pc + 4
        if base == "push" or (base == "stmdb" and ops and ops[0] == "sp!"):
            lst = ops[-1].strip("{}"); regs = [REGMAP[x.strip()] for x in lst.split(",")]
            sp = (self.r[13] - 4 * len(regs)) & 0xFFFFFFFF
            for i, rg in enumerate(regs):
                self.mem.w32(sp + 4 * i, self.r[rg], self.tag)
            self.setr(13, sp)
        elif base == "pop" or (base == "ldmia" and ops and ops[0] == "sp!"):
            lst = ops[-1].strip("{}"); regs = [REGMAP[x.strip()] for x in lst.split(",")]
            sp = self.r[13]
            for i, rg in enumerate(regs):
                self.setr(rg, self.mem.u32(sp + 4 * i, self.tag))
            self.setr(13, (sp + 4 * len(regs)) & 0xFFFFFFFF)
        elif base in ("mov", "movw", "movt", "mvn"):
            rd = REGMAP[ops[0]]
            v = self.op2(ops[1])
            if base == "mvn": v = (~v) & 0xFFFFFFFF
            if base == "movt": v = (self.r[rd] & 0xFFFF) | (v << 16)
            self.setr(rd, v)
        elif base == "cmp":
            self.set_flags_sub(self.r[REGMAP[ops[0]]], self.op2(ops[1]))
        elif base == "cmn":
            a = self.r[REGMAP[ops[0]]]; b = self.op2(ops[1])
            self.N = ((a + b) & 0xFFFFFFFF) >> 31; self.Z = int(((a + b) & 0xFFFFFFFF) == 0)
            self.C = int(a + b > 0xFFFFFFFF); self.V = ((a ^ (a + b)) & (b ^ (a + b))) >> 31 & 1
        elif base in ("add", "adds", "sub", "subs"):
            sflag = base.endswith("s")
            core = base[:-1] if sflag else base
            rd = REGMAP[ops[0]]
            a = self.r[REGMAP[ops[1]]]; b = self.op2(ops[2]) if len(ops) > 2 else a
            res = (a + b) & 0xFFFFFFFF if core == "add" else self.set_flags_sub(a, b) if sflag else (a - b) & 0xFFFFFFFF
            if core == "add" and sflag:
                self.N = res >> 31; self.Z = int(res == 0); self.C = int(a + b > 0xFFFFFFFF)
                self.V = ((a ^ res) & (b ^ res)) >> 31 & 1
            self.setr(rd, res)
        elif base == "lsr":
            rd = REGMAP[ops[0]]; a = self.r[REGMAP[ops[1]]]
            sh = int(ops[2][1:], 0) if ops[2].startswith("#") else self.r[REGMAP[ops[2]]] & 0xFF
            self.setr(rd, (a >> sh) & 0xFFFFFFFF)
        elif base in ("ldr", "ldrb", "ldrh"):
            rd = REGMAP[ops[0]]; addr = self.memaddr(ops[1], pc)
            v = {"ldr": self.mem.u32, "ldrb": self.mem.u8, "ldrh": self.mem.u16}[base](addr, self.tag)
            self.setr(rd, v)
        elif base in ("str", "strb", "strh"):
            addr = self.memaddr(ops[1], pc); rs = self.r[REGMAP[ops[0]]]
            if base == "strb": self.mem.w8(addr, rs, self.tag)
            elif base == "strh": self.mem.w16(addr, rs, self.tag)
            else: self.mem.w32(addr, rs, self.tag)
        elif base == "b":
            npc = int(ops[0][1:], 0)
        elif base == "bl":
            self.setr(14, pc + 4)
            npc = int(ops[0][1:], 0)
        elif base == "bx":
            npc = self.r[REGMAP[ops[0]]]
        elif base == "nop":
            pass
        else:
            raise Undef(f"unsupported mnemonic {mn} ({base}) @{pc:#x}: {ins.op_str}")
        self.r[15] = npc
        return npc
    def run(self, start, stop_pcs=(), max_steps=2000, stop_at_hook=True):
        """Run until pc in stop_pcs (not executed), hook handles pc, or cap.
        Returns (outcome, pc). Outcomes: STOP / HOOK_RETURN handled by caller via hook."""
        pc = start
        stop = set(stop_pcs)
        while True:
            if pc in stop: return ("STOP", pc)
            if self.hook is not None and stop_at_hook:
                nxt = self.hook(self, pc)
                if nxt is not None:
                    pc = nxt; continue
            if self.steps >= max_steps: return ("CAP", pc)
            self.steps += 1
            try:
                pc = self.step(pc)
            except Undef as e:
                return (f"UNDEF:{e}", pc)
            except KeyError as e:
                return (f"PARSE:{e}", pc)

# ---------------------------------------------------------------- PB_Draw model
# Byte-derived from 0x405621D4: mode-byte check -> BL converter (interpreted)
# -> reload idx byte from scratch+0x1A0 -> cmp #0x28 pophi -> leaf table select.
PB_TABLE_BASE = 0x40BD5984
def pb_leaf_branch(idx):
    """PB_Draw leaf-select table reads (0x40562238..0x4056229C) classified."""
    def tb(mem, off): return mem.u8(PB_TABLE_BASE + idx + off)
    return tb  # caller supplies mem

def make_pb_hook(outcome_box):
    def hook(it, pc):
        if pc != PB_DRAW: return None
        mem = it.mem
        scratch = it.r[1]; arg0 = it.r[0]; ret_pc = it.r[14]  # lr already = cave BL return
        cfg = mem.u32(PB_BASE, "pb")
        mode = mem.u8(cfg + 0x886, "pb") if cfg else 0
        outcome_box.clear(); outcome_box.update(
            {"arg0": arg0, "scratch": scratch, "marker_at_call": mem.u8(scratch + 0x1A0, "pb"),
             "c0_at_call": mem.u8(scratch + 0xC0, "pb"), "mode_at_call": mode,
             "cfg": cfg, "converter_index": None, "leaf_target": None, "outcome": None})
        if arg0 == 0:
            outcome_box["outcome"] = "MAIN_TAIL(arg0=0)"
            return _pb_clobber(it, ret_pc)
        # converter sub-run on the same memory (stock bytes at 0x40561F64)
        saved = list(it.r)
        sub = Interp(mem, it.md, regs=saved)
        sub.tag = "cave"; sub.N, sub.Z, sub.C, sub.V = it.N, it.Z, it.C, it.V
        sub.r[0] = scratch; sub.r[14] = 0x40562218  # PB_Draw's post-BL return pc
        for i in (1, 2, 3): sub.r[i] = 0xBAD0A000 + i
        oc, _pc = sub.run(CONVERTER, stop_pcs=(0x40562218,), max_steps=600, stop_at_hook=False)
        outcome_box["converter_outcome"] = oc
        outcome_box["converter_index"] = sub.r[3]
        outcome_box["converter_reg_writes"] = sorted(sub.reg_writes) if hasattr(sub, "reg_writes") else None
        # PB_Draw: reload mode, cmp #5 -> main tail; reload idx byte, cmp #0x28 pophi
        mode2 = mem.u8(cfg + 0x886, "pb") if cfg else 0
        outcome_box["mode_after_converter"] = mode2
        if mode2 != 5:
            outcome_box["outcome"] = "MAIN_TAIL(mode!=5)"
            return _pb_clobber(it, ret_pc, sub)
        idxb = mem.u8(scratch + 0x1A0, "pb")
        outcome_box["idx_byte_after"] = idxb
        if idxb > 0x28:
            outcome_box["outcome"] = "NODRAW_POPHI(>0x28)"
            return _pb_clobber(it, ret_pc, sub)
        o30 = mem.u8(PB_TABLE_BASE + idxb + 0x30, "pb"); o59 = mem.u8(PB_TABLE_BASE + idxb + 0x59, "pb")
        oFD = mem.u8(PB_TABLE_BASE + idxb + 0xFD, "pb")
        if oFD != 0: tgt = 0x402294D4
        elif o30 != 0: tgt = 0x402298E0
        elif o59 == 0: tgt = None  # popeq return, no draw
        else: tgt = 0x4022A338
        outcome_box["leaf_target"] = tgt
        outcome_box["outcome"] = f"LEAF->{tgt:#x}" if tgt else "RETURN_NODRAW_POPEQ"
        return _pb_clobber(it, ret_pc, sub)
    return hook

def _pb_clobber(it, ret_pc, sub=None):
    # PB_Draw + leaf are normal AAPCS callees: r0-r3, ip may be clobbered;
    # r4-r11 preserved by their push/pop; lr on exit is the cave BL return.
    for i in (0, 1, 2, 3, 12):
        it.r[i] = (0xDEAD0000 | (i << 4) | 0x5A) & 0xFFFFFFFF
    it.r[14] = ret_pc
    it.r[15] = ret_pc
    return ret_pc

# ---------------------------------------------------------------- scenario setup
CFG_VA = 0x41200000; PB_VA = 0x41301000
SCRATCH_TOP = None  # computed per run from entry sp

def build_mem(slice_bytes, blob_words, site_word, bss_lo_va, bss_hi_va):
    mem = Mem(slice_bytes)
    mem.tag = "setup"
    mem.w32(SITE_VA, site_word)
    mem.write(CAVE_VA, struct.pack(f"<{len(blob_words)}I", *blob_words))
    # simulate accept-tail .bss zeroing on the patched image (file-backed part)
    lo_off = bss_lo_va - mem.base; hi_off = min(bss_hi_va, mem.end) - mem.base
    if hi_off > lo_off:
        mem.img[lo_off:hi_off] = b"\x00" * (hi_off - lo_off)
    mem.clear_logs()
    return mem

def setup_runtime(mem, screen=None, cfg_mode=5, pb_addr=PB_VA, pb_fam=0x8000, pb_bf=0x0800,
                  pb_p48=0, pb_p4c=0, pb_present=True, decoys=None):
    mem.tag = "setup"
    if screen is not None: mem.w16(SCREEN_VA, screen)
    mem.w32(PB_BASE, CFG_VA)
    mem.w32(PB_BASE + 8, pb_addr if pb_present else 0)
    mem.w8(CFG_VA + 0x886, cfg_mode)
    if pb_present and pb_addr == PB_VA:
        blk = bytearray(0x200)
        blk[6] = pb_fam & 0xFF; blk[7] = (pb_fam >> 8) & 0xFF
        blk[0x5E] = pb_bf & 0xFF; blk[0x5F] = (pb_bf >> 8) & 0xFF
        blk[0x48] = pb_p48; blk[0x4C:0x50] = struct.pack("<I", pb_p4c)
        mem.write(PB_VA, bytes(blk))
    if decoys:
        for addr, kind, val in decoys:
            if kind == "w16": mem.w16(addr, val)
            elif kind == "w32": mem.w32(addr, val)
            elif kind == "w8": mem.w8(addr, val)
    mem.clear_logs()
    mem.tag = "cave"

def run_cave(mem, md, entry_regs, entry_flags, blob_words=None, start_pc=SITE_VA, max_steps=800):
    """Run from the site word through the cave. Returns (outcome, interp, pb_box)."""
    pb_box = {}
    it = Interp(mem, md, regs=[entry_regs.get(i, 0) for i in range(16)], flags=entry_flags)
    it.r[15] = start_pc
    it.hook = make_pb_hook(pb_box)
    outcome, pc = it.run(start_pc, stop_pcs=(STOCK_TGT, entry_regs.get(14)), max_steps=max_steps)
    it._pb_box = pb_box
    return outcome, pc, it, pb_box

def flags_of(cpsr):
    return ((cpsr >> 31) & 1, (cpsr >> 30) & 1, (cpsr >> 29) & 1, (cpsr >> 28) & 1)

def entry_regs_snapshot(it):
    return {i: it.r[i] for i in range(16)}

# ---------------------------------------------------------------- main
def main():
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    s = xhalf.load_slice("app")
    chk("slice sha pinned", s.sha256 == SLICE_SHA, s.sha256)
    chk("slice size", s.size == 0xE38400)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    def u32(va): return s.read_u32(s.va_to_off(va))
    def dis1(va): return list(md.disasm(s.read(s.va_to_off(va), 4), va))[0]
    def disn(va, n):
        return list(md.disasm(s.read(s.va_to_off(va), 4 * n), va))

    # ---------- 1. byte re-derivation: site / dispatcher / stock target ----------
    chk("site word == stock b 0x402093CC (0xEAFFE716)", u32(SITE_VA) == STOCK_SITE_WORD, hex(u32(SITE_VA)))
    chk("site branch target == 0x402093CC", xhalf.branch_target(u32(SITE_VA), SITE_VA) == STOCK_TGT)
    chk("pop {r3,r4,r5,lr} @0x4020F768 (frame popped; lr=caller return)",
        u32(0x4020F768) == 0xE8BD4038 and dis1(0x4020F768).mnemonic == "pop", dis1(0x4020F768).op_str)
    chk("dispatcher prologue push {r3,r4,r5,lr} @0x4020F70C", u32(0x4020F70C) == 0xE92D4038)
    chk("dispatcher clamp cmp r2,#9 @0x4020F754", dis1(0x4020F754).op_str == "r2, #9", dis1(0x4020F754).op_str)
    chk("dispatcher clamp movhi @0x4020F758", dis1(0x4020F758).mnemonic.startswith("movhi"), dis1(0x4020F758).mnemonic)
    chk("screen arm movw #0x2050 @0x4046E320", u32(0x4046E320) == 0xE3026050, hex(u32(0x4046E320)))
    chk("screen arm cmp @0x4046E324", u32(0x4046E324) == 0xE1540006)
    chk("live-view movw #0x2010 @0x404D88C4", dis1(0x404D88C4).op_str == "r1, #0x2010", dis1(0x404D88C4).op_str)
    chk("screen VA arithmetic 0x40E65950+0x1008 == 0x40E66958", SCREEN_VA == 0x40E66958)
    # converter / PB_Draw facts
    chk("converter marker ldrb [r0,#0x1a0] @0x40561F64", dis1(0x40561F64).op_str == "r3, [r0, #0x1a0]", dis1(0x40561F64).op_str)
    chk("converter cmp #0x29 @0x40561F68", dis1(0x40561F68).op_str == "r3, #0x29")
    chk("converter bxne lr @0x40561F6C", dis1(0x40561F6C).mnemonic == "bxne")
    chk("converter pool word @0x405621C8 == 0x40E0F514", u32(0x405621C8) == PB_BASE, hex(u32(0x405621C8)))
    chk("converter pb slot ldr r2,[r3,#8] @0x40561F74", dis1(0x40561F74).op_str == "r2, [r3, #8]", dis1(0x40561F74).op_str)
    chk("converter fam ldrh [r2,#6] @0x40561F8C", dis1(0x40561F8C).op_str == "r3, [r2, #6]")
    chk("converter exit strb [r0,#0x1a0] @0x405621C0", dis1(0x405621C0).op_str == "r3, [r0, #0x1a0]")
    chk("PB_Draw mode ldrb [r3,#0x886] @0x405621E8", dis1(0x405621E8).op_str == "r2, [r3, #0x886]", dis1(0x405621E8).op_str)
    chk("PB_Draw ceiling cmp #0x28 @0x40562230", dis1(0x40562230).op_str == "r1, #0x28", dis1(0x40562230).op_str)
    chk("PB_Draw pophi @0x40562234", dis1(0x40562234).mnemonic == "pophi", dis1(0x40562234).mnemonic)
    chk("PB_Draw main tail b @0x405622A4 -> 0x40508FB0", xhalf.branch_target(u32(0x405622A4), 0x405622A4) == 0x40508FB0)
    chk("PB_Draw FSIM tail b @0x4056226C -> 0x402294D4", xhalf.branch_target(u32(0x4056226C), 0x4056226C) == 0x402294D4)
    chk("PB_Draw pool @0x405622A8 == 0x40E0F514", u32(0x405622A8) == PB_BASE)
    chk("PB_Draw leaf table pool @0x405622AC == 0x40BD5984", u32(0x405622AC) == PB_TABLE_BASE, hex(u32(0x405622AC)))
    chk("stack mov r2,#0xf00 @0x4004114C", dis1(0x4004114C).op_str == "r2, #0xf00", dis1(0x4004114C).op_str)
    # leaf table classification spot (idx 0 -> FSIM, idx 0xD -> 0x402298E0)
    def leafbyte(idx, off): return s.read(s.va_to_off(PB_TABLE_BASE + idx + off), 1)[0]
    chk("leaf table idx0 (+0xFD=1) -> FSIM branch class", leafbyte(0, 0xFD) == 1 and leafbyte(0, 0x82) == 0)
    chk("leaf table idx0xD (+0x30=1,+0xFD=0) -> 0x402298E0 class", leafbyte(0xD, 0x30) == 1 and leafbyte(0xD, 0xFD) == 0)

    # ---------- 2. accept-tail .bss bounds (decode, then derive) ----------
    acc = disn(0x40000684, 13)
    chk("accept tail ldr r2,[pc,#0x10c] @0x40000684", acc[0].op_str == "r2, [pc, #0x10c]", acc[0].op_str)
    chk("accept tail pool @0x40000798 == 0x40000B00", u32(0x40000798) == 0x40000B00, hex(u32(0x40000798)))
    chk("accept tail ldr r3,[r2,#0x1c] @0x40000688", acc[1].op_str == "r3, [r2, #0x1c]")
    chk("accept tail ldr r2,[r2,#0x2c] @0x4000068C", acc[2].op_str == "r2, [r2, #0x2c]")
    chk("accept tail align64 (add #0x3f / bic #0x3f)", acc[3].mnemonic == "add" and acc[4].mnemonic == "bic")
    chk("accept tail zero loop str @0x400006AC", dis1(0x400006AC).mnemonic == "str")
    w_lo = u32(0x40000B00 + BSS_LO_TABLE_OFF); w_hi = u32(0x40000B00 + BSS_HI_TABLE_OFF)
    bss_lo = 0x40000000 + w_lo; bss_hi = 0x40000000 + ((w_hi + 0x3F) & ~0x3F)
    chk("bss bounds from table words: [0x40E37C00,0x40E68880)",
        (w_lo, w_hi) == (0x00E37C00, 0x00E68858) and (bss_lo, bss_hi) == (0x40E37C00, 0x40E68880),
        f"w7={w_lo:#x} w11={w_hi:#x}")

    # ---------- 3. cave neighbourhood re-derived ----------
    chk("cave inside .text gate [0x40001820,0x40D5EFD0)", TEXT_LO <= CAVE_VA and CAVE_VA + BLOB_LEN <= TEXT_HI)
    chk("cave outside .bss", not (bss_lo <= CAVE_VA < bss_hi))
    cave_stock = s.read(s.va_to_off(CAVE_VA), CAVE_END - CAVE_VA)
    chk("cave run 1252 B all zero", len(cave_stock) == 1252 and all(b == 0 for b in cave_stock))
    chk("cave run stock sha256 pin", hashlib.sha256(cave_stock).hexdigest() ==
        "c8480951197fbce4ebab9923b03fecb68cd29cc03a8aec33566ca90b604f19b0", hashlib.sha256(cave_stock).hexdigest()[:12])
    chk("cave 212B stock sha256 pin", hashlib.sha256(cave_stock[:212]).hexdigest() ==
        "f59194106e93b4b8bfc8b4347ce1f7992e383eef8e1526fce5ee65ba3ed35096")
    chk("preceding epilogue pop @0x4093DB10", u32(0x4093DB10) == 0xE8BD41FC, hex(u32(0x4093DB10)))
    chk("preceding bx lr @0x4093DB14", u32(0x4093DB14) == 0xE12FFF1E)
    chk("last pool word @0x4093DB18 == 0x40E37BEC", u32(0x4093DB18) == 0x40E37BEC, hex(u32(0x4093DB18)))
    pool_dec = s.decode_word(0x4093DADC)
    chk("preceding function's ldr pool dest == 0x4093DB18 (pool end == cave base)",
        pool_dec.kind == "ldr_literal" and pool_dec.pool_va == 0x4093DB18 and pool_dec.pool_value == 0x40E37BEC,
        f"{pool_dec.pool_va:#x}" if pool_dec.pool_va else "none")
    chk("table starts @0x4093E000 (first word 0x8101B107)", u32(0x4093E000) == 0x8101B107, hex(u32(0x4093E000)))
    chk("blob leaves 0x410 B zero margin to table", CAVE_END - (CAVE_VA + BLOB_LEN) == 0x410)
    idx = xhalf.FunctionIndex()
    rec = idx.by_addr(0x4093DAD4)
    chk("index FUN_4093dad4 end_va == 0x4093DB18 (pool word is last indexed word)",
        rec is not None and rec["end_va"] == 0x4093DB18, str(rec["end_va"] if rec else None))
    chk("index: no range contains cave base", idx.by_addr(CAVE_VA) is None)

    # ---------- 4. whole-slice reference census (blob range + reachers) ----------
    blob_all = s.read(0, s.size)
    branch_hits, lit_hits, reachers = [], [], []
    fullrun_branch_hits = []
    for off in range(0, len(blob_all) - 4, 4):
        w = struct.unpack_from("<I", blob_all, off)[0]
        va = 0x40000000 + off
        if ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 5:
            t = xhalf.branch_target(w, va)
            if CAVE_VA <= t < CAVE_VA + BLOB_LEN: branch_hits.append((va, t))
            if CAVE_VA <= t < CAVE_END: fullrun_branch_hits.append((va, t))
            if t == 0x4020F70C and ((w >> 24) & 1): reachers.append(va)
        if (((w >> 28) & 0xF) != 0xF and ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0
                and ((w >> 24) & 1) and ((w >> 22) & 1) == 0 and ((w >> 21) & 1) == 0
                and ((w >> 20) & 1) and ((w >> 16) & 0xF) == 0xF):
            imm = w & 0xFFF
            dest = va + 8 + (imm if (w >> 23) & 1 else -imm)
            if CAVE_VA <= dest < CAVE_VA + BLOB_LEN: lit_hits.append((va, dest))
    chk("no branch target inside blob range [0x4093DB1C,0x4093DBF0)", branch_hits == [], str(branch_hits[:3]))
    chk("no LDR-literal destination inside blob range", lit_hits == [], str(lit_hits[:3]))
    chk("full-run branch hits == T-471 noise only (0x40BF48C0 -> 0x4093DF0C, outside blob)",
        fullrun_branch_hits == [(0x40BF48C0, 0x4093DF0C)], str([(hex(a), hex(b)) for a, b in fullrun_branch_hits]))
    chk("noise hit site outside indexed ranges (data word, not code)",
        idx.by_addr(0x40BF48C0) is None)
    raw_hits = []
    for val in (CAVE_VA, CAVE_VA | 1):
        pat = struct.pack("<I", val); i = blob_all.find(pat)
        while i != -1:
            raw_hits.append(0x40000000 + i); i = blob_all.find(pat, i + 1)
    chk("no raw word (any offset, incl |1) equals cave base", raw_hits == [], str(raw_hits[:3]))
    chk("dispatcher direct BL reachers (4)", sorted(reachers) == [0x4041CDCC, 0x404BE70C, 0x404BE85C, 0x404BE9E0],
        str([hex(x) for x in sorted(reachers)]))

    # ---------- 5. assembly + capstone second decode ----------
    words = assemble_blob()
    chk("assembled blob 53 words (212 B)", len(words) == 53, str(len(words)))
    blob_bytes = struct.pack(f"<{len(words)}I", *words)
    decoded = list(md.disasm(blob_bytes, CAVE_VA))
    chk("capstone decodes all 53 words at new base", len(decoded) == 53, str(len(decoded)))
    exp_mnem = (["push", "movw", "movt", "movw", "ldrh", "movw", "cmp", "bne"]
                + ["movw", "movt", "ldr", "ldrb", "cmp", "bne", "ldr", "cmp", "beq", "mov", "lsr", "movw", "cmp", "bne"]
                + ["ldrh", "movw", "cmp", "beq", "cmp", "beq", "cmp", "beq", "movw", "cmp", "beq", "add", "cmp", "beq", "add", "cmp", "beq", "b"]
                + ["sub", "mov", "strb", "mov", "strb", "mov", "mov", "bl", "add", "pop", "bx"]
                + ["pop", "b"])
    got = [i.mnemonic for i in decoded]
    chk("decoded mnemonics match design", got == exp_mnem, str(got) if got != exp_mnem else "")
    chk("BL(47) -> PB_Draw 0x405621D4 (recomputed)", xhalf.branch_target(words[47], CAVE_VA + 47 * 4) == PB_DRAW,
        hex(xhalf.branch_target(words[47], CAVE_VA + 47 * 4)))
    chk("B(52) -> stock 0x402093CC (recomputed)", xhalf.branch_target(words[52], CAVE_VA + 52 * 4) == STOCK_TGT)
    site_word = b_word(SITE_VA, CAVE_VA)
    chk("site word b 0x4093DB1C recomputed", xhalf.branch_target(site_word, SITE_VA) == CAVE_VA, hex(site_word))
    chk("site delta encodable (+0x72E3A8)", CAVE_VA - (SITE_VA + 8) == 0x72E3A8)
    chk("word5 movw r2,#0x2050 (ip eliminated)", decoded[5].mnemonic == "movw" and decoded[5].op_str == "r2, #0x2050", decoded[5].op_str)
    chk("word19 movw r2,#0x413", decoded[19].op_str == "r2, #0x413", decoded[19].op_str)
    chk("word23 movw r2,#0x8000", decoded[23].op_str == "r2, #0x8000", decoded[23].op_str)
    chk("word30 movw r2,#0x501", decoded[30].op_str == "r2, #0x501", decoded[30].op_str)
    chk("mode gate words 10-13 (ldr/ldrb#0x886/cmp#5/bne)",
        decoded[10].mnemonic == "ldr" and decoded[11].mnemonic == "ldrb" and "#0x886" in decoded[11].op_str
        and decoded[12].op_str == "r1, #5" and decoded[13].mnemonic == "bne",
        f"{decoded[10].mnemonic} {decoded[11].op_str} | {decoded[12].op_str}")
    chk("screen ldrh register form word4", decoded[4].op_str == "r1, [r0, r2]", decoded[4].op_str)
    # capstone write-set
    written = set()
    for ins in decoded:
        m = ins.mnemonic; ops = split_ops(ins.op_str) if ins.op_str else []
        if m in ("movw", "movt", "mov", "ldr", "ldrb", "ldrh", "lsr", "add"):
            written.add(ops[0])
        elif m in ("sub",) and ops and ops[0] == "sp":
            written.add("sp")
    chk("write-set == {r0,r1,r2} (+sp balanced; ip NEVER written; r3/r4-r11 never)",
        written <= {"r0", "r1", "r2", "sp"} and "ip" not in written and "r3" not in written
        and not (written & {f"r{i}" for i in range(4, 12)}), str(sorted(written)))
    chk("exactly one BL", [i.mnemonic for i in decoded].count("bl") == 1)
    chk("lr in push and pops", "lr" in decoded[0].op_str and "lr" in decoded[49].op_str and "lr" in decoded[51].op_str)
    chk("push/pop lists == {r0,r1,r2,lr}", decoded[0].op_str == "{r0, r1, r2, lr}" and decoded[49].op_str == "{r0, r1, r2, lr}")
    chk("sp sub/add 0x1a8 balanced", decoded[40].op_str == "sp, sp, #0x1a8" and decoded[48].op_str == "sp, sp, #0x1a8",
        f"{decoded[40].op_str} | {decoded[48].op_str}")
    chk("frame 440 B = 16 push + 0x1A8, 8-aligned, fits 3840 B stack",
        16 + 0x1A8 == 440 and 440 % 8 == 0 and 440 < 0xF00)
    chk("stack chain arithmetic: 48+32+440=520 before PB; +24+56=600 logged; 520+0x500=1800 < 3840",
        48 + 32 + 440 == 520 and 520 + 24 + 56 == 600 and 520 + 0x500 == 1800 and 1800 < 3840)
    chk("blob fits cave run with margin", len(blob_bytes) <= CAVE_END - CAVE_VA and CAVE_END - (CAVE_VA + len(blob_bytes)) == 0x410)

    # ---------- 6. flags gate ----------
    block = disn(STOCK_TGT, (0x40209404 - STOCK_TGT) // 4 + 1)
    block_words = [u32(STOCK_TGT + 4 * i) for i in range(len(block))]
    chk("stock first block decodes fully (15 words to 0x40209404)", len(block) == 15, str(len(block)))
    chk("stock block: first insn push (unconditional), second cmp r1,#2 (sets flags)",
        block[0].mnemonic == "push" and (block_words[0] >> 28) == 0xE and block[1].mnemonic == "cmp" and block[1].op_str == "r1, #2",
        f"{block[0].mnemonic} {block[0].op_str} | {block[1].mnemonic} {block[1].op_str}")
    pre_cmp_conditional = [i for i in block[:1] if (u32(i.address) >> 28) != 0xE]
    chk("no flag-consuming conditional before first cmp in stock block", pre_cmp_conditional == [])
    chk("stock block: conditional branches at +0x14/+0x18 consume cmp#2 flags (sub/mov between do not set)",
        block[5].mnemonic == "beq" and block[6].mnemonic == "bhi" and all(block[i].mnemonic in ("sub", "mov") for i in (2, 3, 4)))
    chk("stock block: no ip/r12 operand before first BL", all("ip" not in i.op_str and "r12" not in i.op_str for i in block))
    # exhaustive NZCV invariance over the first block
    inv_ok = True; inv_detail = ""
    for r1v in (0, 1, 2, 3, 4, 0x10, 0x11):
        results = {}
        for bits in range(16):
            fl = ((bits >> 3) & 1, (bits >> 2) & 1, (bits >> 1) & 1, bits & 1)
            m2 = Mem(s.read(0, s.size)); m2.tag = "cave"
            regs = [0] * 16; regs[1] = r1v; regs[2] = 0; regs[13] = 0x41854068; regs[14] = 0x404BE9E4
            it2 = Interp(m2, md, regs=regs, flags=fl); it2.tag = "cave"; it2.r[15] = STOCK_TGT
            oc, pc = it2.run(STOCK_TGT, stop_pcs=(0x40209400, 0x40209404), max_steps=24)
            results[bits] = (oc, pc, it2.r[5], it2.r[7], it2.r[13])
        uniq = set(results.values())
        want_stop = 0x40209404 if r1v in (0, 3, 0x10) else 0x40209400
        if len(uniq) != 1 or list(uniq)[0][1] != want_stop:
            inv_ok = False; inv_detail = f"r1={r1v:#x} uniq={uniq}"
    chk("stock first block identical for all 16 entry NZCV x r1 in {0,1,2,3,4,0x10,0x11} (112 runs)",
        inv_ok, inv_detail)
    # callers of the dispatcher: first flag-consumer preceded by a flag-setter
    FLAGSET = {"cmp", "cmn", "tst", "teq"}
    def is_setter(ins):
        return ins.mnemonic in FLAGSET or (ins.mnemonic.rstrip("eqnecsccmiplvchi ls".replace(" ", "")) in
                ("adds", "subs", "movs", "ands", "orrs", "eors", "lsls", "lsrs", "asrs"))
    caller_ok = True; caller_detail = []
    for bl_va in sorted(reachers):
        lr_va = bl_va + 4
        insns = disn(lr_va, 24)
        first_cons = None; first_set = None
        for j, ins in enumerate(insns):
            w = u32(ins.address); cond = (w >> 28) & 0xF
            if first_set is None and is_setter(ins): first_set = j
            if first_cons is None and cond not in (0xE, 0xF): first_cons = j
            if first_cons is not None and first_set is not None: break
        okc = (first_cons is None) or (first_set is not None and first_set < first_cons)
        if not okc: caller_ok = False
        caller_detail.append(f"{lr_va:#x}: setter@{first_set} consumer@{first_cons}")
    chk("all 4 direct callers: flag-setter precedes first flag-consumer after return (incl boot lr 0x404BE9E4)",
        caller_ok, "; ".join(caller_detail))

    # ---------- 7. post-zeroing memory assertions ----------
    mem = build_mem(s.read(0, s.size), words, site_word, bss_lo, bss_hi)
    got_blob = mem.read(CAVE_VA, BLOB_LEN)
    chk("after .bss zeroing: blob at [0x4093DB1C,0x4093DBF0) intact", got_blob == blob_bytes)
    chk("after .bss zeroing: site word == b cave", mem.u32(SITE_VA) == site_word)
    old_slice = mem.read(OLD_CAVE_VA, BLOB_LEN)
    chk("after .bss zeroing: old cave [0x40E38274,0x40E38348) is all zero (X127 regression)",
        all(b == 0 for b in old_slice))

    # ---------- 8. boot state ----------
    for scr, lbl in ((0x2010, "screen=0x2010 (named live-view ID, PROVISIONAL)"), (0x0000, "screen=0x0000")):
        m = build_mem(s.read(0, s.size), words, site_word, bss_lo, bss_hi)
        setup_runtime(m, screen=scr)
        oc, pc, it, pbx = run_cave(m, md, BOOT_REGS, flags_of(BOOT_CPSR))
        same = all(it.r[i] == BOOT_REGS[i] for i in (0, 1, 2, 3, 12, 13, 14)) and \
               all(it.r[i] == BOOT_REGS[i] for i in range(4, 12))
        pushframe = {(BOOT_REGS[13] - 16 + 4 * k) for k in range(4)}
        writes_ok = all(a in pushframe for a, _n, _t in m.wlog) and len(m.wlog) == 4
        stk_ok = all(m.u32(BOOT_REGS[13] - 16 + 4 * k) == BOOT_REGS[[0, 1, 2, 14][k]] for k in range(4))
        chk(f"boot state ({lbl}): fallback arrives 0x402093CC, regs r0-r3/ip/lr/sp bit-identical, no BL",
            oc == "STOP" and pc == STOCK_TGT and same and not pbx, f"oc={oc} pc={pc:#x}")
        chk(f"boot state ({lbl}): sole writes are the 16B push frame (popped; sp identical); frame bytes = saved regs",
            writes_ok and stk_ok, f"wlog={[(hex(a), n) for a, n, _ in m.wlog]}")
        chk(f"boot state ({lbl}): cave reg-write set == {{r0,r1,r2,sp,lr}} (r3/r4-r11/ip never written)",
            it.reg_writes == {0, 1, 2, 13, 14}, str(sorted(it.reg_writes)))

    # ---------- 9. active lever-review inputs ----------
    def stock_icon(live6, live3=0):
        if live6 > 9: live6 = 0
        if live6 == 8: return (8, 9, 10, 11)[live3] if live3 <= 3 else None
        return (0, 1, 2, 3, 4, 5, 6, 7, None, 12)[live6]

    def active_case(fam, bf, want_idx, p48=0, p4c=0, want_leaf=0x402294D4):
        m = build_mem(s.read(0, s.size), words, site_word, bss_lo, bss_hi)
        setup_runtime(m, screen=0x2050, cfg_mode=5, pb_fam=fam, pb_bf=bf, pb_p48=p48, pb_p4c=p4c)
        oc, pc, it, pbx = run_cave(m, md, BOOT_REGS, flags_of(BOOT_CPSR))
        sp_at_bl = BOOT_REGS[13] - 440
        ok = (oc == "STOP" and pc == BOOT_REGS[14] and pbx.get("outcome") == f"LEAF->{want_leaf:#x}"
              and pbx.get("converter_index") == want_idx and pbx.get("idx_byte_after") == want_idx
              and pbx.get("arg0") == 1 and pbx.get("scratch") == sp_at_bl
              and pbx.get("marker_at_call") == 0x29 and pbx.get("c0_at_call") == 0
              and pbx.get("mode_at_call") == 5
              and all(it.r[i] == BOOT_REGS[i] for i in (0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 13, 14))
              and set(pbx.get("converter_reg_writes") or []) <= {1, 2, 3}
              and 12 not in it.reg_writes and not (it.reg_writes & set(range(3, 12))))
        chk(f"active fam={fam:#06x} bf={bf:#06x} p48={p48} -> converter idx {want_idx} ({IDX_NAME.get(want_idx,'?')}), leaf {want_leaf:#x}, caller regs restored",
            ok, f"oc={oc} pb={ {k: pbx.get(k) for k in ('outcome','converter_index','marker_at_call','arg0')} }")
        return ok

    chk("stock unset selector -> PRO index 0 (the bug, clamp-derived model)", stock_icon(0) == 0)
    active_case(0x8000, 0x0800, 5)   # owner photo: CNEG vs stock PRO
    for fam, bf, wi in ((0x8000, 0x120, 2), (0x8000, 0x200, 1), (0x8000, 0x600, 3),
                        (0x8000, 0x700, 7), (0x8000, 0xA00, 6), (0x8000, 0xB00, 4),
                        (0x310, 0, 12), (0x500, 0, 8), (0x501, 0, 10), (0x502, 0, 9), (0x503, 0, 11)):
        active_case(fam, bf, wi)
    active_case(0x8000, 0x120, 0xD, p48=1, p4c=0x100000, want_leaf=0x402298E0)  # advanced: band-other branch

    # ---------- 10. refusals ----------
    def refusal_case(name, setup_kw, forbid_reads=()):
        m = build_mem(s.read(0, s.size), words, site_word, bss_lo, bss_hi)
        setup_runtime(m, **setup_kw)
        oc, pc, it, pbx = run_cave(m, md, BOOT_REGS, flags_of(BOOT_CPSR))
        pushframe = {(BOOT_REGS[13] - 16 + 4 * k) for k in range(4)}
        writes_ok = all(a in pushframe for a, _n, _t in m.wlog) and len(m.wlog) == 4
        reads_ok = all(not (a <= fa < a + n) for fa, _n2 in forbid_reads for a, n, _t in m.rlog)
        same = all(it.r[i] == BOOT_REGS[i] for i in range(15))
        chk(f"refusal {name}: stock fallback, regs identical, no BL, push-frame-only writes",
            oc == "STOP" and pc == STOCK_TGT and same and not pbx and writes_ok and reads_ok,
            f"oc={oc} pc={pc:#x} pb={bool(pbx)} writes={len(m.wlog)}")
    base_pass = dict(screen=0x2050, cfg_mode=5)
    refusal_case("screen 0x2010", dict(base_pass, screen=0x2010))
    refusal_case("screen 0x2051", dict(base_pass, screen=0x2051))
    refusal_case("screen 0x0000", dict(base_pass, screen=0x0000))
    refusal_case("pb=0", dict(base_pass, pb_present=False))
    refusal_case("wild section pb=0x41001000 (no deref of pb+6)",
                 dict(base_pass, pb_addr=0x41001000, pb_present=True),
                 forbid_reads=((0x41001000 + 6, 2),))
    refusal_case("wrong family 0x1234", dict(base_pass, pb_fam=0x1234))
    refusal_case("mode 0x886=0", dict(base_pass, cfg_mode=0))
    refusal_case("mode 0x886=6", dict(base_pass, cfg_mode=6))

    # ---------- 11. mutants that must bite ----------
    def mutant_blob(idx, fn):
        mw = list(words); mw[idx] = fn(mw[idx]); return mw

    def pass_setup(m, **kw):
        d = dict(screen=0x2050, cfg_mode=5); d.update(kw); setup_runtime(m, **d)

    def expect_fallback(name, blob_words_mut, setup_fn, site_w=None, start=SITE_VA):
        m = build_mem(s.read(0, s.size), blob_words_mut, site_w if site_w is not None else site_word, bss_lo, bss_hi)
        setup_fn(m)
        oc, pc, it, pbx = run_cave(m, md, BOOT_REGS, flags_of(BOOT_CPSR), start_pc=start)
        bit = (pc == STOCK_TGT or not pbx or pbx.get("outcome", "").startswith("LEAF") is False)
        landed_stock = (pc == STOCK_TGT)
        chk(f"mutant {name} bites (no longer passes)", landed_stock or (pc != BOOT_REGS[14]) or not pbx,
            f"oc={oc} pc={pc:#x} pb_outcome={pbx.get('outcome')}")
        return oc, pc, it, pbx

    # screen base +4: word1 imm12 0x950 -> 0x954; correct VA passes, mutant VA holds 0
    expect_fallback("screen base 0x40E65950->0x40E65954", mutant_blob(1, lambda w: (w & ~0xFFF) | 0x954),
                    lambda m: pass_setup(m))
    # screen offset +2: word3 imm12 0x008 -> 0x00A
    expect_fallback("screen offset 0x1008->0x100A", mutant_blob(3, lambda w: (w & ~0xFFF) | 0x00A),
                    lambda m: pass_setup(m))
    # PB base +4: word8 imm12 0xf514 -> 0xf518; decoy cfg word at +4 points to mode-0 block (overlay 0)
    expect_fallback("PB base 0x40E0F514->0x40E0F518", mutant_blob(8, lambda w: (w & ~0xFFF) | 0x518),
                    lambda m: pass_setup(m, decoys=[(PB_BASE + 4, "w32", 0x41201000)]))
    # slot offset +8 -> +0xC: word14 imm12 8 -> 0xC ([slot+0xC]=0)
    expect_fallback("slot offset +8->+0xC", mutant_blob(14, lambda w: (w & ~0xFFF) | 0xC),
                    lambda m: pass_setup(m))
    # mode offset 0x886 -> 0x887: word11 imm12
    expect_fallback("mode offset 0x886->0x887", mutant_blob(11, lambda w: (w & ~0xFFF) | 0x887),
                    lambda m: pass_setup(m))
    # family comparator 0x8000 -> 0x8001: word23 imm12 0 -> 1 (imm4=8)
    expect_fallback("family 0x8000->0x8001", mutant_blob(23, lambda w: (w & ~0xFFF) | 0x001),
                    lambda m: pass_setup(m))
    # comparator #5 -> #6: word12 imm12 5 -> 6
    expect_fallback("mode comparator #5->#6", mutant_blob(12, lambda w: (w & ~0xFFF) | 0x6),
                    lambda m: pass_setup(m))
    # marker 0x29 -> 0x2A: word43 imm12 0x29 -> 0x2A; PB outcome must diverge (NODRAW), cave still returns
    m = build_mem(s.read(0, s.size), mutant_blob(43, lambda w: (w & ~0xFFF) | 0x2A), site_word, bss_lo, bss_hi)
    pass_setup(m)
    oc, pc, it, pbx = run_cave(m, md, BOOT_REGS, flags_of(BOOT_CPSR))
    chk("mutant marker 0x29->0x2A bites (PB NODRAW_POPHI, not ICON 5)",
        pbx.get("outcome") == "NODRAW_POPHI(>0x28)" and pbx.get("marker_at_call") == 0x2A,
        f"outcome={pbx.get('outcome')} marker={pbx.get('marker_at_call')}")
    # lr mutants: word0 push / word49 pop reglist bit14 (lr)
    mut_nosave = list(words); mut_nosave[0] &= ~(1 << 14); mut_nosave[49] &= ~(1 << 14)
    m = build_mem(s.read(0, s.size), mut_nosave, site_word, bss_lo, bss_hi); pass_setup(m)
    oc, pc, it, pbx = run_cave(m, md, BOOT_REGS, flags_of(BOOT_CPSR), max_steps=300)
    chk("mutant lr no-save (push/pop without lr) bites (exit lr != entry / loop)",
        not (oc == "STOP" and pc == BOOT_REGS[14] and it.r[14] == BOOT_REGS[14]),
        f"oc={oc} pc={pc:#x} lr={it.r[14]:#x}")
    mut_unrestored = list(words); mut_unrestored[49] &= ~(1 << 14)
    m = build_mem(s.read(0, s.size), mut_unrestored, site_word, bss_lo, bss_hi); pass_setup(m)
    oc, pc, it, pbx = run_cave(m, md, BOOT_REGS, flags_of(BOOT_CPSR), max_steps=300)
    chk("mutant lr clobber-unrestored (pop without lr) bites (exit lr != entry / loop)",
        not (oc == "STOP" and pc == BOOT_REGS[14] and it.r[14] == BOOT_REGS[14] and it.r[13] == BOOT_REGS[13]),
        f"oc={oc} pc={pc:#x} lr={it.r[14]:#x} sp={it.r[13]:#x}")
    # X127 site mutant: site -> old .bss cave, after zeroing execution slides through zeros
    x127_site = b_word(SITE_VA, OLD_CAVE_VA)
    m = build_mem(s.read(0, s.size), words, x127_site, bss_lo, bss_hi)
    pass_setup(m)
    chk("X127 mutant precondition: word at old cave after zeroing == 0x00000000",
        m.u32(OLD_CAVE_VA) == 0)
    oc, pc, it, pbx = run_cave(m, md, BOOT_REGS, flags_of(BOOT_CPSR), max_steps=400)
    slid = pc >= OLD_CAVE_VA + BLOB_LEN and not pbx
    chk("mutant X127 site b->0x40E38274 bites (zero-slide past old blob end, blob never executes)",
        slid, f"oc={oc} pc={pc:#x} pb={bool(pbx)}")

    # ---------- 12. integrity inputs (offsets only; T-469 §3 for bands) ----------
    # Entry-verifier ranges are CITED from T-469 §3.3 (per task instruction),
    # not recomputed here. Re-derived arithmetic: the site offset 0x20F76C is
    # NOT in any entry range (range1 ends 0xB9800); it lies in thrMboot
    # stage-28's A band [prev_w0*512, w0*512) with the sector words read from
    # the table (T-469 §3.1/§3.2 decode). The cave lies in entry range3.
    entry_ranges = [(0x20000, 0xB9800), (0xADA200, 0xAEE000), (0x93DA00, 0x98B200),
                    (0xD5D600, 0xD66400), (0xE37A00, 0xE37C00), (0xE37C00, 0xE38400)]
    site_off = SITE_VA - 0x40000000; cave_off = CAVE_VA - 0x40000000
    chk("cave offset 0x93DB1C in cited entry range3 [0x93DA00,0x98B200) (only entry range hit)",
        any(a <= cave_off < b for a, b in entry_ranges[2:3]) and
        not any(a <= cave_off < b for i, (a, b) in enumerate(entry_ranges) if i != 2))
    chk("site offset 0x20F76C in NO cited entry range (correction to task premise; range1 ends 0xB9800)",
        not any(a <= site_off < b for a, b in entry_ranges))
    s28_prev = u32(0x40000B40); s28_w0 = u32(0x40000B50)  # table row2/row3 w0 (T-469 §3.1)
    chk("stage-28 A band from table sector words: prev=0xF69 this=0x1FFF, site inside",
        (s28_prev, s28_w0) == (0xF69, 0x1FFF) and s28_prev * 512 <= site_off < s28_w0 * 512,
        f"band=[{s28_prev*512:#x},{s28_w0*512:#x})")
    stage_words = [u32(0x40000B94 + 4 * i) for i in range(6)]
    chk("stage expected words present [0x40000B94..0x40000BA8] (T-469 table w37..w42)",
        stage_words == [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757],
        str([hex(x) for x in stage_words]))

    print(f"\nT-472 checks: {PASS} PASS, {FAIL} FAIL")
    if FAIL:
        print("FAILURES:", FAILURES)
        return 1

    # ---------- artifacts (only on PASS) ----------
    combined = struct.pack("<I", site_word) + blob_bytes
    outdir = os.path.join(repo, "build", "payloads")
    os.makedirs(outdir, exist_ok=True)
    blob_path = os.path.join(outdir, "t472-c1-blob-212.bin")
    comb_path = os.path.join(outdir, "t472-c1-resite-216.bin")
    man_path = os.path.join(outdir, "t472-manifest.json")
    with open(blob_path, "wb") as f: f.write(blob_bytes)
    with open(comb_path, "wb") as f: f.write(combined)
    manifest = {
        "task": "T-472 (XHF-721)",
        "slice": {"path": "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
                  "size": s.size, "sha256": s.sha256},
        "site": {"va": hex(SITE_VA), "stock_word": hex(STOCK_SITE_WORD), "new_word": hex(site_word),
                 "target": hex(CAVE_VA)},
        "cave": {"va": hex(CAVE_VA), "end_exclusive": hex(CAVE_VA + BLOB_LEN),
                 "stock_run": [hex(CAVE_VA), hex(CAVE_END)], "stock_sha256_full_run": hashlib.sha256(cave_stock).hexdigest()},
        "blob": {"bytes": BLOB_LEN, "words": 53, "sha256": hashlib.sha256(blob_bytes).hexdigest(),
                 "bl_word": 47, "bl_target": hex(PB_DRAW), "b_word": 52, "b_target": hex(STOCK_TGT),
                 "words_hex": [f"{w:08x}" for w in words]},
        "combined_216": {"sha256": hashlib.sha256(combined).hexdigest(),
                         "layout": "site word (4B) || blob (212B)"},
        "bss_zeroed": [hex(bss_lo), hex(bss_hi)],
        "checks": {"pass": PASS, "fail": FAIL},
    }
    with open(man_path, "w") as f: json.dump(manifest, f, indent=2)
    print(f"wrote {blob_path} sha256={manifest['blob']['sha256']}")
    print(f"wrote {comb_path} sha256={manifest['combined_216']['sha256']}")
    print(f"wrote {man_path}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
