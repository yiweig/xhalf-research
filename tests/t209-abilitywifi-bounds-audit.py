#!/usr/bin/env python3
"""T-209: independent audit of T-208's AbilityWiFi bounds claims (read-only, static).

usage: python3 -I tests/t209-abilitywifi-bounds-audit.py <path-to-AbilityWiFi>

Independent of scripts/disassembly/t208_abilitywifi_bounds.py: decodes with capstone
(detail mode) instead of comparing raw words, resolves PLT stubs to imported names via
.rel.plt, and checks the *control-flow* facts (guards, gates, resets) that T-208's script
did not assert. Exit 2 on SHA-256 mismatch (fail closed), 1 if any check fails, 0 otherwise.
"""
import hashlib, struct, sys

SHA = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
TEXT_DELTA = 0x10000  # first PT_LOAD: file off 0 <-> VA 0x10000 (checked below)

try:
    import capstone
    from capstone import arm as A
except ImportError:
    sys.exit("capstone required")

if len(sys.argv) != 2:
    sys.exit(__doc__)
d = open(sys.argv[1], "rb").read()
h = hashlib.sha256(d).hexdigest()
if h != SHA:
    print("HASH MISMATCH", h, len(d)); sys.exit(2)
print("sha256 OK", h, len(d))

fails = []
def chk(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (" :: " + str(detail) if detail != "" else ""))
    if not cond:
        fails.append(name)

u32 = lambda off: struct.unpack_from("<I", d, off)[0]
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM); md.detail = True

# ---------------- ELF structure (own parser) ----------------
e_type, e_mach = struct.unpack_from("<HH", d, 16)
phoff = u32(28); phent, phnum = struct.unpack_from("<HH", d, 42)
PH = [struct.unpack_from("<8I", d, phoff + i * phent) for i in range(phnum)]
loads = [p for p in PH if p[0] == 1]
chk("first PT_LOAD maps off 0 -> VA 0x10000 (R-X)", loads[0][1] == 0 and loads[0][2] == 0x10000 and loads[0][6] == 5)
def va2off(va):
    for p in loads:
        if p[2] <= va < p[2] + p[4]:
            return va - p[2] + p[1]
    raise ValueError(hex(va))
W = lambda va: u32(va2off(va))

shoff = u32(32); shent, shnum, shstr = struct.unpack_from("<HHH", d, 46)
SH = [struct.unpack_from("<10I", d, shoff + i * shent) for i in range(shnum)]
nm = lambda o: d[SH[shstr][4] + o:d.index(b"\0", SH[shstr][4] + o)].decode()
sec = {nm(s[0]): s for s in SH}
bss = (sec[".bss"][3], sec[".bss"][3] + sec[".bss"][5]); got = (sec[".got"][3], sec[".got"][3] + sec[".got"][5])
txt = (sec[".text"][3], sec[".text"][3] + sec[".text"][5])
print(f".bss {bss[0]:#x}..{bss[1]:#x}  .got {got[0]:#x}..{got[1]:#x}  .text {txt[0]:#x}..{txt[1]:#x}")

# hardening (C7)
chk("C7 ET_EXEC (not PIE), EM_ARM", e_type == 2 and e_mach == 40, f"e_type={e_type}")
gs = [p for p in PH if p[0] == 0x6474E551]
chk("C7 PT_GNU_STACK present and not executable", len(gs) == 1 and not gs[0][6] & 1, f"flags={gs[0][6]:#x}" if gs else "absent")
chk("C7 no PT_GNU_RELRO", not any(p[0] == 0x6474E552 for p in PH))
dyn = [p for p in PH if p[0] == 2][0]
tags = {}
for i in range(dyn[4] // 8):
    t, v = struct.unpack_from("<II", d, dyn[1] + 8 * i)
    if t == 0: break
    tags.setdefault(t, []).append(v)
chk("C7 no DT_BIND_NOW(24)/DT_FLAGS(30)/DT_FLAGS_1", not any(t in tags for t in (24, 30, 0x6FFFFFFB)))
gotload = [p for p in loads if p[2] <= got[0] < p[2] + p[5]]
chk("C7 .got lies in a writable PT_LOAD", gotload and gotload[0][6] & 2, f"flags={gotload[0][6]:#x}" if gotload else "")
strtab, symtab = tags[5][0], tags[6][0]
def symname(i):
    o = u32(va2off(symtab) + 16 * i)
    s = va2off(strtab) + o
    return d[s:d.index(b"\0", s)].decode()
nsyms = (strtab - symtab) // 16
names = {symname(i) for i in range(nsyms)}
chk("C7 no __stack_chk_fail/__stack_chk_guard/*_chk imports",
    not any("stack_chk" in n or n.endswith("_chk") for n in names))

# PLT resolution: stub = add ip,pc,#a ; add ip,ip,#b ; ldr pc,[ip,#c]!  -> GOT slot -> .rel.plt sym
jmprel, pltrelsz = tags[23][0], tags[2][0]
slot2sym = {}
for i in range(pltrelsz // 8):
    off, info = struct.unpack_from("<II", d, va2off(jmprel) + 8 * i)
    slot2sym[off] = symname(info >> 8)
def plt_name(va):
    ins = list(md.disasm(d[va2off(va):va2off(va) + 12], va))
    if len(ins) != 3 or ins[2].mnemonic != "ldr": return None
    slot = va + 8 + ins[0].operands[2].imm + ins[1].operands[2].imm + ins[2].operands[1].mem.disp
    return slot2sym.get(slot)

def dis(a, b):
    """word-by-word ARM decode (capstone's linear disasm stops at the first undecodable literal)"""
    out = []
    for va in range(a, b, 4):
        out.extend(md.disasm(d[va2off(va):va2off(va) + 4], va))
    return out
def find(insns, va):
    return next(i for i in insns if i.address == va)

for va, want in ((0x15C3C, "memcpy"), (0x15D44, "memset"), (0x15C84, "recv")):
    chk(f"PLT {va:#x} resolves to {want}", plt_name(va) == want, plt_name(va))

CMP = {"cmp", "cmn", "tst", "teq"}
def guards(insns):
    """compares, conditional (non-AL) instructions, and branches other than bl to PLT log/memcpy"""
    out = []
    for i in insns:
        if i.mnemonic in CMP or i.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID) or \
           (i.group(capstone.CS_GRP_JUMP) and i.mnemonic != "bl"):
            out.append(f"{i.address:#x} {i.mnemonic} {i.op_str}")
    return out

# ---------------- C1: recv path ----------------
ct = dis(0x84DC0, 0x852B4)
i = find(ct, 0x84DF0); chk("C1 conn thread allocs buffer of conn+0x24 bytes", i.mnemonic == "bl" and find(ct, 0x84DDC).op_str == "r3, [r3, #0x24]")
i = find(ct, 0x84EF4); chk("C1 memset(buf,0,conn+0x24) before each recv (bl memset at 0x84EF4)", plt_name(i.operands[0].imm) == "memset")
rw = dis(0x84AFC, 0x84C00)
i = find(rw, 0x84B28); chk("C1 recv wrapper calls recv(fd, buf, size=[fp-0x14], 0)", plt_name(i.operands[0].imm) == "recv" and find(rw, 0x84B20).op_str == "r2, [fp, #-0x14]")
chk("C1 recv len arg = conn+0x24 (wrapper r1 at 0x84F28)", find(ct, 0x84F28).op_str == "r1, [r3, #0x24]")
ti = dis(0x85D78, 0x867D8)
chk("C1 conn+0x24 := TCPServer_Init arg r2 (0x86450/0x86454)", find(ti, 0x86450).op_str == "r2, [fp, #-0x78]" and find(ti, 0x86454).op_str == "r2, [r3, #0x24]")
chk("C1 conn+0x34 (recv cb) := cfg[0] (0x86480/0x86488)", find(ti, 0x86488).op_str == "r2, [r3, #0x34]")
pi = dis(0x73E04, 0x740C8)
chk("C1 PTPIP init: cfg[0]=0x72218, size arg r2=0x1000", find(pi, 0x73E24).op_str == "r3, #0x2218" and find(pi, 0x73E28).op_str == "r3, #7" and find(pi, 0x73EE8).op_str == "r2, #0x1000")
# no content inspection of buf between recv return and the callback (0x84F3C..0x84FD4)
seg = dis(0x84F9C, 0x84FD8)
chk("C1 conn thread: only conn-state(+0) compare between recv and blx cb", [g for g in guards(seg)] == ["0x84fa4 cmp r3, #4", "0x84fa8 bne #0x84fb8", "0x84fb4 b #0x85078", "0x84fd4 blx r3"], guards(seg))
cb = dis(0x72218, 0x729D4)
chk("C1 len>0x5B4: bls 0x72264 and log block falls through to 0x72264 (log only)",
    find(cb, 0x7223C).op_str == "#0x72264" and find(cb, 0x72260).mnemonic == "bl" and 0x72264 == 0x72260 + 4)

# ---------------- C4: site 4 data-container branch ----------------
# Gate reconstruction 0x72218 -> 0x728A8
chk("C4 gate: state[0x1D0E60]==0 -> init probe 0x743D8; !=1 falls to 0x724EC", find(cb, 0x722E4).op_str == "#0x724ec" and find(cb, 0x722F8).op_str == "#0x724ec")
chk("C4 gate: state==3 -> reassembly (0x72500), else dispatch on 0x7438C", find(cb, 0x724F8).op_str == "r3, #3" and find(cb, 0x724FC).op_str == "#0x7255c")
chk("C4 gate: 0x7438C()==2 -> 0x728A8", find(cb, 0x72568).op_str == "r3, #2" and find(cb, 0x7256C).op_str == "#0x728a8")
cls = dis(0x7438C, 0x743D8)
chk("C4 0x7438C = u16 LE from pkt[4],pkt[5] (reads only +4/+5)",
    [i.op_str for i in cls if i.mnemonic == "add" and "#" in i.op_str and "r3, r3" in i.op_str] == ["r3, r3, #5", "r3, r3, #4"])
pr = dis(0x743D8, 0x74438)
chk("C4 0x743D8 = memcpy(tmp, pkt+4, 4) (no read of pkt+0)", find(pr, 0x743EC).op_str == "r3, r3, #4" and find(pr, 0x743FC).op_str == "r2, #4")
# all reads of u32@pkt+0 in the callback: track pkt-holding frame slots
pktslots = {"[fp, #-0x40]", "[fp, #-0xc]", "[fp, #-0x10]", "[fp, #-0x24]", "[fp, #-0x2c]"}
# confirm each extra slot is filled from [fp,#-0x40]
fills = [(i.address, i.op_str) for i in cb if i.mnemonic == "str" and any(i.op_str.endswith(s) for s in pktslots - {"[fp, #-0x40]"})]
okfill = all(find(cb, a - 4).op_str == "r3, [fp, #-0x40]" for a, _ in fills)
chk("C4 pkt copies in frame slots -0xc/-0x10/-0x24/-0x2c all come from [fp,#-0x40]", okfill, fills)
reads0 = []
for k, i in enumerate(cb):
    if i.mnemonic == "ldr" and any(i.op_str.endswith(s) for s in pktslots):
        r = i.op_str.split(",")[0]
        j = cb[k + 1]
        if j.mnemonic == "ldr" and j.op_str.endswith(f"[{r}]"):
            reads0.append(j.address)
chk("C4 the ONLY load of u32@pkt+0 in 0x72218 is 0x728D0", reads0 == [0x728D0], [hex(x) for x in reads0])
seg = dis(0x728C4, 0x72908)
g = guards(seg)
chk("C4 no compare/conditional/branch in [0x728C4,0x72908) (memcpy bl inclusive)", g == [], g)
chk("C4 count = u32@pkt+0 - 12 -> [0x1D0EA8] -> r2 of memcpy",
    find(seg, 0x728D4).op_str == "r2, r3, #0xc" and find(seg, 0x728E0).op_str == "r2, [r3, #0x20]" and find(seg, 0x72900).op_str == "r2, r3")
chk("C4 memcpy at 0x72904; dst literal @0x729D8 = 0x1D0EAC", plt_name(find(seg, 0x72904).operands[0].imm) == "memcpy" and W(0x729D8) == 0x1D0EAC)
chk("C4 dst 0x1D0EAC..+0x2000 inside .bss", bss[0] <= 0x1D0EAC and 0x1D2EAC <= bss[1])
sc = dis(0x72E30, 0x72E50)
chk("C4 extent: send cb does memset([0x73C60]=0x1D0EAC, 0, 0x2000) -> program's own size 8192",
    W(0x73C60) == 0x1D0EAC and find(sc, 0x72E40).op_str == "r0, [pc, #0xe18]" and find(sc, 0x72E48).op_str == "r2, #0x2000"
    and plt_name(find(sc, 0x72E4C).operands[0].imm) == "memset")
chk("C4 0x1D2EB4 rewritten after the copy (0x72924..0x72934)", find(cb, 0x72934).op_str == "r2, [r3]" and find(cb, 0x7292C).op_str == "r2, #0xe88")
st = dis(0x715F0, 0x7165C)
chk("C4 state[0x1D0E60] reset to 0 only by 0x715F0 (called from PTPIP init 0x73F8C)",
    find(st, 0x71624).op_str == "r3, #0xe60" and find(st, 0x7162C).op_str == "r2, #0" and find(pi, 0x73F8C).operands[0].imm == 0x715F0)

# ---------------- C3: staging copies ----------------
for va in (0x72674, 0x726B8, 0x726FC, 0x72740, 0x72784):
    ok = plt_name(find(cb, va).operands[0].imm) == "memcpy" and find(cb, va - 4).op_str == "r2, [fp, #-0x44]" \
         and find(cb, va - 12).op_str == "r0, [fp, #-8]"
    chk(f"C3 {va:#x}: memcpy([fp-8]=0x1D0E88, pkt, recv_len)", ok)
chk("C3 [fp-8] := 0x1D0E88 (0x72264/0x72268)", find(cb, 0x72264).op_str == "r3, #0xe88" and find(cb, 0x72268).op_str == "r3, #0x1d")
chk("C3 recv len slot [fp-0x44] = callback r1", find(cb, 0x72228).op_str == "r1, [fp, #-0x44]")

# ---------------- C2: init hostname ----------------
chk("C2 rec=alloc(0x3C); memcpy(rec+6, pkt+0x1C, 0x36)",
    find(cb, 0x72344).op_str == "r0, #0x3c" and find(cb, 0x723B0).op_str == "r2, r3, #6" and find(cb, 0x723B8).op_str == "r3, r3, #0x1c"
    and find(cb, 0x723C4).op_str == "r2, #0x36" and plt_name(find(cb, 0x723C8).operands[0].imm) == "memcpy")

# ---------------- C5/C6: PartialData_Process 0x71A74 ----------------
pd = dis(0x71A74, 0x72138)
chk("C5 memcpy(0x1CD5FC, buf, 0x14) and memcpy(0x1CD610, buf+0x14, 0xC)",
    find(pd, 0x71CCC).op_str == "r2, #0x14" and find(pd, 0x71CF0).op_str == "r2, #0xc" and find(pd, 0x71CE4).op_str == "r0, #0xd610")
chk("C6 append dst = [0x1CD5F8]+[0x1CD4F0], count = recv len [fp-0xcc]",
    find(pd, 0x71C58).op_str == "r3, r2, r3" and find(pd, 0x71C64).op_str == "r2, [fp, #-0xcc]" and plt_name(find(pd, 0x71C68).operands[0].imm) == "memcpy")
chk("C6 only pre-append gate: buffer ptr [0x1CD5F8] != 0 (0x71BFC)", find(pd, 0x71BFC).op_str == "r3, #0")
# every compare in the function, operand list; none may involve 0x400040 or a size loaded from memory vs total
cmps = [(i.address, i.op_str) for i in pd if i.mnemonic in CMP]
print("  compares in 0x71A74:", [(hex(a), s) for a, s in cmps])
expect = {0x71B0C: "r3, #0", 0x71BFC: "r3, #0", 0x71C18: "r3, #0", 0x71C98: "r3, #0", 0x71CAC: "r3, #0x20",
          0x71D74: "r3, #0", 0x71EB0: "r3, #0", 0x71F10: "r3, #1", 0x71F34: "r2, r3", 0x71FF8: "r3, #0", 0x720B0: "r3, #1"}
chk("C6 compare set == expected 11 (no compare against the 0x400040 buffer size)", dict(cmps) == expect)
chk("C6 sole reg-reg compare is total vs containerLength-12 (0x71F34, blo)",
    find(pd, 0x71F2C).op_str == "r3, [r3]" and find(pd, 0x71F30).op_str == "r3, r3, #0xc" and find(pd, 0x71F38).mnemonic == "blo")
# writes to total [0x1CD4F0] anywhere in .text
tw = []
allt = dis(txt[0], txt[1])
for k, i in enumerate(allt):
    if i.mnemonic == "movw" and i.op_str.endswith("#0xd4f0"):
        r = i.op_str.split(",")[0]
        j = allt[k + 1]
        if j.mnemonic == "movt" and j.op_str == f"{r}, #0x1c":
            for s in allt[k + 2:k + 6]:
                if s.mnemonic.startswith("str") and s.op_str.endswith(f"[{r}]"):
                    tw.append(s.address); break
                if s.op_str.split(",")[0] == r and not s.mnemonic.startswith("str"):
                    break
chk("C6 total [0x1CD4F0] stored only at 0x71C88 (+=len), 0x71EF0 (-=32), 0x720A0 (=0 on completion)", tw == [0x71C88, 0x71EF0, 0x720A0], [hex(x) for x in tw])
chk("C6 cancel path (totalSize==0, 0x71D7C..0x71E94) returns 1 without touching total", not any(0x71D7C <= a < 0x71E98 for a in tw) and find(pd, 0x71E90).op_str == "r3, #1")
chk("C6 reassembly entered from 0x72508 (state 3) and 0x727DC (opcode 0x9041/0x9042)",
    find(cb, 0x72508).operands[0].imm == 0x71A74 and find(cb, 0x727DC).operands[0].imm == 0x71A74
    and find(cb, 0x725E4).op_str == "r2, #0x9042" and find(cb, 0x725F8).op_str == "#0x727b0")
chk("C6 not-complete -> state 3, return 0 (conn thread loops back to recv)", find(cb, 0x72820).op_str == "r2, #3" and find(cb, 0x72828).op_str == "r3, #0")
chk("C6 conn thread: callback ret 0 -> b 0x84EB0 (recv again)", find(ct, 0x85074).op_str == "#0x84eb0")
chk("C6 buffer [0x1CD5F8] allocated once in PTPIP init (0x7408C/0x74090 -> 0x400040), not per 0x9040",
    find(pi, 0x7408C).op_str == "r0, #0x40" and find(pi, 0x74090).op_str == "r0, #0x40" and find(pi, 0x740B0).op_str == "r2, [r3]")
# 6b: shift runs only on header parse (flag 0x1CD620 == 0 and total > 32)
chk("6b shift memcpy(buf, buf+32, total-32) only under flag==0 && total>32 (0x71C9C, 0x71CB0)",
    find(pd, 0x71C9C).op_str == "#0x71f04" and find(pd, 0x71CB0).op_str == "#0x71f04" and plt_name(find(pd, 0x71EE0).operands[0].imm) == "memcpy")

# ---------------- C8: tunnel copies ----------------
tc = dis(0x710D0, 0x712A0)
g = guards(dis(0x711F8, 0x71240))
chk("C8 0x710D0: only zero tests of len/ptr before memcpy(dst+0x28, ptr, len) @0x7123C",
    g == ["0x71200 cmp r3, #0", "0x71204 beq #0x71240", "0x71210 cmp r3, #0", "0x71214 beq #0x71240"]
    and plt_name(find(tc, 0x7123C).operands[0].imm) == "memcpy", g)
chk("C8 fallback dst = .bss 0x1CD640 memset 0x3000 when shm lookup NULL", find(tc, 0x71198).op_str == "r2, #0x3000")
sm = dis(0x5E47C, 0x5E5C0)
chk("C8 0x5E47C: memset/memcpy SKIPPED when shm == source buffer (0x5E580 cmp; bne 0x5E594)",
    find(sm, 0x5E580).op_str == "r2, r3" and find(sm, 0x5E584).op_str == "#0x5e594" and find(sm, 0x5E590).op_str == "#0x5e5bc")
chk("C8 0x5E47C: copy count = caller r1 (=len+0x28 from 0x71248), no compare to desc+0xC",
    find(sm, 0x5E5B4).op_str == "r2, [fp, #-0x24]" and find(sm, 0x5E48C).op_str == "r1, [fp, #-0x24]"
    and not any(i.mnemonic in CMP for i in sm if 0x5E594 <= i.address < 0x5E5BC))
chk("C8 only range test is channel index <= 7 (0x5E4C0)", find(sm, 0x5E4C0).op_str == "r3, #7")

print("\nOVERALL", ("FAIL: " + ", ".join(fails)) if fails else "PASS (all checks)")
sys.exit(1 if fails else 0)
