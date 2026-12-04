#!/usr/bin/env python3
"""T-303 step 8: planted controls for the syntax-only normaliser. Every rule has a must-match pair (proves the rule fires)
and at least one near-miss must-differ pair (proves it cannot hide an operand/mnemonic/condition difference).
Exit status 1 on any failure."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from t303_norm import norm
VA = 0x40001000
match = [  # (rule, capstone-style, ghidra-style)
 ("R1", "mov r0, r8", "cpy r0,r8"), ("R2", "ldr r1, [pc, #0x88]", "ldr r1,[0x40001090]"), ("R2", "ldr r1, [pc, #-8]", "ldr r1,[0x40001000]"),
 ("R3", "str r3, [r4]", "str r3,[r4,#0x0]"), ("R4", "mov r0, #16", "mov r0,#0x10"), ("R5", "mov ip, r1", "mov r12,r1"), ("R5", "ldr r2, [sp, #4]", "ldr r2,[r13,#0x4]"),
 ("R6", "addhs r0, r1, r2", "addcs r0,r1,r2"), ("R6", "movlo r0, #1", "movcc r0,#0x1"), ("R6", "stchs p13, c2, [r0, #-4]!", "stccs p13,cr2,[r0,#-0x4]!"),
 ("R7", "lsl r0, r1, #2", "mov r0,r1, lsl #0x2"), ("R7", "lsr r4, r4, r5", "mov r4,r4, lsr r5"), ("R7", "rrx r0, r0", "mov r0,r0, rrx"),
 ("R8", "pop {r4, pc}", "ldmia sp!,{r4,pc}"), ("R8", "push {r4, lr}", "stmdb sp!,{r4,lr}"), ("R9", "svc #0x10", "swi 0x10"),
 ("R10", "adcsmi r2, r1, r7", "adcmis r2,r1,r7"), ("R10", "rsbshs r6, r4, sp, ror #2", "rsbcss r6,r4,sp, ror #0x2"),
 ("R11", "mrc p15, #0, r0, c1, c0, #0", "mrc p15,0x0,r0,cr1,cr0,0x0"), ("R12", "mrs r3, apsr", "mrs r3,cpsr"),
 ("R13", "ldm sp!, {pc}", "ldmia sp!,{pc}"), ("R13", "stm r0, {r1, r2}", "stmia r0,{r1,r2}"), ("R14", "rsbsvc r5, r7, #120, #30", "rsbvcs r5,r7,#0x1e0"),
 ("R15", "vldr d7, [pc, #0x12c]", "vldr.64 d7,[pc,#0x12c]"), ("R16", "vmrs apsr_nzcv, fpscr", "vmrs apsr,fpscr"), ("R16", "mrc2 p14, #2, apsr_nzcv, c11, c11, #2", "mrc2 p14,0x2,pc,cr11,cr11,0x2"),
 ("R17", "pop {lr}", "ldr lr,[sp],#0x4"), ("R17", "push {r4}", "str r4,[sp,#-0x4]!"), ("R18", "subpl r5, pc, #0x50", "adrpl r5,0x40000fb8"),
 ("R19", "msr spsr_fsxc, r0", "msr spsr_cxsf,r0")]
differ = [
 ("R1", "mov r0, r8", "cpy r0,r9"), ("R1", "mov r0, r8", "cpy r1,r8"), ("R2", "ldr r1, [pc, #0x88]", "ldr r1,[0x40001094]"), ("R2", "ldr r1, [pc, #0x88]", "ldr r1,[0x40001088]"),
 ("R2", "ldr r1, [pc, #0x88]!", "ldr r1,[0x40001090]"), ("R3", "str r3, [r4, #4]", "str r3,[r4]"), ("R3", "str r3, [r4, #-0]", "str r3,[r4]"), ("R4", "mov r0, #16", "mov r0,#0x11"),
 ("R4", "mov r0, #-0", "mov r0,#0"), ("R5", "mov ip, r1", "mov r11,r1"), ("R5", "mov sp, r1", "mov r12,r1"), ("R6", "addhs r0, r1, r2", "addlo r0,r1,r2"),
 ("R6", "addcs r0, r1, r2", "addcc r0,r1,r2"), ("R6", "bics r0, r1, r2", "bic r0,r1,r2"), ("R7", "lsl r0, r1, #2", "mov r0,r1, lsr #0x2"), ("R7", "lsl r0, r1, #2", "mov r0,r2, lsl #0x2"),
 ("R7", "rrx r0, r0", "mov r0,r0, ror #1"), ("R8", "pop {r4, pc}", "ldmia r5!,{r4,pc}"), ("R8", "pop {r4, pc}", "ldmia sp,{r4,pc}"), ("R8", "push {r4, lr}", "stmia sp!,{r4,lr}"),
 ("R9", "svc #0x10", "swi 0x11"), ("R9", "svc #0x10", "swine 0x10"), ("R10", "adcsmi r2, r1, r7", "adcmi r2,r1,r7"), ("R10", "adcsmi r2, r1, r7", "adcspl r2,r1,r7"),
 ("R10", "adds r0, r1, r2", "add r0,r1,r2"), ("R11", "mrc p15, #0, r0, c1, c0, #0", "mrc p15,0x0,r0,cr1,cr1,0x0"), ("R12", "mrs r3, apsr", "mrs r3,spsr"), ("R12", "mrs r3, apsr", "mrs r4,cpsr"),
 ("R13", "ldm sp!, {pc}", "ldmdb sp!,{pc}"), ("R13", "stm r0, {r1, r2}", "stmib r0,{r1,r2}"), ("R14", "rsbsvc r5, r7, #120, #30", "rsbvcs r5,r7,#0x1e1"), ("R14", "rsbsvc r5, r7, #120, #30", "rsbvcs r5,r7,#0x78"),
 ("R15", "vldr d7, [pc, #0x12c]", "vstr.64 d7,[pc,#0x12c]"), ("R15", "vldr d7, [r1]", "vldr.64 d8,[r1]"), ("R16", "vmrs apsr_nzcv, fpscr", "vmrs r0,fpscr"), ("R16", "mrc2 p14, #2, apsr_nzcv, c11, c11, #2", "mrc2 p14,0x2,r1,cr11,cr11,0x2"),
 ("R17", "pop {lr}", "ldr r1,[sp],#0x4"), ("R17", "pop {lr}", "ldr lr,[sp],#0x8"), ("R18", "subpl r5, pc, #0x50", "adrpl r5,0x40000fb0"), ("R18", "subspl r5, pc, #0x50", "adrpl r5,0x40000fb8"),
 ("R19", "msr spsr_fsxc, r0", "msr spsr_fsx,r0"), ("R19", "msr cpsr_c, r0", "msr spsr_c,r0"),
 ("any", "add r0, r1, r2", "sub r0,r1,r2"), ("any", "ldr r0, [r1, #4]", "ldr r0,[r1,#8]"), ("any", "bne #0x40000100", "beq 0x40000100"), ("any", "mov r0, r1", "mov r0,r2")]
bad = [("must-match", *p) for p in match if norm(p[1], VA) != norm(p[2], VA)] + [("must-differ", *p) for p in differ if norm(p[1], VA) == norm(p[2], VA)]
print("normaliser controls: %d must-match + %d must-differ, %d failures" % (len(match), len(differ), len(bad)))
for b in bad: print("  FAIL", b, norm(b[2], VA), norm(b[3], VA))
rules = sorted(set(p[0] for p in match)); print("rules with a must-match:", rules, "| rules with a must-differ:", sorted(set(p[0] for p in differ)))
sys.exit(1 if bad else 0)
