/* T-457 C1 patch payload (ARM state) — the T-443 S6a slice
 * rebuilt for the 216 B C1 patch (site word + 53-word cave), lr-CLEAN.
 *
 * lr discipline (owner requirement 1): internal lr use is
 * PERMITTED because lr is saved at entry and restored at the
 * unified exit. The hook enters with lr = 0x4005C6F0 (the `blx
 * r3` at 0x4005C6EC); the mandated tail-callee 0x4005B8C4 consumes
 * lr (push {r4,lr} ... pop {r4,pc}), so every exit path must arrive
 * at the tail with lr == 0x4005C6F0 intact. This payload:
 *   - saves lr at entry to OUT+0x2C (a dead scratch word),
 *   - uses lr as byte/slice scratch and as the maintenance helper's
 *     return register (via `bl maint` / `bx lr`, NOT adr),
 *   - restores lr from OUT+0x2C at the unified exit so EVERY path
 *     (counter guard, acting, every refusal) reaches the tail with
 *     lr == 0x4005C6F0.
 * The non-zero sentinel preservation gate (T-442's test, adapted)
 * proves this on every path incl. an lr-clobber mutant.
 *
 * ONE self-contained invocation per bounded slice: remap -> write
 * slice (dst = PA directly — the T-443 `add r1,r1,r2` is replaced
 * by `mov r1,r1`; off is retained for the bounds check and the
 * absolute source) -> PoC clean -> restore descriptor ->
 * maintenance with the real ISB (isb sy, 0xF57FF06F - architectural
 * encoding, NOT the SBZ-violating MCR c7,c5,4) -> verify descriptor. Barrier order
 * per direction (C' T-289 S4.3 / T-290 T290-1, CP15 forms for
 * DCCMVAU/TLBIMVA/DCCIMVAC): STR -> DCCMVAU(c7,c11,1) ->
 * DSB SY -> TLBIMVA(c8,c7,1) -> DSB SY -> ISB SY. After the PoC
 * clean: DSB SY -> ISB SY. No ICIALLUIS (c7,c1,0) anywhere; no
 * SBZ-violating MCR DSB/ISB form (Rt != 15) anywhere.
 * No invocation ends with the section remapped: the restore STR +
 * its maintenance execute on the success path before any status-1
 * store, and the only other exits after a remap are the
 * restore-verify refusal (F1, after the restore STR).
 *
 * REQ (32B) at HDR_VA 0x40E4EAC8:
 *   [0]=magic 0x53573433, [4]=PA, [8]=expected stock L1 word,
 *   [12]=216 (patch-blob total), [16]=slice offset,
 *   [20]=slice length, [24]=slice source VA (driver-computed:
 *        PATCH_VA+off, patch blob at OUT+0x40), [28]=0.
 * OUT 0x40E4EB00: +0x20 counter, +0x24 status, +0x28 CPSR save,
 * +0x2C saved lr (entry), +0x30 L1 slot VA, +0x34 recorded stock
 * L1 word, +0x38 section MVA, +0x3C slice dst scratch (dead after
 * the clean loop).
 * The recorded original at +0x34 is the record the read-only
 * verify payload checks against REQ+8.
 *
 * Pre-write authoritative gates (any mismatch -> E1, NO L1 write):
 * magic, total 216, slice length>0, offset+length<=216,
 * low-12 in {0x76C (site), 0x274 (cave)}, slice straddle within
 * the 1 MiB section, L1[slot]==REQ+8 full word. The section-target
 * pin (PA is exactly the site or the cave) is driver-side
 * (make_req_patch/pre-arm), by the design Appendix C precedent —
 * stated, never silent.
 *
 * Touches r0-r3 + ip (OUT) + lr (saved/restored only). Preserves
 * r4-r11 and sp (never touched). Restores r0/r1/CPSR/lr on exit.
 * No BL except into the local `maint` helper (which `bx lr`
 * returns from; its lr write is internal and restored at exit).
 * Tail 0x4005B8C4.
 */
    .text
    .arch armv7-a
    .syntax unified
read_start:
    ldr ip, =0x40E4EB00
    str lr, [ip, #0x2C]
    str r0, [ip, #0x18]
    str r1, [ip, #0x1C]
    ldr r3, [ip, #0x20]
    add r3, r3, #1
    str r3, [ip, #0x20]
    ldr r2, =0x5A5A0001
    cmp r3, r2
    bne exit_common
    mrs r3, cpsr
    str r3, [ip, #0x28]
    orr r3, r3, #0xC0
    msr cpsr, r3
    ldr r0, =0x40E4EAC8
    ldr r1, [r0]
    ldr r2, =0x53573433
    cmp r1, r2
    bne refuse_e
    ldr r1, [r0, #4]
    ldr r3, [r0, #12]
    movw r2, #216
    cmp r3, r2
    bne refuse_e
    ldr r3, [r0, #20]
    cmp r3, #0
    beq refuse_e
    ldr r2, [r0, #16]
    add r3, r2, r3
    movw r2, #216
    cmp r3, r2
    bhi refuse_e
    mov lr, r3
    movw r2, #0xFFF
    and r3, r1, r2
    movw r2, #0x76C
    cmp r3, r2
    beq low12_ok
    movw r2, #0x274
    cmp r3, r2
    bne refuse_e
low12_ok:
    lsr r2, r1, #20
    lsl r3, r2, #20
    str r3, [ip, #0x38]
    lsl r2, r2, #2
    ldr r3, =0x3F004000
    add r3, r3, r2
    str r3, [ip, #0x30]
    /* slice straddle: PA + (offset+length) <= section_end */
    add r2, r1, lr
    ldr r3, [ip, #0x38]
    add r3, r3, #0x100000
    cmp r2, r3
    bhi refuse_e
    ldr r2, [ip, #0x30]
    ldr r2, [r2]
    ldr r1, [r0, #8]
    cmp r2, r1
    bne refuse_e
    str r2, [ip, #0x34]
    /* remap STR (maint-ready registers: r2=MVA, r3=slot) */
    ldr r3, [ip, #0x30]
    ldr r2, [ip, #0x38]
    ldr r1, =0x15406
    orr r1, r2, r1
    str r1, [r3]
    bl maint
after_maint1:
    ldr r1, [r0, #4]
    ldr r2, [r0, #16]
    mov r1, r1
    ldr r2, [r0, #24]
    ldr r3, [r0, #20]
    str r1, [ip, #0x3C]
write_loop:
    ldrb lr, [r2], #1
    strb lr, [r1], #1
    subs r3, r3, #1
    bne write_loop
    /* PoC clean: lines [dst&~63, dst+len) — r1=end, dst in OUT+0x3C */
    mov r3, r1
    ldr r1, [ip, #0x3C]
    bic r1, r1, #63
clean_loop:
    mcr p15, 0, r1, c7, c14, 1
    add r1, r1, #64
    cmp r1, r3
    blo clean_loop
    dsb sy
    isb sy
    /* restore STR (constant stock word REQ+8), maint-ready regs */
    ldr r3, [ip, #0x30]
    ldr r2, [ip, #0x38]
    ldr r1, [r0, #8]
    str r1, [r3]
    bl maint
after_maint2:
    ldr r2, [r3]
    ldr r1, [r0, #8]
    cmp r2, r1
    bne refuse_f1
    mov r3, #1
    b store_status
maint:
    mcr p15, 0, r3, c7, c11, 1
    dsb sy
    mcr p15, 0, r2, c8, c7, 1
    dsb sy
    isb sy
    bx lr
refuse_e: mov r3, #0xE1
    b store_status
refuse_f1: mov r3, #0xF1
store_status:
    str r3, [ip, #0x24]
exit_tail:
    ldr r3, [ip, #0x28]
    msr cpsr, r3
exit_common:
    ldr lr, [ip, #0x2C]
    ldr r1, [ip, #0x1C]
    ldr r0, [ip, #0x18]
    ldr pc, =0x4005B8C4
