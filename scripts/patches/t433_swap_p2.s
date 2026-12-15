/* T-433 swap phase-2 (ARM state). Design steps 7-9.
 * Counter guard + CPSR save/mask + live-remap check (L1[slot] must equal
 * the remap word (idx<<20)|0x15406) + 451B memcmp (336B PLACE + 115B OUT
 * spare) + bit-exact restore + maintenance + verify read-back + CPSR
 * restore + tail-call. EVERY refusal AFTER a passed live-check restores
 * first, then refuses (F0 = memcmp fail; F1 = restore-verify fail).
 * A failed live-check refuses WITHOUT any write (nothing to restore).
 * REQ (32B) at HDR_VA 0x40E4EAC8: [0]=magic, [4]=PA, [8]=original L1,
 * [12]=451. OUT 0x40E4EB00: +0x24 status, +0x28 CPSR, +0x30 slot, +0x38 MVA.
 * Touches r0-r3 only (ir OUT, lr used as memcmp scratch; the payload
 * returns via `ldr pc`, never via lr). No BL. Tail 0x4005B8C4.
 */
    .text
    .arch armv7-a
    .syntax unified
read_start:
    ldr ip, =0x40E4EB00
    str r0, [ip, #0x18]
    str r1, [ip, #0x1C]
    ldr r3, [ip, #0x20]
    add r3, r3, #1
    str r3, [ip, #0x20]
    ldr r2, =0x5A5A0001
    cmp r3, r2
    bne exit_tail_nocpsr
    mrs r3, cpsr
    str r3, [ip, #0x28]
    mrs r2, cpsr
    orr r2, r2, #0xC0
    msr cpsr, r2
    ldr r0, =0x40E4EAC8
    ldr r1, [r0]
    ldr r2, =0x53573433
    cmp r1, r2
    bne refuse_e
    ldr r1, [r0, #4]
    ldr r3, [r0, #12]
    movw r2, #451
    cmp r3, r2
    bne refuse_e
    /* slot + MVA */
    ldr r2, [r0, #4]
    lsr r2, r2, #20
    lsl r2, r2, #2
    ldr r3, =0x3F004000
    add r3, r3, r2
    str r3, [ip, #0x30]
    movw r2, #0xFFF
    bic r2, r1, r2
    str r2, [ip, #0x38]
    /* live-remap check: L1[slot] == (idx<<20)|0x15406 */
    ldr r2, [r0, #4]
    lsr r2, r2, #20
    lsl r2, r2, #20
    ldr r1, =0x15406
    orr r2, r2, r1
    ldr r1, [ip, #0x30]
    ldr r1, [r1]
    cmp r2, r1
    bne refuse_e
    /* record-vs-expected (the tautology kill): the payload-recorded
     * original at OUT+0x34 must EQUAL the expected stock descriptor
     * REQ+8; on a mismatch restore the EXPECTED word and refuse F0
     * (a tampered record can never restore itself and report 1). */
    ldr r1, [ip, #0x34]
    ldr r2, [r0, #8]
    cmp r1, r2
    bne do_restore_f0
    /* memcmp 451B (part1 336B PLACE + part2 115B OUT spare) */
    ldr r1, [r0, #4]
    ldr r2, =0x40E4E900
    movw r3, #336
cmp1:
    ldrb r0, [r1], #1
    ldrb lr, [r2]
    add r2, r2, #1
    cmp r0, lr
    bne do_restore_f0
    subs r3, r3, #1
    bne cmp1
    ldr r2, =0x40E4EB40
    movw r3, #115
cmp2:
    ldrb r0, [r1], #1
    ldrb lr, [r2]
    add r2, r2, #1
    cmp r0, lr
    bne do_restore_f0
    subs r3, r3, #1
    bne cmp2
    /* restore (the CONSTANT expected word REQ+8 — never the record,
     * so a tampered record cannot restore itself) + maintenance + verify.
     Success (memcmp exact) and F0 (mismatch) share the body; the verdict
     is carried in [ip+0x3C] (1=verify, 0=refuse-F0). */
    ldr r0, =0x40E4EAC8
    mov r3, #1
    str r3, [ip, #0x3C]
    b do_restore
do_restore_f0:
    /* memcmp mismatch (or record-vs-expected mismatch) with the remap
     * LIVE: restore the CONSTANT first, then refuse (F0). */
    ldr r0, =0x40E4EAC8
    mov r3, #0
    str r3, [ip, #0x3C]
do_restore:
    ldr r1, [ip, #0x30]
    ldr r2, [r0, #8]
    str r2, [r1]
    ldr r2, [ip, #0x38]
    ldr r3, [ip, #0x30]
    mcr p15, 0, r3, c7, c11, 1
    mcr p15, 0, r3, c7, c10, 4
    mcr p15, 0, r2, c8, c7, 1
    mcr p15, 0, r2, c7, c10, 4
    mcr p15, 0, r2, c7, c1, 0
    ldr r3, [ip, #0x3C]
    cmp r3, #0
    bne do_verify
    mov r3, #0xF0
    str r3, [ip, #0x24]
    b exit_tail
do_verify:
    ldr r1, [ip, #0x30]
    ldr r2, [r1]
    ldr r1, [r0, #8]
    cmp r2, r1
    bne refuse_f1
    mov r3, #1
    str r3, [ip, #0x24]
    b exit_tail
refuse_e: mov r3, #0xE1
    str r3, [ip, #0x24]
    b exit_tail
refuse_f1: mov r3, #0xF1
    str r3, [ip, #0x24]
exit_tail:
    ldr r3, [ip, #0x28]
    msr cpsr, r3
    ldr r1, [ip, #0x1C]
    ldr r0, [ip, #0x18]
    ldr pc, =0x4005B8C4
exit_tail_nocpsr:
    ldr r1, [ip, #0x1C]
    ldr r0, [ip, #0x18]
    ldr pc, =0x4005B8C4
