/* T-443 Option-1 verify payload (ARM state) — the T-437 read-only
 * verify rebuilt lr-CLEAN (its memcmp loops use `ldrb lr`, which
 * clobbered lr at the tail — Failure X124 extends to this payload).
 *
 * lr discipline (owner requirement 1): lr is saved at entry to
 * OUT+0x2C and restored at the unified exit, so EVERY exit path
 * (counter no-op, each refusal, success) reaches the tail with
 * lr == 0x4005C6F0 intact. The two memcmp loops keep `ldrb lr`;
 * the save/restore covers them. The record contract is UNCHANGED:
 * E1 (magic/len/low-12/L1-stock), F0 (record or memcmp mismatch),
 * 1 (exact memcmp) — so the driver's legs are unchanged in shape.
 *
 * Zero MCR, zero L1 stores, zero span stores — read-only. Never
 * remaps. Tail 0x4005B8C4.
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
    movw r2, #451
    cmp r3, r2
    bne refuse_e
    movw r2, #0xFFF
    and r3, r1, r2
    cmp r3, #0
    beq low12_ok
    movw r2, #0x33E
    cmp r3, r2
    bne refuse_e
low12_ok:
    lsr r2, r1, #20
    lsl r2, r2, #2
    ldr r3, =0x3F004000
    add r3, r3, r2
    str r3, [ip, #0x30]
    ldr r2, [r3]
    ldr r1, [r0, #8]
    cmp r2, r1
    bne refuse_e
    ldr r1, [ip, #0x34]
    ldr r2, [r0, #8]
    cmp r1, r2
    bne refuse_f0
    ldr r1, [r0, #4]
    ldr r2, =0x40E4E900
    movw r3, #336
cmp1:
    ldrb lr, [r1], #1
    ldrb r0, [r2], #1
    cmp lr, r0
    bne refuse_f0
    subs r3, r3, #1
    bne cmp1
    ldr r2, =0x40E4EB40
    movw r3, #115
cmp2:
    ldrb lr, [r1], #1
    ldrb r0, [r2], #1
    cmp lr, r0
    bne refuse_f0
    subs r3, r3, #1
    bne cmp2
    mov r3, #1
    b store_status
refuse_e: mov r3, #0xE1
    b store_status
refuse_f0: mov r3, #0xF0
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
