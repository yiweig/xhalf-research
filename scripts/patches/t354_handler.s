    .text
    .arch armv7-a
    .syntax unified
handler_start:
    push {r0-r3, ip, lr}
    mrs r3, cpsr
    push {r3}
    cpsid if
    ldr ip, =0x40E4EB04
    ldr r0, [ip]
    cmp r0, #12
    bhs claim_full
    add r1, r0, #1
    str r1, [ip]
    pop {r3}
    msr cpsr_c, r3
    lsl r1, r0, #4
    add r1, r1, r0, lsl #3
    add r1, r1, ip
    add r1, r1, #12
    ldr r2, [sp, #16]
    orr r2, r0, r2, lsl #8
    str r2, [r1, #0]
    mrrc p15, 0, r2, r3, c14
    ldr ip, [sp, #20]
    ldr lr, [sp, #4]
    add r1, r1, #4
    stmia r1!, {r2, r3, ip, lr}
    ldr r2, =0x40E0F51C
    ldr r2, [r2]
    cmp r2, #0
    ldrhne r3, [r2, #6]
    ldrhne ip, [r2, #0x5E]
    orrne r3, r3, ip, lsl #16
    moveq r3, #0
    str r3, [r1, #0]
    b done_label
claim_full:
    pop {r3}
    msr cpsr_c, r3
done_label:
    pop {r0-r3, ip, lr}
    lsl ip, ip, #4
    add ip, ip, #0x40000000
    add ip, ip, #0x00E40000
    add ip, ip, #0x0000E900
    add ip, ip, #8
    bx ip
