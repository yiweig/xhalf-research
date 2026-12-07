    .text
    .arch armv7-a
    .syntax unified
handler_start:
    push {r0-r3, ip, lr}
    cmp ip, #11
    bne log_label
    ldr r3, [sp, #8]
    cmp r3, #0x40000000
    bcc done_label
    ldr ip, =0x40E38400
    cmp r3, ip
    bhs done_label
    mov r0, r3
    mov r1, #80
scan_loop:
    ldrb r3, [r0], #1
    cmp r3, #0
    beq done_label
    cmp r3, #0x46
    bne scan_next
    ldrb r3, [r0]
    cmp r3, #0x53
    beq fsim_chk
    cmp r3, #0x49
    bne scan_next
    ldrb r3, [r0, #1]
    cmp r3, #0x4C
    bne scan_next
    ldrb r3, [r0, #2]
    cmp r3, #0x4D
    beq log_label
    b scan_next
fsim_chk:
    ldrb r3, [r0, #1]
    cmp r3, #0x49
    bne scan_next
    ldrb r3, [r0, #2]
    cmp r3, #0x4D
    beq log_label
scan_next:
    subs r1, r1, #1
    bne scan_loop
    b done_label
log_label:
    ldr ip, =0x40E4EB04
claim_loop:
    ldrex r3, [ip]
    cmp r3, #12
    bhs done_label
    add r0, r3, #1
    strex r1, r0, [ip]
    cmp r1, #0
    bne claim_loop
    lsl r0, r3, #4
    add r0, r0, r3, lsl #3
    add r0, r0, ip
    add r0, r0, #12
    ldr r1, [sp, #16]
    orr r3, r3, r1, lsl #8
    str r3, [r0, #0]
    ldmia sp, {r1, r2, r3, ip}
    ldr lr, [sp, #16]
    cmp lr, #11
    moveq r2, r3
    mov ip, r2
    mrrc p15, 0, r1, r2, c14
    ldr r3, [sp, #20]
    add r0, r0, #4
    stmia r0!, {r1, r2, r3, ip}
    ldr r1, =0x40E0F51C
    ldr r1, [r1]
    cmp r1, #0
    ldrhne r2, [r1, #6]
    ldrhne r3, [r1, #0x5E]
    orrne r2, r2, r3, lsl #16
    moveq r2, #0
    str r2, [r0, #0]
done_label:
    pop {r0-r3, ip, lr}
    lsl ip, ip, #4
    add ip, ip, #0x40000000
    add ip, ip, #0x00E40000
    add ip, ip, #0x0000E900
    add ip, ip, #8
    bx ip
