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
    bne exit_tail
    mrs r2, cpsr
    str r2, [ip, #0x38]
    cpsid if
    ldr r0, =__TABLE_VA__
    ldr r1, [r0]
    ldr r2, =0x52475431
    cmp r1, r2
    bne refuse
    ldr r1, [r0, #4]
    cmp r1, #8
    bhs refuse
    ldr r1, [r0, #8]
    cmp r1, #352
    bhi refuse
    ldr r2, =0x3F00404A
    ldr r1, =0x3F004000
    ldr r1, [r1]
    cmp r1, r2
    bne refuse
    ldr r1, =0x3F004000
    add r1, r1, #0x40
    ldr r1, [r1]
    cmp r1, #0x21
    bne refuse
    ldr r0, =__TABLE_VA__
    add r0, r0, #12
    ldr ip, =0x40E4EB40
walk:
    ldr r1, [r0]
    cmp r1, #0
    beq walk_done
    ldr r2, [r0, #4]
    cmp r2, #352
    bhi refuse
    ldr r2, [r0, #4]
    lsr r2, r1, #20
    lsl r2, r2, #2
    ldr r1, =0x3F004000
    add r2, r2, r1
    ldr r2, [r2]
    ldr r1, [r0, #8]
    cmp r2, r1
    bne refuse
    ldr r1, [r0]
    ldr r2, [r0, #4]
    add r3, r1, r2
copy_loop:
    cmp r1, r3
    bhs entry_done
    ldrb r2, [r1], #1
    strb r2, [ip], #1
    b copy_loop
entry_done:
    add r0, r0, #12
    b walk
walk_done:
    ldr r2, =0x40E4EB40
    mov r3, ip
    sub r3, r3, r2
    ldr ip, =0x40E4EB00
    str r3, [ip, #0x28]
    ldr r3, =0x52454144
    str r3, [ip, #0x30]
    mov r3, #1
    str r3, [ip, #0x24]
    b cpsr_restore
refuse:
    mov r3, #0xE0
    ldr ip, =0x40E4EB00
    str r3, [ip, #0x24]
cpsr_restore:
    ldr ip, =0x40E4EB00
    ldr r1, [ip, #0x38]
    msr cpsr_c, r1
exit_tail:
    ldr ip, =0x40E4EB00
    ldr r1, [ip, #0x1C]
    ldr r0, [ip, #0x18]
    ldr pc, =0x4005B8C4
