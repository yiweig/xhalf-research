    .text
    .arch armv7-a
    .syntax unified
install_start:
    ldr ip, =__DATA_VA__
    str r0, [ip]
    str r1, [ip, #4]
    ldr ip, =__BUF_VA__
    ldr r3, [ip, #16]
    add r3, r3, #1
    str r3, [ip, #16]
    ldr r2, =0x5A5A0001
    cmp r3, r2
    bne exit_tail
    ldr r0, =__DATA_VA__
    mrs r3, cpsr
    str r3, [r0, #8]
    cpsid if
    ldr r0, =__TABLE_VA__
    ldr r2, =0x40E4E908
    ldr r1, =__BUF_VA__
    add r1, r1, #16
    mov r3, #0
vloop:
    cmp r3, #10
    bhs __AFTER_VERIFY__
    ldr ip, [r0], #4
    ldr r1, [ip]
    ldr ip, [r2], #16
    cmp r1, ip
    bne refuse
    add r3, r3, #1
    b vloop
__REPORT_LOOP__
patch_phase:
    ldr r0, =__TABLE_VA__
    ldr r2, =0x40E4E900
    mov r3, #0
ploop:
    cmp r3, #__PATCH_COUNT__
    bhs ici_phase
    ldr ip, [r0], #4
    sub r1, r2, ip
    sub r1, r1, #8
    lsr r1, r1, #2
    orr r1, r1, #0xEA000000
    str r1, [ip]
    mcr p15, 0, ip, c7, c11, 1
    add r2, r2, #16
    add r3, r3, #1
    b ploop
ici_phase:
    mov r2, #0
    mcr p15, 0, r2, c7, c5, 0
    dsb sy
    isb sy
    ldr r0, =0x40E4F14C
    ldr r1, [r0]
    ldr r2, =0x40E4EF10
    cmp r1, r2
    bne refuse
    ldr r1, =0x4005B8C4
    str r1, [r0]
    ldr r1, [r0]
    ldr r2, =0x4005B8C4
    cmp r1, r2
    bne refuse
    ldr r0, =__BUF_VA__
    mov r1, #1
    str r1, [r0, #12]
    b cpsr_restore
refuse:
    ldr r0, =__BUF_VA__
    mov r1, #0xE0
    str r1, [r0, #12]
cpsr_restore:
    ldr r0, =__DATA_VA__
    ldr r1, [r0, #8]
    msr cpsr_c, r1
exit_tail:
    ldr r0, =__DATA_VA__
    ldr r1, [r0, #4]
    ldr r0, [r0]
    ldr pc, =0x4005B8C4
