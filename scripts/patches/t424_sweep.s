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
    ldr r0, =__HDR_VA__
    ldr r1, [r0]
    ldr r2, =0x31505753
    cmp r1, r2
    bne refuse_e1
    ldr r2, [r0, #8]
    ldr r3, =0x200000
    cmp r2, r3
    bne refuse_e2
    ldr r1, [r0, #4]
    lsr r3, r1, #20
    lsl r3, r3, #2
    ldr r2, =0x3F004000
    ldr r2, [r2, r3]
    lsl r3, r3, #18
    ldr r1, =0x1D406
    orr r1, r3, r1
    cmp r2, r1
    bne refuse_e3
    ldr r1, [r0, #4]
    ldr r2, [r0, #8]
    add r2, r1, r2
    str r2, [ip, #0x160]
    mov r2, #0
    str r2, [ip, #0x28]
scan_loop:
    ldr r2, [ip, #0x160]
    cmp r1, r2
    bhs scan_done
    ldrb r2, [r1]
    cmp r2, #0x2D
    beq is_pem
    cmp r2, #0x4D
    beq is_b64
    cmp r2, #0x30
    beq is_der
    add r1, r1, #1
    b scan_loop
is_pem:
    add r2, r0, #12
    mov r3, #26
    b setup_cmp
is_der:
    ldr r2, =__DER_VA__
    mov r3, #24
    b setup_cmp
is_b64:
    ldr r2, =__B64_VA__
    mov r3, #32
setup_cmp:
    str r2, [ip, #0x164]
    str r3, [ip, #0x168]
    mov r3, #1
    str r3, [ip, #0x16C]
    b compare
compare:
    ldr r2, [ip, #0x16C]
    ldr r3, [ip, #0x168]
    cmp r2, r3
    bhs emit_hit
    ldr r3, [ip, #0x164]
    add r3, r3, r2
    ldrb r3, [r3]
    add r2, r1, r2
    ldrb r2, [r2]
    cmp r2, r3
    bne fail_adv
    ldr r2, [ip, #0x16C]
    add r2, r2, #1
    str r2, [ip, #0x16C]
    b compare
fail_adv:
    add r1, r1, #1
    b scan_loop
emit_hit:
    ldr r2, [ip, #0x28]
    cmp r2, #72
    bhs emit_nostore
    lsl r3, r2, #2
    add r3, r3, #0x40
    add r3, r3, ip
    str r1, [r3]
emit_nostore:
    ldr r2, [ip, #0x28]
    add r2, r2, #1
    str r2, [ip, #0x28]
    add r1, r1, #1
    b scan_loop
scan_done:
    ldr r1, [ip, #0x160]
    str r1, [ip, #0x2C]
    ldr r3, =0x52454144
    str r3, [ip, #0x30]
    mov r3, #1
    str r3, [ip, #0x24]
    b exit_tail
refuse_e1:
    mov r3, #0xE1
    b refuse_common
refuse_e2:
    mov r3, #0xE2
    b refuse_common
refuse_e3:
    mov r3, #0xE3
refuse_common:
    str r3, [ip, #0x24]
exit_tail:
    ldr r1, [ip, #0x1C]
    ldr r0, [ip, #0x18]
    ldr pc, =0x4005B8C4
