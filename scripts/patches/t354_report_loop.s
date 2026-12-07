rloop:
    ldr r0, =__TABLE_VA__
    ldr r2, =__BUF_VA__
    add r2, r2, #16
    mov r3, #0
rloop_body:
    cmp r3, #10
    bhs rdone
    ldr ip, [r0], #4
    ldr r1, [ip]
    str r1, [r2], #24
    add r3, r3, #1
    b rloop_body
rdone:
