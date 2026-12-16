/* T-437 read-only full-span verify payload (ARM state).
 * Separated from the slice payload because a per-slice in-payload
 * memcmp does not fit the 472 B span next to the load-bearing
 * gates (measured: +48 B over the slice payload's ceiling-exact
 * budget — see research/patches/T-437-s6a-rebuild.md §2). This
 * round NEVER remaps: zero MCR instructions, zero stores to the
 * L1 table, zero stores to the Linux span. It runs after both
 * slice rounds of a copy, with the descriptor already restored
 * by the slice payloads (PL1 RO reads are legal), and performs
 * the full 451 B memcmp (336 B PLACE + 115 B OUT spare) against
 * the owner PEM blobs, plus the record check OUT+0x34==REQ+8
 * carried over from the two-phase phase-2.
 * REQ (32B) at HDR_VA 0x40E4EAC8: [0]=magic, [4]=PA,
 * [8]=expected stock L1 word, [12]=451. Slice fields are
 * ignored by this payload (the driver writes the verify REQ
 * with [16]=0,[20]=451,[24]=PLACE for transport uniformity).
 * Refusals: E1 = magic/len/low-12/L1-stock pre-check (no read of
 * the span, no write of anything); F0 = record mismatch or
 * memcmp mismatch (no write of anything — there is no remap to
 * restore). Status 1 = memcmp exact + record exact + L1 stock.
 * The memcmp-source semantics are the phase-2 semantics
 * (PLACE 336 B from 0x40E4E900 + OUT spare 115 B from
 * 0x40E4EB40, in that order).
 * Touches r0-r3 + ip + lr (byte scratch; the vehicle returns
 * via the tail `ldr pc`, never via lr). Preserves r4-r11 and
 * sp. Restores r0/r1 and CPSR on exit. No BL. Tail 0x4005B8C4.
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
    ldr r1, [ip, #0x1C]
    ldr r0, [ip, #0x18]
    ldr pc, =0x4005B8C4
