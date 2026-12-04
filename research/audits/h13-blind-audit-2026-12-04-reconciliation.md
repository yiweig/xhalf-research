# T-304 reconciliation (NON-BLIND) — the sealed blind H13 audit vs T-297, T-302 and F104/F105

> **CORRECTION NOTE (dated 2026-12-04, owner-approved; the body below is NOT rewritten).**
> In the C4 row, "`0x4000F9A4` is a RawCBoot record checksum mismatch that sets the error flag `fp = 1` and continues" is wrong in effect. The flag is tested at `0x4000FA18/1C` (`cmp fp,#0; bne 0x4000FB14`), and the routine prints "%s read error" and returns 1. T-309 traced all 992 mismatch paths to that return, with no task created (T-308 `9996f3f`, T-309 `9295561`; lead re-decode). The sealed blind report `h13-blind-audit-2026-12-04.md` is not modified.


**Label: NON-BLIND.** This record was written by the research lead *after* the auditor's report was sealed and committed (`e8fc93a`; report SHA-256 `f24d0269…b886`). The sealed report is not modified.

**Outcome in one line.** Five of the six cards reconcile: they agree with the prior record, or refine its wording. **C3b is a genuine contradiction.** The lead reproduced it independently from the bytes, so it is upheld against T-297's validation, T-302, F104 and F105.

## The C3b contradiction

### What the prior record says

- **T-297 validation** (`research/validation/T-297.md`, lines 106–121): "When `*[0x100040B9] == 0` the buffer therefore remains `"D:\firmware.brn"` — a `.brn` name that routes to the **persistent** card ISP at `0x40001048`, never to the volatile branch … the default name can never be volatile automatically."
- **T-302 §1.4 and F105**: the card path compares the extension and sends `.brn` to the card ISP.
- **F104**: "no strap filename … the default name `D:\firmware.brn`, the `.brn` class".
- **AGENTS.md, the standing `.brn` rule**: "the first stage's card path defaults to `D:\firmware.brn`, and a `.brn` file is routed to the card ISP."

### What the bytes say

The lead's own Capstone 5.0.7 decode, from the UPD slice (SHA-256 `4bdcdb06…8976`, VA 0x40000000), with the buffer at `sp+0x18`:

```
40000d14  ldr r1,=0x4008F105 ("D:\firmware.brn"); bl 0x400881B4   ; buf[0..15] = default name
40000f0c  ldr r3,=0x100040B9 ; ldr r0,=0x100040C1
40000f14  ldrb r1,[r3]
40000f18  ldr r4,=0xEFFFBF47 ; add r4,r3,r4          ; r4 = r3 - 0x100040B9 = i (bytes copied so far)
40000f1c  cmp r1,#0 ; beq 0x40000F50                   ; NUL strap byte -> stop
          ... strb r1 -> buf[3+i]; loop to 8 bytes -> r4 = 8
40000f50  cmp r4,#0 ; beq 0x40000FDC                   ; i == 0: skip the '.'/extension build
40000fdc  printf("card file %s"); bl 0x40041728 (exists?) ; r4 is callee-saved across both calls
40001004  add r3,sp,#0x28 ; add r4,r3,r4               ; r4 = &buf[0x10 + i]
4000100c  ldrb r3,[r4,#-0xd] ; cmp #'.'                ; tests buf[3+i]
40001018..34  'b','r','n' at buf[4+i..6+i]
4000103c  bl 0x40009CA0 ; 40001048 bl 0x4000FC70       ; CARD ISP (only if all four match)
4000107c  mov r1,#0 ; add r0,sp,#0x18 ; bl 0x4000F270  ; otherwise: the generic boot loader ("FW boot error %x")
```

- **Blank strap name** (`*[0x100040B9] == 0`): `i = 0`. The compare reads `buf[3..6] = "firm"`, which is not `".brn"`. The default `D:\firmware.brn` therefore goes to **`0x4000F270`**, the generic boot loader. That is the same routine that boots `:DEF_FW2` and the RawCBoot records, and it ends in the "boot" task. **It does not go to the card ISP.**
- **Full 8-byte strap name** (`i = 8`): the `'.'` is written at `buf[11]` and the test reads `buf[11..14]`. The test is coherent, and `.brn` reaches the ISP.
- **Shorter non-empty name** (`1 ≤ i ≤ 7`): the `'.'` is written at `buf[3+i]` and tested there. This is also coherent.

The only broken case is the one that matters on this unit. T-300 measured the strap name live (S65) as **all NUL** (`0x100040B9..C3`).

**Why the prior work missed it.** T-297's validation traced the buffer contents correctly. It assumed that the four compares test the fixed `buffer+11`, the position used when the strap name is present. In fact the compare base is `r4`-relative (`add r4,r3,r4` at `0x40001008`), and T-302 inherited that reading. The blind auditor modelled the index explicitly (`t304_name_model.py`).

### Consequences (proposed; owner decisions)

1. **H13 / F105.** On this camera, with the live strap values, a card file at the default name does **not** reach the card ISP. The "`.brn` card ISP as the designed cold-recovery path" remains true *as a mechanism*: the ISP routine, its accepted format, and its no-first-stage-write property all stand (C4, C5-A and C6 pass). But the automatic route into it requires a non-empty strap name. The ISP is also reachable through the monitor shell's `isp` command (`0x40009E64 → 0x4000FC70`, per the auditor), which needs the UART. **Proposed:** regrade the H13 recovery conclusion from CONFIRMED (designed recovery, reachable) to "mechanism CONFIRMED; automatic card entry on this unit CONTRADICTED; recovery reachability UNKNOWN pending what `0x4000F270` does with a card file". F105's description needs the correction appended. Its other legs (B2 format, B3 writes, B4 container identity) are unaffected.
2. **F104 / H12 relevance.** T-297's validated statement "the default name can never be volatile automatically" is **false** for a blank strap name. When the card path is reached, the default-name file is handed to the volatile boot loader `0x4000F270`. F104's "exactly one automatic volatile APP-independent route … at a strap-supplied card name" therefore needs re-scoping: the route also exists **at the default name** with a blank strap. **Not established:** whether `0x4000F270` accepts a file in any format we can produce. The auditor did not test it, and neither did the lead.
3. **The standing `.brn` rule (AGENTS.md).** The rule itself remains prudent, arguably more so. On this unit a `firmware.brn` reached by the card path would be **booted** by `0x4000F270`, with unknown effects. With a non-empty strap name it would be **flashed** by the ISP. The rule's *mechanism sentence* is wrong for the blank-strap case. **Proposed wording** (owner to approve; AGENTS.md is not edited here): "…the card path defaults to `D:\firmware.brn`. With a blank strap name (this unit, T-300), that file is handed to the generic boot loader `0x4000F270` (volatile boot, effects UNKNOWN). With a strap-supplied name and a `.brn` extension, it is routed to the card ISP (`0x40001048 → 0x4000FC70 → 0x400172AC`), which writes flash. Either is unacceptable…"
4. **The feasibility map** (§1, §3 #1–#6, §5 `.brn` row) inherits the error. It is a dated checkpoint and is not edited. The next checkpoint must carry the correction.

## The other cards

| Card | Sealed verdict | Prior record | Reconciliation |
|---|---|---|---|
| C1 | PASS (scoped) | T-302 B1 / F105 #3 | **Agrees.** The auditor's caveats are consistent with the prior record. (a) The commit point: after `0x4000F270` creates the "boot" task (`0x4000FBAC`) and waits on `bootSem`, nothing falls back. This is the same as T-302's stated exception ("a crash inside the running APP has no fall-through"), now located at the handoff. (b) The early exit at `0x400009D8` (`[0x10001300] == 0` skips both arms). Its cold-boot value is unknown (the live `0x12345678` is an APP-time reading, per F104 and Failure F104), so the caveat should be carried into F105's scope. |
| C2 | PASS (scoped, wording corrected) | F104 #1 / T-302 B1: "a failed NAND reserved-header **validation** suppresses the automatic boot" | **Agrees.** The card's word "read" was imprecise. The auditor found that the gate is device-detect plus header validation (`0xBEEF`, `+0x40 == 0x32`, block count), and that the raw read's return value is ignored. The prior wording ("validation") was already correct. |
| C3a | PASS | T-297 | **Agrees.** |
| C3b | FAIL as stated | T-297 validation, T-302, F104, F105, AGENTS.md | **Contradiction upheld (lead-reproduced); see above.** |
| C4 | PASS (necessary, not sufficient) | T-302 B2 / V2 / F105 #4 | **Agrees.** Refinements to carry into F105: HDR1 must be the SUNP variant (no ICAT alternative); HDR2 and HDR3 are checked only when their offsets are non-zero; and `hdr[0x10] ≤ file size`. The two sites the auditor calls non-fatal are different sites from T-297's fatal arms, so there is no contradiction. The lead checked both: `0x4000F9A4` is a RawCBoot record checksum mismatch that sets the error flag `fp = 1` and continues; `0x4000FB60` is a late driver op `0xA` at `+0x800`, print-only. |
| C5 | Reading A PASS (the four containers); reading B INCONCLUSIVE | T-302 B3 / V5–V6 / F105 #5: "no write is sourced from the loader region" | **Agrees.** The prior claim is reading A. T-302 already graded the device-side destination (reading B) UNKNOWN ("the rawC TARGET overlap is device-side UNKNOWN"). New note: the source offsets come from the file header, so the property belongs to these four containers, not to the routine itself. |
| C6 | PASS | T-302 B4 / F105 | **Agrees.** New detail: 1.20, 1.30 and 2.00 each carry `0x500` bytes after `hdr[0x10]` that the checksum does not cover. |

## Limits of this reconciliation

- The lead's check of C3b is a byte-level decode of `[0x40000D0C, 0x400010D0)` plus the AAPCS callee-saved argument for `r4` across the two intervening calls. It reproduces the auditor's result. It is not a third fully independent implementation; the auditor's model script is the second.
- What `0x4000F270` does with a file named `D:\firmware.brn`, in container format or any other, was tested by neither party. That is the single best next experiment (static, no device).
- **Blind-boundary note.** The auditor had instruction-only read limits (the Claude Code port cannot path-scope Read or Bash) in a shared worktree. The lead held its own interpretive files out of `research/audits/` until the report was sealed. The auditor's sealed report reproduces its own load address and decodes from raw bytes and cites no prior-report content.
