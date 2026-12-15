# T-428b — Writer census of the WiFi-OTA registered-candidate path buffer (`0x413DA534`)

**Task:** T-428b — T-430 package's Tier-0 filler (the T-428 validation's named best-remaining-check; folds into the record under T-428's residual, and T-430 §9 R1). **Role:** `disassembly-analyst`. **Date:** 2026-12-15. **Mode:** offline, read-only, static, Tier 0. No firmware execution, no new extraction, no build, no camera/USB/flash work, no Linear writes. No firmware bytes are committed.

**Question:** enumerate every writer of the ThreadX APP buffer at `0x413DA534` (`state 0x413DA514 + 0x20`, `0x28` B), the registered candidate path returned by getter `0x40579E08` and delivered to the OTA verify chain (`0x404869CC` → `0x40486B24` → `0x40583FC0` → `0x404CA1DC`). The concern it closes: can any path deliver a non-candidate source (specifically the installed firmware or a non-`H:`/`D:` path) to the OTA verify chain?

## 0. Verdict

**PASS — writer-side bound sound; no bound-breaking writer found.**

- **There is exactly one writer of `0x413DA534`:** the `memset(0x413DA534,0,0x28)` + `memcpy(0x413DA534, formatted, strlen)` pair (W1/W2) inside the **vendor opcode `0x9040`** case (`0x4057E9E0`) of `Customer_Opration_Handle` (`0x4057AE4C`).
- **Every value W2 writes has a guaranteed 3-byte `H:\` prefix.** The source is `snprintf(sp+0x1d0, 0x28, "H:\\%s", converted_name)`, with the format string hard-coded at `0x40BDA6DF`; the buffer is zeroed first and the last byte forced to NUL on truncation. The host-supplied name is UTF-16LE low bytes capped at `0x28` characters (`W6`) — it is **prefix-fixed `H:\`**, not arbitrary. No writer stores the installed-firmware path or a non-`H:/D:`-prefixed path.
- **No other writer exists** in the whole APP slice: i) the literal `0x413DA534` occurs exactly once, as the getter's pool word; the getter's only direct callers are a log and the verify pass-through; ii) a whole-slice alias sweep over all **178** `LDR`-literal uses of the state base `0x413DA514` finds **zero** direct stores into `[0x413DA534,0x413DA55C)` and exactly two calls whose destination argument is the buffer (W1/W2); one-level callee traces from every state-derived argument write no buffer bytes; iii) no MOVW/MOVT pair or Thumb-2 MOVW materialises either address.
- **Not a buffer writer, but named scope fact:** the shell-only `wifi_fw_update` command (`0x40682F9C`) passes `[r4+8]` (shell-supplied argv-like string) **directly** to `FUN_404869CC`, bypassing `0x413DA534` (`S1–S3`). It does not break the prefix-gate bound: `Start` maps `H:`/`D:` and leaves any other prefix empty → `fopen` fails (T-428 V2, carried). It is a second argument source into the verify chain, not a writer of the buffer.
- **Qualification on the bound's wording (not a writer break):** W2 does not filter `..` or `/` inside the host-supplied name (T-409 already noted no path/extension filter), so the mechanical invariant the writer proves is **`H:\` prefix + NUL termination + `<= 0x28` bytes**, not "resolves inside `/media/diskh/`". Whether an `H:`-prefixed value containing `../` can traverse in the Linux `snprintf("/media/diskh/%s", path+3)` + `fopen` is a Linux-side path-resolution question, not assessed here (see §5 blind spots).
- Trigger reachability for the `0x9040` writer is **PROVISIONAL/UNKNOWN at runtime** (transport/callback-instance link carried from T-141/T-142); the code path itself and the sole-writer/pre-postfix facts are CONFIRMED.

**Relation to T-430 residual §9 (R1):** the writer-side question R1 left "NOT PROBED" is now **PROBED and CONFIRMED (bounded)**: the sole writer is the `0x9040` handler and it always writes an `H:\`-prefixed candidate string. R1's bound stands on the writer side; the carried Linux-side prefix-gate/SD-root bound (T-428 V2) and the shell-path caveat are unchanged.

## 1. Provenance, script and method

| Input | Provenance |
|---|---|
| APP slice `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B; SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`; `xhalf.load_slice("app")` hash/size-verified before decode |
| Task script (new) | `scripts/disassembly/t428b_413da534_writers.py` — SHA-256 `39a52e64471c83bd5b8864ea157404af5668420644700a9b3b79fe3b2d86a151`; **43/43 PASS**, exit 0; `--self-test` **7/7 byte mutants caught**, exit 0; both deterministic (two runs byte-identical) |
| Reference harness | `tests/t428-verify.py` (SHA-256 `d32986305de4ae0c517a8960a20bfdb5b25cba139a7375355e334dee27af8921`) read for method only (any-cond/BLX-imm-aware scans); not modified or re-run as a dependency |

VA convention inherited: `VA = 0x40000000 + file_offset` (**PROVISIONAL**; physical load address UNKNOWN). All ranges end-exclusive `[start,end)`.

```sh
.venv/bin/python3 scripts/disassembly/t428b_413da534_writers.py              # 43/43 PASS, exit 0
.venv/bin/python3 scripts/disassembly/t428b_413da534_writers.py --self-test  # 7/7 mutants caught, exit 0
```

**Tool split.** `scripts/analysis/locate.py` was queried over the verified slice (`refs 0x413DA534`, `refs 0x413DA514`, `func`/`callers` on `0x40579E08`, `0x404869CC`, `0x404DE174`, `0x4057AE4C`, `0x4057E9E0`, `0x40680E4C`, `0x404DB500`; `locate wifi_fw_update`, `locate FW_TEMP`, `locate WIFI_APCMD_FW_UPDATE`). Notable index limits observed: `locate.py callers 0x40579E08` reports 1 caller record (`FUN_404DB500`) because both call sites live inside that record/driver; the index covers 38.5% of bytes with direct BL/BLX(imm) edges only. The script therefore uses **own raw A32 decoders** for every address/literal/branch claim (aligned + unaligned word search, LDR-literal pool resolution, ARM MOVW/MOVT pairs any cond, Thumb-2 MOVW halfword scan, any-cond B/BL/BLX(imm) incl. `cond=0xF`) and a **capstone-detail linear constant trace** as a candidate finder for indirect/computed stores (callee-saved registers kept across BL per AAPCS, caller-saved clobbered, MOV/MOVW/MOVT/ADD/SUB constant propagation, PC-relative LDR pools, SP-relative spill/reload). Critical instruction words are asserted raw in the script; capstone is not the authority for the word-level claims.

## 2. Buffer identity and its consumers (executed-code basis)

| Fact | Evidence (VA words) |
|---|---|
| `state = 0x413DA514` (PTP-IP interface state); name buffer `state+0x20 = 0x413DA534`, `0x28` B `[0x413DA534, 0x413DA55C)` | `0x4057AE50 ldr r5,=0x413DA514` (pool `0x4057BD30`); `0x4057ECE0 mov r2,#0x28`, `0x4057ECE4 add r0,r5,#0x20`, `0x4057ECEC bl memset`; `0x4057ED00 add r0,r5,#0x20` |
| Getter `0x40579E08` returns `0x413DA534` | `0x40579E08 E59F0000` (`ldr r0,[pc]`), pool `0x40579E10 = 0x413DA534`; `0x40579E0C E12FFF1E` (`bx lr`). Whole-slice raw word census: `0x413DA534` occurs **once** (aligned, the getter pool); **zero** unaligned occurrences |
| Getter direct callers = exactly two (any-cond BL/BLX-imm aware) | `0x404DE174 BL`, `0x404DE194 BL` (`cond=14`); no other direct branch, no `cond=0xF` BLX-imm site; no data-word/movw holder of `0x40579E08` |
| Site A = log only | `0x404DE174 bl getter`; `0x404DE178 mov r1,r0`; `0x404DE17C ldr r0,=0x40BBB662` (`MSG_UI_WIFI_APCMD_FW_UPDATE_START [%s]`); `0x404DE180 bl printf` (no store through `r0`) |
| Site B = OTA verify request | `0x404DE194 bl getter`; `0x404DE198 bl FUN_404869CC` |
| `FUN_404869CC` is a pass-through/reader | `0x404869D8 mov r6,r0`; `0x40486B20 mov r0,r6` / `0x40486B24 bl 0x40583FC0`; `0x40486B80 mov r0,r6` / `0x40486B8C bl 0x40485F08` (version gate); `0x40486BD8 mov r0,r6` / `0x40486BE0 bl 0x40485D00` (worker); no store with base `r6`; callers exactly `0x404DE198` (UI `0xFC000115`) and `0x40682F9C` (shell `wifi_fw_update`) |
| Verify wrapper and Start | `0x40583FF4 mov r0,r4`; `0x40583FF8 bl 0x404CA1DC` (sole direct caller of Start); Start copies the name into the **different** `FWVerifySetting` struct field `0x413CA050+0x56` (=`0x413CA0A6`) via `0x404CA208 add r0,r4,#0x56` / `0x404CA200 mov r1,#0` / `0x404CA204 mov r2,#0x80` / `0x404CA21C ldr r2` (pool `0x404CA2B0` = `0x40BD1E60` `"%s"`) / `0x404CA220 bl snprintf`, then posts `0xF901` (`0x404CA280 movw r0,#0xF901`). This is a downstream copy, not a write to `0x413DA534` |
| Literal/address alternatives absent | `37` aligned pool words equal `0x413DA514`, all consumed by `178` LDR-literal sites; no unaligned occurrence; no ARM MOVW/MOVT pair to `0x413DA514` or `0x413DA534`; no Thumb-2 MOVW halfword pair for `0xA514`/`0xA534`; one unpaired `0xA514` decode at `0x40DBCB70` lies in a non-code data blob, not a paired address |

**Clarification of the T-428 validation's "+0x56" phrasing.** `0x413DA534` is the ThreadX PTP-IP-state name buffer (`state 0x413DA514 + 0x20`). `+0x56` is `FWVerifySetting` (`0x413CA050`) + `0x56`, written by `Start` `0x404CA208..0x404CA220` from its argument; it is not an alias of `0x413DA534` and not a writer of it.

## 3. Writer table — every candidate writer, graded

Grade convention: **CONFIRMED** = executed-code evidence (store site + value source + trigger) established; **REFUTED** = evidence shows it is not a write to the buffer (scope in BASIS); **UNKNOWN** = insufficient evidence.

| ID | Writer site / instruction | Value written | Trigger (path from code) | Grade | BASIS |
|---|---|---|---|---|---|
| **W1** | `0x4057ECEC bl 0x4000CDF0` (`memset`); dest `r0=0x413DA534` via `0x4057ECE4 add r0,r5,#0x20` with `r5=STATE` from `0x4057ECBC ldr r5,=pool 0x4057EE40` = `0x413DA514`; `r1=0` (`0x4057ECDC`); `r2=0x28` (`0x4057ECE0`) | 0x28 zero bytes | vendor opcode `0x9040` case `0x4057E9E0` inside `Customer_Opration_Handle 0x4057AE4C`; dispatcher `0x4057AE88 movw r3,#0x902b` + `0x4057AE94 add r3,#0x15` = `0x9040`, `cmp`/`bne`, `0x4057AEA0 b 0x4057E9E0`; sole direct caller `0x40582A04` inside `Hce_PTP_RecvPacket_Process 0x405802A0`; packet→caller chain T-141/T-142 L3–L8 (callback instance L5 PROVISIONAL; live transport UNKNOWN) | **CONFIRMED** (mechanism); trigger runtime **PROVISIONAL/UNKNOWN** | Raw words asserted (`W1-dispatch-9040`, `W2`, `W8`, `W9`); alias trace resolves `r5=STATE` and call `arg0=BUF` (`C3`, `C5`); case has no direct verify call (`W4`) |
| **W2** | `0x4057ED04 bl 0x40008B8C` (`memcpy`); dest `r0=0x413DA534` via `0x4057ED00 add r0,r5,#0x20`; src `r1=sp+0x1d0` (`0x4057ECF8`); len `r2=strlen(sp+0x1d0)` (`0x4057ECF4 bl 0x40008CAC`, `0x4057ECFC mov r2,r0`) | `"H:\<name>"` (NUL-terminated; `<= 0x27` bytes copied after zeroing). Source = `snprintf(sp+0x1d0, 0x28, "H:\\%s" @0x40BDA6DF, sp+0x148)` at `0x4057EC5C..0x4057EC68`; `sp+0x148` = low bytes of request `sb+0x59` UTF-16LE string, count `sb[0x58]`, capped `0x28` (`0x4057EAC4`, `0x4057EB1C/20`, loop `0x4057EB48..0x4057EB6C`); both stack buffers pre-zeroed (`0x4057E9E4..0x4057E9FC`), last-byte NUL guard on truncation (`0x4057EC7C`/`0x4057ECA0`) | same `0x9040` path; request shape gate `sb[0xc]==0 && sb[0x10]==0` (`0x4057EB08..0x4057EB24`) | **CONFIRMED** (mechanism + `H:\` prefix guarantee); trigger runtime **PROVISIONAL/UNKNOWN** | Raw words `W5–W11`; format bytes `b"H:\\%s\0"` at `0x40BDA6DF`; `memcpy` arg0=BUF in alias trace (`C3`); snprintf cap/prezero/NUL guard explain every byte |
| **C-R4** | Byte/word stores through `r4` inside the same case (`0x4057EBA0..0x4057EBC8` `strb r3,[r4,#0x20..0x24]` etc.; `0x4057ED0C..0x4057ED4C`) | PTP response-header fields (0xc, 3, 1, 0x20, zeros) | same function; not the name buffer | **REFUTED** as buffer writes | `0x4057AE68 ldr r4,[r2]`: `r4` is the response/reply pointer supplied by the caller (`Hce_PTP_RecvPacket_Process` passes `r2=r8=sp+0x84` reply/header local; same header-byte pattern written at `0x405829BC..` through caller's `r4`). State base is separately `r5=0x413DA514` (`0x4057AE50`/`0x4057ECBC`). Even if `r4` aliased, these stores precede W1's 0x28 zero + W2 copy on the success path |
| **C-ECHO** | `0x40579D1C bl 0x40008B8C` (`memcpy`); `r4=STATE` (`0x40579D08`, pool `0x40579D30`); `str r5,[r1],#4` zero reply word, `mov r0,r1` reply+4, `0x40579D14 mov r2,#0x25`, `0x40579D18 add r1,r4,#0x23` = `STATE+0x23` (inside buffer), `bl memcpy` | copies **from** `0x413DA537` (name after `H:\`) 0x25 bytes **to** reply+4; also resets `state+0x48/0x4c/0x4d` | `0x40579D00` reply builder (T-141/T-142 L9) | **REFUTED** as writer | Register roles (`r1` is source, `r0=reply+4` destination); raw words asserted `C7`; alias trace sees `arg1=BUF+3` but not `arg0` in buffer (`C4`) |
| **C-STATE0** | `0x40672884 strb r2,[r3]` with `r3=0x413DA514` (pool `0x40672938`) | one byte at `state+0` | `Hce/hce_Command.c` path (T-141/T-142 carried) | **REFUTED** as buffer writer | Address `0x413DA514` is outside `[0x413DA534,0x413DA55C)`; alias sweep sees no state-literal use in that function writing buffer |
| **C-OTHER-STATE** | All other stores/calls reached from the 178 state-literal uses (e.g. `memset/memcpy/snprintf` destinations `0x413DA598`, `0x413DA6B5`, `0x413DA61C`, `0x413DA735..0x413DA83C`, `state+0x4c..` etc.) | fields elsewhere in the state/other structs; dest intervals never overlap `[0x413DA534,0x413DA55C)` except W1/W2 | various PTP-IP/UI cases | **REFUTED** as buffer writers | Script `C2` (0 direct stores in buffer), `C3` (r0-buffer calls exactly W1/W2), `C5` (only W1's tracked destination interval overlaps), `C6` (one-level callee traces from every state-derived arg: zero buffer stores/forwarded buffer calls beyond W1/W2 primitives) |
| **S-SHELL** | `0x40682F9C bl 0x404869CC` in shell handler `0x40680E4C`; `r4=r1` (`0x40680E58`); `0x40682F84 ldr r0,[r4,#4]`; `0x40682F88 ldr r1,=pool 0x40682208 → 0x40CE735D "wifi_fw_update"`; `0x40682F8C bl strcmp`; `0x40682F98 ldr r0,[r4,#8]`; `0x40682F9C bl FUN_404869CC` | shell-supplied argument `[r4+8]` (arbitrary shell string) — **passed directly to the verify chain, not written to `0x413DA534`** | shell command `wifi_fw_update` (shell-only per T-213; shell argv source; live reachability UNKNOWN) | **CONFIRMED** as a non-buffer argument source; **REFUTED** as buffer writer | Raw words `S1`, `S2`; shell handler contains no state literal use (`S3`) and no store to buffer; `FUN_404869CC` passes r0 through to `0x40583FC0`/`Start`; non-`H:/D:` value leaves Start's mapped path empty → `fopen` fails (T-428 V2 carried) |
| **W-INDIRECT** | any writer reached by computed/indirect transfer (`blx reg`, runtime function pointer, computed address) | — | — | **UNKNOWN** | No static literal/pair source for `0x413DA534` beyond the getter pool and no state-base literal beyond the 37 enumerated pool words; the 178-site trace is linear/over-approximate, not CFG-exact. A runtime-computed writer with no literal origin would be missed — see §5 |

### Trigger path of W1/W2 (what selects `0x9040`)

- Dispatcher: `Customer_Opration_Handle 0x4057AE4C`, `0x4057AE88 movw r3,#0x902b`; `0x4057AE94 add r3,r3,#0x15` → `0x9040`; `0x4057AE98 cmp r0,r3`; `0x4057AE9C bne default`; `0x4057AEA0 b 0x4057E9E0`. Sole direct caller (any-cond BL/BLX-imm aware): `0x40582A04` inside `Hce_PTP_RecvPacket_Process 0x405802A0`.
- Upstream per validated T-141/T-142 (carried, not re-derived here): host PTP-IP packet → `AbilityWiFi` forward → ThreadX channel-1 handler `0x4061898C` → callback `[0x413E9C34] == 0x405802A0` (`0x406192C8` setter; constant `0x405B9330–3C`; **INDIRECT-RESOLVED / PROVISIONAL** message-instance identity) → `0x40582A04` → `Customer_Opration_Handle`. The case has **no** direct branch to the verify wrapper/Start/`FUN_404869CC` (`W4`), so registration does not itself run the verifier (T-410 carried).
- Request-shape gate inside the case: `[sb+0xc]==0` and `[sb+0x10]==0` required before the name conversion (`0x4057EB08..0x4057EB24`); name count `sb[0x58]`, bytes from `sb+0x59` UTF-16LE low bytes; no path/extension filter (T-407/T-409 carried; re-observed in the conversion loop — no compare other than cap `0x28`).

## 4. Censuses and negative evidence (what was actually searched)

All searches are over the full 14,910,464 B APP slice; ranges are `VA` (PROVISIONAL model).

| Search | Result |
|---|---|
| Raw byte occurrence of `0x413DA534`, any alignment | 1 hit, aligned, at `0x40579E10` (getter pool); 0 unaligned |
| Raw byte occurrence of `0x413DA514`, any alignment | 37 hits, all aligned pool words, all consumed by 178 LDR-literal instructions; 0 unaligned |
| ARM MOVW/MOVT pairs (any cond) to `0x413DA514` / `0x413DA534` | 0 / 0 |
| ARM MOVW/MOVT immediates `0xA514` / `0xA534` (any cond) | `0xA534`: 0; `0xA514`: 1 raw decode at `0x40DBCB70`, inside a non-code data blob (not paired) |
| Thumb-2 MOVW (T3) halfword pairs for `0xA514`/`0xA534` | 0 / 0 |
| Direct branch sites (all cond, B/BL/BLX-imm incl. `cond=0xF`) to getter `0x40579E08` | exactly `0x404DE174`, `0x404DE194` (both BL, cond=AL) |
| Data words equal to getter `0x40579E08` / MOVW-MOVT pair to it | 0 / 0 |
| Direct branch sites to `FUN_404869CC` | exactly `0x404DE198` (UI), `0x40682F9C` (shell) |
| Direct branch sites to wrapper `0x40583FC0` | exactly `0x40486B24`, `0x40498EA8`, `0x405AE068` (unchanged from T-428) |
| Direct branch sites to Start `0x404CA1DC` | exactly `0x40583FF8` (wrapper) |
| Direct branch sites to `Customer_Opration_Handle 0x4057AE4C` | exactly `0x40582A04` |
| Planned case branch | exactly `0x4057AEA0 B → 0x4057E9E0` (plus dispatcher's own arithmetic) |
| 178-site state-literal alias sweep — direct stores into `[0x413DA534,0x413DA55C)` | **0** |
| Calls in sweep with destination arg `r0 ∈ [BUF,BEND)` | exactly `(0x4057ECEC, memset, BUF)` and `(0x4057ED04, memcpy, BUF)` |
| Calls in sweep with any arg in buffer | those two + `0x40579D1C memcpy(reply+4, STATE+0x23, 0x25)` (read source only) |
| Tracked mem/snprintf destination intervals overlapping buffer | exactly W1 `(memset BUF,0x28)`; W2's `memcpy` length is dynamic `strlen` of a cap-`0x28` snprintf result |
| One-level callee traces from every state-derived argument | 0 buffer stores; only W1/W2 primitives forward their own dest to an internal helper |
| Shell handler state-literal uses | 0 |

**Byte-level mutants (self-test, each changes image bytes fed through the checks):**

| Mutant | Byte mutation (in-memory copy) | Caught by |
|---|---|---|
| M1 | getter pool word `0x413DA534` → `+1` (`0x40579E10`) | `G1-getter-words` (+ `B1`) |
| M2 | `0x4057ECE4 add r0,r5,#0x20` → `#0x24` | `W9-memset-413da534` (+ `C3`, `C5`) |
| M3 | `"H:\%s"` at `0x40BDA6DF` first byte `H`→`X` | `W7-snprintf-h-prefix` |
| M4 | dispatcher `0x4057AE94 add #0x15` → `#0x14` | `W1-dispatch-9040` |
| M5 | shell string pointer pool `0x40682208` `0x40CE735D`→`+1` | `S1-shell-match` |
| M6 | `0x4057ECE8 str r6,[r5,#0x50]` → `str r6,[r5,#0x20]` (inject direct store to buffer) | `C2-no-direct-store-in-buf` |
| M7 | case state literal pool `0x4057EE40` `0x413DA514`→`+1` | `W8-state-literal-in-case` (+ `B3`, `C1`, `C3`, `C5`) |

## 5. Blind spots and scoped negatives

1. **Indirect/computed dispatch and pointer spills.** Absence claims are over static literal/pair forms, any-cond branches including BLX-immediate, and a linear constant trace of the 178 state-literal sites. `BLX reg` / runtime function pointers / a computed address formed from unrelated constants / a pointer stored into a table and reloaded elsewhere are not exhaustively covered. The trace models callee-saved registers, caller-saved clobbers and a simple SP spill/reload, but is not CFG-exact (linear scan across branches can produce false events; it could miss a path dominated by a branch-interleaved register clobber). No static evidence of an indirect writer exists: `0x413DA534` has one literal (getter pool), the getter has no non-direct holder, and the state base has only the 37 enumerated pool words.
2. **Unheld images / other stages.** This census is the APP slice only. The Linux-side prefix gate (`H:`/`D:` → `/media/diskd|h/%s`), SD-only mounts, and the `disk=D` comment remain carried from T-428 V2 (validated); not re-derived here. UPD/PA-0 have no access to APP RAM `0x413DA534`; the Linux `AbilityWiFi` code cannot write ThreadX RAM directly and was not re-censused.
3. **Path-separator caveat inside the fixed `H:\` prefix.** W2's name portion is the host-supplied UTF-16LE low bytes, capped `0x28`, with no `/` or `..` filter (conversion loop compares only the count/cap). Every value starts `H:\`, but the writer does not itself guarantee that `path+3` contains no path separators. Whether Linux `snprintf("/media/diskh/%s", path+3)` + kernel lookup confines such a value to the SD root (or could traverse) is a Linux path-resolution question outside this APP writer census; T-428 V2's "prefix gate + SD roots" wording should be read with this qualification if traversal matters to the lead.
4. **Runtime reachability.** The `0x9040` path's callback-instance link `[0x413E9C34] == 0x405802A0` is INDIRECT-RESOLVED/PROVISIONAL (T-142 L5) and live PTP-IP liveness is UNKNOWN (T-409/T-410 carried). The shell `wifi_fw_update` path is shell-only per T-213; shell argument source/live reachability is UNKNOWN. Neither affects the writer-side static proof.
5. **Address model.** `VA = 0x40000000 + offset` is PROVISIONAL; RAM addresses `0x413DA514`/`0x413DA534` are the addresses used by the APP image under that model. The physical identity of the state block was not re-proven.

## 6. Single best next experiment (only if the lead wants the caveat closed)

**Static review of the Linux `AbilityWiFi` Start path mapping for separator/traversal handling** (`0x7637C` chain, `strncmp "D:"`/`"H:"`, `snprintf("/media/diskd|h/%s", path+3)`, subsequent `fopen`): decide whether an `H:`-prefixed value containing `/` or `..` can escape `/media/diskh/` under the kernel's path lookup. This is bounded, offline, and the only remaining question adjacent to the writer bound; the writer question itself (W1/W2 sole writer, always `H:\`-prefixed) is closed by this report.

*Offline, read-only, static. Report defects in my own new report/script only; the lead owns canonical Linear integration and cross-record reconciliation. No Linear/Notion writes; nothing under `firmware/` written; no firmware executed.*
