# T-246 — the read-out round encoded as a selectable plan

**Task:** T-246 (Linear `XHF-423`). **Scope:** offline tooling only — no USB, camera, flash, live round or file-system write to a device was performed. Base commit `cd82a00` (clean tree on start; the frozen ledgers, the runbooks and the other suites were not modified).
**Deliverables:** the patched `tools/h12/sidc-payload.py`, the stub suite `tests/t246-readout-round.py`, this report.
**Canonical invocation:** `python3 -I` (the repo `.venv` lacks capstone and is not used).

## Result

| Req | Claim | Grade | Evidence |
|---|---|---|---|
| **E1** | The plan emits the T-245 §7 sequence: P0 baseline (family, heads, placement **and** output stability double-reads, COLDDATA tail) → P1 the 18-block code install + 26-block pre-state + verify → P2 the merged pop under `0x40002740` (free must happen; restore + verify before the reseat cue) → P3 the payload pop + the read-back sweep → P4 final reads; abort-on-first-mismatch; every restore logged; the Link rides every pause and reconnects reactively on ENODEV | **PASS** | `plan_readout()` (315 commands, 48 writes, 4 pauses); `_round_body_readout()`; suite (a)/(i)–(n) |
| **E2** | The sweep verifies the counter = seed+n, the counter/index/LAST triple, MAGIC, the D6 free-head ring, the slot/record agreement, the pre-pop head baseline, the saturating index and the n>cap shape (expected, not an abort) | **PASS** | `readout_sweep()` (14 checks on the clean round); suite (c)(d)(e)(f)(g)(h) |
| **E3** | The stub models the payload's side effects (counter, slot writes with ring-closing values, trailer, cap saturation); mutation scenarios fail when the logic is bypassed | **PASS** | `Device._payload_pop()`; suite M1–M5 |
| **E4** | The three pinned outputs stay byte-identical; `t240`/`t241`/`t242` pass unmodified; the owner gate is unchanged; a new deterministic suite passes | **PASS** | hashes `649ba660…`, `b7cea08b…`, `a375d2e7…`; 17/17, 22/22, 16/16, 32/32 |
| **E5** | This report: the design mapping, the suite evidence, the reproduction commands, the live-only scope | **PASS** | this file |

Nothing here authorises a live run. The owner gate is unchanged: `--run`/`--restore` still refuse without `--i-understand-this-is-owner-gated`, and `--merged` with `--readout` refuses outright.

## 0. Answer in one paragraph

The tool now has a third round variant, `--readout`, that installs exactly the T-245 image (`66e37acf…cc43`, 70 words, 18 × 16-B blocks at window offset `0x9FE`), writes the 26-block output pre-state at `0xBFE` (zeros + the counter seed at `0xD86`), runs the F84-proven merged pop under `0x40002740`, restores the `+0x890` family, reseats, then runs the payload pop under `0x40E4E900` and immediately reads back the 26 output blocks and the `0xD86` state word. A pure function, `readout_sweep()`, turns that capture into the T-245 §8 classification: it verifies the `counter = seed + n` triple, `INDEX = min(n, 8)`, `LAST`, `MAGIC 0x52454144`, the trailer `F0/U0` against the **P3 pre-payload** heads, every slot's record back-pointer, the free-head ring (`slot[i].free_head = i==0 ? F0 : slot[i-1].node`) and the slot node pointers, while reporting a non-contiguous in-use chain as `SPARSE` rather than failing it (T-245 declares sparse a PASS pattern). A corrupted ring, a corrupted index or a wrong `F0` each produce `ANOMALY` and a named failing check; the stub suite proves those checks are load-bearing by removing them and watching the bad captures pass. All three pre-existing CLI outputs are byte-identical.

## 1. Command surface

```
python3 -I tools/h12/sidc-payload.py --plan --readout        # 315 commands, 48 writes, dry run
python3 -I tools/h12/sidc-payload.py --check-image --readout # the classic image + the T-245 image
python3 -I tools/h12/sidc-payload.py --run --readout --i-understand-this-is-owner-gated
python3 -I tests/t246-readout-round.py [--check]
```

* `--readout` selects the variant; it is mutually exclusive with `--merged` (rc 2).
* `--check-image --readout` runs the unchanged 32-byte payload check first and then the T-245 image check; `--check-image` alone is byte-identical to `a375d2e7…`.
* `--run`/`--restore` keep the single owner gate; the readout flag does not add or remove a gate.

## 2. E1 — the design mapping

Every element of T-245 §7 has one place in the plan and one place in the live body:

| T-245 §7 element | Plan lines (`--plan --readout`) | Live check | Abort code |
|---|---|---|---|
| P0 hook family | `baseline: hook block [+0x122A]` | `read_block(HOOK_OFF) == FAMILY` | 80 |
| P0 heads | `baseline: free head / in-use head [+0x121A]` | logged as `F0/U0` context | 81 |
| P0 placement stability double-read | `placement read #1/#2`, `placement tail block #1/#2`, separated by a hook read | the two first-block words and the two last-block words must match | 82 |
| P0 **output-region** stability double-read | 26 × `output stability read #1`, a hook separator, 26 × `#2` | all 26 blocks must match between the reads | 82 |
| P0 COLDDATA tail | `baseline: COLDDATA tail sum block [+0x3F0]` | read, kept for the P4 comparison | 85 |
| P1 code install 18 × 16 B at `0x9FE+16i` | 18 `WRITE code block ii -> 0x40e4e9xx` | 18-block read-back == the image | 83 |
| P1 output pre-state 26 × 16 B at `0xBFE+16i` | 26 `WRITE output pre-state block ii` | 26-block read-back == the pre-state | 84 |
| P2 merged pop `0x40002740` | `install merged gadget …` + `verify hook` | hook block reads back with dword 1 = `0x40002740` | 86 |
| P2 freshness | `freshness: code first/last block` | both blocks == the image | 82 |
| P2 the free must happen | `post-merged-pop heads (MUST differ from pre)` | `pre != post` | 87 |
| P2 counter/MAGIC/slots must not move | `post-merged-pop state` + 26 output reads | state == `(seed,0,0,0)`; 26 blocks == pre-state; 18 code blocks == image | 88 / 89 |
| P2 restore before the reseat | `RESTORE the installed hook family BEFORE the reseat` + `verify restore` | read-back == `FAMILY`, logged PASS/FAIL | 90 |
| P2 post-reseat re-read | 26 × `post-mount output` | 26 blocks == pre-state | 91 |
| P3 pre-pop reference | `pre-payload heads (the trailer's F0/U0 reference …)` | passed to the sweep as `pre_heads` | — |
| P3 payload pop `0x40E4E900` | `install the read-out payload …` + `verify hook` | hook block reads back with dword 1 = `0x40E4E900` | 92 |
| P3 post capture | `COUNTER/INDEX/LAST/pad (+0xD86)`, 26 × `post-payload output`, heads, tail | the sweep input | 93 / 85 |
| P3 code unchanged | 18 code reads after the pop | full 18-block comparison (the counter lives in the trailer, so no exemption is needed here) | 94 |
| P3 restore before the reseat | the second `RESTORE … BEFORE the reseat` + verify | logged PASS/FAIL | 95 |
| P3 post-reseat re-read | 26 × `post-mount output` | equal to the post-pop capture | 96 |
| P4 final | `final counter/index/last/pad`, hook, heads, tail | state == post-pop; hook == `FAMILY`; tail == baseline | 97 / 101 |

**Restore discipline (T-244):** `restore()` logs `PASS`/`FAIL` on every call, in-flow and on abort paths; `fail()` reads the slot and restores the family whenever it is not `FAMILY` before returning an abort code, and returns `98` if that restore cannot be verified. The cleanup path (`_cleanup` → `restore_hook`) keeps its loud warning. The suite logs show exactly two family writes on a clean round, each followed by a verified read-back.

**Link (T-240):** `_pause()` reconnects proactively at every owner cue; `Link._op()` reconnects reactively on an `Errno 19`/`No such device` and re-issues the idempotent fixed-offset command. The suite's (m) scenario drops the handle on the first post-merged-pop read and the round still completes (6 sessions, rc 0).

## 3. E2 — what the sweep proves, mechanically

`readout_sweep(state, blocks, pre_heads)` flattens the 26 × 4-word capture into the region's 104 words, slices 8 × 11-word slots and the 14-word trailer, and returns `label` plus a list of named checks. On a clean n=3 round it runs 14 checks:

| # | Check | Type |
|---|---|---|
| 1 | the `0xD86` read equals the trailer words in the 26-block sweep | read consistency |
| 2 | `counter = seed + n`, `0 <= n < 0x10000` | hard |
| 3 | `MAGIC = 0x52454144` | hard (absent + empty capture → INCONCLUSIVE) |
| 4 | `INDEX = min(n, 8)` | hard |
| 5 | the trailer INDEX word equals the state INDEX | hard |
| 6 | the trailer COUNTER word equals the state counter | hard |
| 7 | the trailer LAST word equals the state LAST | hard |
| 8 | `PAD` words stayed zero | hard |
| 9 | every captured slot node is nonzero and word-aligned | hard |
| 10 | `LAST = slot[min(n,8)-1].node` (n ≤ cap), or `LAST` moved past slot 7 (n > cap) | hard |
| 11 | trailer `F0/U0` = the **P3 pre-payload** heads | hard |
| 12 | every slot's `rec` = the trailer `rec` | hard |
| 13 | the free-head ring closes: `slot[i].free_head = i==0 ? F0 : slot[i-1].node` | hard |
| 14 | the in-use next chain is contiguous | **reported**, `SPARSE` is a PASS pattern |

Classification follows T-245 §8: **PASS** when no hard check fails; **INCONCLUSIVE** for `n = 0` with an untouched block, or for a moved counter with a structurally empty capture (MAGIC 0, all slots zero, trailer fields zero, or the ring absent); **ANOMALY** otherwise, with the failing check names in the result line. `n = 0` is deliberately INCONCLUSIVE even though no check "fails": the event never reached `FreeResource` or the hook was not reached.

The suite feeds the sweep data that can be wrong: a corrupted free-head word, an index that is not `min(n,8)`, a wrong trailer `F0`. Each produces `rc 101` and a named `SWEEP FAIL` line (scenarios f/g/h). Removing the ring check, or the index check, makes the corresponding scenario pass (M1/M2), which is the non-vacuity proof.

### Scoped limits of the sweep

* **T-245 §8 check 5 (the host's live free-list walk) is not implemented.** The `0x1027` Send reads only the 16-bit window (`REC_BASE + uxth(P1)`); node addresses come from the pool and are not proven to fall inside it. The sweep therefore cannot follow `[node]` in live RAM. What replaces the walk is the snapshot's **self-corroboration**: the trailer `F0` and the per-slot free-head word close the ring without the host trusting its own walk. A live node-address walk remains host-side FS work if a wider read path is ever established.
* `n` is derived from the counter delta, as T-245 defines it. The independent corroboration is `INDEX`, `LAST`, `MAGIC` and the ring, not a second count of frees.
* The sweep sees stores, not ownership: a mount that reads the output region without writing it is invisible (T-245 §4.4). The post-reseat re-read detects a writer only.
* The "slot[i].next == node[i+1]" relation is verified only for the captured run; for n > 8 the 9th node is not captured by design, and the sweep reports that `LAST` moved past slot 7 rather than pretending to know the 9th node.
* The 64 KB L1-D residual and the 32 KB premise are inherited unchanged from T-241/T-245; the tool adds no new cache claim.

## 4. Corrections to the T-245 brief (mechanical)

1. **T-245 §7.1's "Total: 46 write commands" counts one hook install + one restore.** The readout round is a two-pop round: the merged pop needs its install + restore and the payload pop needs its own install + restore, so the plan is **48 writes** (18 code + 26 output + 4 hook-block writes). The header states 48 and the suite asserts it.
2. **T-245 §8 check 7's "(0x121A read at P0)" reference cannot hold in a two-pop round.** The merged pop already pushed nodes (F84: three free-list pushes), so the payload's `F0/U0` are the free/in-use heads at the **P3 pre-payload** read — the same word the payload itself reads at `VFS+0x87C/+0x880` (`REC+0x121A` = `VFS+0x87C` = `0x40E4F11C` by the address arithmetic; the window object is above the slice end `0x40E38400`, so this is arithmetic on the pinned constants, not a slice read). The tool compares against the P3 pre-pop heads. The suite makes this load-bearing: its stub moves the heads at the merged pop, so a tool that compared against P0 would classify the clean round as ANOMALY (scenario a2).
3. **The P0 output read is a stability check, not an all-zero abort (E1 wording).** `T-245 §7.2` lists an "output block all-zero check" at P0, but a camera that has run an earlier round would leave our own capture there and abort a legitimate re-run. The tool reads the 26 blocks twice, aborts only if they differ, and logs whether the content is all-zero, already the pre-state, or other non-zero data (a warning naming T-245 §4.5's "stability is the live guard, not ownership"). P1 then writes the pre-state, which is what makes `MAGIC = 0`/`INDEX = 0` unambiguous markers.

## 5. E3 — the stub models the side effects

`tests/t246-readout-round.py` models the window as an offset → word memory, so every read/write the tool issues is served from the same state the sweep later interprets. On a card-OUT unmount it branches on the current `[VFS+0x890]` target:

* `0x40002740` (merged): three pushes on a distinct object set — both heads move, the payload is not invoked;
* `0x40E4E900` (read-out payload): for each modelled free it increments the counter (seed+n, every invocation), writes `LAST`, captures the 14-word trailer once (F0/U0, stride `0x2A0`, capacity `0x78`, rec, root, cwd, discriminator 3, descriptor, MAGIC), fills `slot[min(j,8)]` with the 11 pre-push words (including `next` and the *pre-push* free head, i.e. the ring-closing value), saturates the index at 8, and then performs the push (`[node] = free_head`).

Stub knobs that the suite flips: `n`, `sparse_at`, `free_enabled`, `counter_bump_at_merged`, `corrupt_slot`, `index_override`, `f0_override`, `slot_cap_model`, `counter_enabled`, `corrupt_family_read`. The stub also **rejects any write below window offset `0x400`** and any write that leaves the window, so the clean trace is itself the no-forbidden-write test.

Mutations (each loads the tool from patched source or flips the model; nothing is written to disk):

| ID | Mutation | Required outcome | Result |
|---|---|---|---|
| M1 | the free-head ring check is bypassed in the sweep | the corrupted-ring scenario must lose its ANOMALY | PASS (rc 0: the corruption survives without the check) |
| M2 | the `INDEX = min(n, cap)` check is bypassed | the corrupted-index scenario must lose its ANOMALY | PASS (rc 0) |
| M3 | the stub drops its cap handling (index grows to n) | the n=12 scenario must go ANOMALY | PASS (rc 101, named INDEX check) |
| M4 | the stub drops the cap **and** the sweep's two cap-shape checks are removed | the bad model must pass (the checks are the catchers) | PASS (rc 0) |
| M5 | the stub drops the counter advance | the round must not be PASS | PASS (rc 101: counter at the seed while slots moved) |

## 6. E4 — invariants

```
$ python3 -I tools/h12/sidc-payload.py --plan              | sha256sum
649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300
$ python3 -I tools/h12/sidc-payload.py --plan --merged     | sha256sum
b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a
$ python3 -I tools/h12/sidc-payload.py --check-image       | sha256sum
a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157
$ python3 -I tools/h12/sidc-payload.py --plan --readout    | sha256sum
48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074
```

The three pre-existing hashes are asserted by `t240`, `t241`, `t242` and again by `t246`; two consecutive runs are byte-identical. The T-241 suite's mutation anchors still resolve exactly once (the dispatch line is preserved verbatim inside the `else` branch).

Suite result lines (last run, all exit 0):

```
T-240 reseat-resilience: 17/17 checks PASS
T-241 merged round: 22/22 checks PASS
T-242 merged-validation: 16/16 checks PASS
T-246 read-out round: 32/32 checks PASS
```

`git status` after the run: only `tools/h12/sidc-payload.py` (modified) and `tests/t246-readout-round.py` (new); `t240`, `t241`, `t242`, the runbooks and the frozen ledgers are untouched.

The gate:

```
$ python3 -I tools/h12/sidc-payload.py --run --readout
REFUSING: --run/--restore requires --i-understand-this-is-owner-gated
$ python3 -I tools/h12/sidc-payload.py --plan --merged --readout
REFUSING: --merged and --readout select different rounds; choose one
```

## 7. What only a live round can confirm

1. That the merged recipe publishes a **280-byte** payload with the inherited 32 KB L1-D premise (F84 proved 32 bytes); the plan's 18 code blocks are five 64-byte D-lines and nine 32-byte I-lines of geometry.
2. Whether the merged pop's unmount pushes to the **same** VFS pool (the `F0/U0` reference question). The tool checks against the instantaneous P3 pre-pop heads, so it is correct in both cases, but the live `0x121A` read is the evidence that settles it.
3. The runtime FS state: `n`, whether the freed nodes are a contiguous in-use run or sparse, and the actual values of the record root/cwd/discriminator/descriptor.
4. That the read path sees the payload's stores for the slot and trailer lines (proven class: the counter, F83/F84), and that no cache maintenance runs between the payload pop and the capture.
5. Whether the mount that follows the reseat writes the output region at all (predicted untouched; the post-reseat 26-block comparison tests it).
6. The meaning of the captured words — naming the objects is host-side FS work, not a property of the payload.

The live round is **not** authorised by this task; it remains behind the owner gate and the T-245 pre-declared outcomes.

## 8. Reproduction

```sh
python3 -I tools/h12/sidc-payload.py --check-image --readout
python3 -I tools/h12/sidc-payload.py --plan --readout | sha256sum
python3 -I tests/t246-readout-round.py            # 32 checks, full report
python3 -I tests/t246-readout-round.py --check    # failures + summary
python3 -I tests/t240-reseat-resilience.py --check
python3 -I tests/t241-merged-round.py --check
python3 -I tests/t242-merged-validation.py --check
```

Re-deriving the resident anchors from the slice and the window arithmetic (read-only):

```sh
python3 -I - <<'PY'
import sys; sys.path.insert(0, 'scripts/analysis'); import xhalf
s = xhalf.load_slice('app')
for va in (0x4005C520, 0x4005C528, 0x4005C52C, 0x4005C5A8, 0x4005C5B0, 0x40002740):
    print(hex(va), "%08X" % s.read_u32(s.va_to_off(va)))
REC, VFS = 0x40E4DF02, 0x40E4E8A0        # the window base and the VFS object
print("heads", hex(REC + 0x121A), "=", hex(VFS + 0x87C), "free /", hex(VFS + 0x880))
print("code", hex(REC + 0x9FE), "out", hex(REC + 0xBFE), "state", hex(REC + 0xD86))
PY
```

The window objects are above the slice end (`0x40E38400`); those addresses are
derived from the pinned `REC`/`VFS` constants, not read from the slice.

The tool verifies the image SHA-256 before any use and re-derives every PC-relative literal and branch under the A32 `PC = instruction + 8` rule in `_check_image_readout()`.

## 9. Single best next experiment

Run the owner-gated two-pop read-out round of §7 exactly as `--plan --readout` prints it, and compare the post-pop 26-block capture against the §8 outcomes. It is the smallest experiment that converts "host bytes execute" (F83/F84) into "host bytes return camera state": one merged pop, one payload pop, one read-back sweep. Do not add a second host-write stage, a trigger op, or a concurrent file operation; the pre-state write, the 48-write install and the `F0/U0` reference are the operational hazards, and each has an explicit guard.
