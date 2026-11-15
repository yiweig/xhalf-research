# T-127 — Static persistent-modification feasibility and the trailer-enforcement gate

**Date:** 2026-11-15. **Owner direction:** assess a persistent-modification research workstream using
only offline/static evidence. **Task:** T-127, research-lead synthesis after T-124.

**Boundary.** This memo does not create, modify, pack, sign, deploy or flash a firmware image; it does
not execute target code, interact with a camera, access NAND, recover keys, or perform new APP/UPD
function-level disassembly. T-056 remains in force. No physical experiment is authorized or recommended
without a separately approved plan. “Editable” below describes byte-level representability, never stock
acceptance, persistence, safety or recoverability.

## 0. Decision

**The research workstream is tractable; an operational persistent-modification route is UNKNOWN.**
Three prerequisites are unusually well understood: the two FAT16 geometries, the additive container
correction word, and the exact Linux zImage/SquashFS components and update scripts. They are sufficient
to design deterministic *offline consistency checks* and to reject weak modification ideas before any
hardware discussion. They are not sufficient to establish that stock code accepts an altered image,
writes the intended target, boots it, or permits recovery after a partial update.

The decisive container-wide gate remains **whether the 1.20+ `0x500` trailer is enforced at update
time**, and if so by which stage and with what presence/absence rule. The 1.01 package's absence of a
trailer, together with the byte-identical updater in all four releases, is the natural discriminator of
*where enforcement can reside*. It is not evidence that a modified 2.00 image, an untrailered image, or
a downgrade would be accepted by a camera today.

The Linux script findings open a separate research surface, not a ready write path:

- the iCatch kernel-swap script shows no script-level signature/hash verification, but its proc-node
  producer, caller/reachability and downstream checks are UNKNOWN;
- stock OpenWrt sysupgrade rejects this board target and its final `/sbin/upgrade` writer is absent;
- the reference BSP script also lacks its `upgrade` executable and is not established as a Fujifilm path.

Accordingly, the next investment is **evidence acquisition/reachability resolution**, not package
construction.

## 1. Controlling evidence

| Evidence | Commit | What this memo takes from it |
|---|---|---|
| T-124 + `tests/t124-linux-rootfs.py` | `e93c3350d8fb9621be47dc422d8a9a63082e0859` | Independently reproduced zImage/rootfs, NAND documentation and three Linux update scripts; 186/186 validator and lead rerun |
| Findings #53–#55 and F36 | T-124 commit above, canonical Notion records | SPCA6500 family; documented-vs-live NAND split; scoped script-level no-signature claims and corrections |
| T-123 integrity/authentication integration | `a89d91123b8fb1a1723b7c8d9ce78ef6a95801ce` | Trailer model, official update chain, boot-hook and persistence UNKNOWNs |
| T-122 independent validation | `3234bcdd94f01180e8f33f4171a9672939bb1e76` | Trailer/checksum/update-ordering reproduction and bounded no-crypto language |
| T-121 checksum regression | `3bc282d6febc8ea0159da9e27027a95eaf39ae47` | Exact additive domain, correction arithmetic and fail-closed controls |
| T-003/T-011 FAT16 results (frozen historical record) | items 2, 9 and 10 in `findings/confirmed.md` | BPB-derived volumes and authoritative FAT1 chains; metadata/structure only |
| T-126 acquisition decision spec | `ad4bf92496d8f90b026550d1646d01c4453547d8` | Earlier-stage evidence targets and why a dump is not recovery |

No pending T-125 AMPFS result is assumed here. AMPFS is a separate ingress question and cannot be used
to fill a persistent-write edge until its own evidence is sealed and, where consequential, validated.

**2026-11-15 T-125/T-128 addendum:** the AMPFS investigation and independent validation are now
complete. They establish a DIRECT Linux file-write request and DATA FLOW to a driver buffer/ioctl,
not indirect host reachability, ThreadX completion, persistence or execution. The ThreadX endpoint
is PROVISIONAL and the stock client does not choose an arbitrary destination PA. Thus S6 does not
change this memo's capability ladder or H4/H12/H13 grades; the proposed zImage ioctl-routing task is
separate and undelegated.

## 2. Capability ladder — where the record actually stops

| Rung | Question | Current grade | Evidence / exact missing edge |
|---|---|---|---|
| L1 | Can existing package structures be parsed reproducibly? | **CONFIRMED** | FAT16 BPB/chain closure; zImage/SquashFS ranges and hashes; T-124 unpack reproduction |
| L2 | Can an offline byte change retain the known additive invariant? | **CONFIRMED as arithmetic only** | T-121/T-122: recompute `0x1FC` so the LE-u32 sum over `[0,T)` is zero; no package was produced |
| L3 | Does the traced updater enforce that additive invariant? | **CONFIRMED for the traced UPD engine** | T-119/T-122 Finding #51: nonzero sum returns before subsequent engine writes |
| L4 | Would altered content still satisfy structural/component checks? | **UNKNOWN per proposed change** | SquashFS size/`bytes_used`, zImage header and `firstburn` geometry would need to remain mutually consistent; no modified candidate was built or tested |
| L5 | Would an official stock entry accept the altered container? | **UNKNOWN** | APP model recognition is not producer authentication; trailer enforcement and downstream/runtime methods are unresolved |
| L6 | Would a Linux script accept and persist altered Linux bytes? | **UNKNOWN; sysupgrade scoped FAIL** | Kernel-swap producer/caller/driver missing; sysupgrade board rejection and absent writer; BSP writer absent |
| L7 | Would altered installed bytes pass next-boot checks? | **UNKNOWN** | Runtime-installed APP hook table and absent installer/algorithm; earlier stages not held |
| L8 | Is the resulting write persistent and confined to the intended target? | **UNKNOWN** | Runtime storage methods, physical medium, geometry and side effects are unresolved; write-shaped calls are not physical proof |
| L9 | Can an interrupted/failed update be recovered independently? | **UNKNOWN** | No demonstrated independent selector + surviving restore stage + restore procedure; T-126 |

**No L1/L2 result may be promoted through this ladder by implication.** In particular, L2 does not imply
L5, and L5 would not imply L7/L9.

## 3. Candidate surfaces, separately assessed

### S1 — FAT/resource modification inside `FPUPDATE.DAT`

**Static feasibility: PROVISIONAL, strongest of the container candidates.** The volumes are known:
A `[0xA3D20,0x78A3D20)` = 120 MiB and B `[0x78A3D20,0x82A3D20)` = 10 MiB. FAT1, not the pristine FAT2
template, is authoritative; 2,457 chains close exactly in 2.00. This supports a future deterministic
metadata/chain-consistency verifier for a proposed resource edit. It does not establish a resource's
content schema or semantics.

**Open gates.** Any changed size/allocation must preserve BPB/FAT1/directory invariants and the
container's component geometry. The additive word can be recomputed, but resource-specific checks,
runtime consumers, update target, boot integrity hooks and the trailer gate remain UNKNOWN. HDR3 is
not a complete file index, so it cannot be treated as a sufficient manifest. The existing `fat_parse.py`
is deliberately metadata-only; this memo neither exposes file content nor authorizes new extraction.

**Decision value.** Good candidate for a *read-only synthetic consistency model* if separately tasked;
not yet an accepted persistent route.

### S2 — Linux zImage or SquashFS replacement within the container

**Static feasibility: PROVISIONAL.** T-124 gives exact source ranges, component lengths/hashes,
`firstburn` geometry relationships and a reproducible unpack path. A same-size or resized replacement
would need format-specific and container-level consistency checks, not just a new SquashFS/zImage blob.

**Open gates.** No repack operation was performed or validated. Compression/layout determinism, kernel
or rootfs compatibility, U-Boot validation, component-length metadata, next-boot hooks, and H4 all
remain open. Rootfs runtime changes are non-persistent in both static mount branches described by
T-124; that does not prove that an altered *stored* SquashFS is either accepted or volatile.

**Decision value.** The component proof is strong, but end-to-end acceptance has more unresolved edges
than the arithmetic suggests. Do not equate an unpackable image with an installable update.

### S3 — `/etc/upgrade.conf` iCatch kernel swap

**Static feasibility: PROVISIONAL and potentially high information value.** The script consumes a path
from `/proc/icatch_upgrade` and performs `dd bs=512 if=$UPGRADE_RET of=$BOOT_IMAGE conv=sync`, where
`BOOT_IMAGE=/boot/uImage`. No signature/hash token appears in the script (Finding #55).

**Open gates.** T-124 did not find `icatch_upgrade` in the decompressed kernel; an out-of-tree producer
or another stage may supply it. The caller of the script, input-file provenance, `/boot` backing store,
driver checks, kernel validation and boot behavior are all UNKNOWN. A script with no signature check
is not a demonstrated write primitive if the proc node or script is unreachable.

**Decision value.** A bounded **Linux-only reachability audit** is justified: who sources/invokes this
config, which binaries/modules contain the proc-node name, and what writes `/boot`? Stop at the first
external/runtime producer. No live proc-node interaction is implied.

### S4 — OpenWrt sysupgrade

**Scoped FAIL as a stock route on this board.** `platform_check_image` supports only `spca6350` and
`spca6550`; this target falls back to `generic` and returns unsupported. `/sbin/upgrade` is absent.
Modifying these scripts to bypass the guard would itself require a prior persistent modification and
cannot bootstrap the workstream.

### S5 — Reference BSP `usr/scripts/upgrade.sh`

**DETECTED leftover; not a current route.** It has wget + `upgrade -u` script text but no established
Fujifilm production role and no `upgrade` executable in this rootfs. No network endpoint should be
contacted, and hardcoded historical BSP credentials are not an authorization or capability lead.

### S6 — DualosIPC/AMPFS-mediated modification

**Deferred to T-125, not assumed.** Finding #43 establishes transport/dispatch and a conditional
constrained-write mechanism, not an externally reachable file-write or execution route. A future
AMPFS result must distinguish a Linux-local file request, host reachability, ThreadX destination,
persistence and execution. It cannot substitute for the H4/update-acceptance analysis by assertion.

## 4. H4 / `0x500`: what 1.01 actually discriminates

The settled cross-version facts are:

1. 1.01 has `T == file size` and no trailer; 1.20/1.30/2.00 append exactly `0x500` bytes beginning at
   `T = u32LE(0x10)`.
2. The additive domain ends at `T`, so the trailer is outside that checksum.
3. UPD `[0x200,0xA2C00)` is byte-identical across all four packages.
4. The trailer has a stable template but an uninterpreted 256-byte per-version value; no key, signed
   range, verifier or algorithm is established.

These facts discriminate among **locations and presence rules**, not between accepted and rejected
modified images:

| Model | What 1.01 + frozen UPD implies | Required evidence |
|---|---|---|
| Presence-tolerant verifier in UPD | Possible: same code accepts both shapes if explicitly optional | A direct trailer reader and absent-present branches in the applicable stage |
| Verifier outside frozen UPD | Possible: per-version APP, earlier stage, downloader, or boot-time consumer | The actual external component and consumer data flow |
| No update-time enforcement | Possible, not demonstrated | Exhaustive applicable-stage evidence or authoritative manufacturer behavior documentation |
| Later boot-time enforcement | Possible even with untrailered historical update | Installed-stage verifier, trust root and its behavior after downgrade/modification |

**Not discriminators:** an official 1.01 download's existence, recomputing `0x1FC`, omitting a trailer
from a hypothetical file, or observing that the Linux scripts do not mention `FPUPDATE.DAT`.

H4 therefore remains **PROVISIONAL as an authenticity-envelope hypothesis**, with general trailer
purpose and update-time enforcement **UNKNOWN**. A 1.01-derived strategy would also introduce downgrade
and version-gating questions that the current record does not answer.

## 5. Smallest decisive evidence plan

### Priority 1 — bounded Linux-only kernel-swap reachability (offline)

Inventory callers/sources of `upgrade.conf`, all rootfs/kernel-module occurrences of `icatch_upgrade`,
the `/boot` mount/backing store and the process expected to supply the input path. Deliver one of:

- **DIRECT/DATA FLOW:** a shipped caller plus a defined proc-node producer and destination; or
- **UNKNOWN boundary:** the exact external driver/runtime input that cannot be resolved from held bytes.

This can retire S3 cheaply or identify its first real missing artifact. It does not test acceptance and
must not broaden into general Linux disassembly.

### Priority 2 — obtain a trailer-consumer/earlier-stage artifact (owner-gated)

Useful artifacts are the actual U-Boot/pre-updater/downloader stage containing a trailer reader, or a
legitimate key+format+signed-range specification. T-126 defines the read-only NAND acquisition decision;
no acquisition is approved by this memo. A rootfs script cannot answer whole-container H4.

### Priority 3 — synthetic consistency checks only, if separately tasked

A checker may evaluate an in-memory proposed change against known FAT/component/checksum invariants and
print every unproven acceptance gate. It must fail closed on wrong source hashes, must not write a
firmware image, and must not label the result “installable,” “safe,” or “signed.” This is tooling, not
an adoption experiment.

## 6. Negative decision / work not justified now

- Do not build a deployable modified `FPUPDATE.DAT`, remove/copy a trailer, create an activation file,
  flash a camera, or probe acceptance. No new artifact would justify those steps by itself.
- Do not spend more effort on trailer entropy/length arguments; T-117/T-122 exhausted their decision
  value. Only a consumer, key/format or authoritative new artifact moves H4.
- Do not reopen APP/UPD static analysis to search for a verifier under this owner scope; T-056 stands.
- Do not use inactive sysupgrade or the missing BSP writer as evidence of an available update route.
- Do not describe additive-checksum generation as authentication bypass, signature creation or proof of
  persistence. It is one reproducible integrity relation.

## 7. Feasibility verdict and owner decision

| Workstream aspect | Verdict |
|---|---|
| Offline structural and consistency research | **TRACTABLE** with T-003/T-011, T-121/T-122 and T-124 |
| Linux kernel-swap investigation | **TRACTABLE TO A BOUNDARY**, starting with reachability |
| Stock sysupgrade route | **FAIL on this board as shipped** |
| A stock-accepted persistent container modification | **UNKNOWN**, gated especially by H4 and runtime/update/boot checks |
| Persistent write success/target confinement | **UNKNOWN** |
| Independent recovery after failure | **UNKNOWN**, H13 unchanged |

**Single best next task:** perform Priority 1's Linux-only reachability audit. **Single highest-value
external evidence:** the stage that consumes/ignores the `0x500` trailer. Until one resolves
 substantially, the correct project status is **persistent-modification feasibility research viable;
no persistent-modification capability established**.
