# T-405 — the install verifier, mapped: it is an RSA-2048 signature gate (H1 confirmed)

**Task:** T-405 (Linear `XHF-642`; follows T-404 `XHF-641`, validated at `a4be367`).
**Role:** `disassembly-analyst`. **Date:** 2026-12-13. **Mode:** offline, static.
**Approval:** the lead's 2026-12-13 materialization approval — carve exactly the
SquashFS at `[0x86C3D20, 0x8FD2820)` from the hash-pinned stock container and
decompress it with unsquashfs. Static analysis only; no extracted file was
executed; no flashing, build, or live work; `firmware/original/` untouched.

**Terminology firewall (plan-critic E4).** "FW verify" is the code's own API
name (`WifiInterface_FWVerifyStart`, `NetLib_Wifisystem_OTAFWVerify`); the
signature conclusion below does **not** rest on that name — it rests on the
decoded RSA path and the independent OpenSSL verification. T-404's local
H1/H2/H4 are distinct from board hypothesis H4 (`XHF-19`).

**Answer in one line:** the cross-core check is **not** a pure-FW digest (H2) and
**not** a version-consistency check (H4). It is the container's **trailer `V`
[`T`,`T`+0x100) interpreted as an RSA-2048 PKCS#1 v1.5 SHA-256 signature over
`[0,T) ‖ [T+0x100, T+0x500)` — i.e. every byte of the file except `V` itself**
(H1). Stock `V` verifies with `/etc/.bpub.pem`; the T-402 image fails with the
same `V`. **A modified container cannot pass without Fujifilm's RSA private
key.** The mod program's SD-update route is cryptographically walled, not a
recomputation gap.

---

## 1. Provenance (all end-exclusive; bytes never committed)

| Item | Value |
|---|---|
| Source | `firmware/original/2.00/FPUPDATE.DAT` — 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (re-hashed) |
| Carve | container **`[0x86C3D20, 0x8FD2820)`**, 9,497,344 B (`0x90EB00`), SHA-256 `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` |
| Superblock | `hsqs`, SquashFS **4.0**, gzip, 128 KiB blocks, 858 inodes, 28 fragments; `bytes_used` ends exactly at the approved bound |
| Unpack | `unsquashfs` 4.7.5, `-no-xattrs`: 594 files, 72 dirs, 192 symlinks; tree digest `573cdfb7f1ab4d542fb80cc8d3e4c689cd69790a883badcb913631a6a7e10bb` over 784 entries |
| Verifier binary | `usr/sbin/AbilityWiFi` — 1,718,936 B, SHA-256 `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf`; **ELF 32-bit LSB ARM EABI5, stripped, uClibc dynamic** |
| Trust anchor | `etc/.bpub.pem` — 451 B, SHA-256 `515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22`; **RSA-2048 public key** |
| Manifest | `research/extracted/T-405-rootfs-manifest.json` (SHA-256 `bdc3b62a8faf47e5db36236367c3e5228fe456ed1311b5164c3560b176d94b03`) |
| Existing carve corroboration | the historical `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin` has the identical SHA-256 |

Scripts (this task, new; both import `xhalf`; no hardcoded absolute paths):
`scripts/disassembly/t405_carve_rootfs.py` (SHA-256
`bff83530b1284cc78927869fa1e1c7b7d7e333eaed8fd701a452bcc25499b80d`) and
`scripts/disassembly/t405_verifier_map.py` (SHA-256
`104e2483e8fc00d378417fe2c5987a5ba88ab6be5d33e68164b8d7d10bc6e884`).
Default run: **66 checks, exit 0** (includes the 2 flag address/base checks);
`--self-test`: 71 checks (+5 signature/field mutants). Two runs byte-identical.
(Deliverable-path deviation: writes under `tests/` are denied by the session
policy, so both scripts live under the task-owned `scripts/disassembly/t405_*`
path.)

---

## 2. Q1 — the verifier, end to end

### 2.1 Where it lives and how it is entered

`AbilityWiFi` is the Linux side of the WiFi/BLE and IPC services. Its static
strings and code give the chain:

| Step | Address | Evidence |
|---|---|---|
| IPC dispatch | `0x760B0` | compares `[msg]` with `0x0B001000`; on match calls `Start([msg+8])`; other IDs log `Not supported Message ID` (`0x1661FC`) |
| `HceWiFi_OTA_FW_SignatureVerify_Start` | `0x7637C` | maps the path — `D:`→`/media/diskd/%s`, `H:`→`/media/diskh/%s` after a `mountdisk restart diskd|diskh` syscall (`0x166270/0x16628C/0x16629C/0x1662B8`); copies the key constant **`/etc/.bpub.pem`** (`0x1662C8`) to global `0x1D2F44`; spawns the thread |
| Thread entry | `0x761C0` (`0x765AC/B0` movw/movt `0x761C0`) | `OTA_FW_SignatureVerifyThreadEntry`; arg = mapped path buffer `0x1D2EC4` |
| Core | `0x75BAC` | thread calls `core(path, 0)` (`0x761FC–0x76204`) |
| Header read | `0x74DC8` | `iab_get_ota_header_from_ota_file` |
| Version parse | `0x74F7C` | `sscanf(hdr+0x20, "%u.%u.%u")`; minor 0 → "OTA version :%s is lower then Signature verify tool version." (return 2) |
| Hash | `0x75008` | `iab_generate_signature_check_data` |
| Key load | `0x7538C` | `iab_get_public_key` (PEM via BIO; key path at `path+0x80`) |
| Verify | `0x75540` | `iab_signature_verify` |

The ThreadX side's `WifiInterface_FWVerifyStart` (T-404 §4) stores the staged
path and starts the request; the Linux entry above is the service that runs it.
The exact ThreadX message-ID ↔ Linux IPC-ID bridge (`0xF901`/`0xFC000200` ↔
`0x0B001000`) is **PROVISIONAL** — both ends are located, the bridge is not
traced further here.

### 2.2 What it reads, computes and compares

**Header.** `get_ota_header(path, hdr, 0)`:
`fseek(END)`, `ftell = S`, `fseek(S - 0 - 0x400)` (words `E51B3478`, `E0633002`,
`E2433B01` at `0x74EC4/8/C`), `fread 0x400`, then
`memcmp(hdr, 0x1BE498, 0x20)` (`movw/movt r1,#0x1BE498` at `0x74F30/34`,
`bl memcmp` at `0x74F3C`). The 0x20-byte constant is
**`20 1f 1e … 03 02 01`** — exactly the header block at trailer `+0x100`.
So the "OTA header" is **`[T+0x100, T+0x500)`** (the last 0x400 bytes of the
file). Return codes: 1 = file missing, 4 = open fail, 7 = magic wrong.

**Header fields** (stock, verified):

| Field | Offset in header (file) | Value |
|---|---|---|
| magic | `+0x00` (`T+0x100`) | `20 1f … 01` |
| tool version | `+0x20` (`T+0x120`) | `"0.001.000"` (minor 1 ≠ 0) |
| data offset | `+0x30` (`T+0x130`) | **0** |
| data length | `+0x34` (`T+0x134`) | **`T` = 0x09E1D16A** |
| signature offset | `+0x50` (`T+0x150`) | **`T`** |
| signature length | `+0x54` (`T+0x154`) | **0x100** |
| hash type | `+0x58` (`T+0x158`) | **1 → SHA-256** (md id `0x2A0`, digest 0x20) |
| crypto type | `+0x5C` (`T+0x15C`) | **1 → RSA** (jump table `0x75790[0..3] → 0x757C0`) |

**Hash.** `gen_check_data(path, hdr, buf, &digest, &len, arg6)`:
hash type `hdr+0x58`; reads `hdr+0x34` bytes from `hdr+0x30` (words
`E5933034`/`E5932030` at `0x75134/0x75174`) → **`[0,T)`**; then
`fseek(S - arg6 - 0x400)` (`E59B3008`/`E0633002`/`E2433B01` at `0x75268/6C/70`)
and hashes 0x400 bytes; finalizes. The core passes **`arg6 = 0`**
(`0x75C98/9C` stack arg from the core's second argument; the thread passes 0 at
`0x761FC–0x76204`), so the second block is **`[T+0x100, T+0x500)`** — the header.
**Signed data = `[0,T) ‖ [T+0x100, T+0x500)` = the whole file except `V`.**

**Verify.** `sig_verify(path, digest, pkey, hdr+0x50, sigbuf)`:
`fseek(hdr+0x50 = T)`, `fread(hdr+0x54 = 0x100)` → `V`; hash type 1 selects
NID_sha256 and 32-byte digest (`0x75670/0x75678`); crypto type 1 selects the
RSA branch (`0x757C0`); the call at `0x757F4` has the exact
`RSA_verify(type, digest, digestlen, sigbuf, siglen, rsa)` shape (success iff 1).
The key is the PEM at `/etc/.bpub.pem` (container and installed rootfs; stock
passes live, so the installed anchor is the same key).

### 2.3 Result codes

Linux-side: 0 = verified; 1 = file missing; 2 = version minor 0 ("lower than
tool version"); 3 = key open fail; 4 = open fail; 5 = key parse/get fail;
7 = magic wrong; 8 = hash/verify failure; 9 = truncate fail. The thread maps
nonzero to a state and replies; the ThreadX side treats **0 = verified**, any
non-zero = verify failure (its `1`, logged `BrokenFW`), and `2` = Linux not up
(`BtTimeout`).

### 2.4 Independent cryptographic proof (not a decompiler inference)

The signature was verified with stock OpenSSL against the extracted public key,
on the exact byte construction above:

| Input | Verdict |
|---|---|
| SHA-256(`file[0:T] ‖ file[T+0x100:T+0x500)`) with `V`, `/etc/.bpub.pem` | **Signature Verified Successfully** |
| data only `[0,T)` | failure |
| whole file `[0,S)` | failure |
| `[0,T) ‖ [T,T+0x400)` (`arg6=0x100`) | failure |
| header minus its magic | failure |
| **T-402 mod** (same construction, stock `V`, `V` byte-identical) | **failure** |

`openssl pkeyutl -pkeyopt digest:sha256` is PKCS#1 v1.5 DigestInfo
verification — the same operation as the `RSA_verify`-shaped call. So the
algorithm, the key and the exact byte range are established by primary
evidence, not by naming.

---

## 3. Q2 — adjudication and the builder-facing spec

| Hypothesis | Verdict | Byte evidence |
|---|---|---|
| **H1 — `V` is a content signature** | **CONFIRMED** | 256-byte `V` at `[T,T+0x100)`; header declares sig offset `T`, length `0x100`, hash 1, crypto 1; the hash covers everything except `V`; stock OpenSSL verification succeeds; four negative controls fail; the mod fails with stock `V` |
| **H2 — pure-FW digest** | **REFUTED** | the hashed range is the container `[0,T)` + header, not the APP part; `sz_pure_fw_path` is only a log field of the notify path |
| **H3 — different additive-sum semantics** | **REFUTED** | the additive sum is not used by this verifier; the gate is a signature |
| **H4 — FFSD_BRN vs CurrVer consistency** | **REFUTED** | the only version parse is the header tool version (`%u.%u.%u`, minor ≠ 0); no copy-to-copy comparison exists here |

### 3.1 Builder-facing spec — what a modified image must carry

1. **Unhashed bytes:** only `V` `[T, T+0x100)`. Everything else — `[0,T)` and
   the header `[T+0x100, T+0x500)` — is hashed.
2. **`V` must be an RSA-2048 PKCS#1 v1.5 SHA-256 signature** of
   **`SHA-256(file[0:T] ‖ file[T+0x100:T+0x500))`**, made with the private key
   matching the camera's `/etc/.bpub.pem`. That key is **not** in any held
   artifact (only the public key is), so a builder cannot recompute `V`.
3. If the key were available, the image must also preserve: the header magic
   `20 1f … 01`; the version string's format and a non-zero minor; and the
   header's self-consistency (`data_off=0`, `data_len=T`, `sig_off=T`,
   `sig_len=0x100`, `hash_type=1`, `crypto_type=1`) because those fields are
   themselves inside the hash and drive the verify parameters.
4. The container's `0x1FC` additive sum must still be `0` for the later updater
   stage (unchanged requirement), but it is **not** what failed live.
5. **Consequence:** for the SD/WiFi update path there are **no admissible
   content modifications** without Fujifilm's private key. The T-402 version
   scheme (2.00.07 vs 2.00.00) never reaches its comparison and is moot for any
   modified image.
6. **C4 caveat (validator):** the third `SetupMenuVersionUpCheck` call site
   `0x40499048` is unguarded, but it re-checks the already-staged
   `H:\FW_TEMP.DAT` with no copy/verify on that path; it stages no bytes and is
   **not** a bypass of the signature. Every staging path (`FUN_405AE02C`, the
   `0x40498E6C` handler) verifies before use.

---

## 4. Q3 — the `[0x40E6696F]` flag: writer census (C-B closes)

The UI fail branch is `flag == 0 || FUN_405AE02C != 2`. The flag byte is
`0x40E65950 + 0x101F = 0x40E6696F`. A census over the APP (movw `#0x101F`
sites + register-offset stores with the `0x40E65950` base literal) finds
**seven** writer instructions, and every one derives the byte from the SoC
card-detect register **`0x1000904C` bit 5, inverted**
(`ldrb r,[…,#0x4c]; eor #0x20; ubfx #5,#1`) — or stores 0 on card-out:

| Writer | Context | Value |
|---|---|---|
| `0x404D4E28` | status-init routine `0x404D4DEC` | `NOT(bit5)` |
| `0x404E8508` | card-in/create handler `0x404E845C` (logs `CardIn_Create`) | `NOT(bit5)` |
| `0x404E8838` | card-out path | **0** |
| `0x404E8A18` | card in/out update routine | `NOT(bit5)` |
| `0x40518000` | mount/card routine | `NOT(bit5)` |
| `0x405C95C4` | status refresh | `NOT(bit5)` |
| `0x405F5B98` | storage/file routine | `NOT(bit5)` |

**Conclusion:** the flag is a card/hardware-state value, **not file-correlated**.
The stock image and the mod were tested on the same inserted card, so C-A was
(by the census's own mechanism) true in both runs; the mod-specific failure is
the content check, i.e. **C-B (the verify) closes**. Residual: a card-state
change between the two live runs could in principle contribute, but the live
sequence (same card, stock then mod, card in) makes that implausible.

---

## 5. Corrections carried from T-404 validation (`a4be367`)

1. **C5 / T-404 §3.2 step 8:** the bare-metal `sscanf` return is unchecked and
   `mov r4,#2` runs unconditionally (`0x405AE27C–0x405AE28C`) — the version
   parse **cannot** reject an image. Step 8 is therefore not a fail condition;
   the verify is the only image-dependent pre-gate check. (This strengthens the
   T-404 narrowing.)
2. **C4:** third gate call `0x40499048` (unguarded, no fresh copy/verify) — see
   §3.1 item 6.
3. **String offsets:** the readable text is `-BtTimeout!` at `0x40BAC754`,
   `-BrokenFW!` at `0x40BAC77A`, `-Copy Failed!` at `0x40BAC79F`; the
   `0x40BAC73E/764/789` cites are the ESC-prefixed format starts.
4. **`sz_ota_fw_path`** is logged from the getter `0x404CA2D4`; the notify
   function `0x404CA33C` (index record `0x404CA330` is its three-instruction
   tail) logs `sz_pure_fw_path`.

---

## 6. Per-link grades

| Link | Grade | Evidence |
|---|---|---|
| `AbilityWiFi` is the Linux-side verifier | **CONFIRMED** | ELF/arch, `HceWiFi_OTA_FW_SignatureVerify*` strings, IPC dispatch `0x760B0` |
| Header = last 0x400 bytes, magic `20…01` | **CONFIRMED** | `0x74EC4–0x74F3C`; constant `0x1BE498` |
| Signed range `[0,T) ‖ [T+0x100,T+0x500)` | **CONFIRMED** | code (`0x75008`, `arg6=0`) + OpenSSL positive/negative set |
| `V` = RSA-2048 PKCS#1 v1.5 SHA-256 signature | **CONFIRMED** | stock verifies; four controls fail; RSA branch `0x757C0/0x757F4` |
| Trust anchor `/etc/.bpub.pem` (RSA-2048) | **CONFIRMED** | path constant; stock verifies with it |
| Result codes 0/non-zero; ThreadX 1/2 | **CONFIRMED** | `0x74DC8`/`0x74F7C`/`0x75008`/`0x75540` returns; T-404 §4 |
| ThreadX↔Linux IPC-ID bridge | **PROVISIONAL** | both ends located (`0xF901`/`0xFC000200` ↔ `0x0B001000`); mapping untraced |
| Mod's live failure = this verify | **CONFIRMED** (by elimination on the Boot handler) | the observed dialog is the Boot handler `0xF6000031` fail branch; its conditions are `flag==0` (card-state, §4) or `FUN_405AE02C != 2`; copy is same-size, the parse cannot fail (C5), and the content fails the signature |
| Stock's live pass through the same verifier | **PROVISIONAL** (plan-critic E5 transfer) | the stock signature verifies offline (CONFIRMED); the live OlderVer refusal is consistent, but the transfer assumes handler identity, third-site exclusion and callee path-independence — corroborative, not load-bearing for the mod attribution |
| Mod cannot pass without the private key | **CONFIRMED** | signature over everything except `V`; private key absent from held artifacts |
| `V`'s semantics were previously "non-verifier" (T-401) | **REFUTED at system level** | T-401's held-slice negative stands; the consumer is the unheld Linux userspace |

---

## 7. Reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research

# carve (verified against the superblock and pinned hashes) + unpack + manifest
.venv/bin/python3 scripts/disassembly/t405_carve_rootfs.py

# code map + end-to-end signature proof + Q3 census
.venv/bin/python3 scripts/disassembly/t405_verifier_map.py
.venv/bin/python3 scripts/disassembly/t405_verifier_map.py --self-test
```

Mutants (all caught): second-block base (`arg6 0→0x100`), data offset `0→4`,
hash type `1→0` (SHA-224), signature offset `T→T+1`, magic byte flip; flag
base `0x40E65950→0x40E65954`, flag offset `0x101F→0x101E`.
The scripts never execute an extracted file; `openssl` only reads the digest,
signature and PEM files.

---

## 8. Next smallest experiment

**Trace the post-confirm handoff of `H:\FW_TEMP.DAT` to the actual writer**
(from the UI's `0x405AEDAC` → `0x405ADE18` and the APP `[CardUpdate]` engine) and
determine whether the staged file is re-verified at flash time or handed to the
first stage as-is. That decides whether the signature gate is **end-to-end** or
only a pre-check (and whether a TOCTOU window exists between verify and write).
It is offline and in-slice. Any route that reaches the first stage's card update
without this Linux verifier is a **strategy decision for the owner**, not an
offline finding: the first stage's own check is the additive sum (T-401), and
the `.brn` card-ISP route remains forbidden by the standing rule.

---

## 9. Blind spots (scoped)

1. The ThreadX↔Linux IPC-ID mapping is inferred from both ends, not traced.
2. The live session had no `nFWVerifyState` log; the attribution rests on the
   stock/mod sequence and the Q3 census.
3. The installed NAND rootfs was not read; the extracted (container) rootfs key
   is shown to be the verifying key by the stock signature test.
4. Only the container's SquashFS was materialized, per the approval; the WiFi
   module's own firmware and other compressed regions were not inspected.
5. Static analysis only: no extracted file was executed.

*Offline, read-only. Report defects; do not fix. The lead owns canonical grades
and the Linear record.*
