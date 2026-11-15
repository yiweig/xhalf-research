# T-118 — Cryptographic capability and update-authentication inventory (2.00 UPD + APP)

Task-owned, **offline / read-only static analysis only**. No firmware execution, emulation, extraction,
device/SD/USB action, flashing, key recovery, signature forgery or authentication circumvention.
No network. No legacy repository. Unique outputs: this report, `scripts/disassembly/t118_scan.py`,
`scripts/disassembly/t118_verify.py`.

Notion task: <https://app.notion.com/p/4197cf2cb5138111a2a6cbd1cfa3a303>

---

## 0. Verdict (short)

**The approved artifacts do not contain public-key verification, and an offline authentication check of
stock firmware cannot be constructed from them.**

- **No asymmetric, symmetric-block or SHA-family implementation exists in either approved slice**
  (RSA / ECDSA / ECDH / AES / DES / ChaCha / SHA-1 / SHA-2 / SHA-3 / HMAC). This is supported by four
  independent lines of evidence: exact crypto-constant census, symbol/string census, a bound on 64-bit
  multiply instructions inside indexed code, and the absence of any PKCS#1 / ASN.1 / X.509 material.
- **The only general-purpose hash present is MD5**, in the APP slice, and both of its external callers
  hash **stack strings** (a UUID-derived identifier and a `ui_ViewFilmCam.c` UI input), not firmware bytes.
- **Update-time integrity is checksum-only and magic-string based**: an additive 32-bit word checksum over
  container content, ASCII section magics (`SUNP BURN FILE`, `DRAMPAR3`, `RawCBoot`), and a byte-for-byte
  read-back compare after each write. Every "signature"/"verify" string **traced here** resolves to one
  of those three mechanisms at instruction level; the remaining ones show the same numeric-magic/log
  pattern (DETECTED, not individually traced).
- **WiFi-module firmware "verify" is delegated over IPC** to the WiFi/BT subsystem; the APP does not hash
  that image itself.
- **The 0x500 trailer (H4) has no consumer in either slice.** The artifact that would consume it — a
  pre-updater / boot-ROM verification stage — is not among the approved inputs, and no key, certificate or
  signature-format descriptor exists in UPD or APP. H4 therefore remains **untestable**, not refuted.

**Stop condition met:** within the approved inputs the crypto-relevant capability is strings/constants-free
of asymmetric primitives and contains no update binding for a signature. Result reported as
**PASS (bounded negative) / INCONCLUSIVE (universal absence)**, with the exact missing artifacts listed in §8.

---

## 1. Inputs, provenance, tools

| label | path | size | SHA-256 | original range |
|---|---|---|---|---|
| UPD | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 = `0xA2A00` | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | `[0x000200,0x0A2C00)` |
| APP | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 = `0xE38400` | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | `[0x8FE3D20,0x9E1C120)` |
| INDEX | `research/tooling/firmware-2.00-app-index.json` | 13,410,674 | `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` | 27,683 records, 38.5 % byte coverage |

All three hashes/sizes were recomputed by both scripts (verify checks `A1`–`A3`). `f` = slice offset;
UPD source offset `orig = f + 0x200`; APP `orig = f + 0x8FE3D20`; working `VA = 0x40000000 + f`
(**PROVISIONAL** link hypothesis inherited from T-033/T-034/T-108 — physical mapping still UNKNOWN).
All ranges below are **end-exclusive** slice-local `[start,end)`.

Tools: Python 3.14.6, Capstone 5.0.7 (`CS_ARCH_ARM`, `CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN`),
shared `scripts/analysis/xhalf.py` (hash-pinned loader, `FunctionIndex`, A32 `_ldr_literal_fields`,
`_mov16_fields`, `branch_target`) and `scripts/analysis/locate.py` (index queries). REA was **not**
used: UPD has no function index, and the APP questions were answered with targeted Capstone windows plus
index metadata, so a Ghidra import would not have added decision value. No new extraction was performed.

| artifact | SHA-256 |
|---|---|
| `scripts/disassembly/t118_scan.py` | `500538e7e031dd5bd633094759cfe1a2ceb3587b4ba03307c4041fa0e3c4ecb9` |
| `scripts/disassembly/t118_verify.py` | `294c11d233c96ddce94f53dc7d0cd243ab47b6eeb2f3569b1b047fb16cf156c2` |

`t118_verify.py` output: **59/59 checks passed, exit 0**. The check count is not offered as proof of the
functional labels; §9 lists what the searches do **not** cover and §10 maps each check to a claim.

Reproduce:

```bash
python3 scripts/disassembly/t118_scan.py strings            # token census
python3 scripts/disassembly/t118_scan.py consts             # exact crypto-constant census
python3 scripts/disassembly/t118_scan.py refs   --slice upd --va 0x40094e3e
python3 scripts/disassembly/t118_scan.py dis    --slice upd --start 0x19c20 --end 0x19db0
python3 scripts/disassembly/t118_scan.py codecensus --slice app
python3 scripts/disassembly/t118_verify.py
```

---

## 2. Method and grade vocabulary

1. **String census** over printable ASCII runs ≥6 bytes with a narrow crypto token list (RSA/AES/SHA/
   MD5/HMAC/ECC/ASN.1/certificate/library names/secure-boot/DRBG), in both slices.
2. **Exact constant census** for 30+ well-known byte/word signatures (AES S-box and inverse S-box,
   SHA-256 K and H0, SHA-1 H0 and K, SHA-512 H0, MD5 IV and T table, CRC32/CRC32C tables, PKCS#1 v1.5
   `DigestInfo` DER prefixes for MD5/SHA-1/SHA-256/384/512, `rsaEncryption`/`sha*WithRSA`/`ecPublicKey`/
   `prime256v1`/PKCS#7 OIDs, PEM marker, P-256 / secp256k1 / Curve25519 / Ed25519 constants, TEA delta,
   ChaCha sigma, Blowfish P0, HMAC ipad/opad runs). Every detector is self-tested against an embedded
   control (`B1`, `B2`).
3. **Instruction-level confirmation** of each candidate mechanism with a second decoder (Capstone) and
   mechanical recomputation of LDR-literal targets, branch targets and pool words (`t118_scan.py refs`
   implements an index-independent literal/MOVW/MOVT reference scan; `dis` resolves pool operands).
4. **Code-scoped bignum bound**: `UMULL/UMLAL/SMULL/SMLAL` counts restricted to the indexed function
   extents, with the mask cross-checked against Capstone (`J2`).

Grades follow AGENTS.md: **CONFIRMED** = reproduced from primary bytes; **PROVISIONAL** = bytes confirmed,
functional label inferred; **DETECTED** = a pattern matched, not proof of a component; **UNKNOWN** =
insufficient evidence. "Absent" claims are always scoped to the two slices and the stated search.

---

## 3. Capability map (what is present)

| # | Mechanism | Slice | Address / range | Evidence | Grade | Category |
|---|---|---|---|---|---|---|
| 1 | MD5 init (IV store) | APP | `0x405B5C38–0x405B5C64` | stores `67452301/efcdab89/98badcfe/10325476` from pool `0x5B5C68..0x5B5C78`; `bx lr` | CONFIRMED bytes | misc / identifier hashing |
| 2 | MD5 compression | APP | `0x405B5C78–0x405B5DB0` | 64-step loop, F/G/H/I selectors, `ldr r7,[fp,r3,lsl#2]` T-table, `add r5,r2,r5,ror r4` rotate, `bne` backedge at `0x5B5D7C` | CONFIRMED bytes | misc |
| 3 | MD5 update | APP | `0x405B5DB8–0x405B5E64` | 64-bit length `ldrd/strd`, 0x40-byte block, calls `0x405B5C78` at `0x5B5E44` | CONFIRMED bytes | misc |
| 4 | MD5 final | APP | `0x405B5E64–0x405B5F40` | padding/finalise, writes 16-byte digest | CONFIRMED bytes | misc |
| 5 | MD5 of a NUL-terminated string | APP | `0x405B5F44–0x405B5F94` | `strlen`-shaped `0x40008CAC`, update, final, `memcpy` 0x10 bytes to out | CONFIRMED bytes; role PROVISIONAL | misc |
| 6 | MD5 round-constant table | APP | `0xBE1D08` (32-byte prefix at least) | exact `d76aa478 e8c7b756 242070db c1bdceee…`; loaded via pool `0x5B5DB0` from `0x405B5CB4` | CONFIRMED | data |
| 7 | Reflected CRC32, table-driven | APP | `0x40648B34–0x40649158` (`FUN_40648b34`, index) | `mvn r6,r0` init, `ldrb; eor; and #0xff; ldr [tbl,r1,lsl#2]; eor r6,r1,r6,lsr#8` at `0x40648B70–0x40648B8C`; table `0x40C14928`; modulo-22 unroll uses `0xcccccccd` | CONFIRMED bytes; purpose UNKNOWN | misc / integrity (non-crypto) |
| 8 | Second CRC32 table copy | APP | `0xB33320` | exact reflected-CRC32 table prefix | **DETECTED** only | data |
| 9 | Additive 32-bit word checksum | UPD | `0x4006B130–0x4006B190` | `ldr r5,[ip],#4; add r0,r0,r5` + byte-tail `add r0,r0,r4,lsl ip`; call sites `f=0x2490,0xF990,0x1C868,0x1CE20,0x1CF44,0x1D538` | CONFIRMED | **update integrity** |
| 10 | Additive 16-bit byte-sum | UPD | `0x4006B108–0x4006B130` | `ldrb; add r2,r2,ip` loop, `uxth r0,r2` | CONFIRMED bytes | misc / console |
| 11 | Hardware 16-bit register read | UPD | `0x4006B194–0x4006B19C` | `ldr r3,=0x10004000; ldrh r0,[r3,#0x54]` | CONFIRMED bytes; semantics UNKNOWN | misc |
| 12 | Container magics | UPD | `0x400944FC…` `SUNP/ICAT BURN FILE`, `HDR 1/2/3` | strcmp-shaped at `0x167C0+`; reused in APP `0x405AE134` | CONFIRMED (T-034 + I1) | **update integrity** |
| 13 | DRAM-parameter magic `DRAMPAR3` | UPD | check at `0x19C3C–0x19C90` | `strlen` then `strncmp`-shaped `0x40088178` against literal `0x4008F1AD "DRAMPAR3"`; non-zero ⇒ `DRAMPARA sign err` | CONFIRMED | **update integrity** |
| 14 | Post-write read-back compare | UPD | `0x179C0–0x17A28` (inside `0x176CC`) | driver write op `[obj+0x60]` op=5, then `memcmp`-shaped `0x40088178` of the same chunk; mismatch ⇒ `[CardUpdate]verify fw failed` and buffer dumps via `0x4007BF4C` | CONFIRMED | **update integrity** |
| 15 | RawC/RawCBoot section check | UPD | `0x1C840–0x1C898` | 8-byte magic `"RawCBoot"` (`memcmp` `0x40088178`), then `0x4006B130` checksum over `0x1000` bytes; fail ⇒ `chksum NG` | CONFIRMED | **update integrity** |
| 16 | APP SD-firmware detection | APP | `0x405AE02C–0x405AE310` (`FUN_405ae02c`) | reads `H:\FW_TEMP.DAT` header 0x20 bytes, `memcmp` vs `SUNP BURN FILE` (`0x40022528`), allocates 0x1F00 B (malloc-shaped `0x4006F450`), reads 0x1EFF B, scans for `FFSD_BRN:` prefix, logs `project/SECRET_PATTERN/ulNewVer` | CONFIRMED window; role PROVISIONAL | **update (camera) detection** |
| 17 | WiFi FW OTA verify | APP | `0x40583FC0–0x4058408C` (`NetLib_Wifisystem_OTAFWVerify`) | logs `Verify OTA FW [%s] [%d]`, calls IPC `0x40400C64` with handle `0xFC000200`, timeout `0x7530`; state returned, logged as `nFWVerifyState` | CONFIRMED delegation; peer behaviour UNKNOWN | networking (WiFi module) |
| 18 | Multiboot stage checksum | APP | `0x4000F064–0x4000F36C` window (prologue `0xE92D4FF0`, tail `b 0x4000C464`) | loop over stages (`stg:%d`), verify hook `[0x40000BC0+8]` via `0x4000EFE4`, final hook `[0x40000BC0+0xC]`; failures log `stg%d chksum err` / `final chksum err`; a hook return of `0x12345678` logs and stores `1` to `0x1000003C`, then self-loops | CONFIRMED code shape; hook implementation and `0x12345678` semantics UNKNOWN | **boot integrity (non-crypto)** |
| 19 | "Signature" diagnostics (`signature = [0x%x]`, `NAND header signature err`) | UPD/APP | strings only | always printed with a numeric value; no key, no digest, no compare against external material was found in surrounding code | **DETECTED**; meaning PROVISIONAL (magic word) | diagnostics |

Nothing in this table consumes a public key, certificate, or keyed MAC.

---

## 4. Asymmetric / public-key verification: systematic negative

Four independent searches failed to find any asymmetric primitive, and each search was validated with a
positive control inside the same code path.

**4.1 Exact constants (`consts`, checks `C1`–`C18`, `D1`)**

| constant class | UPD hits | APP hits |
|---|---|---|
| AES S-box / inverse S-box (256 B) | 0 | 0 |
| SHA-256 K (first 8 and last 4 words) / H0 | 0 | 0 |
| SHA-1 H0 / K (4 words) | 0 | 0 |
| SHA-512 H0 | 0 | 0 |
| PKCS#1 v1.5 `DigestInfo` (MD5/SHA-1/SHA-256/384/512) | 0 | 0 |
| ASN.1 OIDs `rsaEncryption`, `sha1/sha256WithRSA`, `ecPublicKey`, `prime256v1`, PKCS#7 signedData | 0 | 0 |
| PEM `-----BEGIN` | 0 | 0 |
| P-256 `p,n,b,Gx`, secp256k1 `p,n`, Curve25519 `p`, Ed25519 `d` | 0 | 0 |
| CRC32C table, TEA delta, ChaCha/Salsa sigma, Blowfish P0 | 0 | 0 |
| PKCS#1 v1.5 block-type-1 run `00 01 FF FF FF` | 0 | 6 (none inside an indexed function; no code binding shown) |

Controls: MD5 IV and MD5 T table *are* found (`E1`,`E2`), the reflected CRC32 table *is* found twice
(`E5`), and both `find_all` self-tests pass (`B1`,`B2`). The six `00 01 FF FF FF` runs in APP (`0xAF0806`, `0xAF093A`, `0xB1950C`, `0xE362A5`, `0xE363E4`,
`0xE363ED`) all lie outside every indexed function, so no consumer is demonstrated (unindexed bytes
are a blind spot). A single `0x5A827999` hit in APP at `0xE1A738`
is not SHA-1: it sits inside a run of 16-bit DSP coefficients (`5a82 5a82`, `6ba2 6ba2`, `4c1b f828`)
and the other three SHA-1 constants are absent. One apparent "pkcs7" string match was a false positive
inside mangled C++ symbols (`…EPKcS7_` → `epkcs7`); the corrected pattern (`\bcertificate\b`, `x509`)
has no match at all.

**4.2 Symbols and strings (`F-*`, `G1`, `G2`)**

No `mbedtls`, `mbed tls`, `polarssl`, `wolfssl`, `openssl`, `libcrypto`, `tomcrypt`, `tinycrypt`,
`micro-ecc`, `atecc`, `se050`, `RSA`, `RSASSA`, `AES`, `rijndael`, `SHA-1/256/512`, `HMAC`, `X.509`,
`certificate`, `OTP`, `efuse`, `HUK`, `secure boot` string exists in either slice. `ECC` strings are all
NAND BCH ECC (`Test_NandBCHIDRW`, `possible wrong ECC`, …); `certificate`/`rot` findings were symbol
noise or unrelated UI text.

**4.3 Bignum instruction bound (`J1`)**

A 2048-bit modular exponentiation needs thousands of 32×32→64-bit multiplies inside a few KB.
Restricted to the 27,683 indexed function extents, the whole APP contains **325** `UMULL/UMLAL/SMULL/SMLAL`
instructions in total, with a **maximum of 9 in any single function** (`0x407323EC`, a 64-bit timer
conversion multiplying by `0x0BEBC200`). In UPD, at most **44** aligned words anywhere in the 666 KiB
decode as mul-long (whole-file upper bound, data included), with a maximum of 9 in any 4 KiB window.
The mask was cross-checked against Capstone on a coded window (`J2`). This is quantitatively
inconsistent with RSA/ECC field arithmetic, not merely "no strings".

**4.4 Update binding**

No caller chain links any digest routine to firmware bytes:
- `0x405B5F44` (MD5-of-string) has exactly two external callers: `0x404B5668` (`ui_ViewFilmCam.c`,
  `MD5 hash` / `input : %s` / `output :` logging, call site `0x404B5C6C`) and `0x40514028`
  (builds `"%s%s%s"` from a UUID pair `95d2e16c-…` / `071f28a1-…` and hex-encodes two 16-byte digests).
  Both hash **stack strings**.
- The CRC32 routine `0x40648B34` has **0 direct callers and 0 callees in the index** and no string
  references; it is not reachable from any observed update path (bounded negative — indirect callers
  are a blind spot).
- Neither slice contains any code that opens `FPUPDATE.DAT`, reads a signature-sized blob, and calls a
  digest or bignum routine: the SD-side handler (§6) only reads a 0x20-byte header and scans 0x1F00
  bytes for `FFSD_BRN:`.

**Grade: CONFIRMED (bounded)** — no public-key verification exists *in these two images*. This does not
speak for the boot ROM or any stage outside the approved slices (§8).

---

## 5. What the update path actually verifies (UPD)

The T-034/T-035 chain is unchanged; T-118 adds the verification semantics at instruction level.

```
card BRN file (data)
  └─ 0x40016F3C read whole file into heap buffer
      └─ 0x40016758 container parser: "SUNP/ICAT BURN FILE", "HDR 1/2/3"
          └─ 0x4001831C CardUpdate engine
              ├─ 0x4006B130  additive 32-bit checksum over content; sum==0 -> proceed
              │            (len clamped to file-derived capacity; over-range -> 0x40017654)
              ├─ DRAM parameter stage: "DRAMPAR3" magic compare (0x40088178)
              ├─ RawC stage: "RawCBoot" magic (8 B) + additive checksum over 0x1000 B
              ├─ Firmware1/2 stage: driver op=5 write + memcmp read-back of every chunk
              ├─ disk image stage: sector write + read-back verify
              └─ backup-file stage: filesystem write + read-back verify
```

Executed-and-verified facts (all recomputed by `t118_verify.py`):

- `0x4006B150 = 0xE49C5004` (`ldr r5,[ip],#4`), `0x4006B154 = 0xE0800005` (`add r0,r0,r5`),
  `0x4006B158 = 0xE15C0004` (`cmp ip,r4`) ⇒ **additive, no carry, no polynomial, no key**.
- `0x19C48 = 0xE51F17C0` → pool `0x19490 = 0x4008F1AD` = `"DRAMPAR3"`; `0x19C50 = 0xE51F37BC` →
  `0x1949C = 0x40088178`; non-zero comparison result branches to the `DRAMPARA sign err` log.
  So the word "sign" in the string is the *section marker*, not a cryptographic signature.
- `0x179D8 = 0xE59F3190` → `0x17B70 = 0x40088178` (memcmp-shaped), then `0x179F8` → printf
  `0x40094773 "[CardUpdate]verify fw failed :%d-%d."`; the compared operands are the source chunk and
  the driver read-back destination (`sp+0x10` vs `sp+0x24`, same length `r7`).
- `0x1C850 = 0xE3A02008` (8-byte magic compare) and `0x1C868 = 0xEB013A30` → `0x4006B130`.

The console commands `chksum` / `chksum32` / `chksumhw` (name table at `0x9CFC0..0x9D010`) all dispatch
to the same handler `0x4000243C`, which parses an address/length, calls `0x4006B130`, and prints
`checksum(0x%08x+0x%x) 32:0x%08x, 8:0x%04x`. There is no hash-engine command.

---

## 6. APP-side update, staging and "FW verify"

**6.1 SD firmware detection (`FUN_405ae02c`, `0x405AE02C–0x405AE310`).** Prepares a 0xB4-byte buffer,
invokes `0x401316B8` on `D:\FPUPDATE.DAT` (purpose PROVISIONAL: existence/removal check), and on
`H:\FW_TEMP.DAT` reads the first `0x20` bytes, compares 0x0E bytes with
`"SUNP BURN FILE"` at `0x405AE134` → `0x40022528`, copies a 4-byte field, allocates `0x1F00` bytes
(malloc-shaped `0x4006F450`), reads `0x1EFF` bytes into it (`0x4013F598`), then scans for the
`"FFSD_BRN:"` prefix and parses version fields
(`ulNewVer/ulNewSubVer/ulNewReVer`) and a `SECRET_PATTERN` log field. **No digest or signature call
appears in this window** (`I1`, `I2`). "SECRET_PATTERN" is a log label for a BRN prefix string, not key
material.

**6.2 Version-up state handler (`0x498B80–0x4992E0` window; start not fixed).** Logs
`SetupMenuVersionUpHandler`, invokes `0x401316B8` on `D:\FPUPDATE.DAT` (purpose PROVISIONAL), calls
`0x40583FC0` on `H:\FW_TEMP.DAT`, and prints `nFWVerifyState: 0x%02X`. Its state byte drives UI and
reboot/reset actions; no cryptographic check is visible in the inspected window.

**6.3 WiFi FW "verify" (`NetLib_Wifisystem_OTAFWVerify`, `0x40583FC0–0x4058408C`).** Logs
`Verify OTA FW [%s] [%d]`, locks a mutex-shaped pair (`0x40582CDC/0x40582D24`), queries a state via
`0x404CA1DC`, then issues an IPC call `0x40400C64(0xFC000200, fd, 0x7530, &state)` and logs the
returned state. The APP therefore does **not** compute a digest of the WiFi image; verification is
delegated to the WiFi/BT subsystem (`I3`, `I4`). What the peer does is **UNKNOWN**.

**6.4 Multiboot staging verification (`0x4000F064–0x4000F36C` window).** Iterates stages
(`stg:%d`), calls `0x4000EFE4`, which tail-loads a function pointer from `[0x40000BC0+8]` and calls it
with `(ptr, len)`; after the loop it calls `[0x40000BC0+0xC]`. Failures log `stg%d chksum err`
(`0x40ADC48C`) or `final chksum err` (`0x40ADC4BB`). If a hook returns `0x12345678`, the code logs and
stores `1` to `0x1000003C` (the same register T-034 recorded on the card-BRN path) and then self-loops;
the meaning of that sentinel is **UNKNOWN**. The ops table `[0x40000BC0,0x40000BD0)` is **all zero in
the image**, so the verifier implementation is runtime-installed and is **UNKNOWN**. This is a checksum
hook by name and call shape only; no asymmetry is involved.

---

## 7. Function index (T-118 additions, bounded)

| VA (f) | role (tentative) | evidence | confidence | xrefs |
|---|---|---|---|---|
| `0x405B5C38` (`0x5B5C38`) | MD5 init | IV stores, `bx lr` | CONFIRMED bytes; label PROVISIONAL | intra-cluster |
| `0x405B5C78` (`0x5B5C78`) | MD5 compression | T-table load, 64-step loop, rotate | CONFIRMED bytes | callers `0x405B5DB8`, `0x405B5E64` |
| `0x405B5DB8` (`0x5B5DB8`) | MD5 update | length `ldrd/strd`, block loop, BL transform | CONFIRMED bytes | callers `0x405B5E64`, `0x405B5F44` |
| `0x405B5E64` (`0x5B5E64`) | MD5 final | padding, digest store | CONFIRMED bytes | caller `0x405B5F44` |
| `0x405B5F44` (`0x5B5F44`) | MD5 of C string | `strlen`+update+final+`memcpy 0x10` | CONFIRMED bytes; role PROVISIONAL | callers `0x404B5668`, `0x40514028` |
| `0x40648B34` (`0x648B34`) | CRC32 (reflected, table) | `mvn` init, byte loop, `eor r6,r1,r6,lsr#8`, table `0x40C14928` | CONFIRMED bytes; purpose UNKNOWN | 0 indexed callers/callees |
| `0x405AE02C` (`0x5AE02C`) | SD firmware header detect/parse | `SUNP BURN FILE` memcmp, 0x1F00 read, `FFSD_BRN:` scan | CONFIRMED window; role PROVISIONAL | 0 indexed callers (indirect/unknown) |
| `0x40583FC0` (`0x583FC0`) | WiFi-module OTA FW verify (delegating) | `Verify OTA FW`, IPC `0x40400C64` | CONFIRMED bytes; peer UNKNOWN | indexed callers `0x404869CC`, `0x405AE02C` |
| `0x4000EFE4` (`0xEFE4`) | runtime verify-hook trampoline | `ldr [0x40000BC0+8]; blx` | CONFIRMED bytes; target UNKNOWN | called from multiboot staging |
| `0x4000243C` (`0x243C`) | `chksum*` console handler | parses args, calls `0x4006B130`, prints 32/8-bit forms | CONFIRMED bytes | via command table `0x9CFE0` |
| `0x4006B130` (`0x6B130`) | additive 32-bit checksum | `ldr/add` loop + byte tail | CONFIRMED (also T-034) | 6 UPD call sites |
| `0x4006B108` (`0x6B108`) | additive 16-bit byte sum | `ldrb/add` loop, `uxth` | CONFIRMED bytes | console/HW helper |
| `0x4006B194` (`0x6B194`) | 16-bit register read | `ldrh [0x10004054]` | CONFIRMED bytes; semantics UNKNOWN | none found |

No other function in either slice references a crypto constant or crypto symbol, within the searches of §4.

---

## 8. Answer to the authentication question, and exactly what is missing

**Can public-key verification be established?** *No.* Neither approved image contains a verifier, a key,
a certificate, a signature-format descriptor or a bignum implementation.

**Can an offline authentication check of stock bytes be established?** *No with today's inputs.* To test
H4's 256-byte trailer offline with reproducible scripts, all three of the following must exist and none
does:

1. **The verifying stage.** The consumer of the 0x500 trailer is not in UPD (`[0x200,0xA2C00)`) or APP
   (`[0x8FE3D20,0x9E1C120)`). Both slices' update code consumes `SUNP/ICAT BURN FILE` .brn content and
   checksums; neither reads a 256-byte blob or an external key. The natural candidates are the boot ROM /
   first-stage loader (not extracted, not approved) or a pre-updater stage outside these ranges.
2. **The public key or certificate**, or the exact curve/parameter set. No 128/256-byte modulus-like
   constant, no `(n,e)` pair, no OID, no PEM/DER blob exists in either slice.
3. **The exact signed byte range and signature encoding** (raw 256 B? PKCS#1 v1.5? PSS? which hash?).
   T-001's plain-digest tests already failed (historical), and T-118 finds no hashing/verification code
   that could define the format; T-117 owns the trailer structure.

Consequently **H4 stays PROVISIONAL/UNKNOWN and untestable**, not refuted. Any claim that the update is
"cryptographically authenticated" is unsupported by these artifacts: authentication here is a
**non-keyed additive checksum plus magic strings plus read-back compare**, which detects corruption and
naive edits but is not a signature and is trivially recomputable by anyone who can write the file.

---

## 9. Bounded negatives and blind spots (explicit)

| Negative | Exact scope | Blind spots |
|---|---|---|
| No RSA/ECC/AES/SHA/HMAC constants | exact byte/word signatures listed in §4.1, both slices, full-file scan | table could be split/obfuscated, XOR-masked, or generated at runtime; constants computed by formula are not matched |
| No crypto library/primitive names | printable ASCII runs ≥6, both slices; UTF-16 not scanned | wide (UTF-16) strings, compressed regions, and strings split across literals are not covered |
| No bignum code | 64-bit-multiply counts inside **indexed** extents (38.5 % of APP) and whole-file upper bound in UPD | 61.5 % of APP is unindexed; a routine in unindexed bytes or reached only indirectly would be missed; hand-written shift/add modexp without `umull` is not excluded |
| No update binding to MD5/CRC32 | direct `BL`/`BLX(imm)` call graph of the index plus index-independent literal scan | computed/indirect calls, function-pointer tables, and the runtime-installed multiboot hook are not resolved |
| Trailer has no consumer | both slices | boot ROM / pre-updater stage not present; deliberately out of scope for T-117/T-120 |
| CRC32 table at `0xB33320` unreferenced | LDR-literal, MOVW/MOVT and PC-relative ADD/SUB scans | `ADR`-style or table-offset addressing not covering this copy; it may be dead data |
| "No signature verification in WiFi OTA" | inspected window `0x40583FC0–0x4058408C` | verification may happen entirely in the WiFi chip; peer state is UNKNOWN |

No negative here is a universal absence statement. Each is "not found by this search in this slice".

---

## 10. Claim ledger

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| T118-C1 | Slice and index sizes/hashes match the assignment | **PASS** | CONFIRMED |
| T118-C2 | No AES/SHA-1/SHA-2/SHA-3/HMAC/DES/ChaCha constants in UPD or APP | **PASS** | CONFIRMED (bounded to listed signatures) |
| T118-C3 | No PKCS#1 `DigestInfo`, ASN.1 OID, PEM, X.509, P-256/secp256k1/Curve25519/Ed25519 constant | **PASS** | CONFIRMED (bounded) |
| T118-C4 | No RSA/ECC/AES/SHA library or symbol names in either slice (ASCII) | **PASS** | CONFIRMED (bounded; UTF-16 not scanned) |
| T118-C5 | Indexed APP code contains 325 mul-long instructions, max 9 per function; UPD has ≤44 mul-long words (whole-file upper bound) and ≤9 per 4 KiB | **PASS** | CONFIRMED (index coverage 38.5 %; UPD count includes data) |
| T118-C6 | MD5 is implemented in APP (5 functions) and is used only on stack strings | **PASS** | CONFIRMED bytes; purpose PROVISIONAL |
| T118-C7 | Reflected CRC32 implemented in APP at `0x40648B34`; second table copy unreferenced | **PASS** | CONFIRMED bytes; role UNKNOWN |
| T118-C8 | UPD update integrity = additive 32-bit checksum + magics + read-back `memcmp` | **PASS** | CONFIRMED |
| T118-C9 | `DRAMPARA sign err` compares the `DRAMPAR3` magic, not a signature | **PASS** | CONFIRMED |
| T118-C10 | `[CardUpdate]verify fw` messages come from a byte-for-byte read-back compare | **PASS** | CONFIRMED |
| T118-C11 | APP SD firmware detection uses magic + version scan only | **PASS (window)** | CONFIRMED within `[0x5AE02C,0x5AE310)` |
| T118-C12 | WiFi FW OTA verify is delegated over IPC; APP computes no digest | **PASS** | PROVISIONAL (delegation CONFIRMED; peer UNKNOWN) |
| T118-C13 | Multiboot stage verification is a runtime-installed checksum hook, not a signature | **PASS** | CONFIRMED code shape; hook UNKNOWN |
| T118-C14 | No public-key verification of camera firmware in UPD or APP | **PASS (bounded)** | CONFIRMED for these images; universal absence INCONCLUSIVE |
| T118-C15 | An offline stock-firmware authentication check can be built from approved artifacts | **FAIL** | positively unsupported: no verifier, no key, no format |
| T118-C16 | The 0x500 trailer is consumed/verified by code in UPD or APP | **INCONCLUSIVE** | no consumer found; verifying stage outside approved inputs |
| T118-C17 | The traced "signature" strings denote cryptographic signatures | **FAIL** | contradicted for `DRAMPARA sign`/`NAND header signature`/`signature = [0x%x]` (numeric magic); other occurrences not individually traced |

Proposed canonical-grade changes (for the lead, not applied here): add T118-C2–C9 and C11 as a
"Cryptographic capability (2.00 UPD/APP)" confirmed finding; keep H4 PROVISIONAL with the added note that
no verifier exists in the two approved images; record T118-C15 as a failed route rather than an unknown.

---

## 11. Per-mechanism next discriminating check

| Mechanism | Next smallest check that would change the conclusion | Cost |
|---|---|---|
| RSA/ECC verify | Obtain approval to read a **pre-updater/ROM region** (or vendor boot documentation via T-120) and re-run `consts` + `codecensus` there. A 256-byte modulus with `e=65537` and a PKCS#1 v1.5 `DigestInfo` compare would be decisive. | one bounded scan |
| MD5 purpose | Resolve the two callers' outputs to their consumers (SSID/UUID derivation vs. file naming) with `locate.py callers` one level up — only if the answer changes any execution/recovery decision | ~4 functions |
| CRC32 `0x40648B34` | Find its installer/caller via pointer tables (it has zero direct callers); if it is the multiboot hook target, that names the boot verifier | pointer-table scan |
| Multiboot hook | Locate the writer of `[0x40000BC0+8]` / `+0xC` (search stores to `0x40000BC8/0x40000BCC`); the stored function identifies the boot-time verifier | ~2 functions |
| WiFi OTA | Trace `0x40400C64` handle `0xFC000200` to the IPC layer to see whether a digest travels over the bus | targeted trace |
| 0x500 trailer | T-117 structural analysis + T-120 public documentation; without a key the hypothesis cannot be tested | other tasks |

**Single best next experiment (highest information per unit risk):** locate the installer of the multiboot
verify hooks at `0x40000BC8/0x40000BCC`. If the hook is `0x4006B130`-class additive or the CRC32 routine,
boot-time integrity is confirmed non-cryptographic across both boot paths; if it is something else, that
function is the one artifact worth a full T-122-grade audit.

---

## 12. Handoff notes

**To T-119 (updater architecture) — verified entry candidates found here** (do not re-derive):

- `0x4000243C` — `chksum/chksum32/chksumhw` console handler (command table `0x9CFC0..0x9D010`);
  parses two args, calls `0x4006B130`, prints 32/8-bit checksums.
- `0x4006B108` — 16-bit byte-sum helper; `0x4006B194` — `ldrh [0x10004054]` register accessor.
- `0x40019C3C–0x40019DAC` (window) — DRAM-parameter stage inside the engine (`DRAMPAR3` magic, 0x3E00/0x4000
  buffers, driver ops 7/10 via `[obj+0x60]`).
- `0x4001C840–0x4001C898` — RawC/RawCBoot section check (magic + 0x1000-byte additive checksum).
- `0x4000F064` (APP) — multiboot staging loop with verify hooks; `0x4000EFE4` — hook trampoline.
- `0x405AE02C` (APP) — SD `FPUPDATE.DAT`/`FW_TEMP.DAT` header detection; `0x40583FC0` — WiFi OTA verify.

**To T-122 (independent validation) — the claims that matter most:**

1. `0x4006B130` is additive and is the *only* content checksum on the card-BRN path (recompute the words
   and the six call sites; confirm no second digest routine is called with the file buffer).
2. The `DRAMPAR3` compare at `0x19C48/0x19C50` (pool words `0x19490`, `0x1949C`; string at `0x8F1AD`).
3. The read-back `memcmp` at `0x179D8` (`0x40088178`) vs the write at `0x179C8` (`[obj+0x60]` op 5).
4. The absence claim: re-run `consts`/`codecensus` independently and confirm the 325 / max-9 numbers and
   the missing constant classes; check the UTF-16 and unindexed-61.5 % blind spots.
5. MD5 reachability: only two external callers, both string-based.

**Return summary:** strongest supported capability map = MD5 + CRC32 + additive checksums + magic
comparisons + read-back verification, all in non-update or checksum roles; unresolved = the pre-updater
verifier and any key material; supported functions = the 13 rows in §7; next smallest experiment = find
the multiboot verify-hook installer.
