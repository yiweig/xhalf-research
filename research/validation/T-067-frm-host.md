# T-067 — Independent verification of RunCam/iCatch FRM host-protocol claims (A/B/C)

Validator: independent, fresh session. Neutral claim cards only for A/B.
**A/B SEAL STATEMENT:** Sections 3 (Claim A) and 4 (Claim B) below were written and sealed
*before* opening `research/protocol/frm-host-command-map.csv` or
`research/protocol/FRM-runcam-host-protocol-evidence.md`. Those two files were not read
until after the A/B reconstruction in this report and `tests/t067-verify.py` were complete
and passing. Section 5 (Claim C) was added only after that seal. INI files under the
extraction directory were read for A/B because Claims A Q5 / B Q4 explicitly require
tracing configuration reads; that is not a prohibited file.

## 1. Sources, hashes, PE architecture, tools

Archive: `research/icatch/binaries/runcam6-f.7z` SHA-256
`b7dc488255d7244189bb020fda924e8b34ed3d33ed93479240e952f0be1ce512` — verified PASS.

Extraction dir (read-only, not copied into repo):
`/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/frm-t067/download/`

| File | SHA-256 (verified by `tests/t067-verify.py`) |
|---|---|
| `FRM.exe` (561152 B) | `3a5b6f01a685ff5c2ecb5b35f948a3df68e8fa68a5737ba86453496e70e78ac8` PASS |
| `USB_CAM.dll` (389120 B) | `c48e9aeaae5785c08bb424fb048f3044480bd8cf9fd68f336bc64059facfec50` PASS |
| `USB_CAM5000.ini` (27853 B) | `3722f9688ec4a864d5447cc5b95f89aff8c876c015f1eb7fd81254f01966dffa` PASS |
| `Profiles/spca6500_profile.ini` | `34c55bb79bb101ebc3d97013c15e026cc1d8ff84c1f88deb2654271b739a99a9` PASS |
| `frm_base.ini` | `b2db69eb24dc1cd2bbb42e7212b2234350db0c13e2fbe52124871e7d64cb50ee` (recorded) |
| `frm_user.ini` | `bddcf7208fb74368efde27a000e34c6ec1df1279ee8abb9d8b70f2e1d45b1b89` (recorded) |

Tools actually available and used: Python 3.14.6, Capstone 5.0.7 (`capstone` module,
x86-32 mode), Apple LLVM objdump 21.0.0 (present, not relied on for verdicts).
`pefile` NOT available — PE headers, export table and import table were parsed by hand
with `struct` in the test script (independent of any prior script). No REA MCP use:
the two functions are small, self-contained x86-32 and Capstone + raw-byte checks are
sufficient; REA would not add independent evidence for these claims.

PE (`USB_CAM.dll`, hand-parsed, all PASS in test):
- Machine `0x14c` (I386, 32-bit), optional-header magic `0x10b` (PE32), ImageBase
  `0x10000000`, entry RVA `0x408d8`.
- Sections: `.text` VA `0x1000` vsize `0x481f5` raw `0x1000/0x49000`;
  `.rdata` VA `0x4a000` vsize `0x4864` raw `0x4a000/0x5000`;
  `.data` VA `0x4f000` vsize `0x6c12c` raw `0x4f000/0x8000` (so RVA ≥ `0x57000` in
  `.data` is BSS — no file bytes, runtime-zero-initialised);
  `.rsrc` VA `0xbc000`, `.reloc` VA `0xbd000`.
  For `.text/.rdata/.data`, raw pointer == VA, so RVA == file offset there.
- Imports (98 IAT entries): `KERNEL32!DeviceIoControl` IAT `0x1004a080`,
  `GetPrivateProfileIntA` `0x1004a088`, `GetPrivateProfileStringA` `0x1004a084`,
  `WriteFile` `0x1004a030`, `ReadFile` `0x1004a034`, `Sleep` `0x1004a038`,
  `CreateFileA` `0x1004a070`, `GlobalAlloc/Free`, `SetupDi*`, `Reg*`, `USER32`, `WINMM`.
  **No WinUSB / libusb import.** USB transport is via a bulk kernel driver handle:
  `DeviceIoControl` (IOCTL `0x22000c`) for vendor commands and `WriteFile`/`ReadFile`
  to the opened device handle for bulk payload (see §3/§4).
- Exports verified from export directory (198 functions):
  `?FrmDnloadRunIspCore@@YAHPAEKKKPAUHWND__@@AAH@Z` at RVA `0x7bb0`, VA
  **`0x10007bb0`** — mangled prototype decodes to
  `int FrmDnloadRunIspCore(unsigned char *buf, unsigned long a, unsigned long b,
  unsigned long c, HWND, int &)` (6 args, `__cdecl`).
  `?ISP_Dnload@@YAHPADKKKHP6AX0@ZAAH@Z` at RVA `0x23b20`, VA **`0x10023b20`** —
  `int ISP_Dnload(char *filename, unsigned long, unsigned long, unsigned long,
  int, void (__cdecl *)(void), int &)` (7 args).
  `?VendorCommandBulkWrite64@@YAHEGGGPAE@Z` at VA `0x1001a880` —
  `int VendorCommandBulkWrite64(unsigned char, unsigned short, unsigned short,
  unsigned short, unsigned char *)` (5 args).

### Validator-side test defect (superseded)
First run of `tests/t067-verify.py` had two oracle bugs in *my own* checks, not in the
claims: (1) Capstone prints small displacements in decimal (`[esp + 4]`) not hex, so
six “A store” checks falsely failed; (2) BE/shifted/swapped oracles are
byte-identical to LE for an all-zero sample packet. Both were fixed in the script
(decimal/hex-tolerant offset match; non-zero samples only for distinguishing oracles)
and the fixed suite passes 133/133, exit 0. No claim verdict depends on the defective
first run.

## 2. Configuration loader (shared by A and B) — where 0xFD/0x04F7 etc. actually come from

Neither `FrmDnloadRunIspCore` nor `ISP_Dnload` calls `GetPrivateProfileIntA/StringA`
directly (verified: no IAT call to `0x1004a084/0x1004a088` in either function body;
test checks this). Instead both read **BSS globals** populated by the exported
`Load_IniFile` at VA `0x1001efc0` (`?Load_IniFile@@YAHPAD@Z`), which:

- `mov edi, dword ptr [0x1004a088]` at `0x1001f013` — `edi` = `GetPrivateProfileIntA`;
- `esi` = INI filename argument; every read is
  `GetPrivateProfileIntA(section, key, default, filename)` with pushes in reverse
  order, result stored to the next BSS global (`mov [global], eax/ax/al` immediately
  after the call, interleaved with pushes for the next key — pairing is by first
  store after each `call edi`).
- Section strings: `VENDORCOMMAND` at `0x10053fa8`, `CAMERADLL` at `0x10050794`.

Claim-A globals (writer at `0x1002195a`–`0x100219b9`, aligned decode from `0x10021940`):

| Global | Size | INI key (string VA) | Default | Shipped `USB_CAM5000.ini` value |
|---|---|---|---|---|
| `0x10059568` | byte | `FRMDnloadRunISP_Request` (`0x10051708`) | `0xFF` | **`0xFD`** |
| `0x1005956a` | word | `FRMDnloadRunISP_Index` (`0x100516f0`) | `0xFFFF` | **`0x04F7`** |
| `0x1005956c` | word | `FRMDnloadRunISP_Value` (`0x100516d8`) | `0xFFFF` | `0x00` |
| `0x1005956e` | word | `FRMDnloadRunISP_Length` (`0x100516c0`) | `0xFF` | **`0x0C` (12)** |

Claim-B globals (writer at `0x1001f6d7`–`0x1001f736`):

| Global | Size | INI key | Default | Shipped value |
|---|---|---|---|---|
| `0x100592c0` | byte | `ISP_Dnload_Request` (`0x1005393c`) | `0xFF` | **`0xFD`** |
| `0x100592c2` | word | `ISP_Dnload_Index` (`0x10053928`) | `0xFFFF` | **`0x04F1`** |
| `0x100592c4` | word | `ISP_Dnload_Value` (`0x10053914`) | `0xFFFF` | `0x00` (INI comment `// 256byte base`) |
| `0x100592c6` | word | `ISP_Dnload_Length` (`0x10053900`) | `0xFF` | **`0x10` (16)** |

Chunk-size global (writer at `0x10022c94`–`0x10022ca6`): `0x10059208` (dword) ←
`CAMERADLL!BULK_ISP_SIZE` (`0x1005074c`), default `0xFF`, shipped value **`256`**.
Neighbouring `CAMERADLL` globals from the same loader block (pairing by first store
after each call): `0x10059200` ← `BULK_UPLOAD_SIZE` (`0x10050774`, shipped 65536),
`0x10059204` ← `BULK_UPLOAD_SEG_SIZE` (`0x1005075c`, shipped `0x600000`).
All of `0x10059568`, `0x100592c0`, `0x10059208`, `0x10059200` are BSS (RVA ≥
`0x57000`, `rva2off` = None) — they are **not** hardcoded in the file image; without
`Load_IniFile` they are zero, with a missing key they are the defaults above. This is
the precise sense in which the values are “configuration-dependent”.

Transport helper (shared): thiscall internal at `0x10019ee0` (“write” variant;
sibling `0x10019ff0` sets flag byte `1` = read variant, `0x10019f80` is another
variant). It packs `(byte, word, word, dword-ptr)` into a 20-byte (`0x14`) buffer and
calls `DeviceIoControl(handle, 0x22000c, inBuf, 0x14, outBuf, 0x14, 0, NULL)`
(IAT `0x1004a080` at `0x10019f55`). The handle comes from `0x10019b80`, which calls
`CreateFileA` (IAT `0x1004a070`, access `0xC0000000`, share `3`) on a device path
built from the object at `ecx+0x84` (enumerated via `SetupDi*` in `0x10019c50`).
So the lowest-level host→device transfers are **DeviceIoControl 0x22000C** (commands)
and **WriteFile to the bulk device handle** (payload, via `0x10016ca0`, §4). There is
no direct WinUSB call in this DLL.

## 3. CLAIM A — 0xFD / 0x04F7, 12-byte payload — **PASS** (with two scoped qualifications)

Proposition: “The host constructs a 12-byte payload consisting of three little-endian
32-bit fields at offsets 0, 4, and 8 for request 0xFD, index 0x04F7.”

### 3.1 Packet construction (raw evidence)
`FrmDnloadRunIspCore` at `0x10007bb0`, `sub esp,0x40` then `push ebx` (packet buffer
is `[esp+4]`..`[esp+0xf]`, 12 bytes). Stack-arg mapping (entry `esp=E`): arg1
(`PAE` buffer) at `[esp+0x44]` after `sub`, arg2 at `[esp+0x48]`, arg3 (saved in
`ebx`) at `[esp+0x50]` after `push ebx`, arg4 at `[esp+0x54]`.

Byte-split stores (Capstone decode, test asserts each address/mnemonic/offset):

| Field | Source | Stores (VA : instruction) |
|---|---|---|
| offset 0–3 | arg2 (`mov eax,[esp+0x48]` at `0x10007bb3`) | `0x10007bbc mov [esp+4],al` (bits 0–7); `0x10007bd3 mov [esp+5],cl` after `shr ecx,8`; `0x10007bd7 mov [esp+6],dl` after `shr edx,0x10`; `0x10007bcd mov [esp+7],al` after `shr eax,0x18` |
| offset 4–7 | arg3 (`mov ebx,[esp+0x50]` at `0x10007bb8`) | `0x10007c00 mov [esp+8],bl`; `0x10007be2 mov [esp+9],al` after `shr eax,8`; `0x10007bf0 mov [esp+0xa],cl` after `shr ecx,0x10`; `0x10007bf4 mov [esp+0xb],dl` after `shr edx,0x18` |
| offset 8–11 | arg4 (`mov eax,[esp+0x54]` at `0x10007be6`) | `0x10007bf8 mov [esp+0xc],al`; `0x10007c11 mov [esp+0xd],cl` after `shr ecx,8`; `0x10007c20 mov [esp+0xe],dl` after `shr edx,0x10`; `0x10007c0d mov [esp+0xf],al` after `shr eax,0x18` |

This is exactly three little-endian u32 stores: `packet[0:4]=arg2`,
`packet[4:8]=arg3`, `packet[8:12]=arg4` (LE because byte 0 is the low byte via
`al/bl` and high bytes come from `shr 8/16/24`). Test simulates this packing and
rejects BE, +1-shifted, swapped-field and 16-byte variants for non-zero samples.

### 3.2 Arguments serialized / widths / order / provenance
- **3 arguments serialized**, each 32-bit, in order arg2, arg3, arg4. Arg1 (buffer
  pointer) is **not** in the packet; arg5 (`HWND`) and arg6 (`int &`) are not either.
- All three fields are **host-selected (caller-supplied function parameters)**,
  not derived internally and not read from INI/profile inside this function. What a
  caller puts in arg2/arg3/arg4 is what goes on the wire. (Semantics such as
  “address/length/address” are naming inference from the `FrmDnloadRun...` name and
  the later payload call — the bytes establish only “three caller u32s in order”.)

### 3.3 USB request fields as passed to the transport
At `0x10007c15`–`0x10007c3c`, after `lea eax,[esp+4]` (packet pointer):
`mov cx,[0x1005956e]` (Length), `mov dx,[0x1005956c]` (Value),
`mov ax,[0x1005956a]` (Index), `mov cl,[0x10059568]` (Request), then
`push eax; push ecx; push edx; push eax; push ecx; call 0x1001a880`.
So `VendorCommandBulkWrite64(Request=byte 0x10059568, Index=word 0x1005956a,
Value=word 0x1005956c, Length=word 0x1005956e, buffer=packet)` — with the shipped
INI that is **(0xFD, 0x04F7, 0x0000, 0x000C)**. Transfer length supplied is
**12**, matching the packet size. `VendorCommandBulkWrite64` (at `0x1001a880`)
first calls validator `0x10014730` with the same five values; for Request `0xFD`
the validator falls through to the `0x1479d` path and returns `0x51`, which
`VendorCommandBulkWrite64` (`cmp eax,0x51` at `0x1001a8ba`) treats as “proceed” and
then calls helper `0x10019ee0`, which issues `DeviceIoControl(...,0x22000c,...)`.
Qualification: the byte called “Request” in the INI is passed as the first byte
argument; **USB `bmRequestType` is not a separate argument in this code path** and
cannot be recovered from host bytes alone (the driver interprets the 20-byte
struct). Likewise the exact byte offset of the Length word inside the driver’s
20-byte struct is not unambiguously established by the helper’s four stores
(`[0]=byte, [2]=word, [4]=word, [8]=ptr`); what is established is that Length
`0x0C` is supplied to the wrapper as its fourth argument. A claim that “wLength
byte at struct offset N = 0x0C” would be INCONCLUSIVE on host evidence alone.

### 3.4 Payload after the command
If the vendor call returns 0 (`test eax,eax; jne` at `0x10007c44` skips on
non-zero), the function calls internal `0x10016ca0` at `0x10007c5f` with
`(total=arg3, chunk=[0x10059200]=BULK_UPLOAD_SIZE, src=arg1 buffer, hw­nd=arg5,
progress=arg6)`. `0x10016ca0` chunks the buffer in `BULK_UPLOAD_SIZE` pieces and
`WriteFile`s them to the bulk handle (see §4.5). So arg1/arg3 are the ISP image
bytes/length transferred *after* the 12-byte command. This corroborates (but does
not by itself prove) that arg3 is a length and arg1 a buffer pointer — that reading
is also forced by the mangled prototype (`PAE` + `K`).

### 3.5 Configuration read on this path?
**No direct INI read in `FrmDnloadRunIspCore`.** It reads only the four BSS globals
above, which `Load_IniFile` fills from `USB_CAM5000.ini` `[VENDORCOMMAND]
FRMDnloadRunISP_*`. Profile/FRM INIs (`frm_base.ini`, `frm_user.ini`,
`Profiles/spca6500_profile.ini`) contain no `FRMDnloadRunISP_*` keys and their
strings are absent from `USB_CAM.dll` (e.g. `AlignSize` string absent in DLL) —
they are FRM.exe-side config, not read by this DLL path. The values 0xFD/0x04F7
are therefore **configuration-dependent, not hardcoded**: with the shipped INI they
are 0xFD/0x04F7; with a missing key they would be 0xFF/0xFFFF and the validator/
device interaction would differ. Any unqualified statement “this function sends
0xFD/0x04F7” is PASS only *given the shipped INI + a prior Load_IniFile call*.

### Verdicts, Claim A sub-points
- (1) Packet construction as 12 bytes / 3×LE u32 at 0/4/8: **PASS**
- (2) Three arguments serialized: **PASS** (arg2, arg3, arg4)
- (3) Widths/order/offsets LE: **PASS**
- (4) Request/Index/Value/Length to transport: **PASS** as
  `(0xFD, 0x04F7, 0x0000, 0x000C)` to `VendorCommandBulkWrite64` → DeviceIoControl
  `0x22000c`; **INCONCLUSIVE** for `bmRequestType` and for Length’s byte offset
  inside the driver struct (not in host bytes).
- (5) INI/profile read by this code path: **PASS (indirect)** — no direct read;
  BSS globals set by `Load_IniFile` from `USB_CAM5000.ini`; profile INIs not read.
- (6) Transport wrapper: **PASS** — `VendorCommandBulkWrite64` (`0x1001a880`) →
  helper `0x10019ee0` → `DeviceIoControl` IAT `0x1004a080`, IOCTL `0x22000c`,
  in/out `0x14` bytes; payload via `0x10016ca0` → `WriteFile` to bulk handle.
- (7) Fields host-selected vs internal: **PASS** — all three packet fields are
  caller parameters; Request/Index/Value/Length are INI globals, not parameters.
- Overall proposition (12-byte, 3×LE u32 at 0/4/8, for 0xFD/0x04F7 with shipped
  INI): **PASS**.

## 4. CLAIM B — 0xFD / 0x04F1, 16-byte command, count of 256-byte units — **PASS** (with qualifications)

Proposition: “The host constructs a 16-byte command with a fourth word representing
a count of 256-byte transfer units.”

### 4.1 Packet length and fields
`ISP_Dnload` at `0x10023b20` (else-branch at `0x10023cde`, taken when arg5
`[esp+0x17c] != 1`; see §4.4 for the `==1` branch). Packet buffer is
`[esp+0x1c]`..`[esp+0x2b]` (16 bytes, `lea eax,[esp+0x1c]` at `0x10023d69`):

| Offset | Bytes | Source (arg mapping: arg2=`[esp+0x170]`, arg3=`[esp+0x174]`, arg4=`[esp+0x178]`) |
|---|---|---|
| 0–3 | LE u32 | arg2 — `0x10023ce9 mov [esp+0x1c],al`, then `shr 8/16/24` stores at `0x10023d05/0x10023d09/0x10023cfa` |
| 4–7 | LE u32 | arg3 — `0x10023d0d mov [esp+0x20],al`, `0x10023d29/0x10023d2d/0x10023d1e` |
| 8–11 | LE u32 | arg4 — `0x10023d31 mov [esp+0x24],al`, `0x10023d46/0x10023d4c/0x10023d42` |
| 12–15 | LE u32 | count `ebx` — `0x10023ce5 mov [esp+0x28],bl`, then `sar 8/16/24` stores at `0x10023d5a/0x10023d5e/0x10023d70` (for non-negative counts `sar`==`shr`) |

Test simulates `<IIII` packing and rejects BE, shifted, and 12-byte (Claim-A)
layouts. **Packet length 16: PASS.** Field *meanings* beyond “caller u32s in
order + computed count” are naming inference: the bytes establish offsets/order,
not that arg2 “is an address” etc. The INI comment `ISP_Dnload_Value = 0x00 //
256byte base` hints the device interprets the count in 256-byte units, but the
host bytes alone establish the count computation (§4.2), not device semantics.

### 4.2 Count computation (instruction-level)
At `0x10023c98`–`0x10023cb0`:
```
mov ecx, dword ptr [0x10059208]   ; divisor = BULK_ISP_SIZE (256 with shipped INI)
mov eax, ebp                      ; ebp = GetFileSize(filename) — file read at
                                  ; 0x10023b75-0x10023bc9 (CreateFileA/ReadFile)
xor edx, edx
div ecx                           ; eax = filesize / divisor, edx = remainder
xor edx, edx
mov ebx, eax                      ; ebx = quotient
mov eax, ebp
div ecx                           ; edx = remainder (again)
test edx, edx
je 0x10023cb1                     ; if remainder==0 skip
inc ebx                           ; ebx += 1
```
So `count = ceil(filesize / BULK_ISP_SIZE)`, computed with unsigned `div` (not
shift, not floating point). Test vectors (unit 256): 0→0, 1→1, 255→1, 256→1,
257→2, 512→2, 513→3 — all PASS; floor division would give 0,0,0,1,1,2,2 and is
rejected on 1/257/513. Edge: `filesize==0` gives count 0 (no `inc`, since
remainder 0). Divisor zero would fault (`div` by zero) — no guard in this path;
with missing INI key the default is `0xFF` (255), not zero, so the shipped-code
default path does not divide by zero.

### 4.3 Chunk size: hardcoded 256 or configuration-dependent?
**Configuration-dependent.** The divisor is loaded from BSS global `0x10059208`
(`BULK_ISP_SIZE`), set by `Load_IniFile` from `USB_CAM5000.ini [CAMERADLL]
BULK_ISP_SIZE=256` (default `0xFF`=255 if key missing). There is no
`div`-by-immediate and no `push 256` divisor in `ISP_Dnload` (test asserts this).
With a different `BULK_ISP_SIZE` the count changes accordingly (test: 257 with
unit 512 → 1, with unit 255 → 2). The “256” in the proposition is therefore true
*for the shipped INI*, not a hardcoded constant in `ISP_Dnload`. The profile
`AlignSize=0x20000` (`spca6500_profile.ini` / `frm_base.ini`) is a different key,
absent as a string in `USB_CAM.dll`, and is **not** this divisor — conflating
them would be an error the test explicitly rejects.

### 4.4 Command dispatch and the `arg5==1` branch
Main path (`arg5 != 1`): loads `Request=[0x100592c0]`, `Index=[0x100592c2]`,
`Value=[0x100592c4]`, `Length=[0x100592c6]` (shipped: `0xFD, 0x04F1, 0x0000,
0x0010`) and calls helper `0x10019ee0` at `0x10023d8e` with
`(Request, Index, Value, Length, packet)` → `DeviceIoControl 0x22000c` as in §2.
Alternative path (`arg5 == 1`, `cmp [esp+0x17c],1` at `0x10023cb1`): calls helper
`0x10019e30` at `0x10023cd4` with `(Request, Index, count, Length)` and *no*
16-byte packet pointer — that helper builds its own small struct and uses IOCTL
`0x22000c` (or `0x220010` if Request byte == 9). The 16-byte-packet proposition
therefore applies to the `arg5 != 1` path; a caller passing `arg5==1` does not
send that packet. Test asserts both call sites exist so the branch cannot be
missed.

Pre-check (both paths): if `Check_FW_Idle_Request/Index` (`0x100592f8/0x100592fa`,
shipped `0x21/0x00`) are not both at sentinel (`0xFF/0xFFFF`), `ISP_Dnload`
calls read-helper `0x10019ff0` at `0x10023c60`; if that returns non-zero or the
returned byte `&1 == 1`, it aborts with error `0x1a` before the count/packet
code. With the shipped INI the pre-check is active.

### 4.5 Payload transfer after the command
On command success (`test eax,eax; je 0x10023dd9` at `0x10023d95` — i.e. helper
return 0), `ISP_Dnload` does `Sleep(0xfa0)` (4000 ms, IAT `Sleep` at
`0x10023dea`), then calls `0x10016ca0` at `0x10023e33` with
`(total = [0x10059208] * count  [imul at 0x10023e2a], chunk = [0x10059200] =
BULK_UPLOAD_SIZE (65536), src = file buffer, arg4 = 0, progress = arg7)`.
`0x10016ca0` (at `0x10016ca0`) computes `total/chunk` full chunks plus a
remainder chunk and `WriteFile`s each chunk to the bulk device handle from
`0x10019b80` (IAT `WriteFile` at `0x10016db9` / `0x10016e85`), updating progress
percent via `arg5`. Note total is `count*256` (padded), not the raw filesize;
the file buffer was `GlobalAlloc(filesize+0x400)`-ed and pre-filled with
`0xFF` (`rep stosd` at `0x10023bb6`) before `ReadFile`, so any padding bytes
beyond EOF up to `count*256` are `0xFF` in the shipped code. Chunking API:
**WriteFile to bulk handle, chunk = BULK_UPLOAD_SIZE** — PASS.

### 4.6 Persistent-write / state-transition intent (host side only)
From the code path alone: `ISP_Dnload` reads a host file, sends a vendor command
whose fourth word is a transfer-unit count, waits, then bulk-writes the file
bytes (padded) to the device. That is host-side *download* intent (host → device
data transfer following a command). Whether the device treats the command as
“run ISP”, “write flash”, or something else is **out of scope** (device effects
not in host bytes) and is not claimed here. No host-side persistent write
(file/flash write on the PC) occurs in this function beyond reading the input
file and allocating memory; the only writes are `WriteFile` to the USB device
handle and `DeviceIoControl` to the driver. Classified as download-intent on
host evidence; device-side persistence: **INCONCLUSIVE (out of scope)**.

### Verdicts, Claim B sub-points
- (1) Packet length 16: **PASS**
- (2) Four fields offsets 0/4/8/12, sources arg2/arg3/arg4/count: **PASS**
  (meanings beyond order/count are inference, not byte-established)
- (3) Count = `ceil(filesize / divisor)`: **PASS** (instruction-level, boundary
  vectors PASS)
- (4) 256-byte unit hardcoded vs config: **PASS as configuration-dependent**
  (`BULK_ISP_SIZE`, shipped 256, default 255); proposition’s “256” is true only
  with shipped INI.
- (5) Ceiling vs floor: **PASS ceiling** (257→2, 513→3; floor rejected)
- (6) Payload API/chunking: **PASS** — `Sleep(4000)` then `0x10016ca0` →
  chunked `WriteFile` to bulk handle, chunk `BULK_UPLOAD_SIZE`, total
  `count*unit`.
- (7) Persistent-write intent (host only): download-intent **PASS**; device
  persistence **INCONCLUSIVE (out of scope)**.
- Overall proposition (16-byte, fourth word = count of 256-byte units with
  shipped INI): **PASS**.

## 5. CLAIM C — command dictionary (added AFTER A/B seal)

*This section was written only after the A/B seal statement above. At that point
`research/protocol/frm-host-command-map.csv` and
`research/protocol/FRM-runcam-host-protocol-evidence.md` were opened for the first
time. The four-level grading below is my own; the CSV was treated as a set of
assertions to check against INI + code, not as authority.*

CSV (`frm-host-command-map.csv`, 19 data rows) was checked against the shipped
`USB_CAM5000.ini` and against code. Four levels are distinguished per entry:
(i) INI entry exists, (ii) a host function consumes the entry (via
`Load_IniFile` → BSS global, evidenced by key string + writer store + consumer
load), (iii) a host function constructs the command (packet stores + call),
(iv) that function can reach the transport wrapper (`VendorCommandBulkWrite64`
`0x1001a880` and/or helper `0x10019ee0` → `DeviceIoControl 0x22000c`).
An INI name alone proves only (i).

### CSV transcription check (level i) — all six in-scope rows PASS
Test parses the CSV and the INI independently and compares
`(bRequest, wIndex, wValue, data_length, line)` where `line` is the INI line
number of the `*_Request` key:

| CSV operation | CSV (req, idx, val, len, line) | INI `USB_CAM5000.ini` | Match |
|---|---|---|---|
| `ISP_Dnload` | 253, 1265, 0, 16, 317 | `ISP_Dnload_*` = `0xFD, 0x04F1, 0x00, 0x10` at line 317 | PASS |
| `BulkDnload` | 253, 1267, 0, 8, 302 | `BulkDnload_*` = `0xFD, 0x04F3, 0x00, 0x08` at line 302 | PASS |
| `FRM_BulkIn` | 253, 1268, 0, 8, 872 | `FRM_BulkIn_*` = `0xFD, 0x04F4, 0x00, 0x08` at line 872 | PASS |
| `FRM_BulkOut` | 253, 1269, 0, 8, 877 | `FRM_BulkOut_*` = `0xFD, 0x04F5, 0x00, 0x08` at line 877 | PASS |
| `FRMDnloadRunISP` | 253, 1271, 0, 12, 887 | `FRMDnloadRunISP_*` = `0xFD, 0x04F7, 0x00, 0x0C` at line 887 | PASS |
| `WriteFileBuffer2Dram` | 118, 132, 0, 8, 533 | `WriteFileBuffer2Dram_*` = `0x76, 0x84, 0x00, 0x08` at line 533 | PASS |

CSV decimal values are correct transcriptions of the INI for these six; no
discrepancy was found at level (i). (The prior evidence report’s line citations
317–320, 302, 533, 872/877, 887–890 and `BULK_ISP_SIZE=256` line 10 also match
the shipped INI line numbers.)

### Levels (ii)–(iv) per entry — all six PASS (none is text-only)

| Entry | (ii) Consumed by | (iii) Constructs command at | (iv) Reaches transport via |
|---|---|---|---|
| `0xFD/0x04F1` `ISP_Dnload` | `Load_IniFile` writer `0x1001f6d7` → globals `0x100592c0/c2/c4/c6`; consumer loads at `0x10023d83/7c/74/62` | `ISP_Dnload` `0x10023b20`, 16-byte packet §4.1 | helper `0x10019ee0` at `0x10023d8e` → DeviceIoControl `0x22000c` |
| `0xFD/0x04F3` `BulkDnload` | writer `0x1001f5ba` → globals `0x100592a8/aa/ac/ae`; consumer loads at `0x100234be/b7/af/9d` | `DnloadBuffer2Dram` `0x10023460` (`?DnloadBuffer2Dram@@YAHPAEKKPAUHWND__@@AAH@Z`), 8-byte packet (2×LE u32 at `[esp+4]`) | `VendorCommandBulkWrite64` at `0x100234cb` → helper → DeviceIoControl; then `0x10016ca0` payload (same shape as Claim A) |
| `0xFD/0x04F4` `FRM_BulkIn` | writer `0x1002065d` (also duplicate writer block at `0x1002182d` — same globals) → `0x10059550/52/54/56`; consumer loads at `0x100074a8/a1/99/89` | `FRMBulkIn` `0x10007430` (`?FRMBulkIn@@YAHIIPAE@Z`), 8-byte packet (2×LE u32) | `VendorCommandBulkWrite64` at `0x100074b3` → helper → DeviceIoControl |
| `0xFD/0x04F5` `FRM_BulkOut` | writer `0x100206bc` (duplicate at `0x1002188c`) → `0x10059558/5a/5c/5e`; consumer loads at `0x100077b8/b1/9d/96` | `FRMBulkOut` `0x10007710` (`?FRMBulkOut@@YAHIIPAE@Z`), 8-byte packet | helper `0x10019ee0` at `0x100077c3` → DeviceIoControl `0x22000c` (direct, no Vendor wrapper) |
| `0xFD/0x04F7` `FRMDnloadRunISP` | writer `0x1002195a` → `0x10059568/6a/6c/6e`; §3 | `FrmDnloadRunIspCore` `0x10007bb0`, 12-byte packet §3 | `VendorCommandBulkWrite64` at `0x10007c3c` → helper → DeviceIoControl |
| `0x76/0x84` `WriteFileBuffer2Dram` | writer `0x100204e1` → `0x10059440/42/44/46`; consumer loads at `0x1002be38/30/28/1a` | `WriteFileBuffer2Dram` `0x1002bce0` (`?WriteFileBuffer2Dram@@YAHPAEK@Z`), 8-byte packet (arg u32 + arg rounded up to even u32, `test bl,1` at `0x1002bddc`) | helper `0x10019ee0` at `0x1002be46` → DeviceIoControl `0x22000c` |

All six therefore reach level (iv) on host evidence. None of the six in-scope
CSV rows is text-only.

### Warnings / text-only examples (why level (i) alone is insufficient)
- The CSV also contains `Nand_Isp_Bulk_Out,253,247,0,0` (`0xFD/0xF7`, *not*
  `0x04F7`). Its INI keys (`Nand_Isp_Bulk_Out_*`, Index `0x0f7`) have **no
  string in `USB_CAM.dll`** (test PASS) — level (i) only, never consumed by
  this DLL. It must not be conflated with `FRMDnloadRunISP_Index=0x04F7`.
- `0x04F4`/`0x04F5` each appear in two INI families: `FRM_BulkIn/Out`
  (`0xFD/...`, the CSV rows, tied to `FRMBulkIn/Out` exports above) and flash
  variants `BulkUploadFlash` (`0xFC/0x04F4`) / `BulkDnloadFlash`
  (`0xFC/0x04F5`). The CSV correctly lists the `0xFD` family; the `0xFC`
  family is a different request byte and different globals. Test asserts the
  distinction. Similarly `ISP_Dnload_Value`’s INI comment “256byte base” is a
  comment, not code — the 256 comes from `BULK_ISP_SIZE` (§4.3).
- `0x76/0x84` operation name `WriteFileBuffer2Dram` is a host-side name only;
  host bytes do not prove device-side volatility (device effects out of scope,
  consistent with the prior report’s H4/H5 boundary, which this audit does not
  extend).

### Verdict, Claim C
CSV transcription for the six specified entries: **PASS** (all values + line
numbers match shipped INI). Code tie (levels ii–iv) for all six: **PASS** with
addresses above. Remaining text-only risk in the wider CSV (e.g.
`Nand_Isp_Bulk_Out`): **demonstrated** — CSV/INI presence alone must not be
promoted to a code claim without a consumer address.

## 6. Negative controls (all in `tests/t067-verify.py`, all PASS)

- Shifted packet offsets (+1 byte) rejected for A and B (non-zero samples).
- Big-endian interpretation rejected for A and B (non-zero samples; all-zero
  packet is byte-identical under LE/BE and is excluded from distinguishing
  oracles — recorded as an oracle limitation, not a claim failure).
- Wrong packet length rejected: 16-byte packet rejected for Claim A (expects
  12), 12-byte Claim-A layout rejected for Claim B (expects 16), swapped field
  order rejected.
- Incorrect rounding rejected: floor division fails on sizes 1/257/513 vs the
  reconstructed ceiling formula; boundary vectors 0/1/255/256/257/512/513 PASS.
- Non-256 configured unit: formula is evaluated with the INI-read divisor;
  unit 512 changes `ceil(257/512)=1` vs `ceil(257/256)=2`, unit 255 (missing-key
  default) changes counts — the check reads `BULK_ISP_SIZE` from INI and
  asserts no hardcoded divisor in `ISP_Dnload`, rather than assuming 256.
- `0x04F7` vs `0x04F4/0x04F5` field layouts distinguished by INI
  Request/Index/Length triples, by distinct BSS global groups
  (`0x10059568` vs `0x10059550` vs `0x10059558`), by distinct consumer
  functions/addresses, and by packet lengths (12 vs 8 vs 8). `0xFC` flash
  variants (`BulkUploadFlash/BulkDnloadFlash`) are likewise distinguished.
- Config keys present but never consumed: `Nand_Isp_Bulk_Out_*` and
  `GetDetailFileInfo_*` strings absent from `USB_CAM.dll` while
  `FRMDnloadRunISP_*`/`ISP_Dnload_*` are present (test PASS). Profile keys
  (`AlignSize` etc.) absent from DLL — example of config in the bundle that
  this DLL path does not read.
- Mutation tests on disposable in-memory copies (artifacts untouched):
  (a) flipping `FrmDnloadRunIspCore` packet store `[esp+4]`→`[esp+5]` at file
  offset `0x7BBC` is detected and rejected by the offset oracle;
  (b) flipping `ISP_Dnload` divisor load `[0x10059208]`→`[0x1005920c]` at
  `0x23C98` is detected and rejected by the divisor oracle. Both PASS.

## 7. Alternative interpretations and what the bytes do / do not establish

- Packet fields could be `(addr, len, addr)` or any other semantic triple —
  host bytes establish only three caller-supplied LE u32s in order (A) / three
  plus a computed count (B). Address/length semantics are inference from
  function names, mangled prototypes, and the subsequent payload call, graded
  as such in §3/§4. Device-side interpretation of those words is out of scope.
- “Request 0xFD” establishes the INI-configured first byte argument supplied to
  the vendor wrapper. It does **not** establish USB `bmRequestType`, endpoint,
  or a WinUSB control transfer — transport is DeviceIoControl `0x22000c` to a
  bulk-driver handle, and the driver’s interpretation of the 20-byte struct is
  not in host bytes.
- `0x10016ca0`’s exact remaining-chunk handling and the helper struct’s
  Length-word byte offset were not fully recovered; they do not affect the
  A/B packet/count verdicts, which rest on the packet stores, divisor
  arithmetic, and call sites. They are recorded as INCONCLUSIVE sub-details,
  not as gaps in the main propositions.
- No claim is made about X half device behaviour, VID/PID compatibility,
  runtime acceptance, RAM execution, or cold recovery. Those require device /
  firmware evidence outside this task’s scope.

## 8. Reproduction

```sh
python3 tests/t067-verify.py   # exit 0; 191 PASS checks (133 A/B + 58 C/control)
```
The script is deterministic, offline, read-only (artifacts opened `rb` only;
mutation copies are in-memory `bytearray`s). It uses only the standard library
plus Capstone 5.0.7. Hashes, PE parsing, export/import parsing, Capstone
decodes at the cited VAs, packet/ceiling simulations, INI/CSV parsing, and
mutation oracles are all inside the script — no manual step is required.

## 9. Caveats for reconciliation (T-068)

1. Quote 0xFD/0x04F7 and 0xFD/0x04F1 **only with** “with shipped
   `USB_CAM5000.ini` after `Load_IniFile`”. Defaults (0xFF/0xFFFF, divisor 255)
   differ; the functions themselves hardcode neither the request/index nor 256.
2. Do not promote `bmRequestType`, wLength byte offset, or device-side field
   semantics from these host bytes — graded INCONCLUSIVE above.
3. Do not conflate `FRMDnloadRunISP` (0x04F7, 12 B) with `Nand_Isp_Bulk_Out`
   (0xF7, text-only in this DLL), nor `FRM_BulkIn/Out` (0xFD/0x04F4/0x04F5)
   with flash variants (0xFC/...), nor `BULK_ISP_SIZE` (256) with profile
   `AlignSize` (0x20000/0x1000, FRM.exe-side).
4. `ISP_Dnload`’s 16-byte packet applies to the `arg5 != 1` path only; the
   `arg5==1` path sends no such packet (helper `0x10019e30`).
5. CSV rows are accurate transcriptions for the six checked entries, but the
   CSV as a whole contains text-only rows — always require a consumer address
   (level ii+) before promoting a row.
6. First-run oracle defects in this validator’s own script (decimal offsets,
   all-zero BE ambiguity) were fixed and superseded; only the final 191/191
   run counts.

## 10. Handoff summary

- Claim A (0xFD/0x04F7, 12 B, 3×LE u32 at 0/4/8): **PASS** (bmRequestType /
  driver-struct Length offset INCONCLUSIVE as scoped).
- Claim B (0xFD/0x04F1, 16 B, fourth word = ceil(filesize/BULK_ISP_SIZE),
  256 with shipped INI): **PASS** (device persistence INCONCLUSIVE/out of scope).
- Claim C (six-entry dictionary vs CSV): **PASS** — transcription accurate,
  all six tied to code through to DeviceIoControl transport; text-only
  examples demonstrated outside the six.
- A/B seal: A/B reconstruction and test suite completed and passing **before**
  the CSV / prior evidence report were opened; Claim C added afterwards.
- Artifacts: `research/validation/T-067-frm-host.md` (this file),
  `tests/t067-verify.py` (exit 0, 191 PASS). No artifacts, shared findings,
  or prior reports were modified.

