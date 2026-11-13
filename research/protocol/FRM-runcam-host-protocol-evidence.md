# External host artifact: RunCam FRM / iCatch USB ISP protocol comparison

**Status:** externally sourced host-artifact evidence; **independent validation pending**. This is not a new CONFIRMED X half finding and does not change H12 or H13. Prepared 2026-11-13 from an owner-uploaded RunCam 6 distribution archive.

## Scope and provenance

- Original upload: `runcam6-f.7z`; SHA-256 `b7dc488255d7244189bb020fda924e8b34ed3d33ed93479240e952f0be1ce512`.
- Archive entries: 426 (the majority are RunCam firmware/resources); **only** PC host-side files were examined. Extraction was offline, read-only with respect to the original archive; Windows executables/drivers were never executed, installed, or loaded. No USB device/camera was connected.
- `download/FRM.exe`: 561,152 bytes; SHA-256 `3a5b6f01a685ff5c2ecb5b35f948a3df68e8fa68a5737ba86453496e70e78ac8`; PE32/i386.
- `download/USB_CAM.dll`: 389,120 bytes; SHA-256 `c48e9aeaae5785c08bb424fb048f3044480bd8cf9fd68f336bc64059facfec50`; PE32/i386 DLL, exports `FrmDnloadRunIspCore`, `ISP_Dnload`, `VendorCommandBulkWrite64`, and other ISP/flash operations.
- `download/USB_CAM5000.ini`: 27,853 bytes; SHA-256 `3722f9688ec4a864d5447cc5b95f89aff8c876c015f1eb7fd81254f01966dffa`. Exact key/line observations are in `research/protocol/frm-host-command-map.csv`.
- `download/frm_user.ini`: `PlatformName=V37`, `StorageType=3`; `USB_CAM5000.ini` defaults `VendorID=04fc`, `ProductID=5380`. `download/Profiles/spca6500_profile.ini` exists but is **not** proof it was active, or that the RunCam software supports an X-HF1.
- Historical X half calibration enumeration reported `2aad:6500` in T-058 (single-camera historical evidence), not the generic host INI defaults above.
- Tools used to verify the uploaded archive in this review: libarchive extraction of allowlisted host files, SHA-256, GNU `objdump -p` and `objdump -d -M intel`, direct INI parsing. No actual host/device interaction was tested.
- This repository PR contains **only a textual evidence report and CSV map**. The external archive, DLL, executable, camera firmware and any unpacked binary data are deliberately excluded.

## Results / claim grades

| Claim | Result | Evidence and boundary |
|---|---|---|
| H1. RunCam host utility declares iCatch `0xFD / 0x04F7` with 12-byte payload | **PASS (host bytes)** | `USB_CAM5000.ini` lines 887–890; exported `FrmDnloadRunIspCore` packs three little-endian 32-bit words and invokes vendor-command helper |
| H2. `0x04F7` host word offsets correspond to X half handler reads | **PASS (structural compatibility); device applicability PROVISIONAL** | Host offsets `0,4,8` agree with independently validated X half APP `0x401E1B20/1B30`, `0x401E1D60–1D74` (T-046 §1 T045-5); concrete pointer values and live acceptance UNKNOWN |
| H3. RunCam host `0xFD / 0x04F1` setup uses 16 bytes with a count of 256-byte units | **PASS (host); X half interpretation consistent** | INI lines 317–320, `BULK_ISP_SIZE=256` line 10, `ISP_Dnload` packet construction; T-046 reports device reading `payload[12] << 8` |
| H4. Host command dictionary includes `0x76 / 0x84` | **PASS (host configuration), no RAM-only implication** | INI line 533; T-040/T-042 trace X half `0x76/0x84` to RX and storage-write route |
| H5. This proves X half host-provided bytes execute, or cold recovery | **INCONCLUSIVE / NOT PROVEN** | Actual source bytes at `pispBuf`, executable `pbaseBuf` mapping, device acceptance, safe handoff, pre-main selector and surviving recovery stage are UNKNOWN |

**Important:** The observed request fields establish a *protocol-family relationship*. They do not establish compatible VID/PID, runtime USB mode, host input values, absence of persistent writes, or applicability of a RunCam V37 tool to a Fujifilm X half.

## Byte-level host evidence — request 0xFD / index 0x04F7

`USB_CAM.dll` exported `FrmDnloadRunIspCore` begins at image VA `0x10007BB0`. At `0x10007BB3`, `0x10007BB8`, and `0x10007BE6` it obtains three input u32 values. The instructions at `0x10007BBC–0x10007C20` store their bytes in consecutive little-endian order, yielding 12 data bytes at offsets `0,4,8`. The routine loads configuration globals at `0x10059568–0x1005956E` and calls `0x1001A880` (`VendorCommandBulkWrite64`) at `0x10007C3C`. An internal direct caller exists at `0x1000826C` (not proof of a particular GUI action).

`USB_CAM5000.ini`, lines 887–890:

```ini
FRMDnloadRunISP_Request = 0xfd
FRMDnloadRunISP_Index   = 0x04f7
FRMDnloadRunISP_Value   = 0x00
FRMDnloadRunISP_Length  = 0x0c
```

X half T-046 (`research/validation/T-046.md`, T045-5) independently established that **for the `0x4F7` case** the APP handler reads u32 at payload offsets 0 and 4 into structure fields `+0x28` and `+0x2C`, and offset 8 into `+0x3C`. Later state-6 handoff labels them `pispBuf`, size and `pbaseBuf`-related parameters. T-046 also records other subcommands with *different* field mappings; these must not be conflated.

**Disposition:** The 12-byte packet shape and word positions agree. No supplied runtime values or successful X-HF1 receiver transaction have been observed.

## Byte-level host evidence — request 0xFD / index 0x04F1

`USB_CAM.dll` exported `ISP_Dnload` begins at `0x10023B20`. It divides the file size by the configured chunk-size global `0x10059208`, rounding up (`0x10023C98–0x10023CB0`); it serializes three input words and this computed count into offsets `0,4,8,12` (`0x10023CDE–0x10023D74`), then calls the host vendor-transfer routine `0x10019EE0` at `0x10023D8E`. On the observed path a subsequent function at `0x10016CA0` uses Win32 `WriteFile` for bulk data transfer — i.e. this is not an entire firmware transfer in a 16-byte control packet.

`USB_CAM5000.ini` has `ISP_Dnload_Request=0xFD`, `Index=0x04F1`, `Length=0x10` at lines 317–320, and `BULK_ISP_SIZE=256` at line 10. Configuration parsing references the chunk-size key around `0x10022C85–0x10022CAB` and stores it in `0x10059208`.

X half T-046 records the `0x4F1` device handler using the fourth u32 `payload[12]` and shifting left eight places. Thus **256-byte count units are consistent** between the RunCam host code and X-HF1 APP instructions. Exact transfer bounds, runtime state and whether this tool could connect to X-HF1 are unverified.

## Other command families and persistent-state risk

The INI declares `0x76/0x84` (`WriteFileBuffer2Dram`), `0x70` (`BootMethod`), and multiple `0x78`/NAND erase/format/program commands (see CSV). **The operation name `WriteFileBuffer2Dram` is not proof of volatility**: the X half `0x76/0x84` path was independently traced through a storage write (T-040/T-042). The FRM utility is write-capable; do not install or operate it with a camera under existing authorization.

## Independent-validation plan (not yet run)

A future bounded validator can re-extract the *same hashes* from the owner-supplied archive, independently decode the DLL routine instructions and packet construction (including little-endian byte order and the `0x4F1` rounding/count unit), then independently read the existing validated T-046 APP instruction sites. Negative controls should include (i) the wrong packet length or shifted word offsets; (ii) a non-256 chunk-size configuration; and (iii) other `0x4F4/0x4F5` field layouts not being mistaken for `0x4F7`. **This PR does not report that validation as complete.**

Sample *offline* reproduction commands (using a separately obtained copy of the owner-provided archive; commands shown for analyst use only):

```sh
sha256sum runcam6-f.7z
# Extract only FRM.exe, USB_CAM.dll and the INI/profile files; never execute them.
sha256sum USB_CAM.dll FRM.exe
objdump -p USB_CAM.dll
objdump -d -M intel --start-address=0x10007bb0 --stop-address=0x10007c50 USB_CAM.dll
objdump -d -M intel --start-address=0x10023c98 --stop-address=0x10023d95 USB_CAM.dll
```

**Next decision:** Ask the research lead to assign an independent offline validation of **only** the `0x04F1` and `0x04F7` host/device field correspondences. Do not promote H12/H13 or perform a USB, firmware, loader, or physical-camera experiment based on this report.
