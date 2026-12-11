#!/usr/bin/env python3
"""T-108: reproducible, deterministic function index for the 2.00 APP slice.

Output
------
``research/tooling/firmware-2.00-app-index.json`` -- the persisted index consumed
by :class:`xhalf.FunctionIndex`, with a header (slice, SHA-256, size, PROVISIONAL
VA base, generator, sources, coverage) and function records sorted by VA.

Layers (kept distinct in ``source`` / ``confidence``)
-----------------------------------------------------
``validated``
    Curated seed list below: entries whose identity or boundary is recorded in
    ``findings/confirmed.md`` (items 16-39) or in a task report whose own claims
    table grades the fact (``research/disassembly/T-103-...md``, ``T-074``,
    ``T-081``, ``T-076``).  ``name_source`` cites the report and item; a seed
    whose report grades the role/boundary PROVISIONAL says so in
    ``limitations``.  Names are either the image's own log/``__func__`` string or
    an explicitly marked role label -- never a symbol-table name.
``disassembler``
    Ghidra 12.1.4 auto-analysis of the raw slice (``ARM:LE:32:v7``, base
    ``0x40000000``, default analyzers).  Only Ghidra's own function boundaries
    are taken from it; names are Ghidra's ``FUN_xxxxxxxx`` defaults and carry
    ``confidence="disassembler"``.
``heuristic``
    ``push {..., lr}`` prologue candidates.  Materialized only when no
    disassembler layer is available (or ``--include-heuristics`` is passed),
    because T-104 measured ~63% more prologue hits than Ghidra procedures over
    the same bytes -- over-segmentation is the known failure mode.

Everything else (strings, callers, callees) is re-derived from the raw slice by
this script through ``scripts/analysis/xhalf.py``: strings from LDR-literal pool
words inside each final extent, callers/callees from direct ``BL``/``BLX``
(immediate) edges whose target is an indexed function entry.  Computed and
indirect control flow is excluded and said so in the header.

Usage
-----
::

    python3 scripts/analysis/build_index.py --slice app --version 2.00
    python3 scripts/analysis/build_index.py --slice app --version 2.00 --run-ghidra
    python3 scripts/analysis/build_index.py --slice app --version 2.00 \
        --ghidra-export /tmp/export.tsv
    python3 scripts/analysis/build_index.py --check

The default command auto-detects a Ghidra install (``GHIDRA_INSTALL_DIR``,
``GHIDRA_HOME``, ``/opt/ghidra*``, ``/usr/local/ghidra*``, ``/Applications/ghidra_*``);
if none is found it builds the validated+heuristic layers, records
``sources.disassembler.status="unavailable"`` in the header, and prints a
warning.  Add ``--require-ghidra`` to fail instead.

Safety: read-only.  The slice is opened through ``xhalf``, which refuses a size
or SHA-256 mismatch.  Ghidra writes only to a fresh temporary directory; the
firmware image and this repository are never modified.
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import xhalf  # noqa: E402  (shared, hash-pinned slice access + A32 decoders)

GENERATOR = (
    "scripts/analysis/build_index.py --slice app --version 2.00 "
    "(T-108 index builder)"
)
SCHEMA_VERSION = 1

SUPPORTED = {"app": "2.00"}

# Ghidra settings recorded in the header and used by the runner.
GHIDRA_PROCESSOR = "ARM:LE:32:v7"
GHIDRA_LOADER = "BinaryLoader"
GHIDRA_BASE = "0x40000000"

MAX_STRINGS_PER_FUNCTION = 8

# ---------------------------------------------------------------------------
# Library surface this script depends on
# ---------------------------------------------------------------------------

# These are private-but-stable A32 helpers in xhalf.py.  The public API exposes
# per-word decoding only, which would mean one pread() per word over 3.7 M
# words.  We use the helpers as-is (no re-implementation) and fail loudly if the
# library renames them, so a silent mis-decode is impossible.
_REQUIRED_HELPERS = ("_is_branch", "_is_blx_imm", "_ldr_literal_fields")


def _require_library_api() -> None:
    missing = [name for name in _REQUIRED_HELPERS if not hasattr(xhalf, name)]
    if missing:
        raise SystemExit(
            "xhalf.py no longer exposes %s; scripts/analysis/build_index.py was "
            "written against that helper surface. Update the builder rather than "
            "guessing decoders." % ", ".join(missing)
        )


# ---------------------------------------------------------------------------
# Validated seed layer
# ---------------------------------------------------------------------------
#
# (va, name, end_va_or_None, subsystem, name_source, limitations)
#
# - ``end_va=None`` means "take the extent from the disassembler layer".
# - ``subsystem`` is a coarse report-derived area label, NOT module ownership.
# - ``name_source`` cites the report+item that supports the name/boundary.
# - A PROVISIONAL role/boundary in the source report is repeated in
#   ``limitations`` so the record never upgrades the report's grade.

SEEDS = (
    # -- startup / reset / MMU -------------------------------------------------
    (0x40000EC0, "reset_handler", None, "startup",
     "role label; research/disassembly/T-015-*.md, validated T-016 "
     "(confirmed item 16: reset-path structure)",
     ("Ghidra body stops early at the four banked-MSR startup words Ghidra "
      "12.1.4 cannot decode (confirmed item 16); the true body end is unknown "
      "and the stored extent is a lower bound",)),
    (0x40001180, "cache_tlb_maintenance", None, "startup",
     "role label; T-015/T-016 (confirmed item 16)",
     ()),
    (0x4000143C, "mmu_control_setup", None, "startup",
     "role label; T-015/T-016, T-051/T-052 (confirmed item 36: TTBR0/DACR/SCTLR)",
     ()),
    (0x4000147C, "mmu_setup_veneer_r0_1", None, "startup",
     "role label; T-015/T-016 (confirmed item 16)",
     ()),
    (0x400017C0, "mmio_init_0x10402000", None, "startup",
     "role label; T-015 (item 16 quotes the call; device identity unresolved)",
     ("role/device identity PROVISIONAL (T-015)",)),
    (0x400010A0, "page_table_builder", None, "startup",
     "role label; T-051/T-052 (confirmed item 36: builds TTBR0 page tables)",
     ()),
    (0x4000148C, "amp_boot_main", None, "startup",
     'image string "[CPU1]amp_boot_main"; T-018/T-019, T-021/T-022 '
     "(confirmed item 18)",
     ()),
    (0x40002FEC, "ampPMCore", None, "startup",
     "image log string ampPMCore (linuxboot/boot_arm.c); T-018/T-019, T-022 "
     "(confirmed item 18)",
     ()),
    (0x40007E58, "cpu1_register_restore", None, "startup",
     'image string "[CPU1]disable mmu"; T-054/T-055 (confirmed item 38)',
     ()),
    (0x4000826C, "cpu1_register_restore_sibling", None, "startup",
     "sibling routine of 0x40007E58; T-054/T-055 (confirmed item 38)",
     ()),
    # -- ThreadX RTOS ----------------------------------------------------------
    (0x40003498, "sysAppInit", None, "rtos",
     "application entry name (image __func__ \"sysAppInit\"); T-018/T-019 "
     "(confirmed item 17)",
     ()),
    (0x4001F908, "tx_thread_create_shaped_init", None, "rtos",
     "role label (tx_thread_create-shaped initializer); T-018/T-019 "
     "(confirmed item 17)",
     ("ThreadX identity strongly supported; a functional clone is not excluded "
      "(item 17)",)),
    (0x40001A10, "wfi_dispatch_loop", None, "rtos",
     "role label; T-018/T-019 (confirmed item 17)", ()),
    (0x40021784, "threadx_start", None, "rtos",
     "role label; T-018/T-019 (confirmed item 17: kernel-start path)", ()),
    (0x40003B84, "scheduler_init", None, "rtos",
     "role label; T-018/T-019, T-020/T-023 (confirmed items 17, 19)", ()),
    (0x40003BEC, "scheduler_init_sibling", None, "rtos",
     "role label; T-018/T-019 (confirmed item 17)", ()),
    (0x4001F8DC, "threadx_start_helper", None, "rtos",
     "role label; T-018/T-019 (confirmed item 17)", ()),
    (0x40049DE4, "thread_initial_frame_builder", None, "rtos",
     "role label; T-018/T-019 (confirmed item 17)", ()),
    (0x40049E20, "thread_resume", None, "rtos",
     "role label; T-018/T-019 (confirmed item 17)", ()),
    (0x40049D88, "kernel_start_path", None, "rtos",
     "role label; T-018/T-019 (confirmed item 17)", ()),
    (0x4001FAD8, "system_timer_thread_entry", None, "rtos",
     'image task name "System Timer Thread"; T-018/T-019 (confirmed item 17)', ()),
    (0x4001C40C, "BK_thread_entry", None, "rtos",
     'image thread name "BK"; T-018/T-019 (confirmed item 17)', ()),
    # -- USB host interface / RAM boot handoff --------------------------------
    (0x40056798, "halusbBulkDataRx", None, "usb",
     'image trace string "halusbBulkDataRx" referenced at 0x400569C8; '
     "T-040/T-042 (confirmed item 29)",
     ()),
    (0x40056AC0, "usb_endpoint_alt_routine", None, "usb",
     "literal-pool alternative selected by FUN_401E0F98; T-040/T-042 "
     "(confirmed item 29)",
     ("exact role beyond 'endpoint routine' unestablished (item 29)",)),
    (0x401E0F98, "usb_endpoint_dispatch", None, "usb",
     "role label; T-040/T-042 (confirmed item 29)", ()),
    (0x401DF9CC, "queue1_type10_poster", None, "usb",
     "role label (posts type 10 to queue 1 on bulk-RX success); T-076",
     ()),
    (0x401E0E6C, "USBCONTROL_handler", None, "usb",
     'queue-1 task name "USBCONTROL" (0x40B17364); T-076',
     ()),
    (0x401BA2B8, "USBTARGET_task_entry", None, "usb",
     'queue-1 task name "USBTARGET" (0x40B1738A); T-076',
     ()),
    (0x401BA258, "usb_target_registrar", None, "usb",
     "role label; T-081 (validated range [0x401BA258,0x401BA290))", ()),
    (0x401BA0AC, "usb_target_dispatch_stub", None, "usb",
     "role label; T-081 (range [0x401BA0AC,0x401BA0C0))", ()),
    (0x401BA020, "usb_target_index_getter", None, "usb",
     "role label; T-081 (range [0x401BA020,0x401BA02C))", ()),
    (0x401B9FCC, "usb_target_index_setter", None, "usb",
     "role label; T-081 (range [0x401B9FCC,0x401BA008))", ()),
    (0x4038D6D0, "usb_mode_setter", None, "usb",
     "role label; T-081 (range [0x4038D6D0,0x4038D754))", ()),
    (0x401E1280, "usb_personality_state_machine", 0x401E12C0, "usb",
     "role label; T-042 / T-081 (head range [0x401E1280,0x401E12C0)); full "
     "dispatcher body [0x401E1280,0x401E2000) per T-042",
     ("extent is the T-081 state-machine head, not the full dispatcher body; "
      "Ghidra created no function entry for the body (T-042)",)),
    (0x401E1F40, "boot_body_state6", 0x401E1FE4, "boot-handoff",
     "role label; T-042 / T-081 (range [0x401E1F40,0x401E1FE4))",
     ()),
    (0x401EB1EC, "stub_executor", None, "boot-handoff",
     "role label (copies static stub, I-cache invalidates, blx); T-045/T-046 "
     "(confirmed item 33)",
     ()),
    (0x401ED070, "static_boot_stub", 0x401ED870, "boot-handoff",
     "role label: static code copied to the boot buffer; T-045/T-046 "
     "(confirmed item 33: 0x800-byte stub at 0x401ED070)",
     ("extent assumed as 0x800 bytes from the item-33 copy length",)),
    (0x401EADF0, "vendor_0x76_handler", None, "usb",
     "role label; T-040/T-042 (confirmed item 30)", ()),
    (0x401EC1C4, "magic_or_path_classifier", None, "usb",
     "role label; T-040/T-042 (confirmed item 30)", ()),
    (0x401EC5F4, "vendor_0x84_transfer", None, "usb",
     "role label; T-040/T-042 (confirmed item 30)", ()),
    (0x405802A0, "ptp_packet_engine", None, "usb",
     "role label; T-040/T-042 (confirmed item 30: registered as handler type 4)",
     ("transport (USB vs Wi-Fi PTPIP) PROVISIONAL (item 30)",)),
    # -- VFS / storage --------------------------------------------------------
    (0x4001019C, "vfs_open_like", None, "vfs",
     "API label 'open'; T-026/T-028 (confirmed item 21)",
     ("API label PROVISIONAL, not a proven POSIX ABI (item 21)",)),
    (0x40010330, "vfs_write_like", None, "vfs",
     "API label 'write'; T-026/T-028 (confirmed item 21)",
     ("API label PROVISIONAL, not a proven POSIX ABI (item 21)",)),
    (0x40010294, "vfs_close_like", None, "vfs",
     "API label 'close'; T-026/T-028 (confirmed item 21)",
     ("API label PROVISIONAL, not a proven POSIX ABI (item 21)",)),
    (0x400102D4, "vfs_read_like", None, "vfs",
     "API label 'read'; T-026/T-028 (confirmed item 21)",
     ("API label PROVISIONAL, not a proven POSIX ABI (item 21)",)),
    (0x40011478, "vfsDevIdGetByName", None, "vfs",
     "image-string/API name; T-040/T-042 (confirmed item 30)", ()),
    (0x400C84BC, "mountDevice", None, "storage",
     "role label; T-048/T-049 (confirmed item 35)", ()),
    (0x400C8D80, "mountVolume", None, "storage",
     "role label; T-048/T-049 (confirmed item 35)", ()),
    (0x400CE594, "volume_op_init", None, "storage",
     "role label; T-048/T-049 (confirmed item 35)", ()),
    (0x400CDE5C, "libnand_write", None, "storage",
     "role label; T-048/T-049 (confirmed item 35)", ()),
    (0x400C72A4, "boot_read_op", None, "storage",
     "role label; T-044/T-046 (confirmed item 34: op 0xA boot read)", ()),
    # -- snapshot / JPEG / image processing ----------------------------------
    (0x400D3ECC, "cdspBootInit", None, "cdsp",
     "role label (log name cdspBootInit); T-024/T-025 (confirmed item 20)", ()),
    (0x400D3A5C, "modeswInit", None, "image-processing",
     "role label (log name modeswInit); T-024/T-025 (confirmed item 20)", ()),
    (0x4016B0C4, "snapshot_request", 0x4016B280, "snapshot",
     "role label; T-024/T-028 + T-103 (body [0x4016B0C4,0x4016B280))",
     ("request role PROVISIONAL (item 20)",)),
    (0x40169F14, "snapYuv2ExifJpgWrite", 0x4016B0C4, "snapshot",
     'image string "snapYuv2ExifJpgWrite"; T-026/T-028 + T-103',
     ("body is non-contiguous: [0x40169F14,0x4016AF30) plus "
      "[0x4016AF7C,0x4016B0C4) (item 21); the single extent spans the gap",)),
    (0x4016CF34, "jpeg_init", None, "jpeg",
     "role label; T-024/T-025 (confirmed item 20)", ()),
    (0x4016D110, "jpgEncode_candidate", 0x4016D75C, "jpeg",
     'candidate entry: image string "jpgEncode" referenced at 0x4016D14C; '
     "T-024/T-027 + T-103 (body [0x4016D110,0x4016D75C))",
     ("CANDIDATE boundary/encoder role PROVISIONAL (item 20); zero direct "
      "BL/BLX callers, only a stored table word (T-103 item 12)",)),
    (0x4016CADC, "jpeg_sender", None, "jpeg",
     "role label; T-026/T-028 (confirmed item 22)", ()),
    (0x40190784, "jpeg_sender_tail", None, "jpeg",
     "role label (messaging call with event 0x385); T-026/T-028 (confirmed "
     "item 22)", ()),
    (0x4006993C, "messaging_routine", None, "rtos",
     "role label; T-026/T-028 (confirmed item 22)", ()),
    (0x40199F84, "codec_wrapper_1", None, "jpeg",
     "role label; T-026/T-028 (confirmed item 22)",
     ("actual core target UNKNOWN (item 22)",)),
    (0x4019A0AC, "codec_wrapper_2", None, "jpeg",
     "role label; T-026/T-028 (confirmed item 22)",
     ("actual core target UNKNOWN (item 22)",)),
    (0x40185858, "generic_setter_veneer", None, "snapshot",
     "role label; T-025/T-028 (confirmed item 22)", ()),
    # -- RAW capture toolchain (T-103) ---------------------------------------
    (0x400D8538, "__sensorDoFuncSnapExpBegin", 0x400D8A58, "image-processing",
     'image string "__sensorDoFuncSnapExpBegin" @0x40AF3003; T-024/T-025 + '
     "T-103 (body [0x400D8538,0x400D8A58))",
     ("candidate boundary in item 20; body quoted by T-103",)),
    (0x400D83A0, "sonyimx283_SensorRegCtrl_candidate", None, "image-processing",
     'image string "sonyimx283_SensorRegCtrl"; T-024/T-025 (confirmed item 20)',
     ("candidate boundary; does not establish the fitted sensor (item 20)",)),
    (0x4015F728, "captureTrigSensorSnap_candidate", None, "snapshot",
     'image string "captureTrigSensorSnap"; T-024/T-025 (confirmed item 20)',
     ("candidate boundary, not a proven capture-request entry (item 20)",)),
    (0x40169AC8, "store_candidate", None, "snapshot",
     "role label; T-024/T-025 (confirmed item 20)",
     ("first boundary/role PROVISIONAL (item 20)",)),
    (0x4016947C, "icat0001_jpg_writer", None, "snapshot",
     'image string "ICAT0001.JPG"; T-024/T-025 (confirmed item 20)',
     ("no demonstrated file-write call (item 20)",)),
    (0x4053E898, "generic_save_dispatcher", 0x4053EA44, "snapshot",
     "role label; T-103 section 3.5 (body [0x4053E898,0x4053EA44))",
     ()),
    (0x40164800, "snapBufAlloc", 0x4016519C, "snapshot",
     "image log strings at 0x40B08DED/0x40B08E59 (snap raw / Snap Buffer used); "
     "T-103 section 3.3 (body [0x40164800,0x4016519C))",
     ()),
    (0x40167190, "snapBufRawAlloc", 0x401671F4, "snapshot",
     "role label; T-103 section 4 item 2 (body [0x40167190,0x401671F4))",
     ("0 BL callers, 0 word references (T-103, bounded)",)),
    (0x4051E3A8, "ClbtClacRawSnr", 0x4051F210, "raw-capture",
     'image string "ClbtClacRawSnr"; T-103 section 3.3(b) '
     "(body [0x4051E3A8,0x4051F210))",
     ("reachable only through the calibration raw writer (T-103, PROVISIONAL)",)),
    (0x4051F210, "raw_file_writer", 0x4051F710, "raw-capture",
     'image strings "D:\\DCIM\\RAW.RAW", "RAW OB:%d %d %d %d"; T-103 section 4 '
     "item 6 (body [0x4051F210,0x4051F710))",
     ("0 BL callers; likely table/pointer dispatch (T-103)",)),
    (0x4049F0C8, "ViewCB_RawData", 0x4049F2EC, "raw-capture",
     'image log string "#S#ViewCB_RawData#N#"; T-103 section 3.3(a) '
     "(body [0x4049F0C8,0x4049F2EC))",
     ("registered into a capture-sequence slot; invocation UNKNOWN (T-103)",)),
    (0x404A28D4, "View_RegisterVideoRAWCB", None, "raw-capture",
     "role label; T-103 section 4 item 10",
     ("0 BL callers, 0 word references (T-103, bounded)",)),
    (0x404A5D34, "CaptureSequenceCB", None, "snapshot",
     'image log string ">>CaptureSequenceCB - uiCaptureIndex=%d"; T-103',
     ()),
    (0x401C8F4C, "saveRaw_init", 0x401C9B18, "raw-capture",
     "role label (saveRaw/savePrvFrm task engine created at init); T-103 "
     "section 4 item 5 (body [0x401C8F4C,0x401C9B18))",
     ()),
    (0x401C4310, "saveRaw_task_entry_1", None, "raw-capture",
     "task entry passed to task-create by 0x401C8F4C; T-103 section 4 item 4", ()),
    (0x401C4020, "saveRaw_task_entry_2", None, "raw-capture",
     "task entry passed to task-create by 0x401C8F4C; T-103 section 4 item 4", ()),
    (0x401C5F0C, "saveRaw_task_entry_3", None, "raw-capture",
     "task entry passed to task-create by 0x401C8F4C; T-103 section 4 item 4", ()),
    (0x40191958, "CDSP_BK_task", None, "cdsp",
     'image task name "CDSP_BK" (cdsp_action.c); T-103 section 3.3', ()),
    (0x401A27DC, "yuvCbInit", None, "cdsp",
     "role label (8-byte veneer to 0x401A2814); T-103 section 3.3", ()),
    (0x401A4384, "YUV_CB_task", None, "cdsp",
     'image task name "YUV_CB"; T-103 section 3.3', ()),
    (0x40641754, "cdsp_output_classifier", None, "cdsp",
     "role label; T-103 section 3.3 (classifies CDSP output buffers)", ()),
    # -- calibration ----------------------------------------------------------
    (0x405DD4F0, "calibration_entry", None, "calibration",
     "role label; T-061/T-062 (confirmed item 39)", ()),
    (0x405DAA2C, "calibration_data_init", None, "calibration",
     "role label; T-061/T-062 (confirmed item 39)", ()),
    (0x40125E4C, "calibration_record_checksum_save", None, "calibration",
     "role label; T-061/T-062 (confirmed item 39)", ()),
    (0x4015B840, "colddata_open_write", None, "calibration",
     "role label (open-like mode 0x20 on A:/RO_RES/COLDDATA.BIN); "
     "T-061/T-062 (confirmed item 39)",
     ("API label PROVISIONAL (item 39)",)),
    # -- Wi-Fi IPC -----------------------------------------------------------
    (0x405E5EAC, "HceWiFi_LinuxCommand", 0x405E5EF0, "wifi",
     'image __func__ string "HceWiFi_LinuxCommand" @0x40C05217; T-074 section '
     "3.1 (code + pool [0x405E5EAC,0x405E5EF0))",
     ()),
    (0x405E6304, "HceWiFi_LinuxBoot", None, "wifi",
     'image __func__ string "HceWiFi_LinuxBoot" @0x40C05262; T-074 section 3.1',
     ()),
    # -- helpers quoted by validated items ----------------------------------
    (0x4002A7BC, "dma_addr_translate", None, "usb",
     "role label (clears bit 30 after range/alignment checks); T-040/T-042 "
     "(confirmed item 29)",
     ("arithmetic CONFIRMED; physical DRAM/MMU map NOT established (item 29)",)),
    (0x400029D8, "cache_maintenance_helper", None, "startup",
     "role label (CP15 I-cache invalidate helper); T-042/T-046 (confirmed items "
     "32-33)", ()),
    (0x40020D28, "allocator", None, "rtos",
     "role label (heap allocator used by the boot path); T-045/T-046 "
     "(confirmed item 33)", ()),
    (0x400070D8, "error_log_routine", None, "startup",
     "role label; T-051/T-052 (confirmed item 37)", ()),
    (0x40007148, "assert_routine", None, "startup",
     "role label (log -> bkpt #0); T-051/T-052 (confirmed item 37)", ()),
)

SEED_VAS = tuple(seed[0] for seed in SEEDS)


# ---------------------------------------------------------------------------
# Embedded Ghidra exporter
# ---------------------------------------------------------------------------

GHIDRA_EXPORTER = r"""
// T-108 v3: create functions at validated seed entries that auto-analysis missed,
// then export boundaries. Args: <out.tsv> <hex va>...
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeIterator;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import java.io.PrintWriter;

public class ExportFunctions extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) { println("need output path"); return; }
        int created = 0, present = 0, failed = 0;
        for (int i = 1; i < args.length; i++) {
            Address a = toAddr(Long.parseLong(args[i].replace("0x", ""), 16));
            if (getFunctionAt(a) != null) { present++; continue; }
            try {
                new DisassembleCommand(a, null, true).applyTo(currentProgram, monitor);
                if (getInstructionAt(a) == null) { failed++; continue; }
                createFunction(a, null);
                if (getFunctionAt(a) != null) created++; else failed++;
            } catch (Exception e) {
                failed++;
                println("createFunction failed at " + a + ": " + e);
            }
        }
        println("SEEDED present=" + present + " created=" + created + " failed=" + failed);

        PrintWriter pw = new PrintWriter(args[0]);
        pw.println("META\tlanguage\t" + currentProgram.getLanguageID());
        pw.println("META\tmin_address\t" + currentProgram.getMinAddress());
        pw.println("META\tmax_address\t" + currentProgram.getMaxAddress());
        pw.println("META\tseed_created\t" + created);
        pw.println("META\tseed_present\t" + present);
        pw.println("META\tseed_failed\t" + failed);
        FunctionManager fm = currentProgram.getFunctionManager();
        int total = 0, emitted = 0;
        for (Function f : fm.getFunctions(true)) {
            total++;
            AddressSetView body = f.getBody();
            if (body == null || body.isEmpty()) continue;
            Address entry = f.getEntryPoint();
            long rangeStart = -1, rangeEnd = -1;
            int ranges = 0;
            StringBuilder rangeLines = new StringBuilder();
            AddressRangeIterator it = body.getAddressRanges();
            while (it.hasNext()) {
                AddressRange r = it.next();
                ranges++;
                if (rangeStart < 0 && r.getMinAddress().compareTo(entry) <= 0
                        && entry.compareTo(r.getMaxAddress()) <= 0) {
                    rangeStart = r.getMinAddress().getOffset();
                    rangeEnd = r.getMaxAddress().getOffset() + 1;
                }
                // T-376: record EVERY address range, not only the entry range.
                rangeLines.append("R\t").append(Long.toHexString(entry.getOffset()))
                        .append("\t").append(Long.toHexString(r.getMinAddress().getOffset()))
                        .append("\t").append(Long.toHexString(r.getMaxAddress().getOffset() + 1))
                        .append("\t").append(ranges - 1).append("\n");
            }
            if (rangeStart < 0) { rangeStart = entry.getOffset(); rangeEnd = entry.getOffset() + 1; }
            String flags = "";
            if (f.isThunk()) flags += "T";
            if (f.isExternal()) flags += "X";
            if (ranges > 1) flags += "N";
            if (entry.getOffset() % 4 != 0) flags += "M";
            pw.print(rangeLines.toString());
            pw.println("F\t" + Long.toHexString(body.getMinAddress().getOffset())
                    + "\t" + Long.toHexString(body.getMaxAddress().getOffset() + 1)
                    + "\t" + Long.toHexString(entry.getOffset())
                    + "\t" + Long.toHexString(rangeStart)
                    + "\t" + Long.toHexString(rangeEnd)
                    + "\t" + body.getNumAddresses()
                    + "\t" + ranges + "\t" + flags + "\t" + f.getName());
            emitted++;
        }
        pw.println("META\tfunctions_total\t" + total);
        pw.println("META\tfunctions_emitted\t" + emitted);
        pw.close();
        println("ExportFunctions: " + emitted + "/" + total + " -> " + args[0]);
    }
}
"""


# ---------------------------------------------------------------------------
# Slice-side derived data
# ---------------------------------------------------------------------------


class Blob:
    """Read-only word access over one verified slice image."""

    def __init__(self, slice_):
        self.slice = slice_
        self.va_base = slice_.va_base
        self.data = slice_.read(0, slice_.size)
        self.size = len(self.data)

    def word(self, off):
        return struct.unpack_from("<I", self.data, off)[0]


def ldr_literal_sites(blob):
    """All LDR-literal sites as ``[(site_va, pool_value_or_None), ...]``.

    The pool value is the 32-bit word at the computed pool address (the value
    the instruction would load), or ``None`` when the pool address falls
    outside the slice.
    """
    out = []
    n = blob.size & ~3
    fields = xhalf._ldr_literal_fields
    for i, (word,) in enumerate(struct.iter_unpack("<I", memoryview(blob.data)[:n])):
        site_va = blob.va_base + i * 4
        decoded = fields(word, site_va)
        if decoded is None:
            continue
        _rt, pool_va = decoded
        pool_off = pool_va - blob.va_base
        if 0 <= pool_off <= blob.size - 4:
            out.append((site_va, blob.word(pool_off)))
        else:
            out.append((site_va, None))
    return out


def branch_sites(blob):
    """All direct ``BL`` / ``BLX(immediate)`` sites as ``[(site_va, target_va)]``.

    Only call-class branches: ``BL`` (bit 24 set) and the unconditional
    ``BLX`` immediate encoding.  Plain ``B`` (including tail calls) is excluded.
    """
    out = []
    n = blob.size & ~3
    is_branch = xhalf._is_branch
    is_blx = xhalf._is_blx_imm
    target_of = xhalf.branch_target
    for i, (word,) in enumerate(struct.iter_unpack("<I", memoryview(blob.data)[:n])):
        if is_blx(word):
            site_va = blob.va_base + i * 4
            out.append((site_va, target_of(word, site_va)))
        elif is_branch(word) and ((word >> 24) & 0x1):
            site_va = blob.va_base + i * 4
            out.append((site_va, target_of(word, site_va)))
    return out


def prologue_candidates(blob):
    """Aligned words shaped like ``push {..., lr}`` (``0xE92Dxxxx``, bit 14).

    Heuristic only: T-104 measured ~63% more of these than Ghidra procedures.
    """
    out = []
    n = blob.size & ~3
    for i, (word,) in enumerate(struct.iter_unpack("<I", memoryview(blob.data)[:n])):
        if (word >> 16) == 0xE92D and (word & 0x4000):
            out.append(blob.va_base + i * 4)
    return out


class IntervalIndex:
    """Innermost-interval lookup (greatest start <= va with end > va)."""

    def __init__(self, intervals):
        self._iv = sorted(intervals)  # (start, end, va)
        self._starts = [entry[0] for entry in self._iv]
        self._prefix_max_end = []
        running = 0
        for _start, end, _va in self._iv:
            running = max(running, end)
            self._prefix_max_end.append(running)

    def find(self, va):
        i = bisect.bisect_right(self._starts, va) - 1
        while i >= 0:
            start, end, entry = self._iv[i]
            if start <= va < end:
                return self._iv[i]
            if self._prefix_max_end[i] <= va:
                break
            i -= 1
        return None


def strings_for_extent(extent_start, extent_end, lit_sites, string_starts):
    """Strings whose VA is a value of an LDR-literal pool word inside the extent."""
    site_vas = [entry[0] for entry in lit_sites]
    position = bisect.bisect_left(site_vas, extent_start)
    strings = []
    seen = set()
    while position < len(lit_sites):
        site_va, value = lit_sites[position]
        if site_va >= extent_end:
            break
        text = string_starts.get(value) if value is not None else None
        if text is not None and text not in seen:
            seen.add(text)
            strings.append(text)
        position += 1
    strings.sort()
    truncated = 0
    if len(strings) > MAX_STRINGS_PER_FUNCTION:
        truncated = len(strings) - MAX_STRINGS_PER_FUNCTION
        strings = strings[:MAX_STRINGS_PER_FUNCTION]
    return strings, truncated


def strings_for_ranges(ranges, lit_sites, string_starts):
    """Strings referenced by literal pools inside ANY of a record's ranges."""
    site_vas = [entry[0] for entry in lit_sites]
    seen = set()
    for extent_start, extent_end in ranges:
        position = bisect.bisect_left(site_vas, extent_start)
        while position < len(lit_sites):
            site_va, value = lit_sites[position]
            if site_va >= extent_end:
                break
            text = string_starts.get(value) if value is not None else None
            if text is not None:
                seen.add(text)
            position += 1
    strings = sorted(seen)
    truncated = 0
    if len(strings) > MAX_STRINGS_PER_FUNCTION:
        truncated = len(strings) - MAX_STRINGS_PER_FUNCTION
        strings = strings[:MAX_STRINGS_PER_FUNCTION]
    return strings, truncated


def call_targets(sites, intervals):
    """Resolve direct-call sites to indexed function entries.

    A site counts only when its target is exactly an indexed entry; interior
    targets are counted, not silently attributed.
    """
    callees = set()
    non_entry = 0
    for _site_va, target in sites:
        hit = intervals.find(target)
        if hit is not None and hit[2] == target:
            callees.add(target)
        else:
            non_entry += 1
    return callees, non_entry


def build_edge_index(edges, intervals):
    """Bucket direct-call sites by the innermost indexed function containing them."""
    index = {}
    unattributed = 0
    for site_va, target in edges:
        owner = intervals.find(site_va)
        if owner is None:
            unattributed += 1
            continue
        index.setdefault(owner[2], []).append((site_va, target))
    return index, unattributed


# ---------------------------------------------------------------------------
# Ghidra export parsing / running
# ---------------------------------------------------------------------------


def _maybe_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return value


def parse_ghidra_export(path):
    meta = {}
    functions = []
    range_map = {}
    with open(path, "r", encoding="utf-8") as handle:
        for raw in handle:
            line = raw.rstrip("\n")
            if not line:
                continue
            parts = line.split("\t")
            if parts[0] == "META" and len(parts) >= 3:
                meta[parts[1]] = parts[2]
                continue
            if parts[0] == "R" and len(parts) >= 4:
                # T-376: "R\t<entry>\t<range_start>\t<range_end>\t<index>"
                range_map.setdefault(int(parts[1], 16), []).append(
                    (int(parts[2], 16), int(parts[3], 16))
                )
                continue
            if parts[0] != "F" or len(parts) < 10:
                continue
            functions.append(
                {
                    "body_min": int(parts[1], 16),
                    "body_end": int(parts[2], 16),
                    "va": int(parts[3], 16),
                    "range_start": int(parts[4], 16),
                    "range_end": int(parts[5], 16),
                    "body_bytes": int(parts[6]),
                    "range_count": int(parts[7]),
                    "flags": parts[8],
                    "name": parts[9],
                }
            )
    if not functions:
        raise SystemExit("Ghidra export %s contains no function records" % path)
    for rec in functions:
        rec["ranges"] = sorted(range_map.get(rec["va"], []))
        if not rec["ranges"]:
            # An older export without R lines still parses: one entry range.
            rec["ranges"] = [(rec["range_start"], rec["range_end"])]
    functions.sort(key=lambda rec: (rec["va"], rec["range_start"]))
    return meta, functions


def find_ghidra_home(explicit):
    candidates = []
    if explicit:
        candidates.append(explicit)
    for env_name in ("GHIDRA_INSTALL_DIR", "GHIDRA_HOME"):
        value = os.environ.get(env_name)
        if value:
            candidates.append(value)
    for root in ("/opt", "/usr/local", "/Applications"):
        try:
            for name in sorted(os.listdir(root)):
                if name.lower().startswith("ghidra"):
                    candidates.append(os.path.join(root, name))
        except OSError:
            pass
    for candidate in candidates:
        support = os.path.join(candidate, "support", "analyzeHeadless")
        if os.path.isfile(support) and os.access(support, os.X_OK):
            return os.path.abspath(candidate)
    return None


def run_ghidra(ghidra_home, slice_path, out_tsv, timeout_s):
    """Run headless auto-analysis and export function boundaries.

    Returns ``log_path``.  An analysis timeout is a hard failure: a partial
    export must never be turned into a committed index.
    """
    analyze = os.path.join(ghidra_home, "support", "analyzeHeadless")
    work = tempfile.mkdtemp(prefix="xhalf-t108-")
    script_dir = os.path.join(work, "scripts")
    os.makedirs(script_dir, exist_ok=True)
    with open(os.path.join(script_dir, "ExportFunctions.java"), "w",
              encoding="utf-8") as handle:
        handle.write(GHIDRA_EXPORTER)
    project_dir = os.path.join(work, "project")
    os.makedirs(project_dir, exist_ok=True)
    log_path = os.path.join(work, "analyze.log")

    cmd = [
        analyze, project_dir, "t108index",
        "-import", slice_path,
        "-processor", GHIDRA_PROCESSOR,
        "-loader", GHIDRA_LOADER,
        "-loader-baseAddr", GHIDRA_BASE,
        "-scriptPath", script_dir,
        "-postScript", "ExportFunctions.java", out_tsv,
        *[hex(va) for va in SEED_VAS],
        "-log", log_path,
        "-analysisTimeoutPerFile", str(timeout_s),
    ]
    print("running: %s" % " ".join(cmd), file=sys.stderr)
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stdout or "")
        sys.stderr.write(result.stderr or "")
        raise SystemExit(
            "Ghidra headless analysis failed (exit %d); see %s"
            % (result.returncode, log_path)
        )
    if not os.path.isfile(out_tsv):
        sys.stderr.write(result.stdout or "")
        sys.stderr.write(result.stderr or "")
        raise SystemExit(
            "Ghidra exited 0 but produced no export at %s; the post script did "
            "not run. See %s" % (out_tsv, log_path)
        )
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read().lower()
        if "timed out" in text or "analysis was canceled" in text:
            raise SystemExit(
                "Ghidra reported an analysis timeout; the export would be a "
                "partial view of the image. Re-run with a larger "
                "--ghidra-timeout (log: %s)" % log_path
            )
    except OSError:
        pass
    return log_path


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------


def build_index(*, slice_name, version, ghidra_export, ghidra_home, run_ghidra_flag,
                require_ghidra, include_heuristics, ghidra_timeout):
    if SUPPORTED.get(slice_name) != version:
        raise SystemExit(
            "this builder is pinned to %s; got slice=%r version=%r"
            % (", ".join("%s %s" % (k, v) for k, v in sorted(SUPPORTED.items())),
               slice_name, version)
        )

    _require_library_api()
    slice_ = xhalf.load_slice(slice_name)  # verifies size + SHA-256, fails closed
    blob = Blob(slice_)

    # ---- disassembler layer ------------------------------------------------
    ghidra_meta = {}
    ghidra_functions = []
    export_sha = None
    disassembler_status = "unavailable"

    if ghidra_export is None and (run_ghidra_flag or ghidra_home or require_ghidra):
        detected = find_ghidra_home(ghidra_home)
        if detected is None:
            if require_ghidra:
                raise SystemExit(
                    "--require-ghidra was given but no Ghidra install was found; "
                    "pass --ghidra-home <dir> or set GHIDRA_INSTALL_DIR"
                )
        else:
            tmp_tsv = os.path.join(
                tempfile.mkdtemp(prefix="xhalf-t108-export-"), "export.tsv"
            )
            log_path = run_ghidra(
                detected, slice_.path, tmp_tsv, ghidra_timeout
            )
            print("Ghidra log: %s" % log_path, file=sys.stderr)
            ghidra_export = tmp_tsv

    if ghidra_export is not None:
        if not os.path.isfile(ghidra_export):
            raise SystemExit("Ghidra export not found: %s" % ghidra_export)
        with open(ghidra_export, "rb") as handle:
            export_sha = hashlib.sha256(handle.read()).hexdigest()
        ghidra_meta, ghidra_functions = parse_ghidra_export(ghidra_export)
        disassembler_status = "complete"
    elif require_ghidra:
        raise SystemExit("--require-ghidra given but no export was produced")

    # ---- Phase A: determine record extents ---------------------------------
    records = {}
    ghidra_intervals = []

    entries_sorted = sorted(fn["va"] for fn in ghidra_functions)
    truncated_records = 0
    misaligned_records = 0
    for fn in ghidra_functions:
        va = fn["va"]
        if "M" in fn["flags"]:
            misaligned_records += 1
        # The blanket caveat for every disassembler record is stated once in the
        # header; per-record limitations carry only what is specific to that body.
        limitations = []
        if len(fn["ranges"]) > 1:
            limitations.append(
                "Ghidra body has %d address ranges; record.ranges lists every range "
                "and va/end_va/size describe the entry-containing range"
                % len(fn["ranges"])
            )
        if fn["body_min"] < va:
            limitations.append(
                "Ghidra body includes bytes before the entry (body starts 0x%X)"
                % fn["body_min"]
            )
        if "M" in fn["flags"]:
            limitations.append(
                "entry is not 4-byte aligned (Thumb-mode candidate); the validated "
                "windows are A32"
            )
        # A Ghidra range that swallows another function entry is over-extended:
        # truncate at that entry and keep the original end in the limitation.
        ranges = []
        for range_start, range_end in fn["ranges"]:
            end = range_end
            position = bisect.bisect_right(entries_sorted, range_start)
            while position < len(entries_sorted):
                candidate = entries_sorted[position]
                if candidate == va or candidate <= range_start:
                    position += 1
                    continue
                if candidate >= end:
                    break
                limitations.append(
                    "Ghidra range [0x%X,0x%X) truncated at the next function "
                    "entry 0x%X" % (range_start, end, candidate)
                )
                end = candidate
                truncated_records += 1
                break
            if end <= range_start:
                continue
            ranges.append((range_start, end))
        if not ranges:
            continue
        entry_range = next(
            ((s, e) for s, e in ranges if s <= va < e), ranges[0]
        )
        records[va] = {
            "va": va,
            "end_va": entry_range[1],
            "ranges": ranges,
            "name": fn["name"],
            "name_source": "Ghidra 12.1.4 auto-analysis function name",
            "subsystem": None,
            "source": "disassembler",
            "confidence": "disassembler",
            "limitations": sorted(set(limitations)),
        }
        ghidra_intervals.extend((s, e, va) for s, e in ranges)

    ghidra_index = IntervalIndex(ghidra_intervals) if ghidra_intervals else None
    seed_unresolved = []
    seed_matched = 0
    seed_added_subentry = 0

    # Seeds override the disassembler layer where they name the same entry.
    for va, name, end_va, subsystem, name_source, limitations in SEEDS:
        if va < blob.va_base or va >= blob.va_base + blob.size:
            raise SystemExit("seed 0x%X lies outside the slice" % va)
        if va & 3:
            raise SystemExit("seed 0x%X is not 4-byte aligned" % va)
        record = records.get(va)
        if record is not None:
            record["name"] = name
            record["name_source"] = name_source
            record["subsystem"] = subsystem
            record["source"] = "validated"
            record["confidence"] = "validated"
            record["limitations"] = sorted(set(record["limitations"]) | set(limitations))
            if end_va is not None and end_va > va:
                if len(record.get("ranges", ())) > 1:
                    record["limitations"] = sorted(
                        set(record["limitations"])
                        | {"validated extent [0x%X,0x%X) overrides the Ghidra "
                           "multi-range body; record.ranges is the validated extent"
                           % (va, end_va)}
                    )
                record["end_va"] = end_va
                record["ranges"] = [(va, end_va)]
            seed_matched += 1
            continue

        # No disassembler entry at this VA: borrow an extent where possible.
        extent_end = end_va
        host = None
        if extent_end is None and ghidra_index is not None:
            host = ghidra_index.find(va)
            if host is not None:
                extent_end = host[1]
        if extent_end is None or extent_end <= va:
            seed_unresolved.append(va)
            continue
        seed_limitations = list(limitations)
        if host is not None:
            seed_limitations.append(
                "sub-entry range inside disassembler function 0x%X; extent is that "
                "function's body" % host[2]
            )
            seed_added_subentry += 1
        records[va] = {
            "va": va,
            "end_va": extent_end,
            "ranges": [(va, extent_end)],
            "name": name,
            "name_source": name_source,
            "subsystem": subsystem,
            "source": "validated",
            "confidence": "validated",
            "limitations": sorted(set(seed_limitations)),
        }

    # ---- heuristic layer ---------------------------------------------------
    prologues = prologue_candidates(blob)
    heuristic_records = 0
    if not ghidra_functions or include_heuristics:
        covered = IntervalIndex(
            [(rec["va"], rec["end_va"], rec["va"]) for rec in records.values()]
        )
        starts = sorted(set(prologues + [blob.va_base + blob.size]))
        for position, va in enumerate(starts[:-1]):
            if va in records or covered.find(va) is not None:
                continue
            end_va = min(starts[position + 1], va + 0x1000)
            if end_va <= va:
                continue
            records[va] = {
                "va": va,
                "end_va": end_va,
                "ranges": [(va, end_va)],
                "name": "prologue_%08X" % va,
                "name_source": "prologue-shaped word (push {..., lr}); heuristic only",
                "subsystem": None,
                "source": "heuristic",
                "confidence": "heuristic",
                "limitations": [
                    "prologue-shaped, unverified boundary",
                    "extent is the distance to the next prologue candidate "
                    "(capped at 0x1000), not a demonstrated function body",
                ],
            }
            heuristic_records += 1

    # ---- Phase B: derive strings + direct call edges from raw bytes --------
    ordered = sorted(records.values(), key=lambda rec: rec["va"])
    intervals = IntervalIndex(
        [
            (range_start, range_end, rec["va"])
            for rec in ordered
            for range_start, range_end in rec["ranges"]
        ]
    )
    lit_sites = ldr_literal_sites(blob)
    string_starts = {blob.va_base + off: text for off, text in slice_.strings(4)}
    edges = branch_sites(blob)
    edge_index, unattributed_sites = build_edge_index(edges, intervals)

    callers = {}
    edge_pairs = set()
    bl_to_non_entry_total = 0
    strings_truncated_total = 0
    for rec in ordered:
        sites = edge_index.get(rec["va"], [])
        callee_set, non_entry = call_targets(sites, intervals)
        bl_to_non_entry_total += non_entry
        rec["callees"] = sorted(callee_set)
        for callee_va in callee_set:
            edge_pairs.add((rec["va"], callee_va))
            callers.setdefault(callee_va, set()).add(rec["va"])
        strings, truncated = strings_for_ranges(
            rec["ranges"], lit_sites, string_starts
        )
        rec["strings"] = strings
        strings_truncated_total += truncated

    # Callers are assigned only after every caller record has contributed an
    # edge; reading the map inside the loop above would make the result depend
    # on VA order.
    for rec in ordered:
        rec["callers"] = sorted(callers.get(rec["va"], ()))

    # ---- finalize records --------------------------------------------------
    out_records = []
    for rec in ordered:
        end = rec["end_va"]
        if end <= rec["va"]:
            raise SystemExit("internal error: record 0x%X has an empty extent" % rec["va"])
        out_records.append(
            {
                "va": rec["va"],
                "file_offset": rec["va"] - blob.va_base,
                "end_va": end,
                "size": end - rec["va"],
                "ranges": [[s, e] for s, e in rec["ranges"]],
                "name": rec["name"],
                "name_source": rec["name_source"],
                "strings": sorted(set(rec["strings"])),
                "callers": sorted(set(rec["callers"])),
                "callees": sorted(set(rec["callees"])),
                "subsystem": rec["subsystem"],
                "source": rec["source"],
                "confidence": rec["confidence"],
                "limitations": sorted(set(rec["limitations"])),
            }
        )

    # ---- coverage ----------------------------------------------------------
    def union_bytes(intervals_in):
        total = 0
        current_start = None
        current_end = None
        for start, end in sorted(intervals_in):
            if current_start is None:
                current_start, current_end = start, end
            elif start <= current_end:
                current_end = max(current_end, end)
            else:
                total += current_end - current_start
                current_start, current_end = start, end
        if current_start is not None:
            total += current_end - current_start
        return total

    body_bytes = union_bytes(
        [(s, e) for rec in out_records for s, e in rec["ranges"]]
    )
    entry_range_bytes = union_bytes(
        [(rec["va"], rec["end_va"]) for rec in out_records]
    )
    multi_range_records = sum(1 for rec in out_records if len(rec["ranges"]) > 1)
    non_entry_range_sites = 0
    for site_va, _target in edges:
        owner = intervals.find(site_va)
        if owner is None:
            continue
        owner_record = records[owner[2]]
        if not (owner_record["va"] <= site_va < owner_record["end_va"]):
            non_entry_range_sites += 1
    source_counts = {}
    for rec in out_records:
        source_counts[rec["source"]] = source_counts.get(rec["source"], 0) + 1

    ghidra_noncontiguous = sum(1 for fn in ghidra_functions if "N" in fn["flags"])
    ghidra_thunks = sum(1 for fn in ghidra_functions if "T" in fn["flags"])

    header = {
        "schema_version": SCHEMA_VERSION,
        "artifact": slice_name,
        "slice": slice_name,
        "firmware_version": version,
        "sha256": slice_.sha256,
        "size": slice_.size,
        "va_base": blob.va_base,
        "va_base_status": (
            "PROVISIONAL (strong): image-local virtual/link base 0x40000000 "
            "(va = 0x40000000 + file_offset), inherited from findings/confirmed.md "
            "item 13 and research/firmware-format/container-map.md. Not a physical "
            "address; the physical load address is UNKNOWN."
        ),
        "generator": GENERATOR,
        "tool_versions": {
            "python": "%d.%d.%d" % sys.version_info[:3],
            "xhalf_library": "scripts/analysis/xhalf.py (T-107, commit aff0354)",
            # The export is the layer input (its SHA-256 is recorded below), so
            # the tool version is a constant here rather than a property of how
            # this particular run obtained the export.
            "ghidra": "Ghidra 12.1.4 headless, %s, default analyzers"
                      % GHIDRA_PROCESSOR,
            "ghidra_export_language": ghidra_meta.get("language"),
        },
        "sources": {
            "validated": {
                "records": source_counts.get("validated", 0),
                "description": (
                    "curated seeds whose identity/boundary is recorded in "
                    "findings/confirmed.md (items 16-39) or a task report with its "
                    "own graded claim; name_source cites the source per record"
                ),
                "seeds_defined": len(SEEDS),
                "seeds_matched_disassembler_entry": seed_matched,
                "seeds_added_as_subentry": seed_added_subentry,
                "seeds_unresolved": [hex(va) for va in seed_unresolved],
            },
            "disassembler": {
                "status": disassembler_status,
                "records": source_counts.get("disassembler", 0),
                "tool": "Ghidra 12.1.4 headless",
                "settings": {
                    "language": GHIDRA_PROCESSOR,
                    "loader": GHIDRA_LOADER,
                    "base_address": GHIDRA_BASE,
                    "analyzers": "default",
                },
                "export_sha256": export_sha,
                "export_language": ghidra_meta.get("language"),
                "procedures_total": len(ghidra_functions),
                "procedures_noncontiguous": ghidra_noncontiguous,
                "procedures_thunk": ghidra_thunks,
                "procedures_not_4_aligned": misaligned_records,
                "seed_entries_created": _maybe_int(ghidra_meta.get("seed_created")),
                "seed_entries_present": _maybe_int(ghidra_meta.get("seed_present")),
                "seed_entries_failed": _maybe_int(ghidra_meta.get("seed_failed")),
                "records_truncated_at_next_entry": truncated_records,
                "extent_rule": (
                    "record.ranges lists every Ghidra address range (each truncated "
                    "at the next Ghidra function entry inside it); va/end_va/size "
                    "describe the range containing the entry point. Callers, "
                    "callees, strings and byte coverage are derived over all ranges."
                ),
            },
            "heuristic": {
                "records": source_counts.get("heuristic", 0),
                "materialized": bool(heuristic_records),
                "prologue_candidates_scanned": len(prologues),
                "description": (
                    "push {..., lr} prologue candidates; kept separate from "
                    "disassembler entries because T-104 measured ~63% more of "
                    "them than Ghidra procedures over the same bytes"
                ),
            },
        },
        "coverage": {
            "functions": len(out_records),
            "slice_bytes": slice_.size,
            "code_bytes_union": body_bytes,
            "code_bytes_entry_ranges_union": entry_range_bytes,
            "code_bytes_non_entry_ranges": body_bytes - entry_range_bytes,
            "code_fraction": round(body_bytes / slice_.size, 6),
            "multi_range_functions": multi_range_records,
            "bl_sites_in_non_entry_ranges": non_entry_range_sites,
            "functions_with_strings": sum(1 for rec in out_records if rec["strings"]),
            "functions_with_callers": sum(1 for rec in out_records if rec["callers"]),
            "direct_call_edges": len(edge_pairs),
            "bl_to_non_entry_targets": bl_to_non_entry_total,
            "bl_sites_scanned": len(edges),
            "bl_sites_outside_any_record": unattributed_sites,
            "strings_truncated": strings_truncated_total,
            "unknown_regions": (
                "no section/segment map exists for this raw slice; "
                "coverage.code_bytes_union is the union of record extents, which "
                "includes data bytes inside Ghidra bodies and excludes code inside "
                "no indexed record"
            ),
        },
        "limitations": [
            "Direct B/BL edges only: callers/callees come from BL and BLX(immediate) "
            "sites whose target is exactly an indexed function entry. Computed, "
            "indirect, table-dispatched and tail-call (plain B) edges are NOT "
            "represented; absence of a caller is not proof of no caller.",
            "Strings are values of LDR-literal pool words inside the record extent "
            "that equal an ASCII string start VA (>=4 printable bytes). MOVW/MOVT "
            "and computed string addresses are not covered.",
            "Record extents are Ghidra bodies, validated report ranges, or "
            "prologue-to-next-prologue spans. A Ghidra body with several address "
            "ranges keeps all of them in record.ranges; va/end_va/size describe the "
            "entry-containing range only, so use record.ranges for containment. A "
            "validated seed that pins an explicit end stores that single extent.",
            "subsystem is a coarse report-derived area label from the seed list "
            "only; it is NOT module ownership and is null for disassembler and "
            "heuristic records.",
            "va_base is PROVISIONAL; the physical load address is UNKNOWN.",
            "Ghidra 12.1.4's ARM languages cannot decode four banked-MSR startup "
            "words (confirmed item 16), so boundaries near 0x40000EC0 may be "
            "affected by that tooling gap.",
        ],
    }

    return {"header": header, "functions": out_records}


def dumps(document):
    return json.dumps(document, sort_keys=True, indent=1, ensure_ascii=True) + "\n"


# ---------------------------------------------------------------------------
# --check: reload through xhalf.FunctionIndex and re-derive a sample
# ---------------------------------------------------------------------------


def check_index(path, sample_size=20):
    _require_library_api()
    index = xhalf.FunctionIndex(path)
    slice_ = xhalf.load_slice("app")
    blob = Blob(slice_)

    with open(path, "r", encoding="utf-8") as handle:
        document = json.load(handle)
    header = document.get("header", {})
    failures = []

    if header.get("sha256") != slice_.sha256:
        failures.append("header sha256 %r != slice sha256 %r"
                        % (header.get("sha256"), slice_.sha256))
    if header.get("size") != slice_.size:
        failures.append("header size %r != slice size %d"
                        % (header.get("size"), slice_.size))
    if header.get("va_base") != slice_.va_base:
        failures.append("header va_base %r != library va_base 0x%X"
                        % (header.get("va_base"), slice_.va_base))

    records = index.all()
    if len(records) != len(document.get("functions", [])):
        failures.append("FunctionIndex loaded %d records, file has %d"
                        % (len(records), len(document.get("functions", []))))

    intervals = IntervalIndex([(rec["va"], rec["end_va"], rec["va"]) for rec in records])
    lit_sites = ldr_literal_sites(blob)
    string_starts = {blob.va_base + off: text for off, text in slice_.strings(4)}
    edges = branch_sites(blob)

    step = max(1, len(records) // max(1, sample_size))
    sample = records[::step][:sample_size]

    for rec in sample:
        where = "0x%X" % rec["va"]
        if rec["va"] & 1:
            failures.append("%s is not 2-byte aligned" % where)
        if rec["end_va"] <= rec["va"]:
            failures.append("%s empty extent" % where)
        if rec["size"] != rec["end_va"] - rec["va"]:
            failures.append("%s size disagrees with end_va - va" % where)
        if rec["file_offset"] != rec["va"] - blob.va_base:
            failures.append("%s file_offset disagrees with va - va_base" % where)
        if rec["file_offset"] < 0 or rec["end_va"] > blob.va_base + blob.size:
            failures.append("%s extent leaves the slice" % where)
            continue
        ranges = [(s, e) for s, e in rec.get("ranges", [(rec["va"], rec["end_va"])])]
        if not any(s <= rec["va"] < e for s, e in ranges):
            failures.append("%s has no range containing its entry" % where)
        if not ranges:
            failures.append("%s has an empty range list" % where)
        entry_end = next((e for s, e in ranges if s <= rec["va"] < e), None)
        if entry_end is not None and entry_end != rec["end_va"]:
            failures.append("%s end_va is not the entry-range end" % where)
        sites = [(s, t) for s, t in edges if any(a <= s < b for a, b in ranges)]
        callee_set, _non_entry = call_targets(sites, intervals)
        strings, _truncated = strings_for_ranges(
            ranges, lit_sites, string_starts
        )
        if set(callee_set) != set(rec["callees"]):
            failures.append("%s callees differ: index=%s recomputed=%s"
                            % (where, rec["callees"], sorted(callee_set)))
        if set(strings) != set(rec["strings"]):
            failures.append("%s strings differ: index=%s recomputed=%s"
                            % (where, rec["strings"], strings))
        for callee_va in rec["callees"][:4]:
            target = index.by_addr(callee_va)
            if target is None or rec["va"] not in target["callers"]:
                failures.append("%s -> 0x%X is not reciprocated in the callee's "
                                "callers" % (where, callee_va))

    print("checked %d/%d records (file %s)" % (len(sample), len(records), path))
    print("index header: %d functions, %d code bytes, va_base 0x%X"
          % (len(records), header.get("coverage", {}).get("code_bytes_union", -1),
             header.get("va_base", 0)))
    if failures:
        print("CHECK FAIL (%d)" % len(failures))
        for item in failures:
            print("  - " + item)
        return 1
    print("CHECK PASS")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Build or check the 2.00 APP function index (T-108).",
    )
    parser.add_argument("--slice", default="app", help="slice registry name (app)")
    parser.add_argument("--version", default="2.00", help="firmware version (2.00)")
    parser.add_argument("--out", default=xhalf.INDEX_RELPATH, help="output JSON path")
    parser.add_argument("--ghidra-export", default=None,
                        help="reuse an ExportFunctions.java TSV instead of running Ghidra")
    parser.add_argument("--ghidra-home", default=None,
                        help="Ghidra install directory (contains support/analyzeHeadless)")
    parser.add_argument("--run-ghidra", action="store_true",
                        help="force a fresh headless Ghidra analysis")
    parser.add_argument("--require-ghidra", action="store_true",
                        help="fail instead of falling back when no Ghidra is available")
    parser.add_argument("--include-heuristics", action="store_true",
                        help="also materialize prologue-derived records")
    parser.add_argument("--ghidra-timeout", type=int, default=3600,
                        help="Ghidra per-file analysis timeout in seconds (default 3600)")
    parser.add_argument("--check", action="store_true",
                        help="load the existing index via xhalf.FunctionIndex and "
                             "re-derive a sample from raw bytes")
    parser.add_argument("--check-sample", type=int, default=20,
                        help="number of records to re-derive in --check (default 20)")
    parser.add_argument("--emit-java", default=None,
                        help="write the embedded Ghidra exporter script to this path "
                             "and exit")
    parser.add_argument("--print-summary", action="store_true",
                        help="also print the built header")
    args = parser.parse_args(argv)

    if args.emit_java:
        with open(args.emit_java, "w", encoding="utf-8") as handle:
            handle.write(GHIDRA_EXPORTER)
        print("wrote %s" % args.emit_java)
        return 0

    if args.check:
        return check_index(args.out, args.check_sample)

    document = build_index(
        slice_name=args.slice,
        version=args.version,
        ghidra_export=args.ghidra_export,
        ghidra_home=args.ghidra_home,
        run_ghidra_flag=args.run_ghidra,
        require_ghidra=args.require_ghidra,
        include_heuristics=args.include_heuristics,
        ghidra_timeout=args.ghidra_timeout,
    )
    text = dumps(document)

    out_path = xhalf._resolve_path(args.out)
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as handle:
        handle.write(text)

    header = document["header"]
    coverage = header["coverage"]
    print("wrote %s" % out_path)
    print("  functions: %d (validated %d, disassembler %d, heuristic %d)"
          % (coverage["functions"],
             header["sources"]["validated"]["records"],
             header["sources"]["disassembler"]["records"],
             header["sources"]["heuristic"]["records"]))
    print("  code bytes (union): %d / %d (%.2f%%)"
          % (coverage["code_bytes_union"], coverage["slice_bytes"],
             100.0 * coverage["code_fraction"]))
    print("  direct call edges: %d; BL targets not at an indexed entry: %d"
          % (coverage["direct_call_edges"], coverage["bl_to_non_entry_targets"]))
    print("  disassembler status: %s (export %s)"
          % (header["sources"]["disassembler"]["status"],
             header["sources"]["disassembler"]["export_sha256"]))
    if header["sources"]["validated"]["seeds_unresolved"]:
        print("  unresolved seeds: %s"
              % ", ".join(header["sources"]["validated"]["seeds_unresolved"]))
    if args.print_summary:
        print(json.dumps(header, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
