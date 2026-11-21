#!/usr/bin/env python3
"""T-146 — small function index for the Linux-side EUC producer question.

Prints the bounded set of `AbilityWiFi` functions the T-146 report reasons
about, with: VA, file offset, tentative role, the evidence that supports the
role, its grade, and the number of **direct BL** callers (a lower bound — the
call graph here does not follow register-indirect `blx`, runtime callback
registration or computed targets).

Fail-closed on the SquashFS slice and the extracted AbilityWiFi hash.
Read-only; writes nothing.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import t136_lib  # noqa: E402

ROOT = os.environ.get(
    "T146_ROOTFS",
    "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/"
    "T/opencode/pcproc-t146/rootfs")

# Reuses t136_lib.verify_inputs?  That pins a different temp path; do the check
# here instead so the T-146 rootfs is the one validated.
import hashlib  # noqa: E402


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


SLICE = os.path.abspath(os.path.join(
    HERE, "..", "..", "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"))
if sha256_file(SLICE) != t136_lib.SLICE_SHA256:
    raise SystemExit("FATAL: slice hash mismatch")
BIN = os.path.join(ROOT, "usr/sbin/AbilityWiFi")
if sha256_file(BIN) != t136_lib.BINARY_SHA256:
    raise SystemExit("FATAL: AbilityWiFi hash mismatch")

img = t136_lib.Image(BIN)
e = img.elf

# (VA, tentative role, evidence, grade)
ROWS = [
    (0x5E6A0, "IPC channel-init wrapper (type,id,name,config)",
     "sole call site of DualosIpc_ChannelInit 0x15B94 @0x5E844", "DIRECT"),
    (0x5E3A4, "HceWiFi_LinuxIPC_GetCleanSHM_Address (__FILE__ 0x15FD84)",
     "DualosIpc_GetRequestShmBuffer @0x5E41C/0x5E540", "DIRECT"),
    (0x5E47C, "HceWiFi_LinuxIPC_SendDataToRemote (__FILE__ 0x15FDAC)",
     "sole call site of DualosIpc_ChannelSend @0x5E5E4", "DIRECT"),
    (0x5C720, "HceWiFiLiveStreamingInterface_PopData (tag 0x15F41C)",
     "sends len=0 on 0x1C9C08 / src 0x1C9C0C", "DIRECT"),
    (0x5CE50, "NetworkLinux_IPCWiFiTunnelToThreadX (tag 0x15F718)",
     "0xABCDEF01/2 command gate 0x543210FF; ~400 generated API wrappers call it",
     "DIRECT"),
    (0x5D8D0, "WiFiMain_APIInterfaceToThreadX (tag 0x15F9D8)",
     "{u32 totalLen; char name[]; data @0x44}", "DIRECT"),
    (0x7050C, "linuxipctest send thunk",
     "handle [0x1CD44C] -> 0x5E47C", "DIRECT"),
    (0x70558, "NetworkLinux_IPCAPIChannelInit(type,id) -> handle [0x1CD44C]",
     "name 'Linux WiFiMain IPC channel' @0x164CAC; only caller 0x708CC", "DIRECT"),
    (0x710D0, "NetworkLinux_IPC_PTPTunnelToThreadX (tag 0x165A0C)",
     "{u32 cmd;u32 len;u32 ptr; 24B desc; payload @0x28}", "DIRECT"),
    (0x71A74, "PTP-IP chunk writer -> /media/diskh/%s",
     "T-136/T-139; calls 0x710D0", "DIRECT (T-139)"),
    (0x72218, "PTP-IP receive callback (PTPIP_FujiFilm_RecvDataProcess)",
     "registered at conn+0x34 by 0x73E04 (T-136)", "DIRECT (T-136)"),
    (0x5D480, "WiFiMonitor rx callback -> 0x21C5C dispatcher",
     "registered as channel +0x28 (T-138)", "DIRECT (T-138)"),
    (0x21C5C, "WiFiMonitor_Main command dispatcher ({name,fn} table 0x14FA30)",
     "2 BL callers only (0x5D4E0, 0x70B44) (T-138)", "DIRECT (T-138)"),
    (0x52E30, '"json" handler: case 0x100 writes 0x1C6D71',
     "table slot 0x14FA90 (T-138)", "DIRECT (T-138)"),
    (0x519D4, "JSON live-view handler (object 0x1BB758)",
     "reaches 0x5C0D0 -> LiveStream pop (T-136)", "DIRECT (T-136)"),
]

print("%-10s %-10s %-4s %s" % ("VA", "file_off", "xref", "role"))
for va, role, ev, grade in ROWS:
    off = e.va_to_off(va)
    n = len(img.direct_callers(va))
    print("%08X  %08X  %-4d %s" % (va, off, n, role))
    print("%-10s %-10s %-4s   evidence: %s" % ("", "", "", ev))
    print("%-10s %-10s %-4s   grade: %s" % ("", "", "", grade))
