#!/usr/bin/env python3
"""T-103: bounded call-graph census for RAW/JPEG/still-capture functions.

Read-only, deterministic.

Instrument (state scope explicitly in the report):
  * direct A32 BL / BLX-immediate edges only, decoded from every 4-byte-aligned word;
  * BFS over a HEURISTIC caller-function graph (call site mapped to the nearest preceding
    push{...,lr}) from a fixed root set (sysAppInit + still-capture task-init bodies);
  * data-word occurrences (a function address stored as an aligned word) are reported
    separately and are NOT treated as calls;
  * indirect calls, computed targets, other instruction modes, other firmware
    components and runtime registration are blind spots.

Outputs one line per target plus a summary. Exit 0 when the hash gate passes.
"""
import struct
import sys

import t103_lib as L

ROOTS = {
    0x40003498: 'sysAppInit',
    0x400D3A5C: 'modeswInit',
    0x400F86F4: 'appInit',
    0x4016B660: 'SNAP_TASK_INIT',
    0x4015E818: 'CAP_BK_init',
    0x40191958: 'CDSP_BK_init',
    0x4016846C: 'STORE_BK_init',
    0x4016CF34: 'JPG_BK_init',
    0x401A4384: 'YUV_CB_init',
    0x401A27DC: 'yuvCbInit',
}

TARGETS = {
    # still-capture request / write path
    0x4015F728: 'captureTrigSensorSnap candidate',
    0x4016B0C4: 'snapshot encode/write request',
    0x40169F14: 'snapYuv2ExifJpgWrite',
    0x4016D110: 'jpgEncode handler',
    0x40167418: 'writer encode callee',
    0x401980A4: 'writer mode/state helper',
    0x40198164: 'buffer-size helper',
    0x401A0C98: 'write-buffer setup/teardown',
    0x401A096C: 'write-buffer append/len update',
    0x4053E898: 'generic save dispatcher (tag 0x401 = raw write)',
    # sensor / capture
    0x400D8538: 'sensorDoFuncSnapExpBegin',
    0x400D83A0: 'sonyimx283_SensorRegCtrl',
    0x400D93EC: 'sensor_cmdport_exp_write',
    0x400DAC38: 'SnapExpBegin callee',
    0x400D7D20: 'sensor readout sequence',
    0x4016FEA8: 'sp5kCapCfgModeSet wrapper',
    # RAW-labelled
    0x4049F0C8: 'ViewCB_RawData',
    0x4049F4CC: 'raw callback stored by View_RegisterVideoRAWCB',
    0x404A28D4: 'View_RegisterVideoRAWCB',
    0x4051E3A8: 'ClbtClacRawSnr (raw stride/channel stats)',
    0x4051F210: 'D:\\DCIM\\RAW.RAW writer',
    0x40521614: 'Clbt_SaveCapRaw',
    0x40519320: 'preview RAW save',
    0x40641754: 'host RAW flow cb A',
    0x4064193C: 'host RAW flow cb B',
    0x40641B20: 'raw->URGENT_CB request',
    0x405D3660: '12 bits raw path',
    0x405D76C0: '16 bits raw path',
    0x4036EDF8: 'raw16ToRaw8 consumer',
    0x402CE16C: 'ViewCB_RawData callee',
    0x405B3528: 'ViewCB_RawData callee 2',
    0x4051B340: 'ViewCB_RawData callee 3',
}


def decode_edges(data):
    """direct BL / BLX-immediate edges.

    Returns callers: target -> [(site, kind)] and a heuristic function-level
    forward map caller_entry -> [target], where caller_entry is the nearest
    preceding push{...,lr}. The heuristic is reported, never used as a
    standalone proof of ownership.
    """
    callers = {}
    fwd = {}
    for o in range(0, len(data) - 3, 4):
        w = struct.unpack_from('<I', data, o)[0]
        a = L.BASE + o
        t = None
        kind = None
        if (w & 0x0F000000) == 0x0B000000:  # BL
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            t = (a + 8 + (imm << 2)) & 0xFFFFFFFF
            kind = 'BL'
        elif (w & 0xFE000000) == 0xFA000000:  # BLX immediate
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            t = (a + 8 + (imm << 2) + ((w >> 24) & 1)) & 0xFFFFFFFF
            kind = 'BLX'
        if t is not None:
            callers.setdefault(t, []).append((a, kind))
            site = L.nearest_prologue(data, a)
            if site is not None:
                fwd.setdefault(site, set()).add(t)
    return callers, fwd


def bfs(fwd, callers, roots, limit=400000):
    """Reachability over the heuristic caller-function graph."""
    seen = {}
    queue = []
    for r, name in roots.items():
        seen[r] = (0, None)
        queue.append(r)
    i = 0
    while i < len(queue):
        cur = queue[i]
        i += 1
        d = seen[cur][0]
        if d > 12:
            continue
        for t in fwd.get(cur, ()):
            if t not in seen:
                seen[t] = (d + 1, cur)
                queue.append(t)
                if len(seen) > limit:
                    return seen
    return seen


def word_sites(data, t):
    return [o for o in range(0, len(data) - 3, 4)
            if struct.unpack_from('<I', data, o)[0] == t]


def main():
    data = L.load()
    callers, fwd = decode_edges(data)
    reach = bfs(fwd, callers, ROOTS)
    print('image', len(data), 'bytes; direct BL/BLX targets', len(callers),
          '; BFS-reachable functions', len(reach))
    for t, name in TARGETS.items():
        cs = callers.get(t, [])
        ws = word_sites(data, t)
        r = reach.get(t)
        print(f"\n{t:08x}  {name}")
        print(f"  direct callers: {len(cs)}")
        for a, kind in cs[:8]:
            print(f"    {kind} @{a:08x}  in {L.nearest_prologue(data, a) and hex(L.nearest_prologue(data, a))}")
        if r:
            path = []
            cur = t
            while cur is not None:
                path.append(cur)
                cur = reach[cur][1]
            path.reverse()
            print(f"  BL-reachable from roots: YES depth={r[0]}")
            print('    path ' + ' -> '.join(f'{x:08x}' for x in path[:10])
                  + (' ...' if len(path) > 10 else ''))
        else:
            print('  BL-reachable from roots: NO (blind spots apply)')
        print(f"  aligned-word occurrences: {len(ws)}"
              + ('' if not ws else '  ' + ' '.join(f'@{L.BASE + o:08x}' for o in ws[:6])))
        if not cs and not ws:
            print('  GRADE INPUT: no direct call, no stored address in this image')
    return 0


if __name__ == '__main__':
    sys.exit(main())
