#!/usr/bin/env python3
"""T-351 (XHF-585): the sink-logger session driver - FAIL-CLOSED, artifacts only.

Implements the T-350 report section 4 host sequence exactly, reusing the
validated tool module (tools/h12/sidc-payload.py, SHA 5cc2c9b5...) shapes:
Link/_ZpLinkIO construction, brn_guard with the C-3 reconnect re-guard logic
(mirrored in arm()), the P0b JPG sweep helpers, ONE 0x1008 trigger per pop,
the restore-first discipline (mod._zp_restore).

    python3 -I scripts/disassembly/t351_sink_logger_session.py            # plan only
    python3 -I scripts/disassembly/t351_sink_logger_session.py --self-test
    python3 -I scripts/disassembly/t351_sink_logger_session.py --dry-run
    python3 -I scripts/disassembly/t351_sink_logger_session.py --run --go OWNER-GO-T351-SINKLOGGER

Exit codes: 0 = round completed with a classified outcome (or self-test/dry-run
pass); 1 = a gate failed (restore attempted); 2 = refused (no go / bad args /
artifact pin mismatch); 3 = INCONCLUSIVE (a read/write/trigger failed).

GO STRING: OWNER-GO-T351-SINKLOGGER

SINK VERIFICATION STATE (explicit, T-351 spec step 5): the sink first-words
live at 0x4043xxxx etc - OUTSIDE the 0x1027 window. The host CANNOT read the
sink words directly. Sink verification is the install payload's own
fail-closed verify loop + the status word (1 = all 14 sink words matched
their stub displaced copies before any patch was written).

Nothing is run without the owner's explicit go plus the day-of card-state
attestation. No ops 0x1021-0x1026 are ever sent. No write below window
offset 0x400. Nothing past window offset 0x10000.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
PAYLOAD_DIR = os.path.join(REPO, "build", "payloads")
MANIFEST_PATH = os.path.join(PAYLOAD_DIR, "t350_manifest.json")

SESSION_APPROVED = False
GO_REQUIRED = "OWNER-GO-T351-SINKLOGGER"
TOOL_SHA = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
REC_BASE = 0x40E4DF02
RECORD_HI = 0x400
ZP_HOOK_OFF = 0x124A
ZP_WORKER = 0x4005B8C4
MERGED_GADGET = 0x40002740
ZP_JPG = 0x3801
PLACE_OFF = 0x9FE
OUT_OFF = 0xBFE
INST_OFF = 0x100E
BUF_VA = 0x40E4EB70
BUF_OFF = BUF_VA - REC_BASE
SENTINEL = 0xA5C3C3A5
MAGIC = 0x474F4C53
CAP = 12
REC_LEN = 24
HDR_LEN = 16
COUNTER_SEED = 0x5A5A0000
OK = 0x2001
WRITE_SPANS = [
    (PLACE_OFF, PLACE_OFF + 432, "trampoline placement"),
    (OUT_OFF, OUT_OFF + 416, "handler part2 + buffer"),
    (INST_OFF, INST_OFF + 384, "install image"),
    (ZP_HOOK_OFF, ZP_HOOK_OFF + 16, "k=1 hook slot"),
]
EXPECT = {
    "t350_trampoline_placement.bin": ("e0ac7a1cf9264f7232100815d99b757f80b628b277c1371ae5598298dbddc56f", 432),
    "t350_trampoline_output.bin": ("a127305b9521f9d9b95bc46755e8fb865beb29129119647edcedbb67bfe4eea9", 416),
    "t350_install.bin": ("6c4a3df3fd6b154b0437496c8568923f8088bac730d4d34db19c6ab88dcece59", 384),
    "t350_buffer_prestate.bin": ("ae7e034499480a259f8c7857a8814956936a7db32a3a8c4af22a8d187001affa", 304),
}
SINKS = [(0, 0x4043B580), (1, 0x40508FB0), (2, 0x405621D4), (3, 0x404341C4),
         (4, 0x404336D0), (5, 0x40433E98), (6, 0x40433EE4), (7, 0x4043BA24),
         (8, 0x4042D784), (9, 0x40232030), (10, 0x4044ADB0), (11, 0x401FF348),
         (12, 0x402294D4), (13, 0x404323A4)]


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _fail(msg, rc):
    print(f"T351 REFUSED/FAILED (fail-closed, rc {rc}): {msg}", flush=True)
    return rc


def _load_module():
    spec = importlib.util.spec_from_file_location("sidc_payload_mod", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_artifacts():
    out = {}
    try:
        man = json.loads(open(MANIFEST_PATH).read())
    except Exception as exc:
        print(f"artifact pins: cannot read manifest {MANIFEST_PATH}: {exc}")
        return None
    if man.get("placement_sha") != EXPECT["t350_trampoline_placement.bin"][0]:
        print("artifact pins: manifest placement_sha mismatch"); return None
    if man.get("output_sha") != EXPECT["t350_trampoline_output.bin"][0]:
        print("artifact pins: manifest output_sha mismatch"); return None
    if man.get("install_sha") != EXPECT["t350_install.bin"][0]:
        print("artifact pins: manifest install_sha mismatch (fixed payload required)"); return None
    for name, (sha, size) in EXPECT.items():
        p = os.path.join(PAYLOAD_DIR, name)
        try:
            b = open(p, "rb").read()
        except Exception as exc:
            print(f"artifact pins: cannot read {p}: {exc} (build with the T-350 builders first)")
            return None
        if len(b) != size or _sha(b) != sha:
            print(f"artifact pins: {name} size/sha mismatch (len {len(b)}, sha {_sha(b)[:12]}...)")
            return None
        out[name] = b
    if int(man["buf_va"], 16) != BUF_VA or int(man["cap"]) != CAP:
        print("artifact pins: manifest buf_va/cap mismatch"); return None
    return out


def decode_record(words):
    if len(words) != 6:
        return None
    if all(w == SENTINEL for w in words):
        return None
    if words[0] == COUNTER_SEED + 2 and all(w == SENTINEL for w in words[1:]):
        return None
    return {"seq": words[0] & 0xFF, "sink_id": (words[0] >> 8) & 0xFF,
            "time_lo": words[1], "time_hi": words[2], "lr": words[3],
            "arg": words[4], "plus6": words[5] & 0xFFFF, "plus5e": (words[5] >> 16) & 0xFFFF}


def self_test() -> int:
    fails = [0]
    def chk(name, ok):
        print(("PASS " if ok else "FAIL ") + name)
        if not ok:
            fails[0] += 1
    chk("tool file hash", _sha(open(TOOL, "rb").read()) == TOOL_SHA)
    chk("offsets above the no-write zone", PLACE_OFF >= RECORD_HI and OUT_OFF >= RECORD_HI
        and INST_OFF >= RECORD_HI and ZP_HOOK_OFF >= RECORD_HI and BUF_OFF >= RECORD_HI)
    chk("write spans within the window, none below 0x400, none past 0x10000",
        all(lo >= RECORD_HI and hi <= 0x10000 for lo, hi, _ in WRITE_SPANS))
    chk("write spans cover placement/output/install/hook shapes",
        (PLACE_OFF, PLACE_OFF + 432) in [(l, h) for l, h, _ in WRITE_SPANS]
        and (OUT_OFF, OUT_OFF + 416) in [(l, h) for l, h, _ in WRITE_SPANS]
        and (INST_OFF, INST_OFF + 384) in [(l, h) for l, h, _ in WRITE_SPANS])
    chk("BUF inside the output span", OUT_OFF <= BUF_OFF < OUT_OFF + 416)
    chk("manifest pins match EXPECT", _load_artifacts() is not None)
    rec = struct.pack("<6I", 3 | (11 << 8), 0x11111111, 0x22222222, 0x40412345, 0x40B02000, 0x02008000)
    d = decode_record(list(struct.unpack("<6I", rec)))
    chk("record decode round-trip", d is not None and d["seq"] == 3 and d["sink_id"] == 11
        and d["lr"] == 0x40412345 and d["arg"] == 0x40B02000 and d["plus6"] == 0x8000 and d["plus5e"] == 0x0200)
    chk("sentinel record decodes as unwritten", decode_record([SENTINEL] * 6) is None)
    chk("counter-only record decodes as unwritten",
        decode_record([COUNTER_SEED + 2] + [SENTINEL] * 5) is None)
    chk("go string set", GO_REQUIRED == "OWNER-GO-T351-SINKLOGGER")
    chk("sink count matches manifest IDs", len(SINKS) == 14 and [s[0] for s in SINKS] == list(range(14)))
    print(f"self-test: {11 - fails[0]}/11 pass" + ("" if fails[0] == 0 else f" ({fails[0]} FAILED)"))
    return 0 if fails[0] == 0 else 1


def dry_run() -> int:
    arts = _load_artifacts()
    if arts is None:
        return _fail("dry-run needs the pinned artifacts (build with the T-350 builders first)", 2)
    seq = [
        "connect: Link(factory=writer.PtpUsb, port_reset=_usb_port_reset); reconnect(); brn_guard(_ZpLinkIO)",
        f"write PLACE {len(arts['t350_trampoline_placement.bin'])}B at off {PLACE_OFF:#06x} via 0x1027 (27 blocks) + readback per block",
        f"write OUT {len(arts['t350_trampoline_output.bin'])}B at off {OUT_OFF:#06x} via 0x1027 (26 blocks, incl. buffer prestate at BUF {BUF_VA:#x}) + readback",
        f"P0b: GetObjectHandles 0x1007 + 0x1008 sweep to fileType {ZP_JPG:#06x} (UNARMED); warm-up 0x1008 on the JPG handle",
        f"arm 0x124A <- MERGED {MERGED_GADGET:#010x} (fresh 4-word read, dword1/2 must be 0, C-3 generation check); ONE 0x1008 trigger; restore via _zp_restore + verify",
        f"write INST {len(arts['t350_install.bin'])}B at off {INST_OFF:#06x} via 0x1027 (24 blocks) + readback",
        f"RMW counter seed {COUNTER_SEED:#010x} at BUF+16 (off {BUF_OFF+16:#06x}, block RMW) + readback",
        "arm 0x124A <- INST 0x40e4ef10; ONE 0x1008 trigger (payload runs n=2, restores hook itself)",
        f"read status at off {BUF_OFF+12:#06x} (1=success, 0xE0=refusal -> RMW restore + stop); counter at {BUF_OFF+16:#06x} (expect seed+2); hook slot (expect [ZP_WORKER,0,0,dword3])",
        f"read buffer header at off {BUF_OFF:#06x} (SLOG/count/cap/sentinel checkpoint)",
        "input('UNPLUG... RE-PLUG; press Enter')  # owner arc parks here (fifo pattern)",
        "link.reconnect('replug'); brn_guard re-run; read buffer header+records (off 0xC6E, 304B) via 0x1027; decode + classify",
        "print power-cycle reminder; exit (nothing stays armed)",
    ]
    for i, line in enumerate(seq, 1):
        print(f"DRY {i:2d}: {line}")
    print("dry-run: no USB touched; sequence printed for validator scrutiny")
    return 0


def main() -> int:
    global SESSION_APPROVED
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run", action="store_true", help="execute the round (needs --go)")
    ap.add_argument("--go", default="")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.dry_run:
        return dry_run()
    if not args.run:
        print(__doc__)
        print("PLAN ONLY - no live run. The session plan is the lead's document (XHF-585).")
        return 0
    if args.go != GO_REQUIRED:
        return _fail("--go does not match the required go string; nothing sent", 2)
    arts = _load_artifacts()
    if arts is None:
        return _fail("artifact pin mismatch; nothing sent", 2)
    mod = _load_module()
    if _sha(open(TOOL, "rb").read()) != TOOL_SHA:
        return _fail("tool hash mismatch; nothing sent", 2)
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset, log_fn=print)
    SESSION_APPROVED = True
    ZP_OFF = mod.ZP_HOOK_OFF
    io = mod._ZpLinkIO(link)

    def rd(off):
        code, params = link.read16(off)
        if code != OK or params is None or len(params) < 5:
            return None
        return [int(w) & 0xFFFFFFFF for w in params[1:5]]

    def wr(off, words):
        if off < RECORD_HI or off + 4 * len(words) > 0x10000:
            raise RuntimeError(f"refusing write off {off:#x} len {4*len(words)} outside window rules")
        if not any(lo <= off and off + 4 * len(words) <= hi for lo, hi, _ in WRITE_SPANS):
            raise RuntimeError(f"refusing write off {off:#x} outside cited spans")
        code, _ = link.write16(off, list(words))
        return code == OK

    def wr_blocks(off, data: bytes):
        if len(data) % 16:
            raise RuntimeError("image length not a multiple of 16")
        for i in range(len(data) // 16):
            words = list(struct.unpack("<4I", data[16*i:16*i+16]))
            if not wr(off + 16*i, words) or rd(off + 16*i) != words:
                return False
        return True

    def read_blocks(off, nbytes):
        out = b""
        for i in range(nbytes // 16):
            blk = rd(off + 16*i)
            if blk is None:
                return None
            out += struct.pack("<4I", *blk)
        return out

    guarded_at = [None]
    def guard():
        return mod.brn_guard(io, print)

    def arm(target, expect0):
        g = io.generation()
        if guarded_at[0] is not None and g != guarded_at[0]:
            if expect0 != ZP_WORKER:
                print("BRN GUARD: reconnect with slot armed -> restoring and stopping")
                mod._zp_restore(io, print)
                return False
            if not guard():
                print("BRN GUARD: refused after reconnect -> not arming")
                return False
            guarded_at[0] = io.generation()
        blk = rd(ZP_OFF)
        if blk is None:
            return False
        if io.generation() != guarded_at[0]:
            print("BRN GUARD: reconnect during arm read -> refusing to arm")
            return False
        if blk[0] != expect0 or blk[1] != 0 or blk[2] != 0:
            print(f"slot baseline unexpected: {[hex(w) for w in blk]} (expect0 {expect0:#x})")
            return False
        words = [target, blk[1], blk[2], blk[3]]
        if not wr(ZP_OFF, words) or rd(ZP_OFF) != words:
            print(f"ARM {target:#x}: readback FAIL")
            return False
        if io.generation() != guarded_at[0]:
            print("BRN GUARD: reconnect during arm write -> restore + stop before trigger")
            mod._zp_restore(io, print)
            return False
        print(f"ARM 0x124A <- {target:#010x}: PASS (dword3 {blk[3]:#010x} from the fresh read)")
        return True

    def jpg_handle():
        code, _p, data = io.cmd_data(0x1007, [0x00010001, 0x3800, 0])
        handles = []
        if code == OK:
            handles, _how = mod._go_parse_handles(data)
        if not handles:
            code, _p, data = io.cmd_data(0x1007, [0x00010001, 0, 0])
            if code != OK:
                return None
            handles, _how = mod._go_parse_handles(data)
        for cand in sorted(handles):
            code, _p, odata = io.cmd_data(0x1008, [cand])
            if code == OK and len(odata) >= 6 and struct.unpack("<H", odata[4:6])[0] == ZP_JPG:
                return cand
        return None

    def restore_and_verify():
        ok, back = mod._zp_restore(io, print)
        print("RESTORE+VERIFY: " + ("PASS" if ok else "FAIL (report immediately)"))
        return ok

    try:
        link.reconnect("the T-351 sink-logger round: open a session")
        guarded_at[0] = io.generation()
        if not guard():
            return _fail("the .brn guard refused; nothing written", 1)
        if not wr_blocks(PLACE_OFF, arts["t350_trampoline_placement.bin"]):
            return _fail("placement write/readback failed", 3)
        print(f"WROTE placement {len(arts['t350_trampoline_placement.bin'])}B at {PLACE_OFF:#06x} + readback PASS")
        if not wr_blocks(OUT_OFF, arts["t350_trampoline_output.bin"]):
            return _fail("output write/readback failed", 3)
        print(f"WROTE output {len(arts['t350_trampoline_output.bin'])}B at {OUT_OFF:#06x} (incl. buffer prestate) + readback PASS")
        chosen = jpg_handle()
        if chosen is None:
            return _fail("no JPG handle (0x3801) found; the zero-pop trigger is unavailable", 3)
        print(f"P0b: JPG handle {chosen:#x}; warm-up 0x1008")
        code, _p, _d = io.cmd_data(0x1008, [chosen])
        if code != OK:
            return _fail(f"warm-up 0x1008 -> {code:#06x}", 3)
        if not arm(MERGED_GADGET, ZP_WORKER):
            return _fail("merged-gadget arm failed", 1)
        code, _p, _d = io.cmd_data(0x1008, [chosen])
        if code != OK:
            restore_and_verify()
            return _fail(f"gadget trigger 0x1008 -> {code:#06x}", 3)
        if not restore_and_verify():
            return _fail("merged-gadget restore failed", 1)
        print("PUBLISH: merged gadget fired (DCCSW+ICIALLU covers the trampoline lines)")
        if not wr_blocks(INST_OFF, arts["t350_install.bin"]):
            return _fail("install write/readback failed", 3)
        print(f"WROTE install {len(arts['t350_install.bin'])}B at {INST_OFF:#06x} + readback PASS")
        blk = rd(BUF_OFF + 16)
        if blk is None:
            return _fail("counter block read failed", 3)
        seeded = [COUNTER_SEED] + blk[1:]
        if not wr(BUF_OFF + 16, seeded) or rd(BUF_OFF + 16) != seeded:
            return _fail("counter seed write/readback failed", 3)
        print(f"SEEDED install counter {COUNTER_SEED:#010x} at BUF+16 + readback PASS")
        if not arm(0x40E4EF10, ZP_WORKER):
            return _fail("install arm failed", 1)
        code, _p, _d = io.cmd_data(0x1008, [chosen])
        if code != OK:
            restore_and_verify()
            return _fail(f"install trigger 0x1008 -> {code:#06x}", 3)
        slot = rd(ZP_OFF)
        status_blk = rd(BUF_OFF)
        counter_blk = rd(BUF_OFF + 16)
        if slot is None or status_blk is None or counter_blk is None:
            restore_and_verify()
            return _fail("post-install readback failed (INCONCLUSIVE; restore attempted)", 3)
        status = status_blk[3]
        counter = counter_blk[0]
        print(f"INSTALL: status={status:#x} counter={counter:#010x} (expect seed+2={COUNTER_SEED+2:#010x}) hook={[hex(w) for w in slot]}")
        print("SINK VERIFICATION: the sink first-words (0x4043xxxx etc.) are OUTSIDE the 0x1027 window; the host cannot read them. Verification is the payload's own fail-closed verify loop + this status word.")
        if status != 1:
            if status == 0xE0:
                print("OUTCOME: install REFUSED (status 0xE0) - payload verify failed; restoring the slot by RMW and stopping (no arc).")
            else:
                print(f"OUTCOME: install INCONCLUSIVE (status {status:#x}); restoring and stopping.")
            restore_and_verify()
            return 1
        if counter != COUNTER_SEED + 2:
            print(f"OUTCOME: INCONCLUSIVE - counter {counter:#010x} != seed+2 (n != 2); restoring and stopping.")
            restore_and_verify()
            return 3
        if slot[0] != ZP_WORKER or slot[1] != 0 or slot[2] != 0:
            print("OUTCOME: hook slot not restored by the payload (unexpected readback); restoring and stopping.")
            restore_and_verify()
            return 1
        print("VERIFY: hook slot restored by the payload (readback [ZP_WORKER,0,0,dword3]) PASS")
        hdr = read_blocks(BUF_OFF, HDR_LEN)
        if hdr is None or struct.unpack("<4I", hdr) != (MAGIC, 0, CAP, 1):
            print(f"OUTCOME: buffer header checkpoint unexpected: {hdr!r}; restoring and stopping.")
            restore_and_verify()
            return 3
        print("CHECKPOINT: header SLOG count=0 cap=12 status=1 sentinel intact - install evidence PASS")
        input("UNPLUG NOW: shoot once (Classic Negative, wait ~10s) + one lever review (wait ~10s); RE-PLUG; then press Enter here... ")
        link.reconnect("the replug after the owner's arc (a fresh session)")
        if not guard():
            return _fail("the post-replug .brn guard refused", 1)
        raw = read_blocks(BUF_OFF, HDR_LEN + CAP * REC_LEN)
        if raw is None:
            return _fail("post-arc buffer read failed (INCONCLUSIVE)", 3)
        hdr_w = struct.unpack("<4I", raw[:HDR_LEN])
        print(f"BUFFER header: magic={hdr_w[0]:#010x} count={hdr_w[1]} cap={hdr_w[2]} status={hdr_w[3]:#x}")
        hits = []
        for i in range(CAP):
            words = list(struct.unpack("<6I", raw[HDR_LEN + 24*i:HDR_LEN + 24*i + 24]))
            d = decode_record(words)
            if d is None:
                print(f"  rec {i}: unwritten (sentinel)")
            else:
                hits.append(d)
                print(f"  rec {i}: seq={d['seq']} sink={d['sink_id']} time={d['time_hi']:#x}:{d['time_lo']:08x} LR={d['lr']:#010x} arg={d['arg']:#010x} +6={d['plus6']:#06x} +0x5E={d['plus5e']:#06x}")
        if not hits:
            print("OUTCOME: nothing logged - an install fault or INCONCLUSIVE, never evidence.")
            return 3
        print("OUTCOME: hits logged - the caller LR(s) above name the call site(s); lever-review vs control-draw determination follows the session plan's expected control pattern (lead). The main screen's Classic Negative draw is the expected control.")
        print("REMINDER: power-cycle the camera to clear the trampolines (volatile RAM). Nothing stays armed - the payload restored its own hook before the arc.")
        return 0
    finally:
        SESSION_APPROVED = False
        try:
            link.close()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
