"""T-272: the pop-free L1 continuation sequence (the owner pre-approved (a)).

Drives the tool's own validated functions only: the Link, _ZpLinkIO, and
go_zeropop_run(mode=3, arg0=resume) per round; collects res['sweep']['pairs']
in-process (the log never prints them and the next round overwrites the
region); checks n==2 (the T-283 deterministic count), the fingerprint
(RES_COUNT 1030 / RES_SUM 0x75339074) each round, and stops on the first
non-PASS verdict, a moved fingerprint, RES_NEXT==0x800 (complete), or the
loop bound. First: the one 0x123A read (the T-283 held-node confirmation).
"""
import importlib.util, json, sys

spec = importlib.util.spec_from_file_location("sidc_payload_mod", "tools/h12/sidc-payload.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

writer = mod._load_writer()
link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset, log_fn=print)
io = mod._ZpLinkIO(link)

try:
    link.reconnect("the L1 continuation sequence: open a fresh session")
    # the T-283 named confirmation: one read-only 0x1027 Send at 0x123A
    code, blk = link.read16(0x123A)
    print("CONFIRM 0x123A (free/inuse/stride/cap): "
          + " ".join(f"{w:#010x}" for w in blk), flush=True)
    # replicate the CLI's flag setup for --zeropop --memread-l1s --resume N
    mod.use_memread_layout_b()
    mod.use_s1s_image()
    all_pairs = {}
    NEXT = 0x426
    rnd = 2
    while True:
        res = mod.go_zeropop_run(io, mod.S1S_MODE, NEXT, 0, emit=print)
        sw = res.get("sweep") or {}
        pairs = sw.get("pairs") or []
        v = res.get("verdict")
        print(f"SEQ ROUND {rnd} resume {NEXT:#06x}: verdict {v} "
              f"pairs {len(pairs)} count {sw.get('count')} "
              f"sum {sw.get('sum', 0):#010x} next {sw.get('next', -1):#x}",
              flush=True)
        for i, d in pairs:
            all_pairs[i] = d
        if v != "PASS":
            print("SEQ STOP: verdict " + str(v) + "; " + "; ".join(res.get("reasons", [])),
                  flush=True)
            break
        if sw.get("count") != 1030 or sw.get("sum") != 0x75339074:
            print(f"SEQ STOP: the fingerprint moved "
                  f"({sw.get('count')}/{sw.get('sum', 0):#010x})", flush=True)
            break
        nxt = sw.get("next")
        if nxt == 0x800:
            print("SEQ COMPLETE: RES_NEXT == 0x800", flush=True)
            break
        if not isinstance(nxt, int) or not (0 < nxt < 0x800):
            print(f"SEQ STOP: bad next {nxt!r}", flush=True)
            break
        NEXT = nxt
        rnd += 1
        if rnd > 40:
            print("SEQ STOP: the loop bound", flush=True)
            break
finally:
    try:
        link.close_session()
    except Exception:
        pass
    link.close()

with open("research/captures/l1-map-partial.json", "w") as fh:
    json.dump({f"{i:#05x}": d for i, d in sorted(all_pairs.items())}, fh, indent=1)
print(f"SEQ TOTAL distinct pairs collected: {len(all_pairs)} "
      f"(indices {min(all_pairs):#05x}..{max(all_pairs):#05x})" if all_pairs else
      "SEQ TOTAL distinct pairs collected: 0")
