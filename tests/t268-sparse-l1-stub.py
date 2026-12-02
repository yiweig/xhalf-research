#!/usr/bin/env python3
"""T-268 stub test: the sparse L1-dump mode against the real round body.

Loads tools/h12/sidc-payload.py (applying the T-268 amendment to a temp copy if it
is not applied yet), drives the REAL _round_body_memread with a fake 0x1027 window
and a fake device whose payload pop executes the REAL image words, and checks the
round result and the sweep.  No device, no USB, no writes.

Usage: python3 -I tests/t268-sparse-l1-stub.py
Exit 0 = PASS, 1 = a check failed, 2 = dependency/setup problem.
"""
import hashlib
import importlib.util
import io
import contextlib
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "disassembly"))
TOOL = os.path.join(ROOT, "tools", "h12", "sidc-payload.py")
IMAGE_SHA = "b139e2f18f39a28f230b4d7f42acb32c58894c8e8f971b3c6503898f8b727f41"


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def patched_module():
    src = open(TOOL, "r").read()
    import t268_sparse_l1 as t268
    img = t268.build_image()
    sha = hashlib.sha256(t268.image_bytes(img["words"])).hexdigest()
    hunks = t268.patch_hunks(img["words"], sha)
    if not ("S1SREAD" in src and "S1S_IMAGE_WORDS" in src and "--memread-l1s" in src):
        src = t268.apply_hunks(src, hunks)
    d = tempfile.mkdtemp(prefix="t268-stub-")
    path = os.path.join(d, "sidc_t268_stub.py")
    with open(path, "w") as fh:
        fh.write(src)
    return load(path, "sidc_t268_stub")


def main() -> int:
    fails = []

    def need(name, ok, detail=""):
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))
        if not ok:
            fails.append(name)

    try:
        mod = patched_module()
    except Exception as exc:
        print(f"FAIL: cannot load the tool: {exc}")
        return 2
    if getattr(mod, "S1SREAD", None) is not False:
        print("FAIL: the loaded tool does not carry the T-268 mode")
        return 2
    mod.use_s1s_image()
    need("the pinned mode-3 image is the one installed",
         mod.S1S_IMAGE_SHA256 == IMAGE_SHA
         and hashlib.sha256(mod.mr_image()).hexdigest() == IMAGE_SHA,
         mod.S1S_IMAGE_SHA256[:16])
    import t268_sparse_l1 as t268
    img = {"words": list(mod.S1S_IMAGE_WORDS), "labels": t268.build_image()["labels"]}
    table = t268.model_table()
    win = {}
    state = {"heads": [0x40E60000, 0x41A00000], "runs": 0, "reads": []}

    def set_block(off, words):
        for i, w in enumerate(words):
            win[off + 4 * i] = w & 0xFFFFFFFF

    def block(off):
        return [win.get(off + 4 * i, 0) for i in range(4)]

    set_block(mod.HOOK_OFF, mod.FAMILY)
    win[mod.RO_HEADS_OFF] = state["heads"][0]
    win[mod.RO_HEADS_OFF + 4] = state["heads"][1]
    win[mod.RO_TAIL_OFF] = 0x4D

    class Link:
        def read16(self, off):
            return 0x2001, [0x2001] + block(off)

        def write16(self, off, words):
            set_block(off, words)
            return 0x2001, [0x2001] + list(words)

        def reconnect(self, reason):
            pass

        def close_session(self):
            pass

        def close(self):
            pass

    def unmount():
        target = win.get(mod.HOOK_OFF + 4, 0)
        if target == mod.MERGED_GADGET:
            state["heads"] = [0x40E60400, 0x41A00400]
            win[mod.RO_HEADS_OFF] = state["heads"][0]
            win[mod.RO_HEADS_OFF + 4] = state["heads"][1]
            return
        if target != mod.MR_A_VA:
            raise AssertionError(f"unexpected hook target {target:#x}")
        out = t268.run_image(img, win, table)
        state["runs"] += 1
        state["reads"] = list(out["mem"].reads)
        state["heads"] = [state["heads"][0] + 0x2A0, state["heads"][1] + 0x2A0]
        win[mod.RO_HEADS_OFF] = state["heads"][0]
        win[mod.RO_HEADS_OFF + 4] = state["heads"][1]

    n = [0]

    def confirm():
        n[0] += 1
        if n[0] in (1, 3):
            unmount()

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = mod._round_body_memread(Link(), {}, confirm, 3, 0, 0)
    log = buf.getvalue()
    need("the round completes (rc 0)", rc == 0, f"rc {rc}")
    need("the payload pop executed the real image once", state["runs"] == 1,
         f"{state['runs']}")
    need("the payload's reads stayed inside the table plus one L2[0] read",
         all((t268.TABLE <= v < t268.TABLE_END) or v == t268.L2_VA
             for v in state["reads"]), f"{len(state['reads'])} reads")
    flat = []
    for i in range(mod.MR_OUT_BLOCKS):
        flat.extend(block(mod.MR_OUT_OFF + 16 * i))
    st = (win.get(mod.MR_OUT_OFF + mod.MR_SAVE_R0_OFF, 0),
          win.get(mod.MR_OUT_OFF + mod.MR_SAVE_R1_OFF, 0),
          win.get(mod.MR_OUT_OFF + mod.MR_COUNTER_OFF, 0),
          win.get(mod.MR_OUT_OFF + mod.MR_RES_STATE_OFF, 0))
    sweep = mod.memread_sweep(st, [flat[4 * i:4 * i + 4]
                                  for i in range(mod.MR_OUT_BLOCKS)], 1, 3, 0, 0)
    need("the mode-3 sweep is PASS", sweep["label"] == "PASS", sweep["label"])
    need("33 pairs, total 33, RES_NEXT 2048",
         len(sweep["pairs"]) == 33 and sweep["count"] == 33
         and sweep["next"] == 0x800,
         f"{len(sweep['pairs'])} pairs, count {sweep['count']}, next {sweep['next']:#x}")
    need("the round log carries the mode-3 sparse line",
         "post-payload sparse:" in log)
    need("the installed image is unchanged after the round",
         hashlib.sha256(mod.mr_image()).hexdigest() == IMAGE_SHA)
    print()
    if fails:
        print(f"FAIL ({len(fails)}): " + "; ".join(fails))
        return 1
    print("ALL CHECKS PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
