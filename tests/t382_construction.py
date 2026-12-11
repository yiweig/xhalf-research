#!/usr/bin/env python3
"""T-382 Checks 1+2+5 — driver delta, dependent construction, gates kept.

  Check 1: git diff 2703f56..c27ab7d touches ONLY
    scripts/disassembly/t367_read_driver.py; payloads/manifest/tool
    byte-identical (hashed here + git diff --name-only).
  Check 2: R1 entry + held-map descriptor (0x40D65428 -> 0x40D15406);
    key-store premise (strb [sl,#0x6C] @0x401F1580, sl=*(0x40D65428));
    every refusal condition (null / non-int / bool / negative / past-2^32 /
    misaligned / section-absent / crossing / short capture) with own tests;
    straddle strictness + expected-section acceptability.
  Check 5: tool SHA pin, .brn guard call, WRITE_SPANS/wr, code-SHA pin,
    table_va from manifest, counter seed/clear, acceptance triple, restore
    per round + refusal path, image limits (384<=432, 16-B multiples,
    synthetic R2 too).

Usage: .venv/bin/python3 tests/t382_construction.py
Exit 0 iff all checks pass. Read-only (driver imported as a module only).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

REPO = Path(xhalf.find_repo_root())
DRIVER = REPO / "scripts/disassembly/t367_read_driver.py"
FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def load_driver():
    spec = importlib.util.spec_from_file_location("t380_driver", DRIVER)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def sha_of(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> int:
    m = load_driver()
    sl = xhalf.load_slice("app")
    data = sl.read(0, sl.size)
    VA = 0x40000000

    # =====================================================================
    # Check 1: diff scope + payload identity
    # =====================================================================
    print("\n# Check 1 — diff scope (2703f56..c27ab7d)")
    out = subprocess.run(
        ["git", "show", "--name-only", "--format=", "c27ab7d"],
        cwd=REPO, capture_output=True, text=True)
    changed = [l for l in out.stdout.splitlines() if l.strip()]
    chk("c27ab7d touches exactly the driver file",
        changed == ["scripts/disassembly/t367_read_driver.py"], str(changed))
    stat = subprocess.run(
        ["git", "show", "--shortstat", "c27ab7d",
         "--", "scripts/disassembly/t367_read_driver.py"],
        cwd=REPO, capture_output=True, text=True)
    print(f"  INFO driver shortstat: {stat.stdout.strip()}")
    for rel, want in [
        ("build/payloads/t367_read_code.bin",
         "f0f7174be63230cbfe37119d4918079e8e3eca190c0c5fce9cf208e0e6481849"),
        ("build/payloads/t367_example_round.bin",
         "0efbf440c42074e2c598c4249c7e3b019af51c5542ad1fd7971f0d737a61ab79"),
        ("build/payloads/t367_manifest.json",
         "b83c8c662317545945a35a646a91a727491047d18abdf254f203fadf7fd81622"),
    ]:
        got = sha_of(REPO / rel)
        chk(f"payload {rel.split('/')[-1]} SHA == handoff pin", got == want, got[:12])
    out2 = subprocess.run(
        ["git", "diff", "--name-only", "2703f56", "c27ab7d", "--",
         "build/payloads", "tools"],
        cwd=REPO, capture_output=True, text=True)
    chk("build/payloads + tools byte-identical across the delta",
        out2.stdout.strip() == "", out2.stdout.strip()[:80])

    # =====================================================================
    # Check 2: R1 entry + key-store premise + refusals
    # =====================================================================
    print("\n# Check 2 — R1 entry, store premise, R2 construction")
    chk("R1 entry exact: split_ranges()[0] == [(0x40D65428, 4, desc)]",
        m.split_ranges()[0] == [(0x40D65428, 4, m.desc_for(0x40D65428))])
    chk("held-map descriptor: desc_for(0x40D65428) == 0x40D15406 (Normal)",
        m.desc_for(0x40D65428) == 0x40D15406)
    chk("R2 placeholder is None (cannot be built before R1 capture)",
        m.split_ranges()[1] is None)
    # Key-store premise re-derived from the slice.
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    store = next(iter(md.disasm(data[0x401F1580 - VA:0x401F1580 - VA + 4], 0x401F1580)))
    chk("key store strb r0,[sl,#0x6C] @0x401F1580",
        store.mnemonic == "strb" and store.op_str.replace(" ", "") == "r0,[sl,#0x6c]")
    ww = struct.unpack_from("<I", data, 0x401F1564 - VA)[0]
    pool = 0x401F1564 + 8 + (ww & 0xFFF)
    chk("sl source: pool 0x401F16E0 = 0x40D65428 (sl = *(0x40D65428))",
        pool == 0x401F16E0 and struct.unpack_from("<I", data, pool - VA)[0] == 0x40D65428)
    chk("parse_slot_word: first 4 bytes little-endian",
        m.parse_slot_word(struct.pack("<I", 0x40E10000)) == 0x40E10000)
    chk("P+0x60 arithmetic: 0x40E10000 -> (0x40E10060, 16)",
        m.dependent_entry(0x40E10000) == (0x40E10060, 16, m.desc_for(0x40E10060)))
    chk("key byte offset: 0x6C-0x60 == 0x0C (block+0x0C)",
        m.KEY_OFF == 0x60 and m.KEY_LEN == 16 and m.KEY_BYTE_OFF - m.KEY_OFF == 0x0C)

    def refuses(fn, *args) -> bool:
        try:
            fn(*args)
        except m.TableConstructionRefused as e:
            s = str(e)
            return "REFUSED" in s and "fail-closed" in s and "before any camera traffic" in s
        except Exception:
            return False  # type: ignore[return-value]
        return False

    for name, p in [
        ("null", 0), ("non-int", "x"), ("bool", True), ("negative", -1),
        ("past 2^32", 0x100000000), ("misaligned (mapped section)", 0x40E10001),
        ("section-absent", 0x20000000), ("aligned-absent", 0x20000004),
        ("section-crossing block", 0x40EFFF98),
    ]:
        chk(f"refusal: {name}", refuses(m.dependent_entry, p))
    chk("refusal: short round-1 capture (parse_slot_word)",
        refuses(m.parse_slot_word, b"\x01\x02"))
    chk("refusal never KeyError (null case raises TableConstructionRefused)",
        not _is_keyerror(m.dependent_entry, 0))

    # Straddle strictness + residual-risk honesty.
    va = 0x40EFFF98 + 0x60
    chk("straddle case is a real straddle (block [0x40EFFFF8,+16) crosses into 0x40F)",
        va == 0x40EFFFF8 and (va >> 20) != ((va + 15) >> 20))
    chk("straddle refuses rather than reads (legitimate P, refused block)",
        refuses(m.dependent_entry, 0x40EFFF98))
    print("  INFO expected section ~0x40E: a legitimate key struct straddles a "
          "1-MB boundary only if P lands in its last 96 B — rare, and the "
          "failure mode is a readable INCONCLUSIVE (outcome 5), never a wild read. "
          "Residual: such a legitimate P still refuses (documented strictness).")

    # =====================================================================
    # Check 5: gates kept (values from the driver source + manifest)
    # =====================================================================
    print("\n# Check 5 — gates kept")
    chk("tool SHA pin matches the tool file",
        sha_of(REPO / "tools/h12/sidc-payload.py") == m.TOOL_SHA == "5cc2c9b5"
        "99256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3")
    src = DRIVER.read_text()
    chk(".brn guard still called (mod.brn_guard)", "mod.brn_guard(io, print)" in src)
    chk("WRITE_SPANS still the 4 proven spans (offsets >= 0x400, inside window)",
        len(m.WRITE_SPANS) == 4
        and all(lo >= 0x400 and hi <= 0x10000 for lo, hi, _ in m.WRITE_SPANS))
    chk("wr() refuses below-0x400 and outside-span writes",
        "off < RECORD_HI" in src and "outside cited spans" in src)
    man = json.loads((REPO / "build/payloads/t367_manifest.json").read_text())
    code = (REPO / "build/payloads/t367_read_code.bin").read_bytes()
    chk("code-SHA pin vs manifest + table_va from manifest",
        sha_of(REPO / "build/payloads/t367_read_code.bin") == man["code_sha"]
        and man["table_va"] == "0x40e4f068" and len(code) == 344)
    chk("counter seed + status/count clear present",
        "COUNTER_SEED" in src and "seeded = [COUNTER_SEED, 0, 0, 0]" in src)
    chk("acceptance triple: counter advanced + status==1 + count==total",
        "_status != 1 or _ctr == COUNTER_SEED or _count != total" in src)
    chk("restore+verify called each round and on the R2-refusal path",
        src.count("restore_and_verify()") >= 3 and "restore_and_verify()" in src.split("R2 REFUSED")[0][-2000:]
        if "R2 REFUSED" in src else False)
    chk("image limits: 384 <= 432 and 16-B multiples (R1 + synthetic R2)",
        ("len(img) == 384" in src and "len(img2) == 384" in src
         and "len(img) % 16 == 0" in src and "len(img2) % 16 == 0" in src))
    chk("go string is OWNER-GO-T380-IDENTITY", m.GO_REQUIRED == "OWNER-GO-T380-IDENTITY")
    chk("sitting tags are control|lever; paths are build/t380-<sitting>.bin",
        m.SITTINGS == ("control", "lever")
        and m.sitting_output_path("control").endswith("build/t380-control.bin")
        and m.sitting_output_path("lever").endswith("build/t380-lever.bin"))
    chk("invalid sitting tag refuses fail-closed",
        _sitting_refuses(m))

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


def _is_keyerror(fn, *args) -> bool:
    try:
        fn(*args)
    except KeyError:
        return True
    except Exception:
        return False
    return False


def _sitting_refuses(m) -> bool:
    try:
        m.sitting_output_path("bogus")
    except (ValueError, KeyError) as e:
        return ("REFUSED" in str(e)) and not isinstance(e, KeyError)
    return False


if __name__ == "__main__":
    raise SystemExit(main())
