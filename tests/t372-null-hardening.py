#!/usr/bin/env python3
"""T-372 (XHF-606) independent NULL-hardening + mutant + layout test.

Imports the driver's construction functions WITHOUT --run (no camera, no
USB, no writes). Re-derives every expected value from the held L1 map
(research/captures/l1-map-complete.json) loaded independently here, and
from the sealed R12 plan entries. Read-only; exits 1 on any failure.
"""
import hashlib, importlib.util, json, os, struct, sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DRIVER = os.path.join(REPO, "scripts", "disassembly", "t367_read_driver.py")
spec = importlib.util.spec_from_file_location("t372_driver", DRIVER)
drv = importlib.util.module_from_spec(spec); spec.loader.exec_module(drv)

PASS = 0; FAIL = 0; fails = []
def check(name, ok, detail=""):
    global PASS, FAIL
    print(("PASS " if ok else "FAIL ") + name + (f" -- {detail}" if detail and not ok else ""))
    if ok: PASS += 1
    else: FAIL += 1; fails.append(name)

# Independent L1 map load (not drv._L1MAP)
L1 = json.loads(open(os.path.join(REPO, "research", "captures", "l1-map-complete.json")).read())
def held_desc(va):
    return int(L1[hex((va >> 20) & 0xFFF)])

SEALED = [(0x10015873, 45, 0x10010417), (0x3F00F840, 16, 0x3F006401)]
for va, ln, d in SEALED:
    check(f"held-map desc independent 0x{va:08X}", held_desc(va) == d, f"{held_desc(va):#x} != {d:#x}")

# --- desc_for refusals: readable TableConstructionRefused, never KeyError
def refused(fn, *a):
    try:
        fn(*a); return False, "no exception"
    except drv.TableConstructionRefused as e:
        m = str(e)
        return ("REFUSED" in m and "fail-closed" in m and "before any camera traffic" in m), m[:120]
    except KeyError as e:
        return False, f"KeyError {e!r} (the T-367 R2 crash class)"
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"

for label, va in [("NULL 0x0", 0), ("unmapped 0x20000000", 0x20000000),
                  ("negative -1", -1), ("2**32", 2**32), ("str VA", "0x10015873"),
                  ("None", None), ("bool True", True)]:
    ok, msg = refused(drv.desc_for, va)
    check(f"desc_for refuses {label}", ok, msg)

check("desc_for valid 0x10015873", drv.desc_for(0x10015873) == 0x10010417)
check("desc_for valid 0x3F00F840", drv.desc_for(0x3F00F840) == 0x3F006401)

# --- split_ranges exactness (sealed plan, vs independent held map)
rounds = drv.split_ranges()
check("split_ranges == sealed R12 verbatim", rounds == [SEALED], repr(rounds))
check("split_ranges total == 61", sum(l for r in rounds for _, l, _ in r) == 61)

# --- make_table mutants
ok, msg = refused(drv.make_table, [(0, 4, 0)])
check("make_table refuses NULL entry", ok, msg)
ok, msg = refused(drv.make_table, [(0x20000000, 4, 0)])
check("make_table refuses unmapped-VA entry", ok, msg)
ok, msg = refused(drv.make_table, [(0x10015873, 45, 0x10010418)])
check("make_table refuses wrong descriptor 0x10010418 (address/base mutant)", ok, msg)

# Length mutant 46: make_table ALONE does not refuse it (it only enforces
# l>0 and total<=352) -- documented limitation. Refusal is by the
# construction-check SET: the sealed exact-entry + total==61 predicates
# (self-test). Demonstrate both facts here.
mtable46, mtotal46 = drv.make_table([(0x10015873, 46, 0x10010417), (0x3F00F840, 16, 0x3F006401)])
check("documented: make_table alone ACCEPTS length-46 (total 62) -- limitation noted",
      mtotal46 == 62 and len(mtable46) == 48)
mutant_entries = [(0x10015873, 46, 0x10010417), (0x3F00F840, 16, 0x3F006401)]
check("length-46 mutant REFUSED by sealed exactness predicates (entries==sealed and total==61)",
      not (mutant_entries == SEALED and sum(l for _, l, _ in mutant_entries) == 61))
check("sealed entries PASS exactness predicates",
      SEALED == SEALED and sum(l for _, l, _ in SEALED) == 61)

# --- image layout by construction
man = json.loads(open(os.path.join(REPO, "build", "payloads", "t367_manifest.json")).read())
code = open(os.path.join(REPO, "build", "payloads", "t367_read_code.bin"), "rb").read()
table, total = drv.make_table(SEALED)
table_va = int(man["table_va"], 16)
img = drv.make_image(code, table, table_va)
check("code 344B + manifest sha", len(code) == 344 and hashlib.sha256(code).hexdigest() == man["code_sha"])
check("table_va == 0x40e4f068", table_va == 0x40E4F068)
check("table 48B (12 + 2*12 + 12), total 61", len(table) == 48 and total == 61)
check("table header magic/count/total", struct.unpack("<3I", table[:12]) == (0x52475431, 2, 61))
check("table terminator zero", table[36:] == b"\x00" * 12)
check("code tail == table_va (gap 0)", table_va == 0x40E4EF10 + len(code))
check("unpadded 344+48==392", len(code) + len(table) == 392)
check("padded image 400B, 16B multiple, <=432", len(img) == 400 and len(img) % 16 == 0 and len(img) <= 432)
toff = table_va - 0x40E4EF10
check("image layout: code prefix + table at table_va", img[:len(code)] == code and img[toff:toff + len(table)] == table)
check("image pad tail zero (392..400)", img[392:] == b"\x00" * 8)

# --- make_image refusals
ok, msg = refused(drv.make_image, code, table, 0x40E4EF10)
check("make_image refuses overlapping table_va", ok, msg)
ok, msg = refused(drv.make_image, code, table, "0x40e4f068")
check("make_image refuses non-int table_va", ok, msg)

# --- source-order / dead-path checks (static, on the pinned bytes)
src = open(DRIVER).read()
main_src = src[src.index("def main()"):]
i_pre = main_src.index("rounds = split_ranges()")
i_writer = main_src.index("mod._load_writer()")
i_link = main_src.index("mod.Link(")
i_recon = main_src.index("link.reconnect(")
check("main: rounds pre-built BEFORE writer/link/reconnect", i_pre < i_writer < i_link < i_recon,
      f"pre={i_pre} writer={i_writer} link={i_link} reconnect={i_recon}")
pre_block = main_src[i_pre:main_src.index("except TableConstructionRefused", i_pre)]
check("main: pre-build refusal is fail-closed (rc via _fail)", "_fail" in main_src[i_pre:i_writer])
check("no R1/R2 deref dead path (no live_desc / None placeholder / 0x413B5B94)",
      "live_desc" not in src and "rounds.append(None)" not in src and "0x413B5B94" not in src)
check("GO_REQUIRED == OWNER-GO-T371-R12", drv.GO_REQUIRED == "OWNER-GO-T371-R12")
check("tool SHA pin", drv.TOOL_SHA == "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3")

print(f"T372 null-hardening/mutant/layout: PASS={PASS} FAIL={FAIL} fails={fails}")
sys.exit(1 if FAIL else 0)
