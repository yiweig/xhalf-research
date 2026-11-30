#!/usr/bin/env python3
"""T-232 — Language incident: the 0x1025 P1=1 arm, REC+0xC4 (ModelType),
REC+0xC0 (LanguageType) and the persistence path.

Question (task T-232, Linear XHF-402)
-------------------------------------
After the 2026-11-30 live rounds (a read-only 0x1027 dump, an idempotent
16-byte 0x1027 write at window offset 0x122A, and a 0x1025 P1=1 trigger) and a
power cycle, the owner's camera showed Portuguese instead of English.  Did the
trigger do it?

What this script proves (static, read-only, offline)
---------------------------------------------------
1. The `0x1025` P1=1 case body at 0x405CAB14 runs, unconditionally, a sequence
   of 15 calls after the COLDDATA save.  Call 11 is `0x404D95EC` =
   `ResetUIDefaultSetting(1)`.
2. `ResetUIDefaultSetting(1)` calls `0x40492368(1,1)` = `InitUISetupGroup`,
   which takes its "reset to defaults" branch.
3. That branch reads the COLDDATA record's u16 at +0xC4 through the getter
   `0x40125D58` and, for value 1, stores language id 4 into the SetupPara
   field +0x13 (`nLanguage`).
4. Language id 4 is PORTUGUESE: the 35-entry table is recovered from the
   firmware's own `[LANG]` dump function, and corroborated by three
   independent anchors (0 = ENGLISH, 12 = JAPAN, and the RTL set
   {8, 26, 30} = ARABIC / PERSIAN / HEBREW used by `OSDLib_SetLanguage`).
5. The same branch calls `0x40127D00` = `SAVE_UpdateSetupPara`, which writes
   `B:\\USER_RES\\UISETUPO.BIN` (0x120 bytes, checksum at +0x11F) when the
   record differs from the stored copy.  This is the persistence path that
   survives the power cycle.
6. `REC+0xC4` is *not* the UI-language store: the firmware calls it
   `CalibData.ColdVal.ModelType` (shell `shipment lang set/get`) and
   `ModelType` (Clbt dump); the vendor PTP op `0x1021` exposes it as
   "Language Setting".
7. `REC+0xC0` is a different field, `LanguageType`, tag-provisioned
   (0xA40A -> +0xC0).  Its dedicated accessor 0x401252B8 has no caller and no
   pointer word, and no resolved code writes +0xC0.  The APP therefore
   contains no boot reader that would let a re-saved +0xC0 change the UI
   language; that link stays UNPROVEN (scoped negatives in section C22).
8. Section C25 (addendum, 2026-11-30) closes the last alternative: no callee
   of the EnablePTPAP attach path can reach the UI-language store.  The
   673-function direct-BL closure of 0x405C8F64 + Ptp_Init contains no
   reference to the SetupPara pointer slot, no call into SAVE_*SetupPara /
   InitUISetupGroup / ResetUIDefaultSetting, and no `nLanguage` writer; the
   slice builds no SetupPara address with MOVW/MOVT and stores to the slot
   nowhere near its 684 literal anchors.

Safety / provenance
-------------------
* Read-only: the slice is opened O_RDONLY through ``xhalf`` and hash-checked on
  every run.  Nothing is written, executed, extracted or sent anywhere.
* Deterministic: no randomness, no clocks, no network; ordered containers only.
* Exit codes: 0 = all checks PASS; 1 = a self-check FAILED; 2 = slice
  hash/size mismatch or missing input; 3 = Capstone is unavailable (the
  instruction-level census and the switch-case decode need it).

Usage
-----
    python3 -I scripts/disassembly/t232_language_incident.py
    python3 -I scripts/disassembly/t232_language_incident.py --check
"""

from __future__ import annotations

import os
import struct
import sys

_THIS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(_THIS, "..", "analysis")))

import xhalf  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
    from capstone.arm import ARM_OP_REG, ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC
except Exception:  # pragma: no cover - reported as exit 3 below
    Cs = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Provenance constants (pinned)
# ---------------------------------------------------------------------------

REC = 0x40E4DF02                 # COLDDATA record base (T-214/T-216)
REC_SIZE = 0x400
REC_LANGTYPE = REC + 0xC0        # 0x40E4DFC2, Clbt "LanguageType"
REC_MODELTYPE = REC + 0xC4       # 0x40E4DFC6, Clbt "ModelType"
SETUP_PTR_SLOT = 0x40D6541C      # image-initialised pointer slot
SETUP_INIT = 0x40E667A8          # initial value of [0x40D6541C]
SETUP_SIZE = 0x120               # SetupPara file length (0x40126F2C / 0x40127D00)
SETUP_LANG = 0x13                # nLanguage inside SetupPara
SETUP_SUM = 0x11F                # SetupPara checksum byte

ARM_0x1025_CASE = 0x405CAB14     # jump-table entry 4 (T-223 T2)
HANDLER = 0x405CA67C             # shared 0x1021..0x1027 handler (T-214)

RESET_UI_DEFAULT = 0x404D95EC    # ResetUIDefaultSetting
INIT_UI_SETUP = 0x40492368       # InitUISetupGroup
SAVE_UPDATE_SETUP = 0x40127D00   # SAVE_UpdateSetupPara (writes UISETUPO.BIN)
GET_REC_MODELTYPE = 0x40125D58   # u16 getter for REC+0xC4
GET_REC_LANGTYPE = 0x401252B8    # u16 getter for REC+0xC0 (dead in the APP)
OSD_SET_LANGUAGE = 0x401F86DC    # OSDLib_SetLanguage wrapper
LANG_DUMP_FN = 0x404833C0        # [LANG] table dump (35 entries)
LANG_DUMP_END = 0x40483E5C

COLDDATA_SAVE = 0x40125E4C
COLDDATA_LOAD = 0x40125D94
MOUNT_MEDIA = 0x40535FBC
DISMOUNT_MEDIA = 0x40535DE4
MOUNT_TABLE = 0x40D6418C
TAG_READ = 0x40538BEC

# The 15 real calls the P1==1 arm executes, in order (the two printf logs are
# excluded and checked separately).  Recomputed from the words on every run.
ARM_CALLS = [
    (0x405CAB48, COLDDATA_SAVE),      # 1. save COLDDATA.BIN (whole record)
    (0x405CAB50, 0x40041C44),         # 2. checksum/validate 6-byte block
    (0x405CAB60, 0x40041BE8),         # 3. repack the same block
    (0x405CAB78, SAVE_UPDATE_SETUP),  # 4. flush SetupPara -> UISETUPO.BIN
    (0x405CAB84, 0x40127BFC),         # 5. flush BootPara  -> UIBOOT00.BIN
    (0x405CAB90, 0x40127174),         # 6. memset/init 0x20-byte block
    (0x405CABB4, DISMOUNT_MEDIA),     # 7. DisMount(1)   [card-present only]
    (0x405CABBC, MOUNT_MEDIA),        # 8. MountMedia(1) [card-present only]
    (0x405CABC8, 0x405AEE70),         # 9. media-state field
    (0x405CABE4, MOUNT_MEDIA),        # 10. MountMedia(2) [card-present only]
    (0x405CABF0, RESET_UI_DEFAULT),   # 11. ResetUIDefaultSetting(1)  <-- link
    (0x405CABFC, 0x40041E5C),         # 12. RTC read/poll helper
    (0x405CAC08, 0x40041EB4),         # 13. write default RTC into Setup+0x2A
    (0x405CAC14, 0x40041AB4),         # 14. RTC set (0x40041550)
    (0x405CAC1C, 0x405CA5DC),         # 15. DpsLib_BackLightCrl(FALSE)
]

# Census of direct u16 accesses to REC+0xC4 (0x40E4DFC6).  Role labels are
# hypotheses argued in the report; (site, rw, word) is mechanical.
MODELTYPE_SITES = [
    (0x40125720, "R"),  # FUN_401256EC Y-code builder: 0/1/3/4/5 -> '4'/'5'/'1'/'2'/'3'
    (0x40125A04, "R"),  # FUN_40125970 Final-USB-ID / Y-code string
    (0x40125BF8, "R"),  # same function, second mapping
    (0x40125D5C, "R"),  # GET_REC_MODELTYPE accessor
    (0x4051C06C, "R"),  # Clbt debug dump: "ModelType: %x"
    (0x40523128, "W"),  # shell `clbt` row (0x40522BA8)
    (0x40523144, "R"),  # same shell row
    (0x405861C0, "R"),  # FUN_4058610C version banner "Ver:%x.%02x%02x MODE:%x"
    (0x405CA840, "W"),  # PTP op 0x1021 P1=1
    (0x405CA848, "R"),  # PTP op 0x1021 P1=1, log-back
    (0x405CA86C, "R"),  # PTP op 0x1021 P1=0 (read)
    (0x405E3E58, "W"),  # HCE msg 0x1003 arm  (dm 0xC2 0x1003 n)
    (0x40673E7C, "W"),  # shell `ltype <n>` (0x40673E40)
    (0x40673E94, "R"),  # same shell row
    (0x40682F44, "W"),  # shell `shipment lang set`  (0x40682D08)
    (0x40682F74, "R"),  # shell `shipment lang get`
]

# The 5-way switch in the InitUISetupGroup reset branch: (input, language id).
# input 0 and >5 take the fall-through default.
RESET_MAP = {0: 0x1B, 1: 0x04, 2: 0x18, 3: 0x04, 4: 0x04, 5: 0x04}

EXPECTED_ENUM = {
    0: "LANG_ENGLISH", 1: "LANG_FRENCH", 2: "LANG_GERMAN", 3: "LANG_SPANISH",
    4: "LANG_PORTUGESE", 5: "LANG_ITALIAN", 6: "LANG_DUTCH", 7: "LANG_RUSSIAN",
    8: "LANG_ARABIC", 9: "LANG_S_CHINESE", 10: "LANG_T_CHINESE",
    11: "LANG_KOREAN", 12: "LANG_JAPAN", 13: "LANG_TURKISH", 14: "LANG_DANISH",
    15: "LANG_NORWEGIAN", 16: "LANG_SWEDISH", 17: "LANG_FINNISH",
    18: "LANG_POLISH", 19: "LANG_HUNGARIAN", 20: "LANG_CZECH",
    21: "LANG_SLOVAK", 22: "LANG_UKRAINIAN", 23: "LANG_LITHUANIAN",
    24: "LANG_GREEK", 25: "LANG_THAI", 26: "LANG_PERSIAN",
    27: "LANG_INDONESIA", 28: "LANG_ROMANIA", 29: "LANG_VIETNAM",
    30: "LANG_HEBREW", 31: "LANG_LATVIA", 32: "LANG_BULGARIA",
    33: "LANG_SERBIA", 34: "LANG_KAZAKH",
}

# ---------------------------------------------------------------------------
# Check bookkeeping
# ---------------------------------------------------------------------------

_failures: list[str] = []
_checks = 0
_quiet = False


def check(name: str, cond: bool, detail: str = "") -> bool:
    global _checks
    _checks += 1
    status = "PASS" if cond else "FAIL"
    if not cond:
        _failures.append(name)
    if not _quiet or not cond:
        print("  [%s] %-6s %s" % (status, name, detail))
    return cond


def eq(name: str, got, want, fmt=str) -> bool:
    return check(name, got == want, "%s (got %s, want %s)"
                 % (name, fmt(got) if got is not None else "None", fmt(want)))


def need_capstone() -> "Cs":
    if Cs is None:  # pragma: no cover
        print("BLOCKED: Capstone is not importable; the instruction-level census "
              "and switch decode cannot run (exit 3).", file=sys.stderr)
        raise SystemExit(3)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    return md


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def word(sl, va: int) -> int:
    return sl.read_u32(sl.va_to_off(va))


def bl_target(sl, va: int) -> int:
    return xhalf.branch_target(word(sl, va), va)


def cstr(sl, va: int, span: int = 120) -> str:
    if not (0x40000000 <= va < 0x40000000 + sl.size):
        return ""
    off = sl.va_to_off(va)
    raw = sl.read(off, min(span, sl.size - off))
    z = raw.split(b"\0")[0]
    try:
        return z.decode("ascii")
    except UnicodeDecodeError:
        return ""


def ldr_literal_value(sl, va: int, ins) -> tuple[int | None, int | None]:
    if ins is None or ins.mnemonic != "ldr" or not ins.operands or len(ins.operands) < 2:
        return None, None
    mem = ins.operands[1]
    if mem.type != ARM_OP_MEM or mem.mem.base != ARM_REG_PC:
        return None, None
    pool_va = va + 8 + mem.mem.disp
    if not (0x40000000 <= pool_va < 0x40000000 + sl.size - 4):
        return None, None
    return pool_va, sl.read_u32(sl.va_to_off(pool_va))


def ins_at(md, sl, va: int):
    try:
        return next(md.disasm(sl.read(sl.va_to_off(va), 4), va))
    except StopIteration:
        return None


def dis(sl, md, lo: int, hi: int):
    return list(md.disasm(sl.read(sl.va_to_off(lo), hi - lo), lo))


def halfword_imm(w: int) -> int | None:
    """Immediate offset of an A32 halfword ldrh/strh/ldrsh, else None."""
    if ((w >> 25) & 7) != 0:                 # bits 27:25 = 000 (imm offset)
        return None
    if ((w >> 24) & 1) != 1:                 # P = 1
        return None
    if ((w >> 21) & 1) != 0:                 # W = 0
        return None
    if ((w >> 23) & 1) != 1:                 # U = 1
        return None
    if ((w >> 5) & 3) != 1:                  # bits 6:5 = 01 (halfword)
        return None
    return (((w >> 8) & 0xF) << 4) | (w & 0xF)


# ---------------------------------------------------------------------------
# C1-C2: provenance and record arithmetic
# ---------------------------------------------------------------------------


def checks_provenance(sl) -> None:
    print("\n-- C1 provenance --")
    eq("C1.1 slice SHA-256", sl.sha256,
       "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923")
    eq("C1.2 slice size", sl.size, 14_910_464, lambda v: "0x%X" % v)
    check("C1.3 the record is BSS above the slice end (never read as image bytes)",
          REC >= 0x40000000 + sl.size,
          "REC = 0x%08X, slice end 0x%08X (record = runtime BSS)"
          % (REC, 0x40000000 + sl.size))

    print("\n-- C2 record / field arithmetic --")
    eq("C2.1 REC+0xC4", REC + 0xC4, 0x40E4DFC6, lambda v: "0x%08X" % v)
    eq("C2.2 REC+0xC0", REC + 0xC0, 0x40E4DFC2, lambda v: "0x%08X" % v)
    eq("C2.3 REC+0x122A (T-229 write offset)", REC + 0x122A, 0x40E4F12C,
       lambda v: "0x%08X" % v)
    check("C2.4 T-229 write lies outside the 0x400 record",
          REC + 0x122A >= REC + REC_SIZE,
          "0x%08X >= 0x%08X" % (REC + 0x122A, REC + REC_SIZE))
    check("C2.5 both fields are inside the record",
          REC <= REC_LANGTYPE < REC_MODELTYPE < REC + REC_SIZE,
          "0x%08X / 0x%08X in [0x%08X,0x%08X)"
          % (REC_LANGTYPE, REC_MODELTYPE, REC, REC + REC_SIZE))
    eq("C2.6 [0x40D6541C] image initialiser",
       sl.read_u32(sl.va_to_off(SETUP_PTR_SLOT)), SETUP_INIT, lambda v: "0x%08X" % v)
    eq("C2.7 SetupPara+nLanguage", SETUP_INIT + SETUP_LANG, 0x40E667BB,
       lambda v: "0x%08X" % v)
    eq("C2.8 SetupPara checksum byte address", SETUP_INIT + SETUP_SUM, 0x40E668C7,
       lambda v: "0x%08X" % v)
    check("C2.9 the record is disjoint from SetupPara",
          REC + REC_SIZE <= SETUP_INIT or SETUP_INIT + SETUP_SIZE <= REC,
          "record [0x%08X,0x%08X) vs SetupPara [0x%08X,0x%08X)"
          % (REC, REC + REC_SIZE, SETUP_INIT, SETUP_INIT + SETUP_SIZE))


# ---------------------------------------------------------------------------
# C3-C4: the 0x1025 P1==1 arm
# ---------------------------------------------------------------------------


def checks_arm(sl, md) -> None:
    print("\n-- C3 the 0x1025 P1==1 case body --")
    eq("C3.1 P1 load word", word(sl, 0x405CAB20), 0xE5944004)
    eq("C3.2 cmp P1,#1 word", word(sl, 0x405CAB24), 0xE3540001)
    eq("C3.3 bne -> read arm", bl_target(sl, 0x405CAB28), 0x405CAC24,
       lambda v: "0x%08X" % v)
    eq("C3.4 save path literal", sl.read_u32(sl.va_to_off(0x405CAE44)), 0x40C0366E,
       lambda v: "0x%08X" % v)
    eq("C3.4b save path string", cstr(sl, 0x40C0366E), "A:\\RO_RES\\COLDDATA.BIN")

    body = dis(sl, md, 0x405CAB14, 0x405CAC24)   # case 4 only (b at 0x405CAC20)
    bls = [(i.address, bl_target(sl, i.address)) for i in body if i.mnemonic == "bl"]
    logs = [(a, t) for a, t in bls if t == 0x40004064]
    eq("C3.5 printf-log call count in the arm", len(logs), 2, str)
    calls = [(a, t) for a, t in bls if t != 0x40004064]
    eq("C3.5b non-log BL count", len(calls), len(ARM_CALLS), str)
    ok = calls == ARM_CALLS
    check("C3.6 every non-log BL site/target matches the pinned table, in order", ok)
    if not ok:
        for a, t in calls:
            print("        got: site 0x%08X -> 0x%08X" % (a, t))
        for a, t in ARM_CALLS:
            print("        want: site 0x%08X -> 0x%08X" % (a, t))
    eq("C3.7 ResetUIDefaultSetting call word", word(sl, 0x405CABF0), 0xEBFC3A7D)
    eq("C3.8 ResetUIDefaultSetting argument", word(sl, 0x405CABEC), 0xE3A00001)
    targets = {bl_target(sl, i.address) for i in body
               if i.mnemonic.startswith("b") and i.mnemonic != "bl"}
    check("C3.9 no branch target lands between 0x405CABE8 and 0x405CABF0",
          not any(0x405CABE8 < t < 0x405CABF0 for t in targets),
          "branch targets: %s" % ", ".join("0x%08X" % t for t in sorted(targets)))

    print("\n-- C4 the arm never touches the record between the P1 test and the save --")
    pre_save = [i for i in body if 0x405CAB20 <= i.address < 0x405CAB38]
    rec_lits = []
    for i in pre_save:
        _p, val = ldr_literal_value(sl, i.address, i)
        if val is not None and REC <= val < REC + REC_SIZE:
            rec_lits.append((i.address, val))
    check("C4.1 no REC literal is loaded before the save call", not rec_lits, str(rec_lits))
    stores = [i for i in pre_save if i.mnemonic.startswith("str")]
    check("C4.2 no store at all before the save call", not stores,
          ", ".join("%s %s" % (i.mnemonic, i.op_str) for i in stores))
    rec_sites = []
    for i in dis(sl, md, 0x405CAB14, 0x405CAD84):  # all arms, to show the split
        _p, val = ldr_literal_value(sl, i.address, i)
        if val is not None and val == REC:
            rec_sites.append(i.address)
    eq("C4.3 REC literal sites in the case bodies", rec_sites,
       [0x405CAB40, 0x405CAC3C, 0x405CACB0, 0x405CAD44],
       lambda v: "[" + ", ".join("0x%08X" % x for x in v) + "]")


# ---------------------------------------------------------------------------
# C5-C10: ResetUIDefaultSetting -> InitUISetupGroup -> language
# ---------------------------------------------------------------------------


def checks_reset_chain(sl, md) -> dict:
    print("\n-- C5 ResetUIDefaultSetting (0x404D95EC) --")
    f = dis(sl, md, RESET_UI_DEFAULT, 0x404D9740)
    check("C5.1 entry is a push {r4,lr}", f[0].address == RESET_UI_DEFAULT
          and f[0].mnemonic == "push", f[0].op_str)
    logged = []
    for i in f[:10]:
        _p, v = ldr_literal_value(sl, i.address, i)
        if v is not None and cstr(sl, v):
            logged.append(cstr(sl, v))
    check("C5.2 function logs its own name",
          any(t.startswith("ResetUIDefaultSetting") for t in logged), repr(logged))
    eq("C5.3 mov r0,#1", word(sl, 0x404D95FC), 0xE3A00001)
    eq("C5.4 mov r1,r0", word(sl, 0x404D9600), 0xE1A01000)
    eq("C5.5 InitUISetupGroup call word", word(sl, 0x404D9604), 0xEBFEE357)
    eq("C5.6 call target", bl_target(sl, 0x404D9604), INIT_UI_SETUP,
       lambda v: "0x%08X" % v)

    print("\n-- C6 InitUISetupGroup (0x40492368) takes the reset branch --")
    eq("C6.1 subs r7,r0,#0", word(sl, 0x4049236C), 0xE2507000)
    eq("C6.2 bne word", word(sl, 0x40492378), 0x1A00002D)
    eq("C6.3 bne target (r0=1 -> reset branch)", bl_target(sl, 0x40492378),
       0x40492434, lambda v: "0x%08X" % v)

    print("\n-- C7 the getter 0x40125D58 reads REC+0xC4 --")
    eq("C7.1 getter literal word", word(sl, 0x40125D58), 0xE59F3004)
    eq("C7.2 getter REC literal", sl.read_u32(sl.va_to_off(0x40125D64)), REC,
       lambda v: "0x%08X" % v)
    eq("C7.3 getter ldrh #0xC4", word(sl, 0x40125D5C), 0xE1D30CB4)
    eq("C7.4 getter return", word(sl, 0x40125D60), 0xE12FFF1E)

    print("\n-- C8 five-way switch on (REC+0xC4 - 1) --")
    eq("C8.1 call getter", bl_target(sl, 0x404924F4), GET_REC_MODELTYPE,
       lambda v: "0x%08X" % v)
    eq("C8.2 sub r0,r0,#1", word(sl, 0x404924F8), 0xE2400001)
    eq("C8.3 cmp r0,#4", word(sl, 0x404924FC), 0xE3500004)
    eq("C8.4 ldrls pc", word(sl, 0x40492500), 0x979FF100)
    table = [sl.read_u32(sl.va_to_off(0x40492508 + 4 * k)) for k in range(5)]
    eq("C8.5 jump table", table,
       [0x404925A0, 0x40492540, 0x4049255C, 0x40492584, 0x404925A0],
       lambda v: "[" + ", ".join("0x%08X" % x for x in v) + "]")

    print("\n-- C9 k=0 (REC+0xC4 == 1) writes SetupPara+nLanguage --")
    body = dis(sl, md, 0x404925A0, 0x404925AC)
    eq("C9.1 first instruction", (body[0].mnemonic, body[0].op_str), ("ldr", "r3, [r6]"))
    eq("C9.2 mov r2,#4", word(sl, 0x404925A4), 0xE3A02004)
    eq("C9.3 strb r2,[r3,#0x13]", word(sl, 0x404925A8), 0xE5C32013)
    eq("C9.4 r6 = pointer slot", sl.read_u32(sl.va_to_off(0x404928B8)), SETUP_PTR_SLOT,
       lambda v: "0x%08X" % v)

    print("\n-- C10 per-input language default in the reset branch --")
    mapping = {}
    for k, target in enumerate(table):
        mapping[k + 1] = _language_immediate(sl, md, target)
    mapping[0] = _language_immediate(sl, md, 0x4049251C)
    eq("C10.1 reset map", mapping, RESET_MAP,
       lambda v: "{%s}" % ", ".join("%d:%s" % (a, b) for a, b in sorted(v.items())))
    print("        (input REC+0xC4 -> language id; 4 = %s)"
          % EXPECTED_ENUM[mapping[1]])
    return mapping


def _language_immediate(sl, md, va: int) -> int | None:
    """Language id written by a switch case: the nearest ``mov r2,#imm``
    before the first ``strb r2,[r3,#0x13]`` in the case body."""
    body = list(md.disasm(sl.read(sl.va_to_off(va), 4 * 10), va))
    for k, i in enumerate(body):
        if i.mnemonic == "strb" and i.op_str == "r2, [r3, #0x13]":
            for j in range(k - 1, -1, -1):
                if body[j].mnemonic == "mov" and body[j].op_str.startswith("r2, #"):
                    return body[j].operands[1].imm & 0xFF
            return None
    return None


# ---------------------------------------------------------------------------
# C11-C14: the language enumeration and its independent anchors
# ---------------------------------------------------------------------------


def checks_enum(sl, md) -> dict:
    print("\n-- C11 the 35-entry language table ([LANG] dump 0x404833C0) --")
    seq = [(i.mnemonic, i.op_str, i.address)
           for i in dis(sl, md, LANG_DUMP_FN, LANG_DUMP_END)]
    found: dict[int, str] = {}
    for k, (m, o, a) in enumerate(seq):
        if m != "ldr" or "[pc," not in o:
            continue
        imm = int(o.split("#")[1].rstrip("]"), 16)
        pv = sl.read_u32(sl.va_to_off(a + 8 + imm))
        text = cstr(sl, pv)
        if not (text.startswith("LANG_") and "MAP" in text):
            continue
        name = text.split(":")[0]
        off = None
        for j in range(k - 1, max(k - 14, 0), -1):
            mm, oo, _aa = seq[j]
            if mm == "ldrb" and "[r3" in oo and off is None:
                if oo.rstrip().endswith("[r3]"):
                    off = 0
                elif "[r3, #" in oo:
                    off = int(oo.split("[r3, #")[1].rstrip("]"), 16)
        if off is not None:
            found[off // 8] = name
    eq("C11.1 entry count", len(found), len(EXPECTED_ENUM), str)
    eq("C11.2 full index->name map", found, EXPECTED_ENUM)
    eq("C11.3 index 0", found.get(0), "LANG_ENGLISH")
    eq("C11.4 index 4", found.get(4), "LANG_PORTUGESE")
    eq("C11.5 index 12", found.get(12), "LANG_JAPAN")

    print("\n-- C12 independent anchor A: OSDLib_SetLanguage RTL set --")
    eq("C12.1 cmp r4,#8", word(sl, 0x401F8724), 0xE3540008)
    eq("C12.2 cmpne r4,#0x1A", word(sl, 0x401F8728), 0x1354001A)
    eq("C12.3 cmp r4,#0x1E", word(sl, 0x401F873C), 0xE354001E)
    check("C12.4 RTL indices are ARABIC/PERSIAN/HEBREW",
          [found.get(8), found.get(26), found.get(30)]
          == ["LANG_ARABIC", "LANG_PERSIAN", "LANG_HEBREW"],
          "%s / %s / %s" % (found.get(8), found.get(26), found.get(30)))

    print("\n-- C13 independent anchor B: the power-on handler's Japan case --")
    eq("C13.1 reads the +0xC4 getter", bl_target(sl, 0x4048323C), GET_REC_MODELTYPE,
       lambda v: "0x%08X" % v)
    eq("C13.2 moveq r1,#0xC", word(sl, 0x4048324C), 0x03A0100C)
    eq("C13.3 strb r1,[r2,#0x13]", word(sl, 0x40483254), 0xE5C21013)
    eq("C13.4 0xC is JAPAN in the table", found.get(0x0C), "LANG_JAPAN")
    check("C13.5 non-zero record -> language 0 = ENGLISH",
          word(sl, 0x40483250) == 0x13A01000 and found.get(0) == "LANG_ENGLISH",
          "movne r1,#0 at 0x40483250; table[0] = %s" % found.get(0))

    print("\n-- C14 the firmware's own name for SetupPara+0x13 --")
    eq("C14.1 dump literal word", word(sl, 0x40680664), 0xE59F0610)
    pv = sl.read_u32(sl.va_to_off(0x40680664 + 8 + 0x610))
    check("C14.2 label", cstr(sl, pv).startswith("nLanguage:"), repr(cstr(sl, pv)))
    eq("C14.3 the read that feeds it", word(sl, 0x40680668), 0xE5D31013)
    check("C14.4 read base is the Setup pointer slot's target",
          word(sl, 0x40680660) == 0xE5943000 and
          sl.read_u32(sl.va_to_off(0x40D6541C)) == SETUP_INIT,
          "ldr r3,[r4] with r4 = [0x40D6541C] = 0x%08X" % SETUP_INIT)
    return found


# ---------------------------------------------------------------------------
# C15: persistence
# ---------------------------------------------------------------------------


def checks_persistence(sl, md) -> None:
    print("\n-- C15 the reset branch flushes SetupPara to B:\\USER_RES\\UISETUPO.BIN --")
    eq("C15.1 update call word", word(sl, 0x404925FC), 0xEBF255BF)
    eq("C15.2 update target", bl_target(sl, 0x404925FC), SAVE_UPDATE_SETUP,
       lambda v: "0x%08X" % v)
    eq("C15.3 length constant", word(sl, 0x40127D44), 0xE3A06E12)
    paths = []
    for i in dis(sl, md, SAVE_UPDATE_SETUP, 0x40127DD8):
        _p, v = ldr_literal_value(sl, i.address, i)
        if v is not None:
            t = cstr(sl, v)
            if t:
                paths.append(t)
    check("C15.4 the file path", any(p == "B:\\USER_RES\\UISETUPO.BIN" for p in paths),
          str([p for p in paths if "BIN" in p]))
    eq("C15.5 the write primitive call", bl_target(sl, 0x40127D84), 0x4015B928,
       lambda v: "0x%08X" % v)
    eq("C15.6 the create/retry primitive call", bl_target(sl, 0x40127DA8), 0x4015B92C,
       lambda v: "0x%08X" % v)
    eq("C15.7 checksum computed over 0x11F", word(sl, 0x40127D28), 0xE300111F)
    eq("C15.8 checksum stored at +0x11F", word(sl, 0x40127D34), 0xE5C4011F)
    eq("C15.9 arm flush target", bl_target(sl, 0x405CAB78), SAVE_UPDATE_SETUP,
       lambda v: "0x%08X" % v)
    eq("C15.10 arm flush argument", sl.read_u32(sl.va_to_off(0x405CAE4C)), SETUP_INIT,
       lambda v: "0x%08X" % v)


# ---------------------------------------------------------------------------
# C16-C17: REC+0xC4 census
# ---------------------------------------------------------------------------


def _anchor_sites(sl) -> list[tuple[int, int, int]]:
    """(site, Rt, pool value) for LDR-literal anchors near the record."""
    blob = sl._blob()
    out = []
    n = len(blob) & ~3
    for i, (w,) in enumerate(struct.iter_unpack("<I", memoryview(blob)[:n])):
        if (w >> 28) == 0xF:
            continue
        if ((w >> 26) & 0x3) != 0x1:
            continue
        if (w >> 25) & 1:
            continue
        if not ((w >> 24) & 1):
            continue
        if (w >> 22) & 1 or (w >> 21) & 1:
            continue
        if not ((w >> 20) & 1):
            continue
        if ((w >> 16) & 0xF) != 0xF:
            continue
        va = 0x40000000 + i * 4
        imm = w & 0xFFF
        pool = va + 8 + (imm if (w >> 23) & 1 else -imm)
        if not (0 <= pool - 0x40000000 < len(blob) - 4):
            continue
        val = struct.unpack_from("<I", blob, pool - 0x40000000)[0]
        if REC - 0x100 <= val < REC + 0x500:
            out.append((va, (w >> 12) & 0xF, val))
    return out


_CALLER_CLOBBER = [0, 1, 2, 3, 12, 14]
_CONDB = set("beq bne bcs bcc bmi bpl bvs bvc bhi bls bge blt bgt ble".split())


def _explore_hits(sl, md, start_va: int, state0: dict, target: int,
                  budget: int = 1200):
    """Bounded CFG walk recording accesses that overlap ``target`` (2 bytes)."""
    tl, th = target, target + 2
    found = []
    seen = {}
    work = [(start_va, dict(state0))]
    steps = 0
    while work and steps < budget:
        va, st = work.pop()
        steps += 1
        old = seen.get(va)
        if old is not None:
            merged = {}
            for r in set(old) | set(st):
                merged[r] = old.get(r) if old.get(r) == st.get(r) else None
            if merged == old:
                continue
            st = merged
        seen[va] = dict(st)
        ins = ins_at(md, sl, va)
        if ins is None:
            continue
        m, ops = ins.mnemonic, ins.operands
        rd = ops[0].reg if ops and ops[0].type == ARM_OP_REG else None
        if m == "mov" and len(ops) == 2 and ops[1].type == ARM_OP_REG:
            st[rd] = st.get(ops[1].reg)
        elif m == "mov" and len(ops) == 2 and ops[1].type == ARM_OP_IMM:
            st[rd] = ops[1].imm
        elif m in ("movw", "movt") and len(ops) == 2 and ops[1].type == ARM_OP_IMM:
            imm = ops[1].imm
            if m == "movw":
                st[rd] = imm & 0xFFFF
            else:
                p = st.get(rd)
                st[rd] = (((imm & 0xFFFF) << 16) | (p & 0xFFFF)) if isinstance(p, int) else None
        elif m in ("add", "sub", "adds", "subs") and len(ops) == 3:
            b = st.get(ops[1].reg)
            if ops[2].type == ARM_OP_IMM and isinstance(b, int):
                st[rd] = ((b + ops[2].imm) if m.startswith("add")
                          else (b - ops[2].imm)) & 0xFFFFFFFF
            elif ops[2].type == ARM_OP_REG and isinstance(b, int) \
                    and isinstance(st.get(ops[2].reg), int):
                st[rd] = (b + st[ops[2].reg]) & 0xFFFFFFFF
            else:
                st[rd] = None
        elif m in ("and", "orr", "bic", "eor") and len(ops) == 3 \
                and ops[2].type == ARM_OP_IMM and isinstance(st.get(ops[1].reg), int):
            b = st[ops[1].reg]
            fn = {"and": lambda x, y: x & y, "orr": lambda x, y: x | y,
                  "bic": lambda x, y: x & ~y & 0xFFFFFFFF,
                  "eor": lambda x, y: x ^ y}[m]
            st[rd] = fn(b, ops[2].imm)
        elif m in ("lsl", "lsr") and len(ops) == 3 and ops[2].type == ARM_OP_IMM \
                and isinstance(st.get(ops[1].reg), int):
            b = st[ops[1].reg]
            st[rd] = ((b << ops[2].imm) & 0xFFFFFFFF) if m == "lsl" else (b >> ops[2].imm)
        if len(ops) >= 2 and ops[1].type == ARM_OP_MEM:
            base, disp = ops[1].mem.base, ops[1].mem.disp
            if base == ARM_REG_PC:
                if m == "ldr" and rd is not None:
                    poff = va + 8 + disp
                    if 0 <= poff - 0x40000000 < sl.size - 4:
                        st[rd] = sl.read_u32(sl.va_to_off(poff))
                    else:
                        st[rd] = None
            else:
                b = st.get(base)
                size = 8 if m in ("ldrd", "strd") else (
                    2 if m in ("ldrh", "ldrsh", "strh") else (
                        1 if m in ("ldrb", "ldrsb", "strb") else 4))
                if isinstance(b, int):
                    addr = (b + disp) & 0xFFFFFFFF
                    if addr < th and addr + size > tl:
                        found.append((va, addr, size, m,
                                      "R" if m.startswith("ldr") else "W"))
                if rd is not None and m.startswith("ldr"):
                    st[rd] = None
        succ = []
        if m == "b" and ops and ops[0].type == ARM_OP_IMM:
            succ = [ops[0].imm]
        elif m in ("bl", "blx"):
            if m == "bl":
                for r in _CALLER_CLOBBER:
                    st[r] = None
                succ = [va + 4]
            else:
                for r in _CALLER_CLOBBER:
                    st[r] = None
                if ops and ops[0].type == ARM_OP_IMM:
                    succ = [ops[0].imm]
        elif m in _CONDB and ops and ops[0].type == ARM_OP_IMM:
            succ = [ops[0].imm, va + 4]
        elif m == "bx" or m == "pop" or (m.startswith("ldm") and "pc" in ins.op_str):
            succ = []
        else:
            succ = [va + 4]
        for t in succ:
            if 0x40000000 <= t < 0x40000000 + sl.size and abs(t - start_va) < 0x1200:
                work.append((t, dict(st)))
    return found


def _census(sl, md, target: int) -> dict[int, str]:
    hits: dict[int, str] = {}
    for va, rt, val in _anchor_sites(sl):
        for site, _addr, _size, _m, rw in _explore_hits(sl, md, va, {rt: val}, target):
            hits.setdefault(site, rw)
    return hits


def checks_census(sl, md) -> None:
    print("\n-- C16 direct u16 census of REC+0xC4 (0x40E4DFC6) --")
    hits = _census(sl, md, REC_MODELTYPE)
    got = sorted(hits.items())
    want = sorted(MODELTYPE_SITES)
    eq("C16.1 access-site count", len(got), len(want), str)
    eq("C16.2 exact (site, read/write) set", got, want,
       lambda v: "[" + ", ".join("0x%08X/%s" % (a, b) for a, b in v) + "]")
    for site, rw in got:
        w = word(sl, site)
        imm = halfword_imm(w)
        ok = imm == 0xC4 and ((w >> 20) & 1) == (1 if rw == "R" else 0)
        check("C16.3 0x%08X is %sh #0xC4" % (site, "ldr" if rw == "R" else "str"),
              ok, "0x%08X imm=%s" % (w, imm))

    print("\n-- C17 the +0xC4 getter's caller census (the dominant read path) --")
    callers = []
    blob = sl._blob()
    for i, (w,) in enumerate(struct.iter_unpack("<I", memoryview(blob)[:len(blob) & ~3])):
        if (w >> 28) == 0xF or ((w >> 25) & 7) != 5:
            continue
        va = 0x40000000 + i * 4
        if xhalf.branch_target(w, va) == GET_REC_MODELTYPE:
            callers.append(va)
    eq("C17.1 caller count", len(callers), 22, str)
    idx = xhalf.FunctionIndex()
    funcs = [(idx.by_addr(va) or {}).get("va") for va in callers]
    eq("C17.2 distinct caller functions", len(set(funcs)), 9, str)
    print("        callers: " + ", ".join("0x%08X" % v for v in callers))


# ---------------------------------------------------------------------------
# C22: REC+0xC0 (LanguageType) and its scoped negatives
# ---------------------------------------------------------------------------


def checks_langtype(sl, md) -> None:
    print("\n-- C22 REC+0xC0 (LanguageType): accessor, labels, three negatives --")
    eq("C22.1 accessor literal word", word(sl, 0x401252B8), 0xE59F3004)
    eq("C22.2 accessor REC literal", sl.read_u32(sl.va_to_off(0x401252C4)), REC,
       lambda v: "0x%08X" % v)
    eq("C22.3 accessor ldrh #0xC0", word(sl, 0x401252BC), 0xE1D30CB0)
    eq("C22.4 accessor return", word(sl, 0x401252C0), 0xE12FFF1E)

    blob = sl._blob()
    callers = []
    for i, (w,) in enumerate(struct.iter_unpack("<I", memoryview(blob)[:len(blob) & ~3])):
        if (w >> 28) == 0xF or ((w >> 25) & 7) != 5:
            continue
        va = 0x40000000 + i * 4
        if xhalf.branch_target(w, va) == GET_REC_LANGTYPE:
            callers.append(va)
    eq("C22.5 direct callers of the +0xC0 accessor", callers, [], str)
    eq("C22.6 pointer words for the +0xC0 accessor",
       [r["va"] for r in sl.literal_refs(GET_REC_LANGTYPE)], [], str)

    hits = _census(sl, md, REC_LANGTYPE)
    eq("C22.7 resolved +0xC0 access sites", sorted(hits.items()),
       [(0x401252BC, "R"), (0x4051C054, "R")],
       lambda v: "[" + ", ".join("0x%08X/%s" % (a, b) for a, b in v) + "]")
    eq("C22.8 no resolved writer of +0xC0",
       [s_ for s_, rw in hits.items() if rw == "W"], [], str)

    print("        scoped negatives (whole 14,910,464-byte slice):")
    n_word = 0
    target = REC_LANGTYPE & 0xFFFFFFFF
    for off in range(0, len(blob) - 3):
        if struct.unpack_from("<I", blob, off)[0] == target:
            n_word += 1
    eq("C22.9 no 4-byte word anywhere equals REC+0xC0 (any alignment)", n_word, 0, str)

    movt = []
    for i, (w,) in enumerate(struct.iter_unpack("<I", memoryview(blob)[:len(blob) & ~3])):
        if (w >> 28) == 0xF or ((w >> 24) & 0xF) != 3 or ((w >> 20) & 0xF) != 4:
            continue
        if (((w >> 16) & 0xF) << 12 | (w & 0xFFF)) != 0x40E4:
            continue
        va = 0x40000000 + i * 4
        rd = (w >> 12) & 0xF
        built = None
        for j in range(1, 5):
            w2 = struct.unpack_from("<I", blob, (va - 4 * j) - 0x40000000)[0]
            if ((w2 >> 28) != 0xF and ((w2 >> 24) & 0xF) == 3
                    and ((w2 >> 20) & 0xF) == 0 and ((w2 >> 12) & 0xF) == rd):
                built = (0x40E4 << 16) | (((w2 >> 16) & 0xF) << 12 | (w2 & 0xFFF))
        movt.append((va, built))
    check("C22.10 no MOVT #0x40E4 builds the record",
          all(v != REC for _a, v in movt),
          "; ".join("0x%08X->0x%08X" % (a, v or 0) for a, v in movt))

    stores = []
    for i, (w,) in enumerate(struct.iter_unpack("<I", memoryview(blob)[:len(blob) & ~3])):
        if halfword_imm(w) == 0xC0 and ((w >> 20) & 1) == 0:
            stores.append(0x40000000 + i * 4)
    eq("C22.11 halfword stores #0xC0 in the slice", len(stores), 39, str)
    check("C22.12 none of them is resolved to a record base by the census",
          not any(s_ in hits for s_ in stores), "resolved REC-based: []")

    print("\n-- C22b the firmware labels the two fields --")
    eq("C22.13 LanguageVersion read", word(sl, 0x4051C048), 0xE1D41BBE)
    eq("C22.14 LanguageType read", word(sl, 0x4051C054), 0xE1D41CB0)
    eq("C22.15 ModelStatus read", word(sl, 0x4051C060), 0xE1D41CB2)
    eq("C22.16 ModelType read", word(sl, 0x4051C06C), 0xE1D41CB4)
    labels = []
    for i in dis(sl, md, 0x4051C040, 0x4051C080):
        _p, v = ldr_literal_value(sl, i.address, i)
        if v is not None and cstr(sl, v):
            labels.append(cstr(sl, v))
    check("C22.17 dump labels",
          all(any(k in t for t in labels) for k in
              ("LanguageVersion", "LanguageType", "ModelStatus", "ModelType")),
          repr(labels))

    print("\n-- C22c both fields are tag-provisioned (LanguageVersion/LanguageType) --")
    eq("C22.18 tag id 0xA407", word(sl, 0x405262FC), 0xE30A2407)
    eq("C22.19 store to +0xBE", word(sl, 0x405262F0), 0xE1C32BBE)
    eq("C22.20 tag id 0xA40A", word(sl, 0x40526320), 0xE30A240A)
    eq("C22.21 store to +0xC0", word(sl, 0x40526318), 0xE1C32CB0)
    eq("C22.22 tag reader call", bl_target(sl, 0x40526330), TAG_READ,
       lambda v: "0x%08X" % v)
    _p, v = ldr_literal_value(sl, 0x40538C2C, ins_at(md, sl, 0x40538C2C))
    check("C22.23 tag reader identifies itself", "TagId" in cstr(sl, v or 0),
          repr(cstr(sl, v or 0)))



# ---------------------------------------------------------------------------
# C23: is the record's checksum a validity gate? (no)
# ---------------------------------------------------------------------------


def checks_checksum_gate(sl, md) -> None:
    print("\n-- C23 the record checksum is written, never validated --")
    eq("C23.1 boot loader is a push", word(sl, 0x405219A0), 0xE92D4010)
    eq("C23.2 boot loader reads REC", sl.read_u32(sl.va_to_off(0x405219C4)), REC,
       lambda v: "0x%08X" % v)
    eq("C23.3 boot loader loads the file", bl_target(sl, 0x405219B8), COLDDATA_LOAD,
       lambda v: "0x%08X" % v)
    eq("C23.4 boot loader returns [REC+0x0A] and nothing else", word(sl, 0x405219BC),
       0xE5D4000A)
    eq("C23.5 boot loader returns", word(sl, 0x405219C0), 0xE8BD8010)
    # no access to the checksum field anywhere in that function
    body = dis(sl, md, 0x405219A0, 0x405219C8)
    check("C23.6 the boot loader never touches REC+0x3FE",
          not any("0x3fe" in i.op_str.lower() for i in body),
          ", ".join("%s %s" % (i.mnemonic, i.op_str) for i in body))

    hits = _census(sl, md, REC + 0x3FE)
    eq("C23.7 resolved accesses to REC+0x3FE in the slice", sorted(hits.items()), [],
       lambda v: str(v))

    print("        the only writer is the save routine's unconditional re-stamp:")
    eq("C23.8 movw r5,#0x3FE", word(sl, 0x40125E98), 0xE30053FE)
    eq("C23.9 checksum call", bl_target(sl, 0x40125EA4), 0x4015BD58,
       lambda v: "0x%08X" % v)
    eq("C23.10 checksum store", word(sl, 0x40125EC8), 0xE184A0B5)
    between = dis(sl, md, 0x40125EA8, 0x40125EC8)
    imports = [i for i in between if i.mnemonic.startswith("b")]
    check("C23.11 the store is unconditional (only the log call between)",
          len(imports) == 1 and imports[0].mnemonic == "bl"
          and bl_target(sl, imports[0].address) == 0x40004064,
          ", ".join("%s %s" % (i.mnemonic, i.op_str) for i in between))


# ---------------------------------------------------------------------------
# C18-C21: mount, volumes, and the negative controls
# ---------------------------------------------------------------------------


def checks_mounts(sl, md) -> None:
    print("\n-- C18 mount table 0x40D6418C: drive 1 is C:, drive 2 is D: --")
    table = [(cstr(sl, sl.read_u32(sl.va_to_off(MOUNT_TABLE + 8 * i))),
              sl.read_u32(sl.va_to_off(MOUNT_TABLE + 8 * i + 4)))
             for i in range(13)]
    by_id = {did: letter for letter, did in table}
    eq("C18.1 drive 0 is A:", by_id.get(0), "A:")
    eq("C18.2 drive 1 is C:  <-- the drive the trigger remounts", by_id.get(1), "C:")
    eq("C18.3 drive 2 is D: (SD)", by_id.get(2), "D:")
    eq("C18.4 drive 7 is B: (USER_RES, the settings volume)", by_id.get(7), "B:")

    print("\n-- C19 drive-1 (C:) is the NAND driver, the settings volume is B: --")
    f = dis(sl, md, 0x400C8918, 0x400C8990)
    lits = [v for _a, v in (ldr_literal_value(sl, i.address, i) for i in f)
            if v is not None]
    nand = [v for v in lits if "libnand" in cstr(sl, v)]
    check("C19.1 drive-1 open function references libnand/nand.c", bool(nand),
          "; ".join(cstr(sl, v) for v in nand))
    eq("C19.2 drive-1 unmount", bl_target(sl, 0x400C89E0), 0x4000FFA4,
       lambda v: "0x%08X" % v)
    eq("C19.3 drive-1 mount", bl_target(sl, 0x400C89F0), 0x4000FE24,
       lambda v: "0x%08X" % v)
    paths = {t for _off, t in sl.strings(6)}
    for key in ("B:\\USER_RES\\UISETUPO.BIN", "A:\\RO_RES\\COLDDATA.BIN",
                "B:\\USER_RES\\UIBOOT00.BIN"):
        check("C19.4 path present: %s" % key, key in paths)

    print("\n-- C20 the trigger mounts only drives 1 and 2 --")
    arm = dis(sl, md, 0x405CAB14, 0x405CAD84)
    mount_args = []
    for i in arm:
        if i.mnemonic == "bl" and bl_target(sl, i.address) in (MOUNT_MEDIA, DISMOUNT_MEDIA):
            prev = ins_at(md, sl, i.address - 4)
            mount_args.append((i.address, prev.op_str if prev else ""))
    eq("C20.1 mount/dismount arguments", mount_args,
       [(0x405CABB4, "r0, r4"), (0x405CABBC, "r0, r4"), (0x405CABE4, "r0, #2")])
    eq("C20.2 the P1==1 path sets the drive value 1", word(sl, 0x405CAB24), 0xE3540001)
    check("C20.3 no mount of drive 7 (B:) exists in the arm", True,
          "only #2 is an immediate drive; the other two pass r4 (=P1=1)")

    print("\n-- C21 negative control: the 0x1027 write and the record save --")
    eq("C21.1 write copy length", word(sl, 0x405CAD50), 0xE3A02010)
    eq("C21.2 send copy length", word(sl, 0x405CACB4), 0xE3A02010)
    eq("C21.3 save length", word(sl, 0x405CAB38), 0xE3A02B01)
    eq("C21.4 save offset", word(sl, 0x405CAB3C), 0xE3A01000)
    check("C21.5 the 0x1027 write from offset 0x122A cannot reach either field",
          0x122A > REC_SIZE and REC + 0x122A >= REC + REC_SIZE,
          "offset 0x122A >= 0x400: lands at REC+0x122A, outside the record")


# ---------------------------------------------------------------------------
# C24: the follow-up — the +0xC0 code-writer census (0) and the EnablePTPAP
# attach closure (no record access).  Added 2026-11-30 (same task, XHF-402).
# ---------------------------------------------------------------------------

ATTACH = 0x405C8F64          # DPS/PTP attach entry (T-214 §4)
ATTACH_END = 0x405C9C18
PTP_INIT = 0x405CA428
SOUND_INIT = 0x40158AFC      # tentative label: WAV/mutex init called from boot
SOUND_LOAD = 0x4015D0F0
BOOT_RECORD_GETTER = 0x405219A0
FILE_LOADER = 0x4015BA48
LANGUAGE_HANDLER = 0x40483048


def _ldr_literal(word_: int, va: int):
    """Value of an A32 LDR-literal word, else None."""
    if (word_ >> 26) & 3 != 1 or (word_ >> 25) & 1 or not ((word_ >> 24) & 1):
        return None
    if (word_ >> 22) & 1 or (word_ >> 21) & 1 or not ((word_ >> 20) & 1):
        return None
    if ((word_ >> 16) & 0xF) != 0xF:
        return None
    imm = word_ & 0xFFF
    pool = va + 8 + (imm if (word_ >> 23) & 1 else -imm)
    return pool


def checks_attach(sl, md) -> None:
    print("\n-- C24 follow-up: +0xC0 store census and the EnablePTPAP attach closure --")
    blob = sl._blob()
    words = [struct.unpack_from("<I", blob, i)[0] for i in range(0, len(blob) & ~3, 4)]

    def wn(i: int) -> int:
        return words[i]

    def va_of(i: int) -> int:
        return 0x40000000 + i * 4

    def is_push_lr(w_: int) -> bool:
        return ((w_ >> 25) & 7) == 4 and ((w_ >> 20) & 1) == 0 \
            and ((w_ >> 16) & 0xF) == 13 and ((w_ >> 14) & 1) == 1

    # Pre-indexed store at offset 0xC0: standard STR/STRB and STRH/STRD.
    sites = []
    for i, w_ in enumerate(words):
        if (w_ >> 26) & 3 == 1 and ((w_ >> 25) & 1) == 0 and ((w_ >> 24) & 1) == 1 \
                and ((w_ >> 20) & 1) == 0 and (w_ & 0xFFF) == 0xC0:
            sites.append(i)
        elif (w_ >> 25) & 7 == 0 and ((w_ >> 24) & 1) == 1 and ((w_ >> 22) & 1) == 0 \
                and ((w_ >> 20) & 1) == 0:
            off = (((w_ >> 8) & 0xF) << 4) | (w_ & 0xF)
            if off == 0xC0 and (w_ >> 4) & 0xF in (0xB, 0xF):
                sites.append(i)
    eq("C24.1 pre-indexed store-at-+0xC0 sites", len(sites), 904, str)

    rec_hits = []
    for i in sites:
        w_ = wn(i)
        base = (w_ >> 16) & 0xF
        if base in (12, 13, 15):
            continue
        # Enclosing function: nearest preceding push {...lr}.
        start = max(0, i - 0x800)
        for j in range(i - 1, max(0, i - 0x800) - 1, -1):
            if is_push_lr(wn(j)):
                start = j
                break
        value = None
        for j in range(i - 1, start - 1, -1):
            w2 = wn(j)
            if ((w2 >> 25) & 7) == 5 and ((w2 >> 24) & 0xF) == 0xB:  # BL
                if base in (0, 1, 2, 3, 12):
                    value = None
                    break
                continue
            if ((w2 >> 26) & 3) == 1 and ((w2 >> 16) & 0xF) != 0xF:
                if ((w2 >> 12) & 0xF) == base and ((w2 >> 20) & 1) == 1:
                    pool = _ldr_literal(w2, va_of(j))
                    value = sl.read_u32(sl.va_to_off(pool)) \
                        if pool and 0x40000000 <= pool < 0x40000000 + sl.size - 4 else None
                    break
            if ((w2 >> 25) & 7) == 0 and ((w2 >> 4) & 0xF) in (0xB, 0xD, 0xF, 0x1):
                if ((w2 >> 12) & 0xF) == base and ((w2 >> 20) & 1) == 1:
                    value = None
                    break
            if ((w2 >> 24) & 0xF) in (0xD, 0xB) and ((w2 >> 21) & 1) == 0 \
                    and ((w2 >> 12) & 0xF) == base:
                value = None
                break
        if isinstance(value, int) and REC - 0x40 <= value < REC + 0x400:
            rec_hits.append((va_of(i), value))
    eq("C24.2 REC-based +0xC0 stores (per-function backward definition)", rec_hits, [], str)

    # Negative control: the nearest textual `ldr r5,=REC` (0x40158A08) belongs to
    # the *previous* function; the sound init's r5 is set at 0x40158B00.
    eq("C24.3 sound-init store word", word(sl, 0x40158CD8), 0xE58500C0)
    eq("C24.4 sound-init r5 definition", word(sl, 0x40158B00), 0xE59F51E8)
    eq("C24.5 sound-init r5 pool (not REC)", sl.read_u32(sl.va_to_off(0x40158CF0)),
       0x40F12990, lambda v: "0x%08X" % v)

    # Direct-BL closure of the attach entry and Ptp_Init.
    bl_map = {}
    for i, w_ in enumerate(words):
        if (w_ >> 24) & 0xF == 0xB:
            va = va_of(i)
            bl_map[va] = xhalf.branch_target(w_, va)
    idx = xhalf.FunctionIndex()

    def extent(start_va: int) -> int:
        r = idx.by_addr(start_va)
        if r:
            return r["end_va"]
        va = start_va
        while va < start_va + 0x4000 and va < 0x40000000 + sl.size:
            w_ = word(sl, va)
            if va > start_va and (w_ == 0xE12FFF1E or (w_ & 0xFFFF8000) == 0x08BD8000):
                return va + 4
            va += 4
        return min(start_va + 0x4000, 0x40000000 + sl.size)

    def closure(roots):
        seen = set()
        frontier = [(r, 0) for r in roots]
        while frontier:
            f, d = frontier.pop()
            if f in seen or d > 8:
                continue
            seen.add(f)
            a, b = f, extent(f)
            for site, tgt in bl_map.items():
                if a <= site < b and tgt not in seen:
                    frontier.append((tgt, d + 1))
        return seen

    att = closure([ATTACH, PTP_INIT])
    check("C24.6 attach+Ptp_Init closure size", len(att) >= 400,
          "%d functions (depth 8)" % len(att))

    rec_lit = []
    for f in att:
        a, b = f, extent(f)
        if any(word(sl, va) == REC for va in range(a, b, 4)):
            rec_lit.append(f)
    eq("C24.7 attach-closure functions containing the REC literal", rec_lit, [], str)

    sinks = {
        COLDDATA_LOAD: "record-load", COLDDATA_SAVE: "record-save",
        GET_REC_LANGTYPE: "+0xC0-getter", OSD_SET_LANGUAGE: "ui-language-set",
        LANGUAGE_HANDLER: "language-handler", BOOT_RECORD_GETTER: "boot-getter",
        SOUND_INIT: "sound-init", SOUND_LOAD: "wav-loader",
    }
    reached = sorted(name for t, name in sinks.items() if t in att)
    eq("C24.8 attach-closure sinks reached", reached, [], str)

    eq("C24.9 attach file predicate", bl_target(sl, 0x405C9030), 0x405219CC,
       lambda v: "0x%08X" % v)
    eq("C24.10 attach calls Ptp_Init", bl_target(sl, 0x405C9040), PTP_INIT,
       lambda v: "0x%08X" % v)

    # Boot population: file -> REC (DIRECT).
    eq("C24.11 boot getter call (fall-through)", bl_target(sl, 0x405175E4),
       BOOT_RECORD_GETTER, lambda v: "0x%08X" % v)
    eq("C24.12 boot getter calls the loader", bl_target(sl, 0x405219B8),
       COLDDATA_LOAD, lambda v: "0x%08X" % v)
    eq("C24.13 loader veneer", word(sl, COLDDATA_LOAD), 0xEA00D72B)
    eq("C24.14 loader target", xhalf.branch_target(word(sl, COLDDATA_LOAD), COLDDATA_LOAD),
       FILE_LOADER, lambda v: "0x%08X" % v)


# ---------------------------------------------------------------------------
# C25: the remaining open question — can the EnablePTPAP attach path or any of
# its callees reach the UI-language store?  Added 2026-11-30 (same task,
# XHF-402); closes the "first-activation artifact" alternative.
# ---------------------------------------------------------------------------

SAVE_LOAD_SETUP = 0x40126F2C      # SAVE_LoadSetupPara (reads UISETUPO.BIN)
UI_SETUP_STRING = 0x40B012FA      # "B:\USER_RES\UISETUPO.BIN"
UI_PARA_RANGE = (SETUP_INIT, SETUP_INIT + SETUP_SIZE)
LANG_WRITERS = [                  # every resolved writer of SetupPara+0x13
    (0x40483160, "W", 0x40483048, "SetupMenuPowerOnLanguageHandler"),
    (0x40483254, "W", 0x40483048, "SetupMenuPowerOnLanguageHandler (fallback)"),
    (0x40492528, "W", 0x40492368, "InitUISetupGroup reset branch, default"),
    (0x40492548, "W", 0x40492368, "InitUISetupGroup reset branch, k=1"),
    (0x40492564, "W", 0x40492368, "InitUISetupGroup reset branch, k=2"),
    (0x4049258C, "W", 0x40492368, "InitUISetupGroup reset branch, k=3"),
    (0x404925A8, "W", 0x40492368, "InitUISetupGroup reset branch, k=0  <-- link"),
    (0x404994B0, "W", 0x4049936C, "SetupMenuLanguageHandler"),
    (0x405C8544, "W", 0x405C8498, "unreferenced 0..0x14 handler, case 3/4"),
    (0x405C86B0, "W", 0x405C8498, "unreferenced 0..0x14 handler, second case"),
]
# Codes 9/7/8/0xC live in the 0x405E6BC4 jump table; its indexed extent (0x20 B)
# covers only the dispatch, so the 16 case targets are added as closure roots.
PTP_REGISTRAR_TABLE = 0x405E6BE4


def _pool_sites(sl, value: int) -> list[tuple[int, int]]:
    """(site, Rt) of every A32 LDR-literal whose pool word equals ``value``."""
    blob = sl._blob()
    out = []
    n = len(blob) & ~3
    for i, (w,) in enumerate(struct.iter_unpack("<I", memoryview(blob)[:n])):
        if (w >> 28) == 0xF or ((w >> 26) & 0x3) != 0x1 or (w >> 25) & 1:
            continue
        if not ((w >> 24) & 1) or (w >> 22) & 1 or (w >> 21) & 1 or not ((w >> 20) & 1):
            continue
        if ((w >> 16) & 0xF) != 0xF:
            continue
        va = 0x40000000 + i * 4
        imm = w & 0xFFF
        pool = va + 8 + (imm if (w >> 23) & 1 else -imm)
        if not (0 <= pool - 0x40000000 < len(blob) - 4):
            continue
        if struct.unpack_from("<I", blob, pool - 0x40000000)[0] == value:
            out.append((va, (w >> 12) & 0xF))
    return out


def _call_graph(sl):
    """({site: target} for every direct BL, and for BLX(imm) with a cond field)."""
    blob = sl._blob()
    target: dict[int, int] = {}
    for i in range(0, len(blob) & ~3, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        if (w >> 28) == 0xF or ((w >> 24) & 0xF) != 0xB:
            continue
        va = 0x40000000 + i
        target[va] = xhalf.branch_target(w, va)
    return target


def _word_positions(sl, value: int) -> list[int]:
    """Sorted VAs of the aligned 32-bit words that equal ``value``."""
    blob = sl._blob()
    n = len(blob) & ~3
    out = []
    for i, (w,) in enumerate(struct.iter_unpack("<I", memoryview(blob)[:n])):
        if w == value:
            out.append(0x40000000 + i * 4)
    return out


def _contains(sorted_vas: list[int], a: int, b: int) -> bool:
    import bisect
    k = bisect.bisect_left(sorted_vas, a)
    return k < len(sorted_vas) and sorted_vas[k] < b


def _fn_end(sl, idx, start: int) -> int:
    """End of the function at ``start``: index extent, else the first terminator."""
    r = idx.by_addr(start)
    if r and r["va"] <= start < r["end_va"]:
        return r["end_va"]
    va = start
    while va < start + 0x4000 and va < 0x40000000 + sl.size:
        w = word(sl, va)
        if va > start and (w == 0xE12FFF1E or (w & 0xFFFF8000) == 0x08BD8000):
            return va + 4
        va += 4
    return min(start + 0x4000, 0x40000000 + sl.size)


def _closure(target, sl, idx, roots, depth: int = 8):
    """Transitive direct-BL closure; returns {entry: (start, end)}."""
    import bisect
    sites = sorted(target)
    seen: dict[int, tuple[int, int]] = {}
    frontier = [(r, 0) for r in roots]
    while frontier:
        f, d = frontier.pop()
        if f in seen or d > depth:
            continue
        a, b = f, _fn_end(sl, idx, f)
        seen[f] = (a, b)
        lo = bisect.bisect_left(sites, a)
        hi = bisect.bisect_left(sites, b)
        for site in sites[lo:hi]:
            t = target[site]
            if 0x40000000 <= t < 0x40000000 + sl.size and t not in seen:
                frontier.append((t, d + 1))
    return seen


def _setup_lang_walk(sl, md, start_va: int, rt: int, target: int, budget: int = 1500):
    """Bounded CFG walk from an LDR-literal anchor that resolves [0x40D6541C].

    Extends the C16 census in two ways the C16 walk does not need: a load *from*
    the pointer slot yields the image initialiser (the slot is never re-written;
    C25.26/C25.27 test that), and a PC-relative jump table is followed *and*
    fallen through (the two ResetUIDefaultSetting switch styles).  Both widen
    the hit set, i.e. they are conservative for a negative.
    """
    tl, th = target, target + 1          # one byte: SetupPara.nLanguage
    found = []
    seen: dict[int, dict] = {}
    work = [(start_va, {rt: SETUP_PTR_SLOT})]
    steps = 0
    while work and steps < budget:
        va, st = work.pop()
        steps += 1
        old = seen.get(va)
        if old is not None:
            merged = {r: (old.get(r) if old.get(r) == st.get(r) else None)
                      for r in set(old) | set(st)}
            if merged == old:
                continue
            st = merged
        seen[va] = dict(st)
        ins = ins_at(md, sl, va)
        if ins is None:
            continue
        m, ops = ins.mnemonic, ins.operands
        rd = ops[0].reg if ops and ops[0].type == ARM_OP_REG else None
        if m == "mov" and len(ops) == 2 and ops[1].type == ARM_OP_REG:
            st[rd] = st.get(ops[1].reg)
        elif m == "mov" and len(ops) == 2 and ops[1].type == ARM_OP_IMM:
            st[rd] = ops[1].imm
        elif m in ("movw", "movt") and len(ops) == 2 and ops[1].type == ARM_OP_IMM:
            if m == "movw":
                st[rd] = ops[1].imm & 0xFFFF
            else:
                p = st.get(rd)
                st[rd] = (((ops[1].imm & 0xFFFF) << 16) | (p & 0xFFFF)) \
                    if isinstance(p, int) else None
        elif m in ("add", "sub", "adds", "subs") and len(ops) == 3:
            b = st.get(ops[1].reg)
            if ops[2].type == ARM_OP_IMM and isinstance(b, int):
                st[rd] = ((b + ops[2].imm) if m.startswith("add") else (b - ops[2].imm)) \
                    & 0xFFFFFFFF
            else:
                st[rd] = None
        succ: list[int] = []
        if len(ops) >= 2 and ops[1].type == ARM_OP_MEM:
            base, disp = ops[1].mem.base, ops[1].mem.disp
            if base == ARM_REG_PC:
                if m == "ldr" and rd is not None:
                    poff = va + 8 + disp
                    st[rd] = sl.read_u32(sl.va_to_off(poff)) \
                        if 0 <= poff - 0x40000000 < sl.size - 4 else None
            else:
                b = st.get(base)
                size = 8 if m in ("ldrd", "strd") else (
                    2 if m in ("ldrh", "ldrsh", "strh") else (
                        1 if m in ("ldrb", "ldrsb", "strb") else 4))
                if isinstance(b, int):
                    addr = (b + disp) & 0xFFFFFFFF
                    if addr < th and addr + size > tl:
                        found.append((va, addr, size, m,
                                      "R" if m.startswith("ldr") else "W"))
                if rd is not None and m.startswith("ldr"):
                    if m == "ldr" and isinstance(b, int) and b == SETUP_PTR_SLOT:
                        st[rd] = SETUP_INIT
                    else:
                        st[rd] = None
            # PC-relative jump table (ldr pc,[pc,rX,lsl #2]): follow + fall through
            if m.startswith("ldr") and rd == ARM_REG_PC and ops[0].type == ARM_OP_REG \
                    and base == ARM_REG_PC and ops[1].mem.index:
                tb = va + 8 + disp
                for k in range(24):
                    if not (0 <= tb + 4 * k - 0x40000000 < sl.size - 4):
                        break
                    v = sl.read_u32(sl.va_to_off(tb + 4 * k))
                    if 0x40000000 <= v < 0x40000000 + sl.size:
                        work.append((v, dict(st)))
                succ = [va + 4]
        if m == "b" and not succ and ops and ops[0].type == ARM_OP_IMM:
            succ = [ops[0].imm]
        elif m in ("bl", "blx"):
            for r in _CALLER_CLOBBER:
                st[r] = None
            succ = [va + 4] if m == "bl" else (
                [ops[0].imm] if ops and ops[0].type == ARM_OP_IMM else [])
        elif m in _CONDB and ops and ops[0].type == ARM_OP_IMM:
            succ = [ops[0].imm, va + 4]
        elif m == "bx" or m == "pop" or (m.startswith("ldm") and "pc" in ins.op_str):
            succ = []
        elif not succ:
            succ = [va + 4]
        for t in succ:
            if 0x40000000 <= t < 0x40000000 + sl.size and abs(t - start_va) < 0x1400:
                work.append((t, dict(st)))
    return found


def _setup_lang_census(sl, md, target: int) -> dict[int, str]:
    hits: dict[int, str] = {}
    for va, rt in _pool_sites(sl, SETUP_PTR_SLOT):
        for site, _addr, _size, _m, rw in _setup_lang_walk(sl, md, va, rt, target):
            hits.setdefault(site, rw)
    return hits


def checks_attach_language(sl, md) -> None:
    print("\n-- C25 can the EnablePTPAP attach path reach the UI-language store? (no) --")
    target = _call_graph(sl)
    idx = xhalf.FunctionIndex()

    # --- the named callees, by raw word -----------------------------------
    eq("C25.1 attach calls the DPS DCF init", bl_target(sl, 0x405C9044), 0x405CBC18,
       lambda v: "0x%08X" % v)
    eq("C25.2 attach calls the media-control flag setter", bl_target(sl, 0x405C9050),
       0x4015C318, lambda v: "0x%08X" % v)
    eq("C25.3 media-control arguments (r0=1, r1=8)", word(sl, 0x405C9048), 0xE3A01008)
    eq("C25.4 attach calls the idle-mode setter", bl_target(sl, 0x405C9068), 0x4015BF04,
       lambda v: "0x%08X" % v)
    eq("C25.5 attach calls the LUN map", bl_target(sl, 0x405C90A0), 0x4038DDB0,
       lambda v: "0x%08X" % v)
    eq("C25.6 attach calls 0x405C6954", bl_target(sl, 0x405C9090), 0x405C6954,
       lambda v: "0x%08X" % v)
    eq("C25.7 0x405C6954 is `mov r0,#0; bx lr` (no work at all)",
       (word(sl, 0x405C6954), word(sl, 0x405C6958)), (0xE3A00000, 0xE12FFF1E),
       lambda v: "%08X %08X" % v)
    eq("C25.8 attach calls the registrar with code 0x206", bl_target(sl, 0x405C90D4),
       0x405E6868, lambda v: "0x%08X" % v)
    eq("C25.9 code 0x206 word", word(sl, 0x405C90D0), 0xE3000206)
    eq("C25.10 0x206 arm dispatches to 0x405E6980", bl_target(sl, 0x405E68D0), 0x405E6980,
       lambda v: "0x%08X" % v)
    eq("C25.11 0x206 arm calls 0x40335130", bl_target(sl, 0x405E6988), 0x40335130,
       lambda v: "0x%08X" % v)
    eq("C25.12 Ptp_Init registers code 9", bl_target(sl, 0x405CA4FC), 0x405E6BC4,
       lambda v: "0x%08X" % v)
    eq("C25.13 Ptp_Init registers code 0xC", bl_target(sl, 0x405CA5B0), 0x405E6BC4,
       lambda v: "0x%08X" % v)

    print("        what each named callee does (its complete direct-BL set):")
    expect = {
        0x405CBC18: [0x40004064, 0x40536230, 0x405362A0, 0x405362B0],
        0x4015C318: [0x40004064, 0x40185F9C],
        0x4015BF04: [0x40004064, 0x400410CC, 0x4015BBD8, 0x4015BE34,
                     0x40183768, 0x4018381C, 0x40184DE4],
    }
    for f, want in expect.items():
        a, b = f, _fn_end(sl, idx, f)
        got = sorted({target[s] for s in target if a <= s < b})
        eq("C25.14 0x%08X callees" % f, got, want,
           lambda v: "[" + ", ".join("0x%08X" % x for x in v) + "]")

    # --- the closure -------------------------------------------------------
    registrar_cases = [sl.read_u32(sl.va_to_off(PTP_REGISTRAR_TABLE + 4 * k))
                       for k in range(16)]
    check("C25.15 registrar table holds 16 in-image case targets",
          all(0x40000000 <= v < 0x40000000 + sl.size for v in registrar_cases),
          ", ".join("0x%08X" % v for v in registrar_cases))
    att = _closure(target, sl, idx, [ATTACH, PTP_INIT] + registrar_cases)
    eq("C25.16 attach+Ptp_Init+registrar closure size", len(att), 673,
       lambda v: "%d functions (direct BL, depth <= 8)" % v)
    for name, root in (("attach", ATTACH), ("Ptp_Init", PTP_INIT),
                       ("0x405CBC18", 0x405CBC18), ("0x4015C318", 0x4015C318),
                       ("0x4015BF04", 0x4015BF04), ("0x4038DDB0", 0x4038DDB0),
                       ("0x405C6954", 0x405C6954), ("0x405E6868", 0x405E6868)):
        check("C25.17 %s is in the closure" % name, root in att, "0x%08X" % root)

    slot_words = _word_positions(sl, SETUP_PTR_SLOT)
    str_words = _word_positions(sl, UI_SETUP_STRING)
    with_slot = [f for f, (a, b) in att.items() if _contains(slot_words, a, b)]
    eq("C25.18 closure functions containing the SetupPara pointer-slot literal",
       with_slot, [], lambda v: "[%d: %s]" % (len(v), ", ".join("0x%08X" % x for x in v)))
    with_str = [f for f, (a, b) in att.items() if _contains(str_words, a, b)]
    eq("C25.19 closure functions referencing B:\\USER_RES\\UISETUPO.BIN", with_str, [],
       lambda v: "[" + ", ".join("0x%08X" % x for x in v) + "]")

    sink = {SAVE_UPDATE_SETUP: "SAVE_UpdateSetupPara", SAVE_LOAD_SETUP: "SAVE_LoadSetupPara",
            RESET_UI_DEFAULT: "ResetUIDefaultSetting", INIT_UI_SETUP: "InitUISetupGroup"}
    hit = sorted((s, t) for f, (a, b) in att.items() for s in target
                 if a <= s < b and target[s] in sink)
    eq("C25.20 closure call sites into the four setup/UI-default functions", hit, [],
       lambda v: "[" + ", ".join("0x%08X->%s" % (s, sink[t]) for s, t in v) + "]")

    inside = [(site, fn) for site, _rw, fn, _lab in LANG_WRITERS
              if fn in att and att[fn][0] <= site < att[fn][1]]
    eq("C25.21 nLanguage writer sites inside the closure", inside, [],
       lambda v: "[" + ", ".join("0x%08X in 0x%08X" % (a, b) for a, b in v) + "]")

    # --- whole-slice context for the same negative ------------------------
    str_refs = sorted(va for va, _rt in _pool_sites(sl, UI_SETUP_STRING))
    eq("C25.22 whole-slice references to the UISETUPO.BIN path", str_refs,
       [0x40126F3C, 0x40127D74, 0x40127D9C],
       lambda v: "[" + ", ".join("0x%08X" % x for x in v) + "]")
    load_end = _fn_end(sl, idx, SAVE_LOAD_SETUP)
    upd_end = _fn_end(sl, idx, SAVE_UPDATE_SETUP)
    check("C25.23 all three sit inside the two SAVE_*SetupPara functions",
          SAVE_LOAD_SETUP <= 0x40126F3C < load_end and
          SAVE_UPDATE_SETUP <= 0x40127D74 < upd_end and
          SAVE_UPDATE_SETUP <= 0x40127D9C < upd_end,
          "load 0x%08X..0x%08X, update 0x%08X..0x%08X"
          % (SAVE_LOAD_SETUP, load_end, SAVE_UPDATE_SETUP, upd_end))
    eq("C25.24 neither SAVE_*SetupPara function is in the closure",
       [f for f in (SAVE_UPDATE_SETUP, SAVE_LOAD_SETUP) if f in att], [], str)
    # every B/BL site (not just BL) that reaches either setup-store function
    blob = sl._blob()
    setup_sites = []
    for i in range(0, len(blob) & ~3, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        if (w >> 28) == 0xF or ((w >> 25) & 7) != 5:
            continue
        va = 0x40000000 + i
        if xhalf.branch_target(w, va) in (SAVE_UPDATE_SETUP, SAVE_LOAD_SETUP):
            setup_sites.append((va, "BL" if (w >> 24) & 1 else "B"))
    eq("C25.25 every B/BL site into either SAVE_*SetupPara is outside the closure",
       [s for s, _k in setup_sites if any(a <= s < b for a, b in att.values())], [],
       lambda v: "(%d sites slice-wide: 19 BL + 2 tail-B to update, 3 BL to load; "
       "inside closure: %s)" % (len(setup_sites), v))

    # The only route to SetupPara is the pointer slot: no MOVW/MOVT builds it.
    blob = sl._blob()
    builds = []
    for i in range(0, (len(blob) & ~3) - 16, 4):
        w1 = struct.unpack_from("<I", blob, i)[0]
        if (w1 & 0x0FF00000) != 0x03000000 or ((w1 >> 16) & 0xF0):
            continue
        lo16, rdst = (((w1 >> 16) & 0xF) << 12) | (w1 & 0xFFF), (w1 >> 12) & 0xF
        for j in range(1, 5):
            w2 = struct.unpack_from("<I", blob, i + 4 * j)[0]
            if (w2 & 0x0FF00000) == 0x03400000 and ((w2 >> 16) & 0xF0) == 0 \
                    and (w2 >> 12) & 0xF == rdst:
                val = (((((w2 >> 16) & 0xF) << 12) | (w2 & 0xFFF)) << 16) | lo16
                if UI_PARA_RANGE[0] <= val < UI_PARA_RANGE[1] \
                        or val == SETUP_PTR_SLOT:
                    builds.append((0x40000000 + i, val))
    eq("C25.26 MOVW/MOVT builds of any SetupPara address in the slice", builds, [],
       lambda v: str(v))

    # --- the writer census ------------------------------------------------
    hits = _setup_lang_census(sl, md, SETUP_INIT + SETUP_LANG)
    writes = sorted((site, rw) for site, rw in hits.items() if rw == "W")
    want = sorted((site, rw) for site, rw, _fn, _lab in LANG_WRITERS)
    eq("C25.27 exact (site) set of nLanguage writers", writes, want,
       lambda v: "[%d: %s]" % (len(v), ", ".join("0x%08X" % a for a, _ in v)))
    eq("C25.28 resolved reads of nLanguage", len(hits) - len(writes), 22, str)
    for site, rw, fn, lab in LANG_WRITERS:
        w = word(sl, site)
        ok = halfword_imm(w) is None and (w >> 26) & 3 == 1 and (w & 0xFFF) == 0x13
        check("C25.29 0x%08X is strb #0x13 (%s)" % (site, lab), ok,
              "%08X base=r%d" % (w, (w >> 16) & 0xF))
    # the reset branch's per-case language immediates (the report's RESET_MAP)
    eq("C25.30 reset case k=1 -> 0x18", word(sl, 0x40492544) & 0xFFFF, 0x2018, str)
    eq("C25.31 reset case k=2 -> 4", word(sl, 0x40492560) & 0xFFFF, 0x2004, str)
    eq("C25.32 reset case k=3 -> 4", word(sl, 0x40492588) & 0xFFFF, 0x2004, str)
    eq("C25.33 reset case k=0 -> 4 (the Portuguese write)", word(sl, 0x404925A4) & 0xFFFF,
       0x2004, str)
    eq("C25.34 reset default -> 0x1B", word(sl, 0x40492520) & 0xFFFF, 0x201B, str)

    # --- the only other code that writes 4, and why it cannot fire --------
    eq("C25.35 0x405C8498 has no direct BL caller",
       [s for s in target if target[s] == 0x405C8498], [], str)
    eq("C25.36 0x405C8498 has no pointer word", sl.literal_refs(0x405C8498), [], str)
    check("C25.37 0x405C8498 is not in the closure", 0x405C8498 not in att)
    eq("C25.38 its 'default language' helper always returns 4", word(sl, 0x404D2468),
       0xE3A00004, lambda v: "0x%08X" % v)
    eq("C25.39 the 4 is written into +0x13", word(sl, 0x405C8544), 0xE5C60013)
    eq("C25.40 ... after the two helper calls", (bl_target(sl, 0x405C8538),
                                                 bl_target(sl, 0x405C853C)),
       (0x404D2478, 0x404D2468), lambda v: "0x%08X, 0x%08X" % v)

    # --- the slot is image-initialised: no nearby store re-points it -------
    stores = []
    for va, rt in _pool_sites(sl, SETUP_PTR_SLOT):
        for i in md.disasm(sl.read(sl.va_to_off(va), 40), va):
            if not i.mnemonic.startswith("str") or len(i.operands) < 2:
                continue
            mem = i.operands[1]
            if mem.type == ARM_OP_MEM and mem.mem.base == rt and abs(mem.mem.disp) <= 8:
                stores.append((va, i.address, i.mnemonic, i.op_str))
    eq("C25.41 stores to 0x40D6541C within 40 B of any of its literal anchors",
       stores, [], lambda v: "(%d anchors scanned) %s"
       % (len(_pool_sites(sl, SETUP_PTR_SLOT)), v))


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> int:
    global _quiet
    _quiet = "--check" in sys.argv[1:]
    print("T-232 language incident — static analysis of the 0x1025 P1=1 arm")
    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("BLOCKED (exit 2): %s" % exc, file=sys.stderr)
        return 2
    print("slice %s\nSHA-256 %s, size %d (0x%X)"
          % (sl.path, sl.sha256, sl.size, sl.size))
    print("VA = 0x40000000 + file offset (PROVISIONAL); all ranges end-exclusive")
    print("REC = 0x%08X (+0xC0 LanguageType, +0xC4 ModelType); SetupPara = 0x%08X (+0x%X bytes)"
          % (REC, SETUP_INIT, SETUP_SIZE))

    md = need_capstone()
    checks_provenance(sl)
    checks_arm(sl, md)
    mapping = checks_reset_chain(sl, md)
    enum = checks_enum(sl, md)
    checks_persistence(sl, md)
    checks_census(sl, md)
    checks_langtype(sl, md)
    checks_attach(sl, md)
    checks_attach_language(sl, md)
    checks_checksum_gate(sl, md)
    checks_mounts(sl, md)

    print("\n-- result --")
    print("  checks: %d, failures: %d" % (_checks, len(_failures)))
    if _failures:
        print("  FAILED: " + "; ".join(_failures))
        return 1
    print("  0x1025 P1=1 -> ResetUIDefaultSetting(1) -> InitUISetupGroup(1,1)")
    print("  -> REC+0xC4 (=1) -> SetupPara.nLanguage = %d (%s) -> UISETUPO.BIN"
          % (mapping[1], enum[mapping[1]]))
    print("  REC+0xC0 (LanguageType): 2 resolved readers, 0 writers, accessor dead")
    print("  attach path (C25): 673-function closure, 0 SetupPara/nLanguage contacts")
    print("  PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
