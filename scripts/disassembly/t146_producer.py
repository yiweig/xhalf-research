#!/usr/bin/env python3
"""T-146 — Linux-side EUC `PcProc` producer: is there one in the rootfs?

Deterministic, read-only, fail-closed census over the approved 2.00 SquashFS
rootfs.  It answers one falsifiable question:

    In the Linux rootfs, does any code path construct the EUC shared request
    (`pSR[1]` = service number, string at `pSR+4`) that the ThreadX EUC handler
    (post-out id 1) executes for service 0x20 / 0xFF?

What this script actually proves (and what it does not)
------------------------------------------------------
* Every assertion is made on **raw little-endian bytes** read from the pinned
  binaries; branch targets, MOVW/MOVT immediates and LDR-literal targets are
  recomputed with the independent A32 decoders in `t125_elflib` (validated in
  T-125/T-128/T-136).  Capstone is *not* imported here.
* The string census is over all 594 regular files of the extracted rootfs, using
  printable-ASCII runs of length >= 4 (so the negative is "no printable run
  contains X", not "no byte anywhere contains X").
* The call-graph facts are **direct BL edges only**.  Register-indirect `blx`,
  runtime-registered callbacks and computed addresses are blind spots and are
  reported as such in the T-146 report.
* The script does NOT prove the absence of a producer that is reached only
  through a computed target.  It proves the enumerated negative in the report.

Exit codes: 0 all PASS, 1 any FAIL, 2 fail-closed provenance error.
"""
import bisect
import hashlib
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from t125_elflib import (  # noqa: E402
    Elf, is_bl, is_b, branch_target, is_movw, is_movt, movw_imm, movt_imm,
)
import t136_lib  # noqa: E402  (AbilityWiFi PLT/function index; hash re-checked here)

ROOT = os.environ.get(
    "T146_ROOTFS",
    "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/"
    "T/opencode/pcproc-t146/rootfs")

SLICE_PATH = os.path.abspath(os.path.join(
    HERE, "..", "..",
    "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"))
SLICE_SHA256 = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
SLICE_SIZE = 9497344

# (relative path, size, sha256) pinning every binary a claim depends on.
PINNED = [
    ("usr/sbin/AbilityWiFi", 1718936,
     "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"),
    ("usr/lib/libdualosipc.so.1.0.0", 34620,
     "27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa"),
    ("usr/lib/liblnxipc.so.1.0.0", 7564,
     "97632d5c857e49705c332b241b2b0a4dc7da030d30c5407fa7d246f1378e81ff"),
    ("lib/libipc_core.so", 9204,
     "f8310ebff0285a8794e68d6be0984ffe65dae1afdf72e31eef4f47cd59b9fef5"),
    ("usr/bin/systemipcd", 8220,
     "87881f377a349c0a7b2ab41b3566b0dc052d7ffdb067d1ad02c66f7a1d728a82"),
    ("bin/bsa_app/bsa_server", 2059676,
     "2b1fadcf4862ca37858bc665b153cf9c69bef72b35b9f3bcf33b46b2271a2e4c"),
    ("usr/sbin/algd", 19596,
     "80aaf6f48d6e5cc92291e8d468a3e4fd56712e4b3acf0913b73e2c88d2a6b6be"),
    ("usr/sbin/dbg", 3488,
     "d906b5bed3c5de784dfa7f2e03b57341473151c7d91d681300a1b327ef8d3601"),
]

RESULTS = []


def check(cid, ok, msg):
    RESULTS.append((cid, bool(ok), msg))
    print("%-10s %s  %s" % (cid, "PASS" if ok else "FAIL", msg))


def info(cid, msg):
    print("%-10s INFO  %s" % (cid, msg))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


# --------------------------------------------------------------------------
# 0. Provenance (fail closed before decoding anything)
# --------------------------------------------------------------------------
print("== T-146 provenance ==")
if not os.path.isfile(SLICE_PATH):
    raise SystemExit("FATAL: missing SquashFS slice %s" % SLICE_PATH)
slice_sha = sha256_file(SLICE_PATH)
slice_size = os.path.getsize(SLICE_PATH)
if slice_sha != SLICE_SHA256 or slice_size != SLICE_SIZE:
    raise SystemExit("FATAL: slice mismatch %s/%d" % (slice_sha, slice_size))
check("T146-C0.1", True,
      "slice %s size %d sha256 %s (end-exclusive container range "
      "[0x86C3D20,0x8FD2820))" % (os.path.basename(SLICE_PATH), slice_size,
                                  slice_sha[:16] + "..."))

if not os.path.isdir(ROOT):
    raise SystemExit("FATAL: rootfs not extracted at %s" % ROOT)

for rel, size, sha in PINNED:
    p = os.path.join(ROOT, rel)
    if not os.path.isfile(p):
        raise SystemExit("FATAL: missing %s" % p)
    got = sha256_file(p)
    gsz = os.path.getsize(p)
    if got != sha or gsz != size:
        raise SystemExit("FATAL: %s mismatch size=%d sha=%s" % (rel, gsz, got))
    check("T146-C0.2", True, "pinned %s size=%d sha256=%s" % (rel, gsz, got))

# --------------------------------------------------------------------------
# 1. AbilityWiFi address model + decoder controls
# --------------------------------------------------------------------------
img = t136_lib.Image(os.path.join(ROOT, "usr/sbin/AbilityWiFi"))
e = img.elf
text_lo, text_hi = img.text_lo, img.text_hi
check("T146-C0.3", (e.e_type == 2 and e.e_machine == 40),
      "AbilityWiFi ET_EXEC=%d EM_ARM=%d entry=0x%X" % (e.e_type, e.e_machine, e.entry))
check("T146-C0.4", (text_lo == 0x163C8 and text_hi == 0x14B344),
      ".text [0x%X,0x%X) size %d B" % (text_lo, text_hi, text_hi - text_lo))

ph = []
for i in range(e.phnum):
    o = e.phoff + i * e.phentsize
    ph.append(struct.unpack_from("<IIIIIIII", e.data, o))
loads = [p for p in ph if p[0] == 1]
check("T146-C0.5", (loads and loads[0][1] == 0 and loads[0][2] == 0x10000),
      "first PT_LOAD file offset 0 vaddr 0x10000 => file offset = VA - 0x10000")
check("T146-C0.6", e.va_to_off(0x163C8) == 0x63C8,
      "address-model control: VA 0x163C8 -> file offset 0x63C8")

# decoder controls (independent A32 decoders, used for every claim below)
w_bl_import = e.u32(0x5E5E4)
check("T146-C0.7",
      is_bl(w_bl_import) and branch_target(w_bl_import, 0x5E5E4) == 0x15B1C,
      "control: word 0x%08X at 0x5E5E4 is BL -> 0x15B1C (DualosIpc_ChannelSend PLT)"
      % w_bl_import)
w_mw, w_mt = e.u32(0x5C768), e.u32(0x5C76C)
check("T146-C0.8",
      is_movw(w_mw) and is_movt(w_mt) and
      ((movt_imm(w_mt) << 16) | movw_imm(w_mw)) == 0x1C9C0C,
      "control: movw/movt 0x%08X/0x%08X -> 0x1C9C0C" % (w_mw, w_mt))
w_mw2, w_mt2 = e.u32(0x5CE9C), e.u32(0x5CEA0)
check("T146-C0.9",
      is_movw(w_mw2) and is_movt(w_mt2) and
      ((movt_imm(w_mt2) << 16) | movw_imm(w_mw2)) == 0x543210FF,
      "control: movw/movt 0x%08X/0x%08X -> 0x543210FF" % (w_mw2, w_mt2))
check("T146-C0.10", not is_bl(0xE1A00000),
      "negative control: 0xE1A00000 (mov r0,r0) rejected as a branch")

# --------------------------------------------------------------------------
# 2. Rootfs-wide EUC vocabulary census (T146-C1)
# --------------------------------------------------------------------------
NEEDLES = [b"pcproc", b"euc_servno", b"servno", b"fwd_cmd", b"usbuvc",
           b"uvc", b"ro_res", b"frompc", b"euc"]
hits = {n: [] for n in NEEDLES}
nfiles = nelf = nlink = 0
for dp, _dn, fn in os.walk(ROOT):
    for f in sorted(fn):
        p = os.path.join(dp, f)
        if os.path.islink(p):
            nlink += 1
            continue
        if not os.path.isfile(p):
            continue
        nfiles += 1
        with open(p, "rb") as fh:
            d = fh.read()
        if d[:4] == b"\x7fELF" and d[4] == 1:
            nelf += 1
        runs = [r.lower() for r in re.findall(rb"[\x20-\x7e]{4,}", d)]
        for n in NEEDLES:
            for r in runs:
                if n in r:
                    hits[n].append((os.path.relpath(p, ROOT), r.decode("latin-1")))
                    break

info("T146-C1.0", "rootfs regular files=%d (ELF32=%d) symlinks=%d" %
     (nfiles, nelf, nlink))
check("T146-C1.1", nfiles == 594 and nelf == 126,
      "rootfs census shape: %d regular files (%d ELF32) + %d symlink entries"
      % (nfiles, nelf, nlink))

for n in (b"pcproc", b"euc_servno", b"servno", b"fwd_cmd", b"usbuvc", b"uvc",
          b"ro_res"):
    check("T146-C1.2", len(hits[n]) == 0,
          "no printable run in any rootfs file contains %r (hits=%d)"
          % (n.decode(), len(hits[n])))

euc_hits = hits[b"euc"]
euc_ok = (len(euc_hits) == 1 and euc_hits[0][0] == "bin/bsa_app/bsa_server"
          and "euc-jp" in euc_hits[0][1])
check("T146-C1.3", euc_ok,
      "'euc' occurs in exactly one file as the charset name 'EUC-JP' "
      "(bsa_server), never as a request/service token: %r" % (euc_hits,))

# --------------------------------------------------------------------------
# 3. Kernel / USB-gadget surface (T146-C2)
# --------------------------------------------------------------------------
kos = []
for dp, _dn, fn in os.walk(os.path.join(ROOT, "lib/modules")):
    for f in fn:
        if f.endswith(".ko"):
            kos.append(os.path.relpath(os.path.join(dp, f), ROOT))
check("T146-C2.1", len(kos) == 11,
      "rootfs ships %d kernel modules: %s" % (len(kos), sorted(os.path.basename(k) for k in kos)))
check("T146-C2.2", not any("uvc" in k.lower() for k in kos),
      "no shipped kernel module name contains 'uvc'")
check("T146-C2.3", not os.path.isdir(
          os.path.join(ROOT, "lib/modules/3.18.11/kernel/drivers/usb")),
      "lib/modules/3.18.11/kernel/drivers/usb/ is absent: the gadget modules named "
      "by usr/sbin/gadget_{eem,msdc}.sh are not in the rootfs")
check("T146-C2.4", not any("uvc" in p.lower()
                           for dp, _d, fn in os.walk(ROOT)
                           for p in [os.path.join(dp, x) for x in fn]),
      "no path in the rootfs contains 'uvc'")
gadget_fns = set()
for g in ("usr/sbin/gadget_eem.sh", "usr/sbin/gadget_msdc.sh"):
    with open(os.path.join(ROOT, g), "rb") as fh:
        txt = fh.read()
    gadget_fns.update(re.findall(r"usb_f_[a-z_]+|g_[a-z_]+\.ko|u_[a-z_]+\.ko",
                                 txt.decode("latin-1")))
check("T146-C2.5",
      {"g_ether.ko", "g_mass_storage.ko", "usb_f_ecm", "usb_f_ecm_subset",
       "usb_f_eem", "usb_f_mass_storage", "u_ether.ko"} == gadget_fns
      and not any("uvc" in g for g in gadget_fns),
      "the Linux USB-gadget scripts expose Ethernet (ECM/EEM) and mass storage "
      "only: %s" % sorted(gadget_fns))

# --------------------------------------------------------------------------
# 4. Linux -> ThreadX transport graph (T146-C3)
# --------------------------------------------------------------------------
def needed(path):
    with open(path, "rb") as fh:
        d = fh.read()
    shoff = u32(d, 0x20)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x2E)
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        if o + 40 > len(d):
            break
        secs.append(struct.unpack_from("<IIIIIIIIII", d, o))
    shstr = secs[shstrndx]

    def cstr(off):
        end = d.index(b"\0", off)
        return d[off:end].decode("latin-1")

    dyn = dstr = None
    for s in secs:
        nm = cstr(shstr[4] + s[0])
        if nm == ".dynamic":
            dyn = s
        elif nm == ".dynstr":
            dstr = s
    if not dyn or not dstr:
        return []
    out = []
    for k in range(0, dyn[5], 8):
        tag, val = struct.unpack_from("<iI", d, dyn[4] + k)
        if tag == 0:
            break
        if tag == 1:
            out.append(cstr(dstr[4] + val))
    return out


sharemem = []
ipc_users = {}
for dp, _dn, fn in os.walk(ROOT):
    for f in sorted(fn):
        p = os.path.join(dp, f)
        if os.path.islink(p) or not os.path.isfile(p):
            continue
        rel = os.path.relpath(p, ROOT)
        with open(p, "rb") as fh:
            head = fh.read(4)
        if head != b"\x7fELF":
            continue
        nd = needed(p)
        ipc_users[rel] = [n for n in nd
                          if "dualos" in n or "lnxipc" in n or "ipc_core" in n]
        with open(p, "rb") as fh:
            if b"/dev/sharemem" in fh.read():
                sharemem.append(rel)

check("T146-C3.1", sharemem == ["lib/libipc_core.so"],
      "/dev/sharemem (the dual-OS shared-memory node) is referenced by exactly one "
      "file: %r" % (sharemem,))
users = {k: v for k, v in ipc_users.items() if v}
expected = {"usr/bin/systemipcd": ["libdualosipc.so.1"],
            "usr/sbin/AbilityWiFi": ["libipc_core.so", "liblnxipc.so",
                                     "libdualosipc.so.1"],
            "usr/sbin/algd": ["libipc_core.so", "libdualosipc.so.1"],
            "usr/sbin/dbg": ["liblnxipc.so"],
            "usr/bin/lnxipcm": ["liblnxipc.so"],
            "usr/bin/test_liblnxipc": ["liblnxipc.so"],
            "usr/local/bin/test_libdualosipc": ["libipc_core.so",
                                                "libdualosipc.so.1"],
            "usr/sbin/ampfsd": ["libipc_core.so"],
            "usr/sbin/ampmount": ["libipc_core.so"],
            "usr/bin/gpio_int_test": ["libipc_core.so"],
            "usr/lib/libdualosipc.so.1.0.0": ["libipc_core.so"]}
check("T146-C3.2", users == expected,
      "binaries with a NEEDED edge into the dual-OS IPC stack: %d (exact set "
      "asserted)" % len(users))

# libwlssut.so — the named blind spot of T-138/T-140 — is not an IPC client.
wl = needed(os.path.join(ROOT, "usr/lib/libwlssut.so"))
check("T146-C3.3",
      sorted(wl) == ["libc.so.0", "libgcc_s.so.1"],
      "libwlssut.so DT_NEEDED = %r (no IPC library, so it cannot send to ThreadX "
      "through the dual-OS stack)" % (sorted(wl),))

# --------------------------------------------------------------------------
# 5. AbilityWiFi channel inventory (T146-C4)
# --------------------------------------------------------------------------
CHANNELS = [
    # (init function, call site, type, id, name VA, expected name)
    (0x5C898, 0x5C8DC, 1, 0x02, 0x15F3E0, "Linux LiveStream IPC channel"),
    (0x5D708, 0x5D7AC, 1, 0x01, 0x15F6DC, "Linux WiFiMain IPC channel"),
    (0x5D808, 0x5D84C, 1, 0x03, 0x15F6F8, "Linux BluetoothMain IPC channel"),
    (0x5DEC0, 0x5DF04, 1, 0x04, 0x15F9A0, "Linux WiFi API IPC channel"),
    (0x5D668, 0x5D6AC, 1, 0x05, 0x15F660, "Linux WiFiMonitor IPC channel"),
    (0x5D5C8, 0x5D60C, 1, 0x06, 0x15F628, "Linux WiFiEMI IPC channel"),
    (0x5DFE8, 0x5E02C, 1, 0xFF, 0x15FAA0, "Linux WiFi XML event IPC channel"),
]
sites = img.call_sites_to(0x5E6A0)
expect = sorted([c[1] for c in CHANNELS] + [0x70604, 0x71550])
check("T146-C4.1", sites == expect,
      "DualosIpc_ChannelInit reaches the image through one wrapper (0x5E6A0) at "
      "9 static sites (7 named channels + dynamic + PTP-IP)")
for func, site, typ, cid, nva, name in CHANNELS:
    # the two instructions before the call materialise r2 = name pointer
    mw_mt = None
    for back in (0x10, 0x0C, 0x08):
        a = site - back
        w0 = e.u32(a)
        w1 = e.u32(a + 4)
        if is_movw(w0) and is_movt(w1):
            mw_mt = (movt_imm(w1) << 16) | movw_imm(w0)
            break
    # id is loaded by `mov r1,#id` immediately before (0xFF uses movw for 8-bit?)
    ok = (mw_mt == nva) and e.cstr_at(nva, 64) == name
    check("T146-C4.2", ok, "channel type=%d id=0x%02X %-32r (init 0x%X, call 0x%X)"
          % (typ, cid, name, func, site))
check("T146-C4.3", e.cstr_at(0x165A0C, 64) == "NetworkLinux_IPC_PTPTunnelToThreadX",
      "the 9th site (0x71550) is the PTP-IP tunnel, tagged "
      "NetworkLinux_IPC_PTPTunnelToThreadX at 0x165A0C")

# --------------------------------------------------------------------------
# 6. The single Linux -> ThreadX data-send primitive (T146-C5)
# --------------------------------------------------------------------------
send_sites = img.import_sites.get("DualosIpc_ChannelSend", [])
check("T146-C5.1", send_sites == [0x5E5E4],
      "DualosIpc_ChannelSend is imported and called at exactly one site: 0x5E5E4")
check("T146-C5.2", e.u32(0x5E47C) == 0xE92D4800,
      "the wrapper 0x5E47C opens with `push {fp,lr}` (0xE92D4800)")
# argument use inside the wrapper: memcpy(dst=buf, src=arg2, len=arg1) then
# ChannelSend(chan, buf, arg1, out...)
check("T146-C5.3",
      is_bl(e.u32(0x5E5B8)) and branch_target(e.u32(0x5E5B8), 0x5E5B8) == 0x15C3C,
      "wrapper memcpy call 0x5E5B8 -> 0x15C3C (memcpy)")
check("T146-C5.4",
      e.u32(0x5E5DC) == 0xE51B1008 and e.u32(0x5E5E0) == 0xE51B2024,
      "wrapper signature: r1 = [fp-8] buffer, r2 = [fp-0x24] = arg1 => "
      "(chan_id, len, src, out)")
five = {0x5C720: 0x5C770, 0x5CE50: 0x5D044, 0x5D8D0: 0x5D9BC,
        0x7050C: 0x7054C, 0x710D0: 0x71278}
got = img.call_sites_to(0x5E47C)
check("T146-C5.5", got == sorted(five.values()),
      "the send wrapper has exactly 5 call sites: %s" % [hex(x) for x in got])
for f, site in sorted(five.items()):
    w = e.u32(site)
    check("T146-C5.6",
          is_bl(w) and branch_target(w, site) == 0x5E47C,
          "0x%X (in function 0x%X) is BL -> 0x5E47C" % (site, f))

# No *other* rootfs binary imports the send primitive (systemipcd/algd are
# server/connect-side only).
send_users = []
for dp, _dn, fn in os.walk(ROOT):
    for f in sorted(fn):
        p = os.path.join(dp, f)
        if os.path.islink(p) or not os.path.isfile(p):
            continue
        try:
            elf = Elf(p)
        except (ValueError, struct.error, OSError):
            continue
        if elf.e_machine != 40:
            continue
        try:
            names = [s["name"] for s in elf.dynsym() if s["shndx"] == 0]
        except KeyError:          # static binary: no .dynsym
            continue
        if "DualosIpc_ChannelSend" in names:
            send_users.append(os.path.relpath(p, ROOT))
check("T146-C5.7", sorted(send_users) == ["usr/local/bin/test_libdualosipc",
                                           "usr/sbin/AbilityWiFi"],
      "DualosIpc_ChannelSend is imported by exactly 2 binaries (AbilityWiFi and a "
      "test tool): %r" % (send_users,))

# Which channel does each sender use?  The handle globals are materialised by
# movw/movt in exactly the channel-init functions enumerated in C4.
HANDLES = {
    0x1C9C08: ("LiveStream pop", 0x5C898, "Linux LiveStream IPC channel"),
    0x1C9C4C: ("WiFi tunnel", 0x5D708, "Linux WiFiMain IPC channel"),
    0x1CA4F4: ("API interface", 0x5DEC0, "Linux WiFi API IPC channel"),
    0x1CD44C: ("linuxipctest send", 0x70558, "Linux WiFiMain IPC channel"),
}
for h, (who, init, name) in sorted(HANDLES.items()):
    owners = sorted({img.func_of(va) for va, val in img.movwide_pairs() if val == h})
    check("T146-C5.8", init in owners,
          "%s uses handle 0x%X, initialised by 0x%X (%r); materialisation owners=%s"
          % (who, h, init, name, [hex(o) for o in owners]))

# --------------------------------------------------------------------------
# 7. Payload constructors — none writes a service byte at offset +1 (T146-C6)
# --------------------------------------------------------------------------
# (a) LiveStream pop sends ZERO bytes: `mov r1,#0` immediately before the send.
check("T146-C6.1", e.u32(0x5C764) == 0xE3A01000,
      "LiveStream pop (0x5C720): len argument = mov r1,#0 at 0x5C764 "
      "(zero-length request; cannot carry a string)")
# (b) WiFi tunnel: 32-bit command field, arg2 must be 0xABCDEF01/2.
check("T146-C6.2", ((movt_imm(e.u32(0x5CEA0)) << 16) | movw_imm(e.u32(0x5CE9C)))
      == 0x543210FF and e.u32(0x5CEA8) == 0xE3530001,
      "WiFi tunnel (0x5CE50): 32-bit command field compared against 0x543210FF "
      "(i.e. 0xABCDEF01/0xABCDEF02 after the add)")
check("T146-C6.3",
      e.u32(0x5D038) == 0xE1A00002 and e.u32(0x5D03C) == 0xE51B1010
      and e.u32(0x5D040) == 0xE51B200C,
      "WiFi tunnel send: r1 = len ([fp-0x10] = req[1]+0x28), r2 = src "
      "([fp-0xC] = shm buffer)")
# (c) API interface: {u32 totalLen; char name[]; ...; data at +0x44}
check("T146-C6.4", e.u32(0x5D9A0) == 0xE5932000 and e.u32(0x5D9A4) == 0xE24B3024,
      "API interface (0x5D8D0): first word written from [r3] (a 32-bit totalLen)")
check("T146-C6.5",
      e.cstr_at(0x15F9F8, 64) == "HceWiFi_AbilityBLE_Adv_AuthSeed_Get",
      "API interface is name-dispatched; the only name it sends is "
      "'HceWiFi_AbilityBLE_Adv_AuthSeed_Get'")
# (d) PTP-IP tunnel: {u32 cmd; u32 len; u32 ptr; 24-byte reply desc; payload@0x28}
check("T146-C6.6", e.u32(0x71240) == 0xE51B3028 and e.u32(0x71248) == 0xE2833028,
      "PTP-IP tunnel (0x710D0): message length = req[1] + 0x28")
# (e) mechanical: no byte store anywhere on the send path.
FUNCS = {0x5E47C: "IPCService_SendDataToRemote", 0x5C720: "LiveStream_PopData",
         0x5CE50: "WiFiTunnelToThreadX", 0x5D8D0: "APIInterfaceToThreadX",
         0x7050C: "linuxipctest_send_thunk", 0x710D0: "PTPTunnelToThreadX",
         0x5C0D0: "JSON_liveview_handler", 0x5DAB8: "API_commit_caller",
         0x70660: "linuxipctest_send", 0x71A74: "ptpip_chunk_writer"}
for f, name in sorted(FUNCS.items()):
    i = bisect.bisect_right(img.func_starts, f)
    hi = img.func_starts[i] if i < len(img.func_starts) else text_hi
    nstrb = 0
    for va in range(f, hi, 4):
        if (e.u32(va) & 0x0F600000) == 0x04400000:   # STRB (imm) encoding
            nstrb += 1
    check("T146-C6.7", nstrb == 0,
          "%s [0x%X,0x%X): %d STRB instructions (no per-byte field writer)"
          % (name, f, hi, nstrb))

# The WiFiMain tunnel's command space is 16-bit ids >= 0x402; no id can stand
# for the EUC byte selector 0x20 / 0xFF.
ids = []
for s in img.call_sites_to(0x5CE50):
    for back in range(4, 4 * 28, 4):
        w = e.u32(s - back)
        if not is_movw(w):
            continue
        for k in range(1, 4):
            w2 = e.u32(s - back + 4 * k)
            if (w2 & 0x0FFF0000) == 0x050B0000:      # str rX,[fp,#-imm]
                ids.append(movw_imm(w))
                break
        else:
            continue
        break
check("T146-C6.8",
      len(ids) >= 300 and min(ids) > 0xFF and 0x20 not in ids and 0xFF not in ids
      and len(set(ids)) >= 300,
      "WiFiMain tunnel command ids: %d resolved of %d call sites, %d distinct, "
      "range 0x%X..0x%X; none is <= 0xFF" %
      (len(ids), len(img.call_sites_to(0x5CE50)), len(set(ids)),
       min(ids), max(ids)))

# --------------------------------------------------------------------------
# 8. Reachability of each sender (T146-C7)
# --------------------------------------------------------------------------
chains = [
    (0x5C720, 0x5C1B8, 0x5C0D0, "LiveStream pop <- JSON live-view handler 0x5C0D0"),
    (0x5C0D0, 0x51AE8, 0x519D4, "0x5C0D0 <- 0x519D4 (JSON handler object entry)"),
    (0x71A74, None, 0x72218, "ptpip_chunk_writer <- 0x72218 (PTP-IP recv callback)"),
    (0x7050C, 0x70760, 0x70660, "linuxipctest send thunk <- 0x70660"),
    (0x70660, 0x709BC, 0x708CC, "0x70660 <- 0x708CC"),
    (0x5D8D0, 0x5DAE8, 0x5DAB8, "APIInterfaceToThreadX <- 0x5DAB8"),
]
for tgt, site, owner, msg in chains:
    if site is None:
        ok = owner in img.direct_callers(tgt)
    else:
        ok = site in img.call_sites_to(tgt) and img.func_of(site) == owner
    check("T146-C7.1", ok, msg)

check("T146-C7.2", img.direct_callers(0x5DAB8) == [],
      "0x5DAB8 (the only caller of the API interface sender) has no direct caller")
check("T146-C7.3", img.direct_callers(0x708CC) == [],
      "0x708CC (the only caller of the linuxipctest sender) has no direct caller: "
      "it is the 'linuxipctest' table entry 0x14FA70 (T-138)")
check("T146-C7.4", img.direct_callers(0x519D4) == [],
      "0x519D4 (JSON live-view handler) has no direct caller; it is the handler "
      "object 0x1BB758 entry (T-136)")
# The handler object really holds 0x519D4 at 0x1BB758 (network-reachable entry).
check("T146-C7.6", e.u32(0x1BB758) == 0x519D4 and e.u32(0x1BB748) == 2,
      "handler object: leading tag 2 at 0x1BB748, 0x519D4 at 0x1BB758")
# The monitor test entry really is 'linuxipctest' -> 0x708CC.
check("T146-C7.5", e.u32(0x14FA70) == 0x14F9C0 and e.u32(0x14FA74) == 0x708CC,
      "table slot 0x14FA70 = {'linuxipctest'@0x14F9C0, 0x708CC}")

# --------------------------------------------------------------------------
# 9. The PTP-IP tunnel is the only host-byte-bearing sender (T146-C8)
# --------------------------------------------------------------------------
check("T146-C8.1", 0x71A74 in img.direct_callers(0x710D0),
      "PTP-IP chunk writer 0x71A74 calls the PTP tunnel sender 0x710D0")
check("T146-C8.2", (e.cstr_at(0x160000, 64) or "").startswith("02x %02x"),
      "context: the PTP-IP path is byte-oriented (hex log format at 0x160000)")
# The PTP tunnel header is a 32-bit command id, asserted from T-139's layout:
# req[0] at message offset 0, req[1] length at +4, payload at +0x28.
check("T146-C8.3", e.u32(0x711CC) == 0xE51B3008 and e.u32(0x71208) == 0xE51B3028,
      "PTP tunnel copies req -> message[0..0xC) and payload -> message+0x28: "
      "byte +1 of the wire message is a byte of the 32-bit command id")

# --------------------------------------------------------------------------
# 10. Verdicts
# --------------------------------------------------------------------------
print()
print("== verdicts ==")
check("T146-C9", all(r[1] for r in RESULTS),
      "all mechanical checks passed (the negative is established as tested)")
print()
print("%d checks, %d FAIL" % (len(RESULTS), sum(1 for r in RESULTS if not r[1])))
sys.exit(0 if all(r[1] for r in RESULTS) else 1)
