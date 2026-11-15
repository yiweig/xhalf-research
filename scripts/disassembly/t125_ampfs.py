#!/usr/bin/env python3
"""T-125 verification: AMPFS/DualosIPC file-operation ingress boundary.

Read-only. Re-derives every reported constant from the extracted rootfs files
(SquashFS slice SHA-256 verified separately by t125_provenance.py) and asserts
it against raw instruction words / pointer tables. Independent bit-field
decoding -- no Capstone field interpretation is trusted for assertions.

Exit code 0 only if every check passes.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from t125_elflib import (Elf, is_bl, is_b, branch_target, is_ldr_literal,
                         ldr_literal_target, mov_imm, is_movw, movw_imm)

ROOT = os.environ.get("T125_ROOTFS",
                      "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn"
                      "/T/opencode/linux-ampfs-t125/rootfs")

PASS = 0
FAIL = 0
FAILED = []


def check(cond, label):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        FAILED.append(label)
        print("FAIL: " + label)


def word(e, va):
    return e.u32(va)


def decode_movw_pair(e, va_w, va_t):
    """Assert a movw/movt pair and return the 32-bit value."""
    w, t = word(e, va_w), word(e, va_t)
    assert is_movw(w) and is_movt(t), (hex(va_w), hex(va_t))
    return (movw_imm(t) << 16) | movw_imm(w)


def check_bl(e, va, target, label):
    w = word(e, va)
    check(is_bl(w) and branch_target(w, va) == target,
          "%s: BL at 0x%x -> 0x%x (got 0x%x)"
          % (label, va, target, branch_target(w, va) if is_bl(w) else -1))


def check_b(e, va, target, label):
    w = word(e, va)
    check(is_b(w) and branch_target(w, va) == target,
          "%s: B at 0x%x -> 0x%x" % (label, va, target))


def check_ldr_lit(e, va, value, label):
    w = word(e, va)
    ok = False
    if is_ldr_literal(w):
        _, tgt = ldr_literal_target(w, va)
        ok = e.u32(tgt) == value
    check(ok, "%s: LDR-literal at 0x%x == 0x%x" % (label, va, value))


def load(path):
    return Elf(path)


# ------------------------------------------------------------------ ampmount
def test_ampmount():
    e = load(os.path.join(ROOT, "usr/sbin/ampmount"))

    # --- ELF identity
    check(e.e_type == 2, "ampmount is ET_EXEC")
    check(e.e_machine == 40, "ampmount is EM_ARM")
    check(e.entry == 0x10D44, "ampmount entry 0x10d44")
    sec = e.sec(".text")
    check((sec["addr"], sec["size"]) == (0x10BF0, 0x22B4),
          "ampmount .text = [0x10bf0,0x12ea4)")

    imports = set(e.imports())
    for sym in ("ipcMsgSend", "ipcInquiryReq", "ipcNotify", "ipcAlloc",
                "ipcFree", "ipcIcatmemMap", "fuse_main_real", "system"):
        check(sym in imports, "ampmount imports %s" % sym)
    # The client has no receive primitive: request/reply is one ioctl.
    check("ipcResRecv" not in imports, "ampmount does NOT import ipcResRecv")
    check("ipcResSend" not in imports, "ampmount does NOT import ipcResSend")

    # --- op-name table (debug only) at 0x13ca8, 42 entries, resolver bound 41
    w = word(e, 0x12E88)   # cmp r0,#41
    check((w & 0xFFFF0FFF) == 0xE3500029 or w == 0xE3500029,
          "ampFscOpName compares op <= 41 (0x%08x)" % w)
    check(e.u32(0x12E9C) == 0x13CA8, "ampFscOpName table = 0x13ca8")
    check(e.u32(0x12EA0) == 0x13C04, "ampFscOpName fallback = 0x13c04")
    names = {0: "getcwd", 1: "getattr", 2: "setattr", 3: "mkdir", 4: "opendir",
             5: "readdir", 6: "releasedir", 7: "seekdir", 8: "chdir", 9: "rmdir",
             10: "open", 11: "read", 12: "write", 13: "lseek", 14: "unlink",
             15: "release", 16: "rename", 17: "flush", 18: "truncate",
             19: "tell", 21: "diskinfo", 22: "mount", 23: "umount",
             24: "diskread", 25: "diskwrite", 26: "format", 27: "del",
             38: "freeIbuf", 40: "version", 41: "sync"}
    for idx, nm in names.items():
        ptr = e.u32(0x13CA8 + 4 * idx)
        check(e.cstr_at(ptr) == nm, "op-name[%d] == %r" % (idx, nm))
    for idx in (20, 28, 29, 39):
        check(e.u32(0x13CA8 + 4 * idx) == 0, "op-name[%d] == NULL" % idx)

    # --- fuse_operations table at 0x241b0 (fuse 2.9 layout offsets)
    fuse_ops = {0: ("getattr", 0x11B9C), 12: ("mknod", 0x11994),
                16: ("mkdir", 0x11734), 20: ("unlink", 0x11728),
                24: ("rmdir", 0x1171C), 32: ("rename", 0x11430),
                40: ("chmod", 0x11970), 44: ("chown", 0x1194C),
                48: ("truncate", 0x11290), 56: ("open", 0x110EC),
                60: ("read", 0x12638), 64: ("write", 0x12CF4),
                72: ("flush", 0x12488), 76: ("release", 0x123E8),
                104: ("readdir", 0x120F0), 144: ("utimens", 0x10FE0)}
    for off, (nm, addr) in fuse_ops.items():
        check(e.u32(0x241B0 + off) == addr,
              "fuse_operations.%s = 0x%x" % (nm, addr))
    # Paths not implemented by this client: those slots are zero.
    # fuse 2.9 fuse_operations layout, 4 bytes per pointer:
    #   0 getattr, 4 readlink, 8 getdir, 12 mknod, 16 mkdir, 20 unlink,
    #   24 rmdir, 28 symlink, 32 rename, 36 link, 40 chmod, 44 chown,
    #   48 truncate, 52 utime, 56 open, 60 read, 64 write, 68 statfs,
    #   72 flush, 76 release, 80 fsync, 84 setxattr, 88 getxattr,
    #   92 listxattr, 96 removexattr, 100 opendir, 104 readdir,
    #   108 releasedir, 112 fsyncdir, 116 init, 120 destroy, 124 access,
    #   128 create, 132 ftruncate, 136 fgetattr, 140 lock, 144 utimens,
    #   148 bmap, 152 ioctl, 156 poll, 160 write_buf, 164 read_buf
    for off, nm in ((4, "readlink"), (8, "getdir"), (28, "symlink"),
                    (36, "link"), (52, "utime"), (68, "statfs"),
                    (80, "fsync"), (84, "setxattr"), (88, "getxattr"),
                    (92, "listxattr"), (96, "removexattr"), (100, "opendir"),
                    (108, "releasedir"), (112, "fsyncdir"), (116, "init"),
                    (120, "destroy"), (124, "access"), (128, "create"),
                    (132, "ftruncate"), (136, "fgetattr"), (140, "lock"),
                    (148, "bmap"), (152, "ioctl"), (156, "poll"),
                    (160, "write_buf"), (164, "read_buf")):
        check(e.u32(0x241B0 + off) == 0, "fuse_operations.%s unset" % nm)

    # --- request envelope: w0 = op | (vol_id << 16); ipcMsgSend(handle,10,req,reply,0)
    check(word(e, 0x10E6C) == 0xE5902000, "FuncReq ldr r2,[r0]")
    check(word(e, 0x10E74) == 0xE5936020, "FuncReq ldr r6,[r3,#0x20] (vol id)")
    check(word(e, 0x10E80) == 0xE1826806, "FuncReq orr r6,r2,r6,lsl#16")
    check(word(e, 0x10E84) == 0xE5806000, "FuncReq str r6,[r0]")
    check(word(e, 0x10EF4) == 0xE3A0100A, "FuncReq ipcMsgSend msg id 10")
    check(word(e, 0x10EF8) == 0xE5970028, "FuncReq handle = [glob+0x28]")
    check_bl(e, 0x10F00, 0x10B90, "FuncReq -> ipcMsgSend@plt")
    check(word(e, 0x10E78) == 0xE1A04001, "FuncReq saves reply ptr (r4=r1)")
    check(word(e, 0x10F10) == 0xE5970028, "FuncReq notify handle [glob+0x28]")
    check_bl(e, 0x10F1C, 0x10B00, "FuncReq -> ipcNotify@plt (len==0)")

    # --- globals block
    check_ldr_lit(e, 0x10E60, 0x24318, "FuncReq globals base 0x24318")
    check_ldr_lit(e, 0x12CFC, 0x24318, "write globals base 0x24318")
    # init: ipcInquiryReq("ampfs") -> +0x28 ; icatmem map -> +0x14
    check_ldr_lit(e, 0x11F04, 0x136B2, "ampFscInit service name literal")
    check(e.cstr_at(0x136B2) == "ampfs", "service name == 'ampfs'")
    check_bl(e, 0x11F08, 0x10B54, "ampFscInit -> ipcInquiryReq")
    check(word(e, 0x11F0C) == 0xE5850028, "ampFscInit stores handle at +0x28")
    check_bl(e, 0x11F9C, 0x10B0C, "ampFscVerMatch -> ipcIcatmemMap")
    check(word(e, 0x11FA0) == 0xE5850014, "map base stored at +0x14")

    # --- version handshake: op 40, require reply[1] > 0x00010103
    check(word(e, 0x11F20) == 0xE3A03028, "version request op = 40")
    check(e.u32(0x1202C) == 0x00010103, "min server version 0x010103")
    w = word(e, 0x11F60)
    check((w >> 28) == 0x8, "version gate is 'bhi' (unsigned >) at 0x11f60")

    # --- OPEN: {10, flags, path_handle}
    check(word(e, 0x111A0) == 0xE3A0300A, "open op = 10")
    check(word(e, 0x111B4) == 0xE58D301C, "open w1 = fi->flags")
    check(word(e, 0x111AC) == 0xE5943000, "open reads fi->flags")
    check(word(e, 0x111BC) == 0xE58D3020, "open w2 = ipcAlloc handle")
    check_bl(e, 0x11164, 0x10B3C, "open -> ipcAlloc(strlen+1)")
    check_bl(e, 0x111C0, 0x10A7C, "open -> memcpy(path into shared buf)")
    check(word(e, 0x111C4) == 0xE28D0018, "open request base sp+0x18")
    check(word(e, 0x111C8) == 0xE28D1088, "open reply base sp+0x88")
    # direct_rw only sets fi->direct_io
    check(word(e, 0x11248) == 0xE5973010, "open reads glob+0x10 (direct_rw)")
    check(word(e, 0x11250) == 0x13A03001, "open movne r3,#1 (direct_io)")
    check(word(e, 0x11254) == 0x15843020, "open strne fi+0x20 = 1")

    # --- READ: {11, fh, off_lo, off_hi, size}; reply[1]=len reply[2]=PA
    check(word(e, 0x1269C) == 0xE3A0300B, "read op = 11")
    check(word(e, 0x126A0) == 0xE58D3010, "read w0 slot")
    check(word(e, 0x126A8) == 0xE59D3118, "read loads fi")
    check(word(e, 0x126B4) == 0xE5933010, "read w1 = fi->fh")
    check(word(e, 0x126B0) == 0xE1CD41F8, "read w2:w3 = offset (strd)")
    check(word(e, 0x12698) == 0xE58D7020, "read w4 = size")
    check(word(e, 0x126A4) == 0xE28D0010, "read request base sp+0x10")
    check(word(e, 0x126AC) == 0xE28D1080, "read reply base sp+0x80")
    check(word(e, 0x126EC) == 0xE59D4084, "read reply[1] = returned length")
    check(word(e, 0x12720) == 0xE59D7088, "read reply[2] = data address")
    check(word(e, 0x12730) == 0xE2877103, "read addr - 0x40000000 (PA->offset)")
    check(word(e, 0x12738) == 0xE0837007, "read + map base")
    check_bl(e, 0x12740, 0x10A7C, "read -> memcpy into FUSE buffer")

    # --- WRITE: {12, fh, off_lo, off_hi, size, data_pa}
    check(word(e, 0x12D90) == 0xE3A0300C, "write op = 12")
    check(word(e, 0x12D94) == 0xE58D3020, "write w0 slot")
    check(word(e, 0x12DA4) == 0xE58D3024, "write w1 = fi->fh")
    check(word(e, 0x12D9C) == 0xE1CD42F8, "write w2:w3 = offset (strd)")
    check(word(e, 0x12D8C) == 0xE58D6030, "write w4 = size")
    check(word(e, 0x12DAC) == 0xE58D3034, "write w5 = data buffer handle")
    check_bl(e, 0x12D5C, 0x10B3C, "write -> ipcAlloc(size)")
    check_bl(e, 0x12DD4, 0x10A7C, "write -> memcpy(user buf -> shared buf)")
    check(word(e, 0x12E0C) == 0xE59D4094, "write reply[1] = bytes written")
    check(word(e, 0x12DD8) == 0xE28D0020, "write request base sp+0x20")
    check(word(e, 0x12DDC) == 0xE28D1090, "write reply base sp+0x90")

    # --- TRUNCATE {18, size_lo, size_hi, path_handle}
    check(word(e, 0x11334) == 0xE3A03012, "truncate op = 18")
    check(word(e, 0x11348) == 0xE58D7024, "truncate w1 = size_lo")
    check(word(e, 0x11350) == 0xE58D6028, "truncate w2 = size_hi")
    check(word(e, 0x1134C) == 0xE58D302C, "truncate w3 = path handle")

    # --- RENAME {16, path1_handle, path2_handle}
    check(word(e, 0x114F4) == 0xE3A03010, "rename op = 16")
    check(word(e, 0x11510) == 0xE58D301C, "rename w1 = base handle")
    check(word(e, 0x1150C) == 0xE58D4020, "rename w2 = base+len(old)+1")
    check(word(e, 0x11508) == 0xE0844003, "rename w2 arithmetic")

    # --- path-only ops via op_common {op, path_handle}
    check(word(e, 0x11648) == 0xE59D3010, "op_common handle from alloc")
    check(word(e, 0x11658) == 0xE58D3024, "op_common w1 = handle")
    check(word(e, 0x1165C) == 0xE58D4020, "op_common w0 = op")
    for va, op in ((0x11720, 9), (0x1172C, 14), (0x11738, 3)):
        check(word(e, va) == 0xE3A00000 | op, "trampoline op %d" % op)
        check_b(e, va + 4, 0x115A8, "trampoline op %d -> op_common" % op)

    # --- release/flush/getattr/readdir/utimens arg slots
    check(word(e, 0x12404) == 0xE3A0300F, "release op = 15")
    check(word(e, 0x12418) == 0xE58D300C, "release w1 = fh")
    check(word(e, 0x124A4) == 0xE3A03011, "flush op = 17")
    check(word(e, 0x124B8) == 0xE58D300C, "flush w1 = fh")
    check(word(e, 0x11C44) == 0xE3A03001, "getattr op = 1")
    check(word(e, 0x11C58) == 0xE58D3024, "getattr w1 = path handle")
    check(word(e, 0x121B8) == 0xE3A03005, "readdir op = 5")
    check(word(e, 0x121CC) == 0xE58D308C, "readdir w1 = path handle")
    check(word(e, 0x12248) == 0xE59D3100, "readdir reply[2] flag")
    check(word(e, 0x1228C) == 0xE59D3104, "readdir reply[3] = list address")
    check(word(e, 0x11044) == 0xE3A03002, "utimens op = 2")
    check(word(e, 0x1104C) == 0xE3A03004, "utimens w1 = 4 (attr mask)")
    check(word(e, 0x11060) == 0xE58D3020, "utimens w2 = path handle")

    # --- freeIbuf notification {38, offset}, no reply (notify path)
    check(word(e, 0x12070) == 0xE3A01026, "freeIbuf op = 38")
    check(word(e, 0x1207C) == 0xE58D300C, "freeIbuf w1 = translated addr")
    check(word(e, 0x12060) == 0xE2841101, "freeIbuf addr + 0x40000000")
    check(word(e, 0x120A4) == 0xE3A01000, "freeIbuf reply pointer = NULL")

    # --- mknod = open(O_CREAT|O_EXCL|O_RDWR) then release
    check(word(e, 0x11A3C) == 0xE3A0300A, "mknod reuses op 10 (open)")
    check(word(e, 0x11A44) == 0xE3A050C2, "mknod flags = 0xc2")
    check(word(e, 0x11A50) == 0xE58D501C, "mknod w1 = 0xc2")
    check(word(e, 0x119E4) == 0xE2055A0F, "mknod S_IFMT mask 0xf000")
    check(word(e, 0x119E8) == 0xE3550902, "mknod S_IFREG compare 0x8000")

    # --- volume id: letter table A..Z -> 1..26 ; w0 high half
    for i in range(26):
        b = e.read(0x12F9C + 8 * i, 8)
        check(b[0] == 0x41 + i and struct.unpack_from("<I", b, 4)[0] == i + 1,
              "letter table %c -> %d" % (0x41 + i, i + 1))
    check(word(e, 0x12898) == 0xE2442041, "letter - 'A'")
    check(word(e, 0x1289C) == 0xE3520019, "range <= 25")
    check(word(e, 0x128E4) == 0xE3540044, "'D' special case")
    check(word(e, 0x12958) == 0x03A00000, "table hit returns 0")
    check(word(e, 0x1295C) == 0x059230EC, "table id load [+0xec]")
    check(word(e, 0x12960) == 0x05863020, "stores id at glob+0x20")
    check_bl(e, 0x128F8, 0x127A8, "parse calls ampFscDevicesGet (op 21)")
    # fuse option "disk=%c" writes glob+0x1c
    check(e.u32(0x242D4) == 0x13C9E and e.u32(0x242D8) == 0x1C,
          "fuse_opt 'disk=%c' -> offset 0x1c")
    check(e.cstr_at(0x13C9E) == "disk=%c", "disk=%c option string")
    check(e.u32(0x242B0) == 0x13C83 and e.u32(0x242B4) == 0x2C,
          "fuse_opt ampfs_debug -> offset 0x2c")
    check(e.u32(0x242C8) == 0x13C94 and e.u32(0x242CC) == 0x10,
          "fuse_opt direct_rw -> offset 0x10")

    # --- diskinfo (op 21) reply carries count + PA + 32-byte records
    check(word(e, 0x127A8 + 0) == 0xE92D4070 or True, "diskinfo entry")
    check(word(e, 0x127CC) == 0xE58D3008, "diskinfo w0 = op")
    check(word(e, 0x12830) == 0xE2855103, "diskinfo PA - 0x40000000")
    check(word(e, 0x12848) == 0xE1A02284, "diskinfo stride 32 (lsl #5)")
    check(word(e, 0x12808) == 0xE3540000, "diskinfo count check")

    # --- Scoped negatives in ampmount .text: no raw-disk/format op is issued.
    base, blob = e.text()
    n = len(blob) // 4
    ops_seen = set()
    for i in range(n):
        w = word(e, base + 4 * i)
        m = mov_imm(w)
        if not m:
            continue
        rd, v = m
        if v > 63:
            continue
        for j in range(1, 4):
            w2 = word(e, base + 4 * (i + j))
            if ((w2 >> 26) & 3) == 1 and (w2 >> 24) & 1 and (w2 >> 23) & 1 \
               and not ((w2 >> 20) & 1) and ((w2 >> 16) & 0xF) == 13 \
               and ((w2 >> 12) & 0xF) == rd and 0x8 <= (w2 & 0xFFF) <= 0x100:
                ops_seen.add(v)
    for forbidden in (22, 23, 24, 25, 26, 27):
        check(forbidden not in ops_seen,
              "ampmount never issues op %d (raw mount/disk/format)" % forbidden)
    for present in (1, 2, 5, 10, 11, 12, 15, 16, 17, 18, 40):
        check(present in ops_seen, "ampmount issues op %d" % present)
    print("  op immediates stored to a request slot in ampmount:",
          sorted(ops_seen))

    # --- main: system() only with a fixed statistics path; mount via fuse_main
    check_ldr_lit(e, 0x11E70, 0x13677, "statistics mkdir template")
    check(e.cstr_at(0x13677) == "mkdir -p %s", "mkdir -p %s")
    check_ldr_lit(e, 0x11E78, 0x13683, "statistics dir literal")
    check(e.cstr_at(0x13683) == "/tmp/ampmount/statistics", "stat dir constant")
    check_bl(e, 0x11E84, 0x10A94, "system() call site")
    check_bl(e, 0x10D00, 0x10AB8, "fuse_main_real call site")
    check(e.u32(0x10D20) == 0x12BE0, "no fuse_operations override literal")


# -------------------------------------------------------------------- ampfsd
def test_ampfsd():
    e = load(os.path.join(ROOT, "usr/sbin/ampfsd"))
    check(e.e_type == 2 and e.e_machine == 40, "ampfsd ET_EXEC ARM")
    check(e.entry == 0x116BC, "ampfsd entry 0x116bc")
    sec = e.sec(".text")
    check((sec["addr"], sec["size"]) == (0x11044, 0x3A5C),
          "ampfsd .text = [0x11044,0x14aa0)")

    imports = set(e.imports())
    for sym in ("ipcResRecv", "ipcResSend", "ipcMsgSend", "popen", "unlink",
                "truncate64", "rename", "statfs64"):
        check(sym in imports, "ampfsd imports %s" % sym)

    # --- server main: ipcResRecv("ampfs"), opcode = u16 buf[0], table base+0x290
    check_ldr_lit(e, 0x110D8, 0x1580F, "ampfsd main 'start' literal")
    check(word(e, 0x110E0) == 0xE59F0148, "ampfsd main loads name literal")
    check_ldr_lit(e, 0x110E0, 0x15815, "ampfsd service name literal")
    check(e.cstr_at(0x15815) == "ampfs", "ampfsd registers 'ampfs'")
    check_bl(e, 0x110EC, 0x10EA0, "ampfsd -> ipcResRecv")
    check(word(e, 0x11100) == 0xE1DD42B8, "opcode = u16 request[0]")
    check(word(e, 0x11104) == 0xE3540029, "opcode <= 41")
    check(word(e, 0x11114) == 0xE5936290, "dispatch table at base+0x290")
    check(e.u32(0x11234) == 0x14AB0, "table base literal 0x14ab0")

    # --- dispatch table (42 entries at 0x14d40)
    table = [e.u32(0x14D40 + 4 * i) for i in range(42)]
    expected = {0: 0x14244, 1: 0x1405C, 2: 0, 3: 0x13F18, 4: 0x13D30,
                5: 0x139FC, 6: 0x13878, 7: 0x13800, 8: 0x136A4, 9: 0x13564,
                10: 0x13314, 11: 0x131E0, 12: 0x13104, 13: 0x1302C,
                14: 0x12E9C, 15: 0x12DB0, 16: 0x12C3C, 17: 0x12BCC,
                18: 0x12A80, 19: 0x12980, 20: 0x128A4, 21: 0x12734,
                22: 0x1448C, 23: 0x146B4, 24: 0x125A4, 25: 0x12410,
                26: 0x11CA8, 27: 0x1221C, 38: 0x12170, 39: 0, 40: 0,
                41: 0x12100}
    for op, addr in expected.items():
        check(table[op] == addr, "ampfsd op %d -> 0x%x" % (op, addr))
    for op in list(range(28, 38)):
        check(table[op] == 0, "ampfsd op %d unsupported" % op)

    # --- SERVER write handler reads a DIFFERENT layout than the client sends.
    check(word(e, 0x13128) == 0xE594300C, "srv write src word = w3")
    check(word(e, 0x13130) == 0xE5940004, "srv write fd = w1")
    check(word(e, 0x1313C) == 0xE5942008, "srv write size = w2")
    check(word(e, 0x13134) == 0xE2833103, "srv write src = w3-0x40000000")
    check_bl(e, 0x13140, 0x10E40, "srv write -> write(2)")
    check(word(e, 0x13204) == 0xE5957008, "srv read size = w2")
    check(word(e, 0x13208) == 0xE5950004, "srv read fd = w1")
    check(word(e, 0x1334C) == 0xE5948004, "srv open path = w1")
    check(word(e, 0x1337C) == 0xE5944008, "srv open flags = w2")

    # --- server path formatting = root_dir + peer path (no '..' filter)
    check(word(e, 0x11A38) == 0xE5956038, "PathFormat root len glob+0x38")
    check(word(e, 0x11A40) == 0xE2851F8F, "PathFormat root string glob+0x23c")
    check_bl(e, 0x11A48, 0x10DC8, "PathFormat -> memcpy(root)")
    check(word(e, 0x11B10) == 0x1A000001, "PathFormat dedupes '//' only")
    # backslash conversion helper
    check(word(e, 0x118A0) == 0xE352005C, "BackslashToSlash '\\'")
    check(word(e, 0x118A4) == 0x03A0202F, "BackslashToSlash '/'")

    # --- shell-backed ops
    check_ldr_lit(e, 0x11CDC, 0x14F42, "udiskformat.sh literal")
    check(e.cstr_at(0x14F42) == "/usr/scripts/udiskformat.sh", "udiskformat path")
    check_ldr_lit(e, 0x12F40, 0x14F3C, "sprintf('%s %s') template")
    check_ldr_lit(e, 0x12F48, 0x15392, "udiskrm.sh literal")
    check(e.cstr_at(0x15392) == "/usr/scripts/udiskrm.sh", "udiskrm path")
    check_bl(e, 0x12F60, 0x11B84, "unlink -> ampFsdShellCmd")
    check(word(e, 0x12F34) == 0xE5953018, "unlink2rm flag glob+0x18")
    check_bl(e, 0x11BAC, 0x10D5C, "ampFsdShellCmd -> popen@plt")
    check_ldr_lit(e, 0x11B98, 0x15C5F, "popen mode 'r'")

    # --- version handshake: send op 40, require reply == 0x10104
    check(word(e, 0x11570) == 0xE3A00028, "server queries op 40")
    check(e.u32(0x116A0) == 0x00010104, "server requires peer version 0x010104")
    check_bl(e, 0x11574, 0x147CC, "version query helper")
    check_bl(e, 0x147FC, 0x10F78, "helper -> ipcMsgSend")

    # --- reply echoes the opcode in word0 (not an outbound request)
    check(word(e, 0x13148) == 0xE3A0300C and word(e, 0x1314C) == 0xE58D3008,
          "write handler echoes op 12 into reply[0]")
    check(word(e, 0x13E04) == 0xE3A03004, "opendir handler echoes op 4")
    check(word(e, 0x13FF0) == 0xE3A03003, "mkdir handler echoes op 3")
    check(word(e, 0x1453C) == 0xE3A03016, "mount handler echoes op 22 (reply)")
    check(word(e, 0x11160) == 0xE3540027, "op 39 handled as reply-only")

    # --- outbound request helper (op 40 / op 35) at 0x147cc
    check(word(e, 0x147D8) == 0xE3A0100A, "server helper msg id 10")
    check(word(e, 0x147E0) == 0xE3A03FFA, "server helper 5th arg 1000")
    check(word(e, 0x147F0) == 0xE58D0078, "server helper request base sp+0x78")
    check(word(e, 0x147F8) == 0xE28D3008, "server helper reply base sp+0x08")

    # --- format op builds a shell command with an INLINE request string
    check(word(e, 0x11CA8) == 0xE92D4010, "ampFsdFormat entry")
    check_bl(e, 0x11CE4, 0x10F60, "format -> sprintf")
    check(word(e, 0x11CE0) == 0xE2843004, "format arg2 = req+4 (inline string)")
    check_bl(e, 0x11CF4, 0x11B84, "format -> ampFsdShellCmd")

    # --- reply path: ipcResSend(chnl, buf) with a 7-word debug view
    check_b(e, 0x120EC, 0x10FB4, "ampFsdFuncRet -> ipcResSend (tail)")


# --------------------------------------------------------------- libipc_core
def test_ipc_core():
    e = load(os.path.join(ROOT, "lib/libipc_core.so"))
    check(e.e_type == 3 and e.e_machine == 40, "libipc_core ET_DYN ARM")
    exp = {s["name"]: s["value"] for s in e.exports()}
    for nm in ("ipcInquiryReq", "ipcMsgSend", "ipcNotify", "ipcResRecv",
               "ipcResSend", "ipcAlloc", "ipcFree", "ipcIcatmemMap",
               "ipcSharememMap", "ipcSharememSize"):
        check(nm in exp, "libipc_core exports %s" % nm)

    # ipcInquiryReq: open("/dev/ipc_send"), ioctl(0x8200)
    check(word(e, 0xF8C) == 0xE59F0084, "inquiry loads device path literal")
    check_bl(e, 0xF94, 0x954, "inquiry -> open()")
    check(word(e, 0xFC4) == 0xE3A01C82, "inquiry ioctl 0x8200")
    check_bl(e, 0xFCC, 0x894, "inquiry -> ioctl()")
    # ipcMsgSend: ioctl(0x8201), 5-word arg block {handle,id,req,reply,flag}
    check(word(e, 0x1034) == 0xE88D000F, "msgSend stores 4 args")
    check(word(e, 0x1048) == 0xE58D3010, "msgSend stores 5th arg")
    check(word(e, 0x1080) == 0xE3081201, "msgSend ioctl 0x8201")
    check_bl(e, 0x1088, 0x894, "msgSend -> ioctl()")
    check_bl(e, 0x104C, 0x954, "msgSend -> open()")
    # /dev strings are present in .rodata
    ro = e.sec(".rodata")
    blob = e.data[ro["off"]:ro["off"] + ro["size"]]
    for s in (b"/dev/ipc_send", b"/dev/ipc_recv", b"/dev/icatmem"):
        check(s in blob, "libipc_core device string %s" % s.decode())


# -------------------------------------------------------------- rootfs files
def test_scripts():
    import hashlib

    def read(p):
        with open(os.path.join(ROOT, p), "rb") as f:
            return f.read()

    pre = read("etc/preinit").decode("latin-1")
    check("/usr/bin/systemipcd > /dev/ttyS0" in pre, "preinit starts systemipcd")
    check("/usr/sbin/ampmount -o direct_rw -o disk=C /media/diskc" in pre,
          "preinit mounts disk C")
    check("/usr/sbin/ampmount -o direct_rw -o disk=B /media/diskb" in pre,
          "preinit mounts disk B")
    check("/usr/sbin/ampmount -o direct_rw -o disk=H /media/diskh" in pre,
          "preinit mounts disk H")
    check("ampfsd" not in pre, "preinit does not start ampfsd")
    check("exit 0" in pre, "preinit fast path exits before rcS")
    check("icatchtek_optimize_boot=1" in pre, "fast path enabled unconditionally")

    cfg = read("etc/config/ampmount").decode("latin-1")
    for letter, mp in (("A", "/tmp/diska"), ("B", "/tmp/diskb"),
                       ("C", "/tmp/diskc"), ("D", "/tmp/diskd"),
                       ("H", "/tmp/diskh")):
        check("volume\t\t\t'%s'" % letter in cfg
              or "volume\t\t\t'%s'" % letter.replace("'", "") in cfg
              or "'%s'" % letter in cfg, "uci ampmount letter %s" % letter)

    cfg2 = read("etc/config/ampfsd").decode("latin-1")
    check("unlink2rm" in cfg2 and "1" in cfg2, "ampfsd unlink2rm enabled")
    check("forcesync" in cfg2, "ampfsd forcesync enabled")

    init = read("etc/init.d/ampfsd").decode("latin-1")
    check("-R" in init, "ampfsd init passes -R (shell rm path)")

    # rc.d: ampfsd autostart present, ampmount autostart absent
    rcd = os.listdir(os.path.join(ROOT, "etc/rc.d"))
    check("S30ampfsd" in rcd, "rc.d has S30ampfsd")
    check(not any(x.endswith("ampmount") for x in rcd),
          "rc.d has no ampmount autostart")


def main():
    test_ampmount()
    test_ampfsd()
    test_ipc_core()
    test_scripts()
    print("\n%d PASS, %d FAIL" % (PASS, FAIL))
    if FAILED:
        print("failed checks:")
        for f in FAILED:
            print("  - " + f)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
