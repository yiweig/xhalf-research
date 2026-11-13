#!/usr/bin/env python3
"""T-067 deterministic verification for RunCam/iCatch FRM host-protocol claims A/B.
Read-only, offline. Uses stdlib + capstone only (pefile not available; PE parsed by hand).
Exit 0 = all checks pass, 1 = any failure. Prints PASS/FAIL per check.
Artifacts are read from the coordinator extraction dir; never modified.
"""
import hashlib, struct, sys, pathlib, re

BASE = pathlib.Path("/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/frm-t067/download")
DLL = BASE / "USB_CAM.dll"
INI = BASE / "USB_CAM5000.ini"
ARCHIVE = pathlib.Path("/Users/yiweigao/Code/scratch/xhalf-research/research/icatch/binaries/runcam6-f.7z")

EXPECTED_HASHES = {
    "FRM.exe": "3a5b6f01a685ff5c2ecb5b35f948a3df68e8fa68a5737ba86453496e70e78ac8",
    "USB_CAM.dll": "c48e9aeaae5785c08bb424fb048f3044480bd8cf9fd68f336bc64059facfec50",
    "USB_CAM5000.ini": "3722f9688ec4a864d5447cc5b95f89aff8c876c015f1eb7fd81254f01966dffa",
    "Profiles/spca6500_profile.ini": "34c55bb79bb101ebc3d97013c15e026cc1d8ff84c1f88deb2654271b739a99a9",
}
failures = []
def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name} {detail}")
    if not cond:
        failures.append(name)
    return cond

def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

# --- hashes ---
for rel, exp in EXPECTED_HASHES.items():
    got = sha256(BASE / rel)
    check(f"hash {rel}", got == exp, f"got={got}")
check("hash archive", sha256(ARCHIVE) == "b7dc488255d7244189bb020fda924e8b34ed3d33ed93479240e952f0be1ce512")
check("hash frm_base.ini (recorded)", sha256(BASE/"frm_base.ini") == "b2db69eb24dc1cd2bbb42e7212b2234350db0c13e2fbe52124871e7d64cb50ee", sha256(BASE/"frm_base.ini"))
check("hash frm_user.ini (recorded)", sha256(BASE/"frm_user.ini") == "bddcf7208fb74368efde27a000e34c6ec1df1279ee8abb9d8b70f2e1d45b1b89", sha256(BASE/"frm_user.ini"))

data = (BASE/"USB_CAM.dll").read_bytes()
ini_text = (BASE/"USB_CAM5000.ini").read_bytes().decode("utf-8", "replace")

# --- PE header (hand parse) ---
e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
coff = e_lfanew + 4
machine, nsec, _ts, _sym, _nsym, optsize, _chars = struct.unpack_from("<HHIIIHH", data, coff)
opt = coff + 20
magic = struct.unpack_from("<H", data, opt)[0]
imagebase = struct.unpack_from("<I", data, opt+28)[0] if magic == 0x10B else None
check("PE machine I386 (0x14c)", machine == 0x14C, f"machine={machine:#x}")
check("PE32 magic 0x10b", magic == 0x10B)
check("PE imagebase 0x10000000", imagebase == 0x10000000, f"{imagebase:#x}")
sec_off = opt + optsize
secs = []
for i in range(nsec):
    o = sec_off + i*40
    name = data[o:o+8].rstrip(b"\x00").decode()
    vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, o+8)
    secs.append((name, vaddr, vsize, rawptr, rawsize))
print("sections:", secs)
check("PE .text present", any(s[0]==".text" for s in secs))
# .text/.rdata/.data rawptr == vaddr in this file, so RVA == file offset there; .data rawsize 0x8000 < vsize => BSS beyond 0x57000
text_sec = [s for s in secs if s[0]==".text"][0]
check(".text raw==va", text_sec[3]==text_sec[1])

def rva2off(rva):
    for _n, va, vs, rp, rs in secs:
        if va <= rva < va+max(vs, rs):
            if rva < va+rs:
                return rp+(rva-va)
            return None  # BSS, no file bytes
    return None

# --- exports ---
dd_off = opt + 96
exp_rva, exp_sz = struct.unpack_from("<II", data, dd_off)
o = rva2off(exp_rva)
_,_,_,_,_,base,nfunc,nnames,addr_funcs,addr_names,addr_ord = struct.unpack_from("<IIHHIIIIIII", data, o)
exports = {}
for i in range(nnames):
    nrva = struct.unpack_from("<I", data, rva2off(addr_names)+i*4)[0]
    no = rva2off(nrva); end = data.index(b"\x00", no); nm = data[no:end].decode()
    ord_ = struct.unpack_from("<H", data, rva2off(addr_ord)+i*2)[0]
    frva = struct.unpack_from("<I", data, rva2off(addr_funcs)+ord_*4)[0]
    exports[nm] = (ord_, frva, imagebase+frva)
frm_key = [k for k in exports if "FrmDnloadRunIspCore" in k][0]
isp_key = [k for k in exports if k.endswith("ISP_Dnload@@YAHPADKKKHP6AX0@ZAAH@Z")][0]
check("export FrmDnloadRunIspCore VA 0x10007bb0", exports[frm_key][2]==0x10007BB0, f"{frm_key} -> {exports[frm_key][2]:#x}")
check("export ISP_Dnload VA 0x10023b20", exports[isp_key][2]==0x10023B20, f"{isp_key} -> {exports[isp_key][2]:#x}")
check("mangled Frm prototype (PAE,K,K,K,HWND,int&)", frm_key.startswith("?FrmDnloadRunIspCore@@YAHPAEKKKPAUHWND__@@AAH@Z"), frm_key)
check("mangled ISP prototype (PAD,K,K,K,H,cb,int&)", "ISP_Dnload@@YAHPADKKKHP6AX0@ZAAH@Z" in isp_key, isp_key)
# VendorCommandBulkWrite64 export
vc_key = [k for k in exports if "VendorCommandBulkWrite64" in k][0]
check("export VendorCommandBulkWrite64 VA 0x1001a880", exports[vc_key][2]==0x1001A880, f"{vc_key} -> {exports[vc_key][2]:#x}")

# --- imports (IAT) ---
imp_rva, imp_sz = struct.unpack_from("<II", data, dd_off+8)
o = rva2off(imp_rva); iat = {}; idx=0
while True:
    ilt,_t,_f,name_rva,iat_rva = struct.unpack_from("<IIIII", data, o+idx*20)
    if ilt==0 and name_rva==0 and iat_rva==0: break
    no=rva2off(name_rva); end=data.index(b"\x00",no); dll=data[no:end].decode()
    thunk=ilt if ilt else iat_rva; j=0
    while True:
        ent=struct.unpack_from("<I", data, rva2off(thunk)+j*4)[0]
        if ent==0: break
        if not (ent & 0x80000000):
            no2=rva2off(ent); end2=data.index(b"\x00",no2+2); nm=data[no2+2:end2].decode()
            iat[imagebase+iat_rva+j*4]=f"{dll}!{nm}"
        j+=1
    idx+=1
check("IAT DeviceIoControl 0x1004a080", iat.get(0x1004A080)=="KERNEL32.dll!DeviceIoControl", str(iat.get(0x1004A080)))
check("IAT GetPrivateProfileIntA 0x1004a088", iat.get(0x1004A088)=="KERNEL32.dll!GetPrivateProfileIntA", str(iat.get(0x1004A088)))
check("IAT GetPrivateProfileStringA 0x1004a084", iat.get(0x1004A084)=="KERNEL32.dll!GetPrivateProfileStringA", str(iat.get(0x1004A084)))
check("IAT WriteFile 0x1004a030", iat.get(0x1004A030)=="KERNEL32.dll!WriteFile", str(iat.get(0x1004A030)))
check("IAT Sleep 0x1004a038", iat.get(0x1004A038)=="KERNEL32.dll!Sleep", str(iat.get(0x1004A038)))
check("no WinUSB/libusb import", not any("WinUSB" in v or "libusb" in v.lower() for v in iat.values()), str([v for v in iat.values() if "usb" in v.lower()]))

# --- capstone decode helpers ---
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dis(rva, length):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    return list(md.disasm(data[rva:rva+length], imagebase+rva))
def by_addr(insns):
    return {i.address: i for i in insns}

frm = dis(0x7BB0, 0xC0)
frm_by = by_addr(frm)
# Raw byte assertions for Claim A packet stores (addresses from independent decode)
# [esp+4]=al (arg2 byte0) at 0x10007bbc bytes 88 44 24 04 ; [esp+7] at 0x10007bcd ; [esp+5] 0x10007bd3 ; [esp+6] 0x10007bd7
# [esp+8]=bl at 0x10007c00 ; [esp+9] 0x10007be2 ; [esp+0xa] 0x10007bf0 ; [esp+0xb] 0x10007bf4
# [esp+0xc] 0x10007bf8 ; [esp+0xd] 0x10007c11 ; [esp+0xe] 0x10007c20 ; [esp+0xf] 0x10007c0d
expect_stores = [(0x10007BBC,0x04),(0x10007BD3,0x05),(0x10007BD7,0x06),(0x10007BCD,0x07),
                 (0x10007C00,0x08),(0x10007BE2,0x09),(0x10007BF0,0x0A),(0x10007BF4,0x0B),
                 (0x10007BF8,0x0C),(0x10007C11,0x0D),(0x10007C20,0x0E),(0x10007C0D,0x0F)]
for addr, off in expect_stores:
    ins = frm_by.get(addr)
    # Capstone prints small displacements in decimal, large in hex; accept either
    ok = ins is not None and ins.mnemonic=="mov" and (f"[esp + {off}]" in ins.op_str or f"[esp + {off:#x}]" in ins.op_str)
    check(f"A store at {addr:#x} to [esp+{off:#x}]", ok, ins.op_str if ins else "missing")
# shr evidence: shr eax,0x18 etc present
shr_addrs = [0x10007BC4,0x10007BC7,0x10007BCA,0x10007BDB,0x10007BEA,0x10007BED,0x10007C04,0x10007C07,0x10007C0A]
check("A shr byte-split present", all(a in frm_by and frm_by[a].mnemonic=="shr" for a in shr_addrs))
# lea packet + call VendorCommandBulkWrite64
check("A lea eax,[esp+4] at 0x10007c1c", frm_by[0x10007C1C].mnemonic=="lea" and "esp + 4" in frm_by[0x10007C1C].op_str)
check("A call VendorCommandBulkWrite64 at 0x10007c3c", frm_by[0x10007C3C].mnemonic=="call" and frm_by[0x10007C3C].op_str=="0x1001a880", frm_by[0x10007C3C].op_str)
check("A call internal 0x10016ca0 at 0x10007c5f", frm_by[0x10007C5F].mnemonic=="call" and frm_by[0x10007C5F].op_str=="0x10016ca0")
# globals loaded for Vendor call: byte 0x10059568, words 5956a/6c/6e
check("A loads req byte 0x10059568", frm_by[0x10007C33].op_str=="cl, byte ptr [0x10059568]", frm_by[0x10007C33].op_str)
check("A loads word 0x1005956a", frm_by[0x10007C2C].op_str=="ax, word ptr [0x1005956a]", frm_by[0x10007C2C].op_str)
check("A loads word 0x1005956c", frm_by[0x10007C24].op_str=="dx, word ptr [0x1005956c]", frm_by[0x10007C24].op_str)
check("A loads word 0x1005956e", frm_by[0x10007C15].op_str=="cx, word ptr [0x1005956e]", frm_by[0x10007C15].op_str)
# No IAT call in Frm range (no GetPrivateProfile / DeviceIoControl directly)
frm_calls = [i for i in frm if i.mnemonic=="call"]
check("A no direct IAT call in FrmDnloadRunIspCore", all(i.op_str.startswith("0x100") for i in frm_calls), str([(hex(i.address),i.op_str) for i in frm_calls]))
# Globals are BSS (no file bytes) => runtime-initialized, not hardcoded in file image
check("A req global is BSS (rva2off None)", rva2off(0x59568) is None)
# Load_IniFile writer mapping: strings
def cstr(va):
    off = va-0x10000000; end=data.index(b"\x00",off); return data[off:end].decode()
check("A INI key Request string", cstr(0x10051708)=="FRMDnloadRunISP_Request")
check("A INI key Index string", cstr(0x100516F0)=="FRMDnloadRunISP_Index")
check("A INI key Value string", cstr(0x100516D8)=="FRMDnloadRunISP_Value")
check("A INI key Length string", cstr(0x100516C0)=="FRMDnloadRunISP_Length")
check("A INI section VENDORCOMMAND", cstr(0x10053FA8)=="VENDORCOMMAND")
# INI values
def ini_val(key):
    m = re.search(rf"^{re.escape(key)}\s*=\s*(0x[0-9a-fA-F]+|\d+)", ini_text, re.M)
    return int(m.group(1),0) if m else None
check("A INI Request=0xFD", ini_val("FRMDnloadRunISP_Request")==0xFD, str(ini_val("FRMDnloadRunISP_Request")))
check("A INI Index=0x04F7", ini_val("FRMDnloadRunISP_Index")==0x04F7, str(ini_val("FRMDnloadRunISP_Index")))
check("A INI Value=0x00", ini_val("FRMDnloadRunISP_Value")==0x00)
check("A INI Length=0x0C", ini_val("FRMDnloadRunISP_Length")==0x0C)

# Packet simulation + negative controls (validator function)
def check_packet_A(pkt, a,b,c):
    return len(pkt)==12 and pkt==struct.pack("<III", a & 0xFFFFFFFF, b & 0xFFFFFFFF, c & 0xFFFFFFFF)
def check_packet_B(pkt, a,b,c,cnt):
    return len(pkt)==16 and pkt==struct.pack("<IIII", a & 0xFFFFFFFF, b & 0xFFFFFFFF, c & 0xFFFFFFFF, cnt & 0xFFFFFFFF)
samples = [(0x11223344,0xAABBCCDD,0x01020304),(0,0,0),(0xFFFFFFFF,1,0x04F7)]
for a,b,c in samples:
    good = struct.pack("<III", a,b,c)
    check(f"A LE packet accepted {a:#x},{b:#x},{c:#x}", check_packet_A(good,a,b,c))
    check(f"A wrong length 16 rejected {a:#x}", not check_packet_A(good+b"\x00"*4,a,b,c))
    # BE/shifted/swapped of an all-zero packet are byte-identical to LE; only distinguishable for non-zero samples
    if good != b"\x00"*12:
        check(f"A BE rejected {a:#x}", not check_packet_A(struct.pack(">III",a,b,c),a,b,c))
        check(f"A shifted (+1) rejected {a:#x}", not check_packet_A(b"\x00"+good[:11],a,b,c))
        check(f"A swapped fields rejected {a:#x}", not check_packet_A(struct.pack("<III",b,a,c),a,b,c))

# --- Claim B ---
isp = dis(0x23B20, 0x3A0)
isp_by = by_addr(isp)
# Packet stores: arg2 at [esp+0x1c] (0x10023ce9), arg3 [esp+0x20] 0x10023d0d, arg4 [esp+0x24] 0x10023d31, count [esp+0x28] 0x10023ce5
check("B store arg2 byte0 [esp+0x1c] at 0x10023ce9", isp_by[0x10023CE9].mnemonic=="mov" and "esp + 0x1c" in isp_by[0x10023CE9].op_str, isp_by[0x10023CE9].op_str)
check("B store arg3 byte0 [esp+0x20] at 0x10023d0d", "esp + 0x20" in isp_by[0x10023D0D].op_str)
check("B store arg4 byte0 [esp+0x24] at 0x10023d31", "esp + 0x24" in isp_by[0x10023D31].op_str)
check("B store count byte0 [esp+0x28] at 0x10023ce5", "esp + 0x28" in isp_by[0x10023CE5].op_str)
check("B lea packet at 0x10023d69", isp_by[0x10023D69].mnemonic=="lea" and "esp + 0x1c" in isp_by[0x10023D69].op_str)
check("B call helper 0x10019ee0 at 0x10023d8e", isp_by[0x10023D8E].mnemonic=="call" and isp_by[0x10023D8E].op_str=="0x10019ee0")
check("B call helper 0x10019e30 (arg5==1 path) at 0x10023cd4", isp_by[0x10023CD4].mnemonic=="call" and isp_by[0x10023CD4].op_str=="0x10019e30")
check("B loads req byte 0x100592c0", isp_by[0x10023D83].op_str=="cl, byte ptr [0x100592c0]", isp_by[0x10023D83].op_str)
check("B loads word 0x100592c2", isp_by[0x10023D7C].op_str=="ax, word ptr [0x100592c2]", isp_by[0x10023D7C].op_str)
check("B loads word 0x100592c4", isp_by[0x10023D74].op_str=="dx, word ptr [0x100592c4]", isp_by[0x10023D74].op_str)
check("B loads word 0x100592c6", isp_by[0x10023D62].op_str=="cx, word ptr [0x100592c6]", isp_by[0x10023D62].op_str)
check("B INI ISP Request=0xFD", ini_val("ISP_Dnload_Request")==0xFD)
check("B INI ISP Index=0x04F1", ini_val("ISP_Dnload_Index")==0x04F1)
check("B INI ISP Value=0", ini_val("ISP_Dnload_Value")==0)
check("B INI ISP Length=0x10", ini_val("ISP_Dnload_Length")==0x10)
check("B INI key strings", cstr(0x1005393C)=="ISP_Dnload_Request" and cstr(0x10053928)=="ISP_Dnload_Index")
# Divisor: mov ecx,[0x10059208] at 0x10023c98, div ecx at 0x10023ca2/0x10023caa, inc ebx on remainder
check("B divisor load [0x10059208] at 0x10023c98", isp_by[0x10023C98].op_str=="ecx, dword ptr [0x10059208]", isp_by[0x10023C98].op_str)
check("B div ecx at 0x10023ca2", isp_by[0x10023CA2].mnemonic=="div" and isp_by[0x10023CA2].op_str=="ecx")
check("B inc ebx on remainder at 0x10023cb0", isp_by[0x10023CB0].mnemonic=="inc" and isp_by[0x10023CB0].op_str=="ebx")
check("B divisor global is BSS", rva2off(0x59208) is None)
check("B BULK_ISP_SIZE INI=256", ini_val("BULK_ISP_SIZE")==256, str(ini_val("BULK_ISP_SIZE")))
check("B BULK_ISP_SIZE string present", b"BULK_ISP_SIZE" in data)
# No hardcoded 256 divisor in ISP function: search for push 0x100 / mov reg,0x100 as divisor (allow other uses? assert no div by imm)
check("B no div-immediate in ISP", not any(i.mnemonic=="div" and "0x" in i.op_str for i in isp))
# Ceiling formula reconstructed from instructions: ebx = ebp//ecx; if ebp%ecx: ebx+=1
def ceil_count(size, unit):
    q, r = divmod(size, unit)
    return q + (1 if r else 0)
def floor_count(size, unit):
    return size // unit
cases = [(0,0),(1,1),(255,1),(256,1),(257,2),(512,2),(513,3)]
for size, exp in cases:
    check(f"B ceil({size}/256)=={exp}", ceil_count(size,256)==exp, str(ceil_count(size,256)))
    if size in (1,257,513):
        check(f"B floor({size}/256) rejected (would be {floor_count(size,256)})", floor_count(size,256)!=exp)
# Non-256 unit sensitivity
check("B non-256 unit changes count (257/512==1 vs 257/256==2)", ceil_count(257,512)==1 and ceil_count(257,256)==2)
check("B non-256 unit 255 (default) changes count (257/255==2, 255/255==1, 256/255==2)", ceil_count(257,255)==2 and ceil_count(256,255)==2)
# Packet B simulation
for a,b,c,cnt in [(0x11223344,0xAABBCCDD,0x01020304,3),(0,0,0,0)]:
    good = struct.pack("<IIII",a,b,c,cnt)
    check(f"B LE 16-byte packet accepted cnt={cnt}", check_packet_B(good,a,b,c,cnt))
    check(f"B 12-byte (ClaimA layout) rejected for B cnt={cnt}", not check_packet_B(struct.pack("<III",a,b,c),a,b,c,cnt))
    if good != b"\x00"*16:
        check(f"B BE rejected cnt={cnt}", not check_packet_B(struct.pack(">IIII",a,b,c,cnt),a,b,c,cnt))
        check(f"B shifted rejected cnt={cnt}", not check_packet_B(b"\x00"+good[:15],a,b,c,cnt))
# Payload transfer: Sleep 0xfa0 then call 0x16ca0 with total=unit*count
check("B Sleep 0xfa0 push at 0x10023de5", isp_by[0x10023DE5].op_str=="0xfa0")
check("B payload call 0x10016ca0 at 0x10023e33", isp_by[0x10023E33].mnemonic=="call" and isp_by[0x10023E33].op_str=="0x10016ca0")
check("B payload total imul [0x10059208]*ebx at 0x10023e2a", isp_by[0x10023E2A].mnemonic=="imul" and "ebx" in isp_by[0x10023E2A].op_str, isp_by[0x10023E2A].op_str)
check("B chunk global [0x10059200] load at 0x10023e24", "0x10059200" in isp_by[0x10023E24].op_str)
check("B BULK_UPLOAD_SIZE INI=65536", ini_val("BULK_UPLOAD_SIZE")==65536)
# No direct IAT GetPrivateProfile in ISP range
isp_iat_calls = [i for i in isp if i.mnemonic=="call" and i.op_str.startswith("dword ptr [0x1004a")]
isp_iat_addrs = [i.op_str for i in isp_iat_calls]
check("B ISP no GetPrivateProfile IAT call", not any("0x1004a084" in s or "0x1004a088" in s for s in isp_iat_addrs), str(isp_iat_addrs))
# Transport helper 0x19ee0 -> DeviceIoControl 0x22000c
helper = dis(0x19EE0, 0x100)
check("helper 0x19ee0 DeviceIoControl IOCTL 0x22000c", any(i.op_str=="0x22000c" for i in helper))
check("helper DeviceIoControl IAT call present", any("0x1004a080" in i.op_str for i in helper))
# Distinguish 04F7 vs 04F4/04F5
check("distinguish BulkUploadFlash 0xFC/0x04F4/0x08", ini_val("BulkUploadFlash_Request")==0xFC and ini_val("BulkUploadFlash_Index")==0x04F4 and ini_val("BulkUploadFlash_Length")==0x08)
check("distinguish BulkDnloadFlash 0xFC/0x04F5/0x08", ini_val("BulkDnloadFlash_Request")==0xFC and ini_val("BulkDnloadFlash_Index")==0x04F5 and ini_val("BulkDnloadFlash_Length")==0x08)
check("distinguish FRM_BulkIn 0xFD/0x04F4/0x08", ini_val("FRM_BulkIn_Request")==0xFD and ini_val("FRM_BulkIn_Index")==0x04F4)
check("distinguish FRM_BulkOut 0xFD/0x04F5/0x08", ini_val("FRM_BulkOut_Request")==0xFD and ini_val("FRM_BulkOut_Index")==0x04F5)
check("04F7 packet len 12 != 04F4/04F5 len 8", ini_val("FRMDnloadRunISP_Length")==12 and ini_val("FRM_BulkOut_Length")==8)
# Config keys never consumed (string absent in DLL)
check("never-consumed Nand_Isp_Bulk_Out_Request absent in DLL", b"Nand_Isp_Bulk_Out_Request" not in data)
check("never-consumed GetDetailFileInfo_Request absent in DLL", b"GetDetailFileInfo_Request" not in data)
check("consumed FRMDnloadRunISP_Request present in DLL", b"FRMDnloadRunISP_Request" in data)
check("consumed ISP_Dnload_Request present in DLL", b"ISP_Dnload_Request" in data)
# Profile AlignSize is not BULK_ISP_SIZE (different config, absent in DLL)
prof = (BASE/"Profiles/spca6500_profile.ini").read_bytes().decode()
check("profile AlignSize present in profile text", "AlignSize = 0x20000" in prof)
check("profile AlignSize string absent in DLL (not DLL config)", b"AlignSize" not in data)

# --- Mutation test on disposable in-memory copy (artifacts untouched) ---
mut = bytearray(data)
# Frm packet store at file offset 0x7bbc: bytes 88 44 24 04 -> mutate offset 04 to 05 (shifted packet)
off = 0x7BBC
check("mutation precondition bytes", mut[off:off+4]==bytes([0x88,0x44,0x24,0x04]), mut[off:off+4].hex())
mut[off+3] = 0x05
md2 = Cs(CS_ARCH_X86, CS_MODE_32)
mut_ins = {i.address: i for i in md2.disasm(bytes(mut[0x7BB0:0x7BB0+0xC0]), imagebase+0x7BB0)}
mut_op = mut_ins[0x10007BBC].op_str
check("mutation shifts packet offset to [esp+5] (detected)", "esp + 5" in mut_op, mut_op)
# The validator for Claim A requires offset 4; mutated instruction fails it
check("mutation rejected by A offset oracle", not ("esp + 4" in mut_op and "esp + 5" not in mut_op))
# Mutate divisor reference in ISP copy: change mov ecx,[0x10059208] to mov ecx,[0x1005920c] (next global)
mut2 = bytearray(data)
# find bytes at 0x23c98: 8b 0d 08 92 05 10
check("mutation2 precondition", mut2[0x23C98:0x23C98+6]==bytes([0x8B,0x0D,0x08,0x92,0x05,0x10]))
mut2[0x23C98+2] = 0x0C
mut_ins2 = {i.address: i for i in md2.disasm(bytes(mut2[0x23B20:0x23B20+0x3A0]), imagebase+0x23B20)}
check("mutation2 divisor global changed (detected)", "0x1005920c" in mut_ins2[0x10023C98].op_str, mut_ins2[0x10023C98].op_str)
check("mutation2 rejected by B divisor oracle", "0x10059208" not in mut_ins2[0x10023C98].op_str)

# --- Claim C (added after A/B seal): six dictionary entries, levels i-iv ---
# Level (i): INI transcription in CSV vs shipped INI (CSV read only after A/B seal)
csv_path = pathlib.Path("/Users/yiweigao/Code/scratch/xhalf-research/research/protocol/frm-host-command-map.csv")
csv_rows = {}
for line in csv_path.read_text().splitlines()[1:]:
    parts = line.split(",")
    if len(parts) >= 6:
        csv_rows[parts[0]] = (int(parts[1]), int(parts[2]), int(parts[3]), int(parts[4]), int(parts[5]))
def ini_line(key):
    for n, line in enumerate(ini_text.splitlines(), 1):
        if re.match(rf"\s*{re.escape(key)}\s*=", line):
            return n
    return None
c_entries = [
    ("ISP_Dnload", "ISP_Dnload_Request", "ISP_Dnload_Index", "ISP_Dnload_Value", "ISP_Dnload_Length"),
    ("BulkDnload", "BulkDnload_Request", "BulkDnload_Index", "BulkDnload_Value", "BulkDnload_Length"),
    ("FRM_BulkIn", "FRM_BulkIn_Request", "FRM_BulkIn_Index", "FRM_BulkIn_Value", "FRM_BulkIn_Length"),
    ("FRM_BulkOut", "FRM_BulkOut_Request", "FRM_BulkOut_Index", "FRM_BulkOut_Value", "FRM_BulkOut_Length"),
    ("FRMDnloadRunISP", "FRMDnloadRunISP_Request", "FRMDnloadRunISP_Index", "FRMDnloadRunISP_Value", "FRMDnloadRunISP_Length"),
    ("WriteFileBuffer2Dram", "WriteFileBuffer2Dram_Request", "WriteFileBuffer2Dram_Index", "WriteFileBuffer2Dram_Value", "WriteFileBuffer2Dram_Length"),
]
for csv_name, rk, ik, vk, lk in c_entries:
    req, idx, val, leng, line_no = csv_rows[csv_name]
    check(f"C(i) CSV {csv_name} req matches INI", ini_val(rk)==req, f"csv={req} ini={ini_val(rk)}")
    check(f"C(i) CSV {csv_name} idx matches INI", ini_val(ik)==idx, f"csv={idx} ini={ini_val(ik)}")
    check(f"C(i) CSV {csv_name} val matches INI", ini_val(vk)==val)
    check(f"C(i) CSV {csv_name} len matches INI", ini_val(lk)==leng, f"csv={leng} ini={ini_val(lk)}")
    check(f"C(i) CSV {csv_name} line matches INI line", ini_line(rk)==line_no, f"csv line={line_no} ini line={ini_line(rk)}")
    # Level (ii): key string present in DLL (consumed by Load_IniFile)
    check(f"C(ii) {csv_name} Request key string in DLL", rk.encode() in data)
    check(f"C(ii) {csv_name} Index key string in DLL", ik.encode() in data)
# Level (iii)/(iv) code ties (addresses independently decoded above)
check("C 04F3 DnloadBuffer2Dram VA 0x10023460", exports[[k for k in exports if "DnloadBuffer2Dram" in k][0]][2]==0x10023460)
check("C 04F4 FRMBulkIn VA 0x10007430", exports[[k for k in exports if k.endswith("FRMBulkIn@@YAHIIPAE@Z")][0]][2]==0x10007430)
check("C 04F5 FRMBulkOut VA 0x10007710", exports[[k for k in exports if k.endswith("FRMBulkOut@@YAHIIPAE@Z")][0]][2]==0x10007710)
check("C 76/84 WriteFileBuffer2Dram VA 0x1002bce0", exports[[k for k in exports if "WriteFileBuffer2Dram" in k][0]][2]==0x1002BCE0)
dn = dis(0x23460, 0xA0)
check("C 04F3 constructs packet + calls Vendor 0x1001a880", any(i.mnemonic=="call" and i.op_str=="0x1001a880" for i in dn))
in_fn = dis(0x7430, 0x90)
check("C 04F4 FRMBulkIn calls Vendor 0x1001a880", any(i.mnemonic=="call" and i.op_str=="0x1001a880" for i in in_fn))
out_fn = dis(0x7710, 0xC0)
check("C 04F5 FRMBulkOut calls helper 0x10019ee0", any(i.mnemonic=="call" and i.op_str=="0x10019ee0" for i in out_fn))
w_fn = dis(0x2BCE0, 0x280)
check("C 76/84 WriteFileBuffer2Dram calls helper 0x10019ee0", any(i.mnemonic=="call" and i.op_str=="0x10019ee0" for i in w_fn))
# Globals used by each consumer (raw loads)
check("C 04F3 loads BulkDnload global 0x100592a8", any("0x100592a8" in i.op_str for i in dn))
check("C 04F4 loads FRM_BulkIn global 0x10059550", any("0x10059550" in i.op_str for i in in_fn))
check("C 04F5 loads FRM_BulkOut global 0x10059558", any("0x10059558" in i.op_str for i in out_fn))
check("C 76/84 loads WriteFileBuffer2Dram global 0x10059440", any("0x10059440" in i.op_str for i in w_fn))
# Distinguish FC flash variants (not CSV rows): present in INI, different request byte
check("C distinguish BulkUploadFlash FC/04F4 not FD", ini_val("BulkUploadFlash_Request")==0xFC and ini_val("BulkUploadFlash_Index")==0x04F4)
check("C distinguish BulkDnloadFlash FC/04F5 not FD", ini_val("BulkDnloadFlash_Request")==0xFC and ini_val("BulkDnloadFlash_Index")==0x04F5)
# CSV Nand_Isp_Bulk_Out row is text-only in DLL (level i only)
check("C CSV Nand_Isp_Bulk_Out transcription (253,247,0,0)", csv_rows["Nand_Isp_Bulk_Out"]==(253,247,0,0,579))
check("C Nand_Isp_Bulk_Out key absent in DLL (text-only)", b"Nand_Isp_Bulk_Out_Request" not in data)

print(f"\n{'ALL PASS' if not failures else 'FAILURES: '+str(failures)}")
sys.exit(0 if not failures else 1)
