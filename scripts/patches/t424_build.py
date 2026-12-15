#!/usr/bin/env python3
"""T-426 sweep build (Tier 1, git-ignored output). Assembles the fixed
in-payload pattern sweep (t424_sweep.s, unmasked, distinct E1/E2/E3)
with clang:
  code   0x40E4EF10 (OBJ1 middle, 456B, end-exclusive 0x40E4F0D8 <= 0x11E6)
  HDR+PEM 40B at 0x40E4EAC8 (OBJ0 middle front)
  DER    24B at 0x40E4ECA0 (OBJ0 middle back gap)
  B64    32B at 0x40E4EC70 (OUT spare +0x170)
  scratch (end/pat_base/pat_len/pat_idx) at OUT+0x160
Total REQ = 40+24+32 = 96B. Deterministic; fails closed on drift."""
import sys, os, json, struct, hashlib, subprocess, tempfile
sys.path.insert(0, 'scripts/analysis')
def sha(b): return hashlib.sha256(b).hexdigest()
def fail(m): print(f"BUILD FAIL: {m}"); sys.exit(2)
CODE_VA = 0x40E4EF10; CODE_MAX_END = 0x40E4F0E8  # window 0x11E6 end-exclusive
HDR_VA = 0x40E4EAC8; DER_VA = 0x40E4ECA0; B64_VA = 0x40E4EC70
CHUNK = 0x200000
PEM = b"-----BEGIN PUBLIC KEY-----"
DER = bytes([0x30,0x82,0x01,0x22,0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01,0x05,0x00,0x03,0x82,0x01,0x0F,0x00])
B64 = b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
tmpl = open(os.path.join(os.path.dirname(__file__),'t424_sweep.s')).read()
def clang_asm(txt):
    with tempfile.TemporaryDirectory() as td:
        sp = os.path.join(td,'a.s'); op = os.path.join(td,'a.o')
        open(sp,'w').write(txt)
        r = subprocess.run(['clang','-target','armv7-none-eabi','-mcpu=cortex-a7','-marm','-c',sp,'-o',op],capture_output=True,text=True)
        if r.returncode!=0: fail(r.stderr)
        d = open(op,'rb').read()
    e_shoff = struct.unpack_from('<I',d,0x20)[0]
    e_shentsize,e_shnum,e_shstrndx = struct.unpack_from('<HHH',d,0x2E)
    secs = []
    for i in range(e_shnum):
        off = e_shoff+i*e_shentsize
        name,typ,flags,addr,offset,size = struct.unpack_from('<IIIIII',d,off)
        secs.append((name,typ,addr,offset,size))
    strsec = secs[e_shstrndx]
    def nm(n): return d[strsec[3]+n:].split(b'\0')[0].decode()
    text = None
    for i in range(e_shnum):
        off = e_shoff+i*e_shentsize
        name,typ,flags,addr,offset,size = struct.unpack_from('<IIIIII',d,off)
        if nm(name)=='.text': text = d[offset:offset+size]
    if text is None: fail("no .text section")
    return text
txt = tmpl.replace('__HDR_VA__',hex(HDR_VA)).replace('__DER_VA__',hex(DER_VA)).replace('__B64_VA__',hex(B64_VA))
if '__HDR_VA__' in txt or '__DER_VA__' in txt or '__B64_VA__' in txt: fail("unsubstituted placeholder remains")
code = clang_asm(txt)
print(f"code {len(code)}B")
if len(code) > 472: fail(f"code {len(code)}B exceeds 472B writer-safe budget (0xEF10 + 472 = 0x11E6)")
if CODE_VA + len(code) > CODE_MAX_END: fail(f"code end {hex(CODE_VA+len(code))} exceeds 0x11E6 span")
if len(code) % 4: fail("code not word-aligned")
# writer-safe containment (T-425 ownership map, window offsets)
def in_obj0_mid(va, n): return 0x40E4EAC8 <= va and va+n <= 0x40E4ECB8
def in_obj1_mid(va, n): return 0x40E4EEF8 <= va and va+n <= 0x40E4F0E8
if not in_obj1_mid(CODE_VA, len(code)): fail("code outside OBJ1 middle writer-safe span")
if not in_obj0_mid(HDR_VA, 40): fail("HDR outside OBJ0 middle")
if not in_obj0_mid(DER_VA, 24): fail("DER outside OBJ0 middle")
if not in_obj0_mid(B64_VA, 32): fail("B64 outside OBJ0 middle")
hdr_blob = bytearray(40)
struct.pack_into('<I',hdr_blob,0,0x31505753)
struct.pack_into('<I',hdr_blob,4,0x78000000)
struct.pack_into('<I',hdr_blob,8,CHUNK)
hdr_blob[12:12+len(PEM)] = PEM
os.makedirs('build/payloads',exist_ok=True)
open('build/payloads/t424_sweep_code.bin','wb').write(code)
open('build/payloads/t424_example_hdr.bin','wb').write(bytes(hdr_blob))
open('build/payloads/t424_example_der.bin','wb').write(DER)
open('build/payloads/t424_example_b64.bin','wb').write(B64)
manifest = {"code_len": len(code), "code_sha": sha(code), "code_end_off": len(code),
 "code_va": hex(CODE_VA), "code_end_va": hex(CODE_VA+len(code)), "code_max_end_va": hex(CODE_MAX_END),
 "hdr_va": hex(HDR_VA), "hdr_len": 40, "hdr_sha": sha(bytes(hdr_blob)),
 "der_va": hex(DER_VA), "der_len": 24, "der_sha": sha(DER),
 "b64_va": hex(B64_VA), "b64_len": 32, "b64_sha": sha(B64),
 "req_total_len": 96, "chunk": CHUNK, "patterns": {"pem_len": len(PEM), "der_len": len(DER), "b64_len": len(B64)},
 "unmasked": True, "cpsr_ops": 0,
 "refusals": {"E1":"REQ magic","E2":"chunk len","E3":"descriptor"},
 "span": 496, "writer_safe": {"code":"OBJ1 middle [0xFF6,0x11E6)","req":"OBJ0 middle [0xBC6,0xDB6)"}}
open('build/payloads/t424_manifest.json','w').write(json.dumps(manifest,indent=1))
print(f"code {len(code)}B sha {sha(code)} HDR {HDR_VA:#x} DER {DER_VA:#x} B64 {B64_VA:#x}")
