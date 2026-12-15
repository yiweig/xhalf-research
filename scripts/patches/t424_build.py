#!/usr/bin/env python3
"""T-424 sweep build (Tier 1, git-ignored output). Assembles the in-payload
pattern sweep (t424_sweep.s, unmasked) with clang, packs REQ+patterns, writes
build/payloads/t424_*.bin (git-ignored). Deterministic; fails closed on drift."""
import sys, os, json, struct, hashlib, subprocess, tempfile
sys.path.insert(0, 'scripts/analysis')
def sha(b): return hashlib.sha256(b).hexdigest()
def fail(m): print(f"BUILD FAIL: {m}"); sys.exit(2)
LAYOUTB_VA=0x40E4EF10; SPAN=0x200; REQ_VA=0x40E4ECE0
CHUNK=0x200000
PEM=b"-----BEGIN PUBLIC KEY-----"
DER=bytes([0x30,0x82,0x01,0x22,0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01,0x05,0x00,0x03,0x82,0x01,0x0F,0x00])
B64=b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
tmpl=open(os.path.join(os.path.dirname(__file__),'t424_sweep.s')).read()
def clang_asm(txt):
    with tempfile.TemporaryDirectory() as td:
        sp=os.path.join(td,'a.s'); op=os.path.join(td,'a.o')
        open(sp,'w').write(txt)
        r=subprocess.run(['clang','-target','armv7-none-eabi','-mcpu=cortex-a7','-marm','-c',sp,'-o',op],capture_output=True,text=True)
        if r.returncode!=0: fail(r.stderr)
        d=open(op,'rb').read()
    e_shoff=struct.unpack_from('<I',d,0x20)[0]
    e_shentsize,e_shnum,e_shstrndx=struct.unpack_from('<HHH',d,0x2E)
    secs=[]
    for i in range(e_shnum):
        off=e_shoff+i*e_shentsize
        name,typ,flags,addr,offset,size=struct.unpack_from('<IIIIII',d,off)
        secs.append((name,typ,addr,offset,size))
    strsec=secs[e_shstrndx]
    def nm(n): return d[strsec[3]+n:].split(b'\0')[0].decode()
    text=None; syms={}
    for i in range(e_shnum):
        off=e_shoff+i*e_shentsize
        name,typ,flags,addr,offset,size=struct.unpack_from('<IIIIII',d,off)
        if nm(name)=='.text': text=d[offset:offset+size]
    for i in range(e_shnum):
        off=e_shoff+i*e_shentsize
        name,typ,flags,addr,offset,size,link,info,align,entsize=struct.unpack_from('<IIIIIIIIII',d,off)
        if nm(name)=='.symtab':
            strsec2=secs[link]
            for j in range(size//16):
                so=offset+j*16
                sname,sval,ssize,sinfo,sother,sshndx=struct.unpack_from('<IIIBBH',d,so)
                if sname: syms[d[strsec2[3]+sname:].split(b'\0')[0].decode()]=sval
    return text,syms
req_va=REQ_VA
txt=tmpl.replace('__REQ_VA__',hex(req_va))
code,syms=clang_asm(txt); code_len=len(code)
print(f"code {code_len}B")
if code_len > SPAN: fail(f"code {code_len}B exceeds {SPAN}B span")
os.makedirs('build/payloads',exist_ok=True)
open('build/payloads/t424_sweep_code.bin','wb').write(bytes(code))
def blob(base=0x78000000):
    b=bytearray(128)
    struct.pack_into('<I',b,0,0x31505753)
    struct.pack_into('<I',b,4,base)
    struct.pack_into('<I',b,8,CHUNK)
    b[40:40+len(PEM)]=PEM
    b[66:66+len(DER)]=DER
    b[90:90+len(B64)]=B64
    return bytes(b)
# Example: REQ blob for first window chunk [0x78000000, +2MiB) at REQ_VA (written separately from code)
req_blob=blob()
open('build/payloads/t424_example_req.bin','wb').write(req_blob)
manifest={"code_len":code_len,"code_sha":sha(bytes(code)),"code_end_off":syms.get('$d',code_len),
"req_va":hex(req_va),"req_len":len(req_blob),"req_sha":sha(req_blob),
"span":SPAN,"chunk":CHUNK,"patterns":{"pem_len":len(PEM),"der_len":len(DER),"b64_len":len(B64)},
"unmasked": True, "cpsr_ops": 0}
open('build/payloads/t424_manifest.json','w').write(json.dumps(manifest,indent=1))
print(f"code {code_len}B sha {sha(bytes(code))} req {req_va:#x} blob {len(req_blob)}B sha {sha(req_blob)}")
