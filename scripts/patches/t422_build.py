#!/usr/bin/env python3
"""T-422 payload build (Tier 1, git-ignored output). Assembles the unmasked
T-367 read vehicle (t422_read.s: t367_read.s WITHOUT mrs/cpsid/msr CPSR) with
clang, pins the table VA, and writes build/payloads/t422_*.bin (git-ignored).
Deterministic; fails closed on drift. No camera, no USB."""
import sys, os, json, struct, hashlib, subprocess, tempfile
sys.path.insert(0, 'scripts/analysis')
def sha(b): return hashlib.sha256(b).hexdigest()
def fail(m): print(f"BUILD FAIL: {m}"); sys.exit(2)
LAYOUTB_VA=0x40E4EF10; SPAN=0x1B0
tmpl=open(os.path.join(os.path.dirname(__file__),'t422_read.s')).read()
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
for it in range(3):
    table_va=LAYOUTB_VA+1000+it*4 if it==0 else LAYOUTB_VA+code_len
    txt=tmpl.replace('__TABLE_VA__',hex(table_va))
    code,syms=clang_asm(txt); code_len=len(code)
    if it>=1 and table_va==LAYOUTB_VA+code_len: break
os.makedirs('build/payloads',exist_ok=True)
open('build/payloads/t422_read_code.bin','wb').write(bytes(code))
def table_bytes(entries):
    total=sum(l for _,l,_ in entries)
    hdr=struct.pack('<3I',0x52475431,len(entries),total)
    body=b''.join(struct.pack('<3I',b,l,d) for b,l,d in entries)
    return hdr+body+struct.pack('<3I',0,0,0)
# Example round: six-address go/no-go reads (payload entry for GONOGO/DOUBLEREAD)
# (Lens 4B; descriptors from held L1: 0x40E15406 x4, 0x5FC15406 x2 - pinned here, re-proven by gates via held map)
ent=[(0x40E48C2C,4,0x40E15406),(0x40E48C30,4,0x40E15406),(0x40E48D20,4,0x40E15406),
     (0x40E48D58,1,0x40E15406),(0x5FC04000,4,0x5FC15406),(0x5FC041B0,4,0x5FC15406)]
tb=table_bytes(ent); img=bytes(code)+tb
img+=b'\x00'*((-len(img))%16)
if len(img)>SPAN: fail(f"example image {len(img)}>{SPAN}")
open('build/payloads/t422_example_gonogo.bin','wb').write(img)
manifest={"code_len":code_len,"code_sha":sha(bytes(code)),"code_end_off":syms.get('$d',code_len),
"table_va":hex(table_va),"example_len":len(img),"example_sha":sha(img),"max_entries_driver":8,"max_table_bytes":108,
"unmasked": True, "cpsr_ops": 0}
open('build/payloads/t422_manifest.json','w').write(json.dumps(manifest,indent=1))
print(f"code {code_len}B sha {sha(bytes(code))} table {table_va:#x} example {len(img)}B sha {sha(img)}")
