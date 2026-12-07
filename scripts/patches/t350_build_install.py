#!/usr/bin/env python3
import sys, os, json, struct, hashlib, subprocess, tempfile
sys.path.insert(0,'scripts/analysis')
def sha(b): return hashlib.sha256(b).hexdigest()
def fail(m): print(f"INSTALL BUILD FAIL: {m}"); sys.exit(2)
man=json.loads(open('build/payloads/t350_manifest.json').read())
BUF_VA=int(man['buf_va'],16); LAYOUTB_VA=0x40E4EF10; SPAN=0x1B0
SINKS=[(0,0x4043B580),(1,0x40508FB0),(2,0x405621D4),(3,0x404341C4),(4,0x404336D0),(5,0x40433E98),
(6,0x40433EE4),(7,0x4043BA24),(8,0x4042D784),(9,0x40232030),(10,0x4044ADB0),(11,0x401FF348),
(12,0x402294D4),(13,0x404323A4)]
asm_template=open(os.path.join(os.path.dirname(__file__),'t350_install.s')).read()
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
    text=None
    for i in range(e_shnum):
        off=e_shoff+i*e_shentsize
        name,typ,flags,addr,offset,size=struct.unpack_from('<IIIIII',d,off)
        if nm(name)=='.text': text=d[offset:offset+size]
    # parse symtab for $d
    syms={}
    for i in range(e_shnum):
        off=e_shoff+i*e_shentsize
        name,typ,flags,addr,offset,size,link,info,align,entsize=struct.unpack_from('<IIIIIIIIII',d,off)
        if nm(name)=='.symtab':
            strsec2=secs[link]
            for j in range(size//16):
                so=offset+j*16
                sname,sval,ssize,sinfo,sother,sshndx=struct.unpack_from('<IIIBBH',d,so)
                if sname: syms[d[strsec2[3]+sname:].split(b'\0')[0].decode()]=sval
    return text, syms
# two-pass: placeholder TABLE/DATA, measure, then final
for it in range(3):
    table_va=LAYOUTB_VA+1000+it*4 if it==0 else LAYOUTB_VA+code_len
    data_va=table_va+len(SINKS)*4
    txt=asm_template.replace('__BUF_VA__',hex(BUF_VA)).replace('__TABLE_VA__',hex(table_va)).replace('__DATA_VA__',hex(data_va))
    code,syms=clang_asm(txt); code_len=len(code)
    # check literals in code contain table/data placeholders? clang pool contains them; size stable after pass1
    print(f"pass {it}: code {code_len}B table {table_va:#x} data {data_va:#x}")
    if it>=1 and table_va==LAYOUTB_VA+code_len: break
else: fail("two-pass did not converge")
img=bytearray(code)
for sid,va in SINKS: img+=struct.pack('<I',va)
img+=struct.pack('<3I',0,0,0)  # save_r0, save_r1, save_cpsr
if len(img)>SPAN: fail(f"install image {len(img)}>{SPAN}")
open('build/payloads/t350_install.bin','wb').write(bytes(img))
man['install_va']=hex(LAYOUTB_VA); man['install_len']=len(img); man['install_sha']=sha(bytes(img))
man['install_code_end_off']=syms.get('$d',code_len); man['install_table_va']=hex(table_va); man['install_data_va']=hex(data_va); man['install_code_len']=code_len
open('build/payloads/t350_manifest.json','w').write(json.dumps(man,indent=1))
print(f"install {len(img)}B sha {sha(bytes(img))} table {table_va:#x} data {data_va:#x}")
