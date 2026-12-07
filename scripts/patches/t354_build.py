#!/usr/bin/env python3
"""T-354 redesign builder: 10-sink trampoline (single-span handler, masked
bounded claim) + three staged install payloads. Deterministic, fail-closed."""
import sys, os, json, struct, hashlib, subprocess, tempfile
sys.path.insert(0, 'scripts/analysis')
import xhalf
APP_SHA="80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
TOOL_SHA="5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
REC_BASE=0x40E4DF02; PLACE_OFF=0x9FE; PLACE_VA=REC_BASE+PLACE_OFF; PLACE_SPAN=0x1B0
OUT_OFF=0xBFE; OUT_VA=REC_BASE+OUT_OFF; OUT_SPAN=0x1A0
LAYOUTB_VA=0x40E4EF10; SPAN=0x1B0
SENTINEL=0xA5C3C3A5; CAP=12; REC_LEN=24; HDR_LEN=16; MAGIC=0x474F4C53
SINKS=[(0,0x4043B580,"ViewOsdSubDrawFilmSimulatio"),(1,0x40508FB0,"PlaybackOsdMainDrawIconFilmFilterType"),
(2,0x405621D4,"FUN_405621D4"),(3,0x404341C4,"ViewOsdMainDrawFilmCameraModeMain"),
(4,0x404336D0,"ViewOsdMainDrawFilmCameraModeCaptureNum"),(5,0x40433E98,"FUN_40433E98_FILMMODE_charge"),
(6,0x40433EE4,"FUN_40433EE4_FILMMODE"),(7,0x4043BA24,"FUN_4043BA24_FILMMODE_alt"),
(8,0x402294D4,"FUN_402294D4_FSIP_preview"),(9,0x404323A4,"GetFilmImgRes_PATORONE")]
def sha(b): return hashlib.sha256(b).hexdigest()
def fail(m): print(f"BUILD FAIL: {m}"); sys.exit(2)
s=xhalf.load_slice('app'); assert s.sha256==APP_SHA
assert sha(open('tools/h12/sidc-payload.py','rb').read())==TOOL_SHA
def w(va): return s.read_u32(s.va_to_off(va))
def enc_b(src,dst):
    off=dst-(src+8)
    if off&3: fail("B align")
    return 0xEA000000|((off>>2)&0xFFFFFF)
def is_pcrel(word):
    if ((word>>28)&0xF)!=0xF and ((word>>25)&7)==5: return True
    if ((word>>26)&3)==1 and ((word>>16)&0xF)==0xF and ((word>>20)&1): return True
    if ((word>>26)&3)==0 and ((word>>25)&1)==1 and ((word>>16)&0xF)==0xF and ((word>>20)&1)==0: return True
    return False
first={}
for sid,va,name in SINKS:
    fw=w(va); first[va]=fw
    if is_pcrel(fw): fail(f"sink {va:#x} pcrel first word")
STUB_LEN=16; HANDLER_VA=PLACE_VA+STUB_LEN*len(SINKS)

def clang_asm(txt):
    with tempfile.TemporaryDirectory() as td:
        sp=os.path.join(td,'a.s'); op=os.path.join(td,'a.o')
        open(sp,'w').write(txt)
        r=subprocess.run(['clang','-target','armv7-none-eabi','-mcpu=cortex-a7','-marm','-c',sp,'-o',op],capture_output=True,text=True)
        if r.returncode!=0: fail(f"clang {r.stderr}")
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

handler_tmpl=open(os.path.join(os.path.dirname(__file__),'t354_handler.s')).read()
# two-pass BUF literal (BUF = OUT_VA + handler_len)
for it in range(2):
    buf_va=OUT_VA
    txt=handler_tmpl.replace('0x40E4EB04', hex(buf_va+4))
    handler_bytes,syms=clang_asm(txt); handler_len=len(handler_bytes)
    if it>=1: break  # BUF is fixed OUT_VA; size is literal-independent
else: fail("handler two-pass")
if any(w in handler_bytes for w in []): pass
# boundedness pre-check: no LDREX/STREX words, no backward branches in handler code
hw=list(struct.unpack(f'<{len(handler_bytes)//4}I',handler_bytes))
code_end=syms.get('$d',len(handler_bytes))
for i,wd in enumerate(hw[:code_end//4]):
    if (wd&0x0FF000F0) in (0x01900090,0x01800090): fail(f"LDREX/STREX in handler at {i}")
    va=i*4
    if ((wd>>28)&0xF)!=0xF and ((wd>>25)&7)==5:
        imm=wd&0xFFFFFF
        if imm&0x800000: imm-=0x1000000
        if va+8+(imm<<2) < va: fail(f"backward branch in handler at {i}")
BUF_VA=OUT_VA
if BUF_VA+HDR_LEN+CAP*REC_LEN>OUT_VA+OUT_SPAN: fail("output overflow")
placement_len=STUB_LEN*len(SINKS)+handler_len
if placement_len>PLACE_SPAN: fail(f"placement {placement_len}>{PLACE_SPAN}")
stub_bytes=bytearray(); patch={}
for sid,va,name in SINKS:
    stub_va=PLACE_VA+sid*STUB_LEN
    stub_bytes+=struct.pack('<4I',0xE3A0C000|sid,enc_b(stub_va+4,HANDLER_VA),first[va],enc_b(stub_va+12,va+4))
    patch[va]=enc_b(va,stub_va)
placement=bytes(stub_bytes)+bytes(handler_bytes)
buf=bytearray(struct.pack('<4I',MAGIC,0,CAP,0))
for i in range(CAP): buf+=struct.pack('<6I',*([SENTINEL]*6))
output_img=bytes(buf) if False else None
# output image = buffer only (handler is in placement now); host writes output span image = buffer prestate
output_img=bytes(buf)
assert len(output_img)<=OUT_SPAN
os.makedirs('build/payloads',exist_ok=True)
open('build/payloads/t354_trampoline_placement.bin','wb').write(placement)
open('build/payloads/t354_buffer_prestate.bin','wb').write(bytes(buf))

install_tmpl=open(os.path.join(os.path.dirname(__file__),'t354_install.s')).read()
_RL = os.path.join(os.path.dirname(os.path.abspath(__file__)), 't354_report_loop.s')
report_loop=open(_RL).read() if os.path.exists(_RL) else None
assert report_loop, "report loop template missing (scripts/patches/t354_report_loop.s -- T-355 reproducibility fix: the template is versioned in the repo, not /tmp)"
def build_install(stage, patch_count):
    global_code=None
    for it in range(3):
        table_va=LAYOUTB_VA+1000+it*4 if it==0 else LAYOUTB_VA+code_len
        data_va=table_va+len(SINKS)*4
        txt=install_tmpl.replace('__BUF_VA__',hex(BUF_VA)).replace('__TABLE_VA__',hex(table_va)).replace('__DATA_VA__',hex(data_va))
        txt=txt.replace('__PATCH_COUNT__',str(patch_count))
        txt=txt.replace('__REPORT_LOOP__', (report_loop.replace('__TABLE_VA__',hex(table_va)).replace('__BUF_VA__',hex(BUF_VA))) if stage==1 else '')
        txt=txt.replace('__AFTER_VERIFY__', 'rloop' if stage==1 else 'patch_phase')
        code,syms2=clang_asm(txt); code_len=len(code)
        if it>=1 and table_va==LAYOUTB_VA+code_len: break
    img=bytearray(code)
    for sid,va,name in SINKS: img+=struct.pack('<I',va)
    img+=struct.pack('<3I',0,0,0)
    if len(img)>SPAN: fail(f"install stage{stage} {len(img)}>{SPAN}")
    open(f'build/payloads/t354_install_stage{stage}.bin','wb').write(bytes(img))
    return bytes(img), code_len, table_va, data_va, syms2.get('$d',code_len)
inst={}
for stage,pc in [(1,0),(2,1),(3,10)]:
    b,cl,tv,dv,ce=build_install(stage,pc); inst[stage]=(b,cl,tv,dv,ce)
manifest={"sinks":[{"id":sid,"va":hex(va),"name":name,"first_word":hex(first[va]),"patch_word":hex(patch[va]),"stub_va":hex(PLACE_VA+sid*STUB_LEN)} for sid,va,name in SINKS],
"placement_va":hex(PLACE_VA),"placement_len":len(placement),"placement_sha":sha(placement),
"output_va":hex(OUT_VA),"output_len":len(output_img),"output_sha":sha(output_img),
"buf_va":hex(BUF_VA),"cap":CAP,"rec_len":REC_LEN,"handler_va":hex(HANDLER_VA),"handler_len":handler_len,"handler_code_end_off":code_end,
"stages":{str(st):{"len":len(inst[st][0]),"sha":sha(inst[st][0]),"code_len":inst[st][1],"table_va":hex(inst[st][2]),"data_va":hex(inst[st][3]),"code_end_off":inst[st][4],"patch_count":pc} for st,pc in [(1,0),(2,1),(3,10)]}}
open('build/payloads/t354_manifest.json','w').write(json.dumps(manifest,indent=1))
print(f"placement {len(placement)} sha {sha(placement)} handler {handler_len}B BUF {BUF_VA:#x}")
for st in (1,2,3): print(f"stage{st} install {len(inst[st][0])}B sha {sha(inst[st][0])}")
