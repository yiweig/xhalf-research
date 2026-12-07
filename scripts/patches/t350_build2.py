#!/usr/bin/env python3
"""T-350 builder (final): trampoline (split handler) + install payload.
Deterministic; exit 2 on pin mismatch. Writes build/payloads/* + manifest.
"""
import sys, os, json, struct, hashlib, subprocess, tempfile
sys.path.insert(0, 'scripts/analysis')
import xhalf
APP_SHA="80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
TOOL_SHA="5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
L1_SHA="a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"
REC_BASE=0x40E4DF02; PLACE_OFF=0x9FE; PLACE_VA=REC_BASE+PLACE_OFF; PLACE_SPAN=0x1B0
OUT_OFF=0xBFE; OUT_VA=REC_BASE+OUT_OFF; OUT_SPAN=0x1A0
LAYOUTB_OFF=0x100E; LAYOUTB_VA=REC_BASE+LAYOUTB_OFF; LAYOUTB_SPAN=0x1B0
SLOT_VA=0x40E0F51C; ZP_HOOK_VA=0x40E4F14C; ZP_WORKER=0x4005B8C4
SENTINEL=0xA5C3C3A5; CAP=12; REC_LEN=24; HDR_LEN=16; MAGIC=0x474F4C53
SINKS=[(0,0x4043B580,"ViewOsdSubDrawFilmSimulatio"),(1,0x40508FB0,"PlaybackOsdMainDrawIconFilmFilterType"),
(2,0x405621D4,"FUN_405621D4"),(3,0x404341C4,"ViewOsdMainDrawFilmCameraModeMain"),
(4,0x404336D0,"ViewOsdMainDrawFilmCameraModeCaptureNum"),(5,0x40433E98,"FUN_40433E98_FILMMODE_charge"),
(6,0x40433EE4,"FUN_40433EE4_FILMMODE"),(7,0x4043BA24,"FUN_4043BA24_FILMMODE_alt"),
(8,0x4042D784,"ViewOsdMainDrawIcon2in1Mode"),(9,0x40232030,"View_Tup_Config"),
(10,0x4044ADB0,"ViewClearMainOSD"),(11,0x401FF348,"FUN_401FF348_generic_shim"),
(12,0x402294D4,"FUN_402294D4_FSIP_preview"),(13,0x404323A4,"GetFilmImgRes_PATORONE")]
GENERIC_ID=11
def sha(b): return hashlib.sha256(b).hexdigest()
def fail(m): print(f"BUILD FAIL: {m}"); sys.exit(2)
s=xhalf.load_slice('app')
assert s.sha256==APP_SHA
assert sha(open('tools/h12/sidc-payload.py','rb').read())==TOOL_SHA
assert sha(open('research/captures/l1-map-complete.json','rb').read())==L1_SHA
m=json.loads(open('research/captures/l1-map-complete.json').read())
for i in range(0x400,0x40F):
    v=m[hex(i)]
    if (v&0xFFFFF)!=0x15406 or (v>>20)!=i: fail(f"L1 {hex(i)}")
def w(va): return s.read_u32(s.va_to_off(va))
idx=xhalf.FunctionIndex()
refs=s.literal_refs(0x40B957C0)
sites=[idx.by_addr(h['va'])['va'] for h in refs]
if sites!=[0x4043B580]: fail(f"FSIM consumers {sites}")
blob=s.read(0,s.size)
raw=[0x40000000+off for off in range(0,len(blob)-3,4) if struct.unpack_from('<I',blob,off)[0]==0x40B957C0]
if raw!=[0x4043B6DC]: fail(f"raw {raw}")
def is_pcrel(word):
    if ((word>>28)&0xF)!=0xF and ((word>>25)&7)==5: return True
    if ((word>>26)&3)==1 and ((word>>16)&0xF)==0xF and ((word>>20)&1): return True
    if ((word>>26)&3)==0 and ((word>>25)&1)==1 and ((word>>16)&0xF)==0xF and ((word>>20)&1)==0: return True
    return False
first={}
for sid,va,name in SINKS:
    fw=w(va); first[va]=fw
    if is_pcrel(fw): fail(f"sink {va:#x} pcrel {fw:08X}")
def enc_b(src,dst):
    off=dst-(src+8)
    if off&3: fail("B align")
    return 0xEA000000|((off>>2)&0xFFFFFF)
STUB_LEN=16; HANDLER_VA=PLACE_VA+STUB_LEN*len(SINKS)

HANDLER_ASM=open(os.path.join(os.path.dirname(__file__),'t350_handler.s')).read() if os.path.exists(os.path.join(os.path.dirname(__file__),'t350_handler.s')) else None
if HANDLER_ASM is None: fail("handler asm missing (write t350_handler.s first)")

def clang_assemble(asm_text):
    with tempfile.TemporaryDirectory() as td:
        sp=os.path.join(td,'a.s'); op=os.path.join(td,'a.o')
        open(sp,'w').write(asm_text)
        r=subprocess.run(['clang','-target','armv7-none-eabi','-mcpu=cortex-a7','-marm','-c',sp,'-o',op],capture_output=True,text=True)
        if r.returncode!=0: fail(f"clang {r.stderr}")
        d=open(op,'rb').read()
    assert d[:4]==b'\x7fELF'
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

handler_bytes,syms=clang_assemble(HANDLER_ASM)
SPLIT1=syms['log_label']; DONE=syms['done_label']
SPLIT2=SPLIT1+56  # chunk2 = 56B code + inserted B (4B) = 60B in placement
# chunks in contiguous handler layout: C1 [0,SPLIT1), C2 [SPLIT1,SPLIT2), C3 [SPLIT2,end)
C1=bytearray(handler_bytes[:SPLIT1]); C2=bytearray(handler_bytes[SPLIT1:SPLIT2]); C3=bytearray(handler_bytes[SPLIT2:])
PART1_LEN=len(C1)+len(C2)+4  # C1+C2+B in placement
PART2_LEN=len(C3)
placement_len=STUB_LEN*len(SINKS)+PART1_LEN
if placement_len>PLACE_SPAN: fail(f"placement {placement_len}>{PLACE_SPAN}")
PART2_VA=OUT_VA; BUF_VA=OUT_VA+PART2_LEN
if BUF_VA+HDR_LEN+CAP*REC_LEN>OUT_VA+OUT_SPAN: fail("output overflow")
def map_tgt(tgt):
    # contiguous handler VA -> final VA
    if tgt < HANDLER_VA+SPLIT1: return tgt
    if tgt < HANDLER_VA+SPLIT2: return tgt  # C2 stays contiguous in placement
    return PART2_VA + (tgt-(HANDLER_VA+SPLIT2))
def patch_words(words, base_va):
    for i,wd in enumerate(words):
        va=base_va+4*i; cond=wd>>28
        if cond!=0xF and ((wd>>25)&7)==5:
            imm=wd&0xFFFFFF
            if imm&0x800000: imm-=0x1000000
            tgt=va+8+(imm<<2)
            if base_va==PART2_VA:
                ctgt=HANDLER_VA+SPLIT2+(tgt-PART2_VA)
                if ctgt < HANDLER_VA+SPLIT2: fail(f"C3->C1/C2 branch {va:#x}->{tgt:#x}")
                ntgt=tgt
            else:
                ntgt=map_tgt(tgt)
            if ntgt!=tgt:
                words[i]=(wd&0xFF000000)|(((ntgt-(va+8))>>2)&0xFFFFFF)
        # LDR literal cross-chunk pool patch (C1/C2 -> pool in C3)
        if base_va!=PART2_VA and cond!=0xF and ((wd>>26)&3)==1 and ((wd>>25)&1)==0 and ((wd>>24)&1)==1 and ((wd>>20)&1)==1 and ((wd>>16)&0xF)==0xF:
            imm=wd&0xFFF; tgt=va+8+(imm if ((wd>>23)&1) else -imm)
            if tgt>=HANDLER_VA+SPLIT2:
                ntgt=PART2_VA+(tgt-(HANDLER_VA+SPLIT2))
                noff=ntgt-(va+8)
                if not (0<=noff<=0xFFF): fail(f"LDR lit cross-chunk offset {noff:#x} at {va:#x}")
                words[i]=(wd&0xFFFFF000)|noff
    return words
c1w=patch_words(list(struct.unpack(f'<{len(C1)//4}I',bytes(C1))), HANDLER_VA)
c2w=patch_words(list(struct.unpack(f'<{len(C2)//4}I',bytes(C2))), HANDLER_VA+len(C1))
c3w=patch_words(list(struct.unpack(f'<{len(C3)//4}I',bytes(C3))), PART2_VA)
if c3w.count(0x40E4EB04)!=1: fail(f"BUF lit {c3w.count(0x40E4EB04)}")
c3w=[BUF_VA+4 if x==0x40E4EB04 else x for x in c3w]
# inserted B at end of C2 (in placement) -> C3 start
c2_end_va=HANDLER_VA+len(C1)+len(C2)
inserted_b=enc_b(c2_end_va, PART2_VA)
part1=bytearray(struct.pack(f'<{len(c1w)}I',*c1w)+struct.pack(f'<{len(c2w)}I',*c2w)+struct.pack('<I',inserted_b))
part2=bytearray(struct.pack(f'<{len(c3w)}I',*c3w))
stub_bytes=bytearray(); patch={}
for sid,va,name in SINKS:
    stub_va=PLACE_VA+sid*STUB_LEN
    stub_bytes+=struct.pack('<4I',0xE3A0C000|sid,enc_b(stub_va+4,HANDLER_VA),first[va],enc_b(stub_va+12,va+4))
    patch[va]=enc_b(va,stub_va)
placement=bytes(stub_bytes)+bytes(part1)
buf=bytearray(struct.pack('<4I',MAGIC,0,CAP,0))
for i in range(CAP): buf+=struct.pack('<6I',*([SENTINEL]*6))
output_img=bytes(part2)+bytes(buf)
assert len(output_img)<=OUT_SPAN
os.makedirs('build/payloads',exist_ok=True)
open('build/payloads/t350_trampoline_placement.bin','wb').write(placement)
open('build/payloads/t350_trampoline_output.bin','wb').write(output_img)
open('build/payloads/t350_buffer_prestate.bin','wb').write(bytes(buf))
manifest={"sinks":[{"id":sid,"va":hex(va),"name":name,"first_word":hex(first[va]),"patch_word":hex(patch[va]),"stub_va":hex(PLACE_VA+sid*STUB_LEN)} for sid,va,name in SINKS],
"placement_va":hex(PLACE_VA),"placement_len":len(placement),"placement_sha":sha(placement),
"output_va":hex(OUT_VA),"output_len":len(output_img),"output_sha":sha(output_img),
"part2_len":PART2_LEN,"part1_len":PART1_LEN,"buf_va":hex(BUF_VA),"cap":CAP,"rec_len":REC_LEN,
"handler_va":hex(HANDLER_VA),"part2_va":hex(PART2_VA),"handler_code_end_off":syms.get("$d", len(handler_bytes)),"handler_total_len":len(handler_bytes)}
open('build/payloads/t350_manifest.json','w').write(json.dumps(manifest,indent=1))
print(f"placement {len(placement)} sha {sha(placement)}")
print(f"output {len(output_img)} sha {sha(output_img)} BUF {BUF_VA:#x} part1 {PART1_LEN} part2 {PART2_LEN}")
print("trampoline built; now build install via t350_build_install.py")
