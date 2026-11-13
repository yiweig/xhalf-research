#!/usr/bin/env python3
"""T-057 blind audit: hash/size/slice verification (read-only)."""
import hashlib, pathlib, sys
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for chunk in iter(lambda: f.read(1<<20), b''):
            h.update(chunk)
    return h.hexdigest()
cases=[
    ("firmware/original/2.00/FPUPDATE.DAT","3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",165795434),
    ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin","4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",666112),
    ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin","80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",14910464),
]
ok=True
for path, exp, sz in cases:
    p=pathlib.Path(path)
    got=sha(path)
    actual_sz=p.stat().st_size
    match = (got==exp and actual_sz==sz)
    print(f"{'PASS' if match else 'FAIL'} {path} size {actual_sz} exp {sz} sha {got[:16]}... exp {exp[:16]}...")
    ok = ok and match
# Slice equality: extracted vs FPUPDATE slices
fp = pathlib.Path("firmware/original/2.00/FPUPDATE.DAT").read_bytes()
up = pathlib.Path("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin").read_bytes()
mn = pathlib.Path("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin").read_bytes()
print(f"{'PASS' if fp[0x200:0xA2C00]==up else 'FAIL'} updater slice [0x200,0xA2C00) equals extracted ({len(up)})")
print(f"{'PASS' if fp[0x8FE3D20:0x9E1C120]==mn else 'FAIL'} main slice [0x8FE3D20,0x9E1C120) equals extracted ({len(mn)})")
# Negative control: shifted slice must fail
print(f"{'PASS' if fp[0x201:0xA2C01]!=up else 'FAIL'} shifted updater slice correctly mismatches (negative control)")
print(f"{'PASS' if fp[0x8FE3D21:0x9E1C121]!=mn else 'FAIL'} shifted main slice correctly mismatches (negative control)")
sys.exit(0 if ok else 1)
