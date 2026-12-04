"""T-304 blind audit helpers (read-only). Own code; imports nothing from the repo."""
import hashlib, struct, sys
ROOT = "/Users/yiweigao/Code/scratch/xhalf-research/"
UPD = ROOT + "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP = ROOT + "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
CONT = {
 "1.01": ("a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d", 162254474),
 "1.20": ("a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9", 163727242),
 "1.30": ("72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b", 163630698),
 "2.00": ("3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68", 165795434),
}
def load(path, sha, size=None):
    with open(path, "rb") as f:
        b = f.read()
    h = hashlib.sha256(b).hexdigest()
    if h != sha or (size is not None and len(b) != size):
        sys.exit(f"FAIL-CLOSED hash/size mismatch {path} {h} {len(b)}")
    return b
def cont(ver):
    sha, sz = CONT[ver]
    return load(ROOT + f"firmware/original/{ver}/FPUPDATE.DAT", sha, sz)
def w32(b, o): return struct.unpack_from("<I", b, o)[0]
