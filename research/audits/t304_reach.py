"""T-304: over-approximate reachability from a root in the UPD slice + crypto-indicator scan. Read-only.
Reach: walk A32 code from root; follow fall-through, B/Bcc, BL/BLX(imm), jump tables, and treat EVERY
literal/movw-movt/adr value that lands in [TEXT_LO, TEXT_HI) and decodes as an instruction as an extra root
(over-approximation of indirect calls through registers/function-pointer tables loaded in reached code).
Blind spots: pointers computed arithmetically, pointers stored by code NOT reached, data tables in .data
read via base+offset, Thumb code (none assumed), code outside the slice (boot ROM, other stages).
Usage: python3 t304_reach.py <root_hex> [--crypto]"""
import sys, re, struct
sys.path.insert(0, "/Users/yiweigao/Code/scratch/xhalf-research/research/audits")
from t304_xref import get, BASE
from t304_cfg import walk
TEXT_LO, TEXT_HI = 0x40000000, 0x4008b000
CRYPTO_WORDS = {
 0x67452301: "MD5/SHA1 H0", 0xefcdab89: "MD5/SHA1 H1", 0xc3d2e1f0: "SHA1 H4", 0x5a827999: "SHA1 K0",
 0x6ed9eba1: "SHA1 K1", 0x8f1bbcdc: "SHA1 K2", 0xca62c1d6: "SHA1 K3", 0x6a09e667: "SHA256 H0",
 0xbb67ae85: "SHA256 H1", 0x428a2f98: "SHA256 K0", 0x71374491: "SHA256 K1", 0xd76aa478: "MD5 T1",
 0xe8c7b756: "MD5 T2", 0xedb88320: "CRC32 reflected poly", 0x04c11db7: "CRC32 poly", 0xc1059ed8: "SHA224 H0",
 0xcbbb9d5d: "SHA384 H0 hi", 0x8c3d37c8: "SM3?", 0x7380166f: "SM3 IV0", 0x9e3779b9: "TEA delta",
 0x61707865: "ChaCha 'expa'", 0x10001: "RSA e=65537 (weak indicator)",
}
CRYPTO_BYTES = {b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5": "AES S-box", b"\x52\x09\x6a\xd5\x30\x36\xa5\x38": "AES inv S-box",
 b"\x00\x00\x00\x00\x77\x07\x30\x96": "CRC32 table", b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01": "DER SHA256 prefix",
 b"\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a": "DER SHA1 prefix"}
CRYPTO_STR = re.compile(rb"(?i)(sha-?1|sha-?2|sha256|md5|rsa|ecdsa|hmac|signat|verify sig|public key|pubkey|digest|aes|cipher|decrypt|encrypt|x509|certif)")
def reach(b, ins, R, root):
    vals = {}
    for a, k, v in R:
        if k[0] in "lam": vals.setdefault(a, []).append(v)
    seen, todo, roots = set(), [root], set()
    while todo:
        r = todo.pop()
        if r in roots: continue
        roots.add(r)
        s, calls, exits = walk(b, ins, TEXT_LO, TEXT_HI, r, avoid=seen)
        seen |= s
        for _, t in calls:
            if isinstance(t, int): todo.append(t)
        for e in exits:
            if e[0] == "tailcall": todo.append(e[2])
        for a in s:
            for v in vals.get(a, ()):
                if TEXT_LO <= v < TEXT_HI and v % 4 == 0 and v in ins: todo.append(v)
    return seen, roots
def crypto_scan(b, ins, R, seen=None):
    out = []
    words = struct.unpack_from("<%dI" % (len(b) // 4), b)
    for i, w in enumerate(words):
        if w in CRYPTO_WORDS and w != 0x10001: out.append(("word@data", BASE + 4 * i, CRYPTO_WORDS[w]))
    for pat, nm in CRYPTO_BYTES.items():
        for m in re.finditer(re.escape(pat), b): out.append(("bytes", BASE + m.start(), nm))
    for m in CRYPTO_STR.finditer(b):
        s = m.start()
        while s > 0 and 32 <= b[s - 1] < 127: s -= 1
        e = b.find(b"\0", m.start())
        out.append(("string", BASE + s, b[s:e][:70].decode("latin1")))
    for a, k, v in R:
        if k[0] in "lam" and v in CRYPTO_WORDS and v != 0x10001: out.append(("code-ref", a, CRYPTO_WORDS[v]))
    if seen is not None:
        strs = {}
        out2 = []
        for x in out:
            if x[0] == "code-ref": out2.append(x + ("REACHED" if x[1] in seen else "not reached",))
            elif x[0] == "string":
                users = [a for a, k, v in R if k[0] in "lam" and v == x[1]]
                out2.append(x + ("refs:" + ",".join("%08x%s" % (u, "*" if u in seen else "") for u in users),))
            else:
                users = [a for a, k, v in R if k[0] in "lam" and x[1] <= v < x[1] + 0x400]
                out2.append(x + ("refs:" + ",".join("%08x%s" % (u, "*" if u in seen else "") for u in users),))
        out = out2
    return out
if __name__ == "__main__":
    b, ins, R = get()
    root = int(sys.argv[1], 16)
    seen, roots = reach(b, ins, R, root)
    print("root %08x: reached %d instructions (%.1f%% of text words), %d roots" % (root, len(seen), 100.0 * len(seen) / ((TEXT_HI - TEXT_LO) // 4), len(roots)))
    if "--crypto" in sys.argv:
        for x in crypto_scan(b, ins, R, seen):
            print("  ", x[0], "%08x" % x[1], *x[2:])
