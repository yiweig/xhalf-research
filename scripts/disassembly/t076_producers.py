"""T-076: enumerate *message objects* of a given header type that are posted to a
USBCONTROL-style queue.

Message object shape (validated in T-071): {u16 type; void* payload; u32 len}
allocated by 0x401BD1FC, posted by 0x401E0090(queue_idx, msg).

Pattern required:
  * `mov/movw Rt,#type`
  * `strh Rt,[Rn]` with offset 0    (message header)
  * within 24 insns: an LDR-literal resolving to 0x401E0090, and before the
    following BLX, a `mov r0,#q` giving the queue index.

Read-only, deterministic.
"""
import sys
import t076_lib as L


def main():
    data = L.load()
    mtype = int(sys.argv[1], 0) if len(sys.argv) > 1 else 10
    found = 0
    for i in range(len(data) // 4):
        va_ = L.va(i * 4)
        wd = L.w(data, va_)
        mv = L.mov_imm(wd)
        val = None
        if mv is not None:
            val = mv
        elif (wd & 0x0FF00000) == 0x03000000:
            val = ((wd >> 4) & 0xF000) | (wd & 0xFFF)
        if val != mtype:
            continue
        reg = (wd >> 12) & 0xF
        # header store at offset 0 within 12 insns
        st = None
        for k in range(1, 13):
            w2 = L.w(data, va_ + 4 * k)
            if L.is_strh_imm(w2):
                rt, rn, off, u = L.strh_fields(w2)
                if rt == reg and off == 0:
                    st = (va_ + 4 * k, rn)
                    break
            if L.is_bl(w2) or L.is_ldr_lit(w2):
                break
        if not st:
            continue
        st_va, hdr_reg = st
        # post call
        post = None
        for k in range(1, 25):
            a = st_va + 4 * k
            w2 = L.w(data, a)
            if L.is_ldr_lit(w2) and L.w(data, L.ldr_lit_target(w2, a)) == 0x401E0090:
                q = None
                for j in range(1, 6):
                    w3 = L.w(data, a + 4 * j)
                    m3 = L.mov_imm(w3)
                    if m3 is not None and ((w3 >> 12) & 0xF) == 0:
                        q = m3
                        break
                    if L.is_blx(w3) or L.is_bl(w3):
                        break
                post = (a, q)
                break
            if L.is_bl(w2) and L.b_target(w2, a) not in (0x401BD1FC,):
                break
        if post:
            found += 1
            print("type %2d  def@0x%08X  header strh@0x%08X  post@0x%08X  queue=%s"
                  % (mtype, va_, st_va, post[0], post[1]))
    print("-- %d posted message(s) of type %d found --" % (found, mtype))


if __name__ == "__main__":
    main()
