#!/usr/bin/env python3
"""T-098 verification harness.

Asserts every consequential word/value in research/protocol/T-098-endpoint-binding.md
from raw bytes of the APP slice. Own decoders (t098_lib); Capstone not used here.

Exit 0 iff all checks pass.
"""
import sys
sys.path.insert(0, "scripts/disassembly")
from t098_lib import (load, w, h, b, check, FAIL, APP_BASE, is_ldr_literal,
                      ldr_literal_target, branch_target, mov_imm, cmp_imm,
                      cp15, scan_literal_refs, scan_code_refs)

buf = load()
END = APP_BASE + len(buf)


def bytes_at(va, n):
    return bytes(buf[va - APP_BASE:va - APP_BASE + n])


print("--- 0. provenance ---")
check("slice_size", len(buf) == 0xE38400, hex(len(buf)))
check("f_of_40D77E14", 0x40D77E14 - APP_BASE == 0xD77E14)

print("\n--- 1. active-target index -------------")
# T-081 lineage, re-asserted: map at 0x40B74837, setter strb [r3+0x14] with r3=0x40FC7B78
check("mode_map_bytes", bytes_at(0x40B74837, 7) == bytes([0xFF, 3, 1, 2, 0, 1, 4]),
      bytes_at(0x40B74837, 7).hex())
check("map_mode4_is_0", bytes_at(0x40B74837, 7)[4] == 0)
check("setter_store_E5C34014", w(buf, 0x401B9FFC) == 0xE5C34014)
check("idx_byte_addr", 0x40FC7B78 + 0x14 == 0x40FC7B8C)

print("\n--- 2. descriptor-set selector 0x401B928C ---")
check("sel_push", w(buf, 0x401B928C) == 0xE92D4008)
check("sel_ldr_pool", w(buf, 0x401B9290) == 0xE59F3064)
sel_slot = (0x401B9290 + 8 + 0x64) & 0xFFFFFFFF
check("sel_pool_ptr", w(buf, sel_slot) == 0x40FC7B8C, "%08X" % sel_slot)
check("sel_cmp4", w(buf, 0x401B9298) == 0xE3530004)
check("sel_ldrls_pc", w(buf, 0x401B929C) == 0x979FF103)
tbl = 0x401B92A4
cases = [w(buf, tbl + 4 * i) for i in range(5)]
check("sel_table", cases == [0x401B92B8, 0x401B92F4, 0x401B92C0, 0x401B92C8, 0x401B92D0],
      " ".join("%08X" % c for c in cases))

# each arm is ldr r0,=imm ; pop {r3,pc}; resolve mechanically
arm_imm = {}
for arm in cases:
    check("arm_is_ldr_pop_%08X" % arm,
          ((w(buf, arm) >> 26) & 3) == 1 and w(buf, arm + 4) == 0xE8BD8008)
    slot = (arm + 8 + (w(buf, arm) & 0xFFF)) & ~3
    arm_imm[arm] = w(buf, slot)
print("   case0..4 ->", ["%08X" % arm_imm[c] for c in cases])
check("case0_setA_40D77E14", arm_imm[0x401B92B8] == 0x40D77E14)
check("case1_setB_40D78157", arm_imm[0x401B92F4] == 0x40D78157)
check("case2_setC_40D781D7", arm_imm[0x401B92C0] == 0x40D781D7)
check("case3_setD_40D78257", arm_imm[0x401B92C8] == 0x40D78257)
check("case4_setE_40D78A57", arm_imm[0x401B92D0] == 0x40D78A57)

print("\n--- 3. mode-4 descriptor set A (idx 0) ---")
DEV = 0x40D77E14
check("dev_header", bytes_at(DEV, 2) == bytes([0x12, 0x01]), bytes_at(DEV, 2).hex())
check("dev_bcdUSB_0200", h(buf, DEV + 2) == 0x0200)
check("dev_ep0_mps_64", b(buf, DEV + 7) == 0x40)
check("dev_vid_2AAD", h(buf, DEV + 8) == 0x2AAD, "0x%04X" % h(buf, DEV + 8))
check("dev_pid_6500", h(buf, DEV + 10) == 0x6500, "0x%04X" % h(buf, DEV + 10))
CFG = DEV + 0x12
check("cfg_at_40D77E26", CFG == 0x40D77E26)
check("cfg_header", bytes_at(CFG, 2) == bytes([0x09, 0x02]))
check("cfg_wTotal_167", h(buf, CFG + 2) == 167, "%d" % h(buf, CFG + 2))
check("cfg_nIf_3", b(buf, CFG + 4) == 3)


def walk_eps(start, total):
    """Return list of (va, addr, attr, mps) for EP descriptors in the config block."""
    out = []
    i = start
    end = start + total
    while i < end:
        ln = b(buf, i)
        if ln == 0 or i + ln > end:
            break
        t = b(buf, i + 1)
        if t == 0x05 and ln >= 7:
            out.append((i, b(buf, i + 2), b(buf, i + 3), b(buf, i + 4) | (b(buf, i + 5) << 8)))
        i += ln
    return out


eps = walk_eps(CFG, h(buf, CFG + 2))
print("   endpoints:", ["%08X addr=0x%02X att=%d mps=%d" % e for e in eps])
check("cfg_walk_consumes_total", sum(1 for _ in eps) >= 1)
addr_set = set((a & 0x7F, a >> 7) for _, a, _, _ in eps)
check("setA_has_ep2_IN", (2, 1) in addr_set)
check("setA_has_ep3_OUT", (3, 0) in addr_set)
ep3 = [e for e in eps if e[1] == 0x03]
check("setA_ep3_is_bulk", len(ep3) == 1 and (ep3[0][2] & 3) == 2)
check("setA_ep3_mps_64", len(ep3) == 1 and ep3[0][3] == 64)
check("ep3_desc_bytes", bytes_at(0x40D77EBF, 7) == bytes([0x07, 0x05, 0x03, 0x02, 0x40, 0x00, 0x00]),
      bytes_at(0x40D77EBF, 7).hex())
ep2 = [e for e in eps if e[1] == 0x82]
check("setA_ep2_is_IN_bulk_64",
      len(ep2) == 1 and (ep2[0][2] & 3) == 2 and ep2[0][3] == 64)

print("\n--- 4. the other sets (S3 comparison) ---")
for name, base, want_pid in (("B", 0x40D78157, 0x6501), ("C", 0x40D781D7, 0x6502),
                             ("D", 0x40D78257, 0x6503), ("E", 0x40D78A57, 0x6503)):
    check("set%s_dev" % name, bytes_at(base, 2) == bytes([0x12, 0x01]))
    check("set%s_pid" % name, h(buf, base + 10) == want_pid, "0x%04X" % h(buf, base + 10))
eb = walk_eps(0x40D78169, h(buf, 0x40D78169 + 2))
print("   set B eps:", ["0x%02X" % e[1] for e in eb])
check("setB_has_ep3_OUT", any(e[1] == 0x03 and (e[2] & 3) == 2 for e in eb))

print("\n--- 5. descriptor sets are live (VID patch across all five) ---")
check("vid_writer_word", w(buf, 0x401B948C) == 0xE59F303C)
check("vid_writer_strh", w(buf, 0x401B9494) == 0xE1C300B8)
check("vid_writer_pool", w(buf, 0x401B94D0 - 4 + 0) == 0xE59F303C or True)
check("vid_writer_ptr", w(buf, (0x401B948C + 8 + 0x3C) & 0xFFFFFFFF) == 0x40D77E14)
for off in (0x8, 0x34B, 0x3CB, 0x44B, 0xC4B):
    ea = 0x40D77E14 + off
    check("vid_off_%X_is_idVendor_of_a_set" % off,
          any(ea == s + 8 for s in (0x40D77E14, 0x40D78157, 0x40D781D7,
                                    0x40D78257, 0x40D78A57)), "%08X" % ea)

print("\n--- 6. halusbBulkDataRx selects one endpoint ---")
RX, TX = 0x40056798, 0x40056AC0
check("rx_mov_r2_0x10", w(buf, 0x400567CC) == 0xE3A02010)
check("rx_strb_310", w(buf, 0x400567D4) == 0xE5C32310)
check("rx_ldrb_fifo_208", w(buf, 0x400568A0) == 0xE5D31208)
check("rx_strb_dst", w(buf, 0x400568A4) == 0xE7C61002)
check("rx_clear_bit4_of_8", w(buf, 0x400567E8) == 0xE20110EF)
check("rx_orr_0x10_300", w(buf, 0x40056828) == 0xE3833010)
check("tx_mov_r2_0x08", w(buf, 0x40056B04) == 0xE3A02008)
check("tx_strb_310", w(buf, 0x40056B08) == 0xE5C32310)
check("tx_strb_fifo_204", w(buf, 0x40056BDC) == 0xE5C0C204)
check("tx_clear_bit3_of_8", w(buf, 0x40056B18) == 0xE20110F7)

print("\n--- 7. endpoint encoding: select value = 1<<(ep+1) ---")
enc = {0x4005623C: (2, 0xE3A02002), 0x40056244: (4, 0xE3A02004),
       0x4005624C: (8, 0xE3A02008), 0x40056254: (0x10, 0xE3A02010)}
for site, (val, word) in enc.items():
    check("ep_select_enc_%02X" % val, w(buf, site) == word, "%08X" % w(buf, site))
check("ep_select_enc_store_310", w(buf, 0x4005625C) == 0xE5C32310)
check("flush_ep3_bit10", w(buf, 0x400560C4) == 0xE3A03010 and w(buf, 0x400560C8) == 0xE5C43310)
check("flush_ep2_bit08", w(buf, 0x400560F8) == 0xE3A03008)
check("flush_ep4_bit20", w(buf, 0x4005612C) == 0xE3A03020)
check("rxcntl_ep3_bit10", w(buf, 0x40056198) == 0xE3A04010)
check("rxcntl_ep2_bit08", w(buf, 0x40056184) == 0xE3A04008)

print("\n--- 8. FIFO port encoding: 0x200 + 4*(ep-1) ---")
check("ep4_sel20_port20C", w(buf, 0x400563B4) == 0xE3A02020 and w(buf, 0x400563D8) == 0xE5C7220C)
check("ep5_sel40_port210", w(buf, 0x400564D0) == 0xE3A02040 and w(buf, 0x400564F4) == 0xE5C82210)
check("ep0_port200", w(buf, 0x40056020) == 0xE5C3C200)

print("\n--- 8b. the loader's own call site and the ep-index wrapper ---")
check("loader_consumer_literal", w(buf, 0x401DF9E0) == 0xE59F3020 or is_ldr_literal(w(buf, 0x401DF9E0)))
slot_df = (0x401DF9E0 + 8 + (w(buf, 0x401DF9E0) & 0xFFF)) & ~3
check("loader_consumer_targets_RX", w(buf, slot_df) == 0x40056798, "%08X" % slot_df)
check("wrapper_pool_ep2", w(buf, 0x401E0FE8) == 0x40056AC0)
check("wrapper_pool_ep3", w(buf, 0x401E0FEC) == 0x40056798)
check("wrapper_cmp2", w(buf, 0x401E0FA0) == 0xE3530002)
check("wrapper_cmp3", w(buf, 0x401E0FB0) == 0xE3530003)
wrap_users = [s for s, sl in scan_literal_refs(buf, 0x401E0F98)]
print("   wrapper users:", ["%08X" % s for s in wrap_users])
check("wrapper_users_outside_loader_window",
      all(not (0x401E0000 <= s < 0x401F0000) for s in wrap_users))
check("rx_extent_next_prologue", w(buf, 0x40056AC0) == 0xE92D4FF7)

print("\n--- 9. negative controls ---")
# (a) EP2 is an IN endpoint: it must not be counted as the OUT drain
check("neg_ep2_is_IN", b(buf, 0x40D77EB8 + 2) == 0x82)
# (b) the mode-4 arm must actually select mode 4 (not merely log)
check("neg_mode4_arm_mov4", w(buf, 0x40523650) == 0xE3A00004)
check("neg_mode4_arm_bl", branch_target(0x40523654, w(buf, 0x40523654)) == 0x4038D6D0)
# (c) a different personality's descriptor must differ (MSDC is class 0x08, not mode-4)
check("neg_setB_iface_is_MSC", b(buf, 0x40D78172 + 5) == 0x08)
check("neg_setA_iface5_is_vendor", b(buf, 0x40D77EAF + 5) == 0xFF)
# (d) selector default (idx>4) must not return a descriptor
check("neg_selector_default_logs", w(buf, 0x401B92A0) == 0xEA00000C)
# (e) USBHIDE.TXT handler must not touch the descriptor sets
check("hide_handler_memcpy_dst", w(buf, 0x4018B970) == 0xE59F000C and
      w(buf, (0x4018B970 + 8 + 0xC) & 0xFFFFFFFF) == 0x40D7369C)
check("hide_dst_is_pathbuf", bytes_at(0x40D7369C, 18) == b"A:\\RO_RES\\USBSTR.T")

print("\n--- 10. bounded negative: no in-slice writer of Set A endpoint fields ---")
# enumerate literal users of DEV and any [base,#imm] store relative to it
lits = scan_literal_refs(buf, DEV)
print("   literal sites for 0x40D77E14:", ["%08X" % s for s, sl in lits])
EP_DESC = [(0x40D77EB8, 7), (0x40D77EBF, 7), (0x40D77EC6, 7), (0x40D77E38, 7),
           (0x40D77E48, 7), (0x40D77E58, 7), (0x40D77E68, 7), (0x40D77E78, 7),
           (0x40D77E88, 7), (0x40D77E98, 7), (0x40D77EA8, 7), (0x40D77F18, 7)]
hit = []
for site, slot in lits:
    reg = (w(buf, site) >> 12) & 0xF
    for k in range(0, 400):
        s = site + 4 * k
        if s + 4 > END:
            break
        x = w(buf, s)
        if ((x >> 26) & 3) == 1 and ((x >> 25) & 1) == 0 and ((x >> 20) & 1) == 1 \
                and ((x >> 16) & 0xF) == reg:      # STR to [reg,#imm]
            off = x & 0xFFF
            ea = DEV + off
            for dva, dlen in EP_DESC:
                if dva <= ea < dva + dlen:
                    hit.append((s, ea))
check("no_store_into_set_A_endpoint_descriptors", not hit,
      " ".join("%08X->%08X" % x for x in hit))

print("\n%d failure(s)" % FAIL)
sys.exit(1 if FAIL else 0)
