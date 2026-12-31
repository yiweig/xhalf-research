#!/usr/bin/env python3
"""T-474 Card 5: exact intersection check against tranche-1 resolved destinations."""
from t474_cave_scan import load_verified

TARGET = (0x4093DB1C, 0x4093E000)

# Resolved destinations established by the sealed tranche-1 low-range analysis.
# Empty intervals are retained deliberately. Runtime-derived destinations are not
# represented and are explicitly outside this static intersection check.
DESTINATIONS = [
    ("Card-1 high zero fill", 0x40E37C00, 0x40E68880),
    ("copy loop 0x40000604", 0x3F000000, 0x3F000674),
    ("zero-length copy loop 0x40000650", 0x3F00E000, 0x3F00E000),
    ("zero loop 0x4000066C", 0x3F00E000, 0x3F00E700),
    ("copy helper call 0x4000088C", 0x40000C80, 0x40000E80),
    ("copy helper call 0x4000089C", 0x40000E80, 0x40000EA4),
    ("IRQ counter point", 0x40D5DC58, 0x40D5DC5C),
    ("fixed high setter 0x400017A4", 0x40E4AF04, 0x40E4AF08),
    ("fixed high setter 0x400017B4", 0x40E49020, 0x40E49024),
    ("high structure base 0x40001DA0", 0x40E37C00, 0x40E37C0C),
    ("high structure fields", 0x40E37C0C, 0x40E37C28),
    ("high byte field 0x40001E8C", 0x40E37C30, 0x40E37C31),
    ("high field 0x40001AC8", 0x40E38AF4, 0x40E38AF8),
    ("secondary-core field 0x40001618/0x40001674", 0x40E38060, 0x40E38064),
    ("IRQ high fields 0x40001A08/0x40001A64", 0x40E3812C, 0x40E38130),
    ("IRQ high fields 0x40001A0C/0x40001A44", 0x40E3807C, 0x40E38080),
]


def intersects(left, right):
    lo = max(left[0], right[0])
    hi = min(left[1], right[1])
    return lo < hi, (lo, hi) if lo < hi else None


def main():
    load_verified()
    failures = 0
    print(f"target=[0x{TARGET[0]:08X},0x{TARGET[1]:08X})")
    for name, start, end in DESTINATIONS:
        hit, overlap = intersects(TARGET, (start, end))
        failures += bool(hit)
        suffix = f" overlap=[0x{overlap[0]:08X},0x{overlap[1]:08X})" if hit else ""
        print(f"destination={name} range=[0x{start:08X},0x{end:08X}) intersects={hit}{suffix}")
    hit, _ = intersects(TARGET, (TARGET[0] + 4, TARGET[0] + 8))
    print(f"synthetic_intersection_control_detected={hit} expected=True")
    print(f"resolved_destination_count={len(DESTINATIONS)} intersection_count={failures}")
    print("scope=tranche-1 selected low A32 code 0x1718/0x2000 bytes; dynamic/indirect destinations excluded")
    if failures or not hit:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
