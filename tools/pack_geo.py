"""Packs a DB-IP Lite country CSV (start,end,country; no header) for the service.

usage: pack_geo.py in.csv out.bin
Layout, little endian: u32 n4, u32 n6, n4*u32 starts, n4*2 codes, n6*u64 starts (top 64 bits), n6*2 codes.
A range runs until the next start; gaps get the code ZZ.
"""
import csv, ipaddress, struct, sys

v4, v6 = [], []
with open(sys.argv[1], newline="", encoding="ascii") as f:
    for start, end, cc in csv.reader(f):
        assert len(cc) == 2 and cc.isalpha() and cc.isupper(), cc
        a, b = ipaddress.ip_address(start), ipaddress.ip_address(end)
        assert a.version == b.version and a <= b
        if a.version == 4:
            v4.append((int(a), int(b), cc))
        else:
            # A few ranges are finer than /64. The first one to claim a /64 names it.
            v6.append((int(a) >> 64, int(b) >> 64, cc))

def merge(rows):
    out, nxt, clipped = [], 0, 0
    for a, b, cc in sorted(rows):
        if a < nxt:
            clipped += 1
            a = nxt
            if a > b:
                continue
        if a > nxt and (not out or out[-1][1] != "ZZ"):
            out.append((nxt, "ZZ"))
        if not out or out[-1][1] != cc:
            out.append((a, cc))
        nxt = b + 1
    print("clipped", clipped)
    return out

m4, m6 = merge(v4), merge(v6)
with open(sys.argv[2], "wb") as f:
    f.write(struct.pack("<II", len(m4), len(m6)))
    for m, k in ((m4, "I"), (m6, "Q")):
        f.write(struct.pack(f"<{len(m)}{k}", *(a for a, _ in m)))
        f.write("".join(c for _, c in m).encode())
print(len(v4), "->", len(m4), "|", len(v6), "->", len(m6))
