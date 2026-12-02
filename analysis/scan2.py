import struct
p = r"signed\PD2338B_A_14.0.17.2.W10.V000L1\vbmeta.img"
d = open(p,'rb').read()
s = d.find(b"com.android.build.boot.os_version")
print("props string at", hex(s) if s>=0 else None)
# region around 0x220..0x300
for i in range(0x220, 0x2f0, 16):
    print(f"{i:04x}  " + " ".join(f"{b:02x}" for b in d[i:i+16]) + "  " + "".join(chr(b) if 32<=b<127 else "." for b in d[i:i+16]))
print()
# find first descriptor: scan aligned offsets for tag in 0..4 and n plausible and next-tag consistent
def try_chain(off):
    tags=[]
    o=off
    for _ in range(20):
        if o+16>len(d): break
        tag,n = struct.unpack_from(">QQ", d, o)
        if tag>4 or n==0 or n>4000 or o+16+n>len(d): break
        tags.append((o,tag,n))
        o += 16+n
        if o%8: o += 8-(o%8)
    return tags
best=None
for off in range(0x100, 0x400, 8):
    t=try_chain(off)
    if len(t)>=5:
        if best is None or len(t)>len(best[1]): best=(off,t)
if best:
    print("chain start", hex(best[0]), "count", len(best[1]))
    for o,tag,n in best[1]: print(f"  {hex(o)} tag={tag} n={n}")
