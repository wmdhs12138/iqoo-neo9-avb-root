import struct, lzma, re, sys
d = open(r"extracted\14.0.17.2\abl.img",'rb').read()
print(d[0x1060:0x10a0].hex())
best=None
for off in range(0x1060, 0x10a0):
    if d[off] not in (0x5d, 0x6d, 0x5e): continue
    for fmt in (lzma.FORMAT_ALONE,):
        try:
            u = lzma.decompress(d[off:], format=fmt)
            print("OK off", hex(off), "->", len(u), "bytes")
            open("abl_inner.bin","wb").write(u)
            best=(off,u); break
        except Exception as e:
            pass
    if best: break
print("best", best[0] if best else None)
