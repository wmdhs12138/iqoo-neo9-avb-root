import struct
d = open("LinuxLoader.efi","rb").read()
base = 0xb63b8
for i in range(6):
    off = base + i*16
    a, b = struct.unpack('<QQ', d[off:off+16])
    def s(p):
        if p == 0: return None
        e = d.find(b'\x00', p)
        if e < 0 or e-p > 60: return None
        try: return d[p:e].decode('ascii')
        except: return None
    print(i, hex(off), hex(a), hex(b), repr(s(b)))
