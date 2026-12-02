import struct, re
d=open("LinuxLoader.efi","rb").read()
def cstr(p):
    if p<=0 or p>=len(d): return None
    e=d.find(b'\x00',p)
    if e<0 or e-p>80: return None
    try: return d[p:e].decode('ascii')
    except: return None
for off in [0xb61d8, 0xb5f00, 0xb52d0, 0xad200, 0xab1b0]:
    v = struct.unpack('<Q', d[off:off+8])[0]
    print(hex(off), "->", hex(v), repr(cstr(v)))
print("--- 0xb61a0..0xb6240 qwords ---")
for off in range(0xb61a0, 0xb6240, 8):
    v = struct.unpack('<Q', d[off:off+8])[0]
    print(hex(off), hex(v), repr(cstr(v)))
