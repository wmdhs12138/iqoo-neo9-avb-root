import struct
d=open("LinuxLoader.efi","rb").read()
def cstr(p):
    if p<=0 or p>=len(d): return None
    e=d.find(b"\x00",p)
    if e<0 or e-p>40: return None
    try: s=d[p:e].decode('ascii')
    except: return None
    return s if all(32<=ord(c)<127 for c in s) else None
for i in range(12):
    off=0xb7958+i*8
    v=struct.unpack('<Q', d[off:off+8])[0]
    print(i, hex(off), hex(v), repr(cstr(v)))
print("--- raw around 0xb7940 ---")
print(d[0xb7930:0xb79c0].hex(' '))
