import struct
d=open("LinuxLoader.efi","rb").read()
def cstr(p):
    if p<=0 or p>=len(d): return None
    e=d.find(b'\x00',p)
    if e<0 or e-p>64: return None
    try: s=d[p:e].decode('ascii')
    except: return None
    return s if all(32<=ord(c)<127 for c in s) else None
print("=== 0xBB520 table (6 x 0x38) ===")
for i in range(6):
    base=0xbb520+i*0x38
    qs=[struct.unpack('<Q', d[base+k:base+k+8])[0] for k in range(0,0x38,8)]
    print(i, hex(base), " ".join(f"{q:#x}" for q in qs))
    for k in range(0,0x38,8):
        p=qs[k//8]
        s=cstr(p)
        if s: print("    +", hex(k), "->", repr(s))
print("=== 0xBB700..0xBB830 ===")
for off in range(0xbb700, 0xbb830, 8):
    v=struct.unpack('<Q', d[off:off+8])[0]
    s=cstr(v)
    raw=d[off:off+8]
    print(hex(off), hex(v), repr(s) if s else raw)
