import struct
d=open("LinuxLoader.efi","rb").read()
print("=== 6 key blobs (0x208 each) ===")
for name, ptr in [("chocolate",0xba8f0),("donuts",0xbaaf8),("hedgehog",0xbad00),("lollipop",0xbaf08),("kangaroo",0xbb110),("yolk",0xbb318)]:
    print(f"{name:10s} @{ptr:#x}: {d[ptr:ptr+24].hex(' ')}")
print()
print("=== slot table 0xBB670, stride 0x68 ===")
for i in range(8):
    base=0xbb670+i*0x68
    raw=d[base:base+0x68]
    if len(raw)<0x68: break
    def s16(o):
        v=raw[o:o+16].split(b'\x00')[0]
        return v.decode('ascii','replace')
    lvl=struct.unpack('<I', raw[0x40:0x44])[0]
    print(f"slot{i} @{base:#x}: name={s16(0x00)!r:16s} signer={s16(0x20)!r:12s} level={lvl} alias={s16(0x44)!r} tail={raw[0x54:0x68].hex()}")
