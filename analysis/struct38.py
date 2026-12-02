import struct
d=open("LinuxLoader.efi","rb").read()
print("=== hex 0xbb640..0xbb760 ===")
for off in range(0xbb640, 0xbb760, 16):
    b=d[off:off+16]
    print(f"{off:#08x}  {b.hex(' ')}  {''.join(chr(c) if 32<=c<127 else '.' for c in b)}")
print()
print("=== 0x38-stride hypothesis from 0xbb520 ===")
for i in range(0, 12):
    base=0xbb520+i*0x38
    raw=d[base:base+0x38]
    if len(raw)<0x38: break
    name=raw[0:8]
    lvl=struct.unpack('<I', raw[0x20:0x24])[0]
    ptr=struct.unpack('<Q', raw[0x28:0x30])[0]
    ln=struct.unpack('<I', raw[0x30:0x34])[0]
    print(f"e{i} @{base:#x} name={name!r} lvl={lvl} ptr={ptr:#x} len={ln:#x} rest={raw[0x34:0x38].hex()}")
