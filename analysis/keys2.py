import struct, uuid
d=open("LinuxLoader.efi","rb").read()
print("protocol GUID @0xb8ee4:", uuid.UUID(bytes_le=d[0xb8ee4:0xb8ee4+16]))
for name,ptr in [("chocolate",0xba8f0),("donuts",0xbaaf8),("hedgehog",0xbad00),("lollipop",0xbaf08),("kangaroo",0xbb110),("yolk",0xbb318)]:
    mod=d[ptr+8:ptr+8+0x200]
    print(f"{name:10s} hdr={d[ptr:ptr+8].hex()} modulus[0]={mod[0]:#04x} modulus[-1]={mod[-1]:#04x} bits~{len(mod)*8}")
