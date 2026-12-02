import re
d = open("LinuxLoader.efi","rb").read()
def s(off, n=120):
    e = d.find(b'\x00', off)
    return d[off:e].decode('ascii','replace')
for off in [0xb3c61,0xb2c61,0xaba11,0xb24f8,0xaba2e,0xaa618,0xa4ef3,0xa7689,0xb3c65]:
    print(hex(off), repr(s(off)))
print()
# print all strings around 0xab9f0-0xaba80 and 0xb2c40-0xb2c90 and 0xb3c40-0xb3c90
for base in (0xab9f0, 0xb2c40, 0xb3c40, 0xaa600, 0xa4ee0):
    print("----", hex(base))
    for m in re.finditer(rb"[\x20-\x7e]{4,}", d[base:base+0x120]):
        print("  ", hex(base+m.start()), m.group().decode())
