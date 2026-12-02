import re
d=open("LinuxLoader.efi","rb").read()
def s(off,n=120):
    e=d.find(b'\x00',off)
    return d[off:e].decode('ascii','replace')
for off in [0xb52d7,0xab1bf,0xad20a,0xb61d8,0xb6200,0xaee3f,0xa4039,0xb2a0b,0xa2987,0xa2a09]:
    print(hex(off), repr(s(off)))
print("--- around 0xb5f00-0xb6300 strings ---")
for m in re.finditer(rb"[\x20-\x7e]{6,}", d[0xb5f00:0xb6320]):
    print(hex(0xb5f00+m.start()), m.group().decode())
