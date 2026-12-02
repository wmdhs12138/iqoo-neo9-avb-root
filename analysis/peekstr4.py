import re
d=open("LinuxLoader.efi","rb").read()
def s(off,n=120):
    e=d.find(b'\x00',off)
    return d[off:e].decode('ascii','replace')
for off in [0xb110c,0xb115a,0xa0e2e,0xa5aea,0xa17ef,0xb35df,0xa5b02,0xa0c90,0xa40edf,0xa2a0b,0xab1bf,0xad20a]:
    print(hex(off), repr(s(off)))
print("--- 0xb10e0..0xb1170 ---")
for m in re.finditer(rb"[\x20-\x7e]{4,}", d[0xb10e0:0xb1180]):
    print(hex(0xb10e0+m.start()), m.group().decode())
