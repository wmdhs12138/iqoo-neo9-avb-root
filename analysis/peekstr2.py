import re
d=open("LinuxLoader.efi","rb").read()
def s(off,n=200):
    e=d.find(b'\x00',off); return d[off:e].decode('ascii','replace')
for off in [0xaee3f,0xa4039,0xb61d8,0xb2a0b,0xa40edf,0xaee2d,0xa9718,0xacf25]:
    print(hex(off), repr(s(off)))
print("--- var names near 0xb61d8 ---")
for m in re.finditer(rb"[\x20-\x7e]{6,}", d[0xb6100:0xb6300]):
    print(hex(0xb6100+m.start()), m.group().decode())
