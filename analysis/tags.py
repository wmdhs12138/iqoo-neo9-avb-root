import re
d=open("LinuxLoader.efi","rb").read()
def s(off,n=80):
    e=d.find(b"\x00",off); return d[off:e].decode("ascii","replace")
for off in [0xa5431,0xa3cb2,0xae0ac,0xa2623,0xa5dfb,0xd63d8,0xa47a6,0xaf5aa,0xa1aff,0xb38b5]:
    print(hex(off), repr(s(off)))
