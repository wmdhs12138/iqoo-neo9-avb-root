from capstone import *
import re
d=open("LinuxLoader.efi","rb").read()
code=d[0x1000:0x1000+0xb8000]
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
def s(off,n=80):
    e=d.find(b"\x00",off); return d[off:e].decode("ascii","replace")
print("str @0xa40b4c:", repr(s(0xa40b4c)))
print("str @0xa40b4c-16:", repr(s(0xa40b3c)))
def win(a,b):
    print(f"---- {a:#x}..{b:#x}")
    for i in md.disasm(code[a-0x1000:b-0x1000],a):
        print(f"{i.address:06x}  {i.mnemonic:8s} {i.op_str}")
win(0x91e40,0x91ea0)
win(0x92600,0x92660)
