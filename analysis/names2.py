import re
from capstone import *
d=open("LinuxLoader.efi","rb").read()
def s(off,n=80):
    e=d.find(b"\x00",off); return d[off:e].decode("ascii","replace")
for off in [0xa8bab,0xa3ba9,0xaf1e4,0xb8ee4,0xb6378]:
    print(hex(off), repr(s(off)))
code=d[0x1000:0x1000+0xb8000]
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
print("----- 0x7c680..0x7c6c0")
for insn in md.disasm(code[0x7c680-0x1000:0x7c6c0-0x1000], 0x7c680):
    print(f"{insn.address:06x}  {insn.mnemonic:8s} {insn.op_str}")
