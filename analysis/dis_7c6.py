from capstone import *
import re
d = open("LinuxLoader.efi","rb").read()
code = d[0x1000:0x1000+0xb8000]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for insn in md.disasm(code[0x7c660-0x1000:0x7c6b4-0x1000], 0x7c660):
    print(f"{insn.address:06x}  {insn.mnemonic:8s} {insn.op_str}")
def s(off,n=60):
    e=d.find(b"\x00",off); return d[off:e].decode("ascii","replace")
print(repr(s(0xad141)), repr(s(0xa3ba9)))
