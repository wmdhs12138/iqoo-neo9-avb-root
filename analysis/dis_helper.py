from capstone import *
import sys
d = open("LinuxLoader.efi","rb").read()
code = d[0x1000:0x1000+0xb8000]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
ranges = [(0x2d590,0x2d640, "fn_2d590_compare")]
for s,e,name in ranges:
    print("=====", name, hex(s), hex(e))
    for insn in md.disasm(code[s-0x1000:e-0x1000], s):
        print(f"{insn.address:06x}  {insn.mnemonic:8s} {insn.op_str}")
