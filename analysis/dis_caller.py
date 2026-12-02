from capstone import *
d = open("LinuxLoader.efi","rb").read()
code = d[0x1000:0x1000+0xb8000]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for insn in md.disasm(code[0x1b3c0-0x1000:0x1b500-0x1000], 0x1b3c0):
    print(f"{insn.address:06x}  {insn.mnemonic:8s} {insn.op_str}")
