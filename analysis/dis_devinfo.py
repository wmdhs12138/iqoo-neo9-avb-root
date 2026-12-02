from capstone import *
d = open("LinuxLoader.efi","rb").read()
code = d[0x1000:0x1000+0xb8000]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
start, end = 0x32700, 0x33200
for insn in md.disasm(code[start-0x1000:end-0x1000], start):
    print(f"{insn.address:06x}  {insn.mnemonic:8s} {insn.op_str}")
