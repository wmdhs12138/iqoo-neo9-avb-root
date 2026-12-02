from capstone import *
d = open("LinuxLoader.efi","rb").read()
code = d[0x1000:0x1000+0xb8000]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for insn in md.disasm(code[0x50170-0x1000:0x50240-0x1000], 0x50170):
    print(f"{insn.address:06x}  {insn.mnemonic:8s} {insn.op_str}")
