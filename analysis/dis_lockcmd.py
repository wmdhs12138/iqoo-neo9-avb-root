from capstone import *
d=open("LinuxLoader.efi","rb").read()
code=d[0x1000:0x1000+0xb8000]
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for i in md.disasm(code[0x70c80-0x1000:0x70f30-0x1000],0x70c80):
    print(f"{i.address:06x}  {i.mnemonic:8s} {i.op_str}")
