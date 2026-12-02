from capstone import *
d=open("LinuxLoader.efi","rb").read()
code=d[0x1000:0x1000+0xb8000]
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
insns=list(md.disasm(code,0x1000))
callers=[i.address for i in insns if i.mnemonic=='bl' and i.op_str=='#0x1afec']
print("callers of 0x1afec:", [hex(c) for c in callers])
print("---- 0x1afec head ----")
for i in md.disasm(code[0x1afec-0x1000:0x1b070-0x1000],0x1afec):
    print(f"{i.address:06x}  {i.mnemonic:8s} {i.op_str}")
