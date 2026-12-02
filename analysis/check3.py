from capstone import *
d=open("LinuxLoader.efi","rb").read()
code=d[0x1000:0x1000+0xb8000]
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
insns=list(md.disasm(code,0x1000))
print("callers of 0x50100:", [hex(i.address) for i in insns if i.mnemonic=='bl' and i.op_str=='#0x50100'])
print("---- 0x9b660..0x9b6c0 (caller of boot verify) ----")
for i in md.disasm(code[0x9b660-0x1000:0x9b6c0-0x1000],0x9b660):
    print(f"{i.address:06x}  {i.mnemonic:8s} {i.op_str}")
print("---- 0x94600..0x94660 (lock-state command gate) ----")
for i in md.disasm(code[0x94600-0x1000:0x94660-0x1000],0x94600):
    print(f"{i.address:06x}  {i.mnemonic:8s} {i.op_str}")
