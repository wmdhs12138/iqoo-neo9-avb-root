from capstone import *
d=open("LinuxLoader.efi","rb").read()
code=d[0x1000:0x1000+0xb8000]
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
def win(s,e):
    print(f"---- {s:#x}..{e:#x}")
    for i in md.disasm(code[s-0x1000:e-0x1000],s):
        print(f"{i.address:06x}  {i.mnemonic:8s} {i.op_str}")
win(0x94540,0x94600)
for c in (0x93338,0x95170,0x70dfc,0x99cfc,0x1c664):
    print(f"---- call ctx {c:#x}")
    for i in md.disasm(code[c-0x18-0x1000:c+8-0x1000],c-0x18):
        print(f"{i.address:06x}  {i.mnemonic:8s} {i.op_str}")
