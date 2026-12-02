from capstone import *
d = open("LinuxLoader.efi","rb").read()
code = d[0x1000:0x1000+0xb8000]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
def dump(s,e):
    print(f"----- {s:#x}..{e:#x}")
    for insn in md.disasm(code[s-0x1000:e-0x1000], s):
        print(f"{insn.address:06x}  {insn.mnemonic:8s} {insn.op_str}")
dump(0x13b20, 0x13bd0)
dump(0x93850, 0x938c0)
dump(0x5ec70, 0x5ecd0)
