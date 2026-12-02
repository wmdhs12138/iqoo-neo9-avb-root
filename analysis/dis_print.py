from capstone import *
d = open("LinuxLoader.efi","rb").read()
code = d[0x1000:0x1000+0xb8000]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for rng in [(0x92c00,0x93400)]:
    for insn in md.disasm(code[rng[0]-0x1000:rng[1]-0x1000], rng[0]):
        print(f"{insn.address:06x}  {insn.mnemonic:8s} {insn.op_str}")
