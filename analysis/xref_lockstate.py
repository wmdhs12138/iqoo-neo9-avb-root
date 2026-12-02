from capstone import *
d=open("LinuxLoader.efi","rb").read()
code=d[0x1000:0x1000+0xb8000]
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail=True
insns=list(md.disasm(code,0x1000))
for i in range(len(insns)-3):
    a=insns[i]
    if a.mnemonic!='adrp' or a.operands[1].imm!=0xab000: continue
    reg=a.operands[0].reg
    for j in range(i+1,min(i+4,len(insns))):
        b=insns[j]
        if b.mnemonic=='add' and b.operands[0].reg==b.operands[1].reg==reg and b.operands[2].imm in (0xa6f,0xa6b,0xa70):
            print("ref", hex(a.address), "->", hex(0xab000+b.operands[2].imm))
        if b.mnemonic in ('adrp','bl','ret'): break
