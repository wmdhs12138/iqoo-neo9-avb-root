from capstone import *
d = open("LinuxLoader.efi","rb").read()
code = d[0x1000:0x1000+0xb8000]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail=True
insns = list(md.disasm(code, 0x1000))
targets = {0xa2378:"StoreUserKey DeviceInfo not initalized", 0xa23a1:"StoreUserKey too large", 0xaa771:"GetUserKey DeviceInfo not initalized", 0xb39ab:"GetUserKey failed"}
for i in range(len(insns)-3):
    a = insns[i]
    if a.mnemonic != 'adrp': continue
    reg=a.operands[0].reg; page=a.operands[1].imm
    for j in range(i+1, min(i+4, len(insns))):
        b=insns[j]
        if b.mnemonic=='add' and b.operands[0].reg==b.operands[1].reg==reg:
            t=page+b.operands[2].imm
            if t in targets: print(targets[t], "ref", hex(a.address))
        if b.mnemonic in ('adrp','bl','ret'): break
