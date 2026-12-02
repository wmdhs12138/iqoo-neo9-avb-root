import re
from capstone import *
d=open("LinuxLoader.efi","rb").read()
code=d[0x1000:0x1000+0xb8000]
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail=True
insns=list(md.disasm(code,0x1000))
targets={}
for pat in [b"Flashing of %s is not allowed in", b"fastboot check Signature fail", b"fastboot makedp seed_token_for_dp"]:
    for m in re.finditer(re.escape(pat), d):
        targets[m.start()]=pat.decode()
print("string offsets:", {hex(k):v for k,v in targets.items()})
for i in range(len(insns)-3):
    a=insns[i]
    if a.mnemonic!='adrp': continue
    reg=a.operands[0].reg; page=a.operands[1].imm
    for j in range(i+1,min(i+4,len(insns))):
        b=insns[j]
        if b.mnemonic=='add' and b.operands[0].reg==b.operands[1].reg==reg:
            t=page+b.operands[2].imm
            if t in targets: print("ref", targets[t], "at", hex(a.address))
        if b.mnemonic in ('adrp','bl','ret'): break
