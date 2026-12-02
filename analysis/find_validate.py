import re
from capstone import *
d=open("LinuxLoader.efi","rb").read()
for pat in [b"ValidateVbmetaPublicKey OutIsTrusted", b"PublicKeyLength %d", b"GetUserKey failed"]:
    for m in re.finditer(re.escape(pat), d):
        print(pat.decode(), "->", hex(m.start()))
code=d[0x1000:0x1000+0xb8000]
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail=True
insns=list(md.disasm(code,0x1000))
targets={}
for pat in [b"ValidateVbmetaPublicKey OutIsTrusted", b"ValidateVbmetaPublicKey: public key length too large"]:
    for m in re.finditer(re.escape(pat), d):
        targets[m.start()]=pat.decode()
hits={}
for i in range(len(insns)-3):
    a=insns[i]
    if a.mnemonic!='adrp': continue
    reg=a.operands[0].reg; page=a.operands[1].imm
    for j in range(i+1,min(i+4,len(insns))):
        b=insns[j]
        if b.mnemonic=='add' and b.operands[0].reg==b.operands[1].reg==reg:
            t=page+b.operands[2].imm
            if t in targets: hits.setdefault(t,[]).append(a.address)
        if b.mnemonic in ('adrp','bl','ret'): break
for t,v in hits.items(): print(hex(t), targets[t], [hex(x) for x in v])
