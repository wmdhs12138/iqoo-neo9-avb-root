from capstone import *
d = open("LinuxLoader.efi","rb").read()
code = d[0x1000:0x1000+0xb8000]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail=True
insns = list(md.disasm(code, 0x1000))
targets = {0xbb740:"unlock",0xbb784:"unlock0",0xbb7a8:"unlock2",0xbb7ec:"unlock0#2",0xad20a:"unlock2#b",0xb52d7:"unlock#c",0xa60c5:"bbk unlock_vivo",0xaad20:"vivo_bsp unlock_vivo",0xa09af:"bbk lock_vivo"}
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
for t,v in hits.items(): print(f"{targets[t]:24s} @{t:#x}: {[hex(x) for x in v]}")
print("missing:", [targets[t] for t in targets if t not in hits])
