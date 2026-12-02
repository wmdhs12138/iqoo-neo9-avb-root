from capstone import *
d = open("LinuxLoader.efi","rb").read()
code = d[0x1000:0x1000+0xb8000]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
insns = list(md.disasm(code, 0x1000))
targets = {0xaa63d:"green", 0xb115a:"orange", 0xa6400:"yellow", 0xa279f:"vbmeta.device_state", 0xa5b49:"verifiedbootstate=", 0xa27bf:"unlocked", 0xaca3c:"ANDROID-BOOT!"}
for i in range(len(insns)-3):
    a = insns[i]
    if a.mnemonic != 'adrp': continue
    reg = a.operands[0].reg; page = a.operands[1].imm
    for j in range(i+1, min(i+4, len(insns))):
        b = insns[j]
        if b.mnemonic == 'add' and b.operands[0].reg == b.operands[1].reg == reg:
            tgt = page + b.operands[2].imm
            if tgt in targets:
                print(f"{targets[tgt]:22s} @{tgt:#x}  ref {a.address:#x}")
        if b.mnemonic in ('adrp','bl','ret'): break
