import struct, re
from capstone import *

d = open("LinuxLoader.efi","rb").read()
# locate magic string offsets in the new file
for m in re.finditer(rb"ANDROID-BOOT!", d):
    print("ANDROID-BOOT! at file off/RVA", hex(m.start()))
for m in re.finditer(rb"Unable to Update DevInfo", d):
    print("Unable to Update DevInfo at", hex(m.start()))
for m in re.finditer(rb"StoreUserKey", d):
    print("StoreUserKey at", hex(m.start()))

text_off, text_va, text_size = 0x1000, 0x1000, 0xb8000
code = d[text_off:text_off+text_size]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
insns = list(md.disasm(code, text_va))
print("insns", len(insns))
hits = 0
for i in range(len(insns)-2):
    a = insns[i]
    if a.mnemonic != 'adrp': continue
    b = insns[i+1]
    if b.mnemonic == 'add' and b.operands[0].reg == b.operands[1].reg == a.operands[0].reg:
        tgt = a.operands[1].imm + b.operands[2].imm
        if 0xac000 <= tgt <= 0xad000:
            print(hex(a.address), "-> ", hex(tgt)); hits += 1
print("page hits", hits)
