import struct
from capstone import *
from capstone.arm64 import *

d = open("LinuxLoader.efi","rb").read()
text_off, text_va, text_size = 0x1000, 0x1000, 0xb8000
code = d[text_off:text_off+text_size]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True
insns = list(md.disasm(code, text_va))

targets = {
 0xaca40: "ANDROID-BOOT!",
 0xab9da: "Unable to Update DevInfo",
 0xada15: "Device critical unlocked",
 0xad40c: "Unable set the unlock critical value",
 0xa7e64: "Failed to update the unlock status",
 0xa408a: "IsAllowUnlock is %d",
 0xa2a0d: "get_unlock_ability",
 0xa298b: "save unlock auth begin",
 0xa60c5: "bbk unlock_vivo",
 0xaad20: "vivo_bsp unlock_vivo",
 0xa237c: "StoreUserKey DeviceInfo not initalized",
 0xa18d8: "ReadRollbackIndex Loc out of range",
 0xa0c94: "device is unlock,do not allow boot!",
 0xa17f3: "verify failed, do nothing in lock!",
 0xb35e3: "verify pass in unlock!",
 0xab11d8: "Device is unlocked, Skipping boot verification",
}
hits = {}
for i in range(len(insns)-4):
    a = insns[i]
    if a.mnemonic != 'adrp': continue
    reg = a.operands[0].reg
    page = a.operands[1].imm
    for j in range(i+1, min(i+5, len(insns))):
        b = insns[j]
        if b.mnemonic == 'add' and b.operands[0].reg == b.operands[1].reg == reg:
            tgt = page + b.operands[2].imm
            if tgt in targets:
                hits.setdefault(tgt, []).append((a.address, b.address))
        if b.mnemonic in ('adrp','bl','ret'): break
for t, sites in sorted(hits.items()):
    print(f"{targets[t]!r} @ {t:#x}: refs {[hex(x[0]) for x in sites]}")
print("total targets found:", len(hits))
