import struct, re
from capstone import *
from collections import defaultdict

d = open("LinuxLoader.efi","rb").read()
text_off, text_va, text_size = 0x1000, 0x1000, 0xb8000
code = d[text_off:text_off+text_size]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
insns = list(md.disasm(code, text_va))
strmap = {}
for m in re.finditer(rb"[\x20-\x7e]{4,}", d):
    strmap[m.start()] = m.group().decode('ascii')
refs = defaultdict(list)
for i in range(len(insns)-2):
    a = insns[i]
    if a.mnemonic != 'adrp': continue
    for j in range(i+1, min(i+4, len(insns))):
        b = insns[j]
        if b.mnemonic == 'add' and b.operands[0].reg == b.operands[1].reg == a.operands[0].reg:
            tgt = a.operands[1].imm + b.operands[2].imm
            if tgt in strmap:
                refs[strmap[tgt]].append(a.address)
        if b.mnemonic in ('adrp','bl','ret','b'): break
keys = ['ANDROID-BOOT!','Unable to Update DevInfo','Device critical unlocked: %a','Device unlocked: %a',
        'Unable set the unlock critical value: %r','Failed to update the unlock status: %r','IsAllowUnlock is %d',
        'get_unlock_ability: %d','save unlock auth begin','clear unlock auth begin','check_device_unlock_auth done',
        'bbk unlock_vivo','vivo_bsp unlock_vivo','bbk lock_vivo','StoreUserKey DeviceInfo not initalized',
        'ReadRollbackIndex Loc out of range, index: %d, array len: %d','device is unlock,do not allow boot!',
        'verify failed, do nothing in lock!','verify pass in unlock!','Device is unlocked, Skipping boot verification',
        'State: Unlocked, AvbSlotVerify returned %a, continue boot','Device critical unlock: %a',
        'fastboot unlock check Signature fail...ret = %d','IsAllowUnlock is %d','unlock device in AT mode!',
        'device is unlocked , rebooting edl','Init Device Security Data','device security data enforcing:%d, set to:%d']
for k in keys:
    hits = refs.get(k, [])
    print(f"{k!r}: {[hex(x) for x in hits]}")
