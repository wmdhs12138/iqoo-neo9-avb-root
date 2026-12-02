import struct, re
from capstone import *
from capstone.arm64 import ARM64_OP_MEM

for tag, path in [("14", "LinuxLoader.efi"), ("15", "LinuxLoader_15.efi")]:
    d = open(path,'rb').read()
    e_lfanew = struct.unpack('<I', d[0x3c:0x40])[0]
    machine, nsec, tds, ptrsym, nsyms, optsz, chars = struct.unpack('<HHIIIHH', d[e_lfanew+4:e_lfanew+24])
    opt = d[e_lfanew+24:e_lfanew+24+optsz]
    ib = struct.unpack('<Q', opt[24:32])[0]
    print(f"=== {tag}: len={len(d)} e_lfanew={e_lfanew:#x} machine={machine:#x} imagebase={ib:#x}")
    secs=[]
    soff = e_lfanew+24+optsz
    for i in range(nsec):
        s = d[soff+i*40:soff+(i+1)*40]
        name = s[:8].rstrip(b'\x00').decode()
        vsz, va, rawsz, rawptr = struct.unpack('<IIII', s[8:24])
        secs.append((name, va, vsz, rawptr, rawsz))
        print(f"   {name:8s} VA={va:#x} VSize={vsz:#x} RawPtr={rawptr:#x} RawSize={rawsz:#x}")
    # strings
    strs = [(m.start(), m.group().decode('ascii','replace')) for m in re.finditer(rb"[\x20-\x7e]{5,}", d)]
    keys = ["ANDROID-BOOT!","Unable to Update DevInfo","Device unlocked: %a","Device critical unlocked: %a",
            "Charger screen enabled: %a","Verity mode: %a","save unlock auth begin","clear unlock auth begin",
            "check_device_unlock_auth done","fastboot unlock check Signature fail","IsAllowUnlock is %d",
            "get_unlock_ability: %d","unlock device in AT mode!","device is unlocked , rebooting edl",
            "Device is unlocked, Skipping boot verification","verify pass in unlock!","verify failed, do nothing in lock!",
            "androidboot.verifiedbootstate=","androidboot.vbmeta.device_state","hedgehog","chocolate",
            "SecDataReadFromPartitionOffset","CheckSecdataDigest","Compromised Data","secureboot_enable"]
    smap = {s for _,s in strs}
    for k in keys:
        print(f"   [{'Y' if k in smap else 'n'}] {k}")
    # devinfo getter offsets
    text = None
    for name, va, vsz, rawptr, rawsz in secs:
        if name == '.text': text = d[rawptr:rawptr+rawsz]; tva = va
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
    insns = list(md.disasm(text, tva))
    hits = []
    for i in range(len(insns)-2):
        a = insns[i]
        if a.mnemonic != 'adrp' or a.operands[1].imm != 0xd4000: continue
        reg = a.operands[0].reg
        for j in range(i+1, min(i+3, len(insns))):
            b = insns[j]
            for op in b.operands:
                if op.type == ARM64_OP_MEM and op.mem.base == reg:
                    disp = op.mem.disp
                    if disp in (0xad,0xae,0xaf,0x130,0x94,0x898) and b.mnemonic in ('ldrb','strb','ldr','str','ldrh','strh'):
                        hits.append((a.address, b.mnemonic, hex(disp), b.op_str))
            if b.mnemonic in ('adrp','bl','ret'): break
    for h in hits: print("   devinfo access:", h)
