from capstone import *
from capstone.arm64 import ARM64_OP_MEM, ARM64_OP_REG, ARM64_OP_IMM
d = open("LinuxLoader.efi","rb").read()
code = d[0x1000:0x1000+0xb8000]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
insns = list(md.disasm(code, 0x1000))
DEV = 0xd40a0
rows = []
for i, insn in enumerate(insns):
    if insn.mnemonic != 'adrp': continue
    if insn.operands[1].imm != 0xd4000: continue
    reg = insn.operands[0].reg
    for j in range(i+1, min(i+8, len(insns))):
        b = insns[j]
        if b.mnemonic in ('adrp','bl','ret'): break
        if b.mnemonic in ('ldrb','ldrsb','strb','ldr','ldrh','strh','str','ldrsw','ldur','stur'):
            ops = b.operands
            if len(ops) < 2: continue
            mem = None
            # find mem operand
            for op in ops:
                if op.type == ARM64_OP_MEM and op.mem.base == reg:
                    mem = op; break
            if mem is None: continue
            off = mem.mem.disp
            rows.append((b.address, b.mnemonic, off - 0xa0, b.op_str))
        # register copy/add for base remains same reg -> keep scanning
seen = {}
for addr, mn, off, s in rows:
    seen.setdefault(off, []).append((addr, mn, s))
for off in sorted(seen):
    entries = seen[off]
    print(f"DevInfo+0x{off:x}: {len(entries)} refs  e.g. {[(hex(a), m) for a,m,_ in entries[:6]]}")
