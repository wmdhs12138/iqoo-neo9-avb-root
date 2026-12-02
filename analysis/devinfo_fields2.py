from capstone import *
from capstone.arm64 import ARM64_OP_MEM, ARM64_OP_REG, ARM64_OP_IMM
d = open("LinuxLoader.efi","rb").read()
code = d[0x1000:0x1000+0xb8000]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
insns = list(md.disasm(code, 0x1000))
DEV_OFF = 0xd40a0
FIELD = {}
# map: for each instruction index, which registers hold DevInfo+delta
cur = {}
for i, insn in enumerate(insns):
    # compute after instruction
    if insn.mnemonic == 'adrp' and insn.operands[1].imm == 0xd4000:
        cur[insn.operands[0].reg] = None  # page base, not dev
        # mark page reg
        continue
    if insn.mnemonic == 'add' and len(insn.operands) == 3:
        dst, src = insn.operands[0].reg, insn.operands[1].reg
        imm = insn.operands[2].imm if insn.operands[2].type == ARM64_OP_IMM else None
        if imm is not None:
            if src in cur and cur[src] is not None:
                cur[dst] = cur[src] + imm
            elif src in cur and cur[src] is None and insn.operands[2].type == ARM64_OP_REG:
                pass
            elif src in cur and cur[src] is None:
                cur[dst] = 0xd4000 + imm
                if cur[dst] == DEV_OFF: cur[dst] = 0
                elif cur[dst] > DEV_OFF: cur[dst] = cur[dst] - DEV_OFF
    if insn.mnemonic in ('ldrb','ldrsb','strb','ldr','ldrh','strh','str','ldrsw','ldur','stur','ldurh','sturh'):
        for op in insn.operands:
            if op.type == ARM64_OP_MEM and op.mem.base in cur and cur[op.mem.base] is not None:
                off = cur[op.mem.base] + op.mem.disp
                FIELD.setdefault(off, []).append((insn.address, insn.mnemonic, insn.op_str))
for off in sorted(FIELD):
    e = FIELD[off]
    print(f"+0x{off:03x}: {len(e):2d}  {[(hex(a),m) for a,m,_ in e[:8]]}")
