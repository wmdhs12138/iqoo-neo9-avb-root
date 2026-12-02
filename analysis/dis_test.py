import struct
from capstone import *
from capstone.arm64 import *
d = open("LinuxLoader.efi","rb").read()
text_off, text_va, text_size = 0x1000, 0x1000, 0xb8000
code = d[text_off:text_off+text_size]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True
# quick test of adrp semantics
for insn in md.disasm(code[:64], text_va):
    print(hex(insn.address), insn.mnemonic, insn.op_str)
