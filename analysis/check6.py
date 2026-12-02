import re
from capstone import *
d=open("LinuxLoader.efi","rb").read()
print("--- strings near 0xa40b00 ---")
for m in re.finditer(rb"[\x20-\x7e]{6,}", d[0xa40a80:0xa40c00]):
    print(hex(0xa40a80+m.start()), repr(m.group().decode()))
code=d[0x1000:0x1000+0xb8000]
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
print("--- 0x1c960..0x1ca20 ---")
for i in md.disasm(code[0x1c960-0x1000:0x1ca20-0x1000],0x1c960):
    print(f"{i.address:06x}  {i.mnemonic:8s} {i.op_str}")
