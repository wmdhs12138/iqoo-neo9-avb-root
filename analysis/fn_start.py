from capstone import *
d=open("LinuxLoader.efi","rb").read()
code=d[0x1000:0x1000+0xb8000]
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
insns=list(md.disasm(code,0x1000))
# find function starts (prologue stp x29,x30,[sp,#-imm]!)
starts=[i.address for i in insns if i.mnemonic=='stp' and i.op_str.startswith('x29, x30, [sp, #-')]
import bisect
t=0x1b470
k=bisect.bisect_left(starts,t)-1
print("function start before 0x1b470:", hex(starts[k]), "next:", hex(starts[k+1]))
start=starts[k]
# find callers of start
callers=[i.address for i in insns if i.mnemonic=='bl' and i.op_str==f'#0x{start:x}']
print("callers of", hex(start), [hex(c) for c in callers])
