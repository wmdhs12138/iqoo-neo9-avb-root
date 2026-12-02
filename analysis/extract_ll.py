import struct, re
d = open("abl_inner.bin",'rb').read()
pe = d[0xb4:0xb4+0xe4004]
open("LinuxLoader.efi","wb").write(pe)
print("wrote", len(pe), pe[:2], hex(struct.unpack('<H', pe[0x3c:0x3e])[0]))
res=[(m.start(), m.group().decode('ascii')) for m in re.finditer(rb"[\x20-\x7e]{5,}", pe)]
open("LinuxLoader_strings.txt","w",encoding="utf-8").write("\n".join(f"{o:08x} {s}" for o,s in res))
print("strings:", len(res))
