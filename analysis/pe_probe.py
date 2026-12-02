import struct
d = open("abl_inner.bin","rb").read()
pe = d[0xb8:0xb8+0xe4000]
open("LinuxLoader.efi","wb").write(pe)
dos = pe[:0x40]
e_lfanew = struct.unpack('<I', pe[0x3c:0x40])[0]
print("MZ", pe[:2], "e_lfanew", hex(e_lfanew))
sig = pe[e_lfanew:e_lfanew+4]
coff = pe[e_lfanew+4:e_lfanew+24]
machine, nsec, tds, ptrsym, nsyms, optsz, chars = struct.unpack('<HHIIIHH', coff)
print("sig", sig, "machine", hex(machine), "nsec", nsec, "optsz", optsz, "chars", hex(chars))
opt = pe[e_lfanew+24:e_lfanew+24+optsz]
magic = struct.unpack('<H', opt[:2])[0]
print("opt magic", hex(magic), "PE32" if magic==0x10b else "PE32+", "ImageBase", hex(struct.unpack('<I', opt[28:32])[0]))
secs=[]
soff = e_lfanew+24+optsz
for i in range(nsec):
    s = pe[soff+i*40:soff+(i+1)*40]
    name = s[:8].rstrip(b'\x00').decode()
    vsz, va, rawsz, rawptr = struct.unpack('<IIII', s[8:24])
    secs.append((name, va, vsz, rawptr, rawsz))
    print(f"{name:10s} VA={va:#010x} VSize={vsz:#x} RawPtr={rawptr:#x} RawSize={rawsz:#x}")
