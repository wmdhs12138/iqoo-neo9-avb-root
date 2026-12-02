import struct, re, sys, lzma, uuid

path = r"extracted\14.0.17.2\abl.img"
d = open(path,'rb').read()
print("len", len(d), "elfclass", d[4], "machine", hex(struct.unpack('<H', d[18:20])[0]))
e_phoff = struct.unpack('<I', d[28:32])[0]
e_phentsize = struct.unpack('<H', d[42:44])[0]
e_phnum = struct.unpack('<H', d[44:46])[0]
print("phoff", hex(e_phoff), "phentsize", e_phentsize, "phnum", e_phnum)
for i in range(e_phnum):
    off = e_phoff + i*e_phentsize
    p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack('<8I', d[off:off+32])
    print(f"PH{i}: type={p_type} off={p_offset:#x} vaddr={p_vaddr:#x} filesz={p_filesz:#x} memsz={p_memsz:#x} flags={p_flags} align={p_align:#x}")

for m in re.finditer(b'_FVH', d):
    print("FVH at", hex(m.start()), "header base", hex(m.start()-0x28))
    base = m.start()-0x28
    if base >= 0:
        fvlen = struct.unpack('<Q', d[base+32:base+40])[0]
        attrs = struct.unpack('<I', d[base+44:base+48])[0]
        hdrlen = struct.unpack('<H', d[base+48:base+50])[0]
        rev = d[base+55]
        print("   fvlen", hex(fvlen), "attrs", hex(attrs), "hdrlen", hex(hdrlen), "rev", rev, "fsguid", uuid.UUID(bytes_le=d[base+16:base+32]))
