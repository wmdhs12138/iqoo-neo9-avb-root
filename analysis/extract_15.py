import struct, uuid, lzma, re, sys

path = r"extracted\15.1.14.7\abl.img"
d = open(path,'rb').read()
print("size", len(d))
# ELF phdrs
phoff = struct.unpack('<I', d[28:32])[0]; phentsize = struct.unpack('<H', d[42:44])[0]; phnum = struct.unpack('<H', d[44:46])[0]
segs=[]
for i in range(phnum):
    off = phoff + i*phentsize
    t, o, va, pa, fs, ms, fl, al = struct.unpack('<8I', d[off:off+32])
    segs.append((t,o,va,fs))
    print("PH", i, hex(o), hex(va), hex(fs))
# find FV
fv = None
for t,o,va,fs in segs:
    if fs > 0x10000 and d[o:o+2] == b'\x00\x00':
        # check FV signature at o+0x28
        if d[o+0x28:o+0x2c] == b'_FVH': fv = o
print("FV base", hex(fv) if fv else None)
fvlen = struct.unpack('<Q', d[fv+32:fv+40])[0]; hdrlen = struct.unpack('<H', d[fv+48:fv+50])[0]
print("fvlen", hex(fvlen), "hdrlen", hex(hdrlen))
pos = fv+hdrlen; end = fv+fvlen
inner = None
while pos+24 <= end:
    guid = uuid.UUID(bytes_le=d[pos:pos+16])
    ic, ftype, attrs = struct.unpack('<HBB', d[pos+16:pos+20])
    size = d[pos+20] | (d[pos+21]<<8) | (d[pos+22]<<16)
    if size in (0, 0xffffff) or pos+size > end: break
    sp = pos+24; fend = pos+size
    while sp+4 <= fend:
        ssize = d[sp] | (d[sp+1]<<8) | (d[sp+2]<<16); stype = d[sp+3]; hdr=4
        if ssize == 0xffffff:
            ssize = struct.unpack('<I', d[sp+4:sp+8])[0]; hdr=8
        if ssize < 4 or sp+ssize > fend: break
        if stype == 2 and len(d[sp+hdr:sp+ssize]) >= 20:
            sguid = uuid.UUID(bytes_le=d[sp+hdr:sp+hdr+16])
            doff = struct.unpack('<H', d[sp+hdr+16:sp+hdr+18])[0]
            if str(sguid) == 'ee4e5898-3914-4259-9d6e-dc7bd79403cf':
                data = d[sp+hdr+doff:sp+ssize]
                try:
                    inner = lzma.decompress(data, format=lzma.FORMAT_ALONE)
                    print("inner size", len(inner))
                except Exception as e:
                    print("lzma fail", e)
        sp = (sp+ssize+3) & ~3
    pos = (pos+size+7) & ~7
if inner is None: sys.exit(1)
open("abl_inner_15.bin","wb").write(inner)
# find FV inside inner
base = None
for m in re.finditer(b'_FVH', inner[:0x2000]):
    base = m.start()-0x28
print("inner FV base", hex(base))
fvlen = struct.unpack('<Q', inner[base+32:base+40])[0]; hdrlen = struct.unpack('<H', inner[base+48:base+50])[0]
pos = base+hdrlen; end = base+fvlen
pe = None
while pos+24 <= end:
    if inner[pos:pos+24] == b'\xff'*24: break
    guid = uuid.UUID(bytes_le=inner[pos:pos+16])
    ic, ftype, attrs = struct.unpack('<HBB', inner[pos+16:pos+20])
    size = inner[pos+20] | (inner[pos+21]<<8) | (inner[pos+22]<<16)
    if size == 0 or pos+size > end: break
    sp = pos+24; fend = pos+size
    while sp+4 <= fend:
        ssize = inner[sp] | (inner[sp+1]<<8) | (inner[sp+2]<<16); stype = inner[sp+3]; hdr=4
        if ssize == 0xffffff:
            ssize = struct.unpack('<I', inner[sp+4:sp+8])[0]; hdr=8
        if ssize < 4 or sp+ssize > fend: break
        if stype == 0x10:
            body = inner[sp+hdr:sp+ssize]
            off = body.find(b'MZ')
            if off >= 0:
                pe = body[off:]
                print("PE found at", hex(sp+ hdr + off), "len", len(pe))
        sp = (sp+ssize+3) & ~3
    pos = (pos+size+7) & ~7
open("LinuxLoader_15.efi","wb").write(pe)
print("wrote", len(pe))
