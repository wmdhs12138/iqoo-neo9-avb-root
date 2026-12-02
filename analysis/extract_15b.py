import struct, uuid, lzma, re, sys
path = r"extracted\15.1.14.7\abl.img"
d = open(path,'rb').read()
fv = 0x1000
fvlen = struct.unpack('<Q', d[fv+32:fv+40])[0]; hdrlen = struct.unpack('<H', d[fv+48:fv+50])[0]
pos = fv+hdrlen; end = fv+fvlen
inner=None
while pos+24 <= end:
    guid = uuid.UUID(bytes_le=d[pos:pos+16])
    ic, ftype, attrs = struct.unpack('<HBB', d[pos+16:pos+20])
    size = d[pos+20] | (d[pos+21]<<8) | (d[pos+22]<<16)
    if size in (0,0xffffff) or pos+size > end: break
    sp = pos+24; fend = pos+size
    while sp+4 <= fend:
        ssize = d[sp] | (d[sp+1]<<8) | (d[sp+2]<<16); stype = d[sp+3]; hdr=4
        if ssize == 0xffffff:
            ssize = struct.unpack('<I', d[sp+4:sp+8])[0]; hdr=8
        if ssize < 4 or sp+ssize > fend: break
        if stype == 2:
            sguid = uuid.UUID(bytes_le=d[sp+hdr:sp+hdr+16])
            doff = struct.unpack('<H', d[sp+hdr+16:sp+hdr+18])[0]
            if str(sguid) == 'ee4e5898-3914-4259-9d6e-dc7bd79403cf':
                data = d[sp+doff:sp+ssize]
                print("lzma data at", hex(sp+doff), "len", len(data), data[:8].hex())
                inner = lzma.decompress(data, format=lzma.FORMAT_ALONE)
                print("inner size", len(inner))
        sp = (sp+ssize+3) & ~3
    pos = (pos+size+7) & ~7
open("abl_inner_15.bin","wb").write(inner)
base = inner.find(b'_FVH')-0x28
print("inner FV base", hex(base))
fvlen = struct.unpack('<Q', inner[base+32:base+40])[0]; hdrlen = struct.unpack('<H', inner[base+48:base+50])[0]
pos = base+hdrlen; end = base+fvlen; pe=None
while pos+24 <= end:
    if inner[pos:pos+24] == b'\xff'*24: break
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
            o = body.find(b'MZ')
            if o >= 0: pe = body[o:]
        sp = (sp+ssize+3) & ~3
    pos = (pos+size+7) & ~7
open("LinuxLoader_15.efi","wb").write(pe)
print("PE len", len(pe))
