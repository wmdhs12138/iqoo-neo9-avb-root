import struct, uuid, re, lzma, sys

d = open(r"extracted\14.0.17.2\abl.img",'rb').read()
fv = 0x1000
fvlen = struct.unpack('<Q', d[fv+32:fv+40])[0]
hdrlen = struct.unpack('<H', d[fv+48:fv+50])[0]
pos = fv + hdrlen
end = fv + fvlen
SEC = {0x01:'COMPRESSION',0x02:'GUID_DEFINED',0x10:'PE32',0x11:'PIC',0x12:'TE',0x13:'DXE_DEPEX',0x14:'VERSION',0x15:'UI',0x16:'COMPAT16',0x17:'FV_IMAGE',0x18:'FREEFORM_SUBTYPE_GUID',0x19:'RAW',0x1b:'PEI_DEPEX',0x1c:'SMM_DEPEX'}
files=[]
while pos + 24 <= end:
    if d[pos:pos+24] == b'\xff'*24:
        break
    guid = uuid.UUID(bytes_le=d[pos:pos+16])
    ic, ftype, attrs = struct.unpack('<HBB', d[pos+16:pos+20])
    size = d[pos+20] | (d[pos+21]<<8) | (d[pos+22]<<16)
    state = d[pos+23]
    if size == 0 or size == 0xffffff or pos+size > end:
        print("bad ffs at", hex(pos), size); break
    files.append((pos, size, str(guid), ftype, attrs, ic, state))
    pos = (pos + size + 7) & ~7
for p,s,g,t,a,ic,st in files:
    print(f"FFS @{p:#x} size={s:#x} type={t:#x} attrs={a:#x} guid={g}")
    sp = p + 24
    fend = p + s
    while sp + 4 <= fend:
        raw = d[sp:sp+4]
        ssize = raw[0] | (raw[1]<<8) | (raw[2]<<16)
        stype = raw[3]
        hdr = 4
        if ssize == 0xffffff:
            ssize = struct.unpack('<I', d[sp+4:sp+8])[0]; hdr = 8
        if ssize < 4 or sp + ssize > fend:
            break
        body = d[sp+hdr:sp+ssize]
        extra = ''
        if stype == 1 and len(body) >= 5:
            ulen = struct.unpack('<I', body[0:4])[0]; ctype = body[4]
            extra = f" uncompressed_len={ulen:#x} ctype={ctype} first16={body[5:21].hex()}"
        if stype == 2 and len(body) >= 16:
            extra = f" guid={uuid.UUID(bytes_le=body[0:16])} datalen={len(body)-16} first16={body[16:32].hex()}"
        print(f"   SEC @{sp:#x} size={ssize:#x} type={SEC.get(stype,hex(stype))}{extra}")
        sp = (sp + ssize + 3) & ~3
