import struct, uuid, re
d = open("abl_inner.bin",'rb').read()
print("len", len(d))
# strings
res=[(m.start(), m.group().decode('ascii')) for m in re.finditer(rb"[\x20-\x7e]{5,}", d)]
open("abl_inner_strings.txt","w",encoding="utf-8").write("\n".join(f"{o:08x} {s}" for o,s in res))
print("strings", len(res))
fv=0x08
fvlen=struct.unpack('<Q', d[fv+32:fv+40])[0]; hdrlen=struct.unpack('<H', d[fv+48:fv+50])[0]
print("fvlen", hex(fvlen), "hdrlen", hex(hdrlen))
pos=fv+hdrlen; end=fv+fvlen
SEC={0x01:'COMPRESSION',0x02:'GUID_DEFINED',0x10:'PE32',0x11:'PIC',0x12:'TE',0x14:'VERSION',0x15:'UI',0x17:'FV_IMAGE',0x18:'FREEFORM',0x19:'RAW'}
while pos+24<=end:
    if d[pos:pos+24]==b'\xff'*24: print("free space at", hex(pos)); break
    guid=uuid.UUID(bytes_le=d[pos:pos+16]); ic,ftype,attrs=struct.unpack('<HBB', d[pos+16:pos+20])
    size=d[pos+20]|(d[pos+21]<<8)|(d[pos+22]<<16); state=d[pos+23]
    print(f"FFS @{pos:#x} size={size:#x} type={ftype:#x} guid={guid}")
    sp=pos+24; fend=pos+size
    while sp+4<=fend:
        ssize=d[sp]|(d[sp+1]<<8)|(d[sp+2]<<16); stype=d[sp+3]; hdr=4
        if ssize==0xffffff: ssize=struct.unpack('<I', d[sp+4:sp+8])[0]; hdr=8
        if ssize<4 or sp+ssize>fend: break
        body=d[sp+hdr:sp+ssize]
        ex=''
        if stype==1 and len(body)>=5:
            ex=f" ulen={struct.unpack('<I',body[:4])[0]:#x} ctype={body[4]}"
        if stype==2 and len(body)>=20:
            ex=f" guid={uuid.UUID(bytes_le=body[:16])} doff={struct.unpack('<H',body[16:18])[0]}"
        if stype==0x15 and len(body)>0:
            ex=f" ui={body[:40]!r}"
        print(f"  SEC @{sp:#x} size={ssize:#x} type={SEC.get(stype,hex(stype))}{ex}")
        sp=(sp+ssize+3)&~3
    pos=(pos+size+7)&~7
