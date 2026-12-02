import struct, re
p = r"analysis\patched_ramdisk_files\kernelsu.ko"
d = open(p,'rb').read()
print("size", len(d), "magic", d[:4])
is64 = d[4] == 2
e_shoff, = struct.unpack_from('<Q', d, 0x28)
e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', d, 0x3A)
print("shoff", hex(e_shoff), "shnum", e_shnum, "shstrndx", e_shstrndx)
def sh(i):
    off = e_shoff + i*e_shentsize
    name, typ, flags, addr, offset, size, link, info, align, entsize = struct.unpack_from('<IIQQQQIIQQ', d, off)
    return dict(name=name, typ=typ, offset=offset, size=size)
secs = [sh(i) for i in range(e_shnum)]
strtab = secs[e_shstrndx]
def sname(off):
    e = d.find(b'\x00', strtab['offset']+off)
    return d[strtab['offset']+off:e].decode('ascii','replace')
for i, s in enumerate(secs):
    print(i, sname(s['name']), hex(s['offset']), hex(s['size']))
modinfo = [s for s in secs if sname(s['name']) == '.modinfo']
if modinfo:
    m = modinfo[0]; blob = d[m['offset']:m['offset']+m['size']]
    for item in blob.split(b'\x00'):
        if item: print("modinfo:", item.decode('ascii','replace'))
print("ksu_config:", open(r"analysis\patched_ramdisk_files\ksu_config",'rb').read())
