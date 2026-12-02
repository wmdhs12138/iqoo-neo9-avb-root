import zipfile, struct, re, sys
for zp in [r"PD2338B_A_15.1.14.7.W10.V000L1-update-full.zip", r"PD2338B_A_14.0.17.2.W10.V000L1-update-full.zip"]:
    print("=====", zp)
    z = zipfile.ZipFile(zp)
    for n in ("payload.bin","payload_properties.txt"):
        try:
            zi = z.getinfo(n)
            print(n, "compress_type=", zi.compress_type, "size=", zi.file_size)
        except KeyError:
            pass
    with z.open("payload.bin") as f:
        hdr = f.read(4+8+8+4)
        magic = hdr[:4]
        ver, msize = struct.unpack("<QQ", hdr[4:20])
        print("magic=", magic, "ver=", ver, "manifest_size=", msize)
        toread = min(msize, 4*1024*1024)
        man = f.read(toread)
    print("read", len(man))
    names = [b"devinfo", b"abl", b"xbl", b"tz", b"hyp", b"aop", b"uefisecapp", b"qupfw", b"modem", b"bluetooth", b"devcfg", b"misc", b"persist", b"frp", b"super", b"vbmeta", b"boot", b"system"]
    for nm in names:
        idxs = [m.start() for m in re.finditer(re.escape(nm), man)]
        print(nm.decode(), len(idxs), idxs[:5])
    z.close()
