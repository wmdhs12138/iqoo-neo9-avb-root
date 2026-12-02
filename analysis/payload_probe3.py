import zipfile, struct

def read_varint(b, i):
    shift = 0; val = 0
    while True:
        c = b[i]; i += 1
        val |= (c & 0x7F) << shift
        if not (c & 0x80): break
        shift += 7
    return val, i

def parse_msg(b):
    i = 0; out = []
    while i < len(b):
        key, i = read_varint(b, i)
        f, wt = key >> 3, key & 7
        if wt == 0:
            v, i = read_varint(b, i); out.append((f, wt, v))
        elif wt == 1:
            out.append((f, wt, b[i:i+8])); i += 8
        elif wt == 2:
            l, i = read_varint(b, i); out.append((f, wt, b[i:i+l])); i += l
        elif wt == 5:
            out.append((f, wt, b[i:i+4])); i += 4
        else:
            raise ValueError((f, wt, i))
    return out

for zp in [r"PD2338B_A_15.1.14.7.W10.V000L1-update-full.zip", r"PD2338B_A_14.0.17.2.W10.V000L1-update-full.zip"]:
    print("=====", zp)
    z = zipfile.ZipFile(zp)
    with z.open("payload.bin") as f:
        hdr = f.read(24)
        ver = struct.unpack(">Q", hdr[4:12])[0]
        msize = struct.unpack(">Q", hdr[12:20])[0]
        metasig = struct.unpack(">I", hdr[20:24])[0]
        print("ver", ver, "manifest_size", msize, "metasig", metasig)
        man = f.read(msize)
    top = parse_msg(man)
    from collections import Counter
    print("top-level fields:", sorted(Counter(f for f,_,_ in top).items()))
    names = []
    for f, wt, v in top:
        if f == 13:
            sub = parse_msg(v)
            name = None; size = None
            for sf, sw, sv in sub:
                if sf == 1 and sw == 2: name = sv.decode('utf-8','replace')
                if sf == 7 and sw == 0: size = sv
            names.append((name, size))
    for n, s in names: print("  partition:", n, s)
    z.close()
