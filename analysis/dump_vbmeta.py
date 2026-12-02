import struct, sys

def dump(path, label):
    d = open(path,'rb').read()
    print(f"--- {label}: {path}  size={len(d)}")
    if d[-64:-60] == b'AVBf':
        orig, voff, vsize = struct.unpack_from(">QQQ", d, len(d)-64+12)
        print(f"  footer: orig={orig} vbmeta_off={voff} vbmeta_size={vsize}")
        base = voff; blob = d[voff:voff+vsize]
    else:
        base = 0; blob = d
    assert blob[:4] == b'AVB0', blob[:4]
    auth, aux = struct.unpack_from(">QQ", blob, 12)
    algo = struct.unpack_from(">I", blob, 28)[0]
    hoff,hsize,soff,ssize = struct.unpack_from(">QQQQ", blob, 32)
    poff,psize,pmoff,pmsize = struct.unpack_from(">QQQQ", blob, 64)
    doff,dsize = struct.unpack_from(">QQ", blob, 96)
    rbi = struct.unpack_from(">Q", blob, 112)[0]
    flags, rbil = struct.unpack_from(">II", blob, 120)
    print(f"  auth={auth} aux={aux} algo={algo} blob_est={256+auth+aux}")
    print(f"  hash={hoff},{hsize} sig={soff},{ssize} pk={poff},{psize} desc={doff},{dsize} rbi={rbi} flags={flags} rbil={rbil}")
    print(f"  desc_off_expected={256+auth}  match={doff==256+auth}")
    o = doff
    while o < doff+dsize:
        tag, n = struct.unpack_from(">QQ", blob, o)
        print(f"    desc tag={tag} n={n} at {o}")
        body = blob[o+16:o+16+n]
        if tag == 2:
            isz = struct.unpack_from(">Q", body, 0)[0]
            alg = body[8:40].rstrip(b'\0')
            pnl, sl, dl, fl = struct.unpack_from(">IIII", body, 40)
            name = body[56:56+pnl]
            print(f"      hash: image_size={isz} alg={alg} name={name} salt_len={sl} digest_len={dl}")
        elif tag == 4:
            r, pnl, pkl, fl = struct.unpack_from(">IIII", body, 0)
            name = body[16:16+pnl]
            print(f"      chain: rbil={r} name={name} pk_len={pkl}")
        elif tag == 1:
            print(f"      hashtree: {n} bytes")
        elif tag == 0:
            pnl, vl = struct.unpack_from(">QQ", body, 0)
            print(f"      prop: {body[16:16+pnl]}")
        o += 16 + n
        if o % 8: o += 8 - (o % 8)
    print(f"  end_o={o} vs doff+dsize={doff+dsize}")

base = r"signed\PD2338B_A_14.0.17.2.W10.V000L1"
for n in ["vbmeta.img","vbmeta_system.img","boot.img","init_boot.img"]:
    dump(base+"\\"+n, n)
