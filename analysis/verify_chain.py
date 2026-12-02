import struct, hashlib

def be32(b,o): return struct.unpack_from(">I", b, o)[0]
def be64(b,o): return struct.unpack_from(">Q", b, o)[0]

def parse_vbmeta_blob(d):
    assert d[:4]==b"AVB0", d[:4]
    algo = be32(d,28)
    pk_off, pk_size = be64(d,64), be64(d,72)
    desc_off, desc_size = be64(d,96), be64(d,104)
    rollback = be64(d,112)
    return dict(algo=algo, pk=d[pk_off:pk_off+pk_size], desc=d[desc_off:desc_off+desc_size], rollback=rollback)

def iter_descriptors(blob):
    o=0
    while o+16 <= len(blob):
        tag = struct.unpack_from(">Q", blob, o)[0]
        n = struct.unpack_from(">Q", blob, o+8)[0]
        body = blob[o+16:o+16+n]
        yield tag, body
        o += 16 + n
        if o % 8: o += 8 - (o % 8)

# parent vbmeta: chain descriptor for init_boot
vb = open(r"signed\PD2338B_A_14.0.17.2.W10.V000L1\vbmeta.img","rb").read()
pv = parse_vbmeta_blob(vb)
print("parent vbmeta: algo=%d rollback=%d" % (pv['algo'], pv['rollback']))
for tag, body in iter_descriptors(pv['desc']):
    if tag == 3:  # chain
        rbil, name_len, pk_len, flags = struct.unpack_from(">IIII", body, 0)
        name = body[16:16+name_len].rstrip(b"\x00").decode()
        pk = body[16+name_len:16+name_len+pk_len]
        print(f"  chain: name={name} rbil={rbil} flags={flags} pk_len={pk_len} pk_sha={hashlib.sha256(pk).hexdigest()[:16]}")
        if name == "init_boot":
            open(r"analysis\chain_pk.bin","wb").write(pk)

# child init_boot: footer + own vbmeta + hash descriptor
img = open(r"flash\init_boot_ksu_signed.img","rb").read()
footer = img[-64:]
assert footer[:4]==b"AVBf", footer[:4]
orig_size, vb_off, vb_size = struct.unpack_from(">QQQ", footer, 12)
print(f"\ninit_boot img: size={len(img)} original_image_size={orig_size} vbmeta_offset={vb_off} vbmeta_size={vb_size}")
child = parse_vbmeta_blob(img[vb_off:vb_off+vb_size])
print("child vbmeta: algo=%d rollback=%d pk_sha=%s" % (child['algo'], child['rollback'], hashlib.sha256(child['pk']).hexdigest()[:16]))
for tag, body in iter_descriptors(child['desc']):
    if tag == 2:  # hash
        image_size = struct.unpack_from(">Q", body, 0)[0]
        alg = body[8:40].rstrip(b"\x00").decode()
        name_len, salt_len, dig_len, flags = struct.unpack_from(">IIII", body, 40)
        name = body[56:56+name_len].rstrip(b"\x00").decode()
        salt = body[56+name_len:56+name_len+salt_len]
        dig  = body[56+name_len+salt_len:56+name_len+salt_len+dig_len]
        calc = hashlib.sha256(salt + img[:image_size]).digest()
        print(f"  hash: name={name} image_size={image_size} alg={alg} salt_len={salt_len} flags={flags}")
        print(f"        root_digest={dig.hex()}")
        print(f"        calc       ={calc.hex()}")
        print(f"        MATCH={calc==dig}")

print("\nchain pk == child pk ?", open(r"analysis\chain_pk.bin","rb").read() == child['pk'])
print("child pk == avb_pkmd.bin ?", child['pk'] == open(r"signed\PD2338B_A_14.0.17.2.W10.V000L1\avb_pkmd.bin","rb").read())
