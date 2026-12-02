import struct, hashlib, os
base = r"signed\PD2338B_A_14.0.17.2.W10.V000L1"
def blob(path):
    d = open(path,'rb').read()
    f = d[-64:]
    assert f[:4]==b"AVBf", (path, f[:4])
    off, size = struct.unpack_from(">QQ", f, 20)[:2]
    return d[off:off+size]

main = blob(os.path.join(base,"vbmeta.img"))
print("main vbmeta blob size:", len(main))
order = ["boot","init_boot","vendor_boot","recovery","dtbo","vbmeta_system"]
h = hashlib.sha256()
h.update(main)
for name in order:
    b = blob(os.path.join(base, name+".img"))
    print(f"{name:14s} vbmeta blob size: {len(b)}")
    h.update(b)
dg = h.hexdigest()
print("\ncomputed chain digest:", dg)
print("device reported      : 2219bcf793872841da5ee2298a1fbce33d6643839853bb77a9d907cf6f15b418")
print("MATCH:", dg == "2219bcf793872841da5ee2298a1fbce33d6643839853bb77a9d907cf6f15b418")
