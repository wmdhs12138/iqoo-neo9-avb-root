import struct, hashlib, os
base = r"signed\PD2338B_A_14.0.17.2.W10.V000L1"
def child_blob(path):
    d = open(path,'rb').read()
    f = d[-64:]
    assert f[:4]==b"AVBf", (path, f[:4])
    off, size = struct.unpack_from(">QQ", f, 20)
    return d[off:off+size]
main = open(os.path.join(base,"vbmeta.img"),'rb').read()[:18880]
print("main blob:", len(main))
order = ["boot","init_boot","vendor_boot","recovery","dtbo","vbmeta_system"]
blobs = {n: child_blob(os.path.join(base, n+".img")) for n in order}
for n in order: print(f"{n:14s}", len(blobs[n]))
target = "2219bcf793872841da5ee2298a1fbce33d6643839853bb77a9d907cf6f15b418"
import itertools
cands = {
 "main+order": [main]+[blobs[n] for n in order],
 "main then reverse": [main]+[blobs[n] for n in reversed(order)],
 "order then main": [blobs[n] for n in order]+[main],
}
for k, parts in cands.items():
    h = hashlib.sha256()
    for p in parts: h.update(p)
    d = h.hexdigest()
    print(f"{k:20s} {d}  {'MATCH' if d==target else ''}")
