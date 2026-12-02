import struct, hashlib
from cryptography.hazmat.primitives import serialization

orig = open(r"backups\devinfo.img","rb").read()
pkmd = open(r"signed\PD2338B_A_14.0.17.2.W10.V000L1\avb_pkmd.bin","rb").read()
assert len(orig)==4096 and len(pkmd)==520

d = bytearray(orig)
d[0x0D] = 1      # is_unlocked
d[0x0E] = 1      # is_unlock_critical
d[0x94:0x98] = struct.pack('<I', len(pkmd))
d[0x98:0x98+len(pkmd)] = pkmd

out = r"modified\devinfo_unlocked_with_userkey.img"
open(out,'wb').write(bytes(d))
print("size:", len(d))
print("magic:", bytes(d[0:13]))
print("0x0D=%d 0x0E=%d 0x0F=%d 0x90=%d" % (d[0x0D], d[0x0E], d[0x0F], d[0x90]))
print("key len:", struct.unpack('<I', d[0x94:0x98])[0])
print("key bytes match pkmd:", bytes(d[0x98:0x98+520]) == pkmd)
diff = [i for i in range(4096) if orig[i]!=d[i]]
print("diff count:", len(diff), "range:", hex(diff[0]), "-", hex(diff[-1]))
print("sha256:", hashlib.sha256(bytes(d)).hexdigest())
print("md5   :", hashlib.md5(bytes(d)).hexdigest())
print()
# cross-check the three variants
for name in ["devinfo_unlocked.img","devinfo_unlocked_with_userkey.img","devinfo_oem_with_userkey.img"]:
    b = open(rf"modified\{name}","rb").read()
    keylen = struct.unpack('<I', b[0x94:0x98])[0]
    haskey = keylen == 520 and b[0x98:0x98+520] == pkmd
    print(f"{name:36s} 0x0D={b[0x0D]} 0x0E={b[0x0E]} key={haskey} md5={hashlib.md5(b).hexdigest()}")
