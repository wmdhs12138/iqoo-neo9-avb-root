import struct, hashlib
from cryptography.hazmat.primitives import serialization

orig = open(r"backups\devinfo.img","rb").read()
assert len(orig) == 4096
pkmd_path = r"signed\PD2338B_A_14.0.17.2.W10.V000L1\avb_pkmd.bin"
pkmd = open(pkmd_path,"rb").read()
print("pkmd size:", len(pkmd))

# sanity: pkmd == public_key blob from signed vbmeta
import subprocess, re
out = subprocess.run([r".\avbroot-3.39.1-x86_64-pc-windows-msvc\avbroot.exe","avb","info","-i",
                      r"signed\PD2338B_A_14.0.17.2.W10.V000L1\vbmeta.img"], capture_output=True, text=True).stdout
vb_pk = bytes.fromhex(re.search(r'public_key: "([0-9a-f]+)"', out).group(1))
print("pkmd == signed vbmeta public_key:", pkmd == vb_pk)

d = bytearray(orig)
d[0x94:0x98] = struct.pack('<I', len(pkmd))          # user_public_key_length
d[0x98:0x98+len(pkmd)] = pkmd                         # user_public_key
out_path = r"modified\devinfo_oem_with_userkey.img"
open(out_path,'wb').write(bytes(d))

print("out size:", len(d))
print("flags: 0x0D=%d 0x0E=%d 0x0F=%d 0x90=%d" % (d[0x0D], d[0x0E], d[0x0F], d[0x90]))
print("key len @0x94:", struct.unpack('<I', d[0x94:0x98])[0])
print("magic:", bytes(d[0:13]))
diffs = [i for i in range(4096) if orig[i] != d[i]]
print("diff count:", len(diffs), "range:", hex(diffs[0]), "-", hex(diffs[-1]))
print("sha256:", hashlib.sha256(bytes(d)).hexdigest())
print("md5   :", hashlib.md5(bytes(d)).hexdigest())
