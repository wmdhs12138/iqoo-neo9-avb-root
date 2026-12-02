import struct
p = r"signed\PD2338B_A_14.0.17.2.W10.V000L1\vbmeta.img"
d = open(p,'rb').read()
pk = bytes.fromhex("000008007a610ae7ba3a0666")
print("pk pattern at:", [hex(i) for i in range(len(d)) if d.startswith(pk,i)][:5])
# scan for descriptor headers
for off in range(256, 512):
    tag, n = struct.unpack_from(">QQ", d, off)
    if tag in (0,1,2,3,4) and 0 < n < 2000:
        print(f"possible desc at {off}: tag={tag} n={n}")
        break
# print region 0x100..0x400
for i in range(0x100, 0x200, 16):
    print(f"{i:04x}  " + " ".join(f"{b:02x}" for b in d[i:i+16]))
