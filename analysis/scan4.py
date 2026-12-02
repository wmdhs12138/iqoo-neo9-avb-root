import struct
d = open(r"signed\PD2338B_A_14.0.17.2.W10.V000L1\vbmeta.img","rb").read()
pk = bytes.fromhex("000008007a610ae7ba3a0666")
occ = [i for i in range(len(d)) if d.startswith(pk,i)]
print("pk occurrences:", [hex(i) for i in occ])
print("last_nonzero:", max(i for i,b in enumerate(d) if b)+1)
print("--- tail 0x10c0..0x1320")
for i in range(0x10c0, 0x1320, 16):
    print(f"{i:04x}  " + " ".join(f"{b:02x}" for b in d[i:i+16]))
