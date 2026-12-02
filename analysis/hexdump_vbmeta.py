import struct
d = open(r"signed\PD2338B_A_14.0.17.2.W10.V000L1\vbmeta.img","rb").read()
for i in range(0, 200, 16):
    chunk = d[i:i+16]
    hexs = " ".join(f"{b:02x}" for b in chunk)
    asci = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    print(f"{i:04x}  {hexs}  {asci}")
print()
print("magic:", d[:4])
print("u32@4:", struct.unpack_from(">I",d,4)[0], "u32@8:", struct.unpack_from(">I",d,8)[0])
for off in (12,16,20,24):
    print(f"u64@{off}:", struct.unpack_from(">Q",d,off)[0])
print("u32@28:", struct.unpack_from(">I",d,28)[0], "u32@32:", struct.unpack_from(">I",d,32)[0])
