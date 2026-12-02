import struct
p = r"signed\PD2338B_A_14.0.17.2.W10.V000L1\vbmeta.img"
d = open(p,'rb').read()
for start,end in ((0x240,0x2b0),(0x4a8,0x530)):
    print(f"--- {hex(start)}")
    for i in range(start,end,16):
        print(f"{i:04x}  " + " ".join(f"{b:02x}" for b in d[i:i+16]) + "  " + "".join(chr(b) if 32<=b<127 else "." for b in d[i:i+16]))
