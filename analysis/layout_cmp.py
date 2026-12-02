import struct
for n in ["dtbo","boot","vendor_boot","recovery","init_boot"]:
    d=open(fr"signed\PD2338B_A_14.0.17.2.W10.V000L1\{n}.img","rb").read()
    orig,voff,vsize = struct.unpack_from(">QQQ", d, len(d)-64+12)
    print(f"{n:12s} size={len(d):>12} content={orig:>12} (0x{orig:x}) voff={voff:>12} (0x{voff:x}) delta={voff-orig} vsize={vsize} align4096={orig%4096==0}")
