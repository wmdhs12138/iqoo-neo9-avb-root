import struct
d=open(r"flash\init_boot_ksu_signed.img","rb").read()
f=d[-64:]
print("footer hex:", f.hex())
print("magic", f[:4], "maj", struct.unpack_from(">I",f,4)[0], "min", struct.unpack_from(">I",f,8)[0])
