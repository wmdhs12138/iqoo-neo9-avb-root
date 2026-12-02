import struct
d=open("LinuxLoader.efi","rb").read()
want = {0xa60c5:"bbk unlock_vivo",0xaad20:"vivo_bsp unlock_vivo",0xa09af:"bbk lock_vivo",0xbb740:"unlock",0xbb784:"unlock0",0xbb7a8:"unlock2",0xbb7ec:"unlock0#2",0xb52d7:"unlock#c",0xad20a:"unlock2#b"}
for off in range(0xb9000, 0xe3000, 8):
    v = struct.unpack('<Q', d[off:off+8])[0]
    if v in want:
        print(f"ptr table @{off:#x}: {v:#x} {want[v]}")
