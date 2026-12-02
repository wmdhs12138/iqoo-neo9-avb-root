d = open("LinuxLoader.efi","rb").read()
base = 0xbd360
for i in range(8):
    off = base + i*0x10
    print(f"entry{i} @ {off:#x}: {d[off:off+16].hex(' ')}")
