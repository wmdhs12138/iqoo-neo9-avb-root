import re
d=open("LinuxLoader.efi","rb").read()
seg = d[0xb5f00:0xb6400]
for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", seg):
    print(hex(0xb5f00+m.start()), repr(m.group().decode('utf-16le')))
