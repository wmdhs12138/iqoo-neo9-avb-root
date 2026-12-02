import re, sys, os
def dump(path, out):
    data = open(path,'rb').read()
    res = []
    # ascii
    for m in re.finditer(rb"[\x20-\x7e]{4,}", data):
        res.append((m.start(), m.group().decode('ascii')))
    with open(out,'w',encoding='utf-8') as f:
        for off, s in res:
            f.write(f"{off:08x} A {s}\n")
    print(path, len(data), "strings:", len(res))
for p,o in [(r"extracted\14.0.17.2\abl.img", "abl_strings.txt"),
            (r"extracted\14.0.17.2\xbl.img", "xbl_strings.txt"),
            (r"extracted\14.0.17.2\uefi.img", "uefi_strings.txt")]:
    dump(p,o)
