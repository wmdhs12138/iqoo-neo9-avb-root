import zipfile, re
d = zipfile.ZipFile(r"apk\AVB-Flash.apk").read("classes.dex")
print("classes:", sorted(set(x.decode() for x in re.findall(rb"Lcom/local/avbflash/[A-Za-z$]+", d))))
print()
for kw in ["s1_ok","s2_ok","s3_ok","s4_ok","s5_ok","state/","✔"]:
    print(f"{kw:10s} {kw.encode('utf-8') in d}")
