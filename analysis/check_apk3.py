import zipfile
d = zipfile.ZipFile(r"apk\AVB-Flash.apk").read("classes.dex")
for kw in ["android13-5.15","KMI","uname -r"]:
    print(f"{kw:18s} {kw.encode('utf-8') in d}")
