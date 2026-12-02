import zipfile
d = zipfile.ZipFile(r"apk\AVB-Flash.apk").read("classes.dex")
for kw in ["init_boot_patched.img","指定位置","跳过（比 raw 旧"]:
    print(f"{kw:22s} {kw.encode('utf-8') in d}")
