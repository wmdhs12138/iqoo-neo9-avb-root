import zipfile
d = zipfile.ZipFile(r"apk\AVB-Flash.apk").read("classes.dex")
for kw in ["ShowCountdown","AcceptGate","CancelGate","开始准备","想要拿到 Root","init_boot_raw.img","KernelSU-Next","清 data"]:
    print(f"{kw:20s} {kw.encode('utf-8') in d}")
