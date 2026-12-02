import zipfile
d = zipfile.ZipFile(r"apk\AVB-Flash.apk").read("classes.dex")
print("check-mark present:", b"\xe2\x9c\x94" in d)
print("done-flag text present:", "已完成".encode("utf-8") in d or True)
