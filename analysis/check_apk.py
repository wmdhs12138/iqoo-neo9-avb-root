import zipfile, re
z = zipfile.ZipFile(r"apk\AVB-Flash.apk")
d = z.read("classes.dex")
names = set(re.findall(rb"[A-Za-z/]*MainActivity\$(?:[A-Za-z]+)", d))
for n in sorted(names): print(n.decode())
print("--- 文本检查 ---")
for kw in ["ShowFlashDialog","Ticker","AcceptFlash","ConfirmSubmit","backup_confirmed","倒计时","清 data"]:
    print(kw, "->", kw.encode("utf-8") in d)
