import zipfile
d = zipfile.ZipFile(r"apk\AVB-Flash.apk").read("classes.dex")
for kw in ["① 备份原厂镜像","② 检查修补后的 init_boot","③ 生成签名文件","④ 刷入","⑤ 重启","体积已增加","AskReboot","ShowInfo"]:
    print(f"{kw:28s} {kw.encode('utf-8') in d}")
