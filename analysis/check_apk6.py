import zipfile
d = zipfile.ZipFile(r"apk\AVB-Flash.apk").read("classes.dex")
for kw in ["① 备份原厂镜像","② 检查修补后的 init_boot","③ 生成签名文件","④ 全签名备份镜像","⑤ 刷入","⑥ 重启","signed_backup_","全签名备份已生成","还没做"]:
    print(f"{kw:30s} {kw.encode('utf-8') in d}")
