import zipfile, os
src = r"modules\oem_unlock_force"
out = r"modules\oem_unlock_force.zip"
entries = [("module.prop",0o644),("post-fs-data.sh",0o755),("service.sh",0o755),("daemon.sh",0o755),("README.md",0o644)]
with zipfile.ZipFile(out,"w",zipfile.ZIP_DEFLATED) as z:
    for name, mode in entries:
        zi = zipfile.ZipInfo(name, date_time=(2026,11,19,1,25,0))
        zi.external_attr = mode << 16
        zi.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(zi, open(os.path.join(src,name),"rb").read())
print("zip:", out, os.path.getsize(out))
