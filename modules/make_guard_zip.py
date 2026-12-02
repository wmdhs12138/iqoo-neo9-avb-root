import zipfile, os
src = r"modules\oem_power_guard"
out = r"modules\oem_power_guard.zip"
entries = [
    ("module.prop", 0o644),
    ("service.sh", 0o755),
    ("uninstall.sh", 0o755),
    ("README.md", 0o644),
    ("bin/magiskpolicy", 0o755),
]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for name, mode in entries:
        p = os.path.join(src, name.replace("/", os.sep))
        zi = zipfile.ZipInfo(name, date_time=(2026,11,19,1,10,0))
        zi.external_attr = mode << 16
        zi.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(zi, open(p, "rb").read())
print("zip:", out, os.path.getsize(out))
with zipfile.ZipFile(out) as z:
    for i in z.infolist(): print(" ", i.filename, i.file_size, oct(i.external_attr >> 16))
