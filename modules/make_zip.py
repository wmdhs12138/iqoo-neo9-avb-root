import zipfile, os
src = r"modules\vivo_ota_blocker"
out = r"modules\vivo_ota_blocker.zip"
files = ["module.prop", "service.sh", "uninstall.sh", "README.md"]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for f in files:
        p = os.path.join(src, f)
        zi = zipfile.ZipInfo(f, date_time=(2026,11,19,0,0,0))
        zi.external_attr = ((0o755 if f.endswith(".sh") else 0o644) << 16)
        zi.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(zi, open(p, "rb").read())
print("zip created:", out, os.path.getsize(out))
with zipfile.ZipFile(out) as z:
    for i in z.infolist():
        print(" ", i.filename, i.file_size, oct(i.external_attr >> 16))
