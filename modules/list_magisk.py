import zipfile
z = zipfile.ZipFile(r"modules\magisk_test.apk")
for n in z.namelist():
    if "arm64-v8a" in n:
        print(n, z.getinfo(n).file_size)
