import zipfile
z = zipfile.ZipFile(r"modules\magisk_test.apk")
data = z.read("lib/arm64-v8a/libmagiskpolicy.so")
open(r"modules\magiskpolicy","wb").write(data)
print("extracted", len(data))
