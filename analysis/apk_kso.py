import zipfile, struct, io
z = zipfile.ZipFile("KernelSU_v3.3.1_32680-release.apk")
names = [n for n in z.namelist() if n.endswith('.ko') or 'kernelsu' in n.lower() or n.startswith('assets/')]
for n in names[:40]:
    print(n, z.getinfo(n).file_size)
