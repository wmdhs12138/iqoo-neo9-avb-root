import zipfile
for apk in ("DFRoot_4.1-pd2338.apk","KernelSU_v3.3.1_32680-release.apk"):
    print("=====", apk)
    z=zipfile.ZipFile(apk)
    for n in z.namelist():
        if n.lower().endswith(('.ko','.img','.bin')) or 'ko' in n.lower().split('/')[-1][:6]:
            print("  ", n, z.getinfo(n).file_size)
