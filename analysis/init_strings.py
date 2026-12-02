import re
d=open(r"analysis\patched_ramdisk_files\init","rb").read()
for m in re.finditer(rb"[\x20-\x7e]{5,}", d):
    s=m.group().decode('ascii','replace')
    if any(k in s.lower() for k in ("kernelsu","insmod","vermagic","module","ksu",".ko","modprobe")):
        print(hex(m.start()), s)
