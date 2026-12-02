import os
files = [
 r"signed\PD2338B_A_14.0.17.2.W10.V000L1\vbmeta.img",
 r"signed\PD2338B_A_14.0.17.2.W10.V000L1\vbmeta_system.img",
 r"extracted\14.0.17.2\vbmeta.img",
]
for p in files:
    if not os.path.exists(p):
        print(p, "MISSING"); continue
    d = open(p,'rb').read()
    # 最后一个非零字节 = blob 实际内容结尾
    last = max(i for i,b in enumerate(d) if b) + 1 if any(d) else 0
    print(f"{p}\n  file_size={len(d)}  last_nonzero={last}  magic={d[:4]}")
