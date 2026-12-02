import hashlib
salt = bytes.fromhex("aee087a5be3b982978c923f566a94613496b417f2af592639bc80d141e34dfe7")
digest = "f478febf67356f6353357ac051f402d01046973df02d1f532424c1e77d383bb5"
img = open(r"flash\init_boot_ksu_signed.img","rb").read()
size = 2805760
calc = hashlib.sha256(salt + img[:size]).hexdigest()
print("image size       :", len(img))
print("descriptor size  :", size)
print("descriptor digest:", digest)
print("computed digest  :", calc)
print("MATCH            :", calc == digest)
print()
print("pkmd sha256      :", hashlib.sha256(open(r"signed\PD2338B_A_14.0.17.2.W10.V000L1\avb_pkmd.bin","rb").read()).hexdigest())
