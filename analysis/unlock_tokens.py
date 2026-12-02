import re
d=open("LinuxLoader.efi","rb").read()
for m in re.finditer(rb"unlock[0-9]?", d):
    off=m.start()
    # confirm it is a standalone token
    pre = d[off-1:off]
    post = d[off+len(m.group()):off+len(m.group())+1]
    print(hex(off), repr(m.group().decode()), "prev=", pre, "next=", post)
