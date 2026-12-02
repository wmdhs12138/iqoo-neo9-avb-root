import struct, hashlib
p = r"flash\init_boot_ksu_signed.img"
d = open(p,'rb').read()
orig, voff, vsize = struct.unpack_from(">QQQ", d, len(d)-64+12)
print("size", len(d), "orig", orig, hex(orig), "voff", hex(voff), "vsize", vsize, "voff==orig", voff==orig)
v = d[voff:voff+vsize]
auth, aux = struct.unpack_from(">QQ", v, 12)
print("auth", auth, "aux", aux, "descStart", hex(256+auth), "auxEnd", hex(256+auth+aux))
o = 256+auth
while o < len(v)-16:
    tag, n = struct.unpack_from(">QQ", v, o)
    if tag>4 or n==0 or o+16+n>len(v): break
    body = v[o+16:o+16+n]
    if tag==2:
        isz = struct.unpack_from(">Q", body, 0)[0]
        pnl, sl, dl, fl = struct.unpack_from(">IIII", body, 40)
        name = body[116:116+pnl]
        salt = body[116+pnl:116+pnl+sl]
        dig = body[116+pnl+sl:116+pnl+sl+dl]
        calc = hashlib.sha256(salt + d[:isz]).digest()
        print(f"hash desc: image_size={isz} name={name} salt_len={sl} digest={dig.hex()[:16]} calc_ok={calc==dig}")
    print(f"  {hex(o)} tag={tag} n={n}")
    o += 16+n
    if o%8: o += 8-(o%8)
pkpos = [i for i in range(len(v)) if v.startswith(bytes.fromhex('00000800'), i)]
print("pk candidates in vbmeta:", [hex(i) for i in pkpos])
print("tail after content: content_end=", hex(orig), "vbmeta begins at", hex(voff))
