import struct
p = r"signed\PD2338B_A_14.0.17.2.W10.V000L1\init_boot.img"
d = open(p,'rb').read()
orig, voff, vsize = struct.unpack_from(">QQQ", d, len(d)-64+12)
print("orig",orig,"voff",hex(voff),"vsize",vsize)
v = d[voff:voff+vsize]
print("magic", v[:4], "auth", struct.unpack_from(">Q",v,12)[0], "aux", struct.unpack_from(">Q",v,20)[0], "algo", struct.unpack_from(">I",v,28)[0])
# find descriptors start
start = 256 + struct.unpack_from(">Q",v,12)[0]
print("desc start", hex(start))
o = start
while o < len(v)-16:
    tag, n = struct.unpack_from(">QQ", v, o)
    if tag > 4 or n == 0 or o+16+n > len(v): break
    print(f"desc at {hex(o)} tag={tag} n={n}")
    body = v[o+16:o+16+n]
    if tag == 2:
        isz = struct.unpack_from(">Q", body, 0)[0]
        alg = body[8:40].rstrip(b"\0")
        pnl, sl, dl, fl = struct.unpack_from(">IIII", body, 40)
        print(f"   image_size={isz} alg={alg} name_len={pnl} salt_len={sl} digest_len={dl} flags={fl}")
        print("   body hex:", body[:120].hex())
    elif tag == 0:
        pnl, vl = struct.unpack_from(">QQ", body, 0)
        print(f"   prop key={body[16:16+pnl]!r} val={body[16+pnl:16+pnl+vl]!r}")
    o += 16 + n
    if o % 8: o += 8 - (o % 8)
print("end", hex(o), "vsize", vsize)
print("pk at", [hex(i) for i in range(len(v)) if v.startswith(bytes.fromhex('000008007a610ae7ba3a0666'), i)])
