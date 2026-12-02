# AVB 重签原型：验证"剥离旧 footer → 用我们的 key 重签"能否复现已知镜像
import struct, hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

KEY = r"signed\PD2338B_A_14.0.17.2.W10.V000L1\avb-plaintext.pem"
key = serialization.load_pem_private_key(open(KEY,'rb').read(), password=None)

def parse_footer(img):
    f = img[-64:]
    assert f[:4] == b"AVBf", f[:4]
    orig, voff, vsize = struct.unpack_from(">QQQ", f, 12)
    return orig, voff, vsize

def resign(img):
    """img: 完整分区镜像（含旧 footer）→ 返回用我们的 key 重签后的镜像"""
    orig, voff, vsize = parse_footer(img)
    raw = img[:orig]
    vb = bytearray(img[voff:voff+vsize])
    # 解析 header（紧凑布局）
    algo = struct.unpack_from(">I", vb, 28)[0]
    hash_off, hash_size = struct.unpack_from(">QQ", vb, 32)
    sig_off, sig_size = struct.unpack_from(">QQ", vb, 48)
    pk_off, pk_size = struct.unpack_from(">QQ", vb, 64)
    aux_size = struct.unpack_from(">Q", vb, 20)[0]
    desc_off, desc_size = struct.unpack_from(">QQ", vb, 96)
    assert algo == 1 and hash_size == 32 and sig_size == 256, (algo, hash_size, sig_size)

    # 重算 hash 描述符的 digest（用描述符里原有的 salt）
    desc = bytes(vb[desc_off:desc_off+desc_size])
    o = 0
    new_desc = bytearray(desc)
    found = False
    while o + 16 <= len(desc):
        tag, n = struct.unpack_from(">QQ", desc, o)
        body = desc[o+16:o+16+n]
        if tag == 2:  # hash descriptor
            image_size = struct.unpack_from(">Q", body, 0)[0]
            name_len, salt_len, dig_len, flags = struct.unpack_from(">IIII", body, 40)
            salt = body[56+name_len:56+name_len+salt_len]
            d = hashlib.sha256(salt + raw[:image_size]).digest()
            assert image_size == orig, (image_size, orig)
            new_desc[o+16+56+name_len:o+16+56+name_len+salt_len] = salt
            new_desc[o+16+56+name_len+salt_len:o+16+56+name_len+salt_len+d] = d
            found = True
        o += 16 + n
        if o % 8: o += 8 - (o % 8)
    assert found
    vb[desc_off:desc_off+desc_size] = new_desc

    # 换公钥
    pkmd = open(r"signed\PD2338B_A_14.0.17.2.W10.V000L1\avb_pkmd.bin","rb").read()
    assert len(pkmd) == pk_size == 520
    vb[pk_off:pk_off+pk_size] = pkmd

    # 重算 header hash：header(256) + aux + descriptors
    h = hashlib.sha256()
    h.update(vb[:256])
    h.update(vb[256+struct.unpack_from(">Q", vb, 12)[0]:256+struct.unpack_from(">Q", vb, 12)[0]+aux_size])
    h.update(vb[desc_off:desc_off+desc_size])
    digest = h.digest()
    sig = key.sign(digest, padding.PKCS1v15(), hashes.SHA256())
    vb[hash_off:hash_off+32] = digest
    vb[sig_off:sig_off+256] = sig

    out = bytearray(img)
    out[voff:voff+vsize] = vb
    return bytes(out)

# 测试1：把已签名的 boot.img 再重签一次，应逐字节相同
orig = open(r"signed\PD2338B_A_14.0.17.2.W10.V000L1\boot.img","rb").read()
re1 = resign(orig)
print("resign(signed boot) identical:", re1 == orig, " len:", len(re1))
if re1 != orig:
    for i in range(len(orig)):
        if re1[i] != orig[i]:
            print("first diff at", hex(i)); break
