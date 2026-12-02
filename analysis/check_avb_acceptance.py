#!/usr/bin/env python3
"""
离线预判：ABL 会不会接受这份 avbroot 自签名的 vbmeta。

依据（来自 analysis/devinfo-vs-bl-lock.md 的逆向结果）：
  * ABL 内嵌 OEM AVB 公钥（520 字节，RSA-2048）在 LinuxLoader.efi 偏移 0xB73D4；
  * devinfo 里的 user key：长度在 0x94（u32 LE），公钥在 0x98（最多 2048 字节）；
  * ABL 的 ValidateVbmetaPublicKey（约 0x74338）把 vbmeta 公钥同时比对
    内嵌 OEM 公钥 与 devinfo user key，任意命中即视为 trusted：
        OutIsTrusted=1            -> 走 OEM 信任（锁定 = green）
        UserKey=1                 -> 锁定 + 自定义 key 也可信（通常 yellow）
  * 若 is_unlocked（devinfo 0x0D）= 1，ABL 对校验失败是容忍的（orange）。

用法：
  python check_avb_acceptance.py --devinfo ..\\modified\\devinfo_oem_with_userkey.img ^
                                 --vbmeta  ..\\signed\\PD2338B_A_14.0.17.2.W10.V000L1\\vbmeta.img
"""

import argparse
import hashlib
import os
import struct
import subprocess
import sys

OEM_KEY_OFFSET = 0xB73D4          # LinuxLoader.efi 内嵌 OEM AVB 公钥
OEM_KEY_LEN = 520
DEVINFO_SIZE = 0x1000


def parse_vbmeta(path, avbroot=None):
    """取 vbmeta 的公钥（用 avbroot avb info，避免手写头解析出错）。"""
    d = open(path, "rb").read()
    if d[:4] != b"AVB0":
        raise SystemExit(f"{path}: 不是 AVB vbmeta（magic={d[:4]!r}）")

    if avbroot:
        import re
        out = subprocess.run([avbroot, "avb", "info", "-i", path],
                             capture_output=True, text=True).stdout
        m = re.search(r'public_key: "([0-9a-f]+)"', out)
        if m:
            pk = bytes.fromhex(m.group(1))
            alg = re.search(r'algorithm_type: (\w+)', out)
            return pk, (alg.group(1) if alg else "?"), out

    # 兜底：按打包布局手解析
    def u32(off):
        return struct.unpack(">I", d[off:off + 4])[0]

    def u64(off):
        return struct.unpack(">Q", d[off:off + 8])[0]

    algo = u32(28)
    pk_off, pk_size = u64(64), u64(72)
    return d[pk_off:pk_off + pk_size], algo, ""


def parse_devinfo(path):
    d = open(path, "rb").read()
    if len(d) != DEVINFO_SIZE:
        raise SystemExit(f"{path}: 大小 {len(d)} != {DEVINFO_SIZE}")
    if d[:13] != b"ANDROID-BOOT!":
        raise SystemExit(f"{path}: magic 不对")
    is_unlocked = d[0x0D] & 1
    is_critical = d[0x0E] & 1
    verity_mode = d[0x90] & 1
    key_len = struct.unpack("<I", d[0x94:0x98])[0]
    key = d[0x98:0x98 + min(key_len, 0x800)] if 0 < key_len <= 0x800 else b""
    return dict(is_unlocked=is_unlocked, is_critical=is_critical,
                verity_mode=verity_mode, key_len=key_len, key=key)


def avb_digest(avbroot, vbmeta):
    try:
        out = subprocess.run([avbroot, "avb", "digest", "-i", vbmeta],
                             capture_output=True, text=True, check=True).stdout
        return out.strip().splitlines()[-1].strip()
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--devinfo", required=True)
    ap.add_argument("--vbmeta", required=True)
    ap.add_argument("--abl", default=os.path.join(os.path.dirname(__file__), "LinuxLoader.efi"))
    ap.add_argument("--avbroot", default=os.path.join(os.path.dirname(os.path.dirname(__file__)),
                                                      "avbroot-3.39.1-x86_64-pc-windows-msvc", "avbroot.exe"))
    args = ap.parse_args()

    dev = parse_devinfo(args.devinfo)
    pk, algo, _ = parse_vbmeta(args.vbmeta, args.avbroot if os.path.exists(args.avbroot) else None)

    abl = open(args.abl, "rb").read()
    oem_key = abl[OEM_KEY_OFFSET:OEM_KEY_OFFSET + OEM_KEY_LEN]

    matches_oem = (pk == oem_key)
    matches_user = (dev["key_len"] == len(pk) and dev["key"] == pk)

    print(f"devinfo : {args.devinfo}")
    print(f"  is_unlocked={dev['is_unlocked']}  is_unlock_critical={dev['is_critical']}  verity_mode={dev['verity_mode']}")
    print(f"  user key : len={dev['key_len']}  sha256={hashlib.sha256(dev['key']).hexdigest()[:16]}...")
    print(f"vbmeta  : {args.vbmeta}")
    print(f"  algo={algo}  pubkey len={len(pk)}  sha256={hashlib.sha256(pk).hexdigest()[:16]}...")
    print(f"  OEM key 命中: {matches_oem}   devinfo user key 命中: {matches_user}")

    if dev["is_unlocked"]:
        verdict = "ORANGE：解锁态，ABL 容忍校验失败（自签名可用，但不看 key）"
    elif matches_oem:
        verdict = "GREEN：OEM 公钥命中（锁定 + 原厂签名）"
    elif matches_user:
        verdict = "YELLOW：锁定 + 自定义 key 命中 devinfo user key，ABL 视为 trusted（预期可启动）"
    else:
        verdict = "RED：锁定且 key 既不匹配 OEM、也不匹配 devinfo user key -> 验签失败，会被拦"
    print(f"预判    : {verdict}")

    if os.path.exists(args.avbroot):
        dg = avb_digest(args.avbroot, args.vbmeta)
        if dg:
            print(f"vbmeta digest（开机后 ro.boot.vbmeta.digest 应等于此值）: {dg}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
