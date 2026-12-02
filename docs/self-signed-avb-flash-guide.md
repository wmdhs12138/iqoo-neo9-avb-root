# iQOO Neo 9（PD2338）自签名 AVB 镜像刷机教程

> **适用机型**：iQOO Neo 9（V2338A / PD2338B），SM8550，OriginOS 14.1 / Android 14，固件 `PD2338B_A_14.0.17.2.W10.V000L1`
> **目标**：Bootloader 保持**锁定**，但让它信任**你自己的 AVB 公钥**，从而能启动自签名镜像（`yellow` 状态），并在其上做持久 root。
> **前提**：你需要某种能写入分区的手段（临时 root 的 `dd`，或 EDL/firehose）。本教程走的是 **root + dd** 路线，全程不进 fastboot、不解锁 BL。
> **配套材料**：逆向分析见 `analysis/devinfo-vs-bl-lock.md`，实机记录见 `flash/RUNBOOK.md`、`flash/RESULT.md`。

---

## 0. 三十秒版

```
① 生成 RSA-2048 key → 用 avbroot 重签整包 → 提取 7 个自签名镜像
② 把 devinfo 改成“锁定 + 写入 user key”（0x94=520，0x98=公钥）
③ root 下 dd：devinfo + vbmeta/vbmeta_system/boot/init_boot/vendor_boot/dtbo/recovery
④ 重启 → ro.boot.verifiedbootstate = yellow  ⇒ ABL 接受了你的 key
⑤ 要持久 root：KernelSU 补丁 init_boot → 用同一把 key 重签 → dd 回 init_boot_b → 重启
```

这条路之所以成立，核心就一句话：**锁定状态下 ABL 不只看内嵌 OEM 公钥，还会看 devinfo 里你写进去的 user key；链描述符只登记公钥，不登记 hash。**

---

## 1. 原理

### 1.1 AVB 链长什么样

Android Verified Boot 是层层签名的树：

```
                 ┌─────────────────────────────┐
   devinfo ─────▶│ sys.oem_unlock_allowed 等    │  （不参与 AVB 链）
                 └─────────────────────────────┘
                                │ 决定“要不要验、失败要不要容忍”
                                ▼
        vbmeta（主）  ── chain 描述符 ──▶  boot / init_boot / vendor_boot
          │                                recovery / dtbo / vbmeta_system
          │                                   │
          │                                   └─ 各分区尾部有自己的 vbmeta（hash 描述符）
          └─ 自身签名（RSA-2048/SHA-256）
                                
        vbmeta_system ── hashtree 描述符 ──▶ system / vendor / product / odm …
```

两个关键点：

1. **chain 描述符里只有「子分区 vbmeta 的公钥」**，没有子分区内容的 hash；
2. **内容的 hash 在子分区自己的 vbmeta footer 里**（`partition_name`、`image_size`、`salt`、`root_digest`），由同一个 key 签名。

所以：**替换某个分区的内容，只需要用同一把 key 重签该分区自己的 footer，主 vbmeta 完全不用动。**

### 1.2 锁定时，ABL 怎么判断“这把 key 可不可信”

ABL（本机是 QCOM UEFI `LinuxLoader`，SM8550）里的 `validate_vbmeta_public_key`（偏移 `0x74338`）做两件事：

```
if (vbmeta.public_key == 内嵌 OEM 公钥 @ABL 0xB73D4)  -> trusted（green）
else if (vbmeta.public_key == devinfo 里的 user key)   -> trusted（yellow，锁定）
else                                                   -> 拒绝（red）
```

- 内嵌 OEM 公钥：ABL 镜像里偏移 `0xB73D4`，520 字节（`00000800bb7004e9…`，sha256 `4bdf3ccd…`）；
- user key：**devinfo 分区偏移 `0x98`**，长度在 `0x94`（u32 LE，最大 2048）。

### 1.3 `avb_custom_key` 到底做了什么

`fastboot flash avb_custom_key <avb_pkmd.bin>` 在 ABL 里走 `StoreUserKey`：

```
检查 devinfo 已初始化（magic 正确）
检查 key 长度 <= 2048
CopyMem(devinfo + 0x98, key, len)
devinfo[0x94] = len
把整个 0xC90 字节 devinfo 写回分区
```

也就是说：**`avb_custom_key` 只是“把公钥写进 devinfo”的一个封装命令**。
本教程在没有 fastboot 写权限的情况下，直接 `dd` 一份构造好的 devinfo，效果完全等价（本机已实测）。

### 1.4 devinfo 结构（本机实测，4096 字节分区）

| 偏移 | 大小 | 字段 | 说明 |
|---|---|---|---|
| `0x00` | 13 | `magic` | `"ANDROID-BOOT!"` |
| `0x0D` | 1 | `is_unlocked` | 1=解锁，0=锁定 |
| `0x0E` | 1 | `is_unlock_critical` | critical 分区是否可写 |
| `0x0F` | 1 | `charger_screen_enabled` | 关机充电屏 |
| `0x90` | 1 | `verity_mode` | 1=enforcing |
| `0x94` | 4 | `user_public_key_length` | `avb_custom_key` 写入的长度 |
| `0x98` | ≤2048 | `user_public_key` | `avb_custom_key` 写入的公钥 |
| `0x898` | 256 | `rollback_index[32]` | 回滚计数（u64×32） |
| `0xC88` | 8 | 可选 cookie `0x57575757` | 本机未置位 |
| 结构总长 | `0xC90` | — | 分区 4096，尾部 `0x370` 未用 |

> 注意：网上大量“devinfo 解锁”教程给的是老 LK 结构（`0x0E=is_tampered`、`0x0F=is_unlock_critical`）。**本机 ABL 的 `0x0E` 是 is_unlock_critical、`0x0F` 是充电屏**，照抄会写错字段。

### 1.5 为什么“只改 devinfo 解锁”不行

解锁状态不是 devinfo 一个字节说了算。本机 ABL 里有一整套 **unlock2 令牌** 机制：

- 启动时（`0x1C4E8`）会读 devinfo 的 `is_unlocked`，再走 vivo 服务器签发的 `unlock2` 令牌验签（密钥 `hedgehog` 在 ABL 内嵌）；
- **devinfo 说 unlocked、但令牌验不过** → 打印 `device is unlock,do not allow boot!` → 调用 `0x50100` 写 `RESET_PARAM` 并复位；
- 所以直接刷“解锁版 devinfo”只会得到 boot loop，不能真正解锁。

**这正是本教程的立足点**：我们不去伪造“解锁”，而是保持 `is_unlocked=0`，只在 devinfo 里放一把 **user key**——这条路 ABL 是合法支持的（`validate_vbmeta_public_key` 的 user key 分支），不会触发 unlock2 检查的拦截。

### 1.6 颜色语义

| 状态 | 含义 |
|---|---|
| `green` | 锁定 + OEM 公钥 |
| **`yellow`** | **锁定 + 自定义公钥被接受（本教程目标）** |
| `orange` | 已解锁（跳过校验） |
| `red` | 校验失败（会卡启动/回 fastboot） |

---

## 2. 为什么这台机器能走通（证据）

不是所有机器都支持“锁定 + 自定义 key”，本机可行有以下几条硬证据：

1. **ABL 与 OTA 字节一致**：手机 `abl_b`（`/dev/block/sde39`）前 4,202,496 字节 md5 =
   `5a0bed2b35399f08a3603edd6da6f847` = OTA `abl.img` 的 md5 → 下面所有分析就是实机代码。
2. **user key 分支真实存在**：`0x74338` 里先 `GetUserKey`（devinfo `0x94/0x98`），命中则 `*out = 1`；不命中再比对内嵌 OEM 公钥（`0x744A4–0x744C0`）。
3. **chain 描述符只存公钥**：`vbmeta` 的 `init_boot` 描述符内容为 `rollback_index_location=18 + partition_name + public_key`，无 hash → 换 init_boot 不用动 vbmeta。
4. **devinfo 可写**：`blockdev --getro /dev/block/by-name/devinfo` = `0`；其余目标分区是 `1`，但 `blockdev --setrw` 可以清掉（已实测，可恢复）。
5. **空间足够**：init_boot 原始数据 2.3 MB，分区 8 MB，vbmeta footer 1.6 KB，余量约 6 MB。

---

## 3. 准备

### 3.1 工具与材料

| 材料 | 说明 |
|---|---|
| 原厂 full OTA | `PD2338B_A_14.0.17.2.W10.V000L1-update-full.zip` |
| `avbroot` | 3.39.1（Windows x86_64 版即可） |
| 一台能 `adb` + 有 root 的手机 | 临时 root（KernelSU 越狱模式 / 漏洞 root）皆可 |
| 备份 | devinfo、boot、vbmeta、init_boot、vendor_boot、dtbo、recovery 的原厂镜像 |

### 3.2 生成自己的 key

```powershell
avbroot key generate-key -o avb.key -t rsa2048
avbroot key encode-avb -k avb.key -o avb_pkmd.bin      # ← 这个 520 字节就是要写进 devinfo 的公钥
avbroot key generate-key -o ota.key -t rsa2048
avbroot key generate-cert -k ota.key -o ota.crt
```

- `avb.key`：AVB 签名私钥（RSA-2048，与 OEM 一致，避免算法不匹配）；
- `avb_pkmd.bin`：AVB 编码的公钥（`4 字节位长 + 模数 + 指数`，共 520 B）；
- `ota.key/ota.crt`：重签 OTA zip 用（只影响 OTA 包签名，不影响设备信任）。

### 3.3 重签固件、提取镜像

```powershell
avbroot ota patch -i PD2338B_A_14.0.17.2.W10.V000L1-update-full.zip `
                  -o patched.zip `
                  --key-avb avb.key --key-ota ota.key --cert-ota ota.crt

avbroot ota extract -i patched.zip -d signed `
  -p vbmeta -p vbmeta_system -p boot -p init_boot -p vendor_boot -p recovery -p dtbo
```

产物（本机实测值，可当对照）：

| 镜像 | 大小 | md5 |
|---|---|---|
| `vbmeta.img` | 65,536 | `dd68a701e315f710650a0a8f3c50f2d1` |
| `vbmeta_system.img` | 65,536 | `eb5b24d54cc89c50ebd55ce2d018c995` |
| `boot.img` | 100,663,296 | `67a96d7003bcda715175bda19e55ee28` |
| `init_boot.img` | 8,388,608 | `5aadf67404ba0db56d62924b62a75bc9` |
| `vendor_boot.img` | 134,217,728 | `42cf6fac20f2918fadb9a67e9fd7c3f4` |
| `dtbo.img` | 25,165,824 | `afd4d3a370b233d2a76d7395179651c4` |
| `recovery.img` | 201,326,592 | `94cf3f09540f24c26bf915cf9c974f32` |

### 3.4 离线核对（刷之前必须做）

```powershell
# 1) 全链签名 + hash 校验（在同一目录放齐 7 个镜像）
avbroot avb verify -i vbmeta.img -p avb_pkmd.bin

# 2) vbmeta 指纹（开机后与 ro.boot.vbmeta.digest 对照）
avbroot avb digest -i vbmeta.img

# 3) 预判 ABL 是否接受（比对 ABL 内嵌 OEM key 与 devinfo user key）
python analysis\check_avb_acceptance.py --devinfo modified\devinfo_oem_with_userkey.img --vbmeta signed\vbmeta.img
```

第 3 个脚本会告诉你结果：`GREEN / YELLOW / ORANGE / RED`，以及 digest 参考值。

### 3.5 设备基线与备份

```powershell
adb shell "getprop ro.boot.slot_suffix; getprop ro.boot.verifiedbootstate"
adb shell "su -c 'blockdev --getsize64 /dev/block/by-name/devinfo'"                 # 4096

# 备份原厂 devinfo（先写到 /sdcard 再 pull，避免二进制经 stdout 被转换）
adb shell "su -c 'dd if=/dev/block/by-name/devinfo of=/sdcard/devinfo_orig.img bs=4096 count=1'"
adb pull /sdcard/devinfo_orig.img devinfo_orig.img
```

本机基线（供对照）：

- slot：`_b`（下面全部写 `*_b`）
- `ro.boot.verifiedbootstate`：`green`、`locked`
- devinfo md5：`21c84eb65fa9af765452fea7f0c1a3f2`

### 3.6 构造“锁定 + user key”的 devinfo

以原厂 devinfo 为底，只改 `0x94`/`0x98`：

```python
import struct
d = bytearray(open("devinfo_orig.img", "rb").read())      # 4096 B
pk = open("avb_pkmd.bin", "rb").read()                    # 520 B
assert len(pk) == 520
d[0x0D] = 0                                                # is_unlocked = 0（保持锁定）
d[0x0E] = 0                                                # is_unlock_critical = 0
d[0x94:0x98] = struct.pack("<I", len(pk))                  # 0x208
d[0x98:0x98+len(pk)] = pk
open("devinfo_oem_with_userkey.img", "wb").write(d)
```

产物 md5：`422aae5d960e4c7b5ad31ab06437269f`（本机实测）。

> 安全验证：这个镜像**不会**改变 OEM 信任（OEM 镜像仍能启动），可以先单独刷它、重启确认还是 `green`，再继续。

---

## 4. 刷机（推荐路线：root + dd，全程锁定）

### 4.1 写入 devinfo

```bash
adb shell "mkdir -p /sdcard/flash"
adb push devinfo_oem_with_userkey.img /sdcard/flash/
adb shell "su -c 'dd if=/sdcard/flash/devinfo_oem_with_userkey.img of=/dev/block/by-name/devinfo bs=4096; sync'"
adb shell "su -c 'dd if=/dev/block/by-name/devinfo bs=4096 count=1 2>/dev/null | md5sum'"
# 必须 == 422aae5d960e4c7b5ad31ab06437269f
```

### 4.2 写入 7 个镜像（顺序无所谓，但必须全部写完再重启）

```bash
# 以 boot_b 为例（每个分区照此办理：setrw → dd → sync → setro）
adb shell "su -c 'blockdev --setrw /dev/block/by-name/boot_b; dd if=/sdcard/flash/boot.img of=/dev/block/by-name/boot_b bs=4096; sync; blockdev --setro /dev/block/by-name/boot_b'"

# 回读校验（count = 镜像大小 / 4096）
adb shell "su -c 'dd if=/dev/block/by-name/boot_b bs=4096 count=24576 2>/dev/null | md5sum'"
# 必须 == 67a96d7003bcda715175bda19e55ee28
```

分区 ↔ 镜像 ↔ 回读 md5：

| 分区 | 镜像 | 回读 md5 |
|---|---|---|
| `vbmeta_b` | `vbmeta.img` | `dd68a701…` |
| `vbmeta_system_b` | `vbmeta_system.img` | `eb5b24d5…` |
| `boot_b` | `boot.img` | `67a96d70…` |
| `init_boot_b` | `init_boot.img` | `5aadf674…` |
| `vendor_boot_b` | `vendor_boot.img` | `42cf6fac…` |
| `dtbo_b` | `dtbo.img` | `afd4d3a3…` |
| `recovery_b` | `recovery.img` | `94cf3f09…` |

> ⚠️ 7 个必须**同 key、同批**写入：`vbmeta` 的 chain 覆盖它们，缺一个或版本不一致 = red。

### 4.3 重启验收

```powershell
adb reboot
# 开机后：
adb shell "getprop ro.boot.verifiedbootstate"     # 期望 yellow
adb shell "getprop ro.boot.vbmeta.device_state"   # locked
adb shell "getprop ro.boot.vbmeta.digest"         # 与 3.4 的 avb digest 一致
```

`yellow` + `locked` 同时成立，就说明 **ABL 接受了你的自签名链**。

### 4.4 持久 root（可选，但推荐）

AVB 通过 ≠ root。要持久 root，把 KernelSU 打进 init_boot 的 ramdisk，**并用同一把 key 重签**：

1. KernelSU 管理器 → 安装 → 选择文件 → 选 **纯 init_boot 镜像**（不带 AVB footer 的 raw，2.3 MB）→ 生成 `kernelsu_patched_*.img`；
2. 拉回电脑，用现有 TOML 重签（保留 salt / partition_name / key）：

```powershell
avbroot avb unpack -i signed\init_boot.img --output-info analysis\init_boot.toml --output-raw analysis\init_boot_raw.img
avbroot avb pack --input-info analysis\init_boot.toml --input-raw analysis\init_boot_patched.img `
                 --output flash\init_boot_ksu_signed.img `
                 --key avb.key --force
avbroot avb verify -i flash\init_boot_ksu_signed.img -p avb_pkmd.bin
```

3. dd 回 `init_boot_b`，回读 md5 后重启。

本机实测：补丁 ramdisk `2,303,046 → 2,799,606` 字节，重签后 md5 `1ce093ee9ff30b93fe319f41b7ff43dc`。

> 为什么不用改 vbmeta：`init_boot` 的 chain 描述符只登记公钥；新 init_boot 的 hash 在它自己的 footer 里，我们重签时已重算。
> 注意：KernelSU 的 `kernelsu.ko` vermagic 可能与内核不同（本机 5.15.202 vs 5.15.137），ksuinit 会改写 vermagic；即使模块加载失败，系统仍会正常启动（只是没 root），不会变砖。

### 4.5 备选：fastboot 路线（不推荐）

理论上也可以：构造“解锁 + user key”的 devinfo（`0x0D=1`）→ 重启进 fastboot → `fastboot flash` 7 个镜像 → 再写回“锁定 + user key”的 devinfo。但：

- `fastboot flash devinfo` 是否被 vivo 白名单允许**未知**（本机未验证）；
- 一旦写不回去，就会停在“解锁但无 unlock2 令牌”的状态，只能 EDL 救；
- 而 `is_unlocked=1` 时 ABL 本来就容忍校验失败，你在 fastboot 里刷完也没法验证 key 是否被接受，**测不出东西**。

所以本教程用 root + dd：devinfo 始终是 `locked + user key`，不触发 unlock2 拦截。

---

## 5. 验证

| 检查 | 命令 | 期望 |
|---|---|---|
| 启动状态 | `getprop ro.boot.verifiedbootstate` | **yellow** |
| BL 状态 | `getprop ro.boot.vbmeta.device_state` | `locked` |
| verity | `getprop ro.boot.veritymode` | `enforcing` |
| vbmeta 指纹 | `getprop ro.boot.vbmeta.digest` | = 本地 `avbroot avb digest` |
| root | `su -c id` | `uid=0 … context=u:r:ksu:s0` |
| 模块 | `su -c 'ksud module list'` | 已启用 |

**digest 说明**：`ro.boot.vbmeta.digest` 是对「主 vbmeta + 所有链式 vbmeta」的 SHA-256。换了 init_boot 后它会变（本机 `9747fa57…` → `2219bcf7…`），这是正常的；复算方法：把新的 init_boot 放进同目录后 `avbroot avb digest -i vbmeta.img`，应完全一致。

**失败排查**：

| 现象 | 原因 | 处理 |
|---|---|---|
| red / 卡 boot | 某个分区没写、或写的是 OEM 签名版 | 全部重刷成同一把 key 的镜像 |
| red 且只换了 init_boot | 用了 OEM 签名的 init_boot（chain 公钥不符） | 用同 key 重签的 init_boot |
| boot loop 到 fastboot | devinfo 是 unlocked 但没有 unlock2 令牌 | 写回锁定 + userkey |
| 无 root | KernelSU 模块 vermagic 不匹配 | 换匹配内核的 `kernelsu.ko` 重新补丁 |

---

## 6. 回滚

| 回滚对象 | 文件 | md5 |
|---|---|---|
| devinfo | `backups/devinfo.img` | `21c84eb65fa9af765452fea7f0c1a3f2` |
| init_boot（保持 yellow） | `signed/init_boot.img` | `5aadf67404ba0db56d62924b62a75bc9` |
| 其余原厂镜像 | `backups/*_b.img` | 见 `flash/RUNBOOK.md` |

回滚命令与写入相同（`blockdev --setrw` + `dd`）。如果已经无法开机 → **EDL/firehose** 写回 devinfo + 镜像。

> 注意：回滚 init_boot 时**不要**用 OEM 原厂镜像（会与自定义 chain 公钥不符），要用同 key 重签的原版。

---

## 7. 常见坑

1. **刷了未重签的补丁**（KernelSU 直接产出的 img）→ hash 不符 → red；
2. **用 OEM 备份替换 init_boot** → chain 公钥不符 → red；
3. **只改 devinfo 想解锁** → `do not allow boot!` + RESET_PARAM 循环；
4. **分区 ro=1 直接 dd** → 写不进去，必须先 `blockdev --setrw`；
5. **忘了 `sync`** → 断电/重启后内容不完整；
6. **OTA 自动更新** → 会把分区写回原厂，建议用 OTA 阻断模块（本仓库 `modules/vivo_ota_blocker.zip`）；
7. **把 digest 变化当成失败** → 换 init_boot 后 digest 必变，只要与本地复算一致就正常。

---

## 8. 附录

### 8.1 ABL 关键地址（LinuxLoader.efi，14.0.17.2）

| 地址 | 作用 |
|---|---|
| `0xB73D4` | 内嵌 OEM AVB 公钥（520 B） |
| `0x74338` | `validate_vbmeta_public_key`（判 trusted / user key） |
| `0x74484–0x744D4` | 与 devinfo user key 比对 |
| `0x744A4–0x744C0` | 与内嵌 OEM 公钥比对 |
| `0x1C4E8` | 开机 unlock-token 交叉校验（unlock2） |
| `0x50100` | 写 `RESET_PARAM` 并复位（`do not allow boot`） |
| `0x945BC` | fastboot 刷写总闸门（`is_unlocked`） |
| `0x91E70 / 0x92630` | critical 分区额外闸门（`is_unlock_critical`） |
| `0x319D0` / `0x31A50` / `0x31B20` | devinfo `0x0D/0x0E/0x0F` 读取 |

### 8.2 devinfo 关键值（本机）

| 文件 | md5 | 用途 |
|---|---|---|
| `backups/devinfo.img` | `21c84eb65fa9af765452fea7f0c1a3f2` | 原厂（绿） |
| `modified/devinfo_unlocked.img` | `f24b3ba417c6570164c91d22dbd087ea` | 解锁态（不可用于真解锁） |
| `modified/devinfo_unlocked_with_userkey.img` | `32aae4515f23a5939e1c4786a70b9f73` | 解锁 + key（fastboot 路线用） |
| `modified/devinfo_oem_with_userkey.img` | `422aae5d960e4c7b5ad31ab06437269f` | **锁定 + key（本教程用）** |

### 8.3 本机结果留档

- `ro.boot.verifiedbootstate` = `yellow`
- `ro.boot.vbmeta.device_state` = `locked`
- `ro.boot.vbmeta.digest` = `2219bcf793872841da5ee2298a1fbce33d6643839853bb77a9d907cf6f15b418`（含新 init_boot）
- KernelSU LKM 持久 root，`su` 可用

---

*本教程基于 2026-11-18/19 在 PD2338B（14.0.17.2）上的实机操作与 ABL 逆向整理；换固件版本需重新核对 ABL 偏移与 chain 结构。*
