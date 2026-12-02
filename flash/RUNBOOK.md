# 刷机 Runbook — PD2338B / slot `_b` / 14.0.17.2

> 目标：把自签名（avbroot 自定义 key）镜像写入 `_b` 槽，devinfo 保持“锁定 + 自定义 AVB 公钥”，
> 使 ABL 走 `ValidateVbmetaPublicKey` 的 user-key 分支接受镜像，开机为 `yellow`。
>
> 已确认事实（2026-11-18）：
> - 手机 `abl_b` 与 OTA `abl.img` **字节一致**（md5 `5a0bed2b35399f08a3603edd6da6f847`）
> - devinfo 现为原厂（md5 `21c84eb65fa9af765452fea7f0c1a3f2`），`verifiedbootstate=green`、`locked`、slot=`_b`
> - devinfo 可写（ro=0）；其余目标分区 ro=1，但 `blockdev --setrw` 可清除（已实测，可恢复）
> - 全链 `avb verify` 通过；`devinfo_oem_with_userkey.img` 的 user key 与 vbmeta 公钥一致
> - 离线预判：锁定 + user key ⇒ **YELLOW（预期可启动）**

---

## 0. 前置确认（开始前必须满足）

- [ ] **EDL / firehose 可用**（唯一兜底；vivo 可能要求授权工具）
- [ ] 电量 > 50%，全程插线，过程中不动数据线
- [ ] 已接受：阶段 B 中途失败可能导致无法开机，只能 EDL 回滚
- [ ] 不再接受系统 OTA（会把分区写回原厂）

---

## 1. 物料 md5（本地 → 手机 `/sdcard/flash/`）

| 文件 | md5 | 大小 | 目标分区 |
|---|---|---|---|
| `devinfo_oem_with_userkey.img` | `422aae5d960e4c7b5ad31ab06437269f` | 4096 | `devinfo` |
| `vbmeta.img` | `dd68a701e315f710650a0a8f3c50f2d1` | 65536 | `vbmeta_b` |
| `vbmeta_system.img` | `eb5b24d54cc89c50ebd55ce2d018c995` | 65536 | `vbmeta_system_b` |
| `boot.img` | `67a96d7003bcda715175bda19e55ee28` | 100663296 | `boot_b` |
| `init_boot.img` | `5aadf67404ba0db56d62924b62a75bc9` | 8388608 | `init_boot_b` |
| `vendor_boot.img` | `42cf6fac20f2918fadb9a67e9fd7c3f4` | 134217728 | `vendor_boot_b` |
| `dtbo.img` | `afd4d3a370b233d2a76d7395179651c4` | 25165824 | `dtbo_b` |
| `recovery.img` | `94cf3f09540f24c26bf915cf9c974f32` | 201326592 | `recovery_b` |

回滚物料（本地 `backups/`，已备份）：

| 文件 | md5 |
|---|---|
| `devinfo.img` | `21c84eb65fa9af765452fea7f0c1a3f2` |
| `vbmeta_b.img` | `b9c9225d8a86726ccd7c3571c24fb524` |
| `vbmeta_system_b.img` | `980d59ed95923a3e0728d687ab1d5f4a` |
| `boot_b.img` | `b7cda2bb23d6bc61d6ace4d2b95efb6a` |
| `init_boot_b.img` | `e8a74e69c4c302b95dae7e2708f60c02` |
| `vendor_boot_b.img` | `56ffddc1f1978ffe518ccec1faae2b9f` |
| `dtbo_b.img` | `730eb1a85956c15f38c79a6f41b7bb6f` |
| `recovery_b.img` | `e8e8ff88205b1d1e1751bd71994f3d42` |

预期 `ro.boot.vbmeta.digest`（自签名 vbmeta）：`9747fa579c31b1b89fb57ef4ea19bb7e095c5c507f9e95b612661c9390412a3c`

---

## 2. 阶段 A — devinfo 试水（低风险，可逆）

```bash
# 推送 + 校验
adb push modified/devinfo_oem_with_userkey.img /sdcard/flash/
adb shell "md5sum /sdcard/flash/devinfo_oem_with_userkey.img"     # 应为 422aae5d...
# 写入
adb shell "su -c 'dd if=/sdcard/flash/devinfo_oem_with_userkey.img of=/dev/block/by-name/devinfo bs=4096 count=1 conv=fsync'"
# 回读
adb shell "su -c 'dd if=/dev/block/by-name/devinfo bs=4096 count=1 2>/dev/null | md5sum'"   # 应为 422aae5d...
# 重启
adb reboot
```

**验收点 A**：正常开机；`getprop ro.boot.verifiedbootstate` 仍为 `green`；
devinfo 回读 md5 仍 `422aae5d...`（ABL 启动时只重写 0xC90 结构，内容不变）。

失败处理：EDL 写回 `backups/devinfo.img`。

---

## 3. 阶段 B — 写入自签名镜像（高风险，不可中断）

```bash
# 3.1 推送全部镜像并逐个校验（只读，无风险）
adb push signed/PD2338B_A_14.0.17.2.W10.V000L1/vbmeta.img        /sdcard/flash/
adb push signed/PD2338B_A_14.0.17.2.W10.V000L1/vbmeta_system.img /sdcard/flash/
adb push signed/PD2338B_A_14.0.17.2.W10.V000L1/boot.img          /sdcard/flash/
adb push signed/PD2338B_A_14.0.17.2.W10.V000L1/init_boot.img     /sdcard/flash/
adb push signed/PD2338B_A_14.0.17.2.W10.V000L1/vendor_boot.img   /sdcard/flash/
adb push signed/PD2338B_A_14.0.17.2.W10.V000L1/dtbo.img          /sdcard/flash/
adb push signed/PD2338B_A_14.0.17.2.W10.V000L1/recovery.img      /sdcard/flash/
adb shell "md5sum /sdcard/flash/*.img"
```

**必须与第 1 节 md5 表完全一致，否则停止。**

3.2 逐个写分区（`setrw → dd → 回读 md5 → setro`），顺序：
`vbmeta_b → vbmeta_system_b → boot_b → init_boot_b → vendor_boot_b → dtbo_b → recovery_b`

```bash
adb shell "su -c 'blockdev --setrw /dev/block/by-name/vbmeta_b && \
  dd if=/sdcard/flash/vbmeta.img of=/dev/block/by-name/vbmeta_b bs=4096 conv=fsync && \
  dd if=/dev/block/by-name/vbmeta_b bs=4096 count=16 2>/dev/null | md5sum'"
# 期望 dd68a701e315f710650a0a8f3c50f2d1
```

> 注意：回读时按镜像大小取 count（vbmeta/vbmeta_system=16 个 4096 块；其余按大小换算），
> 或者直接 `md5sum` 整个分区再和“镜像 + 补零”对不上时，只比对前 N 字节。
> 更简单的做法：写完后 `dd if=分区 of=/sdcard/check.bin bs=1M count=<镜像MB>` 再 md5。

3.3 全部 7 个分区回读一致后：

```bash
adb reboot
```

**验收点 B**：
- `getprop ro.boot.verifiedbootstate` = **yellow**
- `getprop ro.boot.vbmeta.digest` = `9747fa57...`
- `getprop ro.boot.vbmeta.device_state` = `locked`
- `getprop ro.boot.flash.locked` = `1`
- `getprop ro.boot.veritymode` = `enforcing`

---

## 4. 失败处理（阶段 B 之后无法开机）

- fastboot 处于锁定态 → 不能刷写；系统进不去 → 无 root。
- 唯一路径：**EDL/firehose**，写回 `backups/devinfo.img` + `backups/*_b.img`
  （或整包原厂 14.0.17.2）。
- `_a` 槽未动（仍原厂），若 ABL 的 `HandleActiveSlotUnbootable` 触发槽位回退，
  有概率自动回 `_a` 开机（不保证）。

---

## 5. 备选：更保守的两段式

若不想一次动 7 个分区，可先只写 `devinfo_oem_with_userkey.img` 并开机验证（阶段 A），
确认没问题后再执行阶段 B；阶段 B 无法再拆（vbmeta 链要求 7 个分区同 key，缺一即红）。
