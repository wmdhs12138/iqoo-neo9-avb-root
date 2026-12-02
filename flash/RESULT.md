# 刷机结果（2026-11-18 23:10）

## 结论：成功

设备重启后进入系统，ABL 接受了自签名的完整 AVB 链：

| 属性 | 值 | 含义 |
|---|---|---|
| `ro.boot.verifiedbootstate` | **yellow** | 锁定 + 自定义 AVB key 被接受（预期结果） |
| `ro.boot.vbmeta.digest` | `9747fa579c31b1b89fb57ef4ea19bb7e095c5c507f9e95b612661c9390412a3c` | 与本地 `avbroot avb digest` 完全一致 |
| `ro.boot.vbmeta.device_state` | `locked` | BL 仍锁定 |
| `ro.boot.flash.locked` | `1` | — |
| `ro.boot.veritymode` | `enforcing` | dm-verity 强制 |
| `ro.boot.vbmeta.size` | `18880` | — |
| `ro.vivo.dyn.veritystate` | `lose` | vivo 私有属性，见下 |
| `sys.boot_completed` | `1` | 系统正常启动 |

截图：`flash/boot_after_flash.png`

## 写入清单（全部回读 md5 一致）

| 分区 | 镜像 | md5 |
|---|---|---|
| `devinfo` | `devinfo_oem_with_userkey.img` | `422aae5d960e4c7b5ad31ab06437269f` |
| `vbmeta_b` | `vbmeta.img` | `dd68a701e315f710650a0a8f3c50f2d1` |
| `vbmeta_system_b` | `vbmeta_system.img` | `eb5b24d54cc89c50ebd55ce2d018c995` |
| `boot_b` | `boot.img` | `67a96d7003bcda715175bda19e55ee28` |
| `init_boot_b` | `init_boot.img` | `5aadf67404ba0db56d62924b62a75bc9` |
| `vendor_boot_b` | `vendor_boot.img` | `42cf6fac20f2918fadb9a67e9fd7c3f4` |
| `dtbo_b` | `dtbo.img` | `afd4d3a370b233d2a76d7395179651c4` |
| `recovery_b` | `recovery.img` | `94cf3f09540f24c26bf915cf9c974f32` |

## 这证明了什么

- ABL 的 `validate_vbmeta_public_key` 走的是 **user key 分支**（devinfo `0x98` 中的 520 字节公钥命中），
  锁定状态下依然把自签名链判为 trusted；
- 链上 7 个分区（vbmeta/vbmeta_system/boot/init_boot/vendor_boot/dtbo/recovery）都被校验通过，
  否则会红/卡在 boot；
- `ro.boot.vbmeta.digest` 与本地一致，说明设备校验的就是我们刷进去的那份 vbmeta。

## 当前副作用 / 注意

1. **临时 root 没了**：`/system/bin/su` 不再可用（本次刷的 boot/init_boot 是自签名但未带 KernelSU 补丁）。
   想要 root 需要另做带 KernelSU 的 init_boot/boot 并 avbroot 重签再刷。
2. **`ro.vivo.dyn.veritystate = lose`**：vivo 私有属性，动态分区 verity 状态被标记为“丢失”，
   可能影响 OTA/部分风控校验；系统本身正常（system/vendor 都以 dm 设备只读挂载）。
3. **yellow 状态**：Play Integrity / 银行类 App 可能不通过（预期行为）。
4. BL 仍是 locked + 自定义 key，devinfo 已带 user key。

## 回滚到原厂（green）

- 需要 EDL/firehose：写回 `backups/devinfo.img`（md5 `21c84eb6…`）+ `backups/*_b.img`
  （md5 见 `flash/RUNBOOK.md` 第 1 节），或整包原厂 14.0.17.2。
- 注意：回滚后自定义签名的镜像会被 OEM key 拒绝，必须同时回滚全部镜像。

---

## 追加（2026-11-19 00:50）：KernelSU 持久 root（init_boot LKM）

### 做了什么

1. KernelSU 管理器（v3.3.1 LKM 模式）对 `init_boot_raw.img` 打补丁：
   - ramdisk 2,303,046 → 2,799,606 字节
   - 新增 `init`（ksuinit wrapper）、`init.real`（原 init，md5 一致）、`kernelsu.ko`、`ksu_config`
   - 无删除项；内核（boot.img）零改动
2. 用自定义 `avb.key` 重签 init_boot 的 AVB footer（同 salt / 同 partition_name / 同 key）：
   - `flash/init_boot_ksu_signed.img`，8,388,608 B，md5 `1ce093ee9ff30b93fe319f41b7ff43dc`
   - hash 校验：`sha256(salt || 新数据[0:2805760])` = `f478febf…` = 描述符 root_digest
3. 写入 `init_boot_b`（`blockdev --setrw` → dd → 回读 md5 一致 → `--setro`），重启。

### 结果

| 检查 | 值 |
|---|---|
| `ro.boot.verifiedbootstate` | **yellow** |
| `ro.boot.vbmeta.device_state` | `locked` |
| `ro.boot.vbmeta.size` | `18880`（主 vbmeta 未变） |
| `ro.boot.vbmeta.digest` | `2219bcf7…`（换 init_boot 后按预期变化，见下） |
| root | `su -c id` → `uid=0(root) context=u:r:ksu:s0` |
| `/system/bin/su` | 存在（KernelSU 提供） |
| KernelSU 管理器 | “工作中”，LKM，版本 32680-5，内核 5.15.137-gc870e76526d2-dirty |

截图：`flash/ksu_persistent.png`

### 为什么 digest 从 9747fa57 变成 2219bcf7

`ro.boot.vbmeta.digest` 是 libavb 对「主 vbmeta + 所有链式 vbmeta 块」的 SHA-256。
我们只换了 init_boot（它自己的 vbmeta 变了），所以 digest 必然变。复核：

```
# 把新的 init_boot 放进 signed/ 的同级目录后
avbroot avb digest -i <dir>/vbmeta.img
→ 2219bcf793872841da5ee2298a1fbce33d6643839853bb77a9d907cf6f15b418   # 与设备上报完全一致
```

这本身就是“设备确实加载并接受了新 init_boot 链”的最强证据。

### 回滚

`/sdcard/Download/init_boot_orig_signed.img`（md5 `5aadf67404ba0db56d62924b62a75bc9`）：

```bash
su -c 'blockdev --setrw /dev/block/by-name/init_boot_b; dd if=/sdcard/Download/init_boot_orig_signed.img of=/dev/block/by-name/init_boot_b bs=4096; sync; blockdev --setro /dev/block/by-name/init_boot_b'
```
