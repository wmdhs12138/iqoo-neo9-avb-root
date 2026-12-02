# devinfo 分区 与 BL 锁 的关系分析

> 目标机：PD2338B（iQOO Neo 9 系列，SM8550 / QCOM UEFI ABL）
> 固件：`PD2338B_A_14.0.17.2.W10.V000L1`（并对比 `15.1.14.7`）
> 方法：从官方 full OTA 里解出 `abl`，还原出 ABL 本体（`LinuxLoader`，ARM64 UEFI PE），静态逆向 + 与本机 `devinfo.img` 备份逐字节对照。
> 说明：本文所有偏移/字段都来自 ABL 反汇编交叉验证；凡属推断的地方会明确标注「推断」。

---

## 0. 一句话结论

**devinfo 是 BL 锁状态的“记账本”，不是“开关”。**

- ABL 启动时从 `devinfo` 读出 `is_unlocked`，据此决定“要不要做 AVB 校验”、给内核上报 `verifiedbootstate`、给 TZ 上报 boot state；
- 但 ABL **只在自己走完 vivo 的签名授权流程之后**才会去写这个字节；
- 反过来，单独改 `devinfo` 的解锁字节，ABL 当次会“照单全收”按解锁跑，但引导过程中还有 `unlock auth` 一致性校验、`SecData` 摘要校验（TZ 侧）等关卡，**并不能真正把 BL 永久解开**；其中“devinfo 说解锁、但拿不出 `unlock2` 令牌 → 直接复位不许开机”这条路径已在代码里找到（见 §10）。

另外两个常见误解，先纠正：

1. 网上大量「改 devinfo 解锁」教程用的是 **LK 时代结构**（`0x0D=is_unlocked / 0x0E=is_tampered / 0x0F=is_unlock_critical`）。这台机器的 ABL 结构是 `0x0D=is_unlocked / 0x0E=is_unlock_critical / 0x0F=charger_screen_enabled`，**照抄旧偏移会写错字段**。
2. `devinfo` **不在 AVB 保护链里**（`vbmeta` 描述符没有任何 devinfo 条目），但 AVB 需要的三样东西——`verity_mode`、`user_public_key`（avb_custom_key）、`rollback_index`——**恰好都存在 devinfo 里**。

---

## 1. 这台机器的 devinfo 实际长什么样

`backups/devinfo.img`：**4096 字节，只有 15 个非零字节**。

| 偏移 | 值 | 含义（下文验证） |
|---|---|---|
| `0x00–0x0C` | `"ANDROID-BOOT!"` | 魔数 magic[13] |
| `0x0D` | `0x00` | `is_unlocked = 0` → **BL 处于锁定状态** |
| `0x0E` | `0x00` | `is_unlock_critical = 0` |
| `0x0F` | `0x01` | `charger_screen_enabled = 1`（充电屏开着，**不是**解锁标志） |
| `0x90` | `0x01` | `verity_mode = 1`（dm-verity = enforcing） |
| `0x94` | `0x00000000` | `user_public_key_length = 0` → 没刷过 `avb_custom_key` |
| `0x98–0x897` | 全 0 | `user_public_key[2048]` 空 |
| `0x898–0x997` | 全 0 | `rollback_index[32]` 全 0（没发生过回滚计数） |
| `0xC88` | `0x00000000` | 可选 cookie（应为 `0x57575757`，本机未置位） |
| `0xC90` 起 | — | 超出结构体（分区 0x1000，尾部 0x370 未使用） |

结论：**这是一块“出厂锁定、从未解锁、未装自定义 AVB 公钥、verity enforcing”的标准 devinfo**，与“没解过 BL”的机器完全一致。

---

## 2. ABL 里的 `device_info` 结构（逆向结果）

ABL（`LinuxLoader`）在启动时把 `devinfo` 分区 **偏移 0 起 0xC90 字节**读进全局缓冲区（`0xD40A0`），只校验 13 字节 magic，**没有哈希/签名校验**。

| 偏移 | 大小 | 字段 | ABL 中的读写点 | 说明 |
|---|---|---|---|---|
| `0x000` | 13 | `magic[13]` | `0x32820`（`CompareMem(buf,"ANDROID-BOOT!",13)`） | 唯一完整性检查 |
| `0x00D` | 1 | `is_unlocked` | getter `0x319D0`，setter `0x320B0` | **BL 锁状态本体** |
| `0x00E` | 1 | `is_unlock_critical` | getter `0x31A50`，setter `0x32220` | critical 分区解锁 |
| `0x00F` | 1 | `charger_screen_enabled` | getter `0x31B20`，setter `0x31BC0` | 关机充电屏 |
| `0x090` | 1 | `verity_mode` | getter `0x31AD0`，setter `0x31D50` | 1=enforcing, 0=logging |
| `0x094` | 4 | `user_public_key_length` | `StoreUserKey`（`0x333xx`） | avb_custom_key 长度 |
| `0x098` | 2048 | `user_public_key` | `StoreUserKey`（`0x334D0` `CopyMem`） | **avb_custom_key 实际存放处** |
| `0x898` | 256 | `rollback_index[32]` (u64×32) | `ReadRollbackIndex`（`0x32F40`） | AVB 回滚计数 |
| `0xC88` | 8 | 可选 `0x57575757` cookie | `0x31970` | 厂商写入标记，本机没有 |
| `0xC90` | 2 | `unlocked/critical` RAM 缓存 | `0x909EC/0x909F0` 置位，`0x32848` 清零 | **只存在于内存，不落盘** |
| 合计 | **0xC90** | 结构体总长 | `Read/WriteDeviceInfo` 长度参数 `0xC90` | 分区 4096B |

字段身份是**交叉验证**过的：getter 读到的字节，正好被 `fastboot getvar` 风格的报告函数打印成对应文案：

```
0x319D0 → DevInfo[0x0D] | RAM[0xC90]  → "Device unlocked: %a"
0x31A50 → DevInfo[0x0E] | RAM[0xC91]  → "Device critical unlocked: %a"
0x31B20 → DevInfo[0x0F]               → "Charger screen enabled: %a"
0x31AD0 → DevInfo[0x90]               → "Verity mode: %a"
```

---

## 3. 锁状态在启动链里是怎么流动的

```
                 ┌──────────────────────────────┐
  devinfo 分区 ──▶│ ABL(DevInfoRead) → 0xD40A0  │
  (0x0D/0x0E)     └──────────────┬───────────────┘
                                 │
        ┌────────────────────────┼─────────────────────────┐
        ▼                        ▼                         ▼
  ① AVB 校验开关            ② 内核 cmdline              ③ TZ / Keymaster
  unlocked → 跳过校验        androidboot.verifiedbootstate=   KeyMasterSetRotAndBootState
  "Device is unlocked,       green/orange/yellow/red       SetFuse(TZ_HLOS_TAMPER_NOTIFY_FUSE)
   Skipping boot verification" androidboot.vbmeta.device_state SetFuse(TZ_HLOS_IMG_TAMPER_FUSE)
```

具体证据：

- **① AVB 开关**：校验入口先 `bl 0x319D0`（读 `is_unlocked`）；为真时打印 `"Device is unlocked, Skipping boot verification"`，为真+校验失败时走 `"verify pass in unlock!"`，为假+校验失败时打印 `"verify failed, do nothing in lock!"`，并有 `"State: Unlocked, AvbSlotVerify returned %a, continue boot"` 与 `"ERROR: Device State %a,AvbSlotVerify returned %a"`。
- **② verifiedbootstate**：字符串表位于 `0xB63B8`，索引 0/1/2/3 分别指向 `"green"/"orange"/"yellow"/"red"`；boot 时按状态索引（结构 `+0x438`）拼出 `androidboot.verifiedbootstate=`，另有 `androidboot.vbmeta.device_state=unlocked/locked`。
- **③ 上报 TZ**：`KeyMasterSetRotAndBootState` / `KeyMasterSendRotAndBootState: Set ROT err` / `Error sending Rot`，并会去写 tamper 熔丝（`TZ_HLOS_TAMPER_NOTIFY_FUSE`、`TZ_HLOS_IMG_TAMPER_FUSE`）。
- **④ 状态报告**：`"Device unlocked: %a"`、`"Device critical unlocked: %a"`、`"Charger screen enabled: %a"`、`"Verity mode: %a"`，即 `fastboot getvar`/`oem device-info` 类信息的来源。

---

## 4. devinfo 与 AVB 的关系（和你的 avbroot 测试直接相关）

### 4.1 devinfo 不在 AVB 里

`vbmeta`（本机备份 / OTA 原厂）覆盖：

| vbmeta | 描述符覆盖的分区 |
|---|---|
| `vbmeta` | `boot`, `init_boot`, `vendor_boot`, `recovery`, `dtbo`, `vbmeta_system` |
| `vbmeta_system` | `odm`, `product`, `system`, `system_dlkm`, `system_ext`, `vendor`, `vendor_dlkm` |

**没有 `devinfo`、没有 `persist`、没有 `misc`、没有 `secdata`。** 也就是说 AVB 签名链不为 devinfo 的内容背书——这正是厂商必须自己给 devinfo 加签名/授权校验的原因（见 §6）。

### 4.2 但 AVB 的关键数据就住在 devinfo 里

- `fastboot flash avb_custom_key` → ABL `StoreUserKey` → **写进 `devinfo+0x98`**，长度写 `+0x94`，然后把整块 0xC90 写回分区；
- AVB 判定 vbmeta 公钥是否可信时，会同时看 OEM 公钥和 devinfo 里的 user key：`"ValidateVbmetaPublicKey OutIsTrusted %d, UserKey %d"`、`"ValidateVbmetaPublicKey: public key length too large %d"`；
- 回滚计数 `rollback_index[32]` 也在 devinfo：越界会报 `"ReadRollbackIndex Loc out of range, index: %d, array len: %d"`。

### 4.3 对 avbroot 自定义 key 的意义

- **BL 锁定（你现在的状态）**：ABL 用 OEM 公钥（QFPROM/secure boot 链信任的 key）校验 `vbmeta` 签名。avbroot 用你自己的 key 重签后，签名必然对不上 → AVB 校验失败 → 红/黄状态，不能启动。这跟你解包、重签、刷入的流程无关，是**锁状态**决定的。
- **BL 解锁**：ABL 直接跳过校验（orange），自定义 key 的 vbmeta 才能起来；此时 `dm-verity` 是否 enforcing 由 devinfo 的 `verity_mode` 和 avbroot 的 hashtree 决定。
- **“锁机 + 自定义 key”** 唯一正规路径是 `avb_custom_key`（写 devinfo+0x98），这需要 BL 已经解锁（或厂商授权）才能刷，且 vivo 官方不给解锁。所以对 PD2338B 来说这条路实际走不通。

---

## 5. 为什么改 devinfo 解锁（在这台机器上）不成立

ABL 里能写 `is_unlocked` 的路径只有三处：

1. `SetUnlockValue(0/1, value)`（`0x31EC0`）→ 被 fastboot 解锁鉴权流程调用；
2. 策略表 `0xBD360`（索引 5/7 对应 unlock / unlock_critical）；
3. `SetUnlockValue` 的“失败回滚”分支。

而 fastboot 解锁流程（`0x1C4E8` / `0x90560` 一带）是这样的：

```
读取/校验授权数据（0x200 字节级别，另有一份 0x400 字节的持久数据）
  → 解析（如 0x689D4）+ 多次密码学校验（0x678BC / 0x67D54 / 0x73250；
     数据结构里带 "hedgehog" / "chocolate" / "secure" / "unlock2" 等标识）
  → 校验通过：SetUnlockValue(UNLOCK,1) + SetUnlockValue(UNLOCK_CRITICAL,1)
     → 写 devinfo(0x0D/0x0E) + 置 RAM 缓存 0xC90/0xC91
```

也就是说：**解锁 = 先拿到 vivo 签名的授权数据并通过验签，ABL 才肯替你写 devinfo。**

失败路径的字符串把门槛写得很清楚：

- `"fastboot unlock sigdata size error..."`
- `"fastboot unlock check Signature fail...ret = %d"`
- `"fastboot unlock seed_token FAILED , rc=%d"`
- `"fastboot unlock return FAIL..."`
- `"fastboot unlock return NET_GET_FAILED..."` ← **需要联网申请**
- `"IsAllowUnlock is %d"`、`"get_unlock_ability: %d"`
- `"unlock device in AT mode!"`、`"device is unlocked , rebooting edl"`
- `"Unable to Update DevInfo"`

并且 boot 阶段还有一致性检查：校验路径会调用 `check_device_unlock_auth`（`0x902FC`，内部同样做 0x200/0x400 数据的签名校验），相关提示：

- `"check_device_unlock_auth done"`
- `"device is unlock,do not allow boot!"`
- `"Invalid state to boot!"`

**推断**：如果只把 devinfo 的 `0x0D` 改成 1，ABL 当次会按 unlocked 处理（跳过 AVB），但
(a) 没有配套的签名授权数据，`check_device_unlock_auth` 会失败；
(b) TZ/SecData 侧的状态摘要对不上（见下），会被当作 tamper；
(c) 下次 ABL 写 devinfo 时可能被覆盖/重置。
所以“刷个改过的 devinfo 就解锁”在这台机器上不成立，至多造成一次“带 tamper 记录的异常启动”。

### 5.1 TZ / SecData：devinfo 只是副本，真正的状态在安全侧

ABL 里有一整套 Security Data 逻辑：

- `"Init Device Security Data"`、`"SecDataReadFromPartitionOffset"`、`"SecDataWriteFromPartitionByOffset"`
- `"CheckSecdataDigest"`、`"security_data digest:0x%a"`、`"secdata digest match"`、`"ERROR:%a secdata digest not match"`、`"Compromised Data"`
- `"ReadSecurityState: ScmSysCall failed"`（走 TZ 的 SCM 调用）
- `"security data miss and generate new data"`
- `"device security data enforcing:%d, set to:%d"`、`"SecData is enforcing, Enforcing device"`
- `"security_data verity mode:%a"`

这与社区里对 QCOM devinfo 的描述一致：**devinfo 是 TZ 中安全状态的“抄本/cache”**（参考 Kyocera 解锁讨论中 “The devinfo partition is intended as some kind of carbon-copy version of the data stored in TZ”）。ABL 改 devinfo 之前之后都会和 SecData/TZ 对齐，摘要对不上就打 `Compromised Data`。

---

## 6. 版本对比：14.0.17.2 vs 15.1.14.7

把两个 full OTA 的 `abl` 都解出来对比：

- 两者的 DevInfo 访问偏移完全一致：`ldrb [x, #0xAD]`（is_unlocked）、`#0xAE`（critical）、`#0xAF`（charger screen）、`#0x130`（verity）；
- 关键字符串一致（`ANDROID-BOOT!`、`Device unlocked: %a`、`save/clear unlock auth`、`check_device_unlock_auth`、`hedgehog`/`chocolate`、`CheckSecdataDigest`、`Compromised Data` 等）；
- 说明 **升级系统不会改变 devinfo 结构，也不会放松/改变解锁鉴权逻辑**（至少在这两个版本之间）。

---

## 7. 实操建议

### 7.1 查看当前状态

```bash
adb shell getprop ro.boot.verifiedbootstate   # green/orange/yellow/red
adb shell getprop ro.boot.vbmeta.device_state # locked/unlocked
adb shell getprop ro.boot.flash.locked
adb shell getprop ro.boot.veritymode
```

fastboot 下（若该机型开放）：`fastboot getvar unlocked`、`fastboot getvar current-slot`、`fastboot oem device-info`。

### 7.2 devinfo 备份/还原

- 备份已在：`backups/devinfo.img`（4096B，sha256 建议自己记一下）。
- 还原：`fastboot flash devinfo backups\devinfo.img`（需要有 fastboot 写权限；锁机状态下 vivo 一般不允许写非白名单分区）。

### 7.3 给 avbroot 测试的结论

| 场景 | 结果 |
|---|---|
| 锁定 BL + 自定义 key 的 vbmeta | **必失败**（OEM 公钥校验不过，red/yellow，无法启动） |
| 解锁 BL + 自定义 key 的 vbmeta | 可启动（orange；`verify pass in unlock!`） |
| 锁定 BL + `avb_custom_key` | 理论上可让自定义 key 被信任，但刷 `avb_custom_key` 本身要解锁/授权；vivo 无官方解锁 → 走不通 |

**风险提示**：改 devinfo / 试图绕过解锁鉴权，最坏情况是写 tamper 熔丝（不可逆）、TEE/指纹失效、`Compromised Data`、变砖。做实验前务必保留 `devinfo`、`persist`、`secdata` 类分区的原始备份。

---

## 8. 证据索引

| 文件 | 内容 |
|---|---|
| [abl.img](../extracted/14.0.17.2/abl.img) | 从 14.0.17.2 OTA 提取的 abl（4,202,496B，ELF32/ARM + 4MB EFI FV） |
| [LinuxLoader.efi](LinuxLoader.efi) | 解压后的 ABL 本体（ARM64 UEFI PE，933,888B） |
| [LinuxLoader_15.efi](LinuxLoader_15.efi) | 15.1.14.7 版 ABL 本体（937,984B） |
| [abl_disasm.txt](abl_disasm.txt) | 全量 AArch64 反汇编（带地址，便于复核本文偏移） |
| [LinuxLoader_strings.txt](LinuxLoader_strings.txt) | ABL 字符串表 |
| [backups/devinfo.img](../backups/devinfo.img) | 本机 devinfo 备份（4096B） |
| [backups/vbmeta_b.img](../backups/vbmeta_b.img) / [vbmeta_system_b.img](../backups/vbmeta_system_b.img) | AVB 描述符证据（不含 devinfo） |

复现提取步骤（简）：

```powershell
avbroot ota extract -i <full-ota.zip> -p abl -d extracted\<ver>
# abl.img: ELF32/ARM，0x1000 处是 EFI FV；FFS 内 GUID_DEFINED(LZMA) → 解压
# 解压后 FV 里 0x80 的 FFS 是 LinuxLoader（PE32+ / AArch64），0xB4 段即本体
```

---

## 9. 局限与未验证项

- 仅做了**静态逆向**，未在真机上执行验证；“改 devinfo 后 ABL 会被一致性检查拦下”属于**推断**（依据：`check_device_unlock_auth` 调用点、`device is unlock,do not allow boot!`、SecData digest/TZ 相关字符串）。
- `xbl.img`、`uefi.img`、`tz` 都是压缩/闭源实现，本次未深入；解锁授权的“根信任”（公钥在哪、是否在 QFPROM）未确认。
- 结构偏移来自 ABL 反汇编，若 vivo 后续版本改动结构，需要重新核对（14.0.17.2 与 15.1.14.7 已确认一致）。
- `is_tampered` 字段在本 ABL 中没有找到读取点（可能在 TZ/SecData 侧维护），所以本文没有给它分配偏移。

---

## 10. 追加研究：`unlock2` 是什么？它和 devinfo 是什么关系？

### 10.1 `unlock2` 是 ABL 内部“解锁令牌”框架里的一种令牌类型

ABL（`LinuxLoader`）里有一张 **令牌类型表**（`0xBB670`，7 条 × `0x68` 字节）：

```
struct token_slot {          // 0x68
  char name[16];             // +0x00  令牌名
  char pad[16];              // +0x10
  char signer[16];           // +0x20  用哪把内嵌公钥验签
  char pad[8];               // +0x30
  u32  level;                // +0x40  疑似安全等级/版本（7 / 10）
  char alias[16];            // +0x44  权限别名（会拼进解锁报文）
  ...
};
```

实测内容：

| # | name | signer（验签公钥） | level | alias |
|---|---|---|---|---|
| 0 | `engineermode` | `kangaroo` | 7 | `engineermode0` |
| 1 | `edl` | `chocolate` | 7 | `edl0` |
| 2 | `unlock` | `hedgehog` | 7 | `unlock0` |
| 3 | **`unlock2`** | **`hedgehog`** | **7** | **`unlock0`** |
| 4 | `vivoroot` | `donuts` | 10 | `vivoroot0` |
| 5 | `ALL` | `lollipop` | 10 | `ALL0` |
| 6 | `EA` | `yolk` | 10 | `EA0` |

配套的 **公钥表**（`0xBB520`，6 条 × `0x38`）：每把公钥名字 + level（6/8）+ 指向 `0x208` 字节公钥材料（8 字节头 `00 00 08 00` + `0x200` 字节密钥材料）：

| 公钥 | level | 数据地址 |
|---|---|---|
| `chocolate` | 6 | `0xBA8F0` |
| `donuts` | 6 | `0xBAAF8` |
| `hedgehog` | 6 | `0xBAD00` |
| `lollipop` | 8 | `0xBAF08` |
| `kangaroo` | 6 | `0xBB110` |
| `yolk` | 6 | `0xBB318` |

代码侧：

- `0x67C04(name, &slot, &key)`：按名字查槽位，再按 `slot.signer` 查公钥；
- `0x67D54(name, data, len)`：用该公钥对名为 `name` 的令牌做签名校验（内部还查 `hedgehog/chocolate/...` 全表）；
- `0x678BC(name, buf, len)`：构造/校验解锁报文（vivo 服务器 query string 格式，见 10.2）。

**关键点：`unlock` 和 `unlock2` 共用同一把验签公钥 `hedgehog`、共用同一个权限别名 `unlock0`**（`0x678BC` 会把 `slot+0x44` 的别名拼进报文，见 `0x67A98`） —— 它们是同一族的两代（或两种）解锁令牌，ABL 两代都认。

### 10.2 解锁令牌是“按机器绑定、由 vivo 服务器签发”的

`0x678BC` 会拼出这样的报文（字符串地址已核对）：

```
emmcid=<eMMC CID>&extra=<...>&key=<...>&op=<...>&seed=<...>&ver=Alpha0.lk2
```

- `emmcid=` 来自 eMMC CID（`0xA5431`）、`&extra=`（`0xA3CB2`）、`&key=`（`0xAE0AC`）、`&op=`（`0xA2623`）、`&seed=`（`0xA5DFB`）、`&ver=Alpha0.lk2`（`0xA47A6` + `0xAF5AA` + `0xB38B5`）；
- 即：解锁申请/授权与**本机 eMMC CID + 随机 seed** 绑定，由 vivo 服务器签发后再回灌；
- 这与 `"fastboot unlock return NET_GET_FAILED..."`（联网失败）完全对得上。

### 10.3 开机时的“devinfo ↔ unlock2”交叉校验（核心关系）

启动校验路径 `0x1B470` 调用 `0x1C4E8`；后者：

1. `bl 0x319D0` → 读 devinfo `is_unlocked`（`0x0D` + 内存缓存）；
2. `0x13B60` 先 `LocateProtocol(GUID {b0e2199f-2b31-48a8-8ad1-f2b7f7c3dd00})` 找 vivo 自定义 EFI 协议，找到才继续；
3. 构造 `unlock` 报文（`0x678BC`）→ 解析 → `secure` 验签（`0x73250`）→ **`unlock2` 验签（`0x67D54`，名字 `0xAD20A`）**；
4. 交叉判定：

| devinfo | 令牌验签 | ABL 行为 |
|---|---|---|
| unlocked | 通过 | `"verify pass in unlock!"` → 继续 |
| locked | 失败 | `"verify failed, do nothing in lock!"` → 放行（锁机正常启动） |
| **unlocked** | **失败** | **`"device is unlock,do not allow boot!"` → `0x50100` 写 `RESET_PARAM` 并复位** |

一句话：**devinfo 说“已解锁”，就必须拿得出 `unlock2` 令牌；拿不出就不许开机。**

### 10.4 关系总表

| 维度 | devinfo（`0x0D`/`0x0E`） | `unlock2` 令牌 |
|---|---|---|
| 本质 | 解锁**结果**的状态记录 | 解锁**授权**的验签类型 |
| 存放位置 | devinfo 分区（flash，可写） | 令牌由 vivo 服务器签发；验签规则+公钥在 ABL 镜像内 |
| 保护方式 | 不在 AVB 链里，无签名 | ABL 受 XBL secure boot 保护（QFPROM OEM key hash） |
| 写入者 | ABL 的 `SetUnlockValue`（仅在授权流程成功后） | vivo 服务器 |
| 读取者 | ABL 启动时（AVB/状态上报） | ABL 启动时（`0x1C4E8` 交叉校验） |
| 数据是否在对方里 | **devinfo 里没有令牌字段**（结构只有 `0xC90`，ABL 只读写 `0xC90`；本机备份 `0xC90–0xFFF` 全 0） | 令牌里也不含 devinfo 内容 |
| 只改一方 | 改 devinfo → 命中“不许开机”分支 → 复位 | 只换令牌不写 devinfo → `SetUnlockValue` 会补写 devinfo |

所以两者是 **“结论 vs 证据”** 的关系，必须成对出现；**devinfo 不是解锁的开关，`unlock2` 也不是存放在 devinfo 里的数据**。

### 10.5 对实际解锁/改机的意义

1. **正规解锁**：拿到 vivo 服务器签发的 `unlock2` 令牌（`emmcid` 绑定本机）→ ABL 验签通过 → 自动写 devinfo → orange 启动。普通用户没有这个渠道。
2. **改 devinfo**：只会 boot loop（“device is unlock,do not allow boot!” + `RESET_PARAM` 复位）。
3. **伪造令牌**：需要 `hedgehog` 私钥（RSA），不可行。
4. **漏洞路线**：必须在 ABL 校验之前/之外改状态（例如内核洞 → 改 RPMB/内存中的安全状态，或 EDL 层攻击），单纯改分区不行。
5. **对 avbroot**：仍然要先把 BL 真正解开（orange），自定义 vbmeta 才可能启动；锁机 + 自定义 key 依然必失败。

### 10.6 复核入口（本仓库内）

| 内容 | 位置 |
|---|---|
| 令牌槽位表 | `LinuxLoader.efi` 偏移 `0xBB670`（7×0x68） |
| 公钥表 | `LinuxLoader.efi` 偏移 `0xBB520`（6×0x38） |
| 槽位/公钥查找 | 反汇编 `0x67C04` |
| 令牌验签 | `0x67D54`；报文构造 `0x678BC` |
| 开机交叉校验 | `0x1C4E8`（调用点 `0x1B470`，协议门 `0x13B60`） |
| “不许开机”复位 | `0x50100`（`RESET_PARAM`） |


### 10.7 附：devinfo 能被 AVB 签名吗？——不能

- 标准 AVB 追加镜像格式是 `[data（按 4KB 块对齐）][vbmeta][footer 64B]`；
- devinfo 分区只有 4096 B，连 data 的 4 KB 块都占满，放不下 vbmeta（本机 1344 B）和 footer；
- 实测 `avbroot avb pack` 的最小输出是 **12288 B**（`--recompute-size`），即 4 KB 的 devinfo **天生无法承载标准 AVB 签名**。
- 对 devinfo 做“自签名”只能得到 vbmeta 存证或分离式签名（本次已用现有 avbroot 密钥验证可行），但 **ABL 一概不看**——它只比对 13 字节 magic。这也从另一面说明：devinfo 的安全性完全依赖 vivo 的 `unlock2` 令牌 / SecData / TZ 机制，而不是 AVB。

---

## 11. 怎么验证“自签名被接受”：三级检查

### 11.1 刷之前（离线预判，零风险）

1. **全链密码学校验**（在 `signed/PD2338B_A_14.0.17.2.W10.V000L1/` 下）：

   ```
   avbroot avb verify -i vbmeta.img -p avb_pkmd.bin
   ```

   实测：`vbmeta / boot / init_boot / vendor_boot / recovery / dtbo / vbmeta_system` 全部
   `signed vbmeta header` + `Verifying hash descriptor` 通过，最后
   `Successfully verified all vbmeta signatures and hashes`
   （system/vendor/product 等动态分区不在目录里，会 WARN 缺失，属正常）。

2. **模拟 ABL 的信任判定**（脚本 [check_avb_acceptance.py](check_avb_acceptance.py)）：
   它把 vbmeta 公钥分别与
   - ABL 内嵌 OEM 公钥（`LinuxLoader.efi` 偏移 `0xB73D4`，520 B，RSA-2048）；
   - devinfo 的 user key（`0x94` 长度 + `0x98` 公钥）

   比对，按 `ValidateVbmetaPublicKey` 的逻辑给出预判：

   | devinfo | OEM 命中 | user key 命中 | 预判 |
   |---|---|---|---|
   | 原厂 | ✗ | ✗ | RED（锁定会被拦） |
   | 解锁态（无 key） | ✗ | ✗ | ORANGE（解锁容忍失败） |
   | 解锁态 + key | ✗ | ✓ | ORANGE（key 也命中） |
   | 原厂 + key | ✗ | ✓ | **YELLOW（锁定 + 自定义 key，预期可启动）** |

   同一脚本还会打印 vbmeta digest（本次 `9747fa57…2a3c`），供开机后对照。

### 11.2 刷完、启动前（fastboot 里，能查的很有限）

- `fastboot getvar unlocked` / `is-userspace` / `slot-count` / `serialno` / `variant` / `hw-revision`；
- `fastboot flashing get_unlock_ability`（ABL 有这条命令的字符串）；
- 这些只说明“解锁/可写状态”，**不告诉你签名是否被接受**——验签在 boot 的
  `LoadImageAndAuth` 里做。
- 若 vivo 没禁用：`fastboot boot <自签名 boot.img>` 会让设备对“下载的镜像”走一遍
  同样的校验，能起来就说明接受（比写 flash 安全），但大概率被禁。

### 11.3 首次启动后（最终判据）

```bash
adb shell getprop ro.boot.verifiedbootstate   # yellow = 锁定+自定义key被接受；green = OEM key；orange = 解锁；red = 验签失败
adb shell getprop ro.boot.vbmeta.digest       # 应等于 avbroot avb digest 的值
adb shell getprop ro.boot.vbmeta.device_state # locked/unlocked
adb shell getprop ro.boot.flash.locked
adb shell getprop ro.boot.veritymode          # enforcing/logging
```

- `ro.boot.vbmeta.digest` 是最硬的证据：bootloader 把自己校验过的那份 vbmeta 的摘要报给内核，
  对得上就说明“设备用的正是你刷的那份 vbmeta 且它通过了（或被容忍了）”。
- 若进不了系统：ABL 的 `Device State %a, AvbSlotVerify returned %a` 只走串口/日志；
  下次能启动时可尝试 `/sys/fs/pstore` 取上一次启动的日志（是否保留取决于 vivo）。
