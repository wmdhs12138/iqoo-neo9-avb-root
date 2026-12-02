# vivo/iQOO OTA Blocker（KernelSU 模块）

## 作用

每次开机后（`service.sh`）：

1. `pm disable-user` 禁用 **com.bbk.updater**（系统升级）和 **com.vivo.cota**（组件更新）；
2. `stop update_engine` 停掉 A/B OTA 后台升级引擎；
3. 置 `ota_disable_automatic_update=1`、`persist.sys.updater.silent=true` 兜底。

目的：防止 OTA 把 `boot/init_boot/vbmeta` 等分区写回原厂，破坏当前的
**锁定 + 自定义 AVB key（yellow）+ KernelSU LKM** 状态。

## 安装

```bash
su -c 'ksud module install /sdcard/Download/vivo_ota_blocker.zip'
# 立即生效（也可等重启后自动执行）
su -c 'sh /data/adb/modules/vivo_ota_blocker/service.sh'
```

## 验证

```bash
su -c 'pm list packages -d | grep -E "bbk.updater|cota"'   # 应能看到两个包
su -c 'dumpsys package com.bbk.updater | grep -m1 enabled='  # enabled=false
su -c 'getprop init.svc.update_engine'                       # stopped
su -c 'cat /data/adb/modules/vivo_ota_blocker/ota_blocker.log'
```

## 卸载 / 恢复

```bash
su -c 'ksud module uninstall vivo_ota_blocker'
# 或手动：
su -c 'pm enable --user 0 com.bbk.updater; pm enable --user 0 com.vivo.cota'
```

## 注意

- 禁用后「设置 → 系统升级」入口会消失/报错，属预期；
- 这只是软件层阻断，如果手动点更新或恢复出厂，模块仍会在开机后重新禁用；
- 真要做彻底的回滚保护，还应避免 OTA 已经把分区写回（可在刷机前把 OTA 包删掉）。
