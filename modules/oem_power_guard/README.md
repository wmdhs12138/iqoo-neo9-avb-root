# OEM Power Guard（KernelSU 模块）

## 行为

- 开发者选项里 **“OEM 解锁” 打开**（`sys.oem_unlock_allowed=1`）→ 模块不干预，关机/重启正常；
- **“OEM 解锁” 关闭**（`=0`）→ 用 SELinux `deny ... capability sys_boot` 阻断
  `system_server` / `adbd` / `shell` / `init` 的关机、重启能力，软件层面无法关机/重启。

开机时读取一次，运行时每 5 秒复查一次；一旦检测到 `=0` 就立即生效。

## 恢复

SELinux deny **不能在运行时撤销**，所以：

1. 打开“OEM 解锁”；
2. **长按电源键约 10 秒硬重启**（硬件复位，不受 deny 影响）；
3. 下次开机会读到 `=1`，不再打 deny，关机/重启恢复正常。

## 已知限制

- 硬重启（长按电源）永远可用，这是最后的逃生通道；
- 如果开机时 `sys.oem_unlock_allowed` 还是 0，本次开机就会一直被锁；
- 建议先确认 `sys.oem_unlock_allowed` 的实际值（`getprop sys.oem_unlock_allowed`）。

## 安装

```bash
su -c 'ksud module install /sdcard/Download/oem_power_guard.zip'
# 立即测试（不重启）：
su -c 'setprop sys.oem_unlock_allowed 0'
su -c 'sh /data/adb/modules/oem_power_guard/service.sh'
# 看日志：
su -c 'cat /data/adb/modules/oem_power_guard/guard.log'
```

## 卸载

```bash
su -c 'ksud module uninstall oem_power_guard'
# deny 在重启后自动消失
```
