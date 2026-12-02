# OEM Unlock Force-On（KernelSU 模块）

强制把 **`sys.oem_unlock_allowed`** 保持为 `1`，也就是让开发者选项里的
“OEM 解锁”始终处于**开着**的状态：

- `post-fs-data.sh`：一开机就置 1；
- `service.sh`：每 2 秒复查，一旦被改成 0 就立刻改回 1。

## 环境

- iQOO Neo 9 / PD2338（Android 14, OriginOS 14.1）
- KernelSU（LKM 模式，已刷入 init_boot）

## 安装

```bash
su -c 'ksud module install /sdcard/Download/oem_unlock_force.zip'
```

## 验证

```bash
su -c 'setprop sys.oem_unlock_allowed 0'   # 模拟被关
sleep 3
su -c 'getprop sys.oem_unlock_allowed'     # 应为 1
su -c 'cat /data/adb/modules/oem_unlock_force/force.log'
```

## 说明

- 只改属性，不改设置存储；系统设置界面里那个开关可能仍显示“关”，实际属性会被强制为 1；
- 如果系统在开机时把属性写成别的值，模块会在 2 秒内改回；
- 卸载：`su -c 'ksud module uninstall oem_unlock_force'`，重启后不再强制。
