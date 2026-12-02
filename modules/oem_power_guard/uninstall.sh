#!/system/bin/sh
# 卸载时只清理标记；SELinux deny 会在下次重启后自然消失
rm -f /data/adb/oem_power_guard.applied
