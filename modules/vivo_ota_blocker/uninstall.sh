#!/system/bin/sh
# 卸载模块时恢复 OTA 应用（KernelSU 在删除模块时执行）
pm enable --user 0 com.bbk.updater 2>/dev/null
pm enable --user 0 com.vivo.cota 2>/dev/null
settings put global ota_disable_automatic_update 0 2>/dev/null
settings put secure ota_disable_automatic_update 0 2>/dev/null
