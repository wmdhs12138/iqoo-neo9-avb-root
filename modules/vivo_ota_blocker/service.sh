#!/system/bin/sh
# vivo/iQOO OTA 阻断 —— KernelSU 模块 service 阶段脚本
MODDIR=${0%/*}
LOG="$MODDIR/ota_blocker.log"

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG"; }

# 等系统启动完成（service 阶段可能较早）
i=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 150 ]; do
    sleep 2
    i=$((i + 1))
done
log "==== boot_completed=$(getprop sys.boot_completed) (waited ${i}x2s)"

# 1) 禁用 vivo/iQOO 的 OTA / 组件更新应用
for p in com.bbk.updater com.vivo.cota; do
    if pm list packages -d 2>/dev/null | grep -qx "package:$p"; then
        log "$p 已经是 disabled"
    else
        out=$(pm disable-user --user 0 "$p" 2>&1)
        log "disable $p -> $out"
    fi
done

# 2) 停掉 A/B OTA 后台升级引擎
stop update_engine 2>/dev/null
log "update_engine now: $(getprop init.svc.update_engine)"

# 3) 兜底：关闭自动更新开关
settings put global ota_disable_automatic_update 1 2>/dev/null
settings put secure ota_disable_automatic_update 1 2>/dev/null
resetprop persist.sys.updater.silent true 2>/dev/null

log "done"
