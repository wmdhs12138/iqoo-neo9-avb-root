#!/system/bin/sh
# OEM Unlock Force-On
# 把 sys.oem_unlock_allowed 强制保持为 1（daemon.sh 每 2 秒复查）
MODDIR=${0%/*}
LOG="$MODDIR/force.log"
log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG"; }

chmod 755 "$MODDIR/daemon.sh" 2>/dev/null

force_once() {
    cur=$(getprop sys.oem_unlock_allowed)
    if [ "$cur" != "1" ]; then
        setprop sys.oem_unlock_allowed 1
        log "forced(once): '$cur' -> '$(getprop sys.oem_unlock_allowed)'"
    fi
}

case "$1" in
    once) force_once; exit 0 ;;
esac

force_once

# setsid 脱离会话，避免调用方（例如 adb shell 的 pty）被挂住
setsid sh "$MODDIR/daemon.sh" </dev/null >/dev/null 2>&1 &

exit 0
