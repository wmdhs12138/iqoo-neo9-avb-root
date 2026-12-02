#!/system/bin/sh
# 守护：把 sys.oem_unlock_allowed 强制保持为 1
MODDIR=${0%/*}
LOG="$MODDIR/force.log"
log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG"; }

while true; do
    cur=$(getprop sys.oem_unlock_allowed)
    if [ "$cur" != "1" ]; then
        setprop sys.oem_unlock_allowed 1
        log "forced: '$cur' -> '$(getprop sys.oem_unlock_allowed)'"
    fi
    sleep 2
done
