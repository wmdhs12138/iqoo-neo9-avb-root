#!/system/bin/sh
# OEM Unlock Force-On
# 把 sys.oem_unlock_allowed 强制保持为 1
MODDIR=${0%/*}
LOG="$MODDIR/force.log"
log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG"; }

setprop sys.oem_unlock_allowed 1
log "post-fs-data: sys.oem_unlock_allowed=$(getprop sys.oem_unlock_allowed)"
