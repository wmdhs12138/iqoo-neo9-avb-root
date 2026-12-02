#!/system/bin/sh
# OEM Power Guard
#   sys.oem_unlock_allowed == 1  -> 不干预（正常关机/重启）
#   sys.oem_unlock_allowed == 0  -> 打 SELinux deny，禁止软件关机/重启
# 说明：deny 无法在运行时撤销；要恢复请把 OEM 解锁打开，然后长按电源硬重启。
# 用法：service.sh        正常模式（后台守护，供开机调用）
#       service.sh once   只执行一次（调试用，不驻留）

MODDIR=${0%/*}
LOG="$MODDIR/guard.log"
POLICY="$MODDIR/bin/magiskpolicy"
FLAG="/data/adb/oem_power_guard.applied"

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG"; }

chmod 755 "$POLICY" 2>/dev/null
rm -f "$FLAG"

apply_denies() {
    [ -f "$FLAG" ] && return 0
    [ -x "$POLICY" ] || { log "magiskpolicy missing"; return 1; }
    "$POLICY" --live \
        "deny system_server system_server capability sys_boot" \
        "deny adbd adbd capability sys_boot" \
        "deny shell shell capability sys_boot" \
        "deny init init capability sys_boot" >>"$LOG" 2>&1
    rc=$?
    if [ "$rc" -eq 0 ]; then
        touch "$FLAG"
        log "SELinux deny applied: sys_boot blocked (system_server/adbd/shell/init)"
    else
        log "magiskpolicy failed rc=$rc"
    fi
    return "$rc"
}

run_initial() {
    i=0
    while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 150 ]; do
        sleep 2
        i=$((i + 1))
    done
    log "==== boot_completed=$(getprop sys.boot_completed) (waited ${i}x2s)"
    val=$(getprop sys.oem_unlock_allowed)
    log "sys.oem_unlock_allowed=$val"
    [ "$val" = "0" ] && apply_denies
}

case "$1" in
    once)
        run_initial
        exit 0
        ;;
esac

# 开机模式：先跑一次，再 detach 一个守护进程（stdin/out/err 全部脱离，避免挂住调用方）
run_initial
(
    while true; do
        v=$(getprop sys.oem_unlock_allowed)
        if [ "$v" = "0" ] && [ ! -f "$FLAG" ]; then
            log "detected sys.oem_unlock_allowed=0 at runtime"
            apply_denies
        fi
        sleep 5
    done
) </dev/null >/dev/null 2>&1 &

exit 0
