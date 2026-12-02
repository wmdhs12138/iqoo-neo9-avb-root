param(
    [switch]$Push,
    [switch]$StockInitBoot
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$proj = $PSScriptRoot
$payload = Join-Path $proj 'payload'
$signed = Join-Path $root 'signed\PD2338B_A_14.0.17.2.W10.V000L1'

New-Item -ItemType Directory -Force $payload | Out-Null

# 默认用 KernelSU 补丁过的 init_boot（永久 root）；-StockInitBoot 用原版
$initBoot = if ($StockInitBoot) {
    Join-Path $signed 'init_boot.img'
} else {
    Join-Path $root 'flash\init_boot_ksu_signed.img'
}

$map = [ordered]@{
    'devinfo'       = (Join-Path $root 'modified\devinfo_oem_with_userkey.img')
    'vbmeta'        = (Join-Path $signed 'vbmeta.img')
    'vbmeta_system' = (Join-Path $signed 'vbmeta_system.img')
    'boot'          = (Join-Path $signed 'boot.img')
    'init_boot'     = $initBoot
    'vendor_boot'   = (Join-Path $signed 'vendor_boot.img')
    'dtbo'          = (Join-Path $signed 'dtbo.img')
    'recovery'      = (Join-Path $signed 'recovery.img')
}

$lines = @('# <partition-base> <file> <md5>')
foreach ($k in $map.Keys) {
    $src = $map[$k]
    if (-not (Test-Path $src)) { throw "missing: $src" }
    $dst = Join-Path $payload ($k + '.img')
    Copy-Item $src $dst -Force
    $md5 = (Get-FileHash $dst -Algorithm MD5).Hash.ToLower()
    $lines += ("{0} {1} {2}" -f $k, ($k + '.img'), $md5)
    Write-Host ("{0,-14} {1}  {2,12}" -f $k, $md5, (Get-Item $dst).Length)
}
$lines | Set-Content -Encoding ASCII (Join-Path $payload 'manifest.txt')
Write-Host "`npayload -> $payload  (init_boot = $initBoot)"

if ($Push) {
    adb shell "mkdir -p /sdcard/AVBRoot"
    adb push "$payload\." /sdcard/AVBRoot/ 2>&1 | Select-Object -Last 3
    adb shell "ls -l /sdcard/AVBRoot"
}
