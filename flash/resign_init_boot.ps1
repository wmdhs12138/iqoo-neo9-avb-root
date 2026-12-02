param(
    [Parameter(Mandatory = $true)][string]$PatchedRaw,
    [string]$Out = ""
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Out) { $Out = Join-Path $root 'flash\init_boot_ksu_signed.img' }

$avbroot = Join-Path $root 'avbroot-3.39.1-x86_64-pc-windows-msvc\avbroot.exe'
$toml    = Join-Path $root 'analysis\init_boot.toml'
$key     = Join-Path $root 'signed\PD2338B_A_14.0.17.2.W10.V000L1\avb-plaintext.pem'
$pkmd    = Join-Path $root 'signed\PD2338B_A_14.0.17.2.W10.V000L1\avb_pkmd.bin'

if (-not (Test-Path $PatchedRaw)) { throw "找不到补丁镜像: $PatchedRaw" }

Write-Host "== 1) 用现有 salt/描述符重签 init_boot（自定义 key） =="
& $avbroot avb pack --input-info $toml --input-raw $PatchedRaw --output $Out --key $key --force
if ($LASTEXITCODE -ne 0) { throw "avb pack 失败" }

Write-Host "`n== 2) 验证签名与 hash =="
& $avbroot avb verify -i $Out -p $pkmd
if ($LASTEXITCODE -ne 0) { throw "avb verify 失败" }

$f = Get-Item $Out
$md5 = (Get-FileHash $Out -Algorithm MD5).Hash.ToLower()
$sha = (Get-FileHash $Out -Algorithm SHA256).Hash.ToLower()
Write-Host "`n== 产物 =="
Write-Host ("path   : {0}" -f $f.FullName)
Write-Host ("size   : {0}  (必须 = 8388608)" -f $f.Length)
Write-Host ("md5    : {0}" -f $md5)
Write-Host ("sha256 : {0}" -f $sha)
if ($f.Length -ne 8388608) { Write-Warning "大小不是 8MB，检查补丁镜像是否过大" }
