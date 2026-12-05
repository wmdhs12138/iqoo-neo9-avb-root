$ErrorActionPreference = 'Stop'
$proj = $PSScriptRoot
$sdk  = 'C:\Users\Administrator\Android\sdk'
$jdk  = 'C:\Program Files\Java\jdk-24'
$bt   = Join-Path $sdk 'build-tools\34.0.0'
$jar  = Join-Path $sdk 'platforms\android-34\android.jar'
$out  = Join-Path $proj 'build'
$cache = Join-Path $proj '.cache'

$avbVer = '3.41.0'
$avbZipName = "avbroot-$avbVer-aarch64-linux-android31.zip"
$avbUrl = "https://github.com/chenxiaolong/avbroot/releases/download/v$avbVer/$avbZipName"
$avbSha = '811df146adec57778571805e0951cf5c56e9ef158fd62c1c24e89327dda76f7e'

New-Item -ItemType Directory -Force $out, $cache | Out-Null
if (Test-Path "$out\classes") { Remove-Item "$out\classes" -Recurse -Force }
if (Test-Path "$out\dex")     { Remove-Item "$out\dex" -Recurse -Force }
if (Test-Path "$out\native")  { Remove-Item "$out\native" -Recurse -Force }
Remove-Item "$out\*.apk" -Force -ErrorAction SilentlyContinue

Write-Host "== 0/6 prepare official avbroot ($avbVer aarch64-linux-android31) =="
$zipPath = Join-Path $cache $avbZipName
if (-not (Test-Path $zipPath)) {
    Invoke-WebRequest -Uri $avbUrl -OutFile $zipPath
}
$gotSha = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
if ($gotSha -ne $avbSha) {
    throw "avbroot zip SHA-256 mismatch: got $gotSha, expected $avbSha"
}
$nativeDir = Join-Path $out 'native'
Expand-Archive -Path $zipPath -DestinationPath $nativeDir -Force
$avbBinPath = Join-Path $nativeDir 'avbroot'
if (-not (Test-Path $avbBinPath)) { throw "avbroot binary not found in archive" }

Write-Host "== 1/6 aapt2 compile + link =="
$resArgs = @()
if (Test-Path "$proj\res") {
    & "$bt\aapt2.exe" compile --dir "$proj\res" -o "$out\res.zip"
    if ($LASTEXITCODE -ne 0) { throw "aapt2 compile failed" }
    $resArgs = @('-R', "$out\res.zip")
}
& "$bt\aapt2.exe" link -o "$out\base.apk" `
    --manifest "$proj\AndroidManifest.xml" `
    -I $jar --min-sdk-version 26 --target-sdk-version 34 `
    --version-code 1 --version-name "1.0" `
    @resArgs
if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }

Write-Host "== 2/6 javac =="
New-Item -ItemType Directory -Force "$out\classes" | Out-Null
$srcs = Get-ChildItem -Recurse "$proj\src" -Filter *.java | ForEach-Object { $_.FullName }
& "$jdk\bin\javac.exe" -source 8 -target 8 -bootclasspath $jar -encoding UTF-8 -d "$out\classes" $srcs
if ($LASTEXITCODE -ne 0) { throw "javac failed" }

Write-Host "== 3/6 d8 =="
New-Item -ItemType Directory -Force "$out\dex" | Out-Null
$classes = Get-ChildItem -Recurse "$out\classes" -Filter *.class | ForEach-Object { $_.FullName }
& "$bt\d8.bat" --lib $jar --min-api 26 --output "$out\dex" $classes
if ($LASTEXITCODE -ne 0) { throw "d8 failed" }

Write-Host "== 4/6 add classes.dex & lib/arm64-v8a/libavbroot.so =="
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open("$out\base.apk", [System.IO.Compression.ZipArchiveMode]::Update)
foreach ($pair in @(
    @{ Name = 'classes.dex'; Path = "$out\dex\classes.dex" },
    @{ Name = 'lib/arm64-v8a/libavbroot.so'; Path = $avbBinPath }
)) {
    $old = $zip.GetEntry($pair.Name); if ($old) { $old.Delete() }
    $entry = $zip.CreateEntry($pair.Name, [System.IO.Compression.CompressionLevel]::NoCompression)
    $s = $entry.Open()
    $bytes = [System.IO.File]::ReadAllBytes($pair.Path)
    $s.Write($bytes, 0, $bytes.Length)
    $s.Close()
}
$zip.Dispose()

Write-Host "== 5/6 zipalign =="
& "$bt\zipalign.exe" -f -p 4 "$out\base.apk" "$out\aligned.apk"
if ($LASTEXITCODE -ne 0) { throw "zipalign failed" }

Write-Host "== 6/6 sign =="
$ks = "$proj\debug.keystore"
if (-not (Test-Path $ks)) {
    & "$jdk\bin\keytool.exe" -genkeypair -keystore $ks -alias avb -keyalg RSA -keysize 2048 `
        -validity 10000 -storepass android -keypass android -dname "CN=avbflash"
    if ($LASTEXITCODE -ne 0) { throw "keytool failed" }
}
& "$bt\apksigner.bat" sign --ks $ks --ks-pass pass:android --key-pass pass:android `
    --out "$proj\AVB-Flash.apk" "$out\aligned.apk"
if ($LASTEXITCODE -ne 0) { throw "apksigner failed" }

Write-Host "OK -> $proj\AVB-Flash.apk"
Get-Item "$proj\AVB-Flash.apk" | Select-Object Name, Length
