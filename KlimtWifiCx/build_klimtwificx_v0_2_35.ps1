# SPDX-License-Identifier: MS-PL
# Copyright (c) 2026 Ko_KO_CHICKEN
# build_klimtwificx_v0_2_35.ps1 - build + test-sign KlimtWifiCx (klimt MT6653 WiFiCx driver, stage W-2b)
# Run inside the EWDK prompt (D:\LaunchBuildEnv.cmd or E:\LaunchBuildEnv.cmd), normally through build_klimtwificx_v0_2_35.cmd.
# Output: package-klimtwificx-v0_2_35\ (KlimtWifiCx.sys/.inf/.cat, klimt_test.cer, devcon.exe, phone scripts)
param(
    [string]$Subject    = 'CN=klimt WoA Test 2020'
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here
function Fail([string]$m) { Write-Host "ERROR: $m" -ForegroundColor Red; exit 1 }
function Sha([string]$p) { (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower() }

Write-Host '== 1/7 check source files'
foreach ($f in @(
    'src\network\wlan\wificx\drivercode\kw6653_v0_2_35.c',
    'src\network\wlan\wificx\drivercode\kw6653.h',
    'src\network\wlan\wificx\drivercode\wifihal.cpp',
    'src\network\wlan\wificx\drivercode\wifihal.h',
    'src\network\wlan\wificx\drivercode\wifitransition.cpp',
    'src\network\wlan\wificx\drivercode\wifirequest.cpp',
    'src\network\wlan\wificx\drivercode\adapter.cpp',
    'src\network\netadaptercx\netvadapterlibrary\code\adapter.cpp',
    'src\network\netadaptercx\netvadapterlibrary\code\txqueue.cpp',
    'src\network\netadaptercx\netvadapterlibrary\code\txqueue.h',
    'src\network\netadaptercx\netvadapterlibrary\code\rxqueue.cpp',
    'src\network\netadaptercx\netvadapterlibrary\code\rxqueue.h',
    'src\network\wlan\wificx\km\KlimtWifiCx.vcxproj',
    'src\network\wlan\wificx\km\KlimtWifiCx.inf')) {
    if (-not (Test-Path -LiteralPath $f)) { Fail "$f missing" }
}
foreach ($f in @('install_klimtwificx_v0_2_35.cmd', 'klimtwificx_status_v0_2_35.cmd', 'uninstall_klimtwificx_v0_2_35.cmd', 'klimtwificx_set_v0_2_35.cmd')) {
    if (-not (Test-Path -LiteralPath $f)) { Fail "$f missing" }
}

Write-Host '== 2/7 find the kit and tools'
$roots = @()
foreach ($r in @($env:WDKContentRoot, $env:WindowsSdkDir)) { if ($r -and (Test-Path $r)) { $roots += $r } }
foreach ($d in (Get-PSDrive -PSProvider FileSystem)) {
    $c = Join-Path $d.Root 'Program Files\Windows Kits\10'
    if (Test-Path $c) { $roots += $c }
}
$roots = $roots | Select-Object -Unique
if ($roots.Count -eq 0) { Fail 'no Windows Kits\10 found - mount the EWDK (D:\ or E:\) or open LaunchBuildEnv.cmd first' }
$kit = $null
foreach ($r in $roots) {
    $w = Get-ChildItem -Path (Join-Path $r 'Include') -Directory -ErrorAction SilentlyContinue | Where-Object { Test-Path (Join-Path $_.FullName 'km\wlan\2.0') } | Sort-Object Name -Descending | Select-Object -First 1
    if ($w) { $kit = $r; $kitVer = $w.Name; break }
}
if (-not $kit) { Fail 'this kit has no km\wlan\2.0 (WiFiCx TLV generator/parser) - need a newer EWDK' }
Write-Host "  kit $kit  version $kitVer"
foreach ($sub in @('km\wificx', 'km\netadaptercx', 'km\wdf\kmdf')) {
    $p = Join-Path $kit "Include\$kitVer\$sub"
    if (Test-Path $p) { Write-Host ("  {0,-16} {1}" -f $sub, ((Get-ChildItem $p -Directory | ForEach-Object Name) -join ' ')) }
}
$tlvlib = Get-ChildItem -Path (Join-Path $kit "Lib\$kitVer\km\arm64") -Recurse -Filter 'WificxTLVGenParse.lib' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $tlvlib) { Fail "WificxTLVGenParse.lib (arm64) not found under Lib\$kitVer\km\arm64" }
Write-Host "  TLV lib $($tlvlib.FullName)"

$msb = Get-Command msbuild.exe -ErrorAction SilentlyContinue
if (-not $msb) { Fail 'msbuild not found - open the EWDK prompt first (D:\LaunchBuildEnv.cmd or E:\LaunchBuildEnv.cmd)' }
function FindTool([string]$name, [string]$archPattern) {
    $g = Get-Command $name -ErrorAction SilentlyContinue
    if ($g) { return $g.Path }
    $c = Get-ChildItem -Path (Join-Path $kit 'bin') -Recurse -Filter $name -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match $archPattern } | Sort-Object FullName -Descending | Select-Object -First 1
    if ($c) { return $c.FullName }
    return $null
}
$signtool = FindTool 'signtool.exe' '\\x64\\'
$inf2cat  = FindTool 'Inf2Cat.exe' '\\x86\\'
if (-not $signtool) { Fail 'signtool.exe not found' }
if (-not $inf2cat) { Fail 'Inf2Cat.exe not found' }
$devcon = Get-ChildItem -Path (Join-Path $kit 'Tools') -Recurse -Filter devcon.exe -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match '\\arm64\\' } | Sort-Object FullName -Descending | Select-Object -First 1
if (-not $devcon) { Fail 'arm64 devcon.exe not found under the kit Tools folder' }
Write-Host "  msbuild  $($msb.Path)"
Write-Host "  signtool $signtool"
Write-Host "  inf2cat  $inf2cat"
Write-Host "  devcon   $($devcon.FullName)"

Write-Host '== 3/7 find the test certificate'
$cert = $null; $store = ''
foreach ($loc in @('CurrentUser', 'LocalMachine')) {
    $c = Get-ChildItem -Path "Cert:\$loc\My" -ErrorAction SilentlyContinue | Where-Object { $_.Subject -eq $Subject -and $_.HasPrivateKey } | Select-Object -First 1
    if ($c) { $cert = $c | Select-Object -First 1; $store = $loc; break }
}
if (-not $cert) { Fail "no certificate '$Subject' with a private key in CurrentUser\My or LocalMachine\My - run windows\new-test-cert.ps1 of the main pIMP repository once on this PC" }
Write-Host "  $($cert.Subject) $($cert.Thumbprint) in $store\My"

Write-Host '== 4/7 msbuild KlimtWifiCx (Release|ARM64, also builds netvadapterlibrary)'
$proj = Join-Path $here 'src\network\wlan\wificx\km\KlimtWifiCx.vcxproj'
foreach ($d in @('src\network\wlan\wificx\km\ARM64', 'src\network\netadaptercx\netvadapterlibrary\wifi_km\ARM64')) {
    if (Test-Path $d) { Remove-Item -Recurse -Force $d }
}
$ErrorActionPreference = 'Continue'
& $msb.Path $proj /nologo /v:minimal /p:Configuration=Release /p:Platform=ARM64
$rc = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($rc -ne 0) { Fail "msbuild failed (exit $rc)" }
$sys = Get-ChildItem -Path 'src\network\wlan\wificx\km' -Recurse -Filter 'KlimtWifiCx.sys' | Where-Object { $_.FullName -match '\\ARM64\\Release\\' } | Select-Object -First 1
if (-not $sys) { Fail 'msbuild said OK but KlimtWifiCx.sys was not found under km\ARM64\Release' }
$inf = Get-ChildItem -Path $sys.DirectoryName -Filter 'KlimtWifiCx.inf' | Select-Object -First 1
if (-not $inf) { $inf = Get-ChildItem -Path 'src\network\wlan\wificx\km\ARM64\Release' -Recurse -Filter 'KlimtWifiCx.inf' | Select-Object -First 1 }
if (-not $inf) { Fail 'stamped KlimtWifiCx.inf not found in the build output' }
if ((Get-Content -LiteralPath $inf.FullName -Raw) -match '\$KMDFVERSION\$') { Fail 'INF was not stamped ($KMDFVERSION$ still present)' }
$kmdf = (Select-String -LiteralPath $inf.FullName -Pattern 'KmdfLibraryVersion\s*=\s*(\S+)').Matches[0].Groups[1].Value
Write-Host "  sys $($sys.FullName)"
Write-Host "  inf $($inf.FullName)  (KMDF $kmdf)"

Write-Host '== 5/7 package + sign'
$pkg = Join-Path $here 'package-klimtwificx-v0_2_35'
if (Test-Path $pkg) { Remove-Item -Recurse -Force $pkg }
New-Item -ItemType Directory -Path $pkg | Out-Null
Copy-Item -LiteralPath $sys.FullName -Destination $pkg
Copy-Item -LiteralPath $inf.FullName -Destination $pkg
function SignFile([string]$p) {
    $a = @('sign', '/fd', 'SHA256', '/sha1', $cert.Thumbprint, '/s', 'My')
    if ($store -eq 'LocalMachine') { $a += '/sm' }
    $a += $p
    $ErrorActionPreference = 'Continue'
    & $signtool @a
    $r = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($r -ne 0) { Fail "signtool failed on $p (exit $r)" }
}
SignFile (Join-Path $pkg 'KlimtWifiCx.sys')
$ErrorActionPreference = 'Continue'
& $inf2cat "/driver:$pkg" '/os:10_RS5_ARM64' /uselocaltime
$rc = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
$cat = Join-Path $pkg 'KlimtWifiCx.cat'
if (($rc -ne 0) -or -not (Test-Path $cat)) { Fail "Inf2Cat failed (exit $rc)" }
SignFile $cat
foreach ($f in @('KlimtWifiCx.sys', 'KlimtWifiCx.cat')) {
    $sig = Get-AuthenticodeSignature -FilePath (Join-Path $pkg $f)
    if (-not $sig.SignerCertificate -or $sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint) { Fail "signature check failed on $f" }
}

Write-Host '== 6/7 certificate (public part) + devcon + phone scripts'
Export-Certificate -Cert $cert -FilePath (Join-Path $pkg 'klimt_test.cer') -Type CERT | Out-Null
Copy-Item -LiteralPath $devcon.FullName -Destination $pkg
foreach ($f in @('install_klimtwificx_v0_2_35.cmd', 'klimtwificx_status_v0_2_35.cmd', 'uninstall_klimtwificx_v0_2_35.cmd', 'klimtwificx_set_v0_2_35.cmd')) { Copy-Item -LiteralPath $f -Destination $pkg }

Write-Host '== 7/7 result'
Get-ChildItem $pkg | ForEach-Object { Write-Host ("    {0,-34} {1,9} B  {2}" -f $_.Name, $_.Length, (Sha $_.FullName).Substring(0, 16)) }
Write-Host '=== KlimtWifiCx v0.2.35 BUILD OK ===' -ForegroundColor Green
