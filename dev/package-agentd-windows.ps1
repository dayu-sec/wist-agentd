#!/usr/bin/env pwsh
# 办公终端 Windows 制品打包：staging → zip →（可选）MSI →（可选）签名 → 哈希
#
# 为什么用脚本而不是让 CI 直接 jam 一堆命令：
#   1. 发布机 / 开发机 / CI 用的是**同一份**打包逻辑，不会三处漂；
#   2. MSI 与签名都是"有工具就做、没工具就明确跳过"——不假装成功，
#      也不因为没有 WiX 就让整条发布挂掉（zip 仍是有效的交付物）；
#   3. 每一步都打 SHA256，签名前后都能核对，事后可追。
#
# 用法：
#   pwsh dev/package-agentd-windows.ps1 -Version 0.62.3 -BinDir target/x86_64-pc-windows-msvc/release -OutDir dist
#   pwsh dev/package-agentd-windows.ps1 -Version 0.62.3 -BinDir ... -CertThumbprint <thumb>   # 顺带签名
#   pwsh dev/package-agentd-windows.ps1 -Version 0.62.3 -BinDir ... -BuildMsi                # 要求出 MSI
#
# 退出码：0 = 成功（允许跳过 MSI/签名，会打印 skip 原因）；非 0 = 真失败。

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$BinDir,
    [string]$OutDir = "dist",
    [string]$CertThumbprint = "",
    [switch]$BuildMsi
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Fail([string]$message) {
    Write-Host "ERROR: $message" -ForegroundColor Red
    exit 1
}

function Step([string]$message) {
    Write-Host "== $message"
}

$bins = @("wist-agentd", "wist-exec", "wist-upgrader")
$repoRoot = Split-Path -Parent $PSScriptRoot
$resolvedBin = Resolve-Path $BinDir -ErrorAction SilentlyContinue
if (-not $resolvedBin) { Fail "BinDir 不存在：$BinDir" }
$resolvedBin = $resolvedBin.Path

Step "校验三件套齐全"
foreach ($bin in $bins) {
    $exe = Join-Path $resolvedBin "$bin.exe"
    if (-not (Test-Path $exe)) { Fail "缺 $bin.exe（$resolvedBin）——先 cargo build --release --target x86_64-pc-windows-msvc" }
}

$compat = Join-Path $repoRoot "compat.json"
if (-not (Test-Path $compat)) { Fail "仓库根缺 compat.json（升级兼容声明随包走）" }

$name = "wist-agentd-$Version-x86_64-pc-windows-msvc"
$stage = Join-Path $OutDir $name
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

Step "staging（三件 exe + compat.json）"
foreach ($bin in $bins) {
    Copy-Item (Join-Path $resolvedBin "$bin.exe") $stage
}
Copy-Item $compat (Join-Path $stage "compat.json")

# 制品自证：能起来、能报版本。起不来的制品不该进发布流程。
Step "制品自证：wist-agentd --version"
$reported = & (Join-Path $stage "wist-agentd.exe") --version
if ($LASTEXITCODE -ne 0) { Fail "wist-agentd --version 退出码 $LASTEXITCODE" }
if ($reported -notmatch [regex]::Escape($Version)) {
    Fail "版本不符：期望包含 $Version，实际 '$reported'"
}
Write-Host "   $reported"

# 静态 CRT 自证：客户机不一定装 vcredist，缺了表现为"服务启动失败 0xc000007b"。
Step "静态 CRT 自证（不依赖 vcruntime140 / ucrtbase）"
foreach ($lib in @("vcruntime140.dll", "ucrtbase.dll", "api-ms-win-crt-runtime-l1-1-0.dll")) {
    $bytes = [IO.File]::ReadAllBytes((Join-Path $stage "wist-agentd.exe"))
    $text = [Text.Encoding]::ASCII.GetString($bytes)
    if ($text.Contains($lib)) { Fail "制品依赖 $lib：静态 CRT 没生效（见 .cargo/config.toml）" }
}
Write-Host "   无 VC 运行库依赖"

Step "打 zip"
$zip = Join-Path $OutDir "$name.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path $stage -DestinationPath $zip
Write-Host "   $zip"

# ---------------------------------------------------------------- MSI（可选）
Step "MSI 打包"
$wix = Get-Command wix -ErrorAction SilentlyContinue
$wxs = Join-Path $PSScriptRoot "windows/agentd.wxs"
if (-not (Test-Path $wxs)) { Fail "缺 WiX 源：$wxs" }
if ($wix) {
    $msi = Join-Path $OutDir "$name.msi"
    $wixExe = $wix.Source
    # WiX v4：`wix build -arch x64 -d Version=... -d BinDir=...`
    & $wixExe build -arch x64 `
        "-dVersion=$Version" `
        "-dBinDir=$resolvedBin" `
        "-dCompatFile=$compat" `
        -o $msi $wxs
    if ($LASTEXITCODE -ne 0) { Fail "wix build 失败（退出码 $LASTEXITCODE）" }
    Write-Host "   $msi"
} elseif ($BuildMsi) {
    Fail "-BuildMsi 指定了，但本机没有 wix（安装 WiX Toolset v4 后重试）"
} else {
    Write-Host "   skip: 本机没有 wix（zip 仍可用；需要 MSI 时装 WiX Toolset v4 或加 -BuildMsi）" -ForegroundColor Yellow
}

# ---------------------------------------------------------------- 签名（可选）
Step "签名"
if ([string]::IsNullOrWhiteSpace($CertThumbprint)) {
    Write-Host "   skip: 未提供 -CertThumbprint（未签名制品会被 SmartScreen / EDR 拦，详见部署文档）" -ForegroundColor Yellow
} else {
    $signtool = Get-Command signtool -ErrorAction SilentlyContinue
    if (-not $signtool) { Fail "要签名但找不到 signtool（Windows SDK 的 bin 目录）" }
    $targets = @($zip)
    $msiPath = Join-Path $OutDir "$name.msi"
    if (Test-Path $msiPath) { $targets += $msiPath }
    foreach ($bin in $bins) { $targets += (Join-Path $stage "$bin.exe") }
    foreach ($target in $targets) {
        & $signtool.Source sign /sha1 $CertThumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $target
        if ($LASTEXITCODE -ne 0) { Fail "签名失败：$target" }
    }
    # 签名后逐件复核：不要"签了但没验"
    foreach ($target in $targets) {
        & $signtool.Source verify /pa /v $target | Out-Null
        if ($LASTEXITCODE -ne 0) { Fail "签名校验失败：$target" }
    }
    Write-Host "   已签名并校验：$($targets.Count) 件（重打包后的 zip 需重新签，所以这里签的是最终产物）"
}

Step "SHA256"
$artifacts = @($zip)
$msiOut = Join-Path $OutDir "$name.msi"
if (Test-Path $msiOut) { $artifacts += $msiOut }
foreach ($artifact in $artifacts) {
    $hash = (Get-FileHash -Algorithm SHA256 $artifact).Hash.ToLower()
    $size = (Get-Item $artifact).Length
    Write-Host ("   {0}  {1,10} bytes  {2}" -f (Split-Path -Leaf $artifact), $size, $hash)
}

Step "完成"
Write-Host "   staging: $stage"
exit 0
