#!/usr/bin/env pwsh
# 办公终端 Windows 制品打包：staging → 签 exe → zip → MSI → 签 MSI → 哈希
#
# 为什么用脚本而不是让 CI 直接 jam 一堆命令：
#   1. 发布机 / 开发机 / CI 用的是**同一份**打包逻辑，不会三处漂；
#   2. MSI 与签名都是"有工具就做、没工具就明确跳过"——不假装成功，
#      也不因为没有 WiX 就让整条发布挂掉（zip 仍是有效的交付物）；
#   3. 每一步都打 SHA256，签名前后都能核对，事后可追。
#
# **签名顺序**（很容易搞错）：先签 staging 里的 exe，再打 zip；MSI 先打再签。
# 反过来（先打 zip 再签 exe）会让 zip 里装着一份**未签名**的 exe——签名等于白做。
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

$signtool = $null
$shouldSign = -not [string]::IsNullOrWhiteSpace($CertThumbprint)
if ($shouldSign) {
    $signtool = Get-Command signtool -ErrorAction SilentlyContinue
    if (-not $signtool) { Fail "要签名但找不到 signtool（Windows SDK 的 bin 目录）" }
}

function Sign-File([string]$path) {
    & $signtool.Source sign /sha1 $CertThumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $path
    if ($LASTEXITCODE -ne 0) { Fail "签名失败：$path" }
    # 签完就验：不要"签了但没验"
    & $signtool.Source verify /pa /v $path | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "签名校验失败：$path" }
}

# 先签 exe，再打 zip —— 顺序反了 zip 里就是未签名的 exe
Step "签名（staging 里的 exe，打包前）"
if (-not $shouldSign) {
    Write-Host "   skip: 未提供 -CertThumbprint（未签名制品会被 SmartScreen / EDR 拦，详见部署文档）" -ForegroundColor Yellow
} else {
    foreach ($bin in $bins) { Sign-File (Join-Path $stage "$bin.exe") }
    Write-Host "   已签名并校验：$($bins.Count) 个 exe"
}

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
$msi = Join-Path $OutDir "$name.msi"
$msiBuilt = $false
if ($wix) {
    & $wix.Source build -arch x64 `
        "-dVersion=$Version" `
        "-dBinDir=$resolvedBin" `
        "-dCompatFile=$compat" `
        -o $msi $wxs
    if ($LASTEXITCODE -ne 0) { Fail "wix build 失败（退出码 $LASTEXITCODE）" }
    $msiBuilt = $true
    Write-Host "   $msi"
} elseif ($BuildMsi) {
    Fail "-BuildMsi 指定了，但本机没有 wix（安装 WiX Toolset v4 后重试）"
} else {
    Write-Host "   skip: 本机没有 wix（zip 仍可用；需要 MSI 时装 WiX Toolset v4 或加 -BuildMsi）" -ForegroundColor Yellow
}

Step "签名（MSI，打包后）"
if (-not $msiBuilt) {
    Write-Host "   skip: 没有 MSI"
} elseif (-not $shouldSign) {
    Write-Host "   skip: 未提供 -CertThumbprint" -ForegroundColor Yellow
} else {
    Sign-File $msi
    Write-Host "   已签名并校验：MSI"
}

Step "SHA256"
$artifacts = @($zip)
if ($msiBuilt) { $artifacts += $msi }
foreach ($artifact in $artifacts) {
    $hash = (Get-FileHash -Algorithm SHA256 $artifact).Hash.ToLower()
    $size = (Get-Item $artifact).Length
    Write-Host ("   {0}  {1,10} bytes  {2}" -f (Split-Path -Leaf $artifact), $size, $hash)
}

Step "完成"
Write-Host "   staging: $stage"
exit 0
