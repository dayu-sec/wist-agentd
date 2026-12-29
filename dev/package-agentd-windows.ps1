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
#   pwsh dev/package-agentd-windows.ps1 -Version 0.62.3 -BinDir ... -BuildMsi -SignMode Azure  # GlobalSign/Key Vault 签名
#
# 签名模式二选一：
#   -CertThumbprint <thumb>  本机证书库里的证书（自签名冒烟 / 硬件 Token），signtool 签；
#   -SignMode Azure          GlobalSign OV 私钥在 Azure Key Vault HSM 里，AzureSignTool 调
#                            Key Vault 签。调用前须已 `azure/login`（CI 里 OIDC 登录）或本机
#                            `az login`；-kvm 走 DefaultAzureCredential，不传任何密钥。
#
# 退出码：0 = 成功（允许跳过 MSI/签名，会打印 skip 原因）；非 0 = 真失败。

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$BinDir,
    [string]$OutDir = "dist",
    [string]$CertThumbprint = "",
    [ValidateSet("", "Azure")][string]$SignMode = "",
    [string]$AzureKeyVaultUrl = "https://dayu-codesigning.vault.azure.net",
    [string]$AzureCertName = "codesigning4096",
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

if ($SignMode -eq "Azure" -and -not [string]::IsNullOrWhiteSpace($CertThumbprint)) {
    Fail "-SignMode Azure 与 -CertThumbprint 不能同时给：两种模式签出的发布者不同，混用只会让验签断言无所适从"
}
$signtool = $null
$azureSignTool = $null
$shouldSign = ($SignMode -eq "Azure") -or (-not [string]::IsNullOrWhiteSpace($CertThumbprint))
if ($SignMode -eq "Azure") {
    $azureSignTool = Get-Command AzureSignTool -ErrorAction SilentlyContinue
    if (-not $azureSignTool) {
        $candidate = Join-Path $env:USERPROFILE ".dotnet\tools\AzureSignTool.exe"
        if (Test-Path $candidate) { $azureSignTool = Get-Item $candidate }
    }
    if (-not $azureSignTool) { Fail "要 Azure 签名但找不到 AzureSignTool（先 dotnet tool install --global AzureSignTool）" }
    # 验签仍用 signtool /pa：AzureSignTool 只负责签，验要走 Windows 自己的信任链。
    $signtool = Get-Command signtool -ErrorAction SilentlyContinue
    if (-not $signtool) { Fail "要签名但找不到 signtool（Windows SDK 的 bin 目录）" }
} elseif ($shouldSign) {
    $signtool = Get-Command signtool -ErrorAction SilentlyContinue
    if (-not $signtool) { Fail "要签名但找不到 signtool（Windows SDK 的 bin 目录）" }
}

function Sign-File([string]$path) {
    if ($SignMode -eq "Azure") {
        # 时间戳用 GlobalSign 自家 TSA，与证书同源；-kvm 用已登录的 Azure 会话。
        & $azureSignTool.Source sign -fd sha256 -tr http://timestamp.globalsign.com/tsa/advanced -td sha256 `
            -kvu $AzureKeyVaultUrl -kvc $AzureCertName -kvm $path
    } else {
        & $signtool.Source sign /sha1 $CertThumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $path
    }
    if ($LASTEXITCODE -ne 0) { Fail "签名失败：$path" }
    # 签完就验：不要"签了但没验"
    & $signtool.Source verify /pa /v $path | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "签名校验失败：$path" }
}

# 先签 exe，再打 zip —— 顺序反了 zip 里就是未签名的 exe
Step "签名（staging 里的 exe，打包前）"
if (-not $shouldSign) {
    Write-Host "   skip: 未提供 -CertThumbprint / -SignMode Azure（未签名制品会被 SmartScreen / EDR 拦，详见部署文档）" -ForegroundColor Yellow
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
Step "MSI 源预检（不依赖编译器）"
$wxs = Join-Path $PSScriptRoot "windows/agentd.wxs"
if (-not (Test-Path $wxs)) { Fail "缺 WiX 源：$wxs" }

# 发布机上第一次编译最常卡在三处：schema 版本不对、Source 路径不存在、同一文件登记两次。
# 这三件都能在**没有 WiX 的机器**上查出来，所以先查，别等 cargo/wix 报一屏错。
# 必须显式 UTF-8：Windows PowerShell 5.1 默认按 ANSI(936) 读，中文注释会被读坏，
# 进而解析出"无效的特性字符"这种莫名其妙的错误（文件本身没问题，WiX 按 XML 声明读 UTF-8）。
[xml]$wixDoc = Get-Content -Raw -Encoding UTF8 $wxs
$ns = New-Object System.Xml.XmlNamespaceManager($wixDoc.NameTable)
$ns.AddNamespace("w", $wixDoc.DocumentElement.NamespaceURI)

$rootNs = $wixDoc.DocumentElement.NamespaceURI
if ($rootNs -ne "http://wixtoolset.org/schemas/v4/wxs") {
    Fail "WiX 源不是 v4 schema（当前 $rootNs）——v3 与 v4 不兼容，见文件头注释"
}

$files = $wixDoc.SelectNodes("//w:File", $ns)
if (-not $files -or $files.Count -eq 0) { Fail "WiX 源里没有 <File> 元素" }

# 1) Source 必须存在
foreach ($file in $files) {
    $source = [string]$file.GetAttribute("Source")
    if ($source -match '\$\(var\.') {
        # 变量拼接的路径：用已知变量还原后检查。BinDir 指向 staging（见下面 wix build
        # 的 -d BinDir）：MSI 必须装已签名的 exe，所以预检也查 staging 那一份。
        $expanded = $source -replace '\$\(var\.BinDir\)', (Resolve-Path $stage).Path
        $expanded = $expanded -replace '\$\(var\.CompatFile\)', $compat
    } else {
        $expanded = $source
    }
    if (-not (Test-Path $expanded)) { Fail "WiX 源引用的文件不存在：$source -> $expanded" }
}

# 2) 同一文件不能登记两次（这是重复文件 ICE 警告的来源）
$sources = $files | ForEach-Object { [string]$_.GetAttribute("Source") }
$dupes = $sources | Group-Object | Where-Object { $_.Count -gt 1 }
if ($dupes) {
    Fail ("同一个文件被登记了多次：" + (($dupes | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ", "))
}

# 3) 服务定义必须齐全
$services = $wixDoc.SelectNodes("//w:ServiceInstall", $ns)
if ($services -and $services.Count -gt 0) {
    foreach ($service in $services) {
        foreach ($attr in @("Name", "Start", "Account", "Arguments")) {
            if ([string]::IsNullOrWhiteSpace($service.GetAttribute($attr))) {
                Fail "ServiceInstall 缺属性 $attr"
            }
        }
    }
}
Write-Host ("   ok: {0} 个 File / {1} 个 ServiceInstall，schema=v4" -f $files.Count, @($services).Count)

Step "MSI 打包"
$wix = Get-Command wix -ErrorAction SilentlyContinue
$msi = Join-Path $OutDir "$name.msi"
$msiBuilt = $false
if ($wix) {
    $wixVersion = (& $wix.Source --version 2>&1 | Select-Object -First 1)
    if ([string]$wixVersion -match '^3\.') {
        Fail "检测到 WiX v3（$wixVersion），本项目源是 v4 schema。升级：dotnet tool update --global wix --version 4.* 或装 WiX Toolset v4"
    }
    Write-Host "   wix: $wixVersion"
    # WiX v4 的 `-d` 要把变量作为**独立参数**传（`-d Name=Value`）：
    # v3 时代惯用的 `-dName=Value` 会被当成未知参数（WIX0118），首编才会暴露。
    & $wix.Source build -arch x64 `
        -d "Version=$Version" `
        -d "BinDir=$((Resolve-Path $stage).Path)" `
        -d "CompatFile=$compat" `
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
    Write-Host "   skip: 未提供 -CertThumbprint / -SignMode Azure" -ForegroundColor Yellow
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
