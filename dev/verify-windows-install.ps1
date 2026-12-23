#!/usr/bin/env pwsh
# 安装验收：装完（zip 或 MSI）之后跑这一条，逐项给 PASS/FAIL。
#
# 为什么需要：安装"看起来成功了"和"真的在采"是两件事。这个脚本把两件事分开验：
#   - 文件/哈希：我们装的是不是我们打的那份制品；
#   - 服务：SCM 里在不在、是不是 auto、跑在什么身份下；
#   - ACL：私钥目录有没有对本地用户开放（安全项，非提权也能查）；
#   - 自检：diagnose 的全部 windows.* 检查项；
#   - 采集：发现面是否真的动了（resource 数 / 上报状态）。
#
# 用法（**管理员 PowerShell**）：
#   pwsh dev/verify-windows-install.ps1 -InstallDir "C:\Wist\wist-agentd-0.62.2-x86_64-pc-windows-msvc"
#   pwsh dev/verify-windows-install.ps1 -InstallDir ... -ConfigDir "C:\ProgramData\wist-agentd\conf"
#
# 退出码：0 = 全部 PASS；1 = 有 FAIL；2 = 只有 WARN（可接受但要知情）。

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [string]$ConfigDir = "C:\ProgramData\wist-agentd\conf",
    [string]$ServiceName = "wist-agentd",
    # 期望的制品哈希（打包脚本输出的小写 SHA256）；不给就跳过这一项
    [string]$ExpectedAgentdSha256 = ""
)

$ErrorActionPreference = "Continue"
$results = New-Object System.Collections.Generic.List[object]

function Add-Result([string]$name, [string]$status, [string]$detail) {
    $results.Add([pscustomobject]@{ Item = $name; Status = $status; Detail = $detail })
}

function Test-Admin {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$isAdmin = Test-Admin
$agentd = Join-Path $InstallDir "wist-agentd.exe"

# ---------------------------------------------------------------- 文件
if (-not (Test-Path $agentd)) {
    Add-Result "files.agentd" "FAIL" "找不到 $agentd"
} else {
    Add-Result "files.agentd" "PASS" $agentd
    foreach ($name in @("wist-exec.exe", "wist-upgrader.exe", "compat.json")) {
        $path = Join-Path $InstallDir $name
        if (Test-Path $path) { Add-Result "files.$name" "PASS" $path }
        else { Add-Result "files.$name" "FAIL" "缺 $name" }
    }
}

# 版本自证：装的是不是这个版本
if (Test-Path $agentd) {
    $version = & $agentd --version 2>&1
    if ($LASTEXITCODE -eq 0) { Add-Result "files.version" "PASS" ($version -join " ") }
    else { Add-Result "files.version" "FAIL" "wist-agentd --version 失败：$version" }

    if ($ExpectedAgentdSha256) {
        $actual = (Get-FileHash -Algorithm SHA256 $agentd).Hash.ToLower()
        if ($actual -eq $ExpectedAgentdSha256.ToLower()) {
            Add-Result "files.sha256" "PASS" $actual
        } else {
            Add-Result "files.sha256" "FAIL" "期望 $ExpectedAgentdSha256，实际 $actual"
        }
    }
}

# 签名状态：未签名不阻断，但要知情（企业环境可能被 EDR/SmartScreen 拦）
if (Test-Path $agentd) {
    $sig = Get-AuthenticodeSignature $agentd
    if ($sig.Status -eq "Valid") {
        Add-Result "files.signature" "PASS" $sig.SignerCertificate.Subject
    } elseif ($sig.Status -eq "NotSigned") {
        Add-Result "files.signature" "WARN" "未签名：企业环境可能被策略/EDR 拦截"
    } else {
        Add-Result "files.signature" "WARN" "签名状态 $($sig.Status)"
    }
}

# ---------------------------------------------------------------- 服务
$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $service) {
    Add-Result "service.exists" "FAIL" "服务 $ServiceName 不存在（装了吗？）"
} else {
    Add-Result "service.exists" "PASS" "状态 $($service.Status)"
    if ($service.Status -ne "Running") {
        Add-Result "service.running" "FAIL" "服务未运行：$($service.Status)"
    } else {
        Add-Result "service.running" "PASS" "Running"
    }
    $wmi = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    if ($wmi) {
        if ($wmi.StartMode -eq "Auto") { Add-Result "service.start_mode" "PASS" "auto" }
        else { Add-Result "service.start_mode" "FAIL" "StartMode=$($wmi.StartMode)（期望 Auto）" }
        if ($wmi.StartName -match "LocalSystem") { Add-Result "service.identity" "PASS" "LocalSystem" }
        else { Add-Result "service.identity" "WARN" "StartName=$($wmi.StartName)（期望 LocalSystem）" }
    }
}

# ---------------------------------------------------------------- ACL（安全项）
# 未显式给 ConfigDir 时，从服务 ImagePath 里读它真正用的那个 —— 装在别处也能验。
$serviceConfigDir = $null
if ($wmi -and $wmi.PathName -match '--config-dir\s+"?([^"]+)"?') {
    $serviceConfigDir = $matches[1].Trim()
}
if ($serviceConfigDir -and $ConfigDir -eq "C:\ProgramData\wist-agentd\conf") {
    $ConfigDir = $serviceConfigDir
}
$stateDir = Join-Path $ConfigDir "state"
$aclDenied = $false
try {
    $null = Get-ChildItem $ConfigDir -Force -ErrorAction Stop
} catch [System.UnauthorizedAccessException] {
    $aclDenied = $true
} catch {
    # 其它错误不改变结论
}

if ($aclDenied) {
    # 普通用户连目录都列不了：这正是加固的目标状态（SYSTEM/Administrators/属主 之外全无权限）
    Add-Result "acl.state_dir" "PASS" "目录对普通用户不可读（ACL 加固生效）：$ConfigDir"
} elseif (Test-Path $stateDir) {
    $acl = Get-Acl $stateDir
    $wide = $acl.Access | Where-Object {
        $_.IdentityReference -match 'BUILTIN\\Users|NT AUTHORITY\\Authenticated Users|Everyone' -and
        $_.FileSystemRights -match 'Read|FullControl|Modify|Write'
    }
    if ($wide) {
        Add-Result "acl.state_dir" "FAIL" ("本地普通用户可读： " + (($wide | ForEach-Object { "$($_.IdentityReference)=$($_.FileSystemRights)" }) -join "; "))
    } else {
        Add-Result "acl.state_dir" "PASS" "未对 Users/Authenticated Users/Everyone 开放"
    }
} else {
    Add-Result "acl.state_dir" "WARN" "state 目录不存在（服务还没跑过？）：$stateDir"
}

# ---------------------------------------------------------------- Windows 自检
if (Test-Path $agentd) {
    $json = & $agentd diagnose --offline --json --config-dir $ConfigDir 2>&1
    try {
        $parsed = ($json -join "`n") | ConvertFrom-Json
        $windowsChecks = $parsed.checks | Where-Object { $_.id -like "windows.*" }
        if (-not $windowsChecks) {
            Add-Result "diagnose.windows" "FAIL" "没有 windows.* 检查项（版本太旧？）"
        } else {
            foreach ($check in $windowsChecks) {
                $status = switch ($check.status) { "ok" { "PASS" } "warn" { "WARN" } "fail" { "FAIL" } default { "WARN" } }
                Add-Result "diagnose.$($check.id)" $status $check.detail
            }
        }
    } catch {
        Add-Result "diagnose.windows" "FAIL" "diagnose 输出不是合法 JSON：$($json | Select-Object -First 1)"
    }
}

# ---------------------------------------------------------------- 采集是否真的动了
if (Test-Path $stateDir) {
    $resources = Join-Path $stateDir "discovery\resources.json"
    if (Test-Path $resources) {
        $age = (Get-Date) - (Get-Item $resources).LastWriteTime
        if ($age.TotalMinutes -lt 30) {
            Add-Result "collect.discovery" "PASS" "resources.json 在 $([int]$age.TotalMinutes) 分钟前更新"
        } else {
            Add-Result "collect.discovery" "WARN" "resources.json 已 $([int]$age.TotalMinutes) 分钟未更新"
        }
    } else {
        Add-Result "collect.discovery" "FAIL" "没有 discovery/resources.json（发现面没跑起来）"
    }
}

# ---------------------------------------------------------------- 汇总
Write-Host ""
Write-Host "== 安装验收 ==" -ForegroundColor Cyan
foreach ($row in $results) {
    $color = switch ($row.Status) { "PASS" { "Green" } "FAIL" { "Red" } default { "Yellow" } }
    Write-Host ("[{0}] {1,-28} {2}" -f $row.Status, $row.Item, $row.Detail) -ForegroundColor $color
}

$fail = @($results | Where-Object { $_.Status -eq "FAIL" }).Count
$warn = @($results | Where-Object { $_.Status -eq "WARN" }).Count
$pass = @($results | Where-Object { $_.Status -eq "PASS" }).Count
Write-Host ""
Write-Host ("PASS {0} / WARN {1} / FAIL {2}" -f $pass, $warn, $fail)
if (-not $isAdmin) {
    Write-Host "注意：当前不是管理员，服务/权限相关项可能显示 FAIL —— 这是环境问题，不是产品问题。" -ForegroundColor Yellow
}

if ($fail -gt 0) { exit 1 }
if ($warn -gt 0) { exit 2 }
exit 0
