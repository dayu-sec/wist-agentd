#requires -Version 5.1
<#
.SYNOPSIS
管理员实机验收：Windows SCM 服务 install/start/stop/uninstall 与失败自动重启。

.DESCRIPTION
只用于可回滚的验收机。默认拒绝覆盖已存在的 wist-agentd 服务；结束时自动 uninstall。
脚本不会安装/启动任何额外软件，只运行传入的 agentd 并修改该服务的 SCM 注册状态。

.EXAMPLE
pwsh -NoLogo -NoProfile -File dev/verify-windows-lifecycle.ps1 `
  -AgentdPath C:\Wist\wist-agentd-0.78.0\wist-agentd.exe `
  -ConfigDir C:\Wist\conf
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$AgentdPath,
    [Parameter(Mandatory = $true)][string]$ConfigDir,
    [ValidateRange(5, 120)][int]$StartTimeoutSeconds = 30,
    [switch]$SkipRestartProbe,
    [switch]$KeepInstalled
)

# Windows PowerShell 5.1 在 Stop 下会把原生命令的 stderr 当作 terminating error；
# 本脚本自己的 throw 仍会终止，原生命令则靠 $LASTEXITCODE / 状态查询判断并在 finally 清理。
$ErrorActionPreference = 'Continue'
$serviceName = 'wist-agentd'
$script:installed = $false
$rows = [System.Collections.Generic.List[object]]::new()

function Add-Row([string]$Step, [string]$Result, [string]$Note = '') {
    $row = [pscustomobject]@{ Step = $Step; Result = $Result; Note = $Note }
    $rows.Add($row)
    Write-Host ("[{0}] {1} {2}" -f $Result, $Step, $Note)
}

function Get-AgentdService {
    Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
}

function Wait-AgentdState([string]$State, [int]$TimeoutSeconds) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $svc = Get-AgentdService
        if ($svc -and $svc.State -eq $State) { return $svc }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    $actual = if ($svc) { $svc.State } else { '<missing>' }
    throw "service $serviceName did not become $State within ${TimeoutSeconds}s (actual=$actual)"
}

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Administrator (elevated) PowerShell is required for SCM lifecycle verification.'
}
if (-not (Test-Path -LiteralPath $AgentdPath -PathType Leaf)) {
    throw "agentd executable not found: $AgentdPath"
}
if (-not (Test-Path -LiteralPath $ConfigDir -PathType Container)) {
    throw "config directory not found: $ConfigDir"
}
if (Get-AgentdService) {
    throw "service '$serviceName' already exists; use a clean/revertible acceptance machine or remove it first."
}
$AgentdPath = (Resolve-Path -LiteralPath $AgentdPath).Path
$ConfigDir = (Resolve-Path -LiteralPath $ConfigDir).Path

try {
    & $AgentdPath service print *> $null
    if ($LASTEXITCODE -ne 0) { throw "service print failed: $LASTEXITCODE" }
    Add-Row 'service print' 'PASS' 'exit=0'

    & $AgentdPath service install --config-dir $ConfigDir 2>&1 | ForEach-Object { Write-Host $_ }
    $installExit = $LASTEXITCODE
    # 即使 install 在启动阶段失败，服务也可能已注册；finally 仍要清理它。
    $script:installed = [bool](Get-AgentdService)
    if ($installExit -ne 0) { throw "service install failed: $installExit" }
    $svc = Wait-AgentdState 'Running' $StartTimeoutSeconds
    Add-Row 'service install -> Running' 'PASS' ("pid={0}" -f $svc.ProcessId)

    if ($svc.StartMode -ne 'Auto') { throw "expected StartMode=Auto, got $($svc.StartMode)" }
    if ($svc.StartName -ne 'LocalSystem') { throw "expected StartName=LocalSystem, got $($svc.StartName)" }
    $expectedPathName = '"' + $AgentdPath + '" --service --config-dir "' + $ConfigDir + '"'
    if (-not [string]::Equals($svc.PathName.Trim(), $expectedPathName, [StringComparison]::OrdinalIgnoreCase)) {
        throw "service PathName is not the tested artifact/config: expected [$expectedPathName], got [$($svc.PathName)]"
    }
    Add-Row 'service definition' 'PASS' ("Auto / {0} / {1}" -f $svc.StartName, $svc.PathName)

    $failureText = ((& sc.exe qfailure $serviceName) -join "`n")
    if ($failureText -notmatch '(?s)5000.*30000.*60000') {
        throw 'failure policy does not contain the ordered restart delays 5000, 30000, 60000'
    }
    Add-Row 'failure policy registered' 'PASS' 'restart/5000, restart/30000, restart/60000'

    Stop-Service -Name $serviceName -Force
    Wait-AgentdState 'Stopped' 30 | Out-Null
    Add-Row 'stop' 'PASS'

    Start-Service -Name $serviceName
    $svc = Wait-AgentdState 'Running' $StartTimeoutSeconds
    Add-Row 'start' 'PASS' ("pid={0}" -f $svc.ProcessId)

    if (-not $SkipRestartProbe) {
        # 连续崩溃三次，覆盖 SCM 的 5s / 30s / 60s 动作。第三次最坏约 60s 后拉起。
        foreach ($configuredSeconds in @(5, 30, 60)) {
            $before = (Get-AgentdService).ProcessId
            if (-not $before) { throw 'running service has no PID before crash probe' }
            Stop-Process -Id $before -Force
            $watch = [Diagnostics.Stopwatch]::StartNew()
            $deadline = (Get-Date).AddSeconds($configuredSeconds + 45)
            $svc = $null
            while ((Get-Date) -lt $deadline) {
                Start-Sleep -Milliseconds 500
                $svc = Get-AgentdService
                if ($svc -and $svc.State -eq 'Running' -and $svc.ProcessId -and $svc.ProcessId -ne $before) {
                    break
                }
            }
            if (-not $svc -or $svc.State -ne 'Running' -or -not $svc.ProcessId -or $svc.ProcessId -eq $before) {
                throw "service did not auto-restart after crash configured for ${configuredSeconds}s"
            }
            $observed = $watch.Elapsed.TotalSeconds
            # SCM 的 restart delay 不能只看“最后起来了”：如果后一次失败策略没有生效、
            # 每次都立刻拉起，单靠超时循环也会误判通过。允许 1s 调度/计时误差。
            if ($observed -lt ($configuredSeconds - 1)) {
                throw "service restarted too early for ${configuredSeconds}s policy (observed $([math]::Round($observed, 1))s)"
            }
            Add-Row "restart after crash (configured ${configuredSeconds}s)" 'PASS' (
                "new pid={0}, observed={1:n1}s" -f $svc.ProcessId, $observed
            )
        }
    }
}
finally {
    # 不依赖 installed 标志：即使 install 在启动阶段失败（或 stderr 被写进管道），
    # 只要 SCM 里存在同名服务就必须尝试清理。
    if (-not $KeepInstalled -and (Get-AgentdService)) {
        & $AgentdPath service uninstall 2>&1 | ForEach-Object { Write-Host $_ }
        $uninstallExit = $LASTEXITCODE
        if ($uninstallExit -ne 0) {
            Add-Row 'service uninstall' 'WARN' ("exit=$uninstallExit; trying sc.exe delete")
            & sc.exe delete $serviceName 2>&1 | ForEach-Object { Write-Host $_ }
        }
        $deadline = (Get-Date).AddSeconds(30)
        while ((Get-AgentdService) -and (Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 500
        }
        if (Get-AgentdService) {
            Add-Row 'service uninstall' 'FAIL' 'service is still present after uninstall/sc delete'
            throw "service $serviceName is still present after cleanup"
        }
        Add-Row 'service uninstall' 'PASS' 'service absent from SCM'
    }
}

Write-Host ''
$rows | Format-Table -AutoSize | Out-String | Write-Host
$rows | ConvertTo-Json -Depth 4
