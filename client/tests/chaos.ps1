<#
Chaos harness for the Windows installer (CI only). Two phases:
  -Phase break   : put the machine into a broken/worst-case state before the install runs.
  -Phase verify  : assert the installed machine is fully controllable (or, with -ExpectFailLane,
                   that exactly that lane failed while everything else came up).
Scenarios: broken-acl, openssh-msi, half-install, offline-anydesk, clean.
Exits non-zero on any failed assertion.
#>
param(
    [Parameter(Mandatory)][ValidateSet('break', 'verify')] [string]$Phase,
    [Parameter(Mandatory)][string]$Scenario,
    [string]$ExpectFailLane,
    [string]$Base
)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'CrowdFleet'
$sshDir = Join-Path $env:ProgramData 'ssh'
$script:failed = @()
function Check([bool]$ok, [string]$name) { if ($ok) { "PASS $name" } else { "FAIL $name"; $script:failed += $name } }
function Get-LastRun {
    $log = [string](Get-Content (Join-Path $root 'install.log') -Raw -ErrorAction SilentlyContinue)
    if (-not $log) { return '' }
    $marker = 'Device and signed config validated; applying installation.'
    $i = $log.LastIndexOf($marker)
    if ($i -lt 0) { return $log }
    return $log.Substring($i)
}

if ($Phase -eq 'break') {
    switch ($Scenario) {
        'broken-acl' {
            # A PC where C:\ProgramData\ssh is world-writable: the exact state that stopped sshd on real hardware.
            New-Item -ItemType Directory -Path (Join-Path $sshDir 'logs') -Force | Out-Null
            icacls $sshDir /grant '*S-1-5-11:(OI)(CI)F' /T | Out-Null
            icacls $sshDir
        }
        'openssh-msi' {
            # A home PC with no OpenSSH Server: the signed MSI must take it the whole way.
            try { Remove-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' -ErrorAction Stop | Out-Null; 'removed OpenSSH.Server capability' }
            catch { "could not remove capability (continuing): $($_.Exception.Message)" }
            Remove-Item "$env:WINDIR\System32\OpenSSH\sshd.exe" -Force -ErrorAction SilentlyContinue
            "sshd.exe present after removal: $(Test-Path "$env:WINDIR\System32\OpenSSH\sshd.exe")"
        }
        'half-install' {
            # A previous attempt that died partway: sshd stopped, tunnel service gone, agent task missing.
            if (Get-Service sshd -ErrorAction SilentlyContinue) { Stop-Service sshd -Force -ErrorAction SilentlyContinue }
            $svc = 'WireGuardTunnel$crowd'
            if (Get-Service $svc -ErrorAction SilentlyContinue) { & "$env:WINDIR\System32\sc.exe" delete $svc | Out-Null }
            Unregister-ScheduledTask -TaskName CrowdFleet-Agent -Confirm:$false -ErrorAction SilentlyContinue
            'half-install state set'
        }
        'offline-anydesk' {
            # One dependency unreachable mid-install: AnyDesk's download host is black-holed so only that lane fails.
            $hosts = "$env:WINDIR\System32\drivers\etc\hosts"
            if (-not (Select-String -Path $hosts -Pattern 'download\.anydesk\.com' -Quiet)) {
                Add-Content -LiteralPath $hosts -Value "`r`n127.0.0.1 download.anydesk.com"
            }
            'black-holed download.anydesk.com via hosts'
        }
        'unblock-anydesk' {
            $hosts = "$env:WINDIR\System32\drivers\etc\hosts"
            (Get-Content -LiteralPath $hosts) | Where-Object { $_ -notmatch 'download\.anydesk\.com' } | Set-Content -LiteralPath $hosts
            'AnyDesk host restored'
        }
        'clean' { 'no break' }
        default { throw "unknown scenario $Scenario" }
    }
    exit 0
}

# verify
$lastRun = Get-LastRun
$svc = 'WireGuardTunnel$crowd'
Check ((Get-Service sshd -ErrorAction SilentlyContinue).Status -eq 'Running' -and (Get-Service sshd).StartType -eq 'Automatic') 'sshd running and automatic'
& "$env:WINDIR\System32\OpenSSH\sshd.exe" -t 2>$null
$sshdT = $LASTEXITCODE
if ($sshdT -ne 0 -and (Test-Path "$env:ProgramFiles\OpenSSH\sshd.exe")) { & "$env:ProgramFiles\OpenSSH\sshd.exe" -t 2>$null; $sshdT = $LASTEXITCODE }
Check ($sshdT -eq 0) 'sshd config parses'
Check (Test-Path (Join-Path $sshDir 'administrators_authorized_keys')) 'admin authorized keys present'
Check ($null -ne (Get-Service $svc -ErrorAction SilentlyContinue) -and (Get-Service $svc).Status -eq 'Running') 'WireGuard tunnel running'
foreach ($rule in 'CrowdFleet-SSH-HubOnly', 'CrowdFleet-RDP-HubOnly') { Check ([bool](Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue)) "firewall rule $rule" }
Check (@(Get-NetFirewallProfile | Where-Object { -not $_.Enabled }).Count -eq 0) 'firewall on for every profile'
$task = Get-ScheduledTask -TaskName CrowdFleet-Agent -ErrorAction SilentlyContinue
Check ($task -and $task.Principal.UserId -eq 'SYSTEM' -and $task.Triggers.Count -eq 2) 'agent task present (SYSTEM, startup + hourly)'
Check ($lastRun -match 'cf-device adopt') 'last run printed the adopt line'

Check (-not [string]::IsNullOrWhiteSpace($lastRun)) 'install log has a run to verify'
if ($ExpectFailLane) {
    Check ($lastRun -match "(?m)^.*NOT FINISHED:.*\b$ExpectFailLane\b") "last run reports NOT FINISHED for $ExpectFailLane"
    $otherErrors = @($lastRun -split "`n" | Select-String 'ERROR' | Where-Object { $_ -notmatch $ExpectFailLane })
    Check ($otherErrors.Count -eq 0) "no ERROR outside the $ExpectFailLane lane ($($otherErrors.Count) found)"
} else {
    $errs = @($lastRun -split "`n" | Select-String 'ERROR')
    Check ($errs.Count -eq 0) "last run has no ERROR ($($errs.Count) found)"
    Check ($lastRun -notmatch 'NOT FINISHED') 'last run did not report NOT FINISHED'
}

switch ($Scenario) {
    'openssh-msi' { Check ((Test-Path "$env:ProgramFiles\OpenSSH\sshd.exe") -or ($lastRun -match 'MSI')) 'OpenSSH Server came from the MSI fallback' }
    default { }
}

$lastRun -split "`n" | Select-String 'ERROR|NOT FINISHED|WARNING' | ForEach-Object { $_.Line }
if ($script:failed.Count) { throw "FAILED: $($script:failed -join ', ')" }
"ALL CHAOS CHECKS PASSED ($Scenario)"
