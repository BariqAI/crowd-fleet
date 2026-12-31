<#
Chaos harness for the Windows installer (CI only). Two phases:
  -Phase break   : put the machine into a broken/worst-case state before the install runs.
  -Phase verify  : assert the installed machine is fully controllable (or, with -ExpectFailLane,
                   that exactly that lane failed while everything else came up).
Scenarios: broken-acl, openssh-msi, half-install, offline-anydesk, localized-admin, clean.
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
            # Stop the services first: a running sshd holds sshd.exe open and the removal silently leaves it behind.
            Stop-Service sshd,ssh-agent -Force -ErrorAction SilentlyContinue
            Set-Service sshd -StartupType Disabled -ErrorAction SilentlyContinue
            try { Remove-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' -ErrorAction Stop | Out-Null; 'removed OpenSSH.Server capability' }
            catch { "could not remove capability (continuing): $($_.Exception.Message)" }
            Remove-Item "$env:WINDIR\System32\OpenSSH" -Recurse -Force -ErrorAction SilentlyContinue
            Remove-Item "$env:ProgramFiles\OpenSSH" -Recurse -Force -ErrorAction SilentlyContinue
            $left = Test-Path "$env:WINDIR\System32\OpenSSH\sshd.exe"
            "sshd.exe present after removal: $left"
            if ($left) { throw 'could not remove the capability binaries; the MSI path cannot be forced' }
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
        'localized-admin' {
            # Non-English Windows names the admin group "Administratoren", "Administradores", ... The built-in
            # group cannot be renamed safely, so prove the MECHANISM with a group that carries such a name.
            if (-not (Get-LocalGroup -Name 'Administratoren' -ErrorAction SilentlyContinue)) { New-LocalGroup -Name 'Administratoren' -Description 'chaos: localized admin group name' | Out-Null }
            if (-not (Get-LocalUser -Name 'chaosadmin' -ErrorAction SilentlyContinue)) {
                $p = ConvertTo-SecureString ('Cp!' + [guid]::NewGuid().ToString('N') + 'a9') -AsPlainText -Force
                New-LocalUser -Name 'chaosadmin' -Password $p -PasswordNeverExpires | Out-Null
            }
            Add-LocalGroupMember -Group 'Administratoren' -Member 'chaosadmin' -ErrorAction SilentlyContinue
            'created group Administratoren with member chaosadmin'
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
# Validate the sshd the SERVICE actually runs, never whichever copy happens to exist.
# The service PathName may be quoted or not; take the first token.
$svcPath = [string](Get-CimInstance Win32_Service -Filter "Name='sshd'" -ErrorAction SilentlyContinue).PathName
$runningSshd = if ($svcPath -match '^"([^"]+)"') { $Matches[1] } else { ($svcPath -split '\s+')[0] }
Check (-not [string]::IsNullOrWhiteSpace($runningSshd) -and (Test-Path $runningSshd)) "the sshd service points at a real binary ($runningSshd)"
if ($Scenario -eq 'openssh-msi') { Check ($runningSshd -like "$env:ProgramFiles\OpenSSH\*") 'the sshd service runs the MSI-installed binary, not a leftover' }
else { Check ($runningSshd -like "$env:WINDIR\System32\OpenSSH\*") 'the sshd service runs the Windows-capability binary' }
if (Test-Path $runningSshd) { & $runningSshd -t 2>$null; $sshdT = $LASTEXITCODE } else { $sshdT = 1 }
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

if ($Scenario -eq 'localized-admin') {
    # (a) sshd_config must name the admin group THIS Windows uses, resolved from its SID, not a hardcoded English name.
    $bySid = ([Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $cfg = Get-Content (Join-Path $sshDir 'sshd_config') -Raw
    Check ($cfg -match ('(?im)^Match Group ' + [regex]::Escape($bySid) + '\s*$')) "sshd_config matches this machine's real admin group name '$bySid'"
    # (b) the mechanism with a localized NAME: a member of 'Administratoren' must get that block's settings.
    $keyDir = Join-Path $env:TEMP 'chaos-sshd-keys'; New-Item -ItemType Directory -Path $keyDir -Force | Out-Null
    Get-ChildItem $sshDir -Filter 'ssh_host_*_key' -ErrorAction SilentlyContinue | Copy-Item -Destination $keyDir -Force
    $sshdDir = Split-Path -Parent $runningSshd
    if (-not (Test-Path (Join-Path $keyDir 'ssh_host_ed25519_key'))) { & (Join-Path $sshdDir 'ssh-keygen.exe') -A -f $keyDir 2>&1 | Out-Null }
    $test = Join-Path $env:TEMP 'chaos-sshd-test.conf'
    $hostKey = (Join-Path $keyDir 'ssh_host_ed25519_key').Replace('\', '/')
    $conf = @('Port 2222', 'PubkeyAuthentication yes', 'PasswordAuthentication no', "HostKey $hostKey", 'AuthorizedKeysFile __PROGRAMDATA__/ssh/chaos_authorized_keys', 'Match Group Administratoren', '    PasswordAuthentication yes')
    [IO.File]::WriteAllLines($test, [string[]]$conf, (New-Object Text.UTF8Encoding $false))
    $eff = (& $runningSshd -T -f $test -C 'user=chaosadmin,host=x,addr=127.0.0.1' 2>&1 | Out-String)
    Check ($eff -match '(?im)^passwordauthentication yes') "sshd applies a 'Match Group Administratoren' block to a member (localized group names work)"
    $effOther = (& $runningSshd -T -f $test -C "user=$env:USERNAME,host=x,addr=127.0.0.1" 2>&1 | Out-String)
    Check ($effOther -match '(?im)^passwordauthentication no') 'the same block does NOT apply to a non-member'
    Remove-Item $test -Force -ErrorAction SilentlyContinue; Remove-Item $keyDir -Recurse -Force -ErrorAction SilentlyContinue
}

switch ($Scenario) {
    'openssh-msi' {
        Check ($lastRun -match 'OpenSSH Server: installed from the signed MSI into') 'the installer logged that OpenSSH came from the signed MSI'
        Check ($lastRun -notmatch 'OpenSSH Server: using the Windows capability') 'the capability path was not used'
        Check (Test-Path "$env:ProgramFiles\OpenSSH\sshd.exe") 'sshd.exe exists in the MSI install folder'
        Check ($lastRun -match 'OpenSSH MSI signer: [^\r\n]*\bO=Microsoft Corporation\b') 'the MSI signer is Microsoft Corporation (O= field)'
    }
    default { }
}

$lastRun -split "`n" | Select-String 'ERROR|NOT FINISHED|WARNING' | ForEach-Object { $_.Line }
if ($script:failed.Count) { throw "FAILED: $($script:failed -join ', ')" }
"ALL CHAOS CHECKS PASSED ($Scenario)"
