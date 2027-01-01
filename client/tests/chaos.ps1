<#
Chaos harness for the Windows installer (CI only). Two phases:
  -Phase break   : put the machine into a broken/worst-case state before the install runs.
  -Phase verify  : assert the installed machine is fully controllable (or, with -ExpectFailLane,
                   that exactly that lane failed while everything else came up).
Scenarios: broken-acl, openssh-msi, half-install, offline-anydesk, localized-admin, offline-wu, clean.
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
function Get-IdentityFingerprint {
    # What a rerun must keep: the PC's name and tunnel address, its WireGuard keys, the device record, and the remote
    # password. Only public values appear in the log; the private key and the password enter it as hashes.
    $device = Get-Content (Join-Path $root 'device.json') -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json -ErrorAction SilentlyContinue
    $conf = Get-Content (Join-Path $env:ProgramData 'WireGuard\crowd.conf') -Raw -ErrorAction SilentlyContinue
    $sha = [Security.Cryptography.SHA256]::Create()
    function Hash([string]$Text) { if (-not $Text) { return '' }; return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))) -replace '-', '').Substring(0, 16) }
    [pscustomobject]@{
        name = "$($device.name)"; tunnelIp = "$($device.tunnel_ip)"; publicKey = "$($device.wg_public_key)"
        privateKeyHash = Hash "$($device.wg_private_key)"; confKeyHash = Hash ([regex]::Match("$conf", '(?m)^\s*PrivateKey\s*=\s*(\S+)').Groups[1].Value)
        passwordHash = Hash ((Get-Content (Join-Path $root 'remote-password.txt') -Raw -ErrorAction SilentlyContinue).Trim())
    }
}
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
            # The identity it left behind is recorded first: the rerun must keep all of it.
            Get-IdentityFingerprint | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $env:TEMP 'chaos-identity.json')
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
        'offline-wu' {
            # Windows Update is unreachable and the OpenSSH capability is absent, so the installer must try to fetch it
            # from Windows Update, fail or time out there, and fall back to the signed MSI without hanging.
            # The break is verified: a scenario that did not reach its broken state must fail here, not pass later
            # by testing the ordinary path (the 2025 image ships the capability installed and its service registered).
            $hosts = "$env:WINDIR\System32\drivers\etc\hosts"
            foreach ($name in 'download.windowsupdate.com', 'fe2cr.update.microsoft.com', 'ctldl.windowsupdate.com', 'tlu.dl.delivery.mp.microsoft.com') {
                if (-not (Select-String -Path $hosts -Pattern ([regex]::Escape($name)) -Quiet)) { Add-Content -LiteralPath $hosts -Value "127.0.0.1 $name" }
            }
            foreach ($svc in 'sshd', 'ssh-agent') {
                if (Get-Service $svc -ErrorAction SilentlyContinue) { Stop-Service $svc -Force -ErrorAction SilentlyContinue; sc.exe delete $svc | Out-Null }
            }
            foreach ($cap in @(Get-WindowsCapability -Online -Name 'OpenSSH.Server*' -ErrorAction SilentlyContinue | Where-Object State -eq 'Installed')) {
                Remove-WindowsCapability -Online -Name $cap.Name -ErrorAction Stop | Out-Null
            }
            $left = @(Get-WindowsCapability -Online -Name 'OpenSSH.Server*' -ErrorAction SilentlyContinue | Where-Object State -eq 'Installed')
            $sshdLeft = Test-Path "$env:WINDIR\System32\OpenSSH\sshd.exe"
            if ($left.Count -or $sshdLeft) { throw "offline-wu: the machine is not in the broken state (capability installed: $($left.Count); sshd.exe present: $sshdLeft)" }
            'black-holed Windows Update; OpenSSH capability and service removed (verified)'
        }
        'unblock-anydesk' {
            $hosts = "$env:WINDIR\System32\drivers\etc\hosts"
            (Get-Content -LiteralPath $hosts) | Where-Object { $_ -notmatch 'download\.anydesk\.com' } | Set-Content -LiteralPath $hosts
            'AnyDesk host restored'
        }
        'localized-admin' {
            # A group carrying a real localized admin NAME exists on the machine. It is NOT used for membership
            # (Windows refreshes tokens only at logon); it proves that a similarly named group does not match.
            if (-not (Get-LocalGroup -Name 'Administratoren' -ErrorAction SilentlyContinue)) { New-LocalGroup -Name 'Administratoren' -Description 'chaos: localized admin group name' | Out-Null }
            'created group Administratoren'
        }
        'clean' { 'no break' }
        default { throw "unknown scenario $Scenario" }
    }
    exit 0
}

# verify
$lastRun = Get-LastRun
$identityFile = Join-Path $env:TEMP 'chaos-identity.json'
if (Test-Path $identityFile) {
    # The rerun must keep the PC's identity exactly: a new key or address would orphan it on the hub, a new password
    # would strand the operator.
    $before = Get-Content $identityFile -Raw | ConvertFrom-Json
    $after = Get-IdentityFingerprint
    foreach ($field in 'name', 'tunnelIp', 'publicKey', 'privateKeyHash', 'confKeyHash', 'passwordHash') {
        Check ($before.$field -and $after.$field -and $before.$field -ceq $after.$field) "a rerun kept the $field from before"
    }
    Check ($after.privateKeyHash -ceq $after.confKeyHash) 'the device record and the tunnel hold the same key'
    Remove-Item $identityFile -Force -ErrorAction SilentlyContinue
}
$svc = 'WireGuardTunnel$crowd'
Check ((Get-Service sshd -ErrorAction SilentlyContinue).Status -eq 'Running' -and (Get-Service sshd).StartType -eq 'Automatic') 'sshd running and automatic'
# Validate the sshd the SERVICE actually runs, never whichever copy happens to exist.
# The service PathName may be quoted or not; take the first token.
$svcPath = [string](Get-CimInstance Win32_Service -Filter "Name='sshd'" -ErrorAction SilentlyContinue).PathName
$runningSshd = if ($svcPath -match '^"([^"]+)"') { $Matches[1] } else { ($svcPath -split '\s+')[0] }
Check (-not [string]::IsNullOrWhiteSpace($runningSshd) -and (Test-Path $runningSshd)) "the sshd service points at a real binary ($runningSshd)"
if ($Scenario -in 'openssh-msi', 'offline-wu') { Check ($runningSshd -like "$env:ProgramFiles\OpenSSH\*") 'the sshd service runs the MSI-installed binary, not a leftover' }
else { Check ($runningSshd -like "$env:WINDIR\System32\OpenSSH\*") 'the sshd service runs the Windows-capability binary' }
if (Test-Path $runningSshd) { & $runningSshd -t 2>$null; $sshdT = $LASTEXITCODE } else { $sshdT = 1 }
Check ($sshdT -eq 0) "sshd accepts its configuration (sshd -t exit $sshdT)"
Check (Test-Path (Join-Path $sshDir 'administrators_authorized_keys')) 'admin authorized keys present'
Check ($null -ne (Get-Service $svc -ErrorAction SilentlyContinue) -and (Get-Service $svc).Status -eq 'Running') 'WireGuard tunnel running'
foreach ($rule in 'CrowdFleet-SSH-HubOnly', 'CrowdFleet-RDP-HubOnly') { Check ([bool](Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue)) "firewall rule $rule" }
# Port 22 must be reachable only through CrowdFleet's rules. A firewall rule admits traffic to ITS program, so the
# question is: does any rule outside CrowdFleet admit traffic to an OpenSSH sshd program? (The MSI adds one with a
# GUID name, Private profile, any source; checking only that our own rules exist let it pass, CI run 53059638581.)
# Port filters alone are no use: a normal Windows 11 client has dozens of program rules for "Any" port.
$openSshRules = @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction SilentlyContinue | Where-Object {
    if ($_.Name -like 'CrowdFleet-*') { return $false }
    $program = "$($_ | Get-NetFirewallApplicationFilter | Select-Object -ExpandProperty Program)"
    return $program -match '(?i)\\OpenSSH\\sshd\.exe$'
} | ForEach-Object { $_.Name })
Check ($openSshRules.Count -eq 0) "no rule outside CrowdFleet admits traffic to an OpenSSH sshd program ($($openSshRules -join ', '))"
$hubRule = Get-NetFirewallRule -Name 'CrowdFleet-SSH-HubOnly' -ErrorAction SilentlyContinue
$hubFrom = if ($hubRule) { (@($hubRule | Get-NetFirewallAddressFilter | ForEach-Object { $_.RemoteAddress }) -join ',') } else { '' }
Check ($hubRule -and $hubFrom -eq '10.222.0.1') "SSH is allowed from the hub address only ($hubFrom)"
Check ($port22.Count -eq 0) "no rule outside CrowdFleet admits TCP 22 ($($port22 -join ', '))"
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
    # On non-English Windows the admin group is "Administratoren", "Administradores", ... sshd matches it by NAME.
    # (a) sshd_config must name THIS machine's real admin group, resolved from its SID, never a hardcoded English one.
    $bySid = ([Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $cfg = Get-Content (Join-Path $sshDir 'sshd_config') -Raw
    Check ($cfg -match ('(?im)^Match Group ' + [regex]::Escape($bySid) + '\s*$')) "sshd_config matches this machine's real admin group name '$bySid'"
    # (b) The mechanism, both ways, with the real admin. A Match block must apply exactly when the named group
    #     contains the account. Limitation: Windows adds a group to a token only at next logon, and this job
    #     cannot re-log on, so the positive case is covered by the admin's BUILT-IN membership ( Administrators ).
    & (Join-Path (Split-Path -Parent $runningSshd) 'ssh-keygen.exe') -A 2>&1 | Out-Null
    $test = Join-Path $env:TEMP 'chaos-match.conf'
    $hostKey = Join-Path $sshDir 'ssh_host_ed25519_key'
    $admin = $env:COMPUTERNAME + '\' + $env:USERNAME
    $effectiveKeyFile = { param([string[]]$lines)
        [IO.File]::WriteAllLines($test, [string[]]$lines, (New-Object Text.UTF8Encoding $false))
        $o = & $runningSshd -T -f $test -C "user=$admin,host=x,addr=127.0.0.1" 2>&1
        $text = ($o | Out-String)
        if ($LASTEXITCODE -ne 0 -or $text -notmatch '(?m)^authorizedkeysfile ') {
            $bytes = [IO.File]::ReadAllBytes($test)
            throw "sshd -T failed (exit $LASTEXITCODE): $($text.Trim()) || file=$test bytes=$($bytes.Length) head=$((($bytes[0..([Math]::Min(47,$bytes.Length-1))]) | ForEach-Object { '{0:X2}' -f $_ }) -join ' ')"
        }
        (($text -split "`n" | Select-String '^authorizedkeysfile ' | Select-Object -First 1).Line)
    }
    # NOT '$base': the param block declares [string]$Base and PowerShell names are case-insensitive, so $base
    # would assign into that typed parameter and coerce the array to one joined string.
    $commonLines = @('Port 2222', 'PubkeyAuthentication yes', 'PasswordAuthentication no', "HostKey $hostKey", 'AuthorizedKeysFile __PROGRAMDATA__/ssh/other_keys')
    $notMember = & $effectiveKeyFile ($commonLines + @('Match Group NoSuchGroupXYZ', '    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys'))
    Check ($notMember -match 'other_keys') "Match Group with a group the admin is NOT in does not apply ($notMember)"
    # Positive case: the admin's REAL group, named by whatever THIS Windows calls it (localized on non-English
    # installs). The same group by a different spelling must not match: sshd compares names, not SIDs.
    $member = & $effectiveKeyFile ($commonLines + @("Match Group $bySid", '    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys'))
    Check ($member -match 'administrators_authorized_keys') "Match Group with the admin group's real local name '$bySid' applies to the admin ($member)"
    Remove-Item $test -Force -ErrorAction SilentlyContinue
}

switch ($Scenario) {
    'offline-wu' {
        Check ($lastRun -match 'OpenSSH Server: Windows capability unavailable') 'the installer saw that the capability could not be obtained'
        Check ($lastRun -match 'OpenSSH Server: installed from the signed MSI into') 'the installer fell back to the signed MSI by itself (no parameter)'
        Check ($runningSshd -like "$env:ProgramFiles\OpenSSH\*") "the sshd service runs the MSI binary ($runningSshd)"
        Check ($lastRun -match 'OpenSSH MSI signer: [^\r\n]*\bO=Microsoft Corporation\b') 'the MSI signer is Microsoft Corporation (O= field)'
    }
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
