param(
    [string]$Id, [string]$Blob, [string]$Base = 'https://fleet.bariq.ai',
    [string]$Name, [int]$Octet,
    [switch]$DisableUAC, [switch]$DisableFirewall, [switch]$SkipDocker, [switch]$Force,
    [string]$AllowSshFrom, [string]$ReportUrl = 'https://report.bariq.ai',
    [ValidateSet('auto', 'capability', 'msi')] [string]$OpenSSHSource = 'auto'
)
$script:SigningE = 'AQAB'
$script:SigningN = 't6xlLWtBfqzOLD7S0SBpwi64Ol9HEj3ipsgTjS2bHxEiQVTbqG+KOeWq0+tVb1DF+5VryIYJGbOnDA+dDKgkUR8xPVa60R13uBj2DRbANvaLKkvDcfBIb2rtoBdT4lH0yZZliukeNGvY3RnvOR9s89YcPhfl4UyIErH/kyQ/Dk1uefs9pIWe1w2nBi4gyFgCe2y5DPgpNs52soybV6a/W+DUz7tGYFRG3XZ0kr1RrrJrpLutgNm3yJH4imRca3vA9sQ/0uIbTN0Uq9ou8OR0AaOCatQ1Fp2dUYdOjTr5ad9fiZ/3cnKGeqORjeKmKvhSY+WBq0RbWyvHFj7MTzecCQ=='
# Encrypts install reports; the private half exists only on ftower.
$script:ReportN = '1bCCPVis0Avw0l0KB8jp3m+tazvblxwuod932BUIRLXxJ3tPb98RkDJuPuGh168XJU2mcyNqoadcacN/I50xaOOrk3G/oGlJZ10bN1eQbKj9l/EayOCVfVPS4i55ie5vfy8yR0m6k2KTMpkzRMXyoVWhdsaAomSX99uFsW2K02g7X8URXRgDL0SEIajn6tDixpLi+3nUfhMT7W/OlfcTdgO8Z0GKSFPpQp3+V8unn538TxwQG8pwdcPvn5q+x8USgGfb5Izndj0FuRJnP4kMTejpadsPl1vEvZ98b77X0IlOWg4t3cMoa8Mxdf4Au7M4IhyO6uG4isCVI4mipQRElYpv0EwediDgmv5Hb/CTaBcUZexmbOZM1HoBOXNLaB1NIdv/ARbZzCtrgfqC8KNs69U6ppAT7u0ICPQ16zm148GpGT9Yk9f7j9Z+Rd3xdWs5oFZMC4PWcbkDsVOyfbv8HEbPhVZh76331MVZXYz+C9+Ex2vVOSLM+TpgZwFjUv1J'
function Assert-CrowdSignature([byte[]]$Data, [string]$SignatureB64, [string]$E, [string]$N) {
    $rsa = [Security.Cryptography.RSA]::Create()
    try {
        $p = New-Object Security.Cryptography.RSAParameters
        $p.Modulus = [Convert]::FromBase64String($N); $p.Exponent = [Convert]::FromBase64String($E)
        $rsa.ImportParameters($p)
        return $rsa.VerifyData($Data, [Convert]::FromBase64String($SignatureB64), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } catch { return $false } finally { $rsa.Dispose() }
}
function New-CrowdWebClient([string]$Url) {
    if (([uri]$Url).Scheme -ne 'https') { throw 'Downloads require HTTPS.' }
    if (-not ('CrowdWebClient' -as [type])) {
        Add-Type @'
using System;
using System.Net;
public class CrowdWebClient : WebClient {
    protected override WebRequest GetWebRequest(Uri uri) {
        var request = base.GetWebRequest(uri); request.Timeout = 30000; return request;
    }
    protected override WebResponse GetWebResponse(WebRequest request) {
        var response = (HttpWebResponse)base.GetWebResponse(request);
        if (response.StatusCode != HttpStatusCode.OK || response.ResponseUri.Scheme != "https") {
            response.Close(); throw new WebException("Download requires HTTPS and HTTP 200.");
        }
        return response;
    }
}
'@ -IgnoreWarnings -WarningAction SilentlyContinue
    }
    return New-Object CrowdWebClient
}
function Get-DownloadBytes([string]$Url) {
    $client = New-CrowdWebClient $Url
    try { return ,$client.DownloadData($Url) } finally { $client.Dispose() }
}
function Get-SignedBytes([string]$Name, [string]$Base, [string]$Root) {
    $data = $null; $signature = $null
    foreach ($source in @($Base, 'https://raw.githubusercontent.com/BariqAI/crowd-fleet/master')) {
        try {
            $data = Get-DownloadBytes ($source.TrimEnd('/') + '/client/' + $Name)
            $signature = Get-DownloadBytes ($source.TrimEnd('/') + '/client/' + [IO.Path]::GetFileNameWithoutExtension($Name) + '.sig')
            break
        } catch { $data = $null; $signature = $null }
    }
    if ($null -eq $data) { throw "Could not download $Name and its signature from either source." }
    if (-not (Assert-CrowdSignature $data ([Text.Encoding]::ASCII.GetString($signature).Trim()) $script:SigningE $script:SigningN)) {
        $dir = Join-Path $Root 'quarantine'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path $dir ("$Name-" + (Get-Date -Format 'yyyyMMddTHHmmssfffffff') + '.bin')), $data)
        throw "Invalid signature for $Name; quarantined, current file retained."
    }
    return ,$data
}
function ConvertFrom-FleetConfig([byte[]]$Bytes) {
    try { $c = [Text.Encoding]::UTF8.GetString($Bytes).TrimStart([char]0xfeff) | ConvertFrom-Json } catch { throw 'Config is not valid JSON.' }
    if (($c.version -isnot [int] -and $c.version -isnot [long]) -or $c.version -lt 1) { throw 'Invalid config version.' }
    if ($c.hub_endpoint -notmatch '\A[a-zA-Z0-9][a-zA-Z0-9.-]*:([0-9]{1,5})\z' -or [int]$Matches[1] -notin 1..65535) { throw 'Invalid hub endpoint.' }
    if ($c.hub_public_key -notmatch '\A[A-Za-z0-9+/]{43}=\z') { throw 'Invalid hub public key.' }
    if ($c.hub_tunnel_ip -notmatch '\A(?:[0-9]{1,3}\.){3}[0-9]{1,3}\z' -or @($c.hub_tunnel_ip.Split('.') | Where-Object { [int]$_ -gt 255 }).Count -or $c.hub_tunnel_ip -eq '0.0.0.0') { throw 'Invalid hub tunnel IP.' }
    if ($c.ssh_authorized_keys -isnot [array] -or -not $c.ssh_authorized_keys.Count) { throw 'SSH authorized keys must be a nonempty array.' }
    foreach ($key in $c.ssh_authorized_keys) {
        if ($key -isnot [string] -or $key -notmatch '\A(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [A-Za-z0-9+/]+={0,2}(?: [^\r\n]+)?\z') { throw 'Invalid SSH authorized key.' }
    }
    foreach ($flag in @('rdp', 'docker')) { if ($c.features.$flag -isnot [bool]) { throw "Missing boolean feature: $flag." } }
    foreach ($flag in @('rustdesk', 'anydesk')) { if ($null -ne $c.features.$flag -and $c.features.$flag -isnot [bool]) { throw "Invalid $flag feature." } }
    return $c
}
function Write-Utf8([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false))) }
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $preference = $ErrorActionPreference
    try { $ErrorActionPreference = 'Continue'; $global:LASTEXITCODE = $null; $output = & $Exe @Arguments 2>&1; $code = $LASTEXITCODE }
    finally { $ErrorActionPreference = $preference }
    if ($null -eq $code -or $code -ne 0) { throw "External command $([IO.Path]::GetFileName($Exe)) failed (exit $code)." }
    return $output
}
function Get-CrowdChildIds([int]$ParentId) {
    # Best effort: the system query can be unavailable on a damaged Windows; an empty answer then is acceptable.
    try { return @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$ParentId" -ErrorAction Stop | ForEach-Object { [int]$_.ProcessId }) } catch { return @() }
}
function Stop-CrowdProcessTree($Process) {
    # Stops ONE process, the one this installer started, and the children it spawned (found by parent id, never by name).
    # Looking up the children is best effort: if the system query is unavailable, the process itself is still stopped.
    if (-not $Process -or $Process.HasExited) { return }
    foreach ($childId in @(Get-CrowdChildIds $Process.Id)) { $c = Get-Process -Id $childId -ErrorAction SilentlyContinue; if ($c) { Stop-CrowdProcessTree $c } }
    try { $Process.Kill() } catch { }
    try { [void]$Process.WaitForExit(10000) } catch { }
}
function Wait-CrowdProcess($Process, [int]$Seconds, [string]$What) {
    # Nothing in this installer may wait forever. Returns nothing when the process ended; on a timeout it stops that
    # process tree and throws, so the caller's own failure handling (a fallback, a failed step, NOT FINISHED) runs.
    if (-not $Process.WaitForExit($Seconds * 1000)) {
        Stop-CrowdProcessTree $Process
        throw "$What did not finish within $Seconds seconds and was stopped."
    }
}
function Wait-CrowdProcessTree($Process, [int]$Seconds, [string]$What) {
    # Like Wait-CrowdProcess, but also waits for the processes the started one spawned, and theirs, until none is left.
    # msiexec hands an administrative extraction to a child msiexec and exits first; returning at the parent's exit
    # left wg.exe half-written. -Wait gave this for free, and could wait forever; this gives it with a deadline.
    $deadline = (Get-Date).AddSeconds($Seconds)
    Wait-CrowdProcess $Process $Seconds $What
    while ($true) {
        $alive = @()
        $queue = New-Object System.Collections.Queue
        foreach ($id in @(Get-CrowdChildIds $Process.Id)) { $queue.Enqueue($id) }
        $seen = @{}
        while ($queue.Count) {
            $id = [int]$queue.Dequeue()
            if ($seen.ContainsKey($id)) { continue }; $seen[$id] = $true
            $p = Get-Process -Id $id -ErrorAction SilentlyContinue
            if ($p -and -not $p.HasExited) { $alive += $p; foreach ($child in @(Get-CrowdChildIds $id)) { $queue.Enqueue($child) } }
        }
        if (-not $alive.Count) { return }
        if ((Get-Date) -gt $deadline) {
            foreach ($p in $alive) { Stop-CrowdProcessTree $p }
            throw "$What did not finish within $Seconds seconds and was stopped."
        }
        Start-Sleep -Seconds 1
    }
}
if (-not ('CrowdFleetExitCodeUnreadableException' -as [type])) {
    Add-Type @'
public class CrowdFleetExitCodeUnreadableException : System.Exception {
    public CrowdFleetExitCodeUnreadableException(string message) : base(message) { }
}
'@
}
function Invoke-ProgramOnceMore([scriptblock]$Call) {
    # For a call that is harmless to repeat, when Windows PowerShell 5.1 rarely returns no exit code for a program
    # that has already ended: try once more, and only for that reason. Anything else propagates at once.
    try { return & $Call }
    catch {
        $inner = $_.Exception
        while ($inner.InnerException) { $inner = $inner.InnerException }
        if ($inner -isnot [CrowdFleetExitCodeUnreadableException]) { throw }
    }
    return & $Call
}
function Invoke-Program([string]$Exe, [string[]]$Arguments, [string]$Text) {
    # Runs a program, feeds it one line of text when asked, and returns what it printed. Three ways were measured on
    # Windows PowerShell 5.1, and only this one gets the exit code AND the input bytes right:
    #  - "&": adds a BOM or CR to stdin, and leaves $LASTEXITCODE unset for GUI programs.
    #  - a .NET pipe: every stdin pipe starts with a UTF-8 BOM (efbbbf), which wg pubkey rejects.
    #  - Start-Process -PassThru + WaitForExit(ms): a program that ends before the next statement runs comes back
    #    with an empty exit code about once in 30 fast exits, and -ne 0 on empty is a false failure.
    # Start-Process with input and output FILES passes exact bytes and, with -Wait, a reliable exit code. -Wait's
    # weakness is that it never returns for a program that leaves a child running, so it runs in a background runspace
    # with a deadline: on a timeout the program and its children are stopped and the step fails instead of hanging.
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('CrowdFleet-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    $shell = $null
    try {
        $out = Join-Path $dir 'out'
        $options = @{FilePath = $Exe; RedirectStandardOutput = $out; NoNewWindow = $true; Wait = $true; PassThru = $true}
        # Windows command-line rule: an argument that is empty, or has spaces or quotes, is wrapped in quotes, and a
        # quote inside it is escaped as \" (with any backslashes before it doubled). Wrapping without escaping passed
        # `"[" + x + "]"` on as `[ + x + ]`, and an empty argument vanished.
        $quoted = @($Arguments | ForEach-Object {
            if ($_ -eq '' -or $_ -match '[\s"]') { '"' + ($_ -replace '(\\*)"', '$1$1\"') + '"' } else { $_ }
        }) -join ' '
        if ($quoted) { $options.ArgumentList = $quoted }
        if ($Text) {
            $options.RedirectStandardInput = Join-Path $dir 'in'
            [IO.File]::WriteAllBytes($options.RedirectStandardInput, [Text.Encoding]::ASCII.GetBytes($Text + "`n"))
        }
        $started = [hashtable]::Synchronized(@{})
        $shell = [powershell]::Create()
        [void]$shell.AddScript('$p = Start-Process @options; $started.Id = $p.Id; $started.Code = $p.ExitCode')
        $shell.Runspace.SessionStateProxy.SetVariable('options', $options)
        $shell.Runspace.SessionStateProxy.SetVariable('started', $started)
        $async = $shell.BeginInvoke()
        if (-not $async.AsyncWaitHandle.WaitOne(120000)) {
            # The deadline passed. Stop what this call started: the program, and the children it spawned.
            if ($started.ContainsKey('Id')) { $live = Get-Process -Id $started.Id -ErrorAction SilentlyContinue; if ($live) { Stop-CrowdProcessTree $live } }
            $shell.Stop()
            throw "External command $([IO.Path]::GetFileName($Exe)) did not finish within 120 seconds and was stopped."
        }
        $shell.EndInvoke($async)
        $errors = @($shell.Streams.Error | ForEach-Object { $_.ToString() })
        $shell.Dispose(); $shell = $null
        if ($errors.Count) { throw "External command $([IO.Path]::GetFileName($Exe)) could not run: $($errors -join ' ')" }
        if (-not $started.ContainsKey('Code') -or $null -eq $started.Code) {
            # Named so a caller can retry exactly this: Windows PowerShell 5.1 sometimes returns no exit code for a
            # program that has already ended, even with -Wait. Never a silent pass, never an empty "exit )".
            throw (New-Object CrowdFleetExitCodeUnreadableException "External command $([IO.Path]::GetFileName($Exe)) ended but its exit code could not be read.")
        }
        if ($started.Code -ne 0) { throw "External command $([IO.Path]::GetFileName($Exe)) failed (exit $($started.Code))." }
        if (-not (Test-Path $out)) { return '' }
        return ([IO.File]::ReadAllText($out)).Trim()
    } finally {
        if ($shell) { try { $shell.Stop() } catch { }; $shell.Dispose() }
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
function Protect-FleetPath([string]$Path, [switch]$UsersRead) {
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRuleSpecific($rule) }
    $inherit = [Security.AccessControl.InheritanceFlags]::None
    if (Test-Path -LiteralPath $Path -PathType Container) { $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit' }
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $identity = New-Object Security.Principal.SecurityIdentifier($sid)
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', $inherit, 'None', 'Allow')))
    }
    if ($UsersRead) {
        $identity = New-Object Security.Principal.SecurityIdentifier('S-1-5-11')
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($identity, 'ReadAndExecute', $inherit, 'None', 'Allow')))
    }
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    Set-Acl -LiteralPath $Path -AclObject $acl
}
function Get-CrowdConf($Config, $Device, [string]$Existing) {
    $key = $Device.wg_private_key; $address = "$($Device.tunnel_ip)/32"
    if ($Existing) {
        $keys = [regex]::Matches($Existing, '(?m)^\s*PrivateKey\s*=\s*(\S+)\s*$')
        $addresses = [regex]::Matches($Existing, '(?m)^\s*Address\s*=\s*(\S+)\s*$')
        if ($keys.Count -ne 1 -or $addresses.Count -ne 1) { throw 'Existing tunnel identity is ambiguous; refusing to replace it.' }
        $key = $keys[0].Groups[1].Value; $address = $addresses[0].Groups[1].Value
    }
    if ($key -notmatch '\A[A-Za-z0-9+/]{43}=\z' -or $address -notmatch '\A(?:[0-9]{1,3}\.){3}[0-9]{1,3}/32\z') { throw 'Invalid tunnel identity.' }
    return "[Interface]`r`nPrivateKey = $key`r`nAddress = $address`r`n`r`n[Peer]`r`nPublicKey = $($Config.hub_public_key)`r`nEndpoint = $($Config.hub_endpoint)`r`nAllowedIPs = $($Config.hub_tunnel_ip)/32`r`nPersistentKeepalive = 25`r`n"
}
function Set-FleetFirewall([string]$HubIP, [switch]$Force) {
    Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Disable-NetFirewallRule | Out-Null
    # The MSI build adds its own inbound rule for sshd.exe (a GUID name, Private profile, any source), which left
    # port 22 open to the LAN. Close every rule that admits traffic to an OpenSSH sshd program, whatever it is called;
    # a site's own rules for other programs are not ours to touch.
    Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction SilentlyContinue | Where-Object {
        if ($_.Name -like 'CrowdFleet-*') { return $false }
        $program = "$($_ | Get-NetFirewallApplicationFilter | Select-Object -ExpandProperty Program)"
        return $program -match '(?i)\\OpenSSH\\sshd\.exe$'
    } | Disable-NetFirewallRule | Out-Null
    Get-NetFirewallRule -Name 'RemoteDesktop-*' -ErrorAction SilentlyContinue | Disable-NetFirewallRule | Out-Null
    foreach ($entry in @(@('SSH', 22), @('RDP', 3389))) {
        $name = "CrowdFleet-$($entry[0])-HubOnly"; $port = $entry[1]
        $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
        $valid = $false
        if ($rule) {
            $addresses = @($rule | Get-NetFirewallAddressFilter | Select-Object -ExpandProperty RemoteAddress)
            $filter = $rule | Get-NetFirewallPortFilter
            $valid = $addresses.Count -eq 1 -and $addresses[0] -eq $HubIP -and $filter.LocalPort -eq "$port" -and $filter.Protocol -eq 'TCP' -and $filter.RemotePort -eq 'Any' -and $rule.Enabled -eq 'True' -and $rule.Direction -eq 'Inbound' -and $rule.Action -eq 'Allow' -and $rule.Profile -eq 'Any'
        }
        if ($Force -or -not $valid) {
            if ($rule) { $rule | Remove-NetFirewallRule }
            New-NetFirewallRule -Name $name -DisplayName $name -Direction Inbound -Action Allow -Protocol TCP -LocalPort $port -RemoteAddress $HubIP -Profile Any | Out-Null
        }
    }
}
function Repair-SshPermissions([string]$SshDir) {
    # Some Windows builds of sshd refuse to start when others can write to these folders or read the host keys.
    $logs = Join-Path $SshDir 'logs'
    New-Item -ItemType Directory -Path $logs -Force | Out-Null
    foreach ($dir in @($SshDir, $logs)) { Protect-FleetPath $dir -UsersRead }
    foreach ($key in @(Get-ChildItem -LiteralPath $SshDir -Filter 'ssh_host_*_key')) { Protect-FleetPath $key.FullName }
}
function Start-SshServer {
    try {
        if ((Get-Service sshd).Status -eq 'Running') { Restart-Service sshd -ErrorAction Stop } else { Start-Service sshd -ErrorAction Stop }
        Start-Sleep -Seconds 2
        if ((Get-Service sshd).Status -ne 'Running') { throw 'sshd started and then stopped.' }
    } catch {
        $details = @($_.Exception.Message)
        foreach ($log in @('OpenSSH/Admin', 'OpenSSH/Operational')) {
            $details += @(Get-WinEvent -LogName $log -MaxEvents 5 -ErrorAction SilentlyContinue | ForEach-Object { "[$log] $($_.Message)" })
        }
        throw ($details -join "`n  ")
    }
}
function Invoke-InstallStep([string]$StepName, [scriptblock]$StepAction) {
    try { & $StepAction } catch {
        $script:failedSteps += $StepName
        Write-InstallLog "ERROR ${StepName}: $($_.Exception.Message)"
    }
}
function Start-InstallLane([string]$LaneName, [hashtable]$LaneVariables, [scriptblock]$LaneAction) {
    # Lanes are runspaces: they share nothing with the installer except copies of its functions and $LaneVariables.
    $state = [Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    foreach ($function in @(Get-ChildItem function: | Where-Object { -not $_.ModuleName })) {
        $state.Commands.Add((New-Object Management.Automation.Runspaces.SessionStateFunctionEntry($function.Name, $function.Definition)))
    }
    foreach ($key in $LaneVariables.Keys) {
        $state.Variables.Add((New-Object Management.Automation.Runspaces.SessionStateVariableEntry($key, $LaneVariables[$key], '')))
    }
    $shell = [powershell]::Create($state)
    [void]$shell.AddScript("`$script:inLane = `$true; `$ErrorActionPreference = 'Stop'; `$ConfirmPreference = 'None'; `$ProgressPreference = 'SilentlyContinue'`n" + $LaneAction.ToString())
    $output = New-Object 'Management.Automation.PSDataCollection[psobject]'
    $lane = [pscustomobject]@{Name = $LaneName; Shell = $shell; Output = $output; Async = $shell.BeginInvoke((New-Object 'Management.Automation.PSDataCollection[psobject]'), $output)}
    $script:lanes += $lane
    return $lane
}
function Complete-InstallLane($Lane) {
    $failure = $null
    try { [void]$Lane.Shell.EndInvoke($Lane.Async) } catch { $failure = $_.Exception; if ($failure.InnerException) { $failure = $failure.InnerException } }
    # Log notes (Information stream) first, then the lane's own result lines (its status), in order.
    # Only the SUCCESS output is a result, so a function that logs can no longer pollute what it returns.
    foreach ($note in @($Lane.Shell.Streams.Information | ForEach-Object { "$($_.MessageData)" })) { Write-InstallLog $note }
    $lines = @($Lane.Output | ForEach-Object { "$_" })
    foreach ($line in $lines) { Write-InstallLog $line }
    if ($failure) {
        $script:failedSteps += $Lane.Name
        $script:laneState[$Lane.Name] = "$($Lane.Name): FAILED"
        Write-InstallLog "ERROR $($Lane.Name): $($failure.Message)"
        foreach ($pos in @($failure.PSInvocationInfo.PositionMessage, $failure.ScriptStackTrace)) { if ($pos) { Write-InstallLog "  at $pos" } }
    } elseif ($lines.Count) { $script:laneState[$Lane.Name] = $lines[-1] }
    $Lane.Shell.Dispose()
    $script:lanes = @($script:lanes | Where-Object { $_ -ne $Lane })
}
function Protect-Report([byte[]]$Plain, [string]$N) {
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $keys = New-Object byte[] 64; $random.GetBytes($keys)
    $aes = [Security.Cryptography.Aes]::Create()
    $aes.Key = [byte[]]$keys[0..31]; $aes.GenerateIV()
    $data = $aes.CreateEncryptor().TransformFinalBlock($Plain, 0, $Plain.Length)
    $hmac = New-Object Security.Cryptography.HMACSHA256 -ArgumentList @(, [byte[]]$keys[32..63])
    $rsa = [Security.Cryptography.RSA]::Create()
    $p = New-Object Security.Cryptography.RSAParameters
    $p.Modulus = [Convert]::FromBase64String($N); $p.Exponent = [Convert]::FromBase64String('AQAB')
    $rsa.ImportParameters($p)
    return [ordered]@{
        v = 1
        # Windows PowerShell 5.1's RSA provider supports OAEP only with SHA-1.
        key = [Convert]::ToBase64String($rsa.Encrypt($keys, [Security.Cryptography.RSAEncryptionPadding]::OaepSHA1))
        iv = [Convert]::ToBase64String($aes.IV); data = [Convert]::ToBase64String($data)
        mac = [Convert]::ToBase64String($hmac.ComputeHash([byte[]]($aes.IV + $data)))
    } | ConvertTo-Json -Compress
}
function Send-Report([string]$Stage) {
    # Returns $true when the report was accepted (or reporting is switched off) and $false when it was refused.
    # It must return exactly that: a log line on the success stream made the result @('Report sent…', $true), and
    # -not on that array is false even for a refusal. So for the length of this function the log writes to the
    # visitor's screen (the host) and the log file instead of the pipeline: the line is still shown, the result is bare.
    if (-not $ReportUrl -or $ReportUrl -eq 'off') { return $true }   # '' or 'off': reporting switched off
    $script:logToHost = $true
    try {
        if ($ReportUrl -notmatch '\Ahttps://') { throw 'reports need HTTPS.' }
        $log = ''
        # The log's tail is a convenience for the operator. It must never decide whether the report is sent: the file
        # does not exist before the first logged line, and under ErrorActionPreference Stop a missing file would throw.
        $logFile = Join-Path $root 'install.log'
        if ($script:logging -and (Test-Path -LiteralPath $logFile)) { $log = [string][IO.File]::ReadAllText($logFile); $log = $log.Substring([Math]::Max(0, $log.Length - 8000)) }
        # Best effort like the tunnel fields: on a PC where sshd does not exist (a failed install, when the report
        # matters most) a terminating lookup error would take the report down with it under ErrorActionPreference Stop.
        # Everything below is a diagnostic for the operator. Each field is best-effort: on a damaged Windows a failing
        # query (WMI, a missing cmdlet) must never cost the operator the report that carries the remote password.
        $probe = { param([scriptblock]$Query, [string]$Fallback) try { "$(& $Query)" } catch { $Fallback } }
        $sshd = & $probe { Get-Service sshd -ErrorAction Stop | ForEach-Object { $_.Status } } 'unknown'
        $report = [ordered]@{
            name = $device.name; stage = $Stage; failed = ($script:failedSteps -join ', '); hostname = $env:COMPUTERNAME; user = (& $probe { Get-ConsoleUser } "$env:USERDOMAIN\$env:USERNAME"); installed_by = "$env:USERDOMAIN\$env:USERNAME"
            windows = (& $probe { "$((Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).Caption) $([Environment]::OSVersion.Version)" } "$([Environment]::OSVersion.Version)")
            lan_ips = (& $probe { @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.IPAddress -notmatch '\A(127|169\.254)\.' } | ForEach-Object { $_.IPAddress }) -join ', ' } '')
            tunnel_ip = $device.tunnel_ip; wg_public_key = $device.wg_public_key; sshd = $sshd
            # Information about the tunnel, the operator's only way in.
            tunnel = (& $probe { Get-Service 'WireGuardTunnel$crowd' -ErrorAction Stop | ForEach-Object { $_.Status } } 'Missing')
            tunnel_handshakes = (& $probe { @(Invoke-Native "$env:ProgramFiles\WireGuard\wg.exe" @('show', 'crowd', 'latest-handshakes')) -join ' ' } 'unknown')
            rustdesk = $script:laneState['RustDesk']; anydesk = $script:laneState['AnyDesk']; docker = $script:laneState['Docker']; remote_password = $password
            adopt = "hub/cf-device adopt $($device.name) $($device.wg_public_key) $("$($device.tunnel_ip)".Split('.')[-1]) --run"; log = $log
        }
        $body = Protect-Report ([Text.Encoding]::UTF8.GetBytes(($report | ConvertTo-Json -Compress))) $script:ReportN
        Invoke-RestMethod $ReportUrl -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 30 | Out-Null
        Write-InstallLog "Report sent, encrypted, to the support operator ($Stage)."
        return $true
    } catch { Write-InstallLog "WARNING a report was not accepted by the operator's inbox ($Stage): $($_.Exception.Message)"; return $false }
    finally { $script:logToHost = $false }
}
function Get-AdminGroupName {
    # sshd matches the admin block by group NAME, which is localized (Administratoren, Administradores, ...).
    # The SID S-1-5-32-544 is the same on every Windows, so resolve the real local name from it.
    try { return ([Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\\')[-1] }
    catch { return 'Administrators' }
}
function Invoke-WithRetry([scriptblock]$Action, [int]$Tries = 3, [int]$DelaySeconds = 5) {
    for ($attempt = 1; ; $attempt++) {
        try { return & $Action }
        catch { if ($attempt -ge $Tries) { throw }; Start-Sleep -Seconds $DelaySeconds }
    }
}
function Get-InstalledOpenSSH {
    # The folder of the sshd.exe the sshd SERVICE runs, when that file really exists.
    $service = Get-CimInstance Win32_Service -Filter "Name='sshd'" -ErrorAction SilentlyContinue
    if (-not $service -or -not $service.PathName) { return $null }
    $exe = if ($service.PathName -match '^"([^"]+)"') { $Matches[1] } else { $service.PathName.Split(' ')[0] }
    if ($exe) { $exe = [Environment]::ExpandEnvironmentVariables($exe) }
    if ($exe -and (Test-Path -LiteralPath $exe)) { return (Split-Path -Parent $exe) }
    return $null
}
function Install-OpenSSHServer([string]$Root, [string]$Source = 'auto') {
    $system = Join-Path $env:WINDIR 'System32\OpenSSH'
    # A rerun must never replace a working OpenSSH: installing the capability over the MSI tears the sshd service
    # down mid-run ("marked for deletion"), and it also made every rerun depend on the network.
    if ($Source -eq 'auto') {
        $installed = Get-InstalledOpenSSH
        if ($installed) { Write-InstallLog "OpenSSH Server: already installed; keeping $installed."; return $installed }
    }
    if ($Source -ne 'msi') {
        try {
            $capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' -ErrorAction Stop
            if ($capability.State -ne 'Installed') {
                # A stall in Windows Update must not hang the install: DISM runs as a bounded child, and the MSI takes over.
                $dism = Start-Process "$env:WINDIR\System32\dism.exe" -ArgumentList '/online /add-capability /capabilityname:OpenSSH.Server~~~~0.0.1.0 /norestart /quiet' -PassThru
                $null = $dism.Handle
                [void](Wait-CrowdProcess $dism 480 'Windows Update (adding the OpenSSH Server capability)')
                if ($dism.ExitCode -ne 0) { throw "DISM exited with $($dism.ExitCode)." }
            }
            if (Test-Path (Join-Path $system 'sshd.exe')) { Write-InstallLog 'OpenSSH Server: using the Windows capability.'; return $system }
            throw 'OpenSSH.Server capability reports installed but sshd.exe is missing.'
        } catch { Write-InstallLog "OpenSSH Server: Windows capability unavailable ($($_.Exception.Message)); using the signed MSI." }
        if ($Source -eq 'capability') { throw 'OpenSSH capability requested but not available.' }
    }
    # Fallback for a PC whose Windows Update or DISM store is broken: a pinned, Microsoft-signed MSI.
    $architecture = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'ARM64' } elseif ([Environment]::Is64BitOperatingSystem) { 'Win64' } else { 'Win32' }
    $version = '10.4.0.0'; $tag = '10.4.0.0p1-Preview'
    $msi = Join-Path $Root 'openssh.msi'
    # Install to a CrowdFleet-owned folder, so a stale System32 copy can never mask a failed MSI.
    $target = Join-Path $env:ProgramFiles 'OpenSSH'
    try {
        Get-DownloadFile "https://github.com/PowerShell/Win32-OpenSSH/releases/download/$tag/OpenSSH-$architecture-v$version.msi" $msi
        # Print the real signer so a pattern mismatch on some Windows locale is diagnosable from the report.
        $signer = (Get-AuthenticodeSignature $msi).SignerCertificate.Subject
        Write-InstallLog "OpenSSH MSI signer: ${signer}"
        Assert-Publisher $msi 'O=Microsoft Corporation'
        $code = Invoke-MsiExec @('/i', ('"' + $msi + '"'), '/qn', '/norestart') -Retry
        if ($code -notin @(0, 3010)) { throw "OpenSSH MSI failed (exit $code)." }
    } finally { if (Test-Path $msi) { Remove-Item -LiteralPath $msi -Force } }
    if (-not (Test-Path (Join-Path $target 'sshd.exe'))) { throw "OpenSSH MSI reported success but sshd.exe is not in $target." }
    Write-InstallLog "OpenSSH Server: installed from the signed MSI into $target."
    return $target
}
function Set-SshdText([string]$Text, [string]$AdminGroup = 'administrators') {
    $directives = [ordered]@{PubkeyAuthentication = 'yes'; PasswordAuthentication = 'no'; PermitEmptyPasswords = 'no'; AllowTcpForwarding = 'no'; PermitTunnel = 'no'; GatewayPorts = 'no'}
    $blocks = [regex]::Split($Text, '(?im)(?=^[ \t]*Match[ \t]+[^\r\n]+)')
    $global = $blocks[0]
    foreach ($name in $directives.Keys) {
        $pattern = '(?im)^[ \t]*#?[ \t]*' + $name + '\s+[^\r\n]*(?:\r?\n|$)'
        $matches = [regex]::Matches($global, $pattern)
        if ($matches.Count) {
            $first = $matches[0].Index
            $global = [regex]::Replace($global, $pattern, '')
            $global = $global.Insert($first, "$name $($directives[$name])`r`n")
        } else { $global = $global.TrimEnd() + "`r`n$name $($directives[$name])`r`n" }
    }
    $others = New-Object 'System.Collections.Generic.List[string]'
    $admin = New-Object 'System.Collections.Generic.List[string]'
    foreach ($block in @($blocks | Select-Object -Skip 1)) {
        $clean = $block
        foreach ($name in $directives.Keys) { $clean = [regex]::Replace($clean, ('(?im)^[ \t]*#?[ \t]*' + $name + '\s+[^\r\n]*(?:\r?\n|$)'), '') }
        if ($clean -match ('(?i)^\s*Match\s+Group\s+(administrators|' + [regex]::Escape($AdminGroup) + ')\s*(?:\r?\n|$)')) {
            $body = [regex]::Replace($clean, '^\s*Match[^\r\n]*(?:\r?\n|$)', '')
            $body = [regex]::Replace($body, '(?im)^[ \t]*#?[ \t]*AuthorizedKeysFile\s+[^\r\n]*(?:\r?\n|$)', '')
            if ($body.Trim()) { $admin.Add($body.TrimEnd()) }
        } else { $others.Add($clean.TrimEnd()) }
    }
    return ($global.TrimEnd() + "`r`n" + ($others -join "`r`n") + "`r`nMatch Group $AdminGroup`r`n" + ($admin -join "`r`n") + "`r`n    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys`r`n")
}
function ConvertFrom-DeviceBytes([byte[]]$Bytes) {
    try { $device = [Text.Encoding]::UTF8.GetString($Bytes).TrimStart([char]0xfeff) | ConvertFrom-Json } catch { throw 'Device file is not valid JSON.' }
    if ($device.v -ne 1) { throw 'Unsupported device file version.' }
    foreach ($field in @('name', 'tunnel_ip', 'wg_private_key', 'wg_public_key')) {
        if ($device.$field -isnot [string] -or [string]::IsNullOrWhiteSpace($device.$field) -or $device.$field -match '[\r\n]') { throw "Missing or invalid device field: $field." }
    }
    $created = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse([string]$device.created, [ref]$created)) { throw 'Missing or invalid device field: created.' }
    if ('id' -notin $device.PSObject.Properties.Name -or ($null -ne $device.id -and $device.id -notmatch '\A[a-zA-Z0-9_-]+\z')) { throw 'Missing or invalid device id.' }
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($device.tunnel_ip, [ref]$ip) -or $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $ip.ToString() -cne $device.tunnel_ip) { throw 'Invalid device tunnel IP.' }
    foreach ($field in @('wg_private_key', 'wg_public_key')) {
        if ($device.$field -notmatch '\A[A-Za-z0-9+/]{43}=\z') { throw "Invalid device field: $field." }
    }
    if ($null -ne $device.rustdesk_password -and ($device.rustdesk_password -isnot [string] -or $device.rustdesk_password -match '[\x00\r\n]')) { throw 'Invalid RustDesk password field.' }
    return $device
}
function Resolve-Device([string]$Id, [string]$Blob, [string]$Base, [string]$Saved, [string]$Name, [int]$Octet) {
    $generated = $false
    if ($Id) {
        # only when a host serving d/ exists
        if ($Id -notmatch '\A[a-zA-Z0-9_-]+\z') { throw "Invalid -Id '$Id'. Pass parameters by name, e.g. -OpenSSHSource msi (splat a hashtable, not an array)." }
        try { $bytes = Get-DownloadBytes ($Base.TrimEnd('/') + '/d/' + $Id + '.json') }
        catch { throw "Device fetch from primary failed ($($_.Exception.GetType().Name)); no fallback is permitted." }
    } elseif ($Blob) {
        try {
            if ($Blob -notmatch '\A[A-Za-z0-9_-]+={0,2}\z') { throw 'Invalid encoding.' }
            $encoded = $Blob.Replace('-', '+').Replace('_', '/').TrimEnd('=')
            $encoded += '=' * ((4 - $encoded.Length % 4) % 4)
            $bytes = [Convert]::FromBase64String($encoded)
        } catch { throw 'Invalid -Blob base64url encoding.' }
    } elseif ((Test-Path -LiteralPath $Saved) -and (Get-Item -LiteralPath $Saved).Length) { $bytes = [IO.File]::ReadAllBytes($Saved) }
    else {
        Assert-LocalDeviceArgs $Name $Octet
        $bytes = New-LocalDeviceBytes $Name $Octet (Get-WireGuardTool)
        $generated = $true
    }
    $device = ConvertFrom-DeviceBytes $bytes
    if ($Id -and $device.id -cne $Id) { throw 'Device id does not match the requested id.' }
    return [pscustomobject]@{Device = $device; Bytes = $bytes; Generated = $generated}
}
function Assert-LocalDeviceArgs([string]$Name, [int]$Octet) {
    if ($Name -cnotmatch '\A[a-z0-9][a-z0-9-]{0,31}\z' -or $Octet -lt 100 -or $Octet -gt 149) { throw 'Usage: -Name <lowercase-name, 1-32 letters/digits/hyphens> -Octet <100..149>; both are required. Alternatively use -Id, -Blob, or saved device.json.' }
}
function Invoke-MsiExec([string[]]$MsiArgs, [switch]$Retry) {
    # Windows runs ONE Windows Installer at a time. The install lanes are parallel, and a PC may also have
    # Windows Update or another vendor's installer holding it, so serialise on a named mutex and retry 1618.
    $mutex = New-Object Threading.Mutex($false, 'Global\CrowdFleet-MsiExec')
    $owned = $false
    try {
        try { $owned = $mutex.WaitOne((New-TimeSpan -Minutes 10)) } catch [Threading.AbandonedMutexException] { $owned = $true }
        for ($attempt = 1; ; $attempt++) {
            $process = Start-Process "$env:WINDIR\System32\msiexec.exe" -ArgumentList $MsiArgs -PassThru
            $null = $process.Handle
            [void](Wait-CrowdProcessTree $process 900 'Windows Installer')
            # 1618 = another installation is in progress; 0 and 3010 (reboot required) are success.
            if ($null -eq $process.ExitCode) { throw "Windows Installer ended but its exit code could not be read." }
            if (-not $Retry -or $process.ExitCode -ne 1618 -or $attempt -ge 6) { return $process.ExitCode }
            Start-Sleep -Seconds (10 * $attempt)
        }
    } finally {
        if ($owned) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}
function Get-WireGuardMsi([string]$Directory) {
    $msi = Join-Path $Directory 'wireguard.msi'
    $architecture = 'amd64'
    if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { $architecture = 'arm64' }
    [IO.File]::WriteAllBytes($msi, (Get-DownloadBytes "https://download.wireguard.com/windows-client/wireguard-$architecture-0.5.3.msi"))
    $signature = Get-AuthenticodeSignature $msi
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=WireGuard LLC(?:,|$)') { throw 'Invalid WireGuard MSI publisher signature.' }
    return $msi
}
function Get-WireGuardTool {
    $wg = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
    if (Test-Path $wg) { return $wg }
    $script:scratch = Join-Path $env:TEMP ('CrowdFleet-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:scratch | Out-Null
    Protect-FleetPath $script:scratch
    $msi = Get-WireGuardMsi $script:scratch
    $extracted = Join-Path $script:scratch 'extracted'
    # Administrative extraction stages only wg.exe; no software is installed before config verification.
    $code = Invoke-MsiExec @('/a', ('"' + $msi + '"'), '/qn', '/norestart', ('TARGETDIR="' + $extracted + '"'))
    if ($code -ne 0) { throw "WireGuard MSI extraction failed (exit $code)." }
    $tools = @(Get-ChildItem $extracted -Filter wg.exe -Recurse)
    if ($tools.Count -ne 1) { throw 'WireGuard MSI did not contain exactly one wg.exe.' }
    return $tools[0].FullName
}
function New-LocalDeviceBytes([string]$Name, [int]$Octet, [string]$Wg) {
    Assert-LocalDeviceArgs $Name $Octet
    $privateKey = (Invoke-Native $Wg @('genkey') | Out-String).Trim()
    $publicKey = Invoke-ProgramOnceMore { Invoke-Program $Wg @('pubkey') $privateKey }
    $device = [ordered]@{v = 1; id = $null; name = $Name; tunnel_ip = "10.222.0.$Octet"; wg_private_key = $privateKey; wg_public_key = $publicKey; created = [DateTimeOffset]::UtcNow.ToString('o')}
    $bytes = [Text.Encoding]::UTF8.GetBytes(($device | ConvertTo-Json -Compress))
    ConvertFrom-DeviceBytes $bytes | Out-Null
    return ,$bytes
}
function Align-DeviceWithTunnel([byte[]]$Bytes, [string]$PrivateKey, [string]$PublicKey, [string]$TunnelIp) {
    # The saved record with three fields replaced and every other field kept, then validated like a fresh record.
    $record = ConvertFrom-DeviceBytes $Bytes
    $copy = [ordered]@{}
    foreach ($property in $record.PSObject.Properties) { $copy[$property.Name] = $property.Value }
    $copy['wg_private_key'] = "$PrivateKey"; $copy['wg_public_key'] = "$PublicKey"; $copy['tunnel_ip'] = "$TunnelIp"
    return ConvertFrom-DeviceBytes ([Text.Encoding]::UTF8.GetBytes(($copy | ConvertTo-Json -Compress)))
}

function Save-Device([string]$Path, [byte[]]$Bytes) {
    if (-not (Test-Path $Path)) { Write-Utf8 $Path '' }
    Protect-FleetPath $Path
    [IO.File]::WriteAllBytes($Path, $Bytes)
}
function Write-PeerInstructions($Device) {
    $octet = $Device.tunnel_ip.Split('.')[-1]
    $entry = "$($Device.name):$($Device.wg_public_key):$octet"
    Write-InstallLog "---- if the hub does not know this PC yet ----`nrun on ftower:  hub/cf-device adopt $($Device.name) $($Device.wg_public_key) $octet --run`nSUPPORT_WG_PEERS entry: $entry"
    try { Set-Clipboard -Value $entry -ErrorAction Stop } catch { }
}
function Write-InstallLog([string]$Message) {
    # Inside a lane, log lines go to the Information stream: a function that logs AND returns a value must not
    # pollute its own result. (Write-Output made $bin = @('OpenSSH Server: ...', path), and Join-Path then
    # read 'OpenSSH Server:' as a drive.) Complete-InstallLane forwards these lines to the log.
    if ($script:inLane) { Write-Information $Message; return }
    if ($script:logToHost) { Write-Host $Message } else { Write-Output $Message }
    if ($script:logging) { Add-Content (Join-Path $root 'install.log') "$(Get-Date -Format o) $Message" -Encoding UTF8 }
}
function Get-DownloadFile([string]$Url, [string]$Path) {
    $client = New-CrowdWebClient $Url
    try { $client.DownloadFile($Url, $Path) } finally { $client.Dispose() }
}
function Assert-Publisher([string]$Path, [string]$Pattern) {
    $signature = Get-AuthenticodeSignature $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch $Pattern) { throw "Unexpected publisher signature on $([IO.Path]::GetFileName($Path)): $($signature.Status) $($signature.SignerCertificate.Subject)" }
}
function Wait-Until([scriptblock]$Condition, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Condition)) { if ((Get-Date) -gt $deadline) { return $false }; Start-Sleep -Seconds 2 }
    return $true
}
function Get-RemotePassword([string]$Root, $Device) {
    if ($Device.rustdesk_password) { return $Device.rustdesk_password }
    $file = Join-Path $Root 'remote-password.txt'
    if (Test-Path $file) { $saved = (Get-Content $file -Raw).Trim(); if ($saved) { return $saved } }
    $alphabet = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    $bytes = New-Object byte[] 16
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $password = -join ($bytes | ForEach-Object { $alphabet[$_ % $alphabet.Length] })
    Write-Utf8 $file ''; Protect-FleetPath $file; Write-Utf8 $file $password
    return $password
}
function Get-ConsoleUser {
    $user = (Get-CimInstance Win32_ComputerSystem).UserName
    if ($user) { return $user }
    return "$env:USERDOMAIN\$env:USERNAME"
}
function Enable-Virtualization {
    $restart = $false
    foreach ($feature in @('Microsoft-Windows-Subsystem-Linux', 'VirtualMachinePlatform')) {
        $state = Get-WindowsOptionalFeature -Online -FeatureName $feature
        if ($state -and $state.State -ne 'Enabled') {
            # DISM as a bounded child: a stalled Windows Update must not hold the window open forever.
            $dism = Start-Process "$env:WINDIR\System32\dism.exe" -ArgumentList "/online /enable-feature /featurename:$feature /all /norestart /quiet" -PassThru
            $null = $dism.Handle
            [void](Wait-CrowdProcess $dism 900 "Windows Update (enabling $feature)")
            if ($dism.ExitCode -ne 0) { Write-InstallLog "WARNING enabling $feature failed (DISM exit $($dism.ExitCode))." }
            elseif (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $restart = $true }
        }
    }
    try { Wait-CrowdProcess (Start-Process 'wsl.exe' -ArgumentList '--update --web-download' -PassThru) 600 'wsl --update' | Out-Null } catch { Write-InstallLog "WARNING wsl --update: $($_.Exception.Message)" }
    try { Wait-CrowdProcess (Start-Process 'wsl.exe' -ArgumentList '--set-default-version 2' -PassThru) 120 'wsl --set-default-version' | Out-Null } catch { Write-InstallLog "WARNING wsl --set-default-version: $($_.Exception.Message)" }
    $firmware = (Get-CimInstance Win32_ComputerSystem).HypervisorPresent -or @(Get-CimInstance Win32_Processor | Where-Object { $_.VirtualizationFirmwareEnabled }).Count
    $state = 'WSL2 and Virtual Machine Platform enabled'
    if ($restart) { $state += '; REBOOT NEEDED to finish (no reboot performed)' }
    if (-not $firmware) { $state += '; WARNING virtualization is OFF in BIOS/UEFI: turn on Intel VT-x / AMD SVM or Docker cannot start' }
    return $state
}
function Install-Docker {
    $dockerExe = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
    $state = 'already installed'
    if (-not (Test-Path $dockerExe)) {
        $architecture = 'amd64'
        if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { $architecture = 'arm64' }
        $setup = Join-Path $root 'docker-desktop-installer.exe'
        try {
            Get-DownloadFile "https://desktop.docker.com/win/main/$architecture/Docker%20Desktop%20Installer.exe" $setup
            Assert-Publisher $setup 'O=Docker Inc'
            $process = Start-Process $setup -ArgumentList @('install', '--quiet', '--accept-license', '--backend=wsl-2', '--always-run-service') -PassThru
            $null = $process.Handle
            [void](Wait-CrowdProcess $process 2400 'The Docker Desktop installer')
            if ($process.ExitCode -notin @(0, 3010)) { throw "Docker Desktop installer failed (exit $($process.ExitCode))." }
        } finally { if (Test-Path $setup) { Remove-Item -LiteralPath $setup -Force } }
        if (-not (Test-Path $dockerExe)) { throw 'Docker executable missing after install.' }
        $state = 'installed; starts when the user signs in'
    }
    $user = Get-ConsoleUser
    try { Add-LocalGroupMember -Group 'docker-users' -Member $user -ErrorAction Stop } catch { if ($_.Exception.Message -notmatch 'already a member') { throw } }
    return "$state; $user in docker-users"
}
function Install-RustDesk([string]$Password) {
    $exe = Join-Path $env:ProgramFiles 'RustDesk\rustdesk.exe'
    if (-not (Test-Path $exe)) {
        $url = $null
        try {
            $release = Invoke-RestMethod 'https://api.github.com/repos/rustdesk/rustdesk/releases/latest' -TimeoutSec 30
            $asset = @($release.assets | Where-Object { $_.name -match '\Arustdesk-[0-9.]+-x86_64\.exe\z' })
            if ($asset.Count -eq 1 -and $asset[0].browser_download_url -like 'https://github.com/rustdesk/rustdesk/releases/download/*') { $url = $asset[0].browser_download_url }
        } catch { }
        # Fallback if the GitHub API is rate-limited or the asset is renamed: a pinned official release.
        if (-not $url) { $url = 'https://github.com/rustdesk/rustdesk/releases/download/1.5.5/rustdesk-1.5.5-x86_64.exe' }
        $setup = Join-Path $root 'rustdesk-setup.exe'
        try {
            Get-DownloadFile $url $setup
            Start-Process $setup -ArgumentList '--silent-install' | Out-Null
            if (-not (Wait-Until { Test-Path $exe } 120)) { throw 'RustDesk installer did not create the expected executable.' }
        } finally { if (Test-Path $setup) { Start-Sleep -Seconds 5; Remove-Item -LiteralPath $setup -Force -ErrorAction SilentlyContinue } }
    }
    if (-not (Wait-Until { Get-Service RustDesk -ErrorAction SilentlyContinue } 60)) { Invoke-Program $exe @('--install-service') | Out-Null }
    Set-Service RustDesk -StartupType Automatic
    Start-Service RustDesk
    # The elevated CLI writes the service profile, which covers the sign-in screen too. RustDesk exits 0 whether
    # or not it set the password, so only its own "Done!" counts; the service can be slow to answer just after it starts.
    $script:rustdeskSet = $false
    [void](Wait-Until { try { $script:rustdeskSet = (Invoke-Program $exe @('--password', $Password)) -match 'Done!' } catch { $script:rustdeskSet = $false }; $script:rustdeskSet } 60)
    if (-not $script:rustdeskSet) { throw 'RustDesk did not accept the password; it would be unreachable with the one shown.' }
    $script:rustdeskId = ''
    $idFound = Wait-Until { $script:rustdeskId = Invoke-Program $exe @('--get-id'); $script:rustdeskId -match '\A[0-9 ]{6,}\z' } 60
    if (-not $idFound) { throw 'RustDesk printed no ID; the operator could not connect.' }
    return $script:rustdeskId
}
function Install-AnyDesk([string]$Password) {
    $directory = Join-Path ${env:ProgramFiles(x86)} 'AnyDesk'
    if (-not ${env:ProgramFiles(x86)}) { $directory = Join-Path $env:ProgramFiles 'AnyDesk' }
    $exe = Join-Path $directory 'AnyDesk.exe'
    if (-not (Test-Path $exe)) {
        $setup = Join-Path $root 'AnyDesk.exe'
        try {
            Get-DownloadFile 'https://download.anydesk.com/AnyDesk.exe' $setup
            Assert-Publisher $setup 'O=(AnyDesk|philandro) Software GmbH'
            $process = Start-Process $setup -ArgumentList @('--install', ('"' + $directory + '"'), '--start-with-win', '--silent', '--create-desktop-icon', '--update-auto') -PassThru
            $null = $process.Handle
            [void](Wait-CrowdProcess $process 600 'The AnyDesk installer')
            if ($process.ExitCode -ne 0) { throw "AnyDesk installer failed (exit $($process.ExitCode))." }
        } finally { if (Test-Path $setup) { Remove-Item -LiteralPath $setup -Force -ErrorAction SilentlyContinue } }
        # The installer process ends before its files are all in place (waiting for all of them is what -Wait did,
        # and it never returned when the tray program stayed running), so look for the program for a bounded time.
        if (-not (Wait-Until { Test-Path $exe } 120)) { throw 'AnyDesk installer did not create the expected executable.' }
    }
    # The service writes the unattended password into system.conf. Start it and give it a moment before the first call.
    if (Get-Service AnyDesk -ErrorAction SilentlyContinue) {
        Set-Service AnyDesk -StartupType Automatic
        if ((Get-Service AnyDesk).Status -ne 'Running') { Start-Service AnyDesk -ErrorAction SilentlyContinue }
    }
    $serviceUp = Wait-Until { (Get-Service AnyDesk -ErrorAction SilentlyContinue).Status -eq 'Running' } 45
    if (-not $serviceUp) { throw 'The AnyDesk service did not start; AnyDesk would be unreachable.' }
    # Proven on Windows (rerun, service Running): --set-password exits 9011 when the value asked for is ALREADY the
    # current one; the same value keeps failing for 90 s, a different value succeeds a second later and changes the
    # hash the service stores in system.conf. So the exit code alone proves nothing. The stored hash does:
    #  1. ask for our password. Accepted (exit 0) and a password is stored -> done;
    #  2. refused with 9011 (already this value): set a throwaway value, then ours again; both must be accepted.
    # A fresh install races the service for its first seconds, so every step retries until its deadline. A password
    # left behind by an earlier install or another tool is always replaced.
    $conf = Join-Path $env:ProgramData 'AnyDesk\system.conf'
    $storedHash = { try { [string](Select-String -Path $conf -Pattern 'unattended_access\.pwd\s*=' -ErrorAction Stop | Select-Object -First 1).Line } catch { '' } }
    $script:anydeskWhy = ''
    $ask = {
        param([string]$Value, [string]$Before)
        try { Invoke-Program $exe @('--set-password') $Value | Out-Null }
        catch { $script:anydeskWhy = $_.Exception.Message; return $false }
        Start-Sleep -Seconds 2
        $now = & $storedHash
        if (-not $now) { $script:anydeskWhy = 'AnyDesk stored no password'; return $false }
        return $true   # accepted, and a password is stored
    }
    $script:anydeskSet = $false
    [void](Wait-Until {
        $script:anydeskSet = & $ask $Password (& $storedHash)
        if (-not $script:anydeskSet -and $script:anydeskWhy -match 'exit 9011') {
            $bytes = New-Object byte[] 16; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
            $throwaway = -join ($bytes | ForEach-Object { 'abcdefghijklmnopqrstuvwxyz0123456789'[$_ % 36] })
            if (& $ask $throwaway (& $storedHash)) { $script:anydeskSet = & $ask $Password (& $storedHash) }
        }
        $script:anydeskSet
    } 120)
    if (-not $script:anydeskSet) { throw "AnyDesk did not store the password ($script:anydeskWhy); it would be unreachable with the one shown." }
    $script:anydeskId = ''
    $idFound = Wait-Until { $script:anydeskId = Invoke-Program $exe @('--get-id'); $script:anydeskId -match '\A[0-9]{6,}\z' } 60
    if (-not $idFound) { throw 'AnyDesk printed no ID; the operator could not connect.' }
    return $script:anydeskId
}
if ($MyInvocation.InvocationName -eq '.') { return }
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'
$script:logging = $false
$script:scratch = $null
$exitCode = 0
$script:failedSteps = @()
$script:lanes = @()
$script:laneState = @{}
try {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $command = '[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; & '
        if ($PSCommandPath) { $command += "'" + $PSCommandPath.Replace("'", "''") + "'" }
        else { $command += "([scriptblock]::Create((New-Object Net.WebClient).DownloadString('" + ($Base.TrimEnd('/') + '/install.ps1').Replace("'", "''") + "')))" }
        foreach ($parameterName in $PSBoundParameters.Keys) {
            $value = $PSBoundParameters[$parameterName]
            if ($value -is [Management.Automation.SwitchParameter]) { $command += " -${parameterName}:`$$([bool]$value)" }
            else { $command += " -$parameterName '" + ([string]$value).Replace("'", "''") + "'" }
        }
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        Start-Process powershell -Verb RunAs -ArgumentList @('-NoExit', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded) | Out-Null
        Write-Output 'Not elevated: continuing in the new Administrator window.'
        return
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    if ($Base -notmatch '\Ahttps://[^\s"''?#]+\z') { throw '-Base must be an HTTPS base URL without query or fragment.' }
    $root = Join-Path $env:ProgramData 'CrowdFleet'
    $conf = Join-Path $env:ProgramData 'WireGuard\crowd.conf'
    $saved = Join-Path $root 'device.json'
    if ($Name -or $Octet) { Assert-LocalDeviceArgs $Name $Octet }
    if ($AllowSshFrom -and $AllowSshFrom -notmatch '\A(10\.(25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})|192\.168|172\.(1[6-9]|2[0-9]|3[01]))(\.(25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})){2}\z') { throw '-AllowSshFrom must be one private IPv4 address.' }
    $resolved = Resolve-Device $Id $Blob $Base $saved $Name $Octet
    $device = $resolved.Device
    $configBytes = Get-SignedBytes 'config.json' $Base $root
    $config = ConvertFrom-FleetConfig $configBytes
    $existing = ''
    if (Test-Path $conf) { $existing = Get-Content $conf -Raw }
    $livePrivateKey = [regex]::Match($existing, '(?m)^\s*PrivateKey\s*=\s*(\S+)\s*$').Groups[1].Value
    if ($livePrivateKey) {
        # This PC already has a tunnel identity: adopt, report and save THAT, never the one from a new or re-issued record.
        # Only the key fields change; every other field of the record stays as it was (a record issued by the hub can
        # carry rustdesk_password, and dropping it would silently switch the PC to a random remote password).
        $liveKey = [string](Invoke-ProgramOnceMore { Invoke-Program (Get-WireGuardTool) @('pubkey') $livePrivateKey })
        $liveKey = "$liveKey".Trim()
        if ($device.wg_private_key -cne $livePrivateKey) {
            $script:identityNote = 'This PC already had a tunnel key, so it kept that key (the device record differed); adopt the key printed below.'
            $device = Align-DeviceWithTunnel $resolved.Bytes $livePrivateKey $liveKey $device.tunnel_ip
            $resolved.Bytes = [Text.Encoding]::UTF8.GetBytes(($device | ConvertTo-Json -Compress))
        }
    }
    $tunnel = Get-CrowdConf $config $device $existing
    if ($existing) {
        # Get-CrowdConf keeps the address in crowd.conf as well; the record must say the same.
        $liveAddress = [regex]::Match($existing, '(?m)^\s*Address\s*=\s*(\S+?)/32\s*$').Groups[1].Value
        if ($liveAddress -and $device.tunnel_ip -cne $liveAddress) {
            $device = Align-DeviceWithTunnel $resolved.Bytes $device.wg_private_key $device.wg_public_key $liveAddress
            $resolved.Bytes = [Text.Encoding]::UTF8.GetBytes(($device | ConvertTo-Json -Compress))
        }
    }
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    Protect-FleetPath $root
    Save-Device $saved $resolved.Bytes
    $script:logging = $true
    if ($script:identityNote) { Write-InstallLog $script:identityNote }
    Write-InstallLog 'Device and signed config validated; applying installation.'
    $password = Get-RemotePassword $root $device
    Write-InstallLog 'Installing OpenSSH Server, WireGuard, RustDesk and AnyDesk at the same time; this can take several minutes.'
    $sshLane = Start-InstallLane 'OpenSSH Server' @{config = $config; root = $root; openSSHSource = $OpenSSHSource} {
        $bin = Install-OpenSSHServer $root $openSSHSource
        $sshDir = Join-Path $env:ProgramData 'ssh'
        New-Item -ItemType Directory -Path $sshDir -Force | Out-Null
        $keys = Join-Path $sshDir 'administrators_authorized_keys'
        Write-Utf8 $keys (($config.ssh_authorized_keys -join "`r`n") + "`r`n")
        Protect-FleetPath $keys
        $sshdConfig = Join-Path $sshDir 'sshd_config'
        $sshd = Join-Path $bin 'sshd.exe'
        $default = Join-Path $bin 'sshd_config_default'
        $text = ''
        if (Test-Path $sshdConfig) { $text = [IO.File]::ReadAllText($sshdConfig) } elseif (Test-Path $default) { $text = [IO.File]::ReadAllText($default) }
        $keygen = Join-Path $bin 'ssh-keygen.exe'
        Invoke-Native $keygen @('-A') | Out-Null
        Write-Utf8 $sshdConfig (Set-SshdText $text (Get-AdminGroupName))
        Repair-SshPermissions $sshDir
        try { Invoke-Native $sshd @('-t', '-f', $sshdConfig) | Out-Null }
        catch { Write-Utf8 $sshdConfig $text; throw 'sshd.exe -t failed; previous configuration restored.' }
        New-Item 'HKLM:\SOFTWARE\OpenSSH' -Force | Out-Null
        New-ItemProperty 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -PropertyType String -Force | Out-Null
        if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
            $register = Join-Path $bin 'install-sshd.ps1'
            if (Test-Path $register) { & $register | Out-Null }
        }
        Set-Service sshd -StartupType Automatic
        Start-SshServer
        if (Get-Service ssh-agent -ErrorAction SilentlyContinue) { Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent }
    }
    $wireguardLane = Start-InstallLane 'WireGuard tunnel' @{root = $root; conf = $conf; tunnel = $tunnel} {
        $wireguard = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
        if (-not (Test-Path $wireguard)) {
            try {
                $wingetArgs = 'install --id WireGuard.WireGuard -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity'
                $wingetProcess = Start-Process 'winget.exe' -ArgumentList $wingetArgs -PassThru
                $null = $wingetProcess.Handle
                [void](Wait-CrowdProcess $wingetProcess 600 'winget')
                if ($wingetProcess.ExitCode -ne 0) { throw "winget exited with $($wingetProcess.ExitCode)." }
            } catch { Write-InstallLog 'WireGuard winget installation failed; using the signed pinned MSI.' }
            if (-not (Test-Path $wireguard)) {
                $msi = Join-Path $root 'wireguard.msi'
                try {
                    $msi = Get-WireGuardMsi $root
                    $code = Invoke-MsiExec @('/i', ('"' + $msi + '"'), '/qn', '/norestart') -Retry
                    if ($code -notin @(0, 3010)) { throw "Windows Installer failed (exit $code)." }
                    if ($code -eq 3010) { Write-InstallLog 'WireGuard requests a reboot; no reboot performed.' }
                } finally { if (Test-Path $msi) { Remove-Item -LiteralPath $msi -Force } }
            }
            if (-not (Test-Path $wireguard)) { throw 'WireGuard installation failed.' }
        }
        New-Item -ItemType Directory -Path (Split-Path -Parent $conf) -Force | Out-Null
        if (-not (Test-Path $conf)) { Write-Utf8 $conf '' }
        Protect-FleetPath $conf
        Write-Utf8 $conf $tunnel
        $service = 'WireGuardTunnel$crowd'
        # A service deleted while something still holds a handle stays 'marked for deletion' and refuses every
        # change until the last handle closes. Wait that out instead of failing the lane.
        foreach ($i in 1..15) {
            $tombstone = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue |
                Where-Object { $_.PSChildName -eq $service -and (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).DeleteFlag -eq 1 }
            if (-not $tombstone) { break }
            if ($i -eq 1) { Write-InstallLog 'WireGuard service is marked for deletion from an earlier run; waiting for Windows to release it.' }
            Get-Process -Name 'wireguard','wg' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
        }
        if (-not (Get-Service $service -ErrorAction SilentlyContinue)) { Invoke-Program $wireguard @('/installtunnelservice', $conf) | Out-Null }
        Set-Service $service -StartupType Automatic
        # Windows itself restarts a tunnel that exited; WireGuard for Windows does not retry a failed start.
        Invoke-Native sc.exe @('failure', $service, 'reset=', '86400', 'actions=', 'restart/30000/restart/30000/restart/60000') | Out-Null
        if ((Get-Service $service).Status -eq 'Running') { Restart-Service $service } else { Start-Service $service }
        # Like sshd: prove it is still up a moment later. The tunnel is the operator's only way in, and a service that
        # starts and then exits used to be reported as success.
        Start-Sleep -Seconds 3
        $tunnelState = Get-Service $service
        if ($tunnelState.Status -ne 'Running') { throw "The tunnel service started and then stopped ($($tunnelState.Status)). $((Get-WinEvent -LogName 'WireGuard' -MaxEvents 5 -ErrorAction SilentlyContinue | ForEach-Object { $_.Message }) -join ' | ')" }
    }
    $remoteLanes = @()
    if ($config.features.rustdesk) { $remoteLanes += Start-InstallLane 'RustDesk' @{root = $root; password = $password} { Invoke-WithRetry { "RustDesk: ID $(Install-RustDesk $password)" } } }
    else { $script:laneState['RustDesk'] = 'RustDesk: skipped: feature disabled' }
    if ($config.features.anydesk) { $remoteLanes += Start-InstallLane 'AnyDesk' @{root = $root; password = $password} { Invoke-WithRetry { "AnyDesk: ID $(Install-AnyDesk $password)" } } }
    else { $script:laneState['AnyDesk'] = 'AnyDesk: skipped: feature disabled' }
    Complete-InstallLane $sshLane
    Complete-InstallLane $wireguardLane
    # Windows runs one feature install and one MSI at a time, so WSL and Docker wait for OpenSSH and WireGuard.
    $dockerLane = $null
    if ($config.features.docker -and -not $SkipDocker) {
        $dockerLane = Start-InstallLane 'Docker' @{root = $root} {
            try { "Virtualization: $(Enable-Virtualization)" } catch { "Virtualization: WARNING failed: $($_.Exception.Message)" }
            try { "Docker: $(Install-Docker)" } catch { "Docker: WARNING failed: $($_.Exception.Message)" }
        }
    } else { $script:laneState['Docker'] = 'Docker: skipped: feature disabled or -SkipDocker' }
    # After OpenSSH: installing it adds a firewall rule open to everyone, which this turns off.
    Invoke-InstallStep 'Firewall rules' {
        Set-FleetFirewall $config.hub_tunnel_ip -Force
        if ($AllowSshFrom) {
            Get-NetFirewallRule -Name 'CrowdFleet-SSH-LAN' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
            New-NetFirewallRule -Name 'CrowdFleet-SSH-LAN' -DisplayName 'CrowdFleet-SSH-LAN' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 22 -RemoteAddress $AllowSshFrom -Profile Any | Out-Null
            Write-InstallLog "SSH also allowed from $AllowSshFrom (rule CrowdFleet-SSH-LAN)."
        }
    }
    $script:rdpState = 'skipped: feature disabled'
    Invoke-InstallStep 'Remote Desktop' {
        $edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
        $rdpSupported = $edition -match '^(Professional|Enterprise|Education|IoTEnterprise|Server)'
        if (-not $rdpSupported) { $script:rdpState = "skipped: Windows Home/edition $edition cannot host RDP" }
        elseif ($config.features.rdp) {
            New-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -PropertyType DWord -Value 0 -Force | Out-Null
            $rdp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
            New-ItemProperty $rdp -Name UserAuthentication -PropertyType DWord -Value 1 -Force | Out-Null
            New-ItemProperty $rdp -Name SecurityLayer -PropertyType DWord -Value 2 -Force | Out-Null
            $script:rdpState = 'enabled with NLA, hub-only firewall rules'
        }
    }
    Write-InstallLog "RDP: $script:rdpState"
    # A sleeping PC cannot be reached; on battery Windows keeps its own settings.
    foreach ($setting in @('standby-timeout-ac', 'hibernate-timeout-ac')) { try { Invoke-Native powercfg.exe @('/change', $setting, '0') | Out-Null } catch { Write-InstallLog "WARNING powercfg $setting failed." } }
    # RustDesk and AnyDesk are waited for AFTER the agent and the first report: a slow or hung remote tool must not
    # hold back the PC's own self-healing, or leave the operator with no report.
    $script:agentReady = $false
    Invoke-InstallStep 'Self-repair agent' {
        [IO.File]::WriteAllBytes((Join-Path $root 'config.json'), $configBytes)
        Write-Utf8 (Join-Path $root 'config.version') ([string]$config.version)
        $agent = Join-Path $root 'agent.ps1'
        try {
            $agentBytes = Get-SignedBytes 'agent.ps1' $Base $root
            if ($Force -or -not (Test-Path $agent) -or [Convert]::ToBase64String($agentBytes) -cne [Convert]::ToBase64String([IO.File]::ReadAllBytes($agent))) { [IO.File]::WriteAllBytes($agent, $agentBytes) }
            $script:agentReady = $true
        } catch { $script:failedSteps += 'Self-repair agent'; Write-InstallLog "ERROR Agent installation: $($_.Exception.Message)" }
        if ($script:agentReady) {
            $action = New-ScheduledTaskAction -Execute "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $agent + '" -Base "' + $Base + '"')
            # At boot the network is often not up yet, and a tunnel whose endpoint name cannot be resolved never
            # starts again by itself (proven on Windows: Windows' own service recovery does not retry a failed start).
            # So the startup trigger retries every 2 minutes for two hours; the hourly trigger carries updates afterwards.
            $startup = New-ScheduledTaskTrigger -AtStartup
            $startup.Delay = 'PT20S'
            $startup.Repetition = (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 2) -RepetitionDuration (New-TimeSpan -Hours 2)).Repetition
            $triggers = @($startup, (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Hours 1)))
            $taskPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
            $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
            Register-ScheduledTask -TaskName 'CrowdFleet-Agent' -Action $action -Trigger $triggers -Principal $taskPrincipal -Settings $settings -Force | Out-Null
        }
    }
    Invoke-InstallStep 'UAC and firewall state' {
        $policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        if ($DisableUAC) {
            foreach ($name in @('EnableLUA', 'ConsentPromptBehaviorAdmin', 'PromptOnSecureDesktop')) { New-ItemProperty $policy -Name $name -PropertyType DWord -Value 0 -Force | Out-Null }
            Write-InstallLog 'WARNING: UAC DISABLED BY REQUEST. Reboot required; no reboot performed.'
        } else { Write-InstallLog "UAC unchanged; EnableLUA=$((Get-ItemProperty $policy).EnableLUA)." }
        if ($DisableFirewall) {
            Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False
            Write-InstallLog 'WARNING: FIREWALL DISABLED FOR DOMAIN, PUBLIC AND PRIVATE BY EXPLICIT REQUEST.'
        } else {
            Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
            Write-InstallLog 'Firewall ON for Domain, Public and Private; access restricted to the hub.'
        }
    }
    foreach ($lane in $remoteLanes) { Complete-InstallLane $lane }
    if (-not $device.id) { Write-PeerInstructions $device }
    if ($dockerLane) {
        # The PC is reachable and adopted from here on; Docker is the only thing still running.
        Send-Report 'ready, Docker still installing'
        Write-InstallLog 'This PC can be adopted now. Keep this window open: WSL2 and Docker are still installing.'
        Complete-InstallLane $dockerLane
    } else { Send-Report 'ready' }
    $tunnelIP = [regex]::Match($tunnel, '(?m)^Address = ([^/]+)/32').Groups[1].Value
    Write-InstallLog "Hostname: $env:COMPUTERNAME`nTunnel IP: $tunnelIP`nRun from ftower: ssh -J debian@84.13.147.220 $env:USERNAME@$tunnelIP`nAgent task: CrowdFleet-Agent (verified install: $script:agentReady)`nRDP: $script:rdpState`n$($script:laneState['Docker'])`n$($script:laneState['RustDesk'])`n$($script:laneState['AnyDesk'])`nRemote password (RustDesk and AnyDesk): $password`nNever sleeps on AC power."
    # Locally generated identities have no id; print on every run so a resumed install can still be adopted.
    if (-not $device.id) { Write-PeerInstructions $device }
    if ($script:failedSteps.Count) {
        Write-InstallLog "NOT FINISHED: $($script:failedSteps -join ', '). Everything else is set up. Run the same command again to retry; it keeps this PC's identity."
    }
    $reportDelivered = Send-Report 'finished'
    if (-not $reportDelivered) {
        # The remote password and the adopt line exist only on this screen and in that report.
        Write-InstallLog "NOT DELIVERED: the operator did not receive this PC's details. PHOTOGRAPH THIS WINDOW, every line from Hostname down, and send it to them. Rerunning the same command tries to send the report again; it keeps this PC's identity."
    }
    if ($script:failedSteps.Count -or -not $script:agentReady -or -not $reportDelivered) { $exitCode = 1 }
} catch {
    Write-InstallLog "ERROR Installation failed: $($_.Exception.Message)"
    if ($device) { Send-Report 'stopped early' }
    $exitCode = 1
} finally {
    foreach ($lane in $script:lanes) { [void]$lane.Shell.BeginStop($null, $null) }
    if ($script:scratch -and (Test-Path -LiteralPath $script:scratch)) { Remove-Item -LiteralPath $script:scratch -Recurse -Force }
}
# Pasted one-liners run this as a scriptblock, where exit would close the user's window.
if ($PSCommandPath) { exit $exitCode }
