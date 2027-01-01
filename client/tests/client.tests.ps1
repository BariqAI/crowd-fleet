$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$installer = Join-Path $repo 'install.ps1'
$agent = Join-Path $repo 'client/agent.ps1'
$script:checks = 0
function Assert-Check([bool]$Condition, [string]$Name) {
    if (-not $Condition) { throw "FAILED: $Name" }
    $script:checks++; Write-Output "PASS $Name"
}
function Assert-Throws([scriptblock]$Action, [string]$Name) {
    $failed = $false
    try { & $Action | Out-Null } catch { $failed = $true }
    Assert-Check $failed $Name
}
function Get-TestPublicKey([string]$Path) {
    $modulus = (Invoke-Native openssl @('rsa', '-in', $Path, '-modulus', '-noout') | Out-String).Trim().Split('=')[1]
    [byte[]]$bytes = for ($i = 0; $i -lt $modulus.Length; $i += 2) { [Convert]::ToByte($modulus.Substring($i, 2), 16) }
    return [pscustomobject]@{e = 'AQAB'; n = [Convert]::ToBase64String($bytes)}
}
$temp = Join-Path ([IO.Path]::GetTempPath()) ('crowd-client-tests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    . $installer
    $keyFile = Join-Path $temp 'key.pem'; $wrongFile = Join-Path $temp 'wrong.pem'
    Invoke-Native openssl @('genrsa', '-out', $keyFile, '2048') | Out-Null
    Invoke-Native openssl @('genrsa', '-out', $wrongFile, '2048') | Out-Null
    $testKey = Get-TestPublicKey $keyFile; $wrongKey = Get-TestPublicKey $wrongFile
    $sample = Join-Path $temp 'sample.json'; $sigFile = Join-Path $temp 'sample.sig'
    $sampleBytes = [Text.Encoding]::UTF8.GetBytes("{`"text`":`"caf$([char]0xe9)`"}`r`n")
    [IO.File]::WriteAllBytes($sample, $sampleBytes)
    Invoke-Native openssl @('dgst', '-sha256', '-sign', $keyFile, '-out', $sigFile, $sample) | Out-Null
    $signature = [Convert]::ToBase64String([IO.File]::ReadAllBytes($sigFile))
    $public = Get-Content (Join-Path $repo 'client/signing-public-key.json') -Raw | ConvertFrom-Json
    foreach ($path in @($installer, $agent)) {
        . $path
        $label = [IO.Path]::GetFileName($path)
        Assert-Check ($script:SigningE -ceq $public.e -and $script:SigningN -ceq $public.n) "$label embedded production E/N match release key"
        Assert-Check (Assert-CrowdSignature $sampleBytes $signature $testKey.e $testKey.n) "$label verifies OpenSSL RSA-2048 signature over exact bytes"
        $mutated = [byte[]]$sampleBytes.Clone(); $mutated[0] = $mutated[0] -bxor 1
        Assert-Check (-not (Assert-CrowdSignature $mutated $signature $testKey.e $testKey.n)) "$label rejects one-byte mutation"
        Assert-Check (-not (Assert-CrowdSignature $sampleBytes $signature $wrongKey.e $wrongKey.n)) "$label rejects wrong RSA key"
        Assert-Check (-not (Assert-CrowdSignature $sampleBytes 'invalid' $testKey.e $testKey.n)) "$label rejects malformed signature"
        $source = Get-Content $path -Raw
        foreach ($obsolete in @('10.223.', '51821', 'enroll', 'HMAC', 'config_signing_key', 'agent.version.json')) {
            # The installer uses HMAC to protect reports it sends; signed downloads must never use it.
            if ($obsolete -eq 'HMAC' -and $path -eq $installer) { continue }
            Assert-Check (-not $source.Contains($obsolete)) "$label has no $obsolete"
        }
        Assert-Check ($Base -eq 'https://fleet.bariq.ai') "$label defaults to GitHub Pages"
    }
    try { Get-DownloadBytes 'https://127.0.0.1:1' | Out-Null } catch { }
    Assert-Check ($null -ne ('CrowdWebClient' -as [type])) 'WebClient subclass compiles on PowerShell 7'
    Assert-Throws { Get-DownloadBytes 'http://example.com/file' } 'non-HTTPS downloads rejected'
    $productionE = $script:SigningE; $productionN = $script:SigningN
    $download = (Get-Item function:Get-DownloadBytes).ScriptBlock
    $script:SigningE = $testKey.e; $script:SigningN = $testKey.n
    $script:fixtureSignature = $signature
    $script:requests = @(); $script:failPrimary = $true
    function Get-DownloadBytes([string]$Url) {
        $script:requests += $Url
        if ($script:failPrimary -and $Url.StartsWith('https://primary.example.com/')) { throw 'Simulated HTTP 503.' }
        if ($Url.EndsWith('.sig')) { return ,[Text.Encoding]::ASCII.GetBytes($script:fixtureSignature + "`n") }
        return ,$sampleBytes
    }
    $accepted = Get-SignedBytes 'config.json' 'https://primary.example.com' $temp
    Assert-Check ([Convert]::ToBase64String($accepted) -ceq [Convert]::ToBase64String($sampleBytes)) 'fallback returns original signed bytes'
    Assert-Check ($script:requests.Count -eq 3 -and $script:requests[1] -eq 'https://raw.githubusercontent.com/BariqAI/crowd-fleet/master/client/config.json') 'transport failure uses GitHub fallback'
    $script:failPrimary = $false; $script:requests = @()
    $sampleBytes[0] = $sampleBytes[0] -bxor 1
    $currentPath = Join-Path $temp 'config.json'; Write-Utf8 $currentPath 'current config'
    Assert-Throws { Get-SignedBytes 'config.json' 'https://primary.example.com' $temp } 'bad signature fails closed'
    $quarantined = @(Get-ChildItem (Join-Path $temp 'quarantine') -Filter 'config.json-*.bin')
    Assert-Check ($quarantined.Count -eq 1 -and [Convert]::ToBase64String([IO.File]::ReadAllBytes($quarantined[0].FullName)) -ceq [Convert]::ToBase64String($sampleBytes)) 'quarantine retains exact rejected bytes'
    Assert-Check ((Get-Content $currentPath -Raw) -ceq 'current config' -and $script:requests.Count -eq 2) 'invalid signature neither overwrites current config nor retries another origin'
    $script:SigningE = $productionE; $script:SigningN = $productionN
    Set-Item function:Get-DownloadBytes $download

    $private = [Convert]::ToBase64String([byte[]](1..32)); $pub = [Convert]::ToBase64String([byte[]](33..64))
    $deviceJson = @{v = 1; id = 'test-id'; name = 'family-pc'; tunnel_ip = '10.222.0.100'; wg_private_key = $private; wg_public_key = $pub; created = '2026-12-10T00:00:00Z'} | ConvertTo-Json -Compress
    $deviceBytes = [Text.Encoding]::UTF8.GetBytes($deviceJson)
    $saved = Join-Path $temp 'device.json'
    function Get-DownloadBytes([string]$Url) { $script:requests += $Url; return ,$deviceBytes }
    $script:requests = @()
    $byId = Resolve-Device -Id 'test-id' -Base 'https://primary.example.com' -Saved $saved
    Assert-Check ($byId.Device.name -ceq 'family-pc' -and $byId.Device.wg_private_key -ceq $private) '-Id parses downloaded JSON'
    Assert-Check ($script:requests.Count -eq 1 -and $script:requests[0] -eq 'https://primary.example.com/d/test-id.json') 'device fetch uses primary only'
    function Get-DownloadBytes([string]$Url) { $script:requests += $Url; throw 'Simulated failure.' }
    $script:requests = @()
    Assert-Throws { Resolve-Device -Id 'test-id' -Base 'https://primary.example.com' -Saved $saved } 'device failure stops without fallback'
    Assert-Check ($script:requests.Count -eq 1) 'device failure makes only one request'
    Set-Item function:Get-DownloadBytes $download
    $blob = [Convert]::ToBase64String($deviceBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $byBlob = Resolve-Device -Blob $blob -Saved $saved
    Assert-Check ($byBlob.Device.wg_public_key -ceq $pub -and $byBlob.Device.id -ceq 'test-id') '-Blob base64url parses same device'
    Assert-Throws { Resolve-Device -Blob '*' -Saved $saved } 'malformed blob rejected'
    $incomplete = $deviceJson | ConvertFrom-Json; $incomplete.PSObject.Properties.Remove('wg_private_key')
    Assert-Throws { ConvertFrom-DeviceBytes ([Text.Encoding]::UTF8.GetBytes(($incomplete | ConvertTo-Json))) } 'missing required device field rejected'
    [IO.File]::WriteAllBytes($saved, $deviceBytes)
    $repair = Resolve-Device -Saved $saved
    Assert-Check ($repair.Device.wg_private_key -ceq $private -and -not $repair.Generated) 'repair reuses saved device without download'
    Assert-LocalDeviceArgs 'family-pc' 100; Assert-LocalDeviceArgs ('a' * 32) 149
    Assert-Check $true 'local name/octet lower and upper boundaries accepted'
    foreach ($bad in @(@('Uppercase', 100), @('-leading', 100), @('a_b', 100), @(('a' * 33), 100), @('pc', 99), @('pc', 150), @('pc', 0), @('', 100))) {
        Assert-Throws { Assert-LocalDeviceArgs $bad[0] $bad[1] } "invalid local name/octet rejected ($($bad[0]), $($bad[1]))"
    }
    $native = (Get-Item function:Invoke-Native).ScriptBlock
    function Invoke-Native([string]$Exe, [string[]]$Arguments) {
        if ($Exe -ne 'wg-stub' -or $Arguments[0] -ne 'genkey') { throw 'Unexpected wg invocation.' }
        return $private
    }
    $program = (Get-Item function:Invoke-Program).ScriptBlock
    function Invoke-Program([string]$Exe, [string[]]$Arguments, [string]$Text) {
        if ($Exe -ne 'wg-stub' -or "$Arguments" -ne 'pubkey' -or $Text -cne $private) { throw 'Unexpected wg pubkey invocation.' }
        return $pub
    }
    function Get-WireGuardTool { return 'wg-stub' }
    $localSaved = Join-Path $temp 'local-device.json'
    $local = Resolve-Device -Name 'family-pc' -Octet 149 -Saved $localSaved
    Set-Item function:Invoke-Native $native
    Set-Item function:Invoke-Program $program
    $protect = (Get-Item function:Protect-FleetPath).ScriptBlock
    $script:protected = @()
    function Protect-FleetPath([string]$Path) {
        $script:protected += $Path
        if ((Get-Item $Path).Length -ne 0) { throw 'Secret was written before protective ACL.' }
    }
    Save-Device $localSaved $local.Bytes
    Set-Item function:Protect-FleetPath $protect
    $written = ConvertFrom-DeviceBytes ([IO.File]::ReadAllBytes($localSaved))
    Assert-Check ($local.Generated -and $written.v -eq 1 -and $null -eq $written.id -and $written.name -ceq 'family-pc' -and $written.tunnel_ip -ceq '10.222.0.149' -and $written.wg_private_key -ceq $private -and $written.wg_public_key -ceq $pub -and $written.created) 'local mode generates valid device.json with null id and stubbed wg keys'
    Assert-Check ($script:protected.Count -eq 1 -and $script:protected[0] -eq $localSaved) 'device file protected before private bytes are written'
    $script:clipboard = $null; $script:logging = $false
    function Set-Clipboard { param($Value, $ErrorAction) $script:clipboard = $Value }
    $summary = Write-PeerInstructions $written | Out-String
    $expectedEntry = "family-pc:${pub}:149"
    Assert-Check ($summary.Contains("SUPPORT_WG_PEERS entry: $expectedEntry") -and $script:clipboard -ceq $expectedEntry) 'summary and clipboard entry equal name:publickey:octet'
    Assert-Check ($summary.Contains("hub/cf-device adopt family-pc $pub 149 --run") -and -not $summary.Contains($private)) 'summary gives hub command without private key'
    function Set-Clipboard { param($Value, $ErrorAction) throw 'No interactive session.' }
    Write-PeerInstructions $written | Out-Null
    Assert-Check $true 'clipboard failure is nonfatal'

    $configData = [ordered]@{version = 1; hub_endpoint = 'vpn.example.com:51820'; hub_public_key = $pub; hub_tunnel_ip = '10.222.0.1'; ssh_authorized_keys = @('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA== first', 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ== second'); features = @{rdp = $true; docker = $false; rustdesk = $false}}
    $configBytes = [Text.Encoding]::UTF8.GetBytes(($configData | ConvertTo-Json -Depth 5))
    $config = ConvertFrom-FleetConfig $configBytes
    Assert-Check ($config.ssh_authorized_keys -is [array] -and $config.ssh_authorized_keys.Count -eq 2) 'config preserves SSH authorized-key array'
    $rendered = Get-CrowdConf $config $written ''
    Assert-Check ($rendered.Contains("PrivateKey = $private") -and $rendered.Contains('Address = 10.222.0.149/32')) 'new tunnel takes identity from device'
    $replacement = $deviceJson | ConvertFrom-Json; $replacement.wg_private_key = $pub
    $updated = Get-CrowdConf $config $replacement $rendered
    Assert-Check ($updated -ceq $rendered) 'existing PrivateKey and Address preserved against downloaded replacement'
    Assert-Check (-not $rendered.Contains('0.0.0.0/0') -and $rendered.Contains('AllowedIPs = 10.222.0.1/32') -and $rendered -notmatch '(?m)^DNS\s*=') 'rendered tunnel has hub-only route and no DNS override'
    Assert-Throws { Get-CrowdConf $config $written 'PrivateKey = missing-address' } 'ambiguous existing tunnel rejected'
    Assert-Check (-not (Test-ConfigChanged $configBytes $configBytes)) 'identical applied config skipped'
    $changed = [Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($configBytes).Replace('vpn.example.com', 'new.example.com'))
    Assert-Check (Test-ConfigChanged $changed $configBytes) 'different config at same version applied'
    $configData.version = 2
    $newer = [Text.Encoding]::UTF8.GetBytes(($configData | ConvertTo-Json -Depth 5))
    Assert-Check (Test-ConfigChanged $newer $configBytes) 'newer config applied'
    $configData.ssh_authorized_keys = 'ssh-ed25519 AAAA'
    Assert-Throws { ConvertFrom-FleetConfig ([Text.Encoding]::UTF8.GetBytes(($configData | ConvertTo-Json -Depth 5))) } 'scalar authorized keys rejected'
    $configData.ssh_authorized_keys = @('ssh-ed25519 AAAA'); $configData.hub_endpoint = "vpn.example.com:51820`nAllowedIPs = 0.0.0.0/0"
    Assert-Throws { ConvertFrom-FleetConfig ([Text.Encoding]::UTF8.GetBytes(($configData | ConvertTo-Json -Depth 5))) } 'config newline injection rejected'
    $original = "PasswordAuthentication yes`nPasswordAuthentication no`nSubsystem sftp sftp-server.exe`nMatch User guest`n PasswordAuthentication yes`nMatch Group administrators`n AuthorizedKeysFile old`nMatch Group administrators`n AuthorizedKeysFile duplicate`n"
    $hardened = Set-SshdText $original
    foreach ($directive in @('PubkeyAuthentication', 'PasswordAuthentication', 'PermitEmptyPasswords', 'AllowTcpForwarding', 'PermitTunnel', 'GatewayPorts')) {
        Assert-Check ([regex]::Matches($hardened, "(?m)^$directive ").Count -eq 1) "sshd directive $directive appears once"
    }
    Assert-Check ([regex]::Matches($hardened, '(?m)^Match Group administrators').Count -eq 1 -and [regex]::Matches($hardened, '(?m)^\s*AuthorizedKeysFile').Count -eq 1) 'sshd administrators key block unique'
    Assert-Check ((Set-SshdText $hardened) -ceq $hardened -and $hardened.Contains('Subsystem sftp sftp-server.exe')) 'sshd rewrite idempotent and unrelated settings preserved'
    $keysFile = Join-Path $temp 'authorized_keys'
    Write-Utf8 $keysFile (($config.ssh_authorized_keys -join "`r`n") + "`r`n")
    Assert-Check ([IO.File]::ReadAllLines($keysFile).Length -eq 2 -and [IO.File]::ReadAllBytes($keysFile)[0] -eq 115) 'all SSH keys written one per line without BOM'
    $errors = $null; $tokens = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($agent, [ref]$tokens, [ref]$errors)
    $steps = @($ast.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Invoke-AgentStep'}, $true))
    Assert-Check ($steps.Count -eq 7) 'agent has exactly seven independent steps'
    if (-not $IsWindows) {
        $od = Invoke-Program '/bin/od' @('-c') 'k='
        Assert-Check ($od -match 'k   =  \\n' -and $od -notmatch '\\r') 'stdin to programs is the exact text plus LF, no CR'
        Assert-Check ((Invoke-Program '/bin/echo' @('two words', 'x')) -ceq 'two words x') 'program arguments with spaces stay one argument'
        Assert-Throws { Invoke-Program '/bin/false' @() } 'program exit code is checked'
        Assert-Check ((Invoke-Program '/bin/echo' @('a"b', 'c')) -ceq 'a"b c') 'an argument with a quote in it arrives intact'
        # (An empty argument cannot be passed through Start-Process's single-string ArgumentList on every runtime;
        # no call in the installer uses one.)
        Assert-Check ((Invoke-Program '/bin/echo' @('two words', 'and more', 'x')) -ceq 'two words and more x') 'several arguments with spaces stay separate'
        $shell = (Get-Process -Id $PID).Path
        $pasted = "& ([scriptblock]::Create([IO.File]::ReadAllText('$installer'))) -Name test-pc -Octet 101; 'WINDOW-STILL-OPEN'"
        $output = (& $shell -NoProfile -Command $pasted 2>&1 | Out-String)
        Assert-Check ($output.Contains('ERROR Installation failed') -and $output.Contains('WINDOW-STILL-OPEN')) 'pasted scriptblock reports failure without closing the window'
        & $shell -NoProfile -File $installer -Name test-pc -Octet 101 *> $null
        Assert-Check ($LASTEXITCODE -eq 1) 'file mode still exits 1 on failure'
    }
    . $installer
    $script:failedSteps = @(); $script:logging = $false
    $output = @(Invoke-InstallStep 'broken' { throw 'boom' }; Invoke-InstallStep 'next' { 'next ran' }) -join "`n"
    Assert-Check ($output.Contains('ERROR broken: boom') -and $output.Contains('next ran') -and ($script:failedSteps -join ',') -ceq 'broken') 'a failed install step is recorded and the next one still runs'
    $script:failedSteps = @(); $script:lanes = @(); $script:laneState = @{}
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $slow = @(foreach ($n in 1..3) { Start-InstallLane "lane$n" @{n = $n; dir = $temp} { Start-Sleep -Seconds 3; Write-Utf8 (Join-Path $dir "lane$n") 'x'; "lane${n}: done" } })
    $bad = Start-InstallLane 'bad' @{} { 'before'; throw 'lane boom' }
    $output = @($slow + $bad | ForEach-Object { Complete-InstallLane $_ }) -join "`n"
    Assert-Check ($watch.Elapsed.TotalSeconds -lt 8) 'three 3-second lanes run at the same time'
    Assert-Check ((Test-Path (Join-Path $temp 'lane3')) -and $script:laneState['lane3'] -ceq 'lane3: done') 'lanes get installer functions and their variables'
    Assert-Check ($output.Contains('before') -and $output.Contains('ERROR bad: lane boom') -and ($script:failedSteps -join ',') -ceq 'bad' -and $script:lanes.Count -eq 0) 'a failed lane is reported with its output and does not stop the others'
    if (-not $IsWindows) {
        $sealed = Protect-Report ([Text.Encoding]::UTF8.GetBytes("{`"name`":`"caf$([char]0xe9)`"}")) $testKey.n
        $env:INBOX_PEM = $keyFile
        $opened = $sealed | python3 (Join-Path $repo 'hub/cf-inbox') --decrypt-stdin
        Assert-Check (($opened | ConvertFrom-Json).name -ceq "caf$([char]0xe9)" -and -not $sealed.Contains('caf')) 'report opens only with the operator key'
        $env:INBOX_PEM = $wrongFile
        $opened = $sealed | python3 (Join-Path $repo 'hub/cf-inbox') --decrypt-stdin 2>$null
        Assert-Check ($LASTEXITCODE -ne 0 -and -not $opened) 'report does not open with another key'
    }
    # Localization: the admin match block must use the real local group name (resolved from SID), not a hardcoded English one.
    $localized = Set-SshdText "PasswordAuthentication yes`n" 'Administratoren'
    Assert-Check ([regex]::Matches($localized, '(?im)^Match Group Administratoren\s*$').Count -eq 1 -and $localized -notmatch '(?im)^Match Group administrators\s*$') 'sshd admin block uses the resolved (localized) group name'
    Assert-Check ((Set-SshdText $localized 'Administratoren') -ceq $localized) 'sshd rewrite with a localized group name is idempotent'
    $preLocalized = "PasswordAuthentication yes`nMatch Group Administratoren`n    AuthorizedKeysFile old`n"
    Assert-Check ([regex]::Matches((Set-SshdText $preLocalized 'Administratoren'), '(?im)^Match Group Administratoren\s*$').Count -eq 1) 'an existing localized admin block is detected, not duplicated'
    Assert-Check (-not [string]::IsNullOrWhiteSpace((Get-AdminGroupName))) 'Get-AdminGroupName returns a non-empty group name'
    $script:retryCount = 0
    $retryResult = Invoke-WithRetry { $script:retryCount++; if ($script:retryCount -lt 3) { throw 'transient' }; 'done' } 5 0
    Assert-Check ($retryResult -ceq 'done' -and $script:retryCount -eq 3) 'Invoke-WithRetry succeeds after transient failures'
    Assert-Throws { Invoke-WithRetry { throw 'always' } 2 0 } 'Invoke-WithRetry rethrows after exhausting tries'
    Assert-Check ($null -ne (Get-Command Install-OpenSSHServer -ErrorAction SilentlyContinue)) 'Install-OpenSSHServer fallback helper is defined'
    # Windows allows one MSI at a time and the lanes are parallel: the ONLY msiexec launch must be inside Invoke-MsiExec.
    $installerText = Get-Content $installer -Raw
    $launches = [regex]::Matches($installerText, '(?m)^.*msiexec\.exe.*$')
    Assert-Check ($launches.Count -eq 1) "exactly one msiexec.exe launch exists ($($launches.Count) found)"
    $guardBody = [regex]::Match($installerText, '(?s)function Invoke-MsiExec\(.*?\n\}').Value
    Assert-Check ($guardBody -and $launches[0].Value.Trim().StartsWith('$process = Start-Process') -and $guardBody.Contains($launches[0].Value.Trim())) 'the msiexec launch lives inside Invoke-MsiExec'
    Assert-Check ($installerText.Contains("'Global\CrowdFleet-MsiExec'") -and $installerText.Contains('-ne 1618')) 'the guard uses a named mutex and retries 1618'
    Assert-Check (([regex]::Matches($installerText, 'Invoke-MsiExec @\(').Count) -eq 3) 'all three msiexec call sites use the guard'
    Assert-Check (([regex]::Matches($installerText, 'Invoke-MsiExec @\([^\r\n]*\) -Retry').Count) -eq 2) 'both real installs retry on a busy installer; the read-only extraction does not'
    # PowerShell parses "$name: " inside a double-quoted string as a scoped/drive variable, not a label.
    # One such diagnostic line broke the OpenSSH lane on every Windows in chaos run 52769162322.
    foreach ($file in @($installer, $agent, (Join-Path $repo 'client/tests/chaos.ps1'))) {
        $text = Get-Content $file -Raw
        $bombs = [regex]::Matches($text, '\$[A-Za-z_][A-Za-z0-9_]*:(\s|$)') | ForEach-Object { $_.Value.Trim() } | Where-Object { $_ -notmatch '^\$(env|script|global|local|using|PSScriptRoot|PSCommandPath|PSCmdlet|_):' }
        Assert-Check (@($bombs).Count -eq 0) "$([IO.Path]::GetFileName($file)) has no `"`$var: `" scoped-variable trap in strings ($(@($bombs) -join ' '))"
    }
    # and the real behaviour, not just the pattern: a label ending in a colon must survive.
    $signer = 'O=Example Corp'; $label = "OpenSSH MSI signer: ${signer}"
    Assert-Check ($label -ceq 'OpenSSH MSI signer: O=Example Corp') 'a diagnostic label ending in a colon renders its variable'
    # A function that LOGS and RETURNS a value must return only its value. In a lane, Write-InstallLog used to go
    # to the success pipeline, so $bin became @('OpenSSH Server: ...', path) and Join-Path read 'OpenSSH Server:'
    # as a drive. That broke the OpenSSH step on every real Windows. Regression test for the Information-stream fix.
    $script:failedSteps = @(); $script:lanes = @(); $script:laneState = @{}; $script:logging = $false
    function Get-PathAndLog([string]$P) { Write-InstallLog 'OpenSSH Server: using the Windows capability.'; return $P }
    $clientDir = Join-Path $repo 'client'
    $lane = Start-InstallLane 'OpenSSH Server' @{ clientDir = $clientDir } { $bin = Get-PathAndLog $clientDir; Join-Path $bin 'sshd.exe' }
    $laneFailed = $false
    try { [void]$lane.Shell.EndInvoke($lane.Async) } catch { $laneFailed = $true }
    $info = @($lane.Shell.Streams.Information | ForEach-Object { "$($_.MessageData)" })
    $result = @($lane.Output | ForEach-Object { "$_" })
    $expected = Join-Path $clientDir 'sshd.exe'
    Assert-Check (-not $laneFailed) 'a lane whose function logs and returns a path succeeds (no drive error)'
    Assert-Check ($result.Count -eq 1 -and $result[0] -ceq $expected) "the lane result is the path alone (got: $($result -join ' | '))"
    Assert-Check ($info.Count -eq 1 -and $info[0] -ceq 'OpenSSH Server: using the Windows capability.') "the log note went to the Information stream, not the result (got: $($info -join ' | '))"
    $lane.Shell.Dispose()
    # and the completer forwards both to the log and takes laneState from the result only. The lane must copy the
    # REAL functions, so start it first and only then swap in a capturing Write-InstallLog for the main session.
    $script:mainLog = @()
    $lane2 = Start-InstallLane 'OpenSSH Server' @{ clientDir = $clientDir } { $bin = Get-PathAndLog $clientDir; Join-Path $bin 'sshd.exe' }
    $ogLog = ${function:Write-InstallLog}
    ${function:Write-InstallLog} = { param([string]$Message) $script:mainLog += $Message }
    [void](Complete-InstallLane $lane2)
    ${function:Write-InstallLog} = $ogLog
    Assert-Check ($script:failedSteps.Count -eq 0 -and $script:mainLog.Count -eq 2 -and $script:mainLog[0] -ceq 'OpenSSH Server: using the Windows capability.' -and $script:mainLog[1] -ceq $expected) "the completer logged the note then the result ($($script:mainLog.Count): $($script:mainLog -join ' | '))"
    Assert-Check ($script:laneState['OpenSSH Server'] -ceq $expected) "laneState holds the lane's real result ($($script:laneState['OpenSSH Server']))"
    # A remote-desktop tool that printed no ID or kept no password used to be reported as success. The function must
    # treat both as failures (the lane wrapper then marks it FAILED and the run says NOT FINISHED).
    $installerText = Get-Content $installer -Raw
    foreach ($tool in 'Install-RustDesk', 'Install-AnyDesk') {
        $body = [regex]::Match($installerText, '(?s)function ' + $tool + '\(.*?\n\}').Value
        $idWait = [regex]::Match($body, '(?s)\$(\w+) = Wait-Until \{[^\n]*--get-id[^\n]*\} 60\n\s*if \(-not \$(\w+)\) \{ throw')
        Assert-Check ($idWait.Success -and $idWait.Groups[1].Value -ceq $idWait.Groups[2].Value) "$tool fails when no ID appears (the wait result is used)"
        Assert-Check (-not [regex]::IsMatch($body, '\[void\]\(Wait-Until \{[^\n]*--get-id')) "$tool no longer discards the ID wait result"
        # The two tools have different contracts, so each is checked on its own terms, with the parser rather than a regex.
        # RustDesk --password exits 0 whether or not it worked: the outcome of the call must be captured, then guarded.
        # AnyDesk --set-password fails with a non-zero exit (9011 when its service is not up): every failure must end in throw.
        $tok2 = $err2 = $null
        $fnAst = [Management.Automation.Language.Parser]::ParseInput($body, [ref]$tok2, [ref]$err2)
        Assert-Check ($err2.Count -eq 0) "$tool parses"
        $assignments = @($fnAst.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] }, $true))
        # Find the `if (...) { throw '...password...' }` guard, then the variable its condition tests: that variable is the
        # recorded outcome of the password call, and it must come from an assignment inside the function.
        $outcome = ''
        foreach ($if in @($fnAst.FindAll({ param($n) $n -is [Management.Automation.Language.IfStatementAst] }, $true))) {
            $bodyThrows = @($if.Clauses[0].Item2.Statements | Where-Object { $_ -is [Management.Automation.Language.ThrowStatementAst] -and $_.Extent.Text -match 'password' })
            if ($bodyThrows.Count) { $outcome = [regex]::Match($if.Clauses[0].Item1.Extent.Text, '\$(?:(?:script|local|global):)?([A-Za-z_]\w*)').Groups[1].Value; break }
        }
        Assert-Check (-not [string]::IsNullOrWhiteSpace($outcome)) "$tool has an if/throw guard about the password"
        $assigned = @($assignments | Where-Object { $_.Left -is [Management.Automation.Language.VariableExpressionAst] -and (($_.Left.Extent.Text -replace '^\$', '') -replace '^script:', '') -ceq $outcome })
        Assert-Check ($assigned.Count -ge 2) "$tool records the outcome of the password call in a variable before guarding on it ($outcome)"
        # The failure must be reachable on every path: a return statement may not be preceded by an unguarded failure note.
        Assert-Check (-not [regex]::IsMatch($body, '(?m)^\s*return .*\$(note|lastFailure|script:\w*Note)')) "$tool never returns a success line carrying an unreported password failure"
        Assert-Check (-not [regex]::IsMatch($body, "WARNING password not set")) "$tool no longer reports an unset password as a warning inside a success line"
    }
    # AnyDesk's password, simulated with the behaviour measured on Windows (run 53068761794): the value already
    # current -> exit 9011 and nothing changes; a different value -> exit 0 and the stored hash changes; a service
    # that is still starting -> 9011 while no password is stored yet. The installer's own block is run against it.
    $anyBody = [regex]::Match($installerText, '(?s)function Install-AnyDesk\(.*?\n\}').Value
    $pwBlock = $anyBody.Substring($anyBody.IndexOf('$conf = Join-Path $env:ProgramData'))
    $pwBlock = $pwBlock.Substring(0, $pwBlock.IndexOf("    `$script:anydeskId = ''"))
    foreach ($case in @(
        @{Name = 'fresh install, service slow to answer'; Current = $null; SlowCalls = 3; WantPassword = $true; WantOk = $true },
        @{Name = 'rerun, our password already current'; Current = 'wanted'; SlowCalls = 0; WantPassword = $true; WantOk = $true },
        @{Name = 'a foreign password is left behind'; Current = 'foreign'; SlowCalls = 0; WantPassword = $true; WantOk = $true },
        @{Name = 'the service never stores anything'; Current = $null; SlowCalls = 999; WantPassword = $false; WantOk = $false }
    )) {
        $script:adCurrent = $case.Current; $script:adCalls = 0; $script:adHashSeq = 0
        $script:adDir = Join-Path $temp ('ad-' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $script:adDir | Out-Null
        $env:ProgramData = $script:adDir
        $confPath = Join-Path $script:adDir 'AnyDesk\system.conf'
        if ($null -ne $case.Current) { New-Item -ItemType Directory -Path (Split-Path $confPath) | Out-Null; [IO.File]::WriteAllText($confPath, "ad.security.permission_profiles._unattended_access.pwd = hash-of-$($case.Current)`n") }
        # The fake: behaves like the real exe for the three measured facts.
        function Invoke-Program([string]$Exe, [string[]]$Arguments, [string]$Text) {
            if ("$Arguments" -ne '--set-password') { throw "unexpected call $Arguments" }
            $script:adCalls++
            if ($script:adCalls -le $case.SlowCalls) { throw 'External command AnyDesk.exe failed (exit 9011).' }
            if ($null -ne $script:adCurrent -and $script:adCurrent -ceq $Text) { throw 'External command AnyDesk.exe failed (exit 9011).' }
            New-Item -ItemType Directory -Path (Split-Path $confPath) -Force | Out-Null
            $script:adHashSeq++; $script:adCurrent = $Text
            [IO.File]::WriteAllText($confPath, "ad.security.permission_profiles._unattended_access.pwd = hash-$($script:adHashSeq)`n")
            return ''
        }
        $exe = 'AnyDesk.exe'; $Password = 'wanted'; $script:anydeskSet = $false; $script:anydeskWhy = ''
        $outcome = 'ok'
        try { Invoke-Expression $pwBlock.Replace('} 120)', '} 12)') } catch { $outcome = "threw: $($_.Exception.Message)" }
        if ($case.WantOk) {
            Assert-Check ($outcome -ceq 'ok' -and $script:adCurrent -ceq 'wanted') "AnyDesk password, $($case.Name): accepted and our password is stored ($outcome)"
        } else {
            Assert-Check ($outcome -like 'threw:*did not store the password*') "AnyDesk password, $($case.Name): reported as a failure ($outcome)"
        }
        Remove-Item function:Invoke-Program -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $script:adDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    $env:ProgramData = [Environment]::GetFolderPath('CommonApplicationData')
    # A refused report is a real outcome. The remote password and the adopt line exist only on the screen and in the
    # report, so when the operator's inbox refuses the final one the visitor must be told to photograph the window,
    # and the run must not report success. (Seen live: the inbox answered HTTP 500 and the installer logged only a
    # WARNING, then exited 0.)
    $script:sent = @(); $script:answer = $true
    function Invoke-RestMethod([string]$Uri, [string]$Method, $Body, [string]$ContentType, [int]$TimeoutSec) {
        $script:sent += $Uri
        if (-not $script:answer) { throw 'The remote server returned an error: (500) Internal Server Error.' }
    }
    function Get-Service { param($Name, $ErrorAction) throw 'no such service' }
    function Get-NetIPAddress { param($AddressFamily, $ErrorAction) }
    function Get-CimInstance([string]$ClassName, [string]$Filter) { if ($ClassName -eq 'Win32_OperatingSystem') { return [pscustomobject]@{Caption = 'Test OS'} }; return $null }
    function Get-ConsoleUser { 'TEST\user' }
    $savedVars = @{root = $root; ReportUrl = $ReportUrl}
    $root = $temp; $ReportUrl = 'https://report.example.invalid'
    $productionReportN = $script:ReportN; $script:ReportN = $testKey.n
    $script:logging = $false; $script:failedSteps = @(); $script:laneState = @{}
    $device = [pscustomobject]@{name = 'pc-a'; tunnel_ip = '10.222.0.120'; wg_public_key = ('B' * 43) + '='}
    $password = 'x'
    # With the REAL Write-InstallLog, not a capturing stub: the stub hid that the log line leaked into Send-Report's
    # result (@('Report sent…', $true)), which made the installer's "refused report" exit rule a no-op.
    try {
        $script:answer = $true; $script:logging = $false
        $delivered = Send-Report 'finished'
        Assert-Check (($delivered -is [bool]) -and $delivered -and $script:sent.Count -eq 1) "an accepted report is reported as delivered, as a plain boolean and nothing else (got: $(if ($delivered -is [array]) { 'array[' + $delivered.Count + ']: ' + ($delivered -join ' | ') } else { $delivered }))"
        $script:answer = $false
        $refused = Send-Report 'finished'
        Assert-Check (($refused -is [bool]) -and -not $refused -and $script:sent.Count -eq 2) "a refused report is reported as NOT delivered, as a plain boolean and nothing else (got: $(if ($refused -is [array]) { 'array[' + $refused.Count + ']: ' + ($refused -join ' | ') } else { $refused }))"
        Assert-Check (-not $refused) 'the installer''s exit rule (-not $reportDelivered) is true for a refused report'
        # What the VISITOR sees is the console of a separate process (their PowerShell window): a child process runs
        # Send-Report with a stub transport, and its stdout and install.log are read back.
        $child = Join-Path $temp 'report-child.ps1'
        $childBody = @'
. (Join-Path $PSScriptRoot 'install.ps1')
${function:Invoke-RestMethod} = { param([string]$Uri, [string]$Method, $Body, [string]$ContentType, [int]$TimeoutSec) if ($env:REPORT_ANSWER -eq 'refuse') { throw 'The remote server returned an error: (500) Internal Server Error.' } }
${function:Get-CimInstance} = { param([string]$ClassName, [string]$Filter) [pscustomobject]@{Caption = 'Test OS'} }
${function:Get-NetIPAddress} = { param($AddressFamily, $ErrorAction) }
${function:Get-ConsoleUser} = { 'TEST\user' }
${function:Get-Service} = { param($Name, $ErrorAction) throw "no such service" }
${function:Protect-Report} = { param([byte[]]$Plain, [string]$N) '{"v":1}' }
$root = $PSScriptRoot; $ReportUrl = 'https://report.example.invalid'; $script:failedSteps = @(); $script:laneState = @{}; $script:logging = $true
$device = [pscustomobject]@{name = 'pc-a'; tunnel_ip = '10.222.0.120'; wg_public_key = 'k'}; $password = 'x'
$null = Send-Report 'ready'
'@
        Copy-Item $installer (Join-Path $temp 'install.ps1') -Force
        Write-Utf8 $child $childBody
        $shell = (Get-Process -Id $PID).Path
        $env:REPORT_ANSWER = 'accept'; $script:logging = $true
        $out1 = (& $shell -NoProfile -File $child 2>&1 | Out-String)
        $env:REPORT_ANSWER = 'refuse'
        $out2 = (& $shell -NoProfile -File $child 2>&1 | Out-String)
        Remove-Item Env:REPORT_ANSWER -ErrorAction SilentlyContinue; $script:logging = $false
        $first1 = @($out1 -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 3) -join ' / '
        Assert-Check ($out1 -match 'Report sent, encrypted, to the support operator \(ready\)\.' -and $out1 -notmatch 'WARNING') "in the visitor''s window the accepted report is announced, with no warning (got: $first1)"
        $first2 = @($out2 -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 3) -join ' / '
        Assert-Check ($out2 -match 'WARNING a report was not accepted.*\(ready\).*\(500\) Internal Server Error' -and $out2 -notmatch 'Report sent') "in the visitor''s window the refused report is announced with the reason, and not as sent (got: $first2)"
        $fileLog = [IO.File]::ReadAllText((Join-Path $temp 'install.log'))
        Assert-Check ($fileLog -match 'Report sent, encrypted, to the support operator \(ready\)\.' -and $fileLog -match 'WARNING a report was not accepted.*\(ready\)') 'with logging on, both report lines reach install.log'

        $ReportUrl = ''
        $off = Send-Report 'finished'
        # The two child processes above have their own transport stub; this process's counter still stands at 2.
        Assert-Check (($off -is [bool]) -and $off -and $script:sent.Count -eq 2) 'with reports switched off (an empty string) nothing is sent and nothing is reported missing'
        # 'off' is the same switch, as a word: a child powershell -File drops an empty-string argument, so CI passes the word.
        $ReportUrl = 'off'
        $offWord = Send-Report 'finished'
        Assert-Check (($offWord -is [bool]) -and $offWord -and $script:sent.Count -eq 2) 'with reports switched off (the word off) nothing is sent and nothing is reported missing'
    } finally {
        $script:logging = $false; $script:ReportN = $productionReportN
        Remove-Item function:Invoke-RestMethod, function:Get-Service, function:Get-NetIPAddress, function:Get-CimInstance, function:Get-ConsoleUser -ErrorAction SilentlyContinue
        $root = $savedVars.root; $ReportUrl = $savedVars.ReportUrl
    }

    # ... and the installer acts on it: the final report's result decides the outcome and the exit code.
    $finalReport = [regex]::Match($installerText, '(?m)^\s*\$reportDelivered = Send-Report ''finished''\s*$').Success
    $exitRule = $installerText.Contains('-not $script:agentReady -or -not $reportDelivered) { $exitCode = 1 }')
    Assert-Check ($finalReport -and $exitRule) 'the final report''s result is part of the outcome and of the exit code'
    Assert-Check ($installerText.Contains('NOT DELIVERED: the operator did not receive this PC''s details. PHOTOGRAPH THIS WINDOW')) 'when the final report is refused the visitor is told to photograph the window'
    $summaryAt = $installerText.IndexOf('Write-InstallLog "Hostname: $env:COMPUTERNAME'); $undeliveredAt = $installerText.IndexOf('NOT DELIVERED: the operator did not receive')
    Assert-Check ($summaryAt -ge 0 -and $undeliveredAt -gt $summaryAt) 'the summary with the password and the adopt line is printed before the instruction to photograph it'
    # The idiom itself: Wait-Until returns $false at its deadline, and a caller must be able to see that.
    $script:idProbe = ''
    $found = Wait-Until { $script:idProbe = ''; $script:idProbe -match '\A[0-9]{6,}\z' } 1
    Assert-Check (-not $found) 'Wait-Until reports that a condition never became true'
    $script:hit = 0
    $found = Wait-Until { $script:hit++; $script:hit -ge 2 } 10
    Assert-Check ($found -and $script:hit -ge 2) 'Wait-Until reports success when the condition becomes true'
    # RustDesk's own contract (1.5.5 src/core_main.rs): --password prints "Done!" or an error and exits 0 in both cases.
    $rustBody = [regex]::Match($installerText, '(?s)function Install-RustDesk\(.*?\n\}').Value
    Assert-Check ($rustBody.Contains("-match 'Done!'")) 'the RustDesk password is confirmed by the Done! reply, not by the exit code'
    # sshd_config is written as UTF-8 without BOM. Windows PowerShell 5.1 reads a BOM-less file as the system code page,
    # so a non-ASCII admin group name would be corrupted on every rerun. The installer must use ReadAllText (UTF-8).
    $utf8Path = Join-Path $temp 'sshd_utf8.conf'
    $group = "Администраторы"
    Write-Utf8 $utf8Path ("Match Group $group`r`n    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys`r`n")
    $once = Set-SshdText ([IO.File]::ReadAllText($utf8Path)) $group
    Assert-Check ([regex]::Matches($once, '(?im)^Match Group ').Count -eq 1) 'a UTF-8 sshd_config with a non-ASCII group name is rewritten into one admin block'
    Assert-Check ((Set-SshdText $once $group) -ceq $once) 'the rewrite of a non-ASCII admin block is idempotent'
    $readLine = [regex]::Match($installerText, '(?m)^\s*if \(Test-Path \$sshdConfig\).*sshd_config_default.*$').Value
    if (-not $readLine) { $readLine = [regex]::Match($installerText, '(?m)^.*elseif \(Test-Path \$default\).*$', 'IgnoreCase').Value }
    Assert-Check ($readLine.Contains('[IO.File]::ReadAllText($sshdConfig)') -and $readLine.Contains('[IO.File]::ReadAllText($default)')) 'the installer reads sshd_config as UTF-8 (ReadAllText), never with Get-Content'
    $errors2 = $null; $tokens2 = $null
    [void][Management.Automation.Language.Parser]::ParseFile($installer, [ref]$tokens2, [ref]$errors2)
    Assert-Check ($errors2.Count -eq 0) 'install.ps1 parses after the hardening edits'
    # Run 53059638581: an `auto` rerun on a PC installed from the MSI re-installed the Windows capability over the working
    # sshd, which replaced the service mid-run ("marked for deletion") and failed the lane. A working sshd service must win.
    $script:fakeServicePath = 'C:\Program Files\OpenSSH\sshd.exe'; $script:fakeExeExists = $true
    $script:capabilityCalls = @()
    function Get-CimInstance([string]$ClassName, [string]$Filter, [string]$Namespace) {
        if ($ClassName -eq 'Win32_Service') { return [pscustomobject]@{Name = 'sshd'; PathName = "`"$script:fakeServicePath`" -f sshd_config"} }
        throw "unexpected Get-CimInstance $ClassName"
    }
    function Test-Path { param($Path, [switch]$LiteralPath, $PathType) if ("$Path" -like '*sshd.exe') { return $script:fakeExeExists }; Microsoft.PowerShell.Management\Test-Path @PSBoundParameters }
    function Get-WindowsCapability { param([switch]$Online, [string]$Name) $script:capabilityCalls += $Name; return [pscustomobject]@{Name = $Name; State = 'NotPresent'} }
    function Add-WindowsCapability { param([switch]$Online, [string]$Name) $script:capabilityCalls += "ADD $Name"; throw 'must not be called' }
    $savedWindir = $env:WINDIR; $env:WINDIR = if ($IsWindows) { $env:WINDIR } else { '/w/Windows' }   # Join-Path needs it; unset on Linux
    $expectedDir = Split-Path -Parent $script:fakeServicePath
    $script:inLane = $true   # the installer only calls this inside a lane, where log notes go to the Information stream
    try {
        $kept = @(); $keptError = ''
        try { $kept = @(Install-OpenSSHServer $temp 'auto') } catch { $keptError = $_.Exception.Message }
        Assert-Check (-not $keptError -and $kept.Count -eq 1 -and $kept[0] -ceq $expectedDir -and $script:capabilityCalls.Count -eq 0) "a rerun keeps the sshd the service already runs and touches no capability (result: $($kept -join ' | ') $keptError; capability calls: $($script:capabilityCalls -join ','))"
        $script:fakeExeExists = $false
        try { $null = Install-OpenSSHServer $temp 'auto' } catch { }   # it goes on to download, which this test does not provide
        Assert-Check ($script:capabilityCalls.Count -ge 1) 'with no working sshd service the normal capability/MSI path runs'
    } finally {
        Remove-Item function:Get-CimInstance, function:Test-Path, function:Get-WindowsCapability, function:Add-WindowsCapability -ErrorAction SilentlyContinue
        $env:WINDIR = $savedWindir; $script:inLane = $false
    }
    Assert-Check ($null -ne (Get-Command Get-InstalledOpenSSH -ErrorAction SilentlyContinue)) 'Get-InstalledOpenSSH helper is defined'
    # Run 53059638581: the MSI's own inbound rule for sshd.exe (GUID name, Private profile, any source) left port 22 open
    # to the LAN. The firewall step must close rules that admit traffic to an OpenSSH sshd program and nothing else.
    $installerText = Get-Content $installer -Raw
    $fwBody = [regex]::Match($installerText, '(?s)function Set-FleetFirewall\(.*?\n\}\n').Value
    $fwBodyNoComments = ($fwBody -split "`n" | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
    Assert-Check ($fwBodyNoComments -match "Program" -and $fwBodyNoComments -match "sshd\\\.exe") 'the firewall step looks for rules by the OpenSSH program'
    Assert-Check ($fwBodyNoComments -match "Name -like 'CrowdFleet-\*'") 'the firewall step never disables CrowdFleet''s own rules'
    Assert-Check ($fwBodyNoComments -match "Direction Inbound -Enabled True -Action Allow") 'only enabled inbound allow rules are considered'
    $pattern = [regex]::Match($fwBody, "(?m)^\s*return \`$program -match '(.+)'\s*$").Groups[1].Value
    Assert-Check ($pattern -and 'C:\Program Files\OpenSSH\sshd.exe' -match $pattern -and '%SystemRoot%\system32\OpenSSH\sshd.exe' -match $pattern) 'the program pattern matches both the MSI and the capability sshd path'
    Assert-Check ($pattern -and 'C:\Program Files\OpenSSH\ssh.exe' -notmatch $pattern -and 'C:\Windows\System32\svchost.exe' -notmatch $pattern) 'the program pattern leaves other programs alone'
    # The PC's identity must have ONE source of truth: the tunnel. crowd.conf keeps its own key when it exists, so a
    # lost or re-issued device record used to make the adopt line print a key the PC never uses (no handshake, no error).
    $deviceDir = Join-Path $temp 'identity'; New-Item -ItemType Directory -Path $deviceDir | Out-Null
    $recordA = [ordered]@{v = 1; id = $null; name = 'pc-a'; tunnel_ip = '10.222.0.120'; wg_private_key = ('A' * 43) + '='; wg_public_key = ('B' * 43) + '='; created = [DateTimeOffset]::UtcNow.ToString('o')}
    $bytesA = [Text.Encoding]::UTF8.GetBytes(($recordA | ConvertTo-Json -Compress))
    $savedA = Join-Path $deviceDir 'device.json'
    $recordB = [ordered]@{v = 1; id = $null; name = 'pc-a'; tunnel_ip = '10.222.0.120'; wg_private_key = ('C' * 43) + '='; wg_public_key = ('D' * 43) + '='; created = $recordA.created}
    # An empty saved record is treated as absent, so "run the same command again" recovers with -Name/-Octet.
    [IO.File]::WriteAllBytes($savedA, [byte[]]@())
    $script:wgCalls = @()
    function Get-WireGuardTool { 'wg' }
    function New-LocalDeviceBytes([string]$Name, [int]$Octet, [string]$Wg) { $script:wgCalls += 'new'; return [Text.Encoding]::UTF8.GetBytes(($recordA | ConvertTo-Json -Compress)) }
    try {
        $r = Resolve-Device '' '' 'https://example.invalid' $savedA 'pc-a' 120
        Assert-Check ($script:wgCalls.Count -eq 1 -and $r.Generated) 'an empty saved device record is treated as absent'
    } finally { Remove-Item function:Get-WireGuardTool, function:New-LocalDeviceBytes -ErrorAction SilentlyContinue }
    # The main body keeps the PC's own tunnel key when the record differs, and reports THAT key.
    $installerText = Get-Content $installer -Raw
    $mainBody = $installerText.Substring($installerText.IndexOf('$resolved = Resolve-Device'))
    $mainBody = $mainBody.Substring(0, $mainBody.IndexOf('$sshLane = Start-InstallLane'))
    Assert-Check ($mainBody.Contains("Invoke-Program (Get-WireGuardTool) @('pubkey') $livePrivateKey") -and $mainBody.Contains('Align-DeviceWithTunnel $resolved.Bytes $livePrivateKey $liveKey')) 'the reported public key is derived from the tunnel''s private key and written into the record'
    $iLive = $mainBody.IndexOf('Align-DeviceWithTunnel $resolved.Bytes $livePrivateKey $liveKey'); $iSave = $mainBody.IndexOf('Save-Device $saved $resolved.Bytes'); $iBytes = $mainBody.LastIndexOf('$resolved.Bytes = [Text.Encoding]::UTF8.GetBytes', $iSave)
    Assert-Check ($iLive -ge 0 -and $iBytes -gt $iLive -and $iSave -gt $iBytes) "the record is re-serialised from the aligned device and saved after (order: $iLive < $iBytes < $iSave)"
    Assert-Check ($mainBody.Contains('Write-InstallLog $script:identityNote') -and $mainBody.IndexOf('Write-InstallLog $script:identityNote') -gt $mainBody.IndexOf('$script:logging = $true')) 'the kept-key note is logged where it reaches install.log and the report'
    $confText = "[Interface]`r`nPrivateKey = $('A' * 43)=`r`nAddress = 10.222.0.121/32`r`n`r`n[Peer]`r`nPublicKey = $('B' * 43)=`r`nEndpoint = hub.example.com:51820`r`nAllowedIPs = 10.222.0.1/32`r`nPersistentKeepalive = 25`r`n"
    $confPath = Join-Path $deviceDir 'crowd.conf'; [IO.File]::WriteAllText($confPath, $confText)
    $existing = Get-Content $confPath -Raw
    $cfg = [pscustomobject]@{hub_public_key = ('B' * 43) + '='; hub_endpoint = 'hub.example.com:51820'; hub_tunnel_ip = '10.222.0.1'}
    $dev = [pscustomobject]$recordB   # the record says key C, the conf says key A
    $tunnelText = Get-CrowdConf $cfg $dev $existing
    $keyA = ('A' * 43) + '='
    Assert-Check ($tunnelText.Contains("PrivateKey = $keyA") -and $tunnelText.Contains('Address = 10.222.0.121/32') -and -not $tunnelText.Contains($recordB.wg_private_key)) 'Get-CrowdConf keeps the tunnel''s own key and address (existing behaviour, the reason the record must follow)'
    # The agent re-applies the firewall hourly on every PC, so it must close the same OpenSSH rules the installer does.
    # (It carried an older copy that only disabled the rule named OpenSSH-Server-In-TCP.)
    $agentFirewall = [regex]::Match((Get-Content $agent -Raw), '(?ms)^function Set-FleetFirewall\(.*?\n\}').Value; $installerFirewall = [regex]::Match((Get-Content $installer -Raw), '(?ms)^function Set-FleetFirewall\(.*?\n\}').Value
    Assert-Check ($agentFirewall -ceq $installerFirewall -and $agentFirewall.Contains('OpenSSH\\sshd')) 'the agent closes the OpenSSH firewall gap exactly as the installer does (same function)'
    # The agent's self-update swap. Windows PowerShell 5.1 turns $null into an empty backup path and the call throws
    # ("The path is not of a legal form"; measured on a real PC), so no agent update could ever be applied.
    $agentText = Get-Content $agent -Raw
    Assert-Check (-not [regex]::IsMatch($agentText, 'IO\.File\]::Replace\([^\r\n]*,\s*\$null\)')) 'the agent''s self-update never passes $null as the backup path'
    Assert-Check ($agentText.Contains('[IO.File]::Replace($temp, $PSCommandPath, [NullString]::Value)')) 'the agent''s self-update uses a real null for the backup path'
    # ... and the behaviour, with real files, wherever the suite runs
    $swapDir = Join-Path $temp 'agent-swap'; New-Item -ItemType Directory -Path $swapDir | Out-Null
    $liveFile = Join-Path $swapDir 'agent.ps1'; $tempFile = Join-Path $swapDir 'agent.update.ps1'
    Write-Utf8 $liveFile 'old agent'; Write-Utf8 $tempFile 'new agent'
    $swapOk = $false; $swapError = ''
    try { [IO.File]::Replace($tempFile, $liveFile, [NullString]::Value); $swapOk = ([IO.File]::ReadAllText($liveFile) -ceq 'new agent') } catch { $swapError = $_.Exception.Message }
    Assert-Check ($swapOk) "the self-update swap replaces the file with the new agent ($swapError)"
    Assert-Check (-not (Test-Path $tempFile)) 'the self-update swap consumes the temporary file'
    # Rehearsed on Windows (2022 and 2025): with the swap alone, the updated agent inherited its permissions from the
    # folder (AreAccessRulesProtected = False). The replacement's permissions become the agent's, so the temporary
    # file must be protected while it is still empty, before the signed bytes are written into it.
    $updateStep = [regex]::Match($agentText, '(?s)Invoke-AgentStep ''5 signed agent update'' \{.*?\n\}\n').Value
    $iProtect = $updateStep.IndexOf('Protect-FleetPath $temp')
    $iWrite = $updateStep.IndexOf('[IO.File]::WriteAllBytes($temp, $bytes)')
    $iSwap = $updateStep.IndexOf('[IO.File]::Replace($temp, $PSCommandPath, [NullString]::Value)')
    $iEmpty = $updateStep.IndexOf("Write-Utf8 `$temp ''")
    Assert-Check ($updateStep -and $iEmpty -ge 0 -and $iProtect -gt $iEmpty -and $iWrite -gt $iProtect -and $iSwap -gt $iWrite) "the self-update protects the temporary file before the signed bytes go in, then swaps it in (order: empty=$iEmpty protect=$iProtect write=$iWrite swap=$iSwap)"
    Assert-Check (-not [regex]::IsMatch($updateStep, 'IO\.File\]::WriteAllBytes\(\$temp, \$bytes\)\s*\r?\n[^\r\n]*\r?\n?[^\r\n]*Protect-FleetPath \$temp')) 'the signed bytes are never written into the temporary file before it is protected'


    Assert-Check ($dev.wg_public_key -cne $recordA.wg_public_key) 'before alignment the record and the tunnel disagree (the setup of the bug)'

    # A device record the hub issued can carry rustdesk_password (cf-device new --rustdesk-password). Aligning the record
    # with the tunnel must change only the key fields and keep every other field, or the PC silently switches to a random
    # remote password on its first rerun. The installer's own alignment code is run here against such a record.
    $issued = [ordered]@{v = 1; id = 'issued-1'; name = 'pc-issued'; tunnel_ip = '10.222.0.118'; wg_private_key = ('C' * 43) + '='; wg_public_key = ('D' * 43) + '='; created = '2026-12-01T00:00:00.0000000+00:00'; rustdesk_password = 'HubChosen-Pass-1'}
    $issuedPath = Join-Path $deviceDir 'issued.json'
    # Save-Device protects the file with Windows ACLs; on Linux there is no Get-Acl, so stand in a no-op protector for
    # this one call (the real one runs in every Windows job).
    $realProtect2 = ${function:Protect-FleetPath}
    if (-not $IsWindows) { ${function:Protect-FleetPath} = { param([string]$Path, [switch]$UsersRead) } }
    try { Save-Device $issuedPath ([Text.Encoding]::UTF8.GetBytes(($issued | ConvertTo-Json -Compress))) }
    finally { ${function:Protect-FleetPath} = $realProtect2 }
    $align = [regex]::Match($installerText, '(?s)(?m)^    \$livePrivateKey = \[regex\]::Match.*?(?=^    New-Item -ItemType Directory -Path \$root -Force)').Value
    Assert-Check ([bool]$align) 'the identity alignment block was found in the installer'
    $livePub = ('L' * 43) + '='   # a well-formed key: 43 base64 characters and '=' (the record validator checks the shape)
    foreach ($confKey in (('A' * 43) + '='), $issued.wg_private_key) {
        $conf = "[Interface]`r`nPrivateKey = $confKey`r`nAddress = 10.222.0.118/32`r`n`r`n[Peer]`r`nPublicKey = $('B' * 43)=`r`nEndpoint = hub.example.com:51820`r`nAllowedIPs = 10.222.0.1/32`r`nPersistentKeepalive = 25`r`n"
        $resolved = Resolve-Device '' '' 'https://example.invalid' $issuedPath '' 0
        $device = $resolved.Device; $existing = $conf; $config = $cfg; $script:identityNote = ''; $script:alignError = ''
        $script:pubAnswer = if ($confKey -ceq $issued.wg_private_key) { $issued.wg_public_key } else { $livePub }
        $script:pubSeen = ''
        $ogPub = ${function:Invoke-Program}; ${function:Invoke-Program} = { param([string]$Exe, [string[]]$Arguments, [string]$Text) $script:pubSeen = "$Arguments|$Text"; $script:pubAnswer }
        $ogTool = ${function:Get-WireGuardTool}; ${function:Get-WireGuardTool} = { 'wg-stub' }
        $aligned = $null
        try { Invoke-Expression $align; $aligned = ConvertFrom-DeviceBytes $resolved.Bytes }
        catch { $script:alignError = $_.Exception.Message }
        finally { ${function:Invoke-Program} = $ogPub; ${function:Get-WireGuardTool} = $ogTool }
        $caseName = if ($confKey -ceq $issued.wg_private_key) { 'record matches the tunnel' } else { 'record differs from the tunnel' }
        Assert-Check ($aligned -and $script:pubSeen -ceq "pubkey|$confKey" -and $aligned.wg_private_key -ceq $confKey -and $aligned.wg_public_key -ceq $script:pubAnswer) "alignment, ${caseName}: the saved record carries the tunnel's key ($($script:alignError))"
        Assert-Check ($aligned -and $aligned.rustdesk_password -ceq 'HubChosen-Pass-1') "alignment, ${caseName}: the hub-issued rustdesk_password survives (got: $($aligned.rustdesk_password))"
        Assert-Check ($aligned -and $aligned.id -ceq 'issued-1' -and $aligned.name -ceq 'pc-issued' -and $aligned.tunnel_ip -ceq '10.222.0.118' -and $aligned.created -ceq $issued.created) "alignment, ${caseName}: id, name, address and creation time are unchanged ($($aligned.id) $($aligned.name) $($aligned.tunnel_ip))"
    }

    # A slow or hung RustDesk/AnyDesk used to hold back the self-repair agent and every report. The agent and the first
    # report must not depend on them.
    $installerText = Get-Content $installer -Raw
    $tail = $installerText.Substring($installerText.IndexOf('$remoteLanes = @()'))
    $iAgent = $tail.IndexOf("Invoke-InstallStep 'Self-repair agent'"); $iRemoteWait = $tail.IndexOf('foreach ($lane in $remoteLanes) { Complete-InstallLane $lane }')
    $iFirstReport = $tail.IndexOf("Send-Report 'ready, Docker still installing'"); $iReadyReport = $tail.IndexOf("Send-Report 'ready'")
    $iFirstReport = if ($iReadyReport -ge 0 -and $iFirstReport -ge 0) { [Math]::Min($iReadyReport, $iFirstReport) } else { [Math]::Max($iReadyReport, $iFirstReport) }
    Assert-Check ($iAgent -ge 0 -and $iRemoteWait -gt $iAgent) "the agent is registered before the installer waits for RustDesk and AnyDesk (agent $iAgent, wait $iRemoteWait)"
    Assert-Check ($iRemoteWait -ge 0 -and $iFirstReport -gt $iRemoteWait) "the remote-desktop lanes are still waited for, before the first report (wait $iRemoteWait, report $iFirstReport)"
    Assert-Check ([regex]::Matches($tail, 'foreach \(\$lane in \$remoteLanes\) \{ Complete-InstallLane \$lane \}').Count -eq 1) 'the remote-desktop lanes are completed exactly once'
    Assert-Check ($tail.Contains("} else { Send-Report 'ready' }")) 'a first report is sent even when Docker is skipped'
    # The tunnel never comes back by itself after a boot without network (proven on Windows), so the startup retries
    # must outlive a slow Wi-Fi join.
    Assert-Check ($installerText.Contains('-RepetitionDuration (New-TimeSpan -Hours 2)')) 'the agent startup retries run for two hours'
    Assert-Check (-not $installerText.Contains('-RepetitionDuration (New-TimeSpan -Minutes 30)')) 'the 30-minute startup window is gone'
    # The report now carries the tunnel state, and those fields must never be able to stop the report.
    $reportBody = [regex]::Match($installerText, '(?s)function Send-Report\(.*?\n\}\n').Value
    Assert-Check ($reportBody.Contains('tunnel = ') -and $reportBody.Contains('tunnel_handshakes = ')) 'the report describes the tunnel'
    # ... and so must every other diagnostic field (sshd, windows, lan_ips, the tunnel). The behaviour is proven by
    # client/tests/report-51.ps1, which passes on a system where those cmdlets do not exist at all. Here: the
    # structural guarantee. Every cmdlet the report builder calls sits inside the best-effort probe, never bare.
    $builderStart = $reportBody.IndexOf('$report = [ordered]@{')
    $builder = $reportBody.Substring($builderStart, $reportBody.IndexOf('adopt = ') - $builderStart)
    $builderCode = ($builder -split "`n" | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
    $calls = [regex]::Matches($builderCode, '(?<![\w:&{.])((?:Get|Invoke)-[A-Za-z]+)\b')
    $bare = @($calls | Where-Object { $builderCode.LastIndexOf('& $probe {', $_.Index) -lt 0 -or $builderCode.IndexOf('}', $_.Index) -lt $builderCode.LastIndexOf('& $probe {', $_.Index) } | ForEach-Object { $_.Groups[1].Value })
    Assert-Check ($calls.Count -ge 5 -and $bare.Count -eq 0) "every cmdlet the report builder calls is inside the best-effort probe ($($calls.Count) calls, bare: $(($bare -join ', ')))"
    foreach ($field in 'sshd = ', 'windows = ', 'lan_ips = ', 'tunnel = ', 'tunnel_handshakes = ') {
        $line = ($reportBody -split "`n" | Where-Object { $_.Contains($field) } | Select-Object -First 1)
        Assert-Check ($line -match '& \$probe \{') "report field '$($field.Trim())' is best-effort"
    }
    $script:sent = @()
    function Invoke-RestMethod([string]$Uri, [string]$Method, $Body, [string]$ContentType, [int]$TimeoutSec) { $script:sent += $Body }
    # Only the tunnel service is missing here; sshd resolves, as on a PC where the tunnel failed.
    function Get-Service { param($Name, $ErrorAction) if ($Name -eq 'sshd') { return [pscustomobject]@{Name = 'sshd'; Status = 'Running'} } else { throw "Cannot find any service with service name '$Name'." } }
    function Get-NetIPAddress { param($AddressFamily, $ErrorAction) }
    function Get-CimInstance([string]$ClassName, [string]$Filter) { if ($ClassName -eq 'Win32_OperatingSystem') { return [pscustomobject]@{Caption = 'Test OS'} }; return $null }
    function Get-ConsoleUser { 'TEST\user' }
    $savedVars = @{root = $root; ReportUrl = $ReportUrl; Base = $Base}
    $root = $temp; $ReportUrl = 'https://report.example.invalid'
    $script:logging = $false; $script:failedSteps = @(); $script:laneState = @{}
    $device = [pscustomobject]@{name = 'pc-a'; tunnel_ip = '10.222.0.120'; wg_public_key = ('B' * 43) + '='}
    $password = 'x'
    # Seal to the suite's test key, not to the production inbox key, so this test can open what it sent.
    $productionReportN = $script:ReportN; $script:ReportN = $testKey.n
    $script:mainLog = @(); $ogLog2 = ${function:Write-InstallLog}; ${function:Write-InstallLog} = { param([string]$Message) $script:mainLog += $Message }
    try {
        Send-Report 'ready'
        Assert-Check ($script:sent.Count -eq 1) "a report is still sent when the tunnel service is missing (log: $($script:mainLog -join ' | '))"
        $sealed = $script:sent[0] | ConvertFrom-Json
        Assert-Check ($sealed.v -eq 1 -and $sealed.key -and $sealed.iv -and $sealed.data -and $sealed.mac -and -not ($script:sent[0] -match 'pc-a')) 'the sent report is sealed (all five parts present, the PC name not readable)'
        $env:INBOX_PEM = $keyFile
        $opened = $script:sent[0] | python3 (Join-Path $repo 'hub/cf-inbox') --decrypt-stdin | ConvertFrom-Json
        Assert-Check ($opened.stage -ceq 'ready' -and $opened.tunnel -ceq 'Missing' -and $opened.tunnel_handshakes -ceq 'unknown' -and $opened.name -ceq 'pc-a') "the report carries the tunnel state ($($opened.tunnel) / $($opened.tunnel_handshakes)) and the PC identity"
        Assert-Check ($opened.PSObject.Properties.Name -contains 'adopt' -and $opened.adopt -match 'cf-device adopt pc-a') 'the report still carries the adopt line'
    } finally {
        ${function:Write-InstallLog} = $ogLog2; $script:ReportN = $productionReportN
        Remove-Item function:Invoke-RestMethod, function:Get-Service, function:Get-NetIPAddress, function:Get-CimInstance, function:Get-ConsoleUser -ErrorAction SilentlyContinue
        $root = $savedVars.root; $ReportUrl = $savedVars.ReportUrl
    }
    # The tunnel is the operator's only way in. A service that started and then exited used to be reported as success.
    $iStartAll = 0; $startLine = 'if ((Get-Service $service).Status -eq ''Running'') { Restart-Service $service } else { Start-Service $service }'
    Assert-Check ($installerText.Contains($startLine)) 'the tunnel lane starts the tunnel service (anchor found)'
    $afterStart = $installerText.Substring($installerText.IndexOf($startLine) + $startLine.Length)
    $laneEnd = $afterStart.IndexOf("`n    }`n")
    $afterStart = $afterStart.Substring(0, $laneEnd)
    Assert-Check ($afterStart.Contains("if (`$tunnelState.Status -ne 'Running') { throw")) 'the tunnel lane fails when the service is not running a moment after it starts'
    Assert-Check ($afterStart -match 'Start-Sleep -Seconds [1-9]') 'the tunnel lane waits before that check, like the sshd check'
    # Nothing in the installer may wait forever. Every process it starts is waited on with a deadline; on a timeout
    # exactly that process tree is stopped and the caller's own failure handling runs.
    $installerText = Get-Content $installer -Raw
    Assert-Check (-not [regex]::IsMatch($installerText, '(?m)^\s*[^#\n]*Start-Process[^\n]*\s-Wait\b')) 'no process is started with an unbounded -Wait'
    foreach ($banned in 'Add-WindowsCapability -Online', 'Enable-WindowsOptionalFeature -Online', 'Invoke-Native winget.exe', 'Invoke-Native wsl.exe') {
        Assert-Check (-not $installerText.Contains($banned)) "no unbounded system call: $banned"
    }
    # Every Start-Process that is not fire-and-forget is followed by the bounded wait (through the helper or Invoke-Program).
    $startLines = @(($installerText -split "`n") | Where-Object { $_ -match '^\s*[^#]*\SStart-Process\b' -and $_ -notmatch 'function Start-CrowdProcess' })
    $unwaited = @($startLines | Where-Object { $_ -notmatch 'Wait-CrowdProcess|Start-Process @options|-Verb RunAs|--silent-install|function ' })
    Assert-Check ($unwaited.Count -eq 0) "every process start is followed by a bounded wait ($($unwaited -join ' || '))"
    # The behaviour, with real processes: a short one passes, a long one is stopped with its child, and a bystander survives.
    $sleepCmd = if ($IsWindows) { 'Start-Sleep' } else { 'sleep' }
    $quick = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList '-NoProfile -Command "exit 0"' -PassThru
    $quickOk = $true; try { Wait-CrowdProcess $quick 30 'quick test process' } catch { $quickOk = $false }
    Assert-Check ($quickOk -and $quick.HasExited) 'a process that ends in time is waited for and passes'
    $returnsNothing = @(Wait-CrowdProcess $quick 30 'quick test process')
    Assert-Check ($returnsNothing.Count -eq 0) 'the wait helper returns nothing, so it cannot leak into a caller''s output'
    $bystander = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList '-NoProfile -Command "Start-Sleep -Seconds 60"' -PassThru
    $slow = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList '-NoProfile -Command "Start-Sleep -Seconds 60"' -PassThru
    $watch = [Diagnostics.Stopwatch]::StartNew(); $threw = ''
    try { Wait-CrowdProcess $slow 2 'slow test process' | Out-Null } catch { $threw = $_.Exception.Message }
    $took = $watch.Elapsed.TotalSeconds
    Start-Sleep -Seconds 1
    Assert-Check ($threw -match 'did not finish within 2 seconds and was stopped') "a process that outlives its deadline is stopped and reported ($threw)"
    Assert-Check ($took -lt 15 -and $slow.HasExited) "the stalled process is gone shortly after the deadline ($([int]$took)s, exited=$($slow.HasExited))"
    Assert-Check (-not $bystander.HasExited) 'a process that was not started by that call is left alone'
    Stop-CrowdProcessTree $bystander
    Assert-Check ($bystander.HasExited) 'Stop-CrowdProcessTree stops the one process it is given'
    # A child is stopped with its parent. The parent script starts a child, writes its pid, then both sleep.
    if ($IsWindows) {
        $shellPath = (Get-Process -Id $PID).Path
        $pidFile = Join-Path $temp 'child.pid'
        $template = 'Start-Process -FilePath "{0}" -ArgumentList ''-NoProfile -Command "Start-Sleep -Seconds 60"'' -PassThru | ForEach-Object {{ [IO.File]::WriteAllText("{1}", [string]$_.Id) }}'
        $childLine = $template -f $shellPath, $pidFile
        $parentScript = Join-Path $temp 'parent.ps1'
        Write-Utf8 $parentScript ($childLine + "`r`nStart-Sleep -Seconds 60`r`n")
        $parent = Start-Process -FilePath $shellPath -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $parentScript) -PassThru
        $childId = 0
        [void](Wait-Until { if (Test-Path $pidFile) { $childId = [int]((Get-Content $pidFile -Raw).Trim()); $true } else { $false } } 20)
        $childAliveBefore = [bool](Get-Process -Id $childId -ErrorAction SilentlyContinue)
        $threw = ''
        try { Wait-CrowdProcess $parent 2 'parent test process' | Out-Null } catch { $threw = $_.Exception.Message }
        Start-Sleep -Seconds 1
        $childAliveAfter = [bool](Get-Process -Id $childId -ErrorAction SilentlyContinue)
        Assert-Check ($childAliveBefore -and $threw -and $parent.HasExited -and -not $childAliveAfter) "the child a stalled process spawned is stopped with it (child alive before=$childAliveBefore after=$childAliveAfter)"
    }
    Assert-Check ($installerText.Contains("Wait-CrowdProcess `$dism 480") -and $installerText.Contains("Wait-CrowdProcess `$process 600") -and $installerText.Contains("Wait-CrowdProcess `$process 2400") -and $installerText.Contains("Wait-CrowdProcessTree `$process 900")) 'the capability install, winget, the installers and Windows Installer each have a deadline'
    Assert-Check ($installerText.Contains("} catch { Write-InstallLog 'WireGuard winget installation failed; using the signed pinned MSI.' }")) 'a failed or stopped winget still falls back to the signed MSI'
    # Windows PowerShell 5.1 loses a process's exit code unless its handle is read as the next statement after the
    # start, in the launching function (measured on a runner: in a helper, or after the process has exited, the code
    # comes back empty). Every waited launch must follow that rule, and a code that cannot be read is an explicit failure.
    $lines = $installerText -split "`n"
    $launchIndexes = @(for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '\SStart-Process\b' -and $lines[$i] -notmatch '^\s*#' -and $lines[$i] -notmatch 'function |-Verb RunAs|--silent-install' ) { $i } })
    $unhandled = @()
    foreach ($i in $launchIndexes) {
        $line = $lines[$i]
        if ($line -match "Start-Process .*-PassThru\) ") { continue }   # inline in the wsl.exe calls: exit code not used
        $next = if ($i + 1 -lt $lines.Count) { $lines[$i + 1] } else { '' }
        $commentOrBlank = $next -match '^\s*(#.*)?$'
        $j = $i + 1
        while ($commentOrBlank -and $j + 1 -lt $lines.Count -and $lines[$j] -match '^\s*(#.*)?$') { $j++; $commentOrBlank = $true }
        $nextCode = $lines[$j]
        if ($nextCode -notmatch '^\s*\$null = \$\w+\.Handle\s*$') { $unhandled += "line $($i + 1): $($line.Trim())" }
    }
    Assert-Check ($unhandled.Count -eq 0) "every waited process has its handle read as the next statement ($($unhandled -join ' | '))"
    Assert-Check (-not [regex]::IsMatch($installerText, '(?m)^\s*[^#\n]*try \{ \$null = \$\w+\.Handle \} catch')) 'the handle read is never wrapped in try/catch (a swallowed failure there loses the exit code)'
    Assert-Check (-not $installerText.Contains('Start-CrowdProcess(')) 'the unused helper that piped the wait to Out-Null is gone'
    $ipBody = [regex]::Match($installerText, '(?s)function Invoke-Program\(.*?\n\}\n').Value
    Assert-Check (-not [regex]::IsMatch($ipBody, 'Wait-CrowdProcess [^\n]*\| Out-Null')) 'Invoke-Program does not pipe the wait into Out-Null'
    foreach ($helper in 'Wait-CrowdProcess', 'Wait-CrowdProcessTree', 'Stop-CrowdProcessTree', 'Get-CrowdChildIds') {
        $helperBody = [regex]::Match($installerText, '(?s)function ' + $helper + '\(.*?\n\}\n').Value
        Assert-Check (-not [regex]::IsMatch($helperBody, '(?m)^\s*return \$true\s*$') -and $helperBody) "$helper returns no value that a caller could leak"
    }
    # The rule for the program runner, from what was measured on Windows PowerShell 5.1:
    #  - "&" adds a BOM or CR to stdin and leaves $LASTEXITCODE unset for GUI programs;
    #  - a .NET stdin pipe always begins with a UTF-8 BOM (efbbbf), which wg pubkey rejects;
    #  - Start-Process -PassThru + WaitForExit(ms) loses the exit code of a program that ends before the next
    #    statement runs, about once in 30 fast exits.
    # Only Start-Process with input and output FILES and -Wait gets the bytes and the code right. -Wait can run
    # forever for a program that leaves a child behind, so it runs in a background runspace with a deadline.
    $ipCode = ($ipBody -split "`n" | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
    Assert-Check ($ipCode.Contains('Wait = $true; PassThru = $true') -and $ipCode.Contains('RedirectStandardOutput = $out') -and $ipCode.Contains('RedirectStandardInput = Join-Path')) 'the program runner uses Start-Process with input and output files and -Wait (exact bytes, exact exit code)'
    Assert-Check ($ipCode.Contains('[IO.File]::WriteAllBytes($options.RedirectStandardInput, [Text.Encoding]::ASCII.GetBytes($Text + "`n"))')) 'the text passed to the program is written as ASCII with a line feed and nothing else'
    Assert-Check (-not [regex]::IsMatch($ipCode, '\.StandardInput\b|Diagnostics\.ProcessStartInfo|OpenStandardInput|WriteLine\(')) 'the program runner never feeds a program through a .NET stdin pipe (it starts with a BOM)'
    Assert-Check (-not [regex]::IsMatch($ipCode, '(?m)^\s*[^#\n]*\$process = Start-Process')) 'Start-Process -Wait is not called directly in the installer''s own thread (it could never return)'
    Assert-Check ($ipCode.Contains('[void]$shell.AddScript(') -and $ipCode.Contains('$async.AsyncWaitHandle.WaitOne(120000)') -and $ipCode.Contains('if ($shell) { try { $shell.Stop() } catch { }; $shell.Dispose() }')) 'the program runs in a background runspace with a 120-second deadline, which is stopped in every case'
    Assert-Check ($ipCode.Contains('$started.ContainsKey(''Id'')') -and $ipCode.Contains('Stop-CrowdProcessTree $live') -and $ipCode.Contains('did not finish within 120 seconds and was stopped')) 'on a timeout the program that was started is stopped and the step fails'
    Assert-Check ($ipCode.Contains('-or $null -eq $started.Code) {') -and $ipCode.Contains('its exit code could not be read') -and $ipCode.Contains('throw (New-Object CrowdFleetExitCodeUnreadableException')) 'an exit code that cannot be read is reported as such (its own exception type), never as a silent pass or an empty "exit )"'
    Assert-Check ($ipCode.Contains('$shell.Streams.Error') -and $ipCode.Contains('could not run:')) 'a program that cannot be started is reported with the system''s reason, not as an empty result'
    # The behaviour of the retry helper, with real errors, under the installer's own ErrorActionPreference:
    # it repeats a call only when the program's exit code could not be read, never for a real failure.
    $savedPreference = $ErrorActionPreference; $ErrorActionPreference = 'Stop'
    try {
        $script:calls = 0
        $once = Invoke-ProgramOnceMore { $script:calls++; 'first' }
        Assert-Check ($once -ceq 'first' -and $script:calls -eq 1) 'a call that succeeds is not repeated'
        $script:calls = 0
        $retried = Invoke-ProgramOnceMore { $script:calls++; if ($script:calls -eq 1) { throw (New-Object CrowdFleetExitCodeUnreadableException 'unreadable') } else { 'second' } }
        Assert-Check ($retried -ceq 'second' -and $script:calls -eq 2) 'a call whose exit code could not be read is tried once more'
        $script:calls = 0
        $real = ''
        try { $null = Invoke-ProgramOnceMore { $script:calls++; throw 'External command x failed (exit 1).' } } catch { $real = $_.Exception.Message }
        Assert-Check ($real -match 'exit 1' -and $script:calls -eq 1) 'a real failure propagates at once and is not repeated'
        $script:calls = 0
        $twice = ''
        try { $null = Invoke-ProgramOnceMore { $script:calls++; throw (New-Object CrowdFleetExitCodeUnreadableException 'unreadable') } } catch { $twice = $_.Exception.Message }
        Assert-Check ($twice -match 'unreadable' -and $script:calls -eq 2) 'a code that cannot be read twice is still a failure'
        $other = ''
        try { $null = Invoke-ProgramOnceMore { throw (New-Object ArgumentException 'something else') } } catch { $other = $_.Exception.GetType().Name }
        Assert-Check ($other -match 'ArgumentException') 'any other exception propagates unchanged'
        # the real one, wrapped the way PowerShell wraps it when it crosses a function boundary
        $script:calls = 0
        $wrapped = Invoke-ProgramOnceMore { $script:calls++; if ($script:calls -eq 1) { try { throw (New-Object CrowdFleetExitCodeUnreadableException 'x') } catch { throw } } else { 'after-wrap' } }
        Assert-Check ($wrapped -ceq 'after-wrap' -and $script:calls -eq 2) 'the type is recognised through PowerShell''s wrapper exceptions'
    } finally { $ErrorActionPreference = $savedPreference }
    foreach ($site in @("Invoke-ProgramOnceMore { Invoke-Program `$Wg @('pubkey') `$privateKey }", "Invoke-ProgramOnceMore { Invoke-Program (Get-WireGuardTool) @('pubkey') `$livePrivateKey }")) {
        Assert-Check ($installerText.Contains($site)) "a pubkey call is repeated once when its exit code cannot be read ($($site.Substring(0, 48))...)"
    }
    Assert-Check (([regex]::Matches($installerText, 'Invoke-ProgramOnceMore \{').Count) -eq 2) 'only the two harmless pubkey calls repeat (a service install must never be repeated blindly)'
    Assert-Check ($installerText.Contains('throw (New-Object CrowdFleetExitCodeUnreadableException') -and $installerText.Contains('-isnot [CrowdFleetExitCodeUnreadableException]')) 'the unreadable exit code is its own exception type, and only that type is retried'

    if ($IsWindows) {
        $psExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $seen = @{}
        foreach ($n in 1, 0, 3010, 3) {
            $msg = ''
            try { $null = Invoke-Program $psExe @('-NoProfile', '-Command', "exit $n"); $msg = 'returned' } catch { $msg = $_.Exception.Message }
            $seen[$n] = $msg
        }
        Assert-Check ($seen[0] -ceq 'returned') "Invoke-Program: exit 0 returns (got: $($seen[0]))"
        foreach ($n in 1, 3, 3010) { Assert-Check ($seen[$n] -match "\(exit $n\)\.$") "Invoke-Program: exit $n is reported as exit $n (got: $($seen[$n]))" }
        $msg = ''
        try { $null = Invoke-Program $psExe @('-NoProfile', '-Command', 'Write-Output ("[" + [Console]::In.ReadLine() + "]")') 'two words'; $msg = 'returned' } catch { $msg = $_.Exception.Message }
        Assert-Check ($msg -ceq 'returned') "Invoke-Program with stdin text still works (got: $msg)"
    }
    Assert-Check ([regex]::IsMatch($installerText, "(?s)Wait-CrowdProcess \`$dism 480.*?using the signed MSI")) 'a failed or stopped capability install still falls back to the signed MSI'
    # Signatures are computed over exact bytes. A checkout that converts line endings (git's autocrlf on Windows)
    # would make every PC reject the signed files. The signed artifacts are therefore pinned to LF, and no signed
    # file may contain a CR.
    $attributes = Join-Path $repo '.gitattributes'
    $attrText = if (Test-Path $attributes) { [IO.File]::ReadAllText($attributes) } else { '' }
    foreach ($signed in 'client/agent.ps1', 'client/config.json') {
        Assert-Check ($attrText -match ('(?m)^\s*' + [regex]::Escape($signed) + '\s+text eol=lf\s*$')) "$signed is pinned to LF line endings in .gitattributes"
    }
    Assert-Check ($attrText -match '(?m)^\s*install\.ps1\s+text eol=lf\s*$') 'install.ps1 is pinned to LF line endings in .gitattributes'
    Assert-Check ($attrText -match '(?m)^\s*\*\.ps1\s+text eol=lf\s*$' -and $attrText -match '(?m)^\s*\*\.sig\s+|(?m)^\s*client/[a-z]+\.sig\s+text eol=lf\s*$') 'scripts and signatures are pinned to LF line endings in .gitattributes'
    foreach ($signed in 'client/agent.ps1', 'client/config.json', 'install.ps1') {
        $bytes = [IO.File]::ReadAllBytes((Join-Path $repo $signed))
        $cr = @($bytes | Where-Object { $_ -eq 13 }).Count
        Assert-Check ($cr -eq 0) "$signed contains no carriage return ($cr found): a CR added by an editor or a checkout would break its signature or its pasted form"
    }
    # The committed signature verifies against the bytes in the working tree (the same check CI's signatures job runs).
    $sigB64 = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes((Join-Path $repo 'client/agent.sig'))).Trim()
    Assert-Check (Assert-CrowdSignature ([IO.File]::ReadAllBytes((Join-Path $repo 'client/agent.ps1'))) $sigB64 $public.e $public.n) 'the committed agent signature verifies against the working-tree agent bytes'
    $page = Get-Content (Join-Path $repo 'index.html') -Raw
    Assert-Check ($page.Contains("'$Base/install.ps1'") -and $page.Contains('[scriptblock]::Create(') -and $page.Contains('-bor 3072')) 'setup page builds the pasted command for the default Base'
    # The page must not promise that nothing needs copying without saying what to do when the report is not
    # delivered: the passwords then exist only on the PC's screen.
    Assert-Check (-not [regex]::IsMatch($page, '(?s)Nothing needs to be copied by hand\.(?!.{0,400}NOT DELIVERED)')) 'the setup page does not promise that nothing needs copying without the NOT DELIVERED instruction nearby'
    Assert-Check ($page.Contains('<b>NOT DELIVERED</b>') -and $page.Contains('photograph the window') -and $page.Contains('<kbd>Hostname</kbd>')) 'the setup page tells the visitor to photograph the window when the report is not delivered'
    Write-Output "ALL $checks CHECKS PASSED"
} catch {
    Write-Error $_ -ErrorAction Continue
    exit 1
} finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
