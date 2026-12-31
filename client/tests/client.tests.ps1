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
    $page = Get-Content (Join-Path $repo 'index.html') -Raw
    Assert-Check ($page.Contains("'$Base/install.ps1'") -and $page.Contains('[scriptblock]::Create(') -and $page.Contains('-bor 3072')) 'setup page builds the pasted command for the default Base'
    Write-Output "ALL $checks CHECKS PASSED"
} catch {
    Write-Error $_ -ErrorAction Continue
    exit 1
} finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
