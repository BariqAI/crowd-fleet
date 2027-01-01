# The encrypted install report on Windows PowerShell 5.1, end to end, with no production involvement.
# The installer's own Send-Report posts to a local HTTPS receiver on the runner, sealed to a throwaway key; the
# received body is then opened with the operator's reader. Exits non-zero on any failed assertion.
param([string]$Base = $env:BASE)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\install.ps1')
$script:failed = @(); $script:checks = 0
function Check([bool]$Ok, [string]$Name) { if ($Ok) { $script:checks++; "PASS $Name" } else { $script:failed += $Name; "FAIL $Name" } }
# OpenSSL writes its key-generation progress to stderr, which ErrorActionPreference = 'Stop' turns into a terminating
# error. Each call runs with stderr discarded and its exit code checked instead.
function Invoke-OpenSsl([string[]]$OpenSslArgs) {
    $ErrorActionPreference = 'Continue'
    $out = & openssl @OpenSslArgs 2>$null
    if ($LASTEXITCODE -ne 0) { throw "openssl $($OpenSslArgs[0]) failed (exit $LASTEXITCODE)" }
    return $out
}
"PowerShell $($PSVersionTable.PSVersion)"

$work = Join-Path $env:TEMP ('report-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$port = 8477; $url = "https://127.0.0.1:$port/"
$listener = $null
try {
    # --- a throwaway RSA key: the report is sealed to it, and the operator's reader opens it with it.
    $keyPem = Join-Path $work 'inbox.pem'
    $null = Invoke-OpenSsl @('genrsa', '-out', $keyPem, '2048')
    $modulus = ([string](Invoke-OpenSsl @('rsa', '-in', $keyPem, '-modulus', '-noout'))).Split('=')[1].Trim()
    [byte[]]$bytes = for ($i = 0; $i -lt $modulus.Length; $i += 2) { [Convert]::ToByte($modulus.Substring($i, 2), 16) }
    $script:ReportN = [Convert]::ToBase64String($bytes)

    # --- a self-signed certificate for 127.0.0.1, bound to the port for this user, and an HTTPS listener.
    $certPem = Join-Path $work 'cert.pem'; $certKey = Join-Path $work 'cert.key'; $pfx = Join-Path $work 'cert.pfx'
    $null = Invoke-OpenSsl @('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', $certKey, '-out', $certPem, '-days', '2', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1')
    $null = Invoke-OpenSsl @('pkcs12', '-export', '-inkey', $certKey, '-in', $certPem, '-out', $pfx, '-passout', 'pass:report')
    $store = New-Object Security.Cryptography.X509Certificates.X509Store('My', 'CurrentUser')
    $store.Open('ReadWrite'); $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2($pfx, 'report'); $store.Add($cert); $store.Close()
    $ipPort = "127.0.0.1:$port"; $appId = $cert.Thumbprint.ToLower()
    $ErrorActionPreference = 'Continue'
    $null = & netsh http add sslcert ipport=$ipPort certhash=$appId appid=`{00000000-0000-0000-0000-000000000001`} 2>&1
    if ($LASTEXITCODE -ne 0) { throw "binding the certificate to 127.0.0.1:$port failed (netsh exit $LASTEXITCODE)" }
    $listener = New-Object Net.HttpListener
    $listener.Prefixes.Add($url); $listener.Start()

    # --- the report, built and sealed by the installer's own function, posted by it to the local receiver.
    $script:logging = $false; $script:failedSteps = @('A step'); $script:laneState = @{RustDesk = 'RustDesk: ID 123456789'; AnyDesk = 'AnyDesk: ID 123456789'; Docker = 'Docker: skipped'}
    $root = $work; $ReportUrl = $url; $password = 'report-check-password'
    $device = [pscustomobject]@{name = 'report-pc'; tunnel_ip = '10.222.0.147'; wg_public_key = ('B' * 43) + '='}
    $async = $listener.GetContextAsync()
    $log = @(Send-Report 'ready') -join "`n"
    if (-not $async.Wait(30000)) { throw 'the local receiver got no request' }
    $context = $async.Result; $request = $context.Request
    $reader = New-Object IO.StreamReader($request.InputStream, $request.ContentEncoding)
    $body = $reader.ReadToEnd()
    $response = $context.Response; $response.StatusCode = 201
    $bytesOut = [Text.Encoding]::UTF8.GetBytes('stored'); $response.OutputStream.Write($bytesOut, 0, $bytesOut.Length); $response.Close()

    Check ($request.HttpMethod -ceq 'POST') "the report is posted with POST (got $($request.HttpMethod))"
    Check ($request.ContentType -like 'application/json*') "the report is posted as JSON (got $($request.ContentType))"
    $sealed = $body | ConvertFrom-Json
    Check ($sealed.v -eq 1 -and $sealed.key -and $sealed.iv -and $sealed.data -and $sealed.mac) 'the body has the five parts of a sealed report'
    Check (-not ($body -match 'report-check-password|report-pc|123456789|A step')) 'nothing readable leaks in the body: no password, name, ID or step'
    Check ($log -match 'Report sent, encrypted, to the support operator \(ready\)') 'the installer logged the report as sent'
    # --- the operator's side: the reader opens it with the matching key, and refuses it with another key.
    $env:INBOX_PEM = $keyPem
    # The reader is a native command: its stderr must not terminate the check, so judge it by its exit code.
    $ErrorActionPreference = 'Continue'
    $openedText = $body | python3 (Join-Path $PSScriptRoot '..\..\hub\cf-inbox') --decrypt-stdin 2>$null
    if ($LASTEXITCODE -ne 0) { throw "the operator's reader refused a sealed report (exit $LASTEXITCODE)" }
    $opened = ([string]($openedText -join '')) | ConvertFrom-Json
    Check ($opened.name -ceq 'report-pc' -and $opened.stage -ceq 'ready' -and $opened.tunnel_ip -ceq '10.222.0.147') 'the operator''s reader opens the report: name, stage and tunnel address'
    Check ($opened.remote_password -ceq 'report-check-password' -and $opened.failed -ceq 'A step') 'the operator receives the remote password and the failed steps'
    Check ($opened.rustdesk -ceq 'RustDesk: ID 123456789' -and $opened.adopt -match 'cf-device adopt report-pc') 'the operator receives the remote desktop IDs and the adopt line'
    $null = Invoke-OpenSsl @('genrsa', '-out', (Join-Path $work 'other.pem'), '2048')
    $env:INBOX_PEM = Join-Path $work 'other.pem'
    $refused = $body | python3 (Join-Path $PSScriptRoot '..\..\hub\cf-inbox') --decrypt-stdin 2>$null
    Check ($LASTEXITCODE -ne 0 -and -not $refused) 'the report does not open with another key'
    # --- the installer's production default: reports go to the inbox over HTTPS only.
    $prod = Get-Content (Join-Path $PSScriptRoot '..\..\install.ps1') -Raw
    Check ($prod.Contains("[string]`$ReportUrl = 'https://report.bariq.ai'")) 'the installer''s default report address is the production inbox'
    Check ($prod.Contains("if (`$ReportUrl -notmatch '\Ahttps://') { throw 'reports need HTTPS.' }")) 'the installer refuses to send a report over plain HTTP'
} catch {
    $script:failed += "the check itself failed: $($_.Exception.Message)"; "FAIL the check itself failed: $($_.Exception.Message) @ $($_.InvocationInfo.PositionMessage)"
} finally {
    if ($listener) { try { $listener.Stop(); $listener.Close() } catch { } }
    try { & netsh http delete sslcert ipport="127.0.0.1:$port" 2>&1 | Out-Null } catch { }
    if ($cert) { $store = New-Object Security.Cryptography.X509Certificates.X509Store('My', 'CurrentUser'); $store.Open('ReadWrite'); $store.Remove($cert); $store.Close() }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
if ($script:failed.Count) { throw "FAILED: $($script:failed -join ', ')" }
"ALL $checks REPORT CHECKS PASSED"
