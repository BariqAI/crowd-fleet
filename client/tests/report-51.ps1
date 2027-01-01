# The encrypted install report on Windows PowerShell 5.1, with no production involvement and no TLS machinery.
# The installer's own Send-Report builds, seals and hands the report to its transport (Invoke-RestMethod); here that one
# function is replaced by a recorder on the runner, and the recorded body is opened with the operator's reader.
# Exits non-zero on any failed assertion.
param([string]$Base = $env:BASE)
$ErrorActionPreference = 'Stop'
$repo = Join-Path $PSScriptRoot '..\..'
. (Join-Path $repo 'install.ps1')
$script:failed = @(); $script:checks = 0
function Check([bool]$Ok, [string]$Name) { if ($Ok) { $script:checks++; "PASS $Name" } else { $script:failed += $Name; "FAIL $Name" } }
"PowerShell $($PSVersionTable.PSVersion)"
$ErrorActionPreference = 'Continue'

$work = Join-Path ([IO.Path]::GetTempPath()) ('report-' + [guid]::NewGuid().ToString('N'))   # the temp folder on Windows and elsewhere
New-Item -ItemType Directory -Path $work | Out-Null
$realRest = ${function:Invoke-RestMethod}
try {
    # --- a throwaway RSA key: the report is sealed to it, and the operator's reader opens it with it.
    $keyPem = Join-Path $work 'inbox.pem'
    $null = & openssl genrsa -out $keyPem 2048 2>$null
    if ($LASTEXITCODE -ne 0) { throw "openssl genrsa failed (exit $LASTEXITCODE)" }
    $modText = & openssl rsa -in $keyPem -modulus -noout 2>$null
    if ($LASTEXITCODE -ne 0) { throw "openssl rsa failed (exit $LASTEXITCODE)" }
    [byte[]]$bytes = for ($i = 0; $i -lt 512; $i += 2) { [Convert]::ToByte(("$modText".Split('=')[1].Trim()).Substring($i, 2), 16) }
    $script:ReportN = [Convert]::ToBase64String($bytes)

    # --- the installer's transport, replaced by a recorder. Everything before it is the installer's real code.
    $script:posts = @()
    ${function:Invoke-RestMethod} = {
        param([string]$Uri, [string]$Method, $Body, [string]$ContentType, [int]$TimeoutSec)
        $script:posts += [pscustomobject]@{Uri = $Uri; Method = $Method; Body = "$Body"; ContentType = "$ContentType"; Timeout = $TimeoutSec}
    }
    $script:logging = $false; $script:failedSteps = @('A step'); $script:laneState = @{RustDesk = 'RustDesk: ID 123456789'; AnyDesk = 'AnyDesk: ID 123456789'; Docker = 'Docker: skipped'}
    $root = $work; $ReportUrl = 'https://report.example.invalid'; $password = 'report-check-password'
    $device = [pscustomobject]@{name = 'report-pc'; tunnel_ip = '10.222.0.147'; wg_public_key = ('B' * 43) + '='}

    $ErrorActionPreference = 'Stop'
    $delivered = Send-Report 'ready'
    $ErrorActionPreference = 'Continue'
    $log = @(Send-Report 'ready' *>&1 | Where-Object { $_ -is [string] })
    $post = $script:posts[0]; $body = $post.Body

    Check ($delivered -eq $true) "an accepted report is reported as delivered (got: $delivered)"
    Check ($post.Uri -ceq 'https://report.example.invalid' -and "$($post.Method)" -ieq 'POST') "the installer posts to its report address with the POST method ($($post.Uri) $($post.Method))"
    Check ("$($post.ContentType)" -like 'application/json*') "the report is posted as JSON (got: $($post.ContentType))"
    Check ($post.Timeout -gt 0 -and $post.Timeout -le 60) "the post has a bounded timeout ($($post.Timeout) s)"
    $sealed = $body | ConvertFrom-Json
    Check ($sealed.v -eq 1 -and $sealed.key -and $sealed.iv -and $sealed.data -and $sealed.mac) 'the body has the five parts of a sealed report'
    Check (-not ($body -match 'report-check-password|report-pc|123456789|A step')) 'nothing readable leaks in the body: no password, name, ID or step'
    # --- the operator's side: the reader opens it with the matching key, and refuses it with another key.
    # Windows runners have python but not python3 on PATH; the reader needs the cryptography module.
    $python = if (Get-Command python3 -ErrorAction SilentlyContinue) { 'python3' } else { 'python' }
    $dependency = & $python -c 'import cryptography' 2>&1
    if ($LASTEXITCODE -ne 0) { throw "the report reader's dependency is missing on this machine ($python, cryptography): $dependency" }
    # The operator's reader, called the way its --decrypt-stdin does it: decrypt(sealed_text, key_bytes). The sealed
    # text goes in through a FILE written as UTF-8 without BOM. Stdin is not used: Windows PowerShell 5.1 puts a
    # UTF-8 BOM in front of a string sent to a native program's stdin (measured on a runner: ef bb bf + the JSON,
    # whether piped or written through ProcessStartInfo), and to Python a BOM is not the start of JSON.
    $readerCode = 'import importlib.util, importlib.machinery, sys, json; from pathlib import Path' + "`n" +
        'spec = importlib.util.spec_from_loader("cf_inbox", importlib.machinery.SourceFileLoader("cf_inbox", sys.argv[1]))' + "`n" +
        'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)' + "`n" +
        'print(json.dumps(m.decrypt(Path(sys.argv[2]).read_text(encoding="utf-8"), Path(sys.argv[3]).read_bytes())))'
    [IO.File]::WriteAllText((Join-Path $work 'reader.py'), $readerCode, (New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $work 'report.json'), $body, (New-Object Text.UTF8Encoding($false)))
    $pythonExe = (Get-Command $python).Source
    function Invoke-Reader([string]$Key) {
        $start = New-Object Diagnostics.ProcessStartInfo
        $start.FileName = $pythonExe
        # Each argument is wrapped in quotes with inner quotes doubled (the Windows command-line rule); the paths
        # here contain no quotes. (ProcessStartInfo.ArgumentList does not exist on .NET Framework, which Windows
        # PowerShell 5.1 runs on.)
        $start.Arguments = (@((Join-Path $work 'reader.py'), (Join-Path $repo 'hub\cf-inbox'), (Join-Path $work 'report.json'), $Key) | ForEach-Object { '"' + $_.Replace('"', '""') + '"' }) -join ' '
        $start.UseShellExecute = $false; $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
        $process = New-Object Diagnostics.Process; $process.StartInfo = $start; [void]$process.Start()
        $outTask = $process.StandardOutput.ReadToEndAsync(); $errTask = $process.StandardError.ReadToEndAsync()
        $null = $process.WaitForExit(60000)
        $script:readerExit = $process.ExitCode; $script:readerErr = $errTask.Result; $script:readerOut = $outTask.Result
        $process.Dispose()
    }
    Invoke-Reader $keyPem 'open'
    if ($script:readerExit -ne 0) { throw "the operator's reader refused a sealed report (exit $script:readerExit): $($script:readerErr.Trim())" }
    $opened = $script:readerOut | ConvertFrom-Json
    Check ($opened.name -ceq 'report-pc' -and $opened.stage -ceq 'ready' -and $opened.tunnel_ip -ceq '10.222.0.147') 'the operator''s reader opens the report: name, stage and tunnel address'
    Check ($opened.remote_password -ceq 'report-check-password' -and $opened.failed -ceq 'A step') 'the operator receives the remote password and the failed steps'
    Check ($opened.rustdesk -ceq 'RustDesk: ID 123456789' -and $opened.adopt -match 'cf-device adopt report-pc') 'the operator receives the remote desktop IDs and the adopt line'
    $null = & openssl genrsa -out (Join-Path $work 'other.pem') 2048 2>$null
    Invoke-Reader (Join-Path $work 'other.pem')
    Check ($script:readerExit -ne 0 -and -not $script:readerOut.Trim()) 'the report does not open with another key'
    # --- a refused transport is reported as not delivered: the outcome the installer acts on.
    Invoke-Reader (Join-Path $work 'other.pem')
    Check ($script:readerExit -ne 0 -and -not $script:readerOut.Trim()) 'the report does not open with another key'
    ${function:Invoke-RestMethod} = { param([string]$Uri, [string]$Method, $Body, [string]$ContentType, [int]$TimeoutSec) throw 'The remote server returned an error: (500) Internal Server Error.' }
    $ErrorActionPreference = 'Stop'
    $refusedDelivered = Send-Report 'finished'
    $ErrorActionPreference = 'Continue'
    Check ($refusedDelivered -eq $false) "a refused report is reported as NOT delivered (got: $refusedDelivered)"
    # --- and the installer's rules: reports go to the inbox over HTTPS only.
    $installerText = [IO.File]::ReadAllText((Join-Path $repo 'install.ps1'))
    Check ($installerText.Contains("[string]`$ReportUrl = 'https://report.bariq.ai'")) 'the installer''s default report address is the production inbox'
    Check ($installerText.Contains("if (`$ReportUrl -notmatch '\Ahttps://') { throw 'reports need HTTPS.' }")) 'the installer refuses to send a report over plain HTTP'
} catch {
    $script:failed += "the check itself failed: $($_.Exception.Message)"; "FAIL the check itself failed: $($_.Exception.Message) @ $($_.InvocationInfo.PositionMessage)"
} finally {
    ${function:Invoke-RestMethod} = $realRest
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
if ($script:failed.Count) { throw "FAILED: $($script:failed -join ', ')" }
"ALL $checks REPORT CHECKS PASSED"
