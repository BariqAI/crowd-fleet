# Runs on a Windows runner under Windows PowerShell 5.1 (the installer's own shell). The program runner's contract,
# with real programs: this is where the 1-in-30 lost-exit-code race and the stdin BOM were first seen.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\install.ps1')
$script:failed = @(); $script:checks = 0
function Check([bool]$Ok, [string]$Name) { if ($Ok) { $script:checks++; "PASS $Name" } else { $script:failed += $Name; "FAIL $Name" } }
$psExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
"PowerShell $($PSVersionTable.PSVersion)"
$seen = @{}
foreach ($n in 1, 0, 3010, 3) {
    $msg = ''
    try { $null = Invoke-Program $psExe @('-NoProfile', '-Command', "exit $n"); $msg = 'returned' } catch { $msg = $_.Exception.Message }
    $seen[$n] = $msg
}
Check ($seen[0] -ceq 'returned') "exit 0 returns (got: $($seen[0]))"
foreach ($n in 1, 3, 3010) { Check ($seen[$n] -match "\(exit $n\)\.$") "exit $n is reported as exit $n (got: $($seen[$n]))" }
$out = ''
try { $out = Invoke-Program $psExe @('-NoProfile', '-Command', 'Write-Output ("[" + [Console]::In.ReadLine() + "]")') 'two words' } catch { $out = "THREW $($_.Exception.Message)" }
Check ($out -ceq '[two words]') "the text passed reaches the program as one line (got: $out)"
$out = ''
# Two checks with a child script in a file, so only clean arguments go on the command line.
$temp = Join-Path $env:TEMP ('runner-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
$utf8 = New-Object Text.UTF8Encoding($false)
try {
    # Each argument printed on its own line, bracketed: the check proves that arguments stay separate and that
    # one with a space in it stays one argument.
    $argChild = Join-Path $temp 'args.ps1'
    $argBody = 'foreach ($a in $args) { Write-Output ("[" + $a + "]") }'
    [IO.File]::WriteAllText($argChild, $argBody, $utf8)
    $out = ''
    try { $out = ((Invoke-Program $psExe @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $argChild, 'a', 'b c', 'd')) -split "`r?`n") -join '' } catch { $out = "THREW $($_.Exception.Message)" }
    Check ($out -ceq '[a][b c][d]') "arguments stay separate, and one with a space stays one (got: $out)"
    # The stdin bytes, exactly: a child that prints its stdin as hex.
    $child = Join-Path $temp 'hex.ps1'
    $hexChild = '$s = [Console]::OpenStandardInput(); $m = New-Object IO.MemoryStream; $s.CopyTo($m); $b = $m.ToArray(); Write-Output ((($b | ForEach-Object { $_.ToString("x2") }) -join ""))'
    [IO.File]::WriteAllText($child, $hexChild, $utf8)
    $hex = ''
    try { $hex = Invoke-Program $psExe @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $child) 'AB' } catch { $hex = "THREW $($_.Exception.Message)" }
    Check ($hex -ceq '41420a') "stdin carries exactly the text and a line feed: no BOM, no CR (got: $hex)"
} finally { Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue }
# 60 programs that exit at once: with Start-Process -PassThru about 1 in 30 of these lost its exit code.
$lost = 0; $other = @{}
for ($i = 0; $i -lt 60; $i++) {
    try { $null = Invoke-Program (Join-Path $env:WINDIR 'System32\cmd.exe') @('/c', 'exit 0') }
    catch { if ($_.Exception.Message -match 'could not be read|exit \)') { $lost++ } else { $other[$_.Exception.Message] = 1 } }
}
Check ($lost -eq 0 -and $other.Count -eq 0) "60 programs that exit at once all reported their exit code ($lost lost, $($other.Count) other errors)"
$msg = ''
try { $null = Invoke-Program (Join-Path $env:WINDIR 'no-such-program.exe') @() } catch { $msg = $_.Exception.Message }
Check ($msg -match 'could not run') "a program that cannot be started is reported with the reason (got: $msg)"
# A program that hangs is stopped at the deadline. The runner's deadline is 120 s; prove the mechanism with the
# helper it uses for the stop, on a real parent that has a real child.
$parentScript = Join-Path $env:TEMP ('runner-parent-' + [guid]::NewGuid().ToString('N') + '.ps1')
$pidFile = $parentScript + '.pid'
$template = 'Start-Process -FilePath "{0}" -ArgumentList ''-NoProfile -Command "Start-Sleep -Seconds 120"'' -PassThru | ForEach-Object {{ [IO.File]::WriteAllText("{1}", [string]$_.Id) }}; Start-Sleep -Seconds 120'
$parentBody = ($template -f $psExe, $pidFile) + "`r`n"
$utf8 = New-Object Text.UTF8Encoding($false)
[IO.File]::WriteAllText($parentScript, $parentBody, $utf8)
$parent = Start-Process -FilePath $psExe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $parentScript) -PassThru
$childId = 0
for ($i = 0; $i -lt 60 -and -not $childId; $i++) { Start-Sleep -Milliseconds 500; if (Test-Path $pidFile) { $childId = [int]((Get-Content $pidFile -Raw).Trim()) } }
$childAliveBefore = [bool](Get-Process -Id $childId -ErrorAction SilentlyContinue)
$watch = [Diagnostics.Stopwatch]::StartNew()
$null = $parent.WaitForExit(2000)
Stop-CrowdProcessTree $parent
Start-Sleep -Seconds 1
Check ($childAliveBefore -and $parent.HasExited -and -not [bool](Get-Process -Id $childId -ErrorAction SilentlyContinue)) "a stopped program takes its child with it (child alive before=$childAliveBefore, after=$([bool](Get-Process -Id $childId -ErrorAction SilentlyContinue)))"
Remove-Item $parentScript, $pidFile -Force -ErrorAction SilentlyContinue
if ($script:failed.Count) { throw "FAILED: $($script:failed -join ', ')" }
"ALL $checks RUNNER CHECKS PASSED"
