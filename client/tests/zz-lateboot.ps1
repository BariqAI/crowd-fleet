param([string]$Base)
# A PC that boots BEFORE Wi-Fi joins. Reproduced without rebooting, from the installer's own scheduled task:
#  1. install; 2. network goes away and the tunnel service is stopped (what a boot without network looks like);
#  3. WITH THE NETWORK STILL DOWN, the CrowdFleet-Agent task is started the way Task Scheduler starts it at boot;
#  4. the network comes back minutes later;  5. ONLY the task's own repetition may rescue the tunnel. No hand-run.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
Set-ExecutionPolicy Bypass -Scope Process -Force
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$svc = 'WireGuardTunnel$crowd'; $task = 'CrowdFleet-Agent'
function Tunnel { (Get-Service $svc -ErrorAction SilentlyContinue).Status }
function AgentLast { (Get-Content C:\ProgramData\CrowdFleet\agent.log -Tail 8 | Where-Object { $_ -match ' (OK|ERROR) [1-7] ' }) -join ' | ' }
"=== 1. install"
& ([scriptblock]::Create((New-Object Net.WebClient).DownloadString("$Base/install.ps1"))) -ReportUrl off -Name lateboot-pc -Octet 147 -Base $Base -SkipDocker | Out-Null
"tunnel after install: $(Tunnel)"
$t = Get-ScheduledTask -TaskName $task
"startup trigger: delay=$($t.Triggers[0].Delay) every=$($t.Triggers[0].Repetition.Interval) for=$($t.Triggers[0].Repetition.Duration) startWhenAvailable=$($t.Settings.StartWhenAvailable)"
"=== 2. the network goes away and the tunnel service is stopped"
Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { Disable-NetAdapter -Name $_.Name -Confirm:$false }
Start-Sleep -Seconds 4
Stop-Service $svc -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2
"dns resolves the hub name? $(try { [bool]([Net.Dns]::GetHostAddresses('hub.bariq.ai')) } catch { $false }) | tunnel: $(Tunnel)"
"=== 3. the agent task starts at boot with no network (Task Scheduler's own start, not a hand-run)"
$n0 = @(Get-Content C:\ProgramData\CrowdFleet\agent.log -ErrorAction SilentlyContinue).Count
Start-ScheduledTask -TaskName $task
Start-Sleep -Seconds 12
"task state: $((Get-ScheduledTask -TaskName $task).State) | last result: $((Get-ScheduledTaskInfo -TaskName $task).LastTaskResult)"
"new agent.log lines: $((@(Get-Content C:\ProgramData\CrowdFleet\agent.log).Count) - $n0)"
Get-Content C:\ProgramData\CrowdFleet\agent.log | Select-Object -Last 8
"tunnel while the network is down, after the boot-time agent run: $(Tunnel)  (a failed tunnel health step here is EXPECTED)"
"=== 4. the network comes back, 3 minutes later, with nobody at the PC"
Start-Sleep -Seconds 180
Get-NetAdapter | Where-Object Status -eq 'Disabled' | ForEach-Object { Enable-NetAdapter -Name $_.Name -Confirm:$false }
$deadline = (Get-Date).AddMinutes(9); $came = $false; $logAt = $false
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 10
    if ((Tunnel) -eq 'Running' -and -not $came) { $came = $true; $at = Get-Date; "tunnel is Running at $($at.ToString('HH:mm:ss'))" }
}
"=== 5. result"
"tunnel: $(Tunnel)"
$since = Get-Content C:\ProgramData\CrowdFleet\agent.log | Where-Object { $_ -gt $logMark -and $_ -match ' (OK|ERROR) 1 ' }
Get-Content C:\ProgramData\CrowdFleet\agent.log | Select-Object -Last 16
if ((Tunnel) -ne 'Running') { throw 'LATE BOOT NOT SURVIVED: the tunnel did not come back through the task''s own repetition' }
'PASS: after a boot without network the scheduled task alone brought the tunnel back'
