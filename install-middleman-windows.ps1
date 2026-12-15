# Cloudchat NEC middleman - run it in the background on Windows, start it with the PC, restart it if it stops.
# Run in PowerShell as Administrator, from the nec-middleman folder (the one with middleman.js and config.json):
#   powershell -ExecutionPolicy Bypass -File .\install-middleman-windows.ps1
# Safe to re-run (e.g. after unzipping a new version over the folder).
# To stop it (e.g. to run it in a window while testing), PowerShell as Administrator:
#   Stop-ScheduledTask -TaskName "Cloudchat NEC Middleman"
#   Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.CommandLine -like '*middleman.js*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
# To remove it: Unregister-ScheduledTask -TaskName "Cloudchat NEC Middleman" -Confirm:$false

$TaskName = "Cloudchat NEC Middleman"
$Folder   = $PSScriptRoot

if (-not (Test-Path (Join-Path $Folder "middleman.js"))) { Write-Host "middleman.js not found in $Folder"; exit 1 }
if (-not (Test-Path (Join-Path $Folder "config.json")))  { Write-Host "config.json not found in $Folder - set it up first"; exit 1 }

# 1. Find Node.js
$node = (Get-Command node -ErrorAction SilentlyContinue).Source
if (-not $node) { $node = "C:\Program Files\nodejs\node.exe" }
if (-not (Test-Path $node)) { Write-Host "Node.js not found - install it from nodejs.org first"; exit 1 }
Write-Host "Node.js: $node"

# 2. Check config.json is valid before going any further
& $node -e "JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'))" (Join-Path $Folder "config.json")
if ($LASTEXITCODE -ne 0) { Write-Host "config.json is not valid JSON - fix it and run this again"; exit 1 }
$ports = (& $node -e "const c=JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'));console.log([c.listenPort||5080,(c.admin||{}).port||8090,(c.provision||{}).port||8091].join(' '))" (Join-Path $Folder "config.json")).Split(' ')

# 3. Stop any copy already running (a PowerShell window or an older task), so the ports are free
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='cmd.exe'"  | Where-Object { $_.CommandLine -like '*run-middleman.cmd*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.CommandLine -like '*middleman.js*' }     | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $Folder "logs") | Out-Null

# 4. Firewall (safe to re-run)
$rules = @(@("NEC Middleman SIP $($ports[0])", "UDP", $ports[0]), @("NEC Middleman admin $($ports[1])", "TCP", $ports[1]), @("NEC Middleman provisioning $($ports[2])", "TCP", $ports[2]))
foreach ($r in $rules) {
    if (-not (Get-NetFirewallRule -DisplayName $r[0] -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $r[0] -Direction Inbound -Protocol $r[1] -LocalPort $r[2] -Action Allow | Out-Null
    }
}
Write-Host "Firewall open for $($ports[0])/UDP, $($ports[1])/TCP, $($ports[2])/TCP"

# 5. Scheduled task: start at boot; run-middleman.cmd restarts the middleman within 5 s if it stops,
#    and the task is re-checked every 5 minutes in case the whole thing was closed
$cmd = Join-Path $Folder "run-middleman.cmd"
$lines = @(
  '@echo off',
  'rem Cloudchat NEC middleman - written by install-middleman-windows.ps1. Keeps the middleman running:',
  'rem if it ever stops it starts again after 5 seconds. Errors and restarts go to logs\service.log.',
  'cd /d "%~dp0"',
  ':loop',
  "`"$node`" `"%~dp0middleman.js`" `"%~dp0config.json`" > nul 2>> `"%~dp0logs\service.log`"",
  'echo %date% %time% middleman stopped - restarting in 5 seconds >> "%~dp0logs\service.log"',
  'ping -n 6 127.0.0.1 > nul',
  'goto loop')
Set-Content -Path $cmd -Value $lines -Encoding ASCII
$action    = New-ScheduledTaskAction -Execute $cmd -WorkingDirectory $Folder
$atBoot    = New-ScheduledTaskTrigger -AtStartup
$watchdog  = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
$settings  = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) `
               -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
               -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($atBoot, $watchdog) `
    -Settings $settings -Principal $principal -Description "Cloudchat NEC middleman (NEC phones <-> Yeastar)" | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host "Scheduled task '$TaskName' installed and started"

# 6. Check it is answering
Start-Sleep -Seconds 5
try {
    Invoke-WebRequest -UseBasicParsing -Uri "http://localhost:$($ports[1])/status" -TimeoutSec 5 | Out-Null
    Write-Host "NEC middleman is running - OK"
} catch {
    if ($_.Exception.Response) { Write-Host "NEC middleman is running - OK" }   # answered (e.g. token required)
    else { Write-Host "NEC middleman is not answering yet - check logs\service.log in $Folder" }
}
Write-Host "Logs: $Folder\logs   (sip-<date>.log = everything it does, service.log = start/stop and errors)"
