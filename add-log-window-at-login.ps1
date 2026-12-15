# Opens the live log window (view-log.ps1) every time you log in to this PC.
# Run once in normal PowerShell (no need for Administrator), from the nec-middleman folder:
#   powershell -ExecutionPolicy Bypass -File .\add-log-window-at-login.ps1
# To stop it opening at login: delete "NEC Middleman Log" from the Startup folder (Win+R, type  shell:startup).
$view = Join-Path $PSScriptRoot "view-log.ps1"
if (-not (Test-Path $view)) { Write-Host "view-log.ps1 not found next to this script"; exit 1 }
$lnkPath = Join-Path ([Environment]::GetFolderPath("Startup")) "NEC Middleman Log.lnk"
$s = (New-Object -ComObject WScript.Shell).CreateShortcut($lnkPath)
$s.TargetPath = "powershell.exe"
$s.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$view`""
$s.WorkingDirectory = $PSScriptRoot
$s.Description = "NEC middleman live log (view only)"
$s.Save()
Write-Host "Done - the log window will open each time you log in."
Write-Host "Opening it now..."
Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$view`"" -WorkingDirectory $PSScriptRoot
