# Cloudchat NEC middleman - live log view. VIEW ONLY: closing this window does not stop the middleman.
#   powershell -ExecutionPolicy Bypass -File .\view-log.ps1          summary lines
#   powershell -ExecutionPolicy Bypass -File .\view-log.ps1 -Full    every SIP message in full
# Follows today's logs\sip-<date>.log and moves to the new file at midnight.
param([switch]$Full)

$dir = Join-Path $PSScriptRoot "logs"
$Host.UI.RawUI.WindowTitle = "NEC middleman log - view only (closing this does not stop the middleman)"
# clicking in a console window pauses it (QuickEdit); turn that off for this window
try {
  Add-Type -Namespace W -Name C -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern IntPtr GetStdHandle(int h);
[DllImport("kernel32.dll")] public static extern bool GetConsoleMode(IntPtr h, out uint m);
[DllImport("kernel32.dll")] public static extern bool SetConsoleMode(IntPtr h, uint m);
'@
  $h = [W.C]::GetStdHandle(-10); $m = 0
  if ([W.C]::GetConsoleMode($h, [ref]$m)) { [void][W.C]::SetConsoleMode($h, ($m -band (-bnot 0x40)) -bor 0x80) }
} catch { }

function Show($line) {
  if (-not $Full -and $line.StartsWith("    |")) { return }
  if ($line -match " (WARN|ERROR) ") { Write-Host $line -ForegroundColor Yellow } else { Write-Host $line }
}

$utf8 = New-Object System.Text.UTF8Encoding($false)
$day = ""; $pos = 0; $file = ""
while ($true) {
  $today = Get-Date -Format "yyyy-MM-dd"
  if ($today -ne $day) {
    $day = $today; $pos = 0; $file = Join-Path $dir "sip-$today.log"
    Write-Host "--- $file ---" -ForegroundColor Cyan
    if (Test-Path $file) {
      $tail = @(Get-Content $file -Tail 400 | Where-Object { $Full -or -not $_.StartsWith("    |") })
      $tail | Select-Object -Last 40 | ForEach-Object { Show $_ }
      $pos = (Get-Item $file).Length
    } else { Write-Host "(waiting for the middleman to write today's log)" -ForegroundColor DarkGray }
  }
  if (Test-Path $file) {
    $len = (Get-Item $file).Length
    if ($len -lt $pos) { $pos = 0 }
    if ($len -gt $pos) {
      $fs = [System.IO.File]::Open($file, 'Open', 'Read', 'ReadWrite')
      try {
        [void]$fs.Seek($pos, 'Begin')
        $buf = New-Object byte[] ($len - $pos)
        $n = $fs.Read($buf, 0, $buf.Length)
      } finally { $fs.Close() }
      $text = $utf8.GetString($buf, 0, $n)
      $cut = $text.LastIndexOf("`n")
      if ($cut -ge 0) {
        $done = $text.Substring(0, $cut + 1)
        $pos += $utf8.GetByteCount($done)
        foreach ($l in $done.TrimEnd("`r", "`n").Split("`n")) { Show $l.TrimEnd("`r") }
      }
    }
  }
  Start-Sleep -Milliseconds 400
}
