# Elevated: unload the pktmon driver to clear a stuck session left by the stopped app, then start the
# FreshHostCapture task. Log: outputs\lab\fresh_host\unload-and-start.log
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
$log = Join-Path $root "outputs\lab\fresh_host\unload-and-start.log"
function Log($text) { ("{0} {1}" -f (Get-Date -Format o), $text) | Out-File -FilePath $log -Append -Encoding utf8 }
Log "start"
$before = (pktmon status 2>&1 | Out-String).Trim()
Log ("status before: " + $before.Length + " chars, etl mention: " + ($before -match '(?i)\.etl'))
pktmon unload 2>&1 | Out-String | ForEach-Object { Log ("unload: " + $_.Trim()) }
Start-Sleep -Seconds 3
$after = (pktmon status 2>&1 | Out-String).Trim()
Log ("status after: " + $after.Length + " chars, etl mention: " + ($after -match '(?i)\.etl'))
try { Start-ScheduledTask -TaskName "FreshHostCapture" -ErrorAction Stop; Log "started task: FreshHostCapture" } catch { Log ("start failed: " + $_.Exception.Message) }
Log "done"
