# Elevated: disable only the logon task that starts IntegrityGuard ("IntegrityGuard Network Monitor"),
# so the host capture can own pktmon; then start the FreshHostCapture task now. The application
# file and its manual start are not changed. Log: outputs\lab\fresh_host\task-switch.log
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
$log = Join-Path $root "outputs\lab\fresh_host\task-switch.log"
New-Item -ItemType Directory -Force -Path (Split-Path $log) | Out-Null
function Log($text) { ("{0} {1}" -f (Get-Date -Format o), $text) | Out-File -FilePath $log -Append -Encoding utf8 }
try {
    Disable-ScheduledTask -TaskName "IntegrityGuard Network Monitor" -ErrorAction Stop | Out-Null
    Log "disabled task: IntegrityGuard Network Monitor"
} catch { Log ("disable failed: " + $_.Exception.Message) }
try {
    Start-ScheduledTask -TaskName "FreshHostCapture" -ErrorAction Stop
    Log "started task: FreshHostCapture"
} catch { Log ("start failed: " + $_.Exception.Message) }
