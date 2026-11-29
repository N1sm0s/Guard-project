# Elevated: stop the running IntegrityGuard instance started by the logon task, and only the pktmon
# session it owns (ETL under integrityguard-pktmon-*). Other pktmon sessions are not touched.
# Log: outputs\lab\fresh_host\stop-app-instance.log
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
$dist = Join-Path $root "dist\IntegrityGuard"
$log = Join-Path $root "outputs\lab\fresh_host\stop-app-instance.log"
function Log($text) { ("{0} {1}" -f (Get-Date -Format o), $text) | Out-File -FilePath $log -Append -Encoding utf8 }
Log "start"
try { Stop-ScheduledTask -TaskName "IntegrityGuard Network Monitor" -ErrorAction Stop; Log "task stopped" } catch { Log ("task stop: " + $_.Exception.Message) }
Get-CimInstance Win32_Process -Filter "Name='IntegrityGuard.exe'" | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($dist, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object {
    Log ("ending PID " + $_.ProcessId + " " + $_.ExecutablePath)
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Seconds 4
$status = (pktmon status 2>&1 | Out-String)
$m = [regex]::Match($status, '(?im)([A-Z]:\\[^\r\n]*?\.etl)\s*$')
if ($m.Success -and $m.Groups[1].Value -match 'integrityguard-pktmon-[^\\]+\\segment\.etl$') {
    pktmon stop 2>&1 | Out-String | ForEach-Object { Log ("stopped app-owned pktmon session: " + $_.Trim()) }
} else { Log "no app-owned pktmon session to stop" }
Log "done"
