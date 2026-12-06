# Elevated: stops the failed held-out UDP run (responder was not running; see registration lab-udp-heldout-background-20261206).
# Stops only this run's Pktmon capture (ETL name with the run stamp in outputs\lab\session), removes the filter, and
# stops the attacker-side client. The main run script then fails its stop check and writes the single "failed" journal entry.
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
. (Join-Path $PSScriptRoot 'pktmon_session.ps1')
$dir = Join-Path $root "outputs\lab\session"
$key = Join-Path $env:USERPROFILE ".ssh\ig_lab"
$progress = Join-Path $dir "udp-heldout-run.txt"
function Log($text) { $text | Out-File -FilePath $progress -Append -Encoding utf8 }

$status = (& $script:PktmonSessionExe status 2>&1 | Out-String)
$active = Get-PktmonSessionEtlPath $status
if ($active -and ([IO.Path]::GetDirectoryName($active) -eq $dir) -and
    ([IO.Path]::GetFileName($active) -like "udp-heldout-20261206T150831Z*.etl")) {
    (& $script:PktmonSessionExe stop 2>&1 | Out-String) | ForEach-Object { Log ("manual stop of failed run: " + $_.Trim()) }
} else {
    Log ("manual stop: active capture is not the failed run, nothing stopped: " + $active)
}
pktmon filter remove 2>&1 | Out-Null
& ssh -i $key -o BatchMode=yes -o ConnectTimeout=5 pavel@172.20.0.5 "pkill -f udp_heldout_client.py; echo client_stopped" 2>&1 | Out-String | ForEach-Object { Log ("client: " + $_.Trim()) }
Log ("manual stop finished " + (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))
