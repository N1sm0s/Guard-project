# Elevated: end the 48-hour host capture and delete its data. Stops pktmon only when the active
# session's ETL is inside outputs\lab\fresh_host (our capture). Keeps the STOP marker so a resumed
# loop cannot start a new segment. Log: outputs\lab\fresh_host\cleanup.log (kept in the folder).
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
$dir = Join-Path $root "outputs\lab\fresh_host"
$log = Join-Path $dir "cleanup.log"
function Log($text) { ("{0} {1}" -f (Get-Date -Format o), $text) | Out-File -FilePath $log -Append -Encoding utf8 }
Log "cleanup start"

$status = (pktmon status 2>&1 | Out-String)
if ($status -match [regex]::Escape($dir)) {
    pktmon stop 2>&1 | Out-String | ForEach-Object { Log ("pktmon stop (fresh_host session): " + $_.Trim()) }
} else {
    Log "pktmon session is not the fresh_host capture (or none); not stopped"
}

Get-ChildItem -LiteralPath $dir -File | Where-Object { $_.Name -ne "STOP" -and $_.Name -ne "cleanup.log" } |
    ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force; Log ("deleted " + $_.Name) }
Log "cleanup done; STOP marker kept"
