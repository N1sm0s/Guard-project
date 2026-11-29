# Elevated: 48-hour capture of this host's own network traffic in 10-minute segments, for an
# independent calibration/check background (unlabelled normal host traffic). Stops early if a file
# named STOP appears in the output folder. Refuses to run while another pktmon session is active.
# Output: outputs\lab\fresh_host\*.pcapng (gitignored). Log: outputs\lab\fresh_host\run.log
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
$out = Join-Path $root "outputs\lab\fresh_host"
$log = Join-Path $out "run.log"
New-Item -ItemType Directory -Force -Path $out | Out-Null
function Log($text) { ("{0} {1}" -f (Get-Date -Format o), $text) | Out-File -FilePath $log -Append -Encoding utf8 }
Log "start (48 h, 10-minute segments, comp nics)"

if ((@(Get-CimInstance Win32_Process -Filter "Name='IntegrityGuard.exe'")).Count -gt 0) {
    Log "IntegrityGuard is running; refusing to start (it owns pktmon)"; exit 1
}
$segments = 288
for ($i = 1; $i -le $segments; $i++) {
    if (Test-Path (Join-Path $out "STOP")) { Log "STOP file found; ending"; break }
    $status = (pktmon status 2>&1 | Out-String)
    if ($status -match '(?i)\.etl') { Log "another pktmon session is active; ending without touching it"; break }
    $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
    $etl = Join-Path $out ("seg-" + $stamp + ".etl")
    $pcap = Join-Path $out ("seg-" + $stamp + ".pcapng")
    pktmon start --capture --comp nics --file-name $etl 2>&1 | Out-String | ForEach-Object { Log ("start " + $i + ": " + $_.Trim()) }
    Start-Sleep -Seconds 600
    pktmon stop 2>&1 | Out-String | ForEach-Object { Log ("stop " + $i) }
    pktmon etl2pcap $etl --out $pcap 2>&1 | Out-String | ForEach-Object { Log ("etl2pcap " + $i + ": " + $_.Trim()) }
    if (Test-Path $pcap) { Remove-Item $etl -ErrorAction SilentlyContinue }
}
Log "done"
