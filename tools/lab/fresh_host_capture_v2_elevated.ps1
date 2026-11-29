# Elevated: 48-hour capture of this host's own traffic, reduced: 64-byte packet headers only,
# packet records only (flags 0x010), 256 MB journal per segment, 10-minute segments. Each segment is
# converted to pcapng, turned into an unlabelled v13 shard, and the pcapng is deleted.
# Stop early by creating a file named STOP in outputs\lab\fresh_host. Log: outputs\lab\fresh_host\run.log
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
$out = Join-Path $root "outputs\lab\fresh_host"
$py = Join-Path $root ".venv\Scripts\python.exe"
$log = Join-Path $out "run.log"
New-Item -ItemType Directory -Force -Path $out | Out-Null
function Log($text) { ("{0} {1}" -f (Get-Date -Format o), $text) | Out-File -FilePath $log -Append -Encoding utf8 }
Log "start v2 (48 h, 10-minute segments, pkt-size 64, flags 0x010, file-size 256, comp nics)"

$failures = 0
# Resumable: the 48-hour budget is counted from the first start, stored on disk, so a reboot or a
# new logon continues the same run instead of starting over. Time while the PC is off is not captured.
$startFile = Join-Path $out "start-utc.txt"
if (-not (Test-Path $startFile)) { (Get-Date).ToUniversalTime().ToString("o") | Out-File -FilePath $startFile -Encoding ascii }
$activeFile = Join-Path $out "active-seconds.txt"
$active = if (Test-Path $activeFile) { [double](Get-Content $activeFile -Raw).Trim() } else { 0.0 }
$i = 0
# The budget counts only real capture time (10-minute segments), not waiting or time with the PC off.
while ($active -lt 48 * 3600) {
    $i++
    if (Test-Path (Join-Path $out "STOP")) { Log "STOP file found; ending"; break }
    # The application owns pktmon while it runs: wait instead of fighting it, then resume.
    if ((@(Get-CimInstance Win32_Process -Filter "Name='IntegrityGuard.exe'")).Count -gt 0) {
        Log "IntegrityGuard is running; waiting (it owns pktmon)"
        Start-Sleep -Seconds 60
        $i--
        continue
    }
    $status = (pktmon status 2>&1 | Out-String)
    if ($status -match '(?i)\.etl') { Log "another pktmon session is active; ending without touching it"; break }
    $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
    $etl = Join-Path $out ("seg-" + $stamp + ".etl")
    $pcap = Join-Path $out ("seg-" + $stamp + ".pcapng")
    pktmon start --capture --comp nics --pkt-size 64 --flags 0x010 --file-size 256 --file-name $etl 2>&1 | Out-Null
    Start-Sleep -Seconds 600
    pktmon stop 2>&1 | Out-Null
    pktmon etl2pcap $etl --out $pcap 2>&1 | Out-Null
    $active += 600
    [string]$active | Out-File -FilePath $activeFile -Encoding ascii
    if ((Test-Path $pcap) -and ((Get-Item $pcap).Length -gt 24)) {
        $failures = 0
        $result = (& $py (Join-Path $root "tools\lab\ingest_fresh_segment.py") $pcap 2>&1 | Out-String).Trim()
        Log ("segment " + $i + ": " + $result)
        Remove-Item $etl -ErrorAction SilentlyContinue
    } else {
        $failures++
        Log ("segment " + $i + ": no packets converted (failure " + $failures + ")")
        Remove-Item $etl -ErrorAction SilentlyContinue
        if ($failures -ge 2) { Log "two empty segments in a row; ending"; break }
    }
}
Log "done"
